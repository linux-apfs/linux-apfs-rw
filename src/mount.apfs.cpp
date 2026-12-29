// SPDX-License-Identifier: GPL-2.0-only
// src/mount.apfs.cpp — Userspace mount helper (/usr/sbin/mount.apfs) for linux-apfs-rw
//
// Keyring Split flow:
//   1. Parses standard mount(8) CLI flags and VFS/APFS mount options.
//   2. Inspects the APFS container & volume metadata read-only via apfs_keybag.
//   3. If the volume is software-encrypted and its key is not already present in
//      the session/user/process keyring, prompts for the passphrase on /dev/tty
//      (or reads from passphrase_fd=<N>), unwraps the 32-byte XTS VEK, injects
//      it into KEY_SPEC_PROCESS_KEYRING under "apfs:vek:<lowercase-uuid>", and
//      scrubs all secret buffers.
//   4. Closes the block device and invokes mount(2) in the same process so the
//      kernel apfs module acquires the VEK via request_key() and enforces SB_RDONLY.

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <keyutils.h>
#include <limits>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

#include <openssl/crypto.h>

#include "apfs_keybag.h"

namespace {

volatile sig_atomic_t g_prompt_signal = 0;

void handle_prompt_signal(int sig) {
    g_prompt_signal = sig;
}

void secure_zero_unlock(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    OPENSSL_cleanse(ptr, len);
    munlock(ptr, len);
}

// Strip C0/C1 controls, DEL, and Unicode BiDi override/isolate controls from
// untrusted on-disk strings before printing to a tty, capping output length.
std::string sanitize_terminal_string(const std::string &in) {
    constexpr size_t kMaxOut = 256;
    std::string out;
    out.reserve(std::min(in.size(), kMaxOut));
    for (size_t i = 0; i < in.size() && out.size() < kMaxOut; ++i) {
        unsigned char c = static_cast<unsigned char>(in[i]);
        if (c == '\t') {
            out.push_back(' ');
            continue;
        }
        if (c < 0x20 || c == 0x7F)
            continue;
        if (c == 0xC2 && i + 1 < in.size()) {
            unsigned char next = static_cast<unsigned char>(in[i + 1]);
            if (next >= 0x80 && next <= 0x9F) {
                ++i;
                continue;
            }
        }
        // U+061C Arabic Letter Mark (D8 9C)
        if (c == 0xD8 && i + 1 < in.size() &&
            static_cast<unsigned char>(in[i + 1]) == 0x9C) {
            ++i;
            continue;
        }
        // U+200E..U+200F, U+202A..U+202E, U+2066..U+2069 BiDi controls
        if (c == 0xE2 && i + 2 < in.size()) {
            unsigned char b1 = static_cast<unsigned char>(in[i + 1]);
            unsigned char b2 = static_cast<unsigned char>(in[i + 2]);
            if ((b1 == 0x80 && (b2 == 0x8E || b2 == 0x8F || (b2 >= 0xAA && b2 <= 0xAE))) ||
                (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9)) {
                i += 2;
                continue;
            }
        }
        out.push_back(static_cast<char>(c));
    }
    return out;
}

enum class PassReadStatus {
    Ok,
    Empty,
    TooLong,
    IoError,
    Interrupted,
};

PassReadStatus read_line_raw_fd(int fd, char *buf, size_t buf_len, bool stop_on_signal) {
    if (fd < 0 || !buf || buf_len < 2)
        return PassReadStatus::IoError;

    constexpr size_t kMaxBytesRead = 4096;
    size_t pos = 0;
    size_t total_read = 0;
    bool overflow = false;
    while (total_read < kMaxBytesRead) {
        char ch = 0;
        ssize_t n = read(fd, &ch, 1);
        if (n < 0) {
            if (errno == EINTR) {
                if (stop_on_signal && g_prompt_signal != 0)
                    return PassReadStatus::Interrupted;
                continue;
            }
            return PassReadStatus::IoError;
        }
        if (n == 0 || ch == '\n')
            break;
        ++total_read;
        if (ch == '\r')
            continue;
        if (pos + 1 < buf_len) {
            buf[pos++] = ch;
        } else {
            overflow = true;
            break;
        }
    }

    if (overflow || total_read >= kMaxBytesRead) {
        OPENSSL_cleanse(buf, buf_len);
        return PassReadStatus::TooLong;
    }
    buf[pos] = '\0';
    return (pos > 0) ? PassReadStatus::Ok : PassReadStatus::Empty;
}

PassReadStatus prompt_passphrase(const std::string &dev,
                                 const apfs::VolumeInfo &info,
                                 const std::string &vol_uuid,
                                 char *buf,
                                 size_t buf_len,
                                 int &out_signal) {
    out_signal = 0;
    int tty_fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    int in_fd = (tty_fd >= 0) ? tty_fd : STDIN_FILENO;
    int out_fd = (tty_fd >= 0) ? tty_fd : STDERR_FILENO;

    const std::string safe_hint = sanitize_terminal_string(info.password_hint);
    const std::string safe_vol = sanitize_terminal_string(info.volume_name);
    const std::string safe_dev = sanitize_terminal_string(dev);

    if (!safe_hint.empty()) {
        dprintf(out_fd, "APFS password hint: %s\n", safe_hint.c_str());
    }

    if (!safe_vol.empty()) {
        dprintf(out_fd, "APFS passphrase for %s (volume '%s', %s): ",
                safe_dev.c_str(), safe_vol.c_str(), vol_uuid.c_str());
    } else {
        dprintf(out_fd, "APFS passphrase for %s (volume %s): ",
                safe_dev.c_str(), vol_uuid.c_str());
    }

    struct termios oldt {};
    struct termios newt {};
    bool changed_tty = false;

    const int kPromptSigs[] = {SIGINT, SIGTERM, SIGQUIT, SIGHUP, SIGTSTP};
    struct sigaction sa {};
    struct sigaction old_sas[sizeof(kPromptSigs) / sizeof(kPromptSigs[0])]{};
    bool installed[sizeof(kPromptSigs) / sizeof(kPromptSigs[0])]{};

    g_prompt_signal = 0;
    sa.sa_handler = handle_prompt_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Do not set SA_RESTART so signals interrupt read() immediately.
    for (size_t i = 0; i < sizeof(kPromptSigs) / sizeof(kPromptSigs[0]); ++i) {
        if (sigaction(kPromptSigs[i], &sa, &old_sas[i]) == 0)
            installed[i] = true;
    }

    if (isatty(in_fd) && tcgetattr(in_fd, &oldt) == 0) {
        newt = oldt;
        newt.c_lflag &= static_cast<tcflag_t>(~ECHO);
        if (tcsetattr(in_fd, TCSANOW, &newt) == 0)
            changed_tty = true;
    }

    PassReadStatus status = read_line_raw_fd(in_fd, buf, buf_len, true);

    if (changed_tty) {
        tcsetattr(in_fd, TCSANOW, &oldt);
        const char nl = '\n';
        ssize_t ignored = write(out_fd, &nl, 1);
        (void)ignored;
    }

    for (size_t i = 0; i < sizeof(kPromptSigs) / sizeof(kPromptSigs[0]); ++i) {
        if (installed[i])
            sigaction(kPromptSigs[i], &old_sas[i], nullptr);
    }

    if (tty_fd >= 0)
        close(tty_fd);

    if (status == PassReadStatus::Interrupted || g_prompt_signal != 0) {
        out_signal = static_cast<int>(g_prompt_signal);
        return PassReadStatus::Interrupted;
    }
    return status;
}

struct ParsedMountOpts {
    unsigned long mount_flags = 0;
    bool explicit_ro = false;
    bool explicit_rw = false;
    bool opt_readwrite = false;
    bool opt_snap = false;
    bool fake_mount = false;
    bool verbose = false;
    unsigned int volume_index = 0;
    int passphrase_fd = -1;
    std::string tier2_path;
    std::vector<std::string> kernel_opts;
};

bool parse_uint(const std::string &s, unsigned int &out) {
    if (s.empty()) return false;
    unsigned int val = 0;
    const unsigned int max_val = std::numeric_limits<unsigned int>::max();
    for (char c : s) {
        if (c < '0' || c > '9')
            return false;
        unsigned int digit = static_cast<unsigned int>(c - '0');
        if (val > (max_val - digit) / 10U)
            return false;
        val = val * 10U + digit;
    }
    out = val;
    return true;
}

bool parse_mount_options(const std::string &raw_opts, ParsedMountOpts &res, std::string &err) {
    if (raw_opts.empty()) return true;

    size_t start = 0;
    while (start <= raw_opts.size()) {
        size_t comma = raw_opts.find(',', start);
        std::string tok = (comma == std::string::npos)
                              ? raw_opts.substr(start)
                              : raw_opts.substr(start, comma - start);

        if (tok.empty() || tok == "defaults" || tok == "auto" || tok == "noauto" ||
            tok == "user" || tok == "nouser" || tok == "users" || tok == "owner" ||
            tok == "group" || tok == "nofail" || tok == "_netdev" ||
            tok.rfind("x-", 0) == 0 || tok.rfind("comment=", 0) == 0 ||
            tok.rfind("uhelper=", 0) == 0 || tok.rfind("helper=", 0) == 0) {
            // Userspace-only flags: do not forward to kernel apfs driver.
        } else if (tok == "ro") {
            res.mount_flags |= MS_RDONLY;
            res.explicit_ro = true;
            res.explicit_rw = false;
        } else if (tok == "rw") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_RDONLY);
            res.explicit_rw = true;
            res.explicit_ro = false;
        } else if (tok == "noexec") {
            res.mount_flags |= MS_NOEXEC;
        } else if (tok == "exec") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NOEXEC);
        } else if (tok == "nosuid") {
            res.mount_flags |= MS_NOSUID;
        } else if (tok == "suid") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NOSUID);
        } else if (tok == "nodev") {
            res.mount_flags |= MS_NODEV;
        } else if (tok == "dev") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NODEV);
        } else if (tok == "sync") {
            res.mount_flags |= MS_SYNCHRONOUS;
        } else if (tok == "async") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_SYNCHRONOUS);
        } else if (tok == "dirsync") {
            res.mount_flags |= MS_DIRSYNC;
        } else if (tok == "remount") {
            res.mount_flags |= MS_REMOUNT;
        } else if (tok == "noatime") {
            res.mount_flags |= MS_NOATIME;
        } else if (tok == "atime") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NOATIME);
        } else if (tok == "nodiratime") {
            res.mount_flags |= MS_NODIRATIME;
        } else if (tok == "diratime") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NODIRATIME);
        } else if (tok == "relatime") {
            res.mount_flags |= MS_RELATIME;
        } else if (tok == "norelatime") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_RELATIME);
        } else if (tok == "strictatime") {
            res.mount_flags |= MS_STRICTATIME;
        } else if (tok == "nostrictatime") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_STRICTATIME);
#ifdef MS_LAZYTIME
        } else if (tok == "lazytime") {
            res.mount_flags |= MS_LAZYTIME;
        } else if (tok == "nolazytime") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_LAZYTIME);
#endif
#ifdef MS_MANDLOCK
        } else if (tok == "mand") {
            res.mount_flags |= MS_MANDLOCK;
        } else if (tok == "nomand") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_MANDLOCK);
#endif
#ifdef MS_I_VERSION
        } else if (tok == "iversion") {
            res.mount_flags |= MS_I_VERSION;
        } else if (tok == "noiversion") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_I_VERSION);
#endif
#ifdef MS_NOSYMFOLLOW
        } else if (tok == "nosymfollow") {
            res.mount_flags |= MS_NOSYMFOLLOW;
        } else if (tok == "symfollow") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_NOSYMFOLLOW);
#else
        } else if (tok == "symfollow") {
            // Default behavior when MS_NOSYMFOLLOW is unavailable.
#endif
        } else if (tok == "silent") {
            res.mount_flags |= MS_SILENT;
        } else if (tok == "loud") {
            res.mount_flags &= ~static_cast<unsigned long>(MS_SILENT);
        } else if (tok.rfind("vol=", 0) == 0) {
            if (!parse_uint(tok.substr(4), res.volume_index)) {
                err = "invalid vol= option: " + tok;
                return false;
            }
            res.kernel_opts.push_back("vol=" + std::to_string(res.volume_index));
        } else if (tok.rfind("tier2=", 0) == 0) {
            res.tier2_path = tok.substr(6);
            res.kernel_opts.push_back(tok);
        } else if (tok.rfind("passphrase_fd=", 0) == 0) {
            unsigned int fd_val = 0;
            if (!parse_uint(tok.substr(14), fd_val) ||
                fd_val > static_cast<unsigned int>(std::numeric_limits<int>::max())) {
                err = "invalid passphrase_fd= option: " + tok;
                return false;
            }
            res.passphrase_fd = static_cast<int>(fd_val);
        } else if (tok == "readwrite") {
            res.opt_readwrite = true;
            res.kernel_opts.push_back(tok);
        } else if (tok.rfind("snap=", 0) == 0) {
            res.opt_snap = true;
            res.kernel_opts.push_back(tok);
        } else {
            // Forward APFS-specific options (cknodes, uid=, gid=, etc.)
            res.kernel_opts.push_back(tok);
        }

        if (comma == std::string::npos) break;
        start = comma + 1;
    }

    return true;
}

std::string join_kernel_opts(const std::vector<std::string> &opts, bool strip_readwrite) {
    std::string out;
    for (const auto &tok : opts) {
        if (strip_readwrite && tok == "readwrite")
            continue;
        if (!out.empty()) out += ",";
        out += tok;
    }
    return out;
}

bool key_already_in_keyring(const char *key_desc) {
    if (keyctl_search(KEY_SPEC_THREAD_KEYRING, "user", key_desc, 0) >= 0)
        return true;
    if (keyctl_search(KEY_SPEC_PROCESS_KEYRING, "user", key_desc, 0) >= 0)
        return true;
    if (keyctl_search(KEY_SPEC_SESSION_KEYRING, "user", key_desc, 0) >= 0)
        return true;
    return false;
}

void cleanup_injected_key(key_serial_t serial) {
    if (serial < 0)
        return;
    // Revoke before unlinking so the caller still holds possession permission.
    keyctl_revoke(serial);
    keyctl_unlink(serial, KEY_SPEC_PROCESS_KEYRING);
}

} // namespace

int main(int argc, char **argv) {
    // Prevent core dumps and ptrace/procfs inspection while handling secrets.
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    struct rlimit core_lim {0, 0};
    setrlimit(RLIMIT_CORE, &core_lim);

    if (argc < 3) {
        fprintf(stderr, "Usage: mount.apfs <device> <mountpoint> [-r|-w] [-v] [-f] [-o opts]\n");
        return EXIT_FAILURE;
    }

    ParsedMountOpts opts;
    std::vector<std::string> positional;
    bool end_of_opts = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (end_of_opts || arg[0] != '-' || arg[1] == '\0') {
            positional.emplace_back(arg);
            continue;
        }
        if (strcmp(arg, "--") == 0) {
            end_of_opts = true;
            continue;
        }
        if (arg[1] == '-') {
            if (strcmp(arg, "--read-only") == 0) {
                opts.mount_flags |= MS_RDONLY;
                opts.explicit_ro = true;
                opts.explicit_rw = false;
            } else if (strcmp(arg, "--rw") == 0 || strcmp(arg, "--read-write") == 0) {
                opts.mount_flags &= ~static_cast<unsigned long>(MS_RDONLY);
                opts.explicit_rw = true;
                opts.explicit_ro = false;
            } else if (strcmp(arg, "--fake") == 0) {
                opts.fake_mount = true;
            } else if (strcmp(arg, "--verbose") == 0) {
                opts.verbose = true;
            } else if (strcmp(arg, "--no-mtab") == 0 || strcmp(arg, "--sloppy") == 0) {
                continue;
            } else if (strcmp(arg, "--options") == 0 || strncmp(arg, "--options=", 10) == 0) {
                const char *val = (arg[9] == '=') ? (arg + 10) : ((i + 1 < argc) ? argv[++i] : nullptr);
                if (!val) {
                    fprintf(stderr, "mount.apfs: option --options requires an argument\n");
                    return EXIT_FAILURE;
                }
                std::string parse_err;
                if (!parse_mount_options(val, opts, parse_err)) {
                    fprintf(stderr, "mount.apfs: %s\n", parse_err.c_str());
                    return EXIT_FAILURE;
                }
            } else if (strcmp(arg, "--types") == 0 || strcmp(arg, "--namespace") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "mount.apfs: option %s requires an argument\n", arg);
                    return EXIT_FAILURE;
                }
                ++i;
            } else if (strncmp(arg, "--types=", 8) == 0 || strncmp(arg, "--namespace=", 12) == 0) {
                continue;
            } else {
                fprintf(stderr, "mount.apfs: unknown option '%s'\n", arg);
                return EXIT_FAILURE;
            }
            continue;
        }
        // Short flags (including bundled flags such as -rv, -rf, -rvo opts)
        for (const char *p = arg + 1; *p != '\0'; ++p) {
            switch (*p) {
            case 'r':
                opts.mount_flags |= MS_RDONLY;
                opts.explicit_ro = true;
                opts.explicit_rw = false;
                break;
            case 'w':
                opts.mount_flags &= ~static_cast<unsigned long>(MS_RDONLY);
                opts.explicit_rw = true;
                opts.explicit_ro = false;
                break;
            case 'f':
                opts.fake_mount = true;
                break;
            case 'v':
                opts.verbose = true;
                break;
            case 's':
            case 'n':
                break;
            case 'o': {
                const char *val = (p[1] != '\0') ? (p + 1) : ((i + 1 < argc) ? argv[++i] : nullptr);
                if (!val) {
                    fprintf(stderr, "mount.apfs: option -o requires an argument\n");
                    return EXIT_FAILURE;
                }
                std::string parse_err;
                if (!parse_mount_options(val, opts, parse_err)) {
                    fprintf(stderr, "mount.apfs: %s\n", parse_err.c_str());
                    return EXIT_FAILURE;
                }
                p = "\0";
                break;
            }
            case 't':
            case 'N':
                if (p[1] == '\0') {
                    if (i + 1 >= argc) {
                        fprintf(stderr, "mount.apfs: option -%c requires an argument\n", *p);
                        return EXIT_FAILURE;
                    }
                    ++i;
                }
                p = "\0";
                break;
            default:
                fprintf(stderr, "mount.apfs: unknown option '-%c'\n", *p);
                return EXIT_FAILURE;
            }
            if (*p == '\0')
                break;
        }
    }

    if (positional.size() != 2) {
        fprintf(stderr, "mount.apfs: expected <device> and <mountpoint>\n");
        return EXIT_FAILURE;
    }

    const std::string &dev_path = positional[0];
    const std::string &mount_point = positional[1];

    bool strip_readwrite = false;
    key_serial_t injected_key = -1;

    // On remount, skip container/keybag inspection and delegate directly to mount(2).
    if ((opts.mount_flags & MS_REMOUNT) == 0) {
        apfs::VolumeInfo info;
        std::string err;
        if (!apfs::inspect_volume(dev_path, opts.tier2_path, opts.volume_index, info, err)) {
            fprintf(stderr, "mount.apfs: %s\n", err.c_str());
            return EXIT_FAILURE;
        }

        if (info.er_state_oid != 0) {
            fprintf(stderr,
                    "mount.apfs: volume %u has unfinished encryption rolling; "
                    "complete encryption/decryption on macOS before mounting\n",
                    opts.volume_index);
            return EXIT_FAILURE;
        }
        if ((info.incompat_features & apfs::kIncompatPfk) != 0) {
            fprintf(stderr, "mount.apfs: per-file key (PFK) volumes are not supported\n");
            return EXIT_FAILURE;
        }

        const std::string uuid_str = apfs::format_uuid_lower(info.volume_uuid);
        if (opts.verbose) {
            const std::string safe_vol = sanitize_terminal_string(info.volume_name);
            fprintf(stderr, "mount.apfs: volume %u '%s' uuid=%s encrypted=%s\n",
                    opts.volume_index, safe_vol.c_str(), uuid_str.c_str(),
                    info.requires_passphrase ? "yes" : "no");
        }

        const long host_page_size = sysconf(_SC_PAGESIZE);
        const bool safe_4k_io =
            host_page_size == 4096 &&
            (info.block_size == 0 || info.block_size == 4096);
        const bool container_has_enc_keybag =
            (info.keylocker_start != 0 && info.keylocker_count != 0 && !info.container_keybag_unencrypted);
        const bool vol_or_container_encrypted =
            info.requires_passphrase || ((info.fs_flags & apfs::kFsUnencrypted) == 0) || container_has_enc_keybag;
        const bool enc_rw_capable =
            info.requires_passphrase &&
            info.keybag_error.empty() &&
            ((info.fs_flags & apfs::kFsOneKey) != 0) &&
            ((info.fs_flags & apfs::kFsPfk) == 0) &&
            ((info.incompat_features & (apfs::kIncompatSealedVolume | apfs::kIncompatDatalessSnaps)) == 0) &&
            safe_4k_io;

        if (vol_or_container_encrypted) {
            if (enc_rw_capable && opts.opt_readwrite && !opts.opt_snap &&
                (opts.mount_flags & MS_RDONLY) == 0) {
                fprintf(stderr,
                        "mount.apfs: warning: experimental read-write enabled on encrypted APFS volume; "
                        "back up your data!\n");
            } else {
                if ((opts.mount_flags & MS_RDONLY) == 0) {
                    if (opts.explicit_rw || opts.opt_readwrite) {
                        if (!safe_4k_io && opts.opt_readwrite) {
                            fprintf(stderr,
                                    "mount.apfs: warning: encrypted writes are disabled on %ld-byte page-size kernels "
                                    "(container block size %u); forcing -o ro\n",
                                    host_page_size, info.block_size);
                        } else if (enc_rw_capable && !opts.opt_readwrite) {
                            fprintf(stderr,
                                    "mount.apfs: warning: encrypted APFS volumes are read-only by default "
                                    "(pass -o readwrite for experimental writes); forcing -o ro\n");
                        } else {
                            fprintf(stderr,
                                    "mount.apfs: warning: encrypted APFS volumes/containers are read-only; forcing -o ro\n");
                        }
                    }
                    opts.mount_flags |= MS_RDONLY;
                }
                strip_readwrite = true;
            }
        } else {
            const bool unsafe_page_size =
                host_page_size > 0 &&
                (host_page_size != 4096 ||
                 (info.block_size != 0 && static_cast<uint64_t>(host_page_size) != info.block_size));
            if (unsafe_page_size) {
                if ((opts.mount_flags & MS_RDONLY) == 0) {
                    if (opts.explicit_rw) {
                        fprintf(stderr,
                                "mount.apfs: warning: writes are disabled on %ld-byte page-size kernels "
                                "(container block size %u); forcing -o ro\n",
                                host_page_size, info.block_size);
                    }
                    opts.mount_flags |= MS_RDONLY;
                }
                strip_readwrite = true;
            }
        }

        if (info.requires_passphrase) {
            char key_desc[64];
            std::snprintf(key_desc, sizeof(key_desc), "apfs:vek:%s", uuid_str.c_str());

            if (!key_already_in_keyring(key_desc)) {
                if (!info.keybag_error.empty()) {
                    fprintf(stderr, "mount.apfs: %s\n", info.keybag_error.c_str());
                    return EXIT_FAILURE;
                }

                char passphrase[512]{};
                if (mlock(passphrase, sizeof(passphrase)) != 0 && opts.verbose) {
                    fprintf(stderr, "mount.apfs: note: mlock() failed (%s)\n", strerror(errno));
                }

                int prompt_sig = 0;
                PassReadStatus read_status = PassReadStatus::Empty;
                if (opts.passphrase_fd >= 0) {
                    read_status = read_line_raw_fd(opts.passphrase_fd, passphrase, sizeof(passphrase), false);
                } else {
                    read_status = prompt_passphrase(dev_path, info, uuid_str, passphrase, sizeof(passphrase), prompt_sig);
                }

                if (read_status != PassReadStatus::Ok) {
                    secure_zero_unlock(passphrase, sizeof(passphrase));
                    if (read_status == PassReadStatus::Interrupted && prompt_sig > 0) {
                        signal(prompt_sig, SIG_DFL);
                        raise(prompt_sig);
                        return 128 + prompt_sig;
                    }
                    if (read_status == PassReadStatus::TooLong) {
                        fprintf(stderr, "mount.apfs: passphrase exceeds maximum supported length\n");
                    } else if (read_status == PassReadStatus::IoError) {
                        fprintf(stderr, "mount.apfs: failed to read passphrase\n");
                    } else {
                        fprintf(stderr, "mount.apfs: empty passphrase aborted\n");
                    }
                    return EXIT_FAILURE;
                }

                apfs::UnwrapResult unwrap = apfs::unwrap_volume_key(
                    dev_path, opts.tier2_path, info, passphrase, std::strlen(passphrase));
                secure_zero_unlock(passphrase, sizeof(passphrase));

                if (!unwrap.ok) {
                    OPENSSL_cleanse(unwrap.vek.data(), unwrap.vek.size());
                    fprintf(stderr, "mount.apfs: %s\n", unwrap.error.c_str());
                    return EXIT_FAILURE;
                }

                if (!opts.fake_mount) {
                    key_serial_t serial = add_key("user", key_desc,
                                                  unwrap.vek.data(), unwrap.vek.size(),
                                                  KEY_SPEC_PROCESS_KEYRING);
                    OPENSSL_cleanse(unwrap.vek.data(), unwrap.vek.size());
                    if (serial < 0) {
                        fprintf(stderr, "mount.apfs: add_key(%s) failed: %s\n",
                                key_desc, strerror(errno));
                        return EXIT_FAILURE;
                    }
                    injected_key = serial;
                } else {
                    OPENSSL_cleanse(unwrap.vek.data(), unwrap.vek.size());
                }
            } else if (opts.verbose) {
                fprintf(stderr, "mount.apfs: using existing keyring entry '%s'\n", key_desc);
            }
        }
    }

    if (opts.fake_mount) {
        if (opts.verbose)
            fprintf(stderr, "mount.apfs: fake mount (-f) succeeded\n");
        return EXIT_SUCCESS;
    }

    const std::string kopts_str = join_kernel_opts(opts.kernel_opts, strip_readwrite);
    const char *kopts = kopts_str.empty() ? nullptr : kopts_str.c_str();
    int rc = mount(dev_path.c_str(), mount_point.c_str(), "apfs", opts.mount_flags, kopts);
    int mount_errno = errno;
    cleanup_injected_key(injected_key);

    if (rc != 0) {
        fprintf(stderr, "mount.apfs: mount(%s -> %s) failed: %s\n",
                dev_path.c_str(), mount_point.c_str(), strerror(mount_errno));
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
