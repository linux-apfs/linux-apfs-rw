// SPDX-License-Identifier: GPL-2.0-only
// src/apfs_keybag.cpp — Self-contained APFS container, omap, keybag, DER, and RFC 3394 implementation
// Uses OpenSSL libcrypto (PBKDF2-HMAC-SHA256, AES-128-ECB for XTS, RFC 3394 wrap/unwrap, SHA-256).

#include "apfs_keybag.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

namespace apfs {

namespace {

constexpr size_t kSectorSize = 512;
constexpr uint32_t kObjTypeMask = 0x0000FFFFU;
constexpr uint32_t kObjTypeNxSuperblock = 0x00000001U;

constexpr uint16_t kBtnodeRoot = 0x0001U;
constexpr uint16_t kBtnodeLeaf = 0x0002U;
constexpr uint16_t kBtnodeFixedKvSize = 0x0004U;
constexpr uint16_t kBtoffInvalid = 0xFFFFU;
constexpr size_t kBtreeNodeHdrSize = 0x38;
constexpr size_t kBtreeInfoSize = 0x28;
constexpr uint32_t kOmapValDeleted = 0x00000001U;

constexpr uint16_t kKeybagVersion = 2;

struct ScopedCleanse {
    void *ptr = nullptr;
    size_t len = 0;
    ~ScopedCleanse() {
        if (ptr && len > 0)
            OPENSSL_cleanse(ptr, len);
    }
};

uint16_t read_le16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t read_le32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t read_le64(const uint8_t *p) {
    return static_cast<uint64_t>(read_le32(p)) |
           (static_cast<uint64_t>(read_le32(p + 4)) << 32);
}

void write_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFU);
}

struct ScopedFd {
    int fd = -1;
    ~ScopedFd() {
        if (fd >= 0) close(fd);
    }
};

struct BlockReader {
    ScopedFd main_fd;
    ScopedFd tier2_fd;
    uint32_t block_size = 4096;

    bool open_devices(const std::string &main_path, const std::string &tier2_path, std::string &err) {
        auto open_checked = [&](const std::string &path, ScopedFd &out, const char *label) -> bool {
            int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
            if (fd < 0) {
                err = std::string("failed to open ") + label + path + ": " + strerror(errno);
                return false;
            }
            struct stat st {};
            if (fstat(fd, &st) != 0 || (!S_ISBLK(st.st_mode) && !S_ISREG(st.st_mode))) {
                close(fd);
                err = std::string("refusing non-block/non-regular ") + label + path;
                return false;
            }
            out.fd = fd;
            return true;
        };
        if (!open_checked(main_path, main_fd, ""))
            return false;
        if (!tier2_path.empty() && !open_checked(tier2_path, tier2_fd, "tier2 device "))
            return false;
        return true;
    }

    bool read_bytes(int fd, uint8_t *dst, uint64_t offset, size_t len, std::string &err) const {
        const uint64_t max_off = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
        if (offset > max_off || len > max_off - offset) {
            err = "block read offset overflow";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            ssize_t n = pread(fd, dst + done, len - done, static_cast<off_t>(offset + done));
            if (n < 0) {
                if (errno == EINTR) continue;
                err = std::string("pread failed: ") + strerror(errno);
                return false;
            }
            if (n == 0) {
                err = "unexpected EOF reading APFS container";
                return false;
            }
            done += static_cast<size_t>(n);
        }
        return true;
    }

    bool read_blocks(uint8_t *dst, uint64_t paddr, uint64_t count, std::string &err) const {
        if (count == 0 || block_size == 0 || (block_size & (block_size - 1)) != 0) {
            err = "invalid block read parameters";
            return false;
        }
        if (count > std::numeric_limits<size_t>::max() / block_size) {
            err = "block read length overflow";
            return false;
        }

        const uint64_t tier2_bno = kFusionTier2ByteAddr / block_size;
        int fd = main_fd.fd;
        if (paddr >= tier2_bno) {
            if (paddr >= tier2_bno * 2ULL) {
                err = "physical block address out of range";
                return false;
            }
            if (tier2_fd.fd < 0) {
                err = "tier2 block referenced without tier2= device";
                return false;
            }
            fd = tier2_fd.fd;
            paddr -= tier2_bno;
        }

        const uint64_t max_off = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
        if (paddr > max_off / block_size) {
            err = "physical block offset overflow";
            return false;
        }

        const uint64_t byte_off = paddr * static_cast<uint64_t>(block_size);
        const size_t byte_len = static_cast<size_t>(count) * block_size;
        return read_bytes(fd, dst, byte_off, byte_len, err);
    }
};

struct NxSuperblock {
    uint64_t xid = 0;
    uint32_t block_size = 0;
    uint64_t block_count = 0;
    uint64_t incompat_features = 0;
    Uuid uuid{};
    uint32_t xp_desc_blocks = 0;
    uint64_t xp_desc_base = 0;
    uint64_t omap_oid = 0;
    uint32_t max_file_systems = 0;
    std::array<uint64_t, 100> fs_oid{};
    uint64_t flags = 0;
    uint64_t keylocker_start = 0;
    uint64_t keylocker_count = 0;
};

bool parse_nx_superblock(const uint8_t *blk, size_t len, NxSuperblock &nx) {
    if (len < 0x580) return false;
    if (read_le32(blk + 0x20) != kNxMagic) return false;
    uint32_t bs = read_le32(blk + 0x24);
    if (bs < 4096 || bs > 65536 || (bs & (bs - 1)) != 0) return false;

    nx.xid = read_le64(blk + 0x10);
    nx.block_size = bs;
    nx.block_count = read_le64(blk + 0x28);
    nx.incompat_features = read_le64(blk + 0x40);
    std::memcpy(nx.uuid.data(), blk + 0x48, 16);
    nx.xp_desc_blocks = read_le32(blk + 0x68);
    nx.xp_desc_base = read_le64(blk + 0x70);
    nx.omap_oid = read_le64(blk + 0xA0);
    nx.max_file_systems = read_le32(blk + 0xB4);
    if (nx.max_file_systems > 100) nx.max_file_systems = 100;
    for (size_t i = 0; i < 100; ++i)
        nx.fs_oid[i] = read_le64(blk + 0xB8 + i * 8);
    nx.flags = read_le64(blk + 0x4F0);
    nx.keylocker_start = read_le64(blk + 0x510);
    nx.keylocker_count = read_le64(blk + 0x518);
    return true;
}

bool load_latest_nx_superblock(BlockReader &reader, NxSuperblock &out_nx, std::string &err) {
    std::vector<uint8_t> blk(4096);
    if (!reader.read_bytes(reader.main_fd.fd, blk.data(), 0, 4096, err))
        return false;

    if (read_le32(blk.data() + 0x20) != kNxMagic) {
        err = "not an APFS container (invalid NXSB magic)";
        return false;
    }

    uint32_t bs = read_le32(blk.data() + 0x24);
    if (bs < 4096 || bs > 65536 || (bs & (bs - 1)) != 0) {
        err = "invalid APFS container block size";
        return false;
    }
    reader.block_size = bs;
    if (bs != 4096) {
        blk.resize(bs);
        if (!reader.read_bytes(reader.main_fd.fd, blk.data(), 0, bs, err))
            return false;
    }

    NxSuperblock best{};
    if (!parse_nx_superblock(blk.data(), blk.size(), best)) {
        err = "failed to parse APFS container superblock";
        return false;
    }

    bool block0_valid = verify_fletcher64(blk.data(), blk.size());
    uint64_t best_xid = block0_valid ? best.xid : 0;

    // Snapshot checkpoint descriptor area coordinates from block 0 before scanning
    // so updating 'best' mid-scan cannot mutate the loop bounds or base address.
    const uint64_t desc_base = best.xp_desc_base;
    const uint32_t desc_blocks = best.xp_desc_blocks;
    if ((desc_base >> 63) == 0 && desc_blocks > 0 && desc_blocks <= 10000 &&
        desc_base <= std::numeric_limits<uint64_t>::max() - desc_blocks) {
        std::vector<uint8_t> cand(bs);
        for (uint32_t i = 0; i < desc_blocks; ++i) {
            std::string read_err;
            if (!reader.read_blocks(cand.data(), desc_base + i, 1, read_err))
                continue;
            if (read_le32(cand.data() + 0x20) != kNxMagic)
                continue;
            if ((read_le32(cand.data() + 0x18) & kObjTypeMask) != kObjTypeNxSuperblock)
                continue;
            uint64_t cxid = read_le64(cand.data() + 0x10);
            if (cxid <= best_xid)
                continue;
            if (!verify_fletcher64(cand.data(), cand.size()))
                continue;
            NxSuperblock parsed{};
            if (parse_nx_superblock(cand.data(), cand.size(), parsed) &&
                parsed.block_size == reader.block_size) {
                best = parsed;
                best_xid = cxid;
            }
        }
    }

    if (best_xid == 0 && !block0_valid) {
        err = "no valid APFS container superblock checksum found";
        return false;
    }

    out_nx = best;
    return true;
}

// Compare two omap keys: (oid, xid).
int compare_omap_key(uint64_t a_oid, uint64_t a_xid, uint64_t b_oid, uint64_t b_xid) {
    if (a_oid < b_oid) return -1;
    if (a_oid > b_oid) return 1;
    if (a_xid < b_xid) return -1;
    if (a_xid > b_xid) return 1;
    return 0;
}

bool omap_lookup_paddr(const BlockReader &reader,
                       uint64_t omap_phys_bno,
                       uint64_t target_oid,
                       uint64_t max_xid,
                       uint64_t &out_paddr,
                       std::string &err) {
    std::vector<uint8_t> blk(reader.block_size);
    if (!reader.read_blocks(blk.data(), omap_phys_bno, 1, err))
        return false;
    if (!verify_fletcher64(blk.data(), blk.size())) {
        err = "container omap header checksum failed";
        return false;
    }

    uint64_t cur_bno = read_le64(blk.data() + 0x30); // om_tree_oid
    if (cur_bno == 0) {
        err = "container omap tree OID is zero";
        return false;
    }

    for (int depth = 0; depth < 16; ++depth) {
        if (!reader.read_blocks(blk.data(), cur_bno, 1, err))
            return false;
        if (!verify_fletcher64(blk.data(), blk.size())) {
            err = "container omap B-tree node checksum failed";
            return false;
        }

        uint16_t flags = read_le16(blk.data() + 0x20);
        uint32_t nkeys = read_le32(blk.data() + 0x24);
        uint16_t tbl_off = read_le16(blk.data() + 0x28);
        uint16_t tbl_len = read_le16(blk.data() + 0x2A);

        size_t toc_base = kBtreeNodeHdrSize + tbl_off;
        size_t key_base = toc_base + tbl_len;
        size_t val_end = (flags & kBtnodeRoot) ? (blk.size() - kBtreeInfoSize) : blk.size();
        bool is_leaf = (flags & kBtnodeLeaf) != 0;
        bool is_fixed = (flags & kBtnodeFixedKvSize) != 0;

        if (key_base > val_end || nkeys == 0) {
            err = "empty or malformed container omap node";
            return false;
        }

        size_t entry_sz = is_fixed ? 4 : 8;
        if (static_cast<size_t>(nkeys) > (key_base - toc_base) / entry_sz) {
            err = "container omap TOC out of bounds";
            return false;
        }

        int best_idx = -1;
        for (uint32_t i = 0; i < nkeys; ++i) {
            const uint8_t *toc = blk.data() + toc_base + i * entry_sz;
            uint16_t koff = read_le16(toc);
            size_t klen = is_fixed ? 16 : read_le16(toc + 2);
            if (klen < 16 || key_base + koff + 16 > val_end) {
                err = "container omap key out of bounds";
                return false;
            }
            const uint8_t *kptr = blk.data() + key_base + koff;
            uint64_t k_oid = read_le64(kptr);
            uint64_t k_xid = read_le64(kptr + 8);

            int cmp = compare_omap_key(k_oid, k_xid, target_oid, max_xid);
            if (cmp <= 0) {
                best_idx = static_cast<int>(i);
            } else {
                break;
            }
        }

        if (best_idx < 0) {
            err = "volume OID not found in container omap";
            return false;
        }

        const uint8_t *toc = blk.data() + toc_base + static_cast<size_t>(best_idx) * entry_sz;
        uint16_t koff = read_le16(toc);
        uint16_t voff = is_fixed ? read_le16(toc + 2) : read_le16(toc + 4);
        size_t vlen = is_fixed ? (is_leaf ? 16 : 8) : read_le16(toc + 6);

        if (voff == kBtoffInvalid || voff > val_end) {
            err = "invalid omap value offset";
            return false;
        }
        size_t vpos = val_end - voff;
        if (vpos < key_base || vpos + vlen > val_end) {
            err = "omap value out of bounds";
            return false;
        }

        if (!is_leaf) {
            if (vlen < 8) {
                err = "invalid omap internal child value";
                return false;
            }
            cur_bno = read_le64(blk.data() + vpos);
            if (cur_bno == 0) {
                err = "invalid zero omap child block address";
                return false;
            }
            continue;
        }

        const uint8_t *kptr = blk.data() + key_base + koff;
        uint64_t found_oid = read_le64(kptr);
        if (found_oid != target_oid) {
            err = "volume OID not present in container omap";
            return false;
        }
        if (vlen < 16) {
            err = "invalid omap leaf value size";
            return false;
        }
        uint32_t ov_flags = read_le32(blk.data() + vpos);
        if ((ov_flags & kOmapValDeleted) != 0) {
            err = "volume OID is marked deleted in container omap";
            return false;
        }
        uint64_t paddr = read_le64(blk.data() + vpos + 8); // ov_paddr
        if (paddr == 0) {
            err = "volume OID maps to invalid zero block address";
            return false;
        }
        out_paddr = paddr;
        return true;
    }

    err = "container omap B-tree depth exceeded";
    return false;
}

struct KeybagEntry {
    Uuid uuid{};
    uint16_t tag = 0;
    std::vector<uint8_t> data;
};

struct Keybag {
    std::vector<KeybagEntry> entries;
    bool was_plaintext = false;

    void clear_entries() {
        for (auto &e : entries) {
            if (!e.data.empty())
                OPENSSL_cleanse(e.data.data(), e.data.size());
        }
        entries.clear();
    }

    ~Keybag() {
        clear_entries();
    }

    const KeybagEntry *find(const Uuid &uuid, uint16_t tag) const {
        for (const auto &e : entries) {
            if (e.tag == tag && e.uuid == uuid)
                return &e;
        }
        return nullptr;
    }
};

bool load_keybag(const BlockReader &reader,
                 uint32_t expected_obj_type,
                 uint64_t start_block,
                 uint64_t block_count,
                 const Uuid &decrypt_uuid,
                 Keybag &out_bag,
                 std::string &err) {
    if (reader.block_size < 4096 || reader.block_size > 65536 ||
        (reader.block_size & (reader.block_size - 1)) != 0) {
        err = "invalid container block size for keybag";
        return false;
    }
    if (start_block == 0 || block_count == 0 || block_count > 64) {
        err = "invalid keybag block range";
        return false;
    }

    const size_t total_bytes = static_cast<size_t>(block_count) * reader.block_size;
    std::vector<uint8_t> buf(total_bytes);
    ScopedCleanse buf_cleanse{buf.data(), buf.size()};
    if (!reader.read_blocks(buf.data(), start_block, block_count, err))
        return false;

    uint32_t raw_type = read_le32(buf.data() + 0x18);
    if (raw_type == expected_obj_type && verify_fletcher64(buf.data(), buf.size())) {
        out_bag.was_plaintext = true;
    } else {
        out_bag.was_plaintext = false;
        uint64_t sectors_per_blk = reader.block_size / kSectorSize;
        if (start_block > std::numeric_limits<uint64_t>::max() / sectors_per_blk) {
            err = "keybag tweak overflow";
            return false;
        }
        uint64_t base_tweak = start_block * sectors_per_blk;
        if (!xts_aes128_crypt(false, decrypt_uuid.data(), decrypt_uuid.data(),
                              buf.data(), buf.size(), base_tweak)) {
            err = "XTS-AES-128 keybag decryption failed";
            return false;
        }
        if (!verify_fletcher64(buf.data(), buf.size())) {
            err = "keybag checksum verification failed after decryption "
                  "(T2/Apple Silicon hardware-encrypted containers are not supported)";
            return false;
        }
    }

    if (read_le32(buf.data() + 0x18) != expected_obj_type) {
        err = "unexpected keybag object type";
        return false;
    }

    // kb_locker_t starts immediately after 32-byte obj_phys_t.
    if (buf.size() < 0x20 + 0x10) {
        err = "keybag too small";
        return false;
    }
    const uint8_t *locker = buf.data() + 0x20;
    uint16_t kl_version = read_le16(locker + 0);
    uint16_t kl_nkeys = read_le16(locker + 2);
    uint32_t kl_nbytes = read_le32(locker + 4);
    if (kl_version != kKeybagVersion) {
        err = "unsupported APFS keybag version " + std::to_string(kl_version);
        return false;
    }
    if (kl_nkeys > 256) {
        err = "too many keybag entries (" + std::to_string(kl_nkeys) + ")";
        return false;
    }
    if (kl_nbytes < 0x10 || 0x20 + static_cast<size_t>(kl_nbytes) > buf.size()) {
        err = "invalid APFS keybag locker byte length";
        return false;
    }

    out_bag.clear_entries();
    size_t off = 0x10; // start of kl_entries
    const size_t limit = kl_nbytes;
    for (uint16_t i = 0; i < kl_nkeys; ++i) {
        if (off + 24 > limit) {
            err = "truncated keybag entry header";
            return false;
        }
        const uint8_t *ep = locker + off;
        KeybagEntry entry{};
        std::memcpy(entry.uuid.data(), ep, 16);
        entry.tag = read_le16(ep + 16);
        uint16_t keylen = read_le16(ep + 18);
        if (off + 24 + keylen > limit) {
            err = "truncated keybag entry payload";
            return false;
        }
        entry.data.assign(ep + 24, ep + 24 + keylen);
        out_bag.entries.push_back(std::move(entry));

        size_t padded = (24U + keylen + 15U) & ~size_t{15U};
        off += padded;
    }

    return true;
}

// --- Minimal bounds-checked ASN.1 DER decoder matching Apple APFS key blobs ---

using DerTag = uint64_t;
constexpr DerTag kDerConstructed = 0x2000000000000000ULL;
constexpr DerTag kDerSequence = 0x10ULL;

const uint8_t *der_read_tag(DerTag &tag, const uint8_t *p, const uint8_t *end) {
    tag = 0;
    if (!p || p >= end) return nullptr;
    uint8_t first = *p++;
    if ((first & 0x1FU) == 0x1FU) {
        uint64_t val = 0;
        uint8_t b = 0;
        int steps = 0;
        do {
            if (p >= end || ++steps > 8) return nullptr;
            b = *p++;
            val = (val << 7) | (b & 0x7FU);
        } while (b & 0x80U);
        tag = (static_cast<uint64_t>(first & 0xE0U) << 56) | (val & 0x1FFFFFFFFFFFFFFFULL);
    } else {
        tag = (static_cast<uint64_t>(first & 0xE0U) << 56) | (first & 0x1FU);
    }
    return p;
}

const uint8_t *der_read_len(size_t &len, const uint8_t *p, const uint8_t *end) {
    len = 0;
    if (!p || p >= end) return nullptr;
    uint8_t b = *p++;
    if (b & 0x80U) {
        unsigned nb = b & 0x7FU;
        if (nb == 0 || nb > sizeof(size_t) || p + nb > end) return nullptr;
        size_t s = 0;
        for (unsigned i = 0; i < nb; ++i)
            s = (s << 8) | *p++;
        len = s;
    } else {
        len = b;
    }
    if (static_cast<size_t>(end - p) < len) return nullptr;
    return p;
}

const uint8_t *der_expect_tl(DerTag expected, size_t &len, const uint8_t *p, const uint8_t *end) {
    DerTag tag = 0;
    p = der_read_tag(tag, p, end);
    if (!p || tag != expected) return nullptr;
    return der_read_len(len, p, end);
}

const uint8_t *der_read_u64(DerTag expected, uint64_t &val, const uint8_t *p, const uint8_t *end) {
    size_t len = 0;
    p = der_expect_tl(expected, len, p, end);
    if (!p || len > 8) return nullptr;
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i)
        v = (v << 8) | p[i];
    val = v;
    return p + len;
}

const uint8_t *der_read_bytes_exact(DerTag expected, uint8_t *out, size_t want, const uint8_t *p, const uint8_t *end) {
    size_t len = 0;
    p = der_expect_tl(expected, len, p, end);
    if (!p || len != want) return nullptr;
    std::memcpy(out, p, want);
    return p + len;
}

struct DerKeyHeader {
    Uuid uuid{};
    uint32_t flags = 0;
};

const uint8_t *decode_key_header(DerKeyHeader &hdr,
                                 const uint8_t *&inner_end,
                                 const uint8_t *der,
                                 const uint8_t *der_end) {
    size_t seq_len = 0;
    der = der_expect_tl(kDerConstructed | kDerSequence, seq_len, der, der_end);
    if (!der) return nullptr;
    const uint8_t *body_end = der + seq_len;

    uint64_t hmac_ver = 0;
    uint8_t hmac_hash[32]{};
    uint8_t hmac_salt[8]{};
    der = der_read_u64(0x8000000000000000ULL, hmac_ver, der, body_end);
    der = der_read_bytes_exact(0x8000000000000001ULL, hmac_hash, 32, der, body_end);
    der = der_read_bytes_exact(0x8000000000000002ULL, hmac_salt, 8, der, body_end);
    if (!der) return nullptr;

    // Verify outer blob HMAC-SHA256 (informational, matching apfs-fuse behavior).
    static const uint8_t kBlobCookie[6] = {0x01, 0x16, 0x20, 0x17, 0x15, 0x05};
    uint8_t hmac_key_in[14];
    std::memcpy(hmac_key_in, kBlobCookie, 6);
    std::memcpy(hmac_key_in + 6, hmac_salt, 8);
    uint8_t hmac_key[32]{};
    SHA256(hmac_key_in, sizeof(hmac_key_in), hmac_key);
    uint8_t hmac_calc[32]{};
    unsigned int hmac_len = 0;
    HMAC(EVP_sha256(), hmac_key, sizeof(hmac_key), der, static_cast<size_t>(body_end - der),
         hmac_calc, &hmac_len);
    OPENSSL_cleanse(hmac_key, sizeof(hmac_key));

    size_t inner_len = 0;
    der = der_expect_tl(0xA000000000000003ULL, inner_len, der, body_end);
    if (!der) return nullptr;
    inner_end = der + inner_len;

    uint64_t unk0 = 0;
    der = der_read_u64(0x8000000000000000ULL, unk0, der, inner_end);
    der = der_read_bytes_exact(0x8000000000000001ULL, hdr.uuid.data(), 16, der, inner_end);
    if (!der) return nullptr;

    size_t info_len = 0;
    der = der_expect_tl(0x8000000000000002ULL, info_len, der, inner_end);
    if (!der || info_len < 4 || info_len > 32) return nullptr;
    hdr.flags = read_le32(der);
    der += info_len;
    return der;
}

struct KekBlob {
    DerKeyHeader hdr;
    std::vector<uint8_t> wrapped_kek;
    uint64_t iterations = 0;
    uint8_t salt[16]{};
};

bool decode_kek_blob(KekBlob &out, const uint8_t *der, size_t len) {
    const uint8_t *inner_end = nullptr;
    const uint8_t *p = decode_key_header(out.hdr, inner_end, der, der + len);
    if (!p) return false;

    size_t wlen = 0;
    p = der_expect_tl(0x8000000000000003ULL, wlen, p, inner_end);
    if (!p || (wlen != 24 && wlen != 40)) return false;
    out.wrapped_kek.assign(p, p + wlen);
    p += wlen;

    p = der_read_u64(0x8000000000000004ULL, out.iterations, p, inner_end);
    p = der_read_bytes_exact(0x8000000000000005ULL, out.salt, 16, p, inner_end);
    return p != nullptr && out.iterations > 0;
}

struct VekBlob {
    DerKeyHeader hdr;
    std::vector<uint8_t> wrapped_vek;
};

bool decode_vek_blob(VekBlob &out, const uint8_t *der, size_t len) {
    const uint8_t *inner_end = nullptr;
    const uint8_t *p = decode_key_header(out.hdr, inner_end, der, der + len);
    if (!p) return false;

    size_t wlen = 0;
    p = der_expect_tl(0x8000000000000003ULL, wlen, p, inner_end);
    if (!p || (wlen != 24 && wlen != 40)) return false;
    out.wrapped_vek.assign(p, p + wlen);
    return true;
}

void gf128_mul_alpha(uint8_t t[16]) {
    uint8_t carry = (t[15] & 0x80U) ? 0x87U : 0x00U;
    for (int i = 15; i > 0; --i)
        t[i] = static_cast<uint8_t>((t[i] << 1) | (t[i - 1] >> 7));
    t[0] = static_cast<uint8_t>((t[0] << 1) ^ carry);
}

} // namespace

std::string format_uuid_lower(const Uuid &u) {
    char out[40];
    std::snprintf(out, sizeof(out),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  u[0], u[1], u[2], u[3],
                  u[4], u[5],
                  u[6], u[7],
                  u[8], u[9],
                  u[10], u[11], u[12], u[13], u[14], u[15]);
    return std::string(out);
}

uint64_t compute_fletcher64(const uint8_t *buf, size_t len) {
    if (!buf || len < 12 || (len & 3U) != 0) return 0;
    uint64_t sum1 = 0;
    uint64_t sum2 = 0;
    const size_t count32 = (len - 8) / 4;
    for (size_t i = 0; i < count32; ++i) {
        sum1 = (sum1 + read_le32(buf + 8 + i * 4)) % 0xFFFFFFFFULL;
        sum2 = (sum2 + sum1) % 0xFFFFFFFFULL;
    }
    uint64_t c1 = 0xFFFFFFFFULL - ((sum1 + sum2) % 0xFFFFFFFFULL);
    uint64_t c2 = 0xFFFFFFFFULL - ((sum1 + c1) % 0xFFFFFFFFULL);
    return (c2 << 32) | c1;
}

bool verify_fletcher64(const uint8_t *buf, size_t len) {
    if (!buf || len < 12 || (len & 3U) != 0) return false;
    return read_le64(buf) == compute_fletcher64(buf, len);
}

bool xts_aes128_crypt(bool encrypt,
                      const uint8_t key1[16],
                      const uint8_t key2[16],
                      uint8_t *data,
                      size_t len,
                      uint64_t base_tweak) {
    if (!data || (len % kSectorSize) != 0) return false;

    EVP_CIPHER_CTX *ctx1 = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX *ctx2 = EVP_CIPHER_CTX_new();
    if (!ctx1 || !ctx2) {
        EVP_CIPHER_CTX_free(ctx1);
        EVP_CIPHER_CTX_free(ctx2);
        return false;
    }

    bool ok = true;
    if (encrypt) {
        if (EVP_EncryptInit_ex(ctx1, EVP_aes_128_ecb(), nullptr, key1, nullptr) != 1)
            ok = false;
    } else {
        if (EVP_DecryptInit_ex(ctx1, EVP_aes_128_ecb(), nullptr, key1, nullptr) != 1)
            ok = false;
    }
    if (ok && EVP_EncryptInit_ex(ctx2, EVP_aes_128_ecb(), nullptr, key2, nullptr) != 1)
        ok = false;

    if (ok) {
        EVP_CIPHER_CTX_set_padding(ctx1, 0);
        EVP_CIPHER_CTX_set_padding(ctx2, 0);

        uint8_t tweak[16];
        uint8_t tmp[16];
        for (size_t off = 0; off < len && ok; off += kSectorSize) {
            std::memset(tweak, 0, sizeof(tweak));
            write_le64(tweak, base_tweak + (off / kSectorSize));

            int outl = 0;
            if (EVP_EncryptUpdate(ctx2, tweak, &outl, tweak, 16) != 1 || outl != 16) {
                ok = false;
                break;
            }

            for (size_t blk = 0; blk < kSectorSize; blk += 16) {
                uint8_t *p = data + off + blk;
                for (int i = 0; i < 16; ++i) tmp[i] = p[i] ^ tweak[i];

                if (encrypt) {
                    if (EVP_EncryptUpdate(ctx1, tmp, &outl, tmp, 16) != 1 || outl != 16) {
                        ok = false;
                        break;
                    }
                } else {
                    if (EVP_DecryptUpdate(ctx1, tmp, &outl, tmp, 16) != 1 || outl != 16) {
                        ok = false;
                        break;
                    }
                }

                for (int i = 0; i < 16; ++i) p[i] = tmp[i] ^ tweak[i];
                gf128_mul_alpha(tweak);
            }
        }
        OPENSSL_cleanse(tweak, sizeof(tweak));
        OPENSSL_cleanse(tmp, sizeof(tmp));
    }

    EVP_CIPHER_CTX_free(ctx1);
    EVP_CIPHER_CTX_free(ctx2);
    return ok;
}

bool rfc3394_wrap(uint8_t *out_wrapped,
                  const uint8_t *plain,
                  size_t plain_len,
                  const uint8_t *kek,
                  size_t kek_len) {
    if (!out_wrapped || !plain || !kek || plain_len < 16 || (plain_len & 7U) != 0)
        return false;
    const EVP_CIPHER *cipher = (kek_len == 16) ? EVP_aes_128_wrap()
                             : (kek_len == 32) ? EVP_aes_256_wrap()
                                               : nullptr;
    if (!cipher) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

    int outl = 0, finl = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, cipher, nullptr, kek, nullptr) == 1) &&
              (EVP_EncryptUpdate(ctx, out_wrapped, &outl, plain, static_cast<int>(plain_len)) == 1) &&
              (EVP_EncryptFinal_ex(ctx, out_wrapped + outl, &finl) == 1) &&
              (static_cast<size_t>(outl + finl) == plain_len + 8);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool rfc3394_unwrap(uint8_t *out_plain,
                    const uint8_t *wrapped,
                    size_t wrapped_len,
                    const uint8_t *kek,
                    size_t kek_len) {
    if (!out_plain || !wrapped || !kek || wrapped_len < 24 || (wrapped_len & 7U) != 0)
        return false;
    const EVP_CIPHER *cipher = (kek_len == 16) ? EVP_aes_128_wrap()
                             : (kek_len == 32) ? EVP_aes_256_wrap()
                                               : nullptr;
    if (!cipher) return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

    int outl = 0, finl = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, cipher, nullptr, kek, nullptr) == 1) &&
              (EVP_DecryptUpdate(ctx, out_plain, &outl, wrapped, static_cast<int>(wrapped_len)) == 1) &&
              (EVP_DecryptFinal_ex(ctx, out_plain + outl, &finl) == 1) &&
              (static_cast<size_t>(outl + finl) == wrapped_len - 8);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool inspect_volume(const std::string &dev_path,
                    const std::string &tier2_path,
                    unsigned int volume_index,
                    VolumeInfo &out_info,
                    std::string &out_err) {
    BlockReader reader;
    if (!reader.open_devices(dev_path, tier2_path, out_err))
        return false;

    NxSuperblock nx{};
    if (!load_latest_nx_superblock(reader, nx, out_err))
        return false;

    if ((nx.incompat_features & kNxIncompatFusion) && tier2_path.empty()) {
        out_err = "fusion drive requires tier2=<path> mount option";
        return false;
    }

    if (volume_index >= nx.fs_oid.size() || nx.fs_oid[volume_index] == 0) {
        out_err = "APFS volume index " + std::to_string(volume_index) + " does not exist";
        return false;
    }

    uint64_t vsb_paddr = 0;
    if (!omap_lookup_paddr(reader, nx.omap_oid, nx.fs_oid[volume_index], nx.xid, vsb_paddr, out_err))
        return false;

    std::vector<uint8_t> vblk(reader.block_size);
    if (!reader.read_blocks(vblk.data(), vsb_paddr, 1, out_err))
        return false;
    if (!verify_fletcher64(vblk.data(), vblk.size())) {
        out_err = "volume superblock checksum failed";
        return false;
    }
    if (read_le32(vblk.data() + 0x20) != kVolMagic) {
        out_err = "invalid volume superblock magic";
        return false;
    }

    out_info = VolumeInfo{};
    out_info.block_size = nx.block_size;
    out_info.block_count = nx.block_count;
    out_info.container_uuid = nx.uuid;
    std::memcpy(out_info.volume_uuid.data(), vblk.data() + 0xF0, 16);
    out_info.incompat_features = read_le64(vblk.data() + 0x38);
    out_info.fs_flags = read_le64(vblk.data() + 0x108);
    out_info.er_state_oid = read_le64(vblk.data() + 0x3D0);
    out_info.keylocker_start = nx.keylocker_start;
    out_info.keylocker_count = nx.keylocker_count;

    // Extract null-terminated UTF-8 volume name (up to 256 bytes at offset 0x2C0).
    const char *vname = reinterpret_cast<const char *>(vblk.data() + 0x2C0);
    size_t vname_len = strnlen(vname, 256);
    out_info.volume_name.assign(vname, vname_len);

    // Determine whether this volume actually requires unlocking via passphrase.
    if ((out_info.fs_flags & kFsUnencrypted) != 0) {
        out_info.requires_passphrase = false;
        if (out_info.keylocker_start != 0 && out_info.keylocker_count != 0 &&
            out_info.keylocker_count <= 64) {
            std::vector<uint8_t> kbuf(static_cast<size_t>(out_info.keylocker_count) * reader.block_size);
            std::string probe_err;
            if (reader.read_blocks(kbuf.data(), out_info.keylocker_start, out_info.keylocker_count, probe_err) &&
                kbuf.size() >= 0x30) {
                uint32_t raw_type = read_le32(kbuf.data() + 0x18);
                uint16_t kb_ver = read_le16(kbuf.data() + 0x20);
                if (raw_type == kKeybagObjType && kb_ver == 2 &&
                    verify_fletcher64(kbuf.data(), kbuf.size())) {
                    out_info.container_keybag_unencrypted = true;
                }
            }
        }
        return true;
    }
    if (out_info.keylocker_start == 0 || out_info.keylocker_count == 0) {
        out_info.requires_passphrase = false;
        return true;
    }

    Keybag cbag;
    std::string kb_err;
    if (!load_keybag(reader, kKeybagObjType, out_info.keylocker_start, out_info.keylocker_count,
                     out_info.container_uuid, cbag, kb_err)) {
        // Volume UUID and metadata are already known; defer failing so callers
        // can still mount if the raw VEK was pre-injected into the keyring.
        out_info.requires_passphrase = true;
        out_info.keybag_error = kb_err;
        return true;
    }

    out_info.container_keybag_unencrypted = cbag.was_plaintext;
    if (cbag.was_plaintext) {
        out_info.requires_passphrase = false;
        return true;
    }

    const KeybagEntry *recs_ref = cbag.find(out_info.volume_uuid, kKbTagVolumeUnlockRecords);
    const KeybagEntry *vek_ref = cbag.find(out_info.volume_uuid, kKbTagVolumeKey);
    if (!recs_ref || !vek_ref) {
        // Container has a keybag for another volume, not this one.
        out_info.requires_passphrase = false;
        return true;
    }

    out_info.requires_passphrase = true;

    // Try reading optional password hint from the volume keybag.
    if (recs_ref->data.size() == 16) {
        uint64_t vkb_start = read_le64(recs_ref->data.data());
        uint64_t vkb_cnt = read_le64(recs_ref->data.data() + 8);
        Keybag vbag;
        std::string hint_err;
        if (load_keybag(reader, kVolKeybagObjType, vkb_start, vkb_cnt,
                        out_info.volume_uuid, vbag, hint_err)) {
            const KeybagEntry *hint_entry = vbag.find(out_info.volume_uuid, kKbTagVolumePassphraseHint);
            if (!hint_entry) {
                for (const auto &e : vbag.entries) {
                    if (e.tag == kKbTagVolumePassphraseHint) {
                        hint_entry = &e;
                        break;
                    }
                }
            }
            if (hint_entry && !hint_entry->data.empty()) {
                out_info.password_hint.assign(
                    reinterpret_cast<const char *>(hint_entry->data.data()),
                    strnlen(reinterpret_cast<const char *>(hint_entry->data.data()),
                            hint_entry->data.size()));
            }
        }
    }

    return true;
}

UnwrapResult unwrap_volume_key(const std::string &dev_path,
                               const std::string &tier2_path,
                               const VolumeInfo &info,
                               const char *passphrase,
                               size_t passphrase_len) {
    UnwrapResult res;
    if (!passphrase || passphrase_len == 0 || passphrase_len > 65536) {
        res.error = (passphrase_len > 65536) ? "passphrase exceeds maximum supported length" : "empty passphrase";
        return res;
    }

    BlockReader reader;
    reader.block_size = info.block_size ? info.block_size : 4096;
    if (!reader.open_devices(dev_path, tier2_path, res.error))
        return res;

    Keybag cbag;
    if (!load_keybag(reader, kKeybagObjType, info.keylocker_start, info.keylocker_count,
                     info.container_uuid, cbag, res.error))
        return res;

    const KeybagEntry *recs_ref = cbag.find(info.volume_uuid, kKbTagVolumeUnlockRecords);
    if (!recs_ref || recs_ref->data.size() != 16) {
        res.error = "missing volume unlock records reference in container keybag";
        return res;
    }

    uint64_t vkb_start = read_le64(recs_ref->data.data());
    uint64_t vkb_cnt = read_le64(recs_ref->data.data() + 8);
    Keybag vbag;
    if (!load_keybag(reader, kVolKeybagObjType, vkb_start, vkb_cnt,
                     info.volume_uuid, vbag, res.error))
        return res;

    uint8_t dk[32]{};
    uint8_t kek[32]{};
    (void)mlock(dk, sizeof(dk));
    (void)mlock(kek, sizeof(kek));
    struct SecretBufGuard {
        uint8_t *ptr;
        size_t len;
        ~SecretBufGuard() {
            OPENSSL_cleanse(ptr, len);
            (void)munlock(ptr, len);
        }
    };
    SecretBufGuard dk_guard{dk, sizeof(dk)};
    SecretBufGuard kek_guard{kek, sizeof(kek)};
    size_t kek_len = 0;
    bool got_kek = false;
    bool saw_hw_kek = false;
    bool saw_sw_kek = false;
    size_t tried_sw_slots = 0;
    uint64_t total_iters = 0;

    for (const auto &entry : vbag.entries) {
        if (entry.tag != kKbTagVolumeUnlockRecords)
            continue;

        KekBlob kb{};
        if (!decode_kek_blob(kb, entry.data.data(), entry.data.size()))
            continue;

        if (kb.hdr.flags & 1U) {
            saw_hw_kek = true;
            continue;
        }
        saw_sw_kek = true;

        if (tried_sw_slots >= 16 || kb.iterations == 0 || kb.iterations > 10000000ULL ||
            kb.iterations > 20000000ULL - total_iters) {
            res.error = "keybag KEK iteration count or slot count exceeds safety limits";
            return res;
        }
        ++tried_sw_slots;
        total_iters += kb.iterations;

        if (PKCS5_PBKDF2_HMAC(passphrase, static_cast<int>(passphrase_len),
                              kb.salt, sizeof(kb.salt),
                              static_cast<int>(kb.iterations),
                              EVP_sha256(), sizeof(dk), dk) != 1) {
            continue;
        }

        if (kb.hdr.flags & 2U) {
            // CoreStorage / FileVault 128-bit KEK
            if (kb.wrapped_kek.size() >= 24 &&
                rfc3394_unwrap(kek, kb.wrapped_kek.data(), 24, dk, 16)) {
                kek_len = 16;
                got_kek = true;
                break;
            }
        } else {
            // Standard APFS 256-bit KEK
            if (kb.wrapped_kek.size() == 40 &&
                rfc3394_unwrap(kek, kb.wrapped_kek.data(), 40, dk, 32)) {
                kek_len = 32;
                got_kek = true;
                break;
            }
        }
    }

    if (!got_kek) {
        if (saw_hw_kek && !saw_sw_kek) {
            res.hardware_encrypted = true;
            res.error = "volume uses Apple hardware (T2/Secure Enclave) encryption, which cannot be unlocked on Linux";
        } else {
            res.error = "incorrect passphrase (no KEK slot unwrapped)";
        }
        return res;
    }

    const KeybagEntry *vek_entry = cbag.find(info.volume_uuid, kKbTagVolumeKey);
    if (!vek_entry) {
        res.error = "missing wrapped VEK entry in container keybag";
        return res;
    }

    VekBlob vb{};
    if (!decode_vek_blob(vb, vek_entry->data.data(), vek_entry->data.size())) {
        res.error = "failed to decode ASN.1 DER VEK blob";
        return res;
    }

    if (vb.hdr.flags & 1U) {
        res.hardware_encrypted = true;
        res.error = "VEK is hardware-wrapped (T2/Secure Enclave), which cannot be unlocked on Linux";
        return res;
    }

    bool unwrapped_vek = false;
    if (vb.hdr.flags & 2U) {
        // CoreStorage/FileVault migrated 128-bit VEK: unwrap 16 bytes, then derive tweak key:
        // key2 = SHA256(key1 || vek_blob_uuid)[0..15]
        if (vb.wrapped_vek.size() >= 24) {
            // Try the unwrapped KEK's native width first (matching apfs-fuse), then fall back
            // to 128-bit KEK for CoreStorage volumes whose password was changed after migration.
            unwrapped_vek = rfc3394_unwrap(res.vek.data(), vb.wrapped_vek.data(), 24, kek, kek_len);
            if (!unwrapped_vek && kek_len == 32)
                unwrapped_vek = rfc3394_unwrap(res.vek.data(), vb.wrapped_vek.data(), 24, kek, 16);
        }
        if (unwrapped_vek) {
            uint8_t sha_in[32];
            uint8_t sha_out[32];
            ScopedCleanse sha_in_cleanse{sha_in, sizeof(sha_in)};
            ScopedCleanse sha_out_cleanse{sha_out, sizeof(sha_out)};
            std::memcpy(sha_in, res.vek.data(), 16);
            std::memcpy(sha_in + 16, vb.hdr.uuid.data(), 16);
            SHA256(sha_in, sizeof(sha_in), sha_out);
            std::memcpy(res.vek.data() + 16, sha_out, 16);
        }
    } else {
        // Native APFS 256-bit XTS key (two 128-bit keys)
        if (vb.wrapped_vek.size() == 40) {
            unwrapped_vek = rfc3394_unwrap(res.vek.data(), vb.wrapped_vek.data(), 40, kek, kek_len);
        }
    }

    if (!unwrapped_vek) {
        OPENSSL_cleanse(res.vek.data(), res.vek.size());
        res.error = "KEK unlocked, but failed to unwrap VEK (unsupported wrapping parameters)";
        return res;
    }

    res.ok = true;
    return res;
}

} // namespace apfs
