// SPDX-License-Identifier: GPL-2.0-only
// src/apfs_keybag.h — Self-contained APFS container inspection & keybag VEK unwrapping
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace apfs {

using Uuid = std::array<uint8_t, 16>;

constexpr uint32_t kNxMagic = 0x4253584EU;       // 'NXSB'
constexpr uint32_t kVolMagic = 0x42535041U;      // 'BSPA'
constexpr uint32_t kKeybagObjType = 0x6B657973U; // 'syek'
constexpr uint32_t kVolKeybagObjType = 0x72656373U; // 'recs'

constexpr uint64_t kFsUnencrypted = 0x00000001ULL;
constexpr uint64_t kFsOneKey = 0x00000008ULL;
constexpr uint64_t kFsPfk = 0x00000100ULL;
constexpr uint64_t kIncompatDatalessSnaps = 0x00000002ULL;
constexpr uint64_t kIncompatEncRolled = 0x00000004ULL;
constexpr uint64_t kIncompatSealedVolume = 0x00000020ULL;
constexpr uint64_t kIncompatPfk = 0x00000040ULL;
constexpr uint64_t kNxIncompatFusion = 0x00000100ULL;
constexpr uint64_t kFusionTier2ByteAddr = 0x4000000000000000ULL;

constexpr uint16_t kKbTagVolumeKey = 2;
constexpr uint16_t kKbTagVolumeUnlockRecords = 3;
constexpr uint16_t kKbTagVolumePassphraseHint = 4;

struct VolumeInfo {
    uint32_t block_size = 0;
    uint64_t block_count = 0;
    Uuid container_uuid{};
    Uuid volume_uuid{};
    uint64_t fs_flags = 0;
    uint64_t incompat_features = 0;
    uint64_t er_state_oid = 0;
    uint64_t keylocker_start = 0;
    uint64_t keylocker_count = 0;
    std::string volume_name;
    bool container_keybag_unencrypted = false;
    bool requires_passphrase = false;
    std::string password_hint;
    std::string keybag_error;
};

struct UnwrapResult {
    bool ok = false;
    bool hardware_encrypted = false;
    std::array<uint8_t, 32> vek{};
    std::string error;
};

// Format 16-byte RFC 4122 big-endian UUID in lowercase hex (matches kernel %pUb).
std::string format_uuid_lower(const Uuid &uuid);

// APFS Fletcher-64 checksum computation and verification.
uint64_t compute_fletcher64(const uint8_t *buf, size_t len);
bool verify_fletcher64(const uint8_t *buf, size_t len);

// IEEE 1619 XTS-AES-128 over 512-byte sectors using OpenSSL EVP_aes_128_ecb.
// Supports duplicated keys (key1 == key2) required for APFS keybags on OpenSSL 3.x.
bool xts_aes128_crypt(bool encrypt,
                      const uint8_t key1[16],
                      const uint8_t key2[16],
                      uint8_t *data,
                      size_t len,
                      uint64_t base_tweak);

// RFC 3394 AES Key Wrap / Unwrap (kek_len = 16 or 32; plain_len = 16 or 32).
bool rfc3394_wrap(uint8_t *out_wrapped,
                  const uint8_t *plain,
                  size_t plain_len,
                  const uint8_t *kek,
                  size_t kek_len);

bool rfc3394_unwrap(uint8_t *out_plain,
                    const uint8_t *wrapped,
                    size_t wrapped_len,
                    const uint8_t *kek,
                    size_t kek_len);

// Inspect APFS container & target volume metadata (read-only).
bool inspect_volume(const std::string &dev_path,
                    const std::string &tier2_path,
                    unsigned int volume_index,
                    VolumeInfo &out_info,
                    std::string &out_err);

// Unwrap the 32-byte Volume Encryption Key (VEK) from APFS container/volume keybags.
UnwrapResult unwrap_volume_key(const std::string &dev_path,
                               const std::string &tier2_path,
                               const VolumeInfo &info,
                               const char *passphrase,
                               size_t passphrase_len);

} // namespace apfs
