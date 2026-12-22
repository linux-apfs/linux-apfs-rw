/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Keyring VEK acquisition & XTS-AES decryption interface for linux-apfs-rw.
 */
#ifndef _APFS_CRYPTO_H
#define _APFS_CRYPTO_H

#include <crypto/skcipher.h>
#include <linux/fs.h>
#include <linux/mm_types.h>
#include <linux/types.h>

#define APFS_CRYPTO_SECTOR_SIZE		512U
#define APFS_CRYPTO_SECTOR_SHIFT	9U
#define APFS_VEK_AES128_LEN		32U
#define APFS_VEK_AES256_LEN		64U

struct apfs_crypto_ctx {
	struct crypto_skcipher *xts_tfm;
	u8 vek[APFS_VEK_AES256_LEN];
	u32 vek_len;
	bool enabled;
};

int apfs_keyring_load_vek(struct super_block *sb,
			  struct apfs_crypto_ctx *ctx,
			  const char vol_uuid[16]);

int apfs_crypto_init(struct super_block *sb,
		     struct apfs_crypto_ctx *ctx,
		     const char vol_uuid[16]);

void apfs_crypto_free(struct apfs_crypto_ctx *ctx);

int apfs_decrypt_buf(struct apfs_crypto_ctx *ctx,
		     void *buf,
		     size_t len,
		     u64 base_tweak);

int apfs_encrypt_buf(struct apfs_crypto_ctx *ctx,
		     void *buf,
		     size_t len,
		     u64 base_tweak);

int apfs_decrypt_page_range(struct apfs_crypto_ctx *ctx,
			    struct page *page,
			    unsigned int page_off,
			    unsigned int len,
			    u64 base_tweak);

#endif /* _APFS_CRYPTO_H */
