// SPDX-License-Identifier: GPL-2.0-only
/*
 * Linux kernel keyring VEK acquisition & XTS-AES block decryption for APFS.
 *
 * Keyring Split architecture:
 *  - Userspace mount.apfs handles container/volume keybag decryption, DER
 *    parsing, PBKDF2-HMAC-SHA256, and RFC 3394 key unwrapping.
 *  - mount.apfs injects the raw 32-byte (or 64-byte) XTS VEK into the calling
 *    process keyring under key description "apfs:vek:<lowercase-rfc4122-uuid>".
 *  - This module fetches the VEK via request_key() at mount time and decrypts
 *    metadata nodes and file data blocks in sleepable read paths using the
 *    kernel's hardware-accelerated "xts(aes)" skcipher.
 */

#include <crypto/skcipher.h>
#include <keys/user-type.h>
#include <linux/crypto.h>
#include <linux/key.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/scatterlist.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "apfs.h"

MODULE_SOFTDEP("pre: xts");

int apfs_keyring_load_vek(struct super_block *sb,
			  struct apfs_crypto_ctx *ctx,
			  const char vol_uuid[16])
{
#ifdef CONFIG_KEYS
	const struct user_key_payload *upayload;
	struct key *key;
	char desc[64];
	int err = 0;

	/*
	 * %pUb formats a 16-byte big-endian RFC 4122 UUID in lowercase hex,
	 * matching userspace mount.apfs ("apfs:vek:xxxxxxxx-xxxx-...").
	 */
	snprintf(desc, sizeof(desc), "apfs:vek:%pUb", vol_uuid);

	key = request_key(&key_type_user, desc, NULL);
	if (IS_ERR(key)) {
		if (PTR_ERR(key) == -ENOKEY)
			apfs_warn(sb, "volume key '%s' not found in keyring (use mount.apfs for encrypted volumes)", desc);
		else
			apfs_err(sb, "request_key('%s') failed: %ld", desc, PTR_ERR(key));
		return PTR_ERR(key);
	}

	down_read(&key->sem);
	upayload = user_key_payload_locked(key);
	if (!upayload) {
		err = -EKEYREVOKED;
		goto out_unlock;
	}

	if (upayload->datalen != APFS_VEK_AES128_LEN &&
	    upayload->datalen != APFS_VEK_AES256_LEN) {
		apfs_err(sb, "invalid VEK length %u (expected 32 or 64 bytes)",
			 upayload->datalen);
		err = -EINVAL;
		goto out_unlock;
	}

	memcpy(ctx->vek, upayload->data, upayload->datalen);
	ctx->vek_len = upayload->datalen;

out_unlock:
	up_read(&key->sem);
	key_put(key);
	return err;
#else
	apfs_err(sb, "kernel built without CONFIG_KEYS; cannot load APFS volume key");
	return -EOPNOTSUPP;
#endif
}

int apfs_crypto_init(struct super_block *sb,
		     struct apfs_crypto_ctx *ctx,
		     const char vol_uuid[16])
{
	int err;

	memset(ctx, 0, sizeof(*ctx));

	if (sb->s_blocksize < APFS_CRYPTO_SECTOR_SIZE ||
	    sb->s_blocksize > PAGE_SIZE) {
		apfs_err(sb, "unsupported blocksize %lu for encryption",
			 sb->s_blocksize);
		return -EOPNOTSUPP;
	}

	err = apfs_keyring_load_vek(sb, ctx, vol_uuid);
	if (err)
		return err;

	ctx->xts_tfm = crypto_alloc_skcipher("xts(aes)", 0, 0);
	if (IS_ERR(ctx->xts_tfm)) {
		err = PTR_ERR(ctx->xts_tfm);
		apfs_err(sb, "crypto_alloc_skcipher(xts(aes)) failed: %d", err);
		ctx->xts_tfm = NULL;
		goto out_wipe;
	}

	err = crypto_skcipher_setkey(ctx->xts_tfm, ctx->vek, ctx->vek_len);
	if (err) {
		apfs_err(sb, "crypto_skcipher_setkey(xts(aes), %u) failed: %d",
			 ctx->vek_len, err);
		goto out_free;
	}

	/* Key schedule is now loaded in xts_tfm; scrub raw VEK copy immediately */
	memzero_explicit(ctx->vek, sizeof(ctx->vek));

	ctx->enabled = true;
	apfs_info(sb, "initialized xts(aes) crypto (%u-bit key)",
		  ctx->vek_len * 4);
	return 0;

out_free:
	crypto_free_skcipher(ctx->xts_tfm);
	ctx->xts_tfm = NULL;
out_wipe:
	memzero_explicit(ctx->vek, sizeof(ctx->vek));
	ctx->vek_len = 0;
	return err;
}

void apfs_crypto_free(struct apfs_crypto_ctx *ctx)
{
	if (!ctx)
		return;

	if (ctx->xts_tfm) {
		crypto_free_skcipher(ctx->xts_tfm);
		ctx->xts_tfm = NULL;
	}
	memzero_explicit(ctx->vek, sizeof(ctx->vek));
	ctx->vek_len = 0;
	ctx->enabled = false;
}

static int apfs_crypt_sector_sg(struct skcipher_request *req,
				struct crypto_wait *wait,
				struct scatterlist *sg,
				u64 tweak,
				bool encrypt)
{
	__le64 iv[2] = { cpu_to_le64(tweak), 0 };

	skcipher_request_set_crypt(req, sg, sg, APFS_CRYPTO_SECTOR_SIZE, iv);
	return crypto_wait_req(encrypt ? crypto_skcipher_encrypt(req)
				       : crypto_skcipher_decrypt(req),
			       wait);
}

static int apfs_crypt_buf(struct apfs_crypto_ctx *ctx,
			  void *buf,
			  size_t len,
			  u64 base_tweak,
			  bool encrypt)
{
	struct skcipher_request *req;
	DECLARE_CRYPTO_WAIT(wait);
	struct scatterlist sg;
	size_t off;
	bool is_vmalloc;
	int err = 0;

	if (WARN_ON_ONCE(!ctx || !ctx->enabled))
		return -ENOKEY;

	if (WARN_ON_ONCE(!ctx->xts_tfm || !buf))
		return -EINVAL;

	if (WARN_ON_ONCE(len & (APFS_CRYPTO_SECTOR_SIZE - 1)))
		return -EINVAL;

	/* Must run only in sleepable process/workqueue context */
	might_sleep();

	req = skcipher_request_alloc(ctx->xts_tfm, GFP_NOFS);
	if (!req)
		return -ENOMEM;

	skcipher_request_set_callback(req,
				      CRYPTO_TFM_REQ_MAY_SLEEP |
				      CRYPTO_TFM_REQ_MAY_BACKLOG,
				      crypto_req_done, &wait);

	is_vmalloc = is_vmalloc_addr(buf);
	for (off = 0; off < len; off += APFS_CRYPTO_SECTOR_SIZE) {
		u8 *ptr = (u8 *)buf + off;

		if (is_vmalloc) {
			unsigned int pg_off = offset_in_page(ptr);

			if (WARN_ON_ONCE(pg_off + APFS_CRYPTO_SECTOR_SIZE > PAGE_SIZE)) {
				err = -EINVAL;
				break;
			}
			sg_init_table(&sg, 1);
			sg_set_page(&sg, vmalloc_to_page(ptr),
				    APFS_CRYPTO_SECTOR_SIZE, pg_off);
		} else {
			sg_init_one(&sg, ptr, APFS_CRYPTO_SECTOR_SIZE);
		}

		err = apfs_crypt_sector_sg(req, &wait, &sg,
					   base_tweak + (off >> APFS_CRYPTO_SECTOR_SHIFT),
					   encrypt);
		if (err)
			break;
	}

	skcipher_request_zero(req);
	skcipher_request_free(req);
	return err;
}

int apfs_decrypt_buf(struct apfs_crypto_ctx *ctx,
		     void *buf,
		     size_t len,
		     u64 base_tweak)
{
	return apfs_crypt_buf(ctx, buf, len, base_tweak, false);
}

int apfs_encrypt_buf(struct apfs_crypto_ctx *ctx,
		     void *buf,
		     size_t len,
		     u64 base_tweak)
{
	return apfs_crypt_buf(ctx, buf, len, base_tweak, true);
}

int apfs_decrypt_page_range(struct apfs_crypto_ctx *ctx,
			    struct page *page,
			    unsigned int page_off,
			    unsigned int len,
			    u64 base_tweak)
{
	struct skcipher_request *req;
	DECLARE_CRYPTO_WAIT(wait);
	struct scatterlist sg;
	unsigned int off;
	int err = 0;

	if (WARN_ON_ONCE(!ctx || !ctx->enabled))
		return -ENOKEY;

	if (WARN_ON_ONCE(!ctx->xts_tfm || !page))
		return -EINVAL;

	if (WARN_ON_ONCE((len & (APFS_CRYPTO_SECTOR_SIZE - 1)) ||
			 len > PAGE_SIZE || page_off > PAGE_SIZE - len))
		return -EINVAL;

	might_sleep();

	req = skcipher_request_alloc(ctx->xts_tfm, GFP_NOFS);
	if (!req)
		return -ENOMEM;

	skcipher_request_set_callback(req,
				      CRYPTO_TFM_REQ_MAY_SLEEP |
				      CRYPTO_TFM_REQ_MAY_BACKLOG,
				      crypto_req_done, &wait);

	for (off = 0; off < len; off += APFS_CRYPTO_SECTOR_SIZE) {
		sg_init_table(&sg, 1);
		sg_set_page(&sg, page, APFS_CRYPTO_SECTOR_SIZE, page_off + off);

		err = apfs_crypt_sector_sg(req, &wait, &sg,
					   base_tweak + (off >> APFS_CRYPTO_SECTOR_SHIFT),
					   false);
		if (err)
			break;
	}

	skcipher_request_zero(req);
	skcipher_request_free(req);
	return err;
}
