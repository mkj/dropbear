/*
 * Shared composite signature helpers (RFC 10073 M' pre-hash construction).
 */

#include "includes.h"
#include "dbutil.h"
#include "buffer.h"
#include "compsig.h"

#if DROPBEAR_COMPSIG_DEP

/*
 * Check that the next SSH string matches expected[0..expected_len] without
 * calling dropbear_exit on malformed or truncated inputs.
 */
int compsig_buf_expect_str(buffer *buf, const char *expected,
	unsigned int expected_len) {
	unsigned int len;

	if (buf == NULL || expected == NULL || buf->pos > buf->len
		|| buf->len - buf->pos < 4U) {
		return DROPBEAR_FAILURE;
	}
	len = buf_getint(buf);
	if (len != expected_len || buf->len - buf->pos < len) {
		return DROPBEAR_FAILURE;
	}
	if (memcmp(buf_getptr(buf, len), expected, len) != 0) {
		return DROPBEAR_FAILURE;
	}
	buf_incrpos(buf, len);
	return DROPBEAR_SUCCESS;
}

/*
 * Build RFC 10073 M' = Prefix || Label || len(ctx)=0x00 || SHA512(msg)
 * with empty ML-DSA context string as required by SSH composite signatures.
 */
int compsig_build_m_prime(const char *label, unsigned int label_len,
	const unsigned char *msg, unsigned int msg_len,
	unsigned char *out, unsigned int out_size, unsigned int *out_len) {
	hash_state hs;
	unsigned char digest[COMPSIG_M_PRIME_HASH_LEN];
	unsigned int need;
	unsigned int pos = 0;

	if (label == NULL || label_len == 0U || label_len > 255U
		|| out == NULL || out_len == NULL
		|| (msg_len > 0U && msg == NULL)) {
		return DROPBEAR_FAILURE;
	}

	need = COMPSIG_M_PRIME_LEN(label_len);
	if (out_size < need) {
		return DROPBEAR_FAILURE;
	}

	sha512_init(&hs);
	if (msg_len > 0U) {
		sha512_process(&hs, msg, msg_len);
	}
	sha512_done(&hs, digest);

	memcpy(out + pos, COMPSIG_M_PRIME_PREFIX, COMPSIG_M_PRIME_PREFIX_LEN);
	pos += COMPSIG_M_PRIME_PREFIX_LEN;
	memcpy(out + pos, label, label_len);
	pos += label_len;
	out[pos++] = 0x00;
	memcpy(out + pos, digest, COMPSIG_M_PRIME_HASH_LEN);
	pos += COMPSIG_M_PRIME_HASH_LEN;

	*out_len = pos;
	m_burn(&hs, sizeof(hs));
	m_burn(digest, sizeof(digest));
	return DROPBEAR_SUCCESS;
}

#endif /* DROPBEAR_COMPSIG_DEP */
