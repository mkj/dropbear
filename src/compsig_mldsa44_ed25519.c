/*
 * Composite post-quantum signature scheme combining ML-DSA-44 and Ed25519.
 */

#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"
#include "buffer.h"
#include "compsig.h"
#include "compsig_mldsa44_ed25519.h"
#include "mldsa.h"
#include "curve25519.h"
#include "gened25519.h"

#if DROPBEAR_MLDSA44_ED25519

dropbear_mldsa44_ed25519_key *gen_mldsa44_ed25519_priv_key(void) {
	dropbear_mldsa44_ed25519_key *key = NULL;

	key = (dropbear_mldsa44_ed25519_key *)m_malloc(sizeof(*key));
	memset(key, 0, sizeof(*key));
	genrandom(key->mldsa_seed, MLDSA_SEED_LEN);
	dropbear_mldsa44_keypair_from_seed(key->mldsa_seed,
		key->mldsa_pk, key->mldsa_sk);
	dropbear_ed25519_make_key(&key->ed25519);
	key->has_priv = 1;
	return key;
}

/*
 * Parse wire public key:
 *   string "ssh-mldsa44-ed25519"
 *   string (mldsa44_pk[1312] || ed25519_pk[32])
 */
int buf_get_mldsa44_ed25519_pub_key(buffer *buf,
	dropbear_mldsa44_ed25519_key *key) {
	unsigned int rawlen;

	TRACE(("enter buf_get_mldsa44_ed25519_pub_key"))
	if (buf == NULL || key == NULL) {
		return DROPBEAR_FAILURE;
	}
	m_burn(key, sizeof(*key));

	if (compsig_buf_expect_str(buf, COMPSIG_SIG_NAME_44_ED25519,
			COMPSIG_SIG_NAME_44_ED25519_LEN) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	if (buf->pos > buf->len || buf->len - buf->pos < 4U) {
		return DROPBEAR_FAILURE;
	}
	rawlen = buf_getint(buf);
	if (rawlen != MLDSA44_ED25519_RAW_PUB_LEN
		|| buf->len - buf->pos < rawlen) {
		return DROPBEAR_FAILURE;
	}

	memcpy(key->mldsa_pk, buf_getptr(buf, MLDSA44_PK_LEN), MLDSA44_PK_LEN);
	buf_incrpos(buf, MLDSA44_PK_LEN);
	memcpy(key->ed25519.pub, buf_getptr(buf, CURVE25519_LEN),
		CURVE25519_LEN);
	buf_incrpos(buf, CURVE25519_LEN);

	TRACE(("leave buf_get_mldsa44_ed25519_pub_key: success"))
	return DROPBEAR_SUCCESS;
}

/*
 * Parse wire private key:
 *   pub_key
 *   string (mldsa44_seed[32] || ed25519_seed[32])
 */
int buf_get_mldsa44_ed25519_priv_key(buffer *buf,
	dropbear_mldsa44_ed25519_key *key) {
	unsigned int privlen;
	unsigned char pk_derived[MLDSA44_PK_LEN];
	unsigned char ed_pk_derived[CURVE25519_LEN];

	TRACE(("enter buf_get_mldsa44_ed25519_priv_key"))
	if (buf_get_mldsa44_ed25519_pub_key(buf, key) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	if (buf->pos > buf->len || buf->len - buf->pos < 4U) {
		goto fail;
	}
	privlen = buf_getint(buf);
	if (privlen != MLDSA44_ED25519_RAW_PRIV_LEN
		|| buf->len - buf->pos < privlen) {
		goto fail;
	}

	memcpy(key->mldsa_seed, buf_getptr(buf, MLDSA_SEED_LEN), MLDSA_SEED_LEN);
	buf_incrpos(buf, MLDSA_SEED_LEN);
	memcpy(key->ed25519.priv, buf_getptr(buf, CURVE25519_LEN),
		CURVE25519_LEN);
	buf_incrpos(buf, CURVE25519_LEN);

	dropbear_mldsa44_keypair_from_seed(key->mldsa_seed, pk_derived,
		key->mldsa_sk);
	dropbear_ed25519_pub_from_seed(key->ed25519.priv, ed_pk_derived);

	if (constant_time_memcmp(pk_derived, key->mldsa_pk, MLDSA44_PK_LEN) != 0
		|| constant_time_memcmp(ed_pk_derived, key->ed25519.pub,
			CURVE25519_LEN) != 0) {
		goto fail;
	}

	key->has_priv = 1;
	m_burn(pk_derived, sizeof(pk_derived));
	m_burn(ed_pk_derived, sizeof(ed_pk_derived));
	TRACE(("leave buf_get_mldsa44_ed25519_priv_key: success"))
	return DROPBEAR_SUCCESS;

fail:
	m_burn(pk_derived, sizeof(pk_derived));
	m_burn(ed_pk_derived, sizeof(ed_pk_derived));
	m_burn(key, sizeof(*key));
	return DROPBEAR_FAILURE;
}

void buf_put_mldsa44_ed25519_pub_key(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key) {
	dropbear_assert(key != NULL);
	buf_putstring(buf, COMPSIG_SIG_NAME_44_ED25519,
		COMPSIG_SIG_NAME_44_ED25519_LEN);
	buf_putint(buf, MLDSA44_ED25519_RAW_PUB_LEN);
	buf_putbytes(buf, key->mldsa_pk, MLDSA44_PK_LEN);
	buf_putbytes(buf, key->ed25519.pub, CURVE25519_LEN);
}

void buf_put_mldsa44_ed25519_priv_key(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key) {
	dropbear_assert(key != NULL && key->has_priv);
	buf_put_mldsa44_ed25519_pub_key(buf, key);
	buf_putint(buf, MLDSA44_ED25519_RAW_PRIV_LEN);
	buf_putbytes(buf, key->mldsa_seed, MLDSA_SEED_LEN);
	buf_putbytes(buf, key->ed25519.priv, CURVE25519_LEN);
}

void mldsa44_ed25519_key_free(dropbear_mldsa44_ed25519_key *key) {
	if (key) {
		m_burn(key, sizeof(*key));
		m_free(key);
	}
}

void buf_put_mldsa44_ed25519_sign(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf) {
	unsigned char m_prime[COMPSIG_M_PRIME_LEN(COMPSIG_LABEL_44_ED25519_LEN)];
	unsigned int m_prime_len = 0;
	unsigned char mldsa_sig[MLDSA44_SIG_LEN];
	unsigned char ed_sig[ED25519_SIG_LEN];
	unsigned long ed_sig_len = sizeof(ed_sig);
	int sign_ok;

	dropbear_assert(key != NULL && key->has_priv && data_buf != NULL);

	if (compsig_build_m_prime(COMPSIG_LABEL_44_ED25519,
			COMPSIG_LABEL_44_ED25519_LEN,
			data_buf->data, data_buf->len,
			m_prime, (unsigned int)sizeof(m_prime),
			&m_prime_len) != DROPBEAR_SUCCESS) {
		dropbear_exit("ML-DSA M' failed");
	}

	sign_ok = dropbear_mldsa44_sign(key->mldsa_sk, m_prime, m_prime_len,
		(const unsigned char *)COMPSIG_LABEL_44_ED25519,
		COMPSIG_LABEL_44_ED25519_LEN, mldsa_sig);
	if (sign_ok != DROPBEAR_SUCCESS) {
		m_burn(m_prime, sizeof(m_prime));
		m_burn(mldsa_sig, sizeof(mldsa_sig));
		dropbear_exit("ML-DSA-44 signing failed");
	}

	dropbear_ed25519_sign(m_prime, m_prime_len, ed_sig, &ed_sig_len,
		key->ed25519.priv, key->ed25519.pub);
	dropbear_assert(ed_sig_len == ED25519_SIG_LEN);

	buf_putstring(buf, COMPSIG_SIG_NAME_44_ED25519,
		COMPSIG_SIG_NAME_44_ED25519_LEN);
	buf_putint(buf, MLDSA44_ED25519_RAW_SIG_LEN);
	buf_putbytes(buf, mldsa_sig, MLDSA44_SIG_LEN);
	buf_putbytes(buf, ed_sig, ED25519_SIG_LEN);

	m_burn(m_prime, sizeof(m_prime));
	m_burn(mldsa_sig, sizeof(mldsa_sig));
	m_burn(ed_sig, sizeof(ed_sig));
}

#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa44_ed25519_verify(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf) {
	unsigned char m_prime[COMPSIG_M_PRIME_LEN(COMPSIG_LABEL_44_ED25519_LEN)];
	unsigned int m_prime_len = 0;
	unsigned int sig_len;
	const unsigned char *mldsa_sig;
	const unsigned char *ed_sig;
	int mldsa_ret;
	int ed_ret;
	int ret = DROPBEAR_FAILURE;

	TRACE(("enter buf_mldsa44_ed25519_verify"))
	if (buf == NULL || key == NULL || data_buf == NULL
		|| buf->pos > buf->len || buf->len - buf->pos < 4U) {
		return DROPBEAR_FAILURE;
	}

	sig_len = buf_getint(buf);
	if (sig_len != MLDSA44_ED25519_RAW_SIG_LEN
		|| buf->len - buf->pos < sig_len) {
		return DROPBEAR_FAILURE;
	}

	mldsa_sig = buf_getptr(buf, MLDSA44_SIG_LEN);
	ed_sig = mldsa_sig + MLDSA44_SIG_LEN;

	if (compsig_build_m_prime(COMPSIG_LABEL_44_ED25519,
			COMPSIG_LABEL_44_ED25519_LEN,
			data_buf->data, data_buf->len,
			m_prime, (unsigned int)sizeof(m_prime),
			&m_prime_len) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	mldsa_ret = dropbear_mldsa44_verify(key->mldsa_pk, m_prime, m_prime_len,
		(const unsigned char *)COMPSIG_LABEL_44_ED25519,
		COMPSIG_LABEL_44_ED25519_LEN, mldsa_sig);
	ed_ret = dropbear_ed25519_verify(m_prime, m_prime_len, ed_sig,
		ED25519_SIG_LEN, key->ed25519.pub);

	m_burn(m_prime, sizeof(m_prime));

	if (mldsa_ret == DROPBEAR_SUCCESS && ed_ret == 0) {
		buf_incrpos(buf, sig_len);
		ret = DROPBEAR_SUCCESS;
	}

	TRACE(("leave buf_mldsa44_ed25519_verify: %d", ret))
	return ret;
}
#endif /* DROPBEAR_SIGNKEY_VERIFY */

#endif /* DROPBEAR_MLDSA44_ED25519 */
