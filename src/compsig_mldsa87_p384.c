/*
 * Composite post-quantum signature scheme combining ML-DSA-87 and ECDSA P-384.
 */

#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"
#include "buffer.h"
#include "compsig.h"
#include "compsig_mldsa87_p384.h"
#include "mldsa.h"
#include "bignum.h"
#include "ecc.h"
#include "ecdsa.h"

#if DROPBEAR_MLDSA87_P384

dropbear_mldsa87_p384_key *gen_mldsa87_p384_priv_key(void) {
	dropbear_mldsa87_p384_key *key = NULL;

	key = (dropbear_mldsa87_p384_key *)m_malloc(sizeof(*key));
	memset(key, 0, sizeof(*key));
	genrandom(key->mldsa_seed, MLDSA_SEED_LEN);
	dropbear_mldsa87_keypair_from_seed(key->mldsa_seed,
		key->mldsa_pk, key->mldsa_sk);
	key->ecdsa_key = gen_ecdsa_priv_key(384);
	key->has_priv = 1;
	return key;
}

/*
 * Parse wire public key:
 *   string "ssh-mldsa87-p384"
 *   string (mldsa87_pk[2592] || string SEC1_uncompressed_Q[97])
 */
int buf_get_mldsa87_p384_pub_key(buffer *buf,
	dropbear_mldsa87_p384_key *key) {
	unsigned int rawlen;
	unsigned int qlen;
	buffer qview;

	TRACE(("enter buf_get_mldsa87_p384_pub_key"))
	if (buf == NULL || key == NULL) {
		return DROPBEAR_FAILURE;
	}
	m_burn(key, sizeof(*key));

	if (compsig_buf_expect_str(buf, COMPSIG_SIG_NAME_87_P384,
			COMPSIG_SIG_NAME_87_P384_LEN) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	if (buf->pos > buf->len || buf->len - buf->pos < 4U) {
		return DROPBEAR_FAILURE;
	}
	rawlen = buf_getint(buf);
	if (rawlen != MLDSA87_P384_RAW_PUB_LEN
		|| buf->len - buf->pos < rawlen) {
		return DROPBEAR_FAILURE;
	}

	memcpy(key->mldsa_pk, buf_getptr(buf, MLDSA87_PK_LEN), MLDSA87_PK_LEN);
	buf_incrpos(buf, MLDSA87_PK_LEN);

	qlen = buf_getint(buf);
	if (qlen != COMPSIG_P384_POINT_LEN || buf->len - buf->pos < qlen) {
		m_burn(key, sizeof(*key));
		return DROPBEAR_FAILURE;
	}

	qview.data = buf_getptr(buf, qlen);
	qview.len = qlen;
	qview.pos = 0;
	qview.size = qlen;
	key->ecdsa_key = buf_get_ecc_sig_pubkey(&qview, &ecc_curve_nistp384);
	if (key->ecdsa_key == NULL) {
		m_burn(key, sizeof(*key));
		return DROPBEAR_FAILURE;
	}
	buf_incrpos(buf, qlen);

	TRACE(("leave buf_get_mldsa87_p384_pub_key: success"))
	return DROPBEAR_SUCCESS;
}

/*
 * Parse wire private key:
 *   pub_key
 *   string (mldsa87_seed[32] || mpint scalar_k)
 */
int buf_get_mldsa87_p384_priv_key(buffer *buf,
	dropbear_mldsa87_p384_key *key) {
	unsigned int privlen;
	buffer privview;
	unsigned char pk_derived[MLDSA87_PK_LEN];

	TRACE(("enter buf_get_mldsa87_p384_priv_key"))
	memset(pk_derived, 0, sizeof(pk_derived));
	if (buf_get_mldsa87_p384_pub_key(buf, key) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	if (buf->pos > buf->len || buf->len - buf->pos < 4U) {
		goto fail;
	}
	privlen = buf_getint(buf);
	if (privlen < MLDSA_SEED_LEN + 4U
		|| privlen > MLDSA87_P384_RAW_PRIV_MAX_LEN
		|| buf->len - buf->pos < privlen) {
		goto fail;
	}

	privview.data = buf_getptr(buf, privlen);
	privview.len = privlen;
	privview.pos = 0;
	privview.size = privlen;

	memcpy(key->mldsa_seed, buf_getptr(&privview, MLDSA_SEED_LEN),
		MLDSA_SEED_LEN);
	buf_incrpos(&privview, MLDSA_SEED_LEN);

	if (buf_getmpint_strict(&privview, (mp_int *)key->ecdsa_key->k,
			COMPSIG_P384_COORD_LEN + 1U) != DROPBEAR_SUCCESS
		|| privview.pos != privview.len) {
		goto fail;
	}
	key->ecdsa_key->type = PK_PRIVATE;

	dropbear_mldsa87_keypair_from_seed(key->mldsa_seed, pk_derived,
		key->mldsa_sk);
	if (constant_time_memcmp(pk_derived, key->mldsa_pk, MLDSA87_PK_LEN) != 0
		|| dropbear_ecc_validate_priv_key(key->ecdsa_key)
			!= DROPBEAR_SUCCESS) {
		goto fail;
	}

	buf_incrpos(buf, privlen);
	key->has_priv = 1;
	m_burn(pk_derived, sizeof(pk_derived));
	TRACE(("leave buf_get_mldsa87_p384_priv_key: success"))
	return DROPBEAR_SUCCESS;

fail:
	m_burn(pk_derived, sizeof(pk_derived));
	if (key->ecdsa_key) {
		if (key->ecdsa_key->k) {
			m_mp_burn((mp_int *)key->ecdsa_key->k);
		}
		ecc_free(key->ecdsa_key);
		m_free(key->ecdsa_key);
		key->ecdsa_key = NULL;
	}
	m_burn(key, sizeof(*key));
	return DROPBEAR_FAILURE;
}

void buf_put_mldsa87_p384_pub_key(buffer *buf,
	const dropbear_mldsa87_p384_key *key) {
	dropbear_assert(key != NULL && key->ecdsa_key != NULL);
	buf_putstring(buf, COMPSIG_SIG_NAME_87_P384,
		COMPSIG_SIG_NAME_87_P384_LEN);
	buf_putint(buf, MLDSA87_P384_RAW_PUB_LEN);
	buf_putbytes(buf, key->mldsa_pk, MLDSA87_PK_LEN);
	buf_put_ecc_raw_pubkey_string(buf, key->ecdsa_key);
}

void buf_put_mldsa87_p384_priv_key(buffer *buf,
	const dropbear_mldsa87_p384_key *key) {
	buffer *privsub = NULL;

	dropbear_assert(key != NULL && key->has_priv && key->ecdsa_key != NULL);
	buf_put_mldsa87_p384_pub_key(buf, key);

	privsub = buf_new(MLDSA87_P384_RAW_PRIV_MAX_LEN);
	buf_putbytes(privsub, key->mldsa_seed, MLDSA_SEED_LEN);
	buf_putmpint(privsub, key->ecdsa_key->k);
	buf_putbufstring(buf, privsub);
	buf_burn_free(privsub);
}

void mldsa87_p384_key_free(dropbear_mldsa87_p384_key *key) {
	if (key) {
		if (key->ecdsa_key) {
			if (key->ecdsa_key->k) {
				m_mp_burn((mp_int *)key->ecdsa_key->k);
			}
			ecc_free(key->ecdsa_key);
			m_free(key->ecdsa_key);
			key->ecdsa_key = NULL;
		}
		m_burn(key, sizeof(*key));
		m_free(key);
	}
}

void buf_put_mldsa87_p384_sign(buffer *buf,
	const dropbear_mldsa87_p384_key *key, const buffer *data_buf) {
	unsigned char m_prime[COMPSIG_M_PRIME_LEN(COMPSIG_LABEL_87_P384_LEN)];
	unsigned int m_prime_len = 0;
	unsigned char mldsa_sig[MLDSA87_SIG_LEN];
	buffer m_prime_buf;
	buffer *sigsub = NULL;
	buffer *ec_tmp = NULL;
	unsigned int ec_raw_len;
	int sign_ok;

	dropbear_assert(key != NULL && key->has_priv && key->ecdsa_key != NULL
		&& data_buf != NULL);

	if (compsig_build_m_prime(COMPSIG_LABEL_87_P384,
			COMPSIG_LABEL_87_P384_LEN,
			data_buf->data, data_buf->len,
			m_prime, (unsigned int)sizeof(m_prime),
			&m_prime_len) != DROPBEAR_SUCCESS) {
		dropbear_exit("ML-DSA M' failed");
	}

	sign_ok = dropbear_mldsa87_sign(key->mldsa_sk, m_prime, m_prime_len,
		(const unsigned char *)COMPSIG_LABEL_87_P384,
		COMPSIG_LABEL_87_P384_LEN, mldsa_sig);
	if (sign_ok != DROPBEAR_SUCCESS) {
		m_burn(m_prime, sizeof(m_prime));
		m_burn(mldsa_sig, sizeof(mldsa_sig));
		dropbear_exit("ML-DSA-87 signing failed");
	}

	m_prime_buf.data = m_prime;
	m_prime_buf.len = m_prime_len;
	m_prime_buf.pos = 0;
	m_prime_buf.size = sizeof(m_prime);

	ec_tmp = buf_new(ECDSA_MAX_SIG_BLOB_LEN);
	buf_put_ecdsa_sign(ec_tmp, key->ecdsa_key, &m_prime_buf);
	buf_setpos(ec_tmp, 0);
	/* Strip outer "ecdsa-sha2-nistp384" identifier; composite keeps raw mpint r || mpint s. */
	buf_eatstring(ec_tmp);
	ec_raw_len = buf_getint(ec_tmp);
	dropbear_assert(ec_raw_len <= COMPSIG_P384_SIG_MAX_LEN
		&& ec_raw_len <= ec_tmp->len - ec_tmp->pos);

	sigsub = buf_new(MLDSA87_P384_RAW_SIG_MAX_LEN);
	buf_putbytes(sigsub, mldsa_sig, MLDSA87_SIG_LEN);
	buf_putbytes(sigsub, buf_getptr(ec_tmp, ec_raw_len), ec_raw_len);

	buf_putstring(buf, COMPSIG_SIG_NAME_87_P384, COMPSIG_SIG_NAME_87_P384_LEN);
	buf_putbufstring(buf, sigsub);

	buf_burn_free(ec_tmp);
	buf_burn_free(sigsub);
	m_burn(m_prime, sizeof(m_prime));
	m_burn(mldsa_sig, sizeof(mldsa_sig));
}

#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa87_p384_verify(buffer *buf,
	const dropbear_mldsa87_p384_key *key, const buffer *data_buf) {
	unsigned char m_prime[COMPSIG_M_PRIME_LEN(COMPSIG_LABEL_87_P384_LEN)];
	unsigned int m_prime_len = 0;
	unsigned int sig_len;
	unsigned int ec_raw_len;
	buffer sigview;
	buffer m_prime_buf;
	unsigned char ec_sig_raw[SSH_STRING_LEN(COMPSIG_P384_SIG_MAX_LEN)];
	buffer ec_sig_buf;
	const unsigned char *mldsa_sig;
	int mldsa_ret;
	int ecdsa_ret;
	int ret = DROPBEAR_FAILURE;

	TRACE(("enter buf_mldsa87_p384_verify"))
	if (buf == NULL || key == NULL || key->ecdsa_key == NULL
		|| data_buf == NULL || buf->pos > buf->len
		|| buf->len - buf->pos < 4U) {
		return DROPBEAR_FAILURE;
	}

	sig_len = buf_getint(buf);
	if (sig_len < MLDSA87_SIG_LEN || sig_len > MLDSA87_P384_RAW_SIG_MAX_LEN
		|| buf->len - buf->pos < sig_len) {
		return DROPBEAR_FAILURE;
	}

	sigview.data = buf_getptr(buf, sig_len);
	sigview.len = sig_len;
	sigview.pos = 0;
	sigview.size = sig_len;

	mldsa_sig = buf_getptr(&sigview, MLDSA87_SIG_LEN);
	buf_incrpos(&sigview, MLDSA87_SIG_LEN);
	ec_raw_len = sigview.len - sigview.pos;
	if (ec_raw_len > COMPSIG_P384_SIG_MAX_LEN) {
		return DROPBEAR_FAILURE;
	}

	if (compsig_build_m_prime(COMPSIG_LABEL_87_P384,
			COMPSIG_LABEL_87_P384_LEN,
			data_buf->data, data_buf->len,
			m_prime, (unsigned int)sizeof(m_prime),
			&m_prime_len) != DROPBEAR_SUCCESS) {
		return DROPBEAR_FAILURE;
	}

	m_prime_buf.data = m_prime;
	m_prime_buf.len = m_prime_len;
	m_prime_buf.pos = 0;
	m_prime_buf.size = sizeof(m_prime);

	/* Wrap raw mpint r || mpint s as SSH string payload expected by buf_ecdsa_verify(). */
	ec_sig_buf.data = ec_sig_raw;
	ec_sig_buf.len = 0;
	ec_sig_buf.pos = 0;
	ec_sig_buf.size = sizeof(ec_sig_raw);
	buf_putint(&ec_sig_buf, ec_raw_len);
	buf_putbytes(&ec_sig_buf, buf_getptr(&sigview, ec_raw_len), ec_raw_len);
	buf_setpos(&ec_sig_buf, 0);

	mldsa_ret = dropbear_mldsa87_verify(key->mldsa_pk, m_prime, m_prime_len,
		(const unsigned char *)COMPSIG_LABEL_87_P384,
		COMPSIG_LABEL_87_P384_LEN, mldsa_sig);
	ecdsa_ret = buf_ecdsa_verify(&ec_sig_buf, key->ecdsa_key, &m_prime_buf);

	m_burn(m_prime, sizeof(m_prime));

	if (mldsa_ret == DROPBEAR_SUCCESS && ecdsa_ret == DROPBEAR_SUCCESS) {
		buf_incrpos(buf, sig_len);
		ret = DROPBEAR_SUCCESS;
	}

	TRACE(("leave buf_mldsa87_p384_verify: %d", ret))
	return ret;
}
#endif /* DROPBEAR_SIGNKEY_VERIFY */

#endif /* DROPBEAR_MLDSA87_P384 */
