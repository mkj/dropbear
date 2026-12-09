#include "includes.h"
#include "dbutil.h"
#include "ssh.h"
#include "signkey_ossh.h"
#include "bignum.h"
#include "ecdsa.h"
#include "sk-ecdsa.h"
#include "sk-ed25519.h"
#include "rsa.h"
#include "dss.h"
#include "ed25519.h"
#include "compsig_mldsa44_ed25519.h"
#include "compsig_mldsa87_p384.h"

#if DROPBEAR_RSA
/* OpenSSH raw private RSA format is
string       "ssh-rsa"
mpint        n
mpint        e
mpint        d
mpint        iqmp   (q^-1) mod p
mpint        p
mpint        q
*/

void buf_put_rsa_priv_ossh(buffer *buf, const sign_key *akey) {
	const dropbear_rsa_key *key = akey->rsakey;
	mp_int iqmp;

	dropbear_assert(key != NULL);

	m_mp_init(&iqmp);
	/* iqmp = (q^-1) mod p */
	if (mp_invmod(key->q, key->p, &iqmp) != MP_OKAY) {
		dropbear_exit("Bignum error for iqmp\n");
	}
	buf_putstring(buf, SSH_SIGNKEY_RSA, SSH_SIGNKEY_RSA_LEN);
	buf_putmpint(buf, key->n);
	buf_putmpint(buf, key->e);
	buf_putmpint(buf, key->d);
	buf_putmpint(buf, &iqmp);
	buf_putmpint(buf, key->p);
	buf_putmpint(buf, key->q);
	mp_clear(&iqmp);
}

int buf_get_rsa_priv_ossh(buffer *buf, sign_key *akey) {
	int ret = DROPBEAR_FAILURE;
	dropbear_rsa_key *key = NULL;
	mp_int iqmp;

	rsa_key_free(akey->rsakey);
	akey->rsakey = m_malloc(sizeof(*akey->rsakey));
	key = akey->rsakey;
	m_mp_alloc_init_multi(&key->e, &key->n, &key->d, &key->p, &key->q, NULL);

	buf_eatstring(buf);
	m_mp_init(&iqmp);
	if (buf_getmpint(buf, key->n) == DROPBEAR_SUCCESS
		&& buf_getmpint(buf, key->e) == DROPBEAR_SUCCESS
		&& buf_getmpint(buf, key->d) == DROPBEAR_SUCCESS
		&& buf_getmpint(buf, &iqmp) == DROPBEAR_SUCCESS
		&& buf_getmpint(buf, key->p) == DROPBEAR_SUCCESS
		&& buf_getmpint(buf, key->q) == DROPBEAR_SUCCESS) {
		ret = DROPBEAR_SUCCESS;
	}
	mp_clear(&iqmp);
	return ret;
}

#endif /* DROPBEAR_RSA */

#if DROPBEAR_ED25519
/* OpenSSH raw private ed25519 format is
string       "ssh-ed25519"
uint32       32
byte[32]     pubkey
uint32       64
byte[32]     privkey
byte[32]     pubkey
*/

void buf_put_ed25519_priv_ossh(buffer *buf, const sign_key *akey) {
	const dropbear_ed25519_key *key = akey->ed25519key;
	dropbear_assert(key != NULL);
	buf_putstring(buf, SSH_SIGNKEY_ED25519, SSH_SIGNKEY_ED25519_LEN);
	buf_putint(buf, CURVE25519_LEN);
	buf_putbytes(buf, key->pub, CURVE25519_LEN);
	buf_putint(buf, CURVE25519_LEN*2);
	buf_putbytes(buf, key->priv, CURVE25519_LEN);
	buf_putbytes(buf, key->pub, CURVE25519_LEN);
}

int buf_get_ed25519_priv_ossh(buffer *buf, sign_key *akey) {
	dropbear_ed25519_key *key = NULL;
	uint32_t len;

	ed25519_key_free(akey->ed25519key);
	akey->ed25519key = m_malloc(sizeof(*akey->ed25519key));
	key = akey->ed25519key;

	/* Parse past the first string and pubkey */
	if (buf_get_ed25519_pub_key(buf, key, DROPBEAR_SIGNKEY_ED25519)
			== DROPBEAR_FAILURE) {
		dropbear_log(LOG_ERR, "Error parsing ed25519 key, pubkey");
		return DROPBEAR_FAILURE;
	}
	len = buf_getint(buf);
	if (len != 2*CURVE25519_LEN) {
		dropbear_log(LOG_ERR, "Error parsing ed25519 key, bad length");
		return DROPBEAR_FAILURE;
	}
	memcpy(key->priv, buf_getptr(buf, CURVE25519_LEN), CURVE25519_LEN);
	buf_incrpos(buf, CURVE25519_LEN);

	/* Sanity check */
	if (memcmp(buf_getptr(buf, CURVE25519_LEN), key->pub,
				CURVE25519_LEN) != 0) {
		dropbear_log(LOG_ERR, "Error parsing ed25519 key, mismatch pubkey");
		return DROPBEAR_FAILURE;
	}
	return DROPBEAR_SUCCESS;
}
#endif /* DROPBEAR_ED255219 */

#if DROPBEAR_ECDSA
/* OpenSSH raw private ecdsa format is the same as Dropbear's.
# First part is the same as the SSH wire pubkey format
string   "ecdsa-sha2-[identifier]"
string   [identifier]
string   Q
# With private part appended
mpint    d
*/

void buf_put_ecdsa_priv_ossh(buffer *buf, const sign_key *key) {
	ecc_key **eck = (ecc_key**)signkey_key_ptr((sign_key*)key, key->type);
	if (eck && *eck) {
		buf_put_ecdsa_priv_key(buf, *eck);
		return;
	}
	dropbear_exit("ecdsa key is not set");
}

int buf_get_ecdsa_priv_ossh(buffer *buf, sign_key *key) {
	ecc_key **eck = (ecc_key**)signkey_key_ptr(key, key->type);
	if (eck) {
		if (*eck) {
			ecc_free(*eck);
			m_free(*eck);
			*eck = NULL;
		}
		*eck = buf_get_ecdsa_priv_key(buf);
		if (*eck) {
			return DROPBEAR_SUCCESS;
		}
	}
	return DROPBEAR_FAILURE;
}
#endif /* DROPBEAR_ECDSA */

#if DROPBEAR_MLDSA44_ED25519
void buf_put_mldsa44_ed25519_priv_ossh(buffer *buf, const sign_key *akey) {
	dropbear_assert(akey != NULL && akey->mldsa44_ed25519_key != NULL);
	buf_put_mldsa44_ed25519_priv_key(buf, akey->mldsa44_ed25519_key);
}

int buf_get_mldsa44_ed25519_priv_ossh(buffer *buf, sign_key *akey) {
	dropbear_mldsa44_ed25519_key *outer = akey->mldsa44_ed25519_key;
	dropbear_mldsa44_ed25519_key *parsed = NULL;

	parsed = (dropbear_mldsa44_ed25519_key *)m_malloc(sizeof(*parsed));
	if (buf_get_mldsa44_ed25519_priv_key(buf, parsed) != DROPBEAR_SUCCESS) {
		mldsa44_ed25519_key_free(parsed);
		return DROPBEAR_FAILURE;
	}

	if (outer != NULL
		&& (memcmp(outer->mldsa_pk, parsed->mldsa_pk, MLDSA44_PK_LEN) != 0
			|| memcmp(outer->ed25519.pub, parsed->ed25519.pub,
				CURVE25519_LEN) != 0)) {
		mldsa44_ed25519_key_free(parsed);
		dropbear_log(LOG_ERR,
			"Error parsing mldsa44-ed25519 key, mismatch pubkey");
		return DROPBEAR_FAILURE;
	}

	mldsa44_ed25519_key_free(outer);
	akey->mldsa44_ed25519_key = parsed;
	return DROPBEAR_SUCCESS;
}
#endif /* DROPBEAR_MLDSA44_ED25519 */

#if DROPBEAR_MLDSA87_P384
void buf_put_mldsa87_p384_priv_ossh(buffer *buf, const sign_key *akey) {
	dropbear_assert(akey != NULL && akey->mldsa87_p384_key != NULL);
	buf_put_mldsa87_p384_priv_key(buf, akey->mldsa87_p384_key);
}

int buf_get_mldsa87_p384_priv_ossh(buffer *buf, sign_key *akey) {
	dropbear_mldsa87_p384_key *outer = akey->mldsa87_p384_key;
	dropbear_mldsa87_p384_key *parsed = NULL;

	parsed = (dropbear_mldsa87_p384_key *)m_malloc(sizeof(*parsed));
	if (buf_get_mldsa87_p384_priv_key(buf, parsed) != DROPBEAR_SUCCESS) {
		mldsa87_p384_key_free(parsed);
		return DROPBEAR_FAILURE;
	}

	if (outer != NULL && outer->ecdsa_key != NULL
		&& (memcmp(outer->mldsa_pk, parsed->mldsa_pk, MLDSA87_PK_LEN) != 0
			|| outer->ecdsa_key->dp != parsed->ecdsa_key->dp
			|| ltc_mp.compare(outer->ecdsa_key->pubkey.x,
				parsed->ecdsa_key->pubkey.x) != LTC_MP_EQ
			|| ltc_mp.compare(outer->ecdsa_key->pubkey.y,
				parsed->ecdsa_key->pubkey.y) != LTC_MP_EQ
			|| ltc_mp.compare(outer->ecdsa_key->pubkey.z,
				parsed->ecdsa_key->pubkey.z) != LTC_MP_EQ)) {
		mldsa87_p384_key_free(parsed);
		dropbear_log(LOG_ERR,
			"Error parsing mldsa87-p384 key, mismatch pubkey");
		return DROPBEAR_FAILURE;
	}

	mldsa87_p384_key_free(outer);
	akey->mldsa87_p384_key = parsed;
	return DROPBEAR_SUCCESS;
}
#endif /* DROPBEAR_MLDSA87_P384 */
