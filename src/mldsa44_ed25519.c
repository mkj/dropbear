/*
 * Copyright (c) 2026 Ben Guzzardi
 * All rights reserved.
 * 
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * 
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 * 
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */

#include "ssh.h"
#include "dbutil.h"
#include "signkey.h"
#include "mldsa44_ed25519.h"
#include "curve25519.h"
#include "mldsa.h"
#include <stdio.h>

#if DROPBEAR_MLDSA44_ED25519

#define M_PREFIX "CompositeAlgorithmSignatures2025"
#define M_PREFIX_LEN (sizeof(M_PREFIX)-1)
#define M_LABEL  "COMPSIG-MLDSA44-Ed25519-SHA512"
#define M_LABEL_LEN (sizeof(M_LABEL)-1)

#define M_MAGIC  (M_PREFIX M_LABEL "\0")
#define M_MAGIC_LEN (sizeof(M_MAGIC)-1)

#define M_LEN (M_MAGIC_LEN + 64)

void hexdump(unsigned char s[], unsigned long s_len) {
	for (unsigned long i = 0; i < s_len; i++) {
		if (i % 16 == 0) printf("%04lx: ", i);
		printf("%02hhx ", s[i]);
		if (i % 16 == 15) printf("\n");
	}
	printf("\n");
}

int buf_get_mldsa44_ed25519_pub_key(buffer *buf, dropbear_mldsa44_ed25519_key *key, enum signkey_type expect_keytype) {

	unsigned int len, typelen;
	char *keytype = NULL;
	enum signkey_type buf_keytype;

	TRACE(("enter buf_get_mldsa44_ed25519_pub_key"))
	dropbear_assert(key != NULL);

	/* consume and check the key string */
	keytype = buf_getstring(buf, &typelen);
	buf_keytype = signkey_type_from_name(keytype, typelen);
	m_free(keytype);
	if (buf_keytype != expect_keytype) {
		TRACE(("leave buf_get_mldsa44_ed25519_pub_key: mismatch key type"))
		return DROPBEAR_FAILURE;
	}

	len = buf_getint(buf);
	if (len != MLDSA44_ED25519_PUB_LEN || buf->len - buf->pos < len) {
		TRACE(("leave buf_get_mldsa44_ed25519_pub_key: failure"))
		return DROPBEAR_FAILURE;
	}

	m_burn(key->priv, MLDSA44_ED25519_PRIV_LEN);
	memcpy(key->pub, buf_getptr(buf, MLDSA44_ED25519_PUB_LEN), MLDSA44_ED25519_PUB_LEN);
	buf_incrpos(buf, MLDSA44_ED25519_PUB_LEN);

	TRACE(("leave buf_get_mldsa44_ed25519_pub_key: success"))
	return DROPBEAR_SUCCESS;
}

int buf_get_mldsa44_ed25519_priv_key(buffer* buf, dropbear_mldsa44_ed25519_key *key) {

	unsigned int len;

	TRACE(("enter buf_get_mldsa44_ed25519_priv_key"))
	dropbear_assert(key != NULL);

	buf_incrpos(buf, 4+SSH_SIGNKEY_MLDSA44_ED25519_LEN); /* int + "ssh-mldsa44-ed25519" */

	len = buf_getint(buf);
	if (len != MLDSA44_ED25519_PRIV_LEN + MLDSA44_ED25519_PUB_LEN || buf->len - buf->pos < len) {
		TRACE(("leave buf_get_mldsa44_ed25519_priv_key: failure"))
		return DROPBEAR_FAILURE;
	}

	memcpy(key->priv, buf_getptr(buf, MLDSA44_ED25519_PRIV_LEN), MLDSA44_ED25519_PRIV_LEN);
	buf_incrpos(buf, MLDSA44_ED25519_PRIV_LEN);
	memcpy(key->pub, buf_getptr(buf, MLDSA44_ED25519_PUB_LEN), MLDSA44_ED25519_PUB_LEN);
	buf_incrpos(buf, MLDSA44_ED25519_PUB_LEN);

	TRACE(("leave buf_get_mldsa44_ed25519_priv_key: success"))
	return DROPBEAR_SUCCESS;
}

void mldsa44_ed25519_key_free(dropbear_mldsa44_ed25519_key *key) {
	
	TRACE2(("enter mldsa44_ed25519_key_free"))
	
	if (key == NULL) {
		TRACE2(("leave mldsa44_ed25519_key_free: key == NULL"))
		return;
	}
	m_burn(key->priv, MLDSA44_ED25519_PRIV_LEN);
	m_free(key);
	
	TRACE2(("leave mldsa44_ed25519_key_free"))
}

void buf_put_mldsa44_ed25519_pub_key(buffer* buf, const dropbear_mldsa44_ed25519_key *key) {

	TRACE(("enter buf_put_mldsa44_ed25519_pub_key"))
	dropbear_assert(key != NULL);
	
	buf_putstring(buf, SSH_SIGNKEY_MLDSA44_ED25519, SSH_SIGNKEY_MLDSA44_ED25519_LEN);
	buf_putstring(buf, key->pub, MLDSA44_ED25519_PUB_LEN);
	
	TRACE(("leave buf_put_mldsa44_ed25519_pub_key"))
}

void buf_put_mldsa44_ed25519_priv_key(buffer* buf, const dropbear_mldsa44_ed25519_key *key) {

	TRACE(("enter buf_put_mldsa44_ed25519_priv_key"))
	dropbear_assert(key != NULL);

	buf_putstring(buf, SSH_SIGNKEY_MLDSA44_ED25519, SSH_SIGNKEY_MLDSA44_ED25519_LEN);
	buf_putint(buf, MLDSA44_ED25519_PRIV_LEN + MLDSA44_ED25519_PUB_LEN);
	buf_putbytes(buf, key->priv, MLDSA44_ED25519_PRIV_LEN);
	buf_putbytes(buf, key->pub, MLDSA44_ED25519_PUB_LEN);

	TRACE(("leave buf_put_mldsa44_ed25519_priv_key"))
}

void dropbear_mldsa44_ed25519_mprime(unsigned char m[], unsigned long m_len, unsigned char *mprime) {
	
	memcpy(mprime, M_MAGIC, M_MAGIC_LEN);
	hash_state hs;
	sha512_init(&hs);
	sha512_process(&hs,m,m_len);
	sha512_done(&hs,mprime + M_MAGIC_LEN);

}

void buf_put_mldsa44_ed25519_sign(buffer* buf, const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf) {
	
	unsigned char s[MLDSA44_ED25519_SIGNATURE_LEN] = {0};
	unsigned long ed25519_slen = 64;
	
	TRACE(("enter buf_put_mldsa44_ed25519_sign"))
	dropbear_assert(key != NULL);
	
	unsigned char m_prime[M_LEN] = {0};
	dropbear_mldsa44_ed25519_mprime(data_buf->data, data_buf->len, m_prime);
	printf("Signing M':\n");
	hexdump(m_prime, M_LEN);
	
	dropbear_mldsa44_sign(m_prime, M_LEN, s, key->priv, M_LABEL, M_LABEL_LEN);
	dropbear_ed25519_sign(m_prime, M_LEN, _mldsa44_ed_signature_ptr(s), &ed25519_slen, _mldsa44_ed_privkey_ptr(key), _mldsa44_ed_pubkey_ptr(key));
	printf("Ed25519 signature:\n");
	hexdump(_mldsa44_ed_signature_ptr(s), ed25519_slen);
	printf("%s\n",SSH_SIGNKEY_MLDSA44_ED25519);
	buf_putstring(buf, SSH_SIGNKEY_MLDSA44_ED25519, SSH_SIGNKEY_MLDSA44_ED25519_LEN);
	printf("Composite signature:\n");
	hexdump(s, sizeof(s));
	buf_putstring(buf, s, sizeof(s));
	
	TRACE(("leave buf_put_mldsa44_ed25519_sign"))
}

#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa44_ed25519_verify(buffer * buf, const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf) {

	int mldsa_ret = DROPBEAR_FAILURE;
	int ed25519_ret = DROPBEAR_FAILURE;
	int ret = DROPBEAR_FAILURE;
	
	unsigned char *s;
	unsigned long slen;

	TRACE(("enter buf_mldsa44_ed25519_verify"))
	dropbear_assert(key != NULL);
	
	unsigned char m_prime[M_LEN] = {0};
	dropbear_mldsa44_ed25519_mprime(data_buf->data, data_buf->len, m_prime);
	
	TRACE(("Verifying M':"))
	hexdump(m_prime, sizeof(m_prime));

	slen = buf_getint(buf);
	if (slen != MLDSA44_ED25519_SIGNATURE_LEN || buf->len - buf->pos < slen) {
		TRACE(("leave buf_mldsa44_ed25519_verify: bad size"))
		goto out;
	}
	s = buf_getptr(buf, slen);
	TRACE(("Against signature:"))
	hexdump(s,slen);

	mldsa_ret = dropbear_mldsa44_verify(m_prime, M_LEN, s, key->pub, M_LABEL, M_LABEL_LEN);
	TRACE(("mldsa44 verify return: %d",mldsa_ret))
	ed25519_ret = dropbear_ed25519_verify(m_prime, M_LEN,
				    _mldsa44_ed_signature_ptr(s), 64, _mldsa44_ed_pubkey_ptr(key));
	TRACE(("ed25519 verify return: %d",ed25519_ret))
	if (mldsa_ret == DROPBEAR_SUCCESS && ed25519_ret == DROPBEAR_SUCCESS) {
		/* signature is valid */
		TRACE(("leave buf_mldsa44_ed25519_verify: success!"))
		ret = DROPBEAR_SUCCESS;
	}

out:
	TRACE(("leave buf_mldsa44_ed25519_verify: ret %d", ret))
	return ret;
}
#endif /* DROPBEAR_SIGNKEY_VERIFY */

#endif /* DROPBEAR_MLDSA44_ED25519 */
