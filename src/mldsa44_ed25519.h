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

#ifndef DROPBEAR_MLDSA44_ED25519_H_
#define DROPBEAR_MLDSA44_ED25519_H_

#include "includes.h"
#include "ed25519.h"
#include "mldsa.h"

#if DROPBEAR_MLDSA44_ED25519

#define CURVE25519_LEN 32

#define MLDSA44_ED25519_PRIV_LEN (MLDSA44_PRIV_LEN + CURVE25519_LEN)
#define MLDSA44_ED25519_PUB_LEN (MLDSA44_PUB_LEN + CURVE25519_LEN)
#define MLDSA44_ED25519_SIGNATURE_LEN (MLDSA44_SIGNATURE_LEN + CURVE25519_LEN * 2)

#define _mldsa44_ed_privkey_ptr(k) (&(k->priv[MLDSA44_PRIV_LEN]))
#define _mldsa44_ed_pubkey_ptr(k) (&(k->pub[MLDSA44_PUB_LEN]))
#define _mldsa44_ed_signature_ptr(s) (&(s[MLDSA44_SIGNATURE_LEN]))

typedef struct dropbear_MLDSA44_ED25519_Key {
	
	unsigned char priv[MLDSA44_ED25519_PRIV_LEN];
	unsigned char pub[MLDSA44_ED25519_PUB_LEN];
	
} dropbear_mldsa44_ed25519_key;

void buf_put_mldsa44_ed25519_sign(buffer* buf, const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf);
#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa44_ed25519_verify(buffer * buf, const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf);
#endif
int buf_get_mldsa44_ed25519_pub_key(buffer *buf, dropbear_mldsa44_ed25519_key *key,
        enum signkey_type expect_keytype);
int buf_get_mldsa44_ed25519_priv_key(buffer* buf, dropbear_mldsa44_ed25519_key *key);
void buf_put_mldsa44_ed25519_pub_key(buffer* buf, const dropbear_mldsa44_ed25519_key *key);
void buf_put_mldsa44_ed25519_priv_key(buffer* buf, const dropbear_mldsa44_ed25519_key *key);
void mldsa44_ed25519_key_free(dropbear_mldsa44_ed25519_key *key);

#endif /* DROPBEAR_MLDSA44_ED25519 */
#endif /* DROPBEAR_MLDSA44_ED25519_H_ */
