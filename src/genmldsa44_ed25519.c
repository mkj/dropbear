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

#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"
#include "curve25519.h"
#include "mldsa44_ed25519.h"

#if DROPBEAR_MLDSA44_ED25519

dropbear_mldsa44_ed25519_key * gen_mldsa44_ed25519_priv_key(unsigned int size) {
	
	dropbear_mldsa44_ed25519_key *key;
	
	if (size != 512) {
		dropbear_exit("MLDSA44-Ed25519 keys have a fixed size of 512 bits");
	}
	
	key = m_malloc(sizeof(*key));
	dropbear_mldsa44_make_key(key->mldsa44_pk, key->mldsa44_seed);
	dropbear_ed25519_make_key(key->ed25519_pk, key->ed25519_sk);
	return key;
}

#endif /* DROPBEAR_MLDSA44_ED25519 */
