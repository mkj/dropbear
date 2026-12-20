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

#ifndef DROPBEAR_MLDSA_H_
#define DROPBEAR_MLDSA_H_

#include "includes.h"

#if DROPBEAR_MLDSA

#define MLDSA44_SEED_LEN 32
#define MLDSA44_PUB_LEN 1312
#define MLDSA44_SIGNATURE_LEN 2420

void dropbear_mldsa44_make_key(unsigned char pk[MLDSA44_PUB_LEN], unsigned char sk[MLDSA44_SEED_LEN]);
void dropbear_mldsa44_sign(const unsigned char *m, unsigned long mlen, unsigned char s[MLDSA44_SIGNATURE_LEN], const unsigned char sk[MLDSA44_SEED_LEN], const unsigned char *ctx, unsigned long ctx_len);
int dropbear_mldsa44_verify(const unsigned char *m, unsigned long mlen, unsigned char s[MLDSA44_SIGNATURE_LEN], const unsigned char pk[MLDSA44_PUB_LEN], const unsigned char *ctx, unsigned long ctx_len);

#endif /* DROPBEAR_MLDSA */
#endif /* DROPBEAR_MLDSA_H_ */
