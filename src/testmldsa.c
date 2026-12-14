/* Test program for mldsa44-ed25519 in dropbear.
 *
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

#include <stdio.h>

#include "includes.h"
#include "mldsa.h"

void hexdump(unsigned char s[], unsigned long s_len) {
	for (unsigned long i = 0; i < s_len; i++) {
		if (i % 16 == 0) printf("%04x: ", i);
		printf("%02hhx ", s[i]);
		if (i % 16 == 15) printf("\n");
	}
	printf("\n");
}

void hexdump16(unsigned char s[], unsigned long s_len) {
	for (unsigned long i = 0; i < s_len; i++) {
		if (i % 16 == 0) printf("%04x: ", i);
		printf("%02hhx", s[i]);
		if (i % 2 == 1) printf(" ");
		if (i % 16 == 15) printf("\n");
	}
	printf("\n");
}

/* Seed and public key data should match section "Example key, ssh-mldsa44-ed25519"
   RFC draft: https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/ */

void test_genmldsapk(void) {
	unsigned char test_string[] = "Astride of a grave and a difficult birth";
	unsigned char hash[64];
	unsigned char mldsa_pk[1339] = "....ssh-mldsa44-ed25519....";
	unsigned char mldsa_sk[32];
	hash_state hs;
	sha512_init(&hs);
	sha512_process(&hs, test_string, sizeof(test_string)-1);
	sha512_done(&hs, hash);
	printf("Example seed sha512('%s'):\n", test_string);
	hexdump(hash,64);
	dropbear_mldsa44_make_key_from_seed(mldsa_pk+27,mldsa_sk,hash);
	printf("Example MLDSA44 public key:\n");
	hexdump16(mldsa_pk,1338);
}

int main(int argc, char* argv[]) {
	putchar('\n');
	test_genseed();
	return 0;
}
