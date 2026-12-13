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
#include "mldsa.h"

#if DROPBEAR_MLDSA

#include "dbrandom.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wmacro-redefined"
#include "libcrux_mldsa.h"
#pragma GCC diagnostic pop

/* For reference:

typedef struct Eurydice_arr_ec_s { uint8_t data[32U]; } Eurydice_arr_ec;
typedef struct Eurydice_arr_10_s { uint8_t data[2560U]; } Eurydice_arr_10;

typedef struct Eurydice_borrow_slice_u8_s {
  const uint8_t *ptr;
  size_t meta;
} Eurydice_borrow_slice_u8;

typedef struct Eurydice_mut_borrow_slice_u8_s {
  uint8_t *ptr;
  size_t meta;
} Eurydice_mut_borrow_slice_u8;

static inline core_result_Result_53 libcrux_ml_dsa_ml_dsa_44_portable_sign_mut(
  const Eurydice_arr_10 *signing_key,
  Eurydice_borrow_slice_u8 message,
  Eurydice_borrow_slice_u8 context,
  Eurydice_arr_ec randomness,
  Eurydice_arr_85 *signature
);

*/

void dropbear_mldsa44_make_key(unsigned char *pk, unsigned char *sk) {
	Eurydice_arr_ec randomness;
	genrandom(randomness.data, MLDSA44_PRIV_LEN);
	libcrux_MLDSA44KeyPair libcrux_keypair = libcrux_mldsa44_generate_keypair(randomness);
	memcpy(sk, randomness.data, MLDSA44_PRIV_LEN);
	memcpy(pk, libcrux_keypair.verification_key.data, MLDSA44_PUB_LEN);
	m_burn(&randomness, sizeof(Eurydice_arr_ec));
	m_burn(&libcrux_keypair, sizeof(libcrux_MLDSA44KeyPair));
}

void dropbear_mldsa44_make_key_from_seed(unsigned char *pk, unsigned char *sk, unsigned char seed[32]) {
	Eurydice_arr_ec randomness;
	memcpy(randomness.data, seed, 32);
	libcrux_MLDSA44KeyPair libcrux_keypair = libcrux_mldsa44_generate_keypair(randomness);
	memcpy(sk, randomness.data, MLDSA44_PRIV_LEN);
	memcpy(pk, libcrux_keypair.verification_key.data, MLDSA44_PUB_LEN);
	m_burn(&randomness, sizeof(Eurydice_arr_ec));
	m_burn(&libcrux_keypair, sizeof(libcrux_MLDSA44KeyPair));
}

void dropbear_mldsa44_sign(const unsigned char *msg, unsigned long msg_len, unsigned char *signature, const unsigned char *sk, const unsigned char *ctx, unsigned long ctx_len) {
	
	Eurydice_arr_ec seed;
	memcpy(seed.data, sk, MLDSA44_PRIV_LEN);
	libcrux_MLDSA44KeyPair libcrux_keypair = libcrux_mldsa44_generate_keypair(seed);
	
	Eurydice_borrow_slice_u8 msg_slice = { .ptr = msg, .meta = msg_len };
	Eurydice_borrow_slice_u8 ctx_slice = { .ptr = ctx, .meta = ctx_len };
	
	Eurydice_arr_ec randomness = { .data = {0} };
	/*genrandom(randomness.data, sizeof(randomness.data));*/
	
	core_result_Result_48 signResult = libcrux_ml_dsa_ml_dsa_44_portable_sign(&(libcrux_keypair.signing_key), msg_slice, ctx_slice, randomness);
	
	if (signResult.tag != core_result_Ok) {
		dropbear_exit("Err from libcrux_ml_dsa_ml_dsa_44_portable_sign_mut!");
	}
	memcpy(signature, signResult.val.case_Ok.data, MLDSA44_SIGNATURE_LEN);
	m_burn(&seed, sizeof(Eurydice_arr_ec));
	m_burn(&libcrux_keypair, sizeof(libcrux_MLDSA44KeyPair));
	m_burn(&randomness, sizeof(Eurydice_arr_ec));
}

/* For reference:
	
	#define core_result_Ok 0
	#define core_result_Err 1
	typedef uint8_t core_result_Result_57_tags;
	
	typedef struct core_result_Result_41_s
	{
	  core_result_Result_57_tags tag;
	  libcrux_ml_dsa_types_VerificationError f0;
	}
	core_result_Result_41;

	typedef struct Eurydice_arr_02_s { uint8_t data[1312U]; } Eurydice_arr_02;
	typedef struct Eurydice_arr_85_s { uint8_t data[2420U]; } Eurydice_arr_85;
	
	static inline core_result_Result_41
		libcrux_ml_dsa_ml_dsa_44_portable_verify(
		  const Eurydice_arr_02 *verification_key,
		  Eurydice_borrow_slice_u8 message,
		  Eurydice_borrow_slice_u8 context,
		  const Eurydice_arr_85 *signature
		);
*/


int dropbear_mldsa44_verify(const unsigned char *msg, unsigned long msg_len, unsigned char *sig, const unsigned char *pk, const unsigned char *ctx, unsigned long ctx_len) {
	Eurydice_arr_02 pk_arr;
	memcpy(pk_arr.data, pk, MLDSA44_PUB_LEN);
	Eurydice_borrow_slice_u8 msg_slice = { .ptr = msg, .meta = msg_len };
	Eurydice_borrow_slice_u8 ctx_slice = { .ptr = ctx, .meta = ctx_len };
	Eurydice_arr_85 sig_arr;
	memcpy(sig_arr.data, sig, MLDSA44_SIGNATURE_LEN);
	core_result_Result_41 verify_result = libcrux_ml_dsa_ml_dsa_44_portable_verify(&pk_arr, msg_slice, ctx_slice, &sig_arr);
	
	return verify_result.tag == core_result_Ok ? DROPBEAR_SUCCESS : DROPBEAR_FAILURE;
}

#endif
