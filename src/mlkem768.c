/*
 * Copyright (c) 2023 Markus Friedl.  All rights reserved.
 * Copyright (c) 2025 Loganaden Velvindron. All rights reserved.
 * Copyright (c) 2025 Jaykishan Mutkawoa. All rights reserved.
 * Copyright (c) 2025 Keshwarsingh "Kavish" Nadan. All rights reserved.
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "includes.h"
#include "kex.h"

#if DROPBEAR_MLKEM768

#include "dbutil.h"
#include "compat.h"
#include "mlkem768.h"
#include "dbrandom.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif

#include "libcrux_mlkem768.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static_assert(sizeof(((Eurydice_arr_c7 *)0)->data) == 64U,
	"mlkem768 keypair seed len");
static_assert(sizeof(((Eurydice_arr_ec *)0)->data) == crypto_kem_mlkem768_BYTES
	&& alignof(Eurydice_arr_ec) == 1U,
	"mlkem768 shared secret / enc seed layout");
static_assert(sizeof(((Eurydice_arr_5f *)0)->data) == crypto_kem_mlkem768_PUBLICKEYBYTES
	&& alignof(Eurydice_arr_5f) == 1U,
	"mlkem768 pk layout");
static_assert(sizeof(((Eurydice_arr_7d *)0)->data) == crypto_kem_mlkem768_SECRETKEYBYTES
	&& alignof(Eurydice_arr_7d) == 1U,
	"mlkem768 sk layout");
static_assert(sizeof(((Eurydice_arr_2b *)0)->data) == crypto_kem_mlkem768_CIPHERTEXTBYTES
	&& alignof(Eurydice_arr_2b) == 1U,
	"mlkem768 ct layout");

int
crypto_kem_mlkem768_keypair(unsigned char *pk, unsigned char *sk)
{
	Eurydice_arr_c7 rnd;
	libcrux_ml_kem_mlkem768_MlKem768KeyPair keypair;

	genrandom(rnd.data, sizeof(rnd.data));
	keypair = libcrux_ml_kem_mlkem768_portable_generate_key_pair(rnd);
	memcpy(pk, keypair.pk.data, crypto_kem_mlkem768_PUBLICKEYBYTES);
	memcpy(sk, keypair.sk.data, crypto_kem_mlkem768_SECRETKEYBYTES);
	m_burn(&rnd, sizeof(rnd));
	m_burn(&keypair, sizeof(keypair));
	return 0;
}

int
crypto_kem_mlkem768_enc(unsigned char *c, unsigned char *k,
	const unsigned char *pk)
{
	Eurydice_arr_ec rnd;
	tuple_f4 enc;

	/* Encapsulation key check (modulus check), FIPS 203 section 7.2.
	 * draft-ietf-sshm-mlkem-hybrid-kex requires the server to perform it
	 * and abort the key exchange before producing a ciphertext. */
	if (!libcrux_ml_kem_mlkem768_portable_validate_public_key(
			(const Eurydice_arr_5f *)pk)) {
		return -1;
	}
	/* generate and encrypt KEM key with client key */
	genrandom(rnd.data, sizeof(rnd.data));
	enc = libcrux_ml_kem_mlkem768_portable_encapsulate(
		(const Eurydice_arr_5f *)pk, rnd);
	memcpy(c, enc.fst.data, sizeof(enc.fst.data));
	memcpy(k, enc.snd.data, sizeof(enc.snd.data));

	m_burn(&rnd, sizeof(rnd));
	m_burn(&enc, sizeof(enc));
	return 0;
}

int
crypto_kem_mlkem768_dec(unsigned char *k, const unsigned char *c,
	const unsigned char *sk)
{
	Eurydice_arr_ec ss;

	ss = libcrux_ml_kem_mlkem768_portable_decapsulate(
		(const Eurydice_arr_7d *)sk, (const Eurydice_arr_2b *)c);
	memcpy(k, ss.data, sizeof(ss.data));

	m_burn(&ss, sizeof(ss));
	return 0;
}

#endif /* DROPBEAR_MLKEM768 */
