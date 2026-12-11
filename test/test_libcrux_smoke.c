#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "mlkem768.h"
#include "mldsa.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif

#include "libcrux_core.h"

#if DROPBEAR_MLKEM768
#include "libcrux_mlkem768.h"
#endif

#if DROPBEAR_MLDSA44_DEP || DROPBEAR_MLDSA87_DEP
#include "libcrux_mldsa.h"
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

int main(void) {
#if DROPBEAR_MLKEM768
	{
		Eurydice_arr_c7 kp_seed = { .data = { 1 } };
		Eurydice_arr_ec enc_seed = { .data = { 2 } };
		libcrux_ml_kem_mlkem768_MlKem768KeyPair kp;
		tuple_f4 enc;
		Eurydice_arr_ec ss_dec;

		assert(sizeof(kp.pk.data) == crypto_kem_mlkem768_PUBLICKEYBYTES);
		assert(sizeof(kp.sk.data) == crypto_kem_mlkem768_SECRETKEYBYTES);
		assert(sizeof(enc.fst.data) == crypto_kem_mlkem768_CIPHERTEXTBYTES);
		assert(sizeof(enc.snd.data) == crypto_kem_mlkem768_BYTES);

		kp = libcrux_ml_kem_mlkem768_portable_generate_key_pair(kp_seed);
		assert(libcrux_ml_kem_mlkem768_portable_validate_public_key(&kp.pk));
		enc = libcrux_ml_kem_mlkem768_portable_encapsulate(&kp.pk, enc_seed);
		ss_dec = libcrux_ml_kem_mlkem768_portable_decapsulate(&kp.sk, &enc.fst);
		assert(memcmp(enc.snd.data, ss_dec.data, crypto_kem_mlkem768_BYTES) == 0);
	}
#endif

#if DROPBEAR_MLDSA44_DEP
	{
		static const uint8_t msg[] = "dropbear-mldsa44-smoke";
		static const uint8_t ctx[] = "ctx44";
		Eurydice_arr_ec seed = { .data = { 3 } };
		Eurydice_arr_ec sign_rnd = { .data = { 4 } };
		Eurydice_arr_10 sk;
		Eurydice_arr_02 pk;
		Eurydice_arr_85 sig;
		Eurydice_borrow_slice_u8 m_sl = { msg, sizeof(msg) - 1 };
		Eurydice_borrow_slice_u8 c_sl = { ctx, sizeof(ctx) - 1 };

		assert(sizeof(pk.data) == MLDSA44_PK_LEN);
		assert(sizeof(sk.data) == MLDSA44_SK_LEN);
		assert(sizeof(sig.data) == MLDSA44_SIG_LEN);

		memset(&sk, 0, sizeof(sk));
		memset(&pk, 0, sizeof(pk));
		memset(&sig, 0, sizeof(sig));
		libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair_mut(seed, &sk, &pk);
		assert(libcrux_ml_dsa_ml_dsa_44_portable_sign_mut(&sk, m_sl, c_sl, sign_rnd, &sig).tag == core_result_Ok);
		assert(libcrux_ml_dsa_ml_dsa_44_portable_verify(&pk, m_sl, c_sl, &sig).tag == core_result_Ok);
		sig.data[0] ^= 0x01U;
		assert(libcrux_ml_dsa_ml_dsa_44_portable_verify(&pk, m_sl, c_sl, &sig).tag == core_result_Err);
	}
#endif

#if DROPBEAR_MLDSA87_DEP
	{
		static const uint8_t msg[] = "dropbear-mldsa87-smoke";
		static const uint8_t ctx[] = "ctx87";
		Eurydice_arr_ec seed = { .data = { 5 } };
		Eurydice_arr_ec sign_rnd = { .data = { 6 } };
		Eurydice_arr_e2 sk;
		Eurydice_arr_43 pk;
		Eurydice_arr_93 sig;
		Eurydice_borrow_slice_u8 m_sl = { msg, sizeof(msg) - 1 };
		Eurydice_borrow_slice_u8 c_sl = { ctx, sizeof(ctx) - 1 };

		assert(sizeof(pk.data) == MLDSA87_PK_LEN);
		assert(sizeof(sk.data) == MLDSA87_SK_LEN);
		assert(sizeof(sig.data) == MLDSA87_SIG_LEN);

		memset(&sk, 0, sizeof(sk));
		memset(&pk, 0, sizeof(pk));
		memset(&sig, 0, sizeof(sig));
		libcrux_ml_dsa_ml_dsa_87_portable_generate_key_pair_mut(seed, &sk, &pk);
		assert(libcrux_ml_dsa_ml_dsa_87_portable_sign_mut(&sk, m_sl, c_sl, sign_rnd, &sig).tag == core_result_Ok);
		assert(libcrux_ml_dsa_ml_dsa_87_portable_verify(&pk, m_sl, c_sl, &sig).tag == core_result_Ok);
		sig.data[0] ^= 0x01U;
		assert(libcrux_ml_dsa_ml_dsa_87_portable_verify(&pk, m_sl, c_sl, &sig).tag == core_result_Err);
	}
#endif

	return 0;
}
