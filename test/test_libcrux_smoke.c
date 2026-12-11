#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "mlkem768.h"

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

	return 0;
}
