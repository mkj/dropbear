/*
 * Dropbear glue over celabshq/libcrux ML-DSA-44 and ML-DSA-87 primitives.
 */

#include "includes.h"
#include "dbutil.h"
#include "dbrandom.h"
#include "mldsa.h"

#if DROPBEAR_MLDSA_DEP

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif

#include "libcrux_mldsa.h"

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static_assert(sizeof(((Eurydice_arr_ec *)0)->data) == MLDSA_SEED_LEN,
	"mldsa seed len");
#if DROPBEAR_MLDSA44_DEP
static_assert(sizeof(((Eurydice_arr_02 *)0)->data) == MLDSA44_PK_LEN
	&& alignof(Eurydice_arr_02) == 1U,
	"mldsa44 pk layout");
static_assert(sizeof(((Eurydice_arr_10 *)0)->data) == MLDSA44_SK_LEN
	&& alignof(Eurydice_arr_10) == 1U,
	"mldsa44 sk layout");
static_assert(sizeof(((Eurydice_arr_85 *)0)->data) == MLDSA44_SIG_LEN
	&& alignof(Eurydice_arr_85) == 1U,
	"mldsa44 sig layout");
#endif
#if DROPBEAR_MLDSA87_DEP
static_assert(sizeof(((Eurydice_arr_43 *)0)->data) == MLDSA87_PK_LEN
	&& alignof(Eurydice_arr_43) == 1U,
	"mldsa87 pk layout");
static_assert(sizeof(((Eurydice_arr_e2 *)0)->data) == MLDSA87_SK_LEN
	&& alignof(Eurydice_arr_e2) == 1U,
	"mldsa87 sk layout");
static_assert(sizeof(((Eurydice_arr_93 *)0)->data) == MLDSA87_SIG_LEN
	&& alignof(Eurydice_arr_93) == 1U,
	"mldsa87 sig layout");
#endif

#define DEFINE_LIBCRUX_MLDSA(BITS, PK_TYPE, SK_TYPE, SIG_TYPE,		\
		PK_LEN, SK_LEN, SIG_LEN, GEN_FN, SIGN_FN, VERIFY_FN)	\
void dropbear_mldsa##BITS##_keypair_from_seed(				\
	const unsigned char seed[MLDSA_SEED_LEN],			\
	unsigned char pk[PK_LEN],					\
	unsigned char sk[SK_LEN]) {					\
	Eurydice_arr_ec seed_arr;					\
									\
	memcpy(seed_arr.data, seed, MLDSA_SEED_LEN);			\
	memset(pk, 0, (PK_LEN));					\
	memset(sk, 0, (SK_LEN));					\
	GEN_FN(seed_arr, (SK_TYPE *)sk, (PK_TYPE *)pk);			\
	m_burn(&seed_arr, sizeof(seed_arr));				\
}									\
									\
int dropbear_mldsa##BITS##_sign(const unsigned char sk[SK_LEN],		\
	const unsigned char *msg, unsigned int msg_len,			\
	const unsigned char *ctx, unsigned int ctx_len,			\
	unsigned char sig[SIG_LEN]) {					\
	Eurydice_arr_ec rnd_arr;					\
	Eurydice_borrow_slice_u8 msg_sl;				\
	Eurydice_borrow_slice_u8 ctx_sl;				\
	core_result_Result_53 res;					\
	int ret = DROPBEAR_FAILURE;					\
									\
	if (ctx_len > 255U || (msg_len > 0U && msg == NULL)		\
		|| (ctx_len > 0U && ctx == NULL)) {			\
		return DROPBEAR_FAILURE;				\
	}								\
									\
	memset(sig, 0, (SIG_LEN));					\
	genrandom(rnd_arr.data, sizeof(rnd_arr.data));			\
	msg_sl.ptr = msg;						\
	msg_sl.meta = (size_t)msg_len;					\
	ctx_sl.ptr = ctx;						\
	ctx_sl.meta = (size_t)ctx_len;					\
									\
	res = SIGN_FN((const SK_TYPE *)sk, msg_sl, ctx_sl,		\
		rnd_arr, (SIG_TYPE *)sig);				\
	if (res.tag == core_result_Ok) {				\
		ret = DROPBEAR_SUCCESS;					\
	} else {							\
		m_burn(sig, (SIG_LEN));					\
	}								\
									\
	m_burn(&rnd_arr, sizeof(rnd_arr));				\
	return ret;							\
}									\
									\
int dropbear_mldsa##BITS##_verify(const unsigned char pk[PK_LEN],	\
	const unsigned char *msg, unsigned int msg_len,			\
	const unsigned char *ctx, unsigned int ctx_len,			\
	const unsigned char sig[SIG_LEN]) {				\
	Eurydice_borrow_slice_u8 msg_sl;				\
	Eurydice_borrow_slice_u8 ctx_sl;				\
	core_result_Result_41 res;					\
									\
	if (ctx_len > 255U || (msg_len > 0U && msg == NULL)		\
		|| (ctx_len > 0U && ctx == NULL)) {			\
		return DROPBEAR_FAILURE;				\
	}								\
									\
	msg_sl.ptr = msg;						\
	msg_sl.meta = (size_t)msg_len;					\
	ctx_sl.ptr = ctx;						\
	ctx_sl.meta = (size_t)ctx_len;					\
									\
	res = VERIFY_FN((const PK_TYPE *)pk, msg_sl, ctx_sl,		\
		(const SIG_TYPE *)sig);					\
	return (res.tag == core_result_Ok) ? DROPBEAR_SUCCESS : DROPBEAR_FAILURE; \
}

#if DROPBEAR_MLDSA44_DEP
DEFINE_LIBCRUX_MLDSA(44,
	Eurydice_arr_02, Eurydice_arr_10, Eurydice_arr_85,
	MLDSA44_PK_LEN, MLDSA44_SK_LEN, MLDSA44_SIG_LEN,
	libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair_mut,
	libcrux_ml_dsa_ml_dsa_44_portable_sign_mut,
	libcrux_ml_dsa_ml_dsa_44_portable_verify)
#endif

#if DROPBEAR_MLDSA87_DEP
DEFINE_LIBCRUX_MLDSA(87,
	Eurydice_arr_43, Eurydice_arr_e2, Eurydice_arr_93,
	MLDSA87_PK_LEN, MLDSA87_SK_LEN, MLDSA87_SIG_LEN,
	libcrux_ml_dsa_ml_dsa_87_portable_generate_key_pair_mut,
	libcrux_ml_dsa_ml_dsa_87_portable_sign_mut,
	libcrux_ml_dsa_ml_dsa_87_portable_verify)
#endif

#undef DEFINE_LIBCRUX_MLDSA

#endif /* DROPBEAR_MLDSA_DEP */
