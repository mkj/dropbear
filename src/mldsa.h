#ifndef DROPBEAR_MLDSA_H_
#define DROPBEAR_MLDSA_H_

/* FIPS 204 ML-DSA-44 / ML-DSA-87 primitive parameter lengths. */
enum {
	MLDSA_SEED_LEN = 32,

	MLDSA44_PK_LEN = 1312,
	MLDSA44_SK_LEN = 2560,
	MLDSA44_SIG_LEN = 2420,

	MLDSA87_PK_LEN = 2592,
	MLDSA87_SK_LEN = 4896,
	MLDSA87_SIG_LEN = 4627
};

#if DROPBEAR_MLDSA44_DEP

void dropbear_mldsa44_keypair_from_seed(
	const unsigned char seed[MLDSA_SEED_LEN],
	unsigned char pk[MLDSA44_PK_LEN],
	unsigned char sk[MLDSA44_SK_LEN]);
int dropbear_mldsa44_sign(const unsigned char sk[MLDSA44_SK_LEN],
	const unsigned char *msg, unsigned int msg_len,
	const unsigned char *ctx, unsigned int ctx_len,
	unsigned char sig[MLDSA44_SIG_LEN]);
int dropbear_mldsa44_verify(const unsigned char pk[MLDSA44_PK_LEN],
	const unsigned char *msg, unsigned int msg_len,
	const unsigned char *ctx, unsigned int ctx_len,
	const unsigned char sig[MLDSA44_SIG_LEN]);

#endif /* DROPBEAR_MLDSA44_DEP */

#if DROPBEAR_MLDSA87_DEP

void dropbear_mldsa87_keypair_from_seed(
	const unsigned char seed[MLDSA_SEED_LEN],
	unsigned char pk[MLDSA87_PK_LEN],
	unsigned char sk[MLDSA87_SK_LEN]);
int dropbear_mldsa87_sign(const unsigned char sk[MLDSA87_SK_LEN],
	const unsigned char *msg, unsigned int msg_len,
	const unsigned char *ctx, unsigned int ctx_len,
	unsigned char sig[MLDSA87_SIG_LEN]);
int dropbear_mldsa87_verify(const unsigned char pk[MLDSA87_PK_LEN],
	const unsigned char *msg, unsigned int msg_len,
	const unsigned char *ctx, unsigned int ctx_len,
	const unsigned char sig[MLDSA87_SIG_LEN]);

#endif /* DROPBEAR_MLDSA87_DEP */

#endif /* DROPBEAR_MLDSA_H_ */
