#ifndef DROPBEAR_COMPSIG_MLDSA87_P384_H_
#define DROPBEAR_COMPSIG_MLDSA87_P384_H_

#include "includes.h"
#include "buffer.h"
#include "mldsa.h"
#include "ecc.h"

#if DROPBEAR_MLDSA87_P384

#define COMPSIG_SIG_NAME_87_P384 "ssh-mldsa87-p384"
#define COMPSIG_SIG_NAME_87_P384_LEN \
	((unsigned int)(sizeof(COMPSIG_SIG_NAME_87_P384) - 1))
#define COMPSIG_LABEL_87_P384 "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
#define COMPSIG_LABEL_87_P384_LEN \
	((unsigned int)(sizeof(COMPSIG_LABEL_87_P384) - 1))

typedef struct dropbear_MLDSA87_P384_Key {
	unsigned char mldsa_pk[MLDSA87_PK_LEN];
	unsigned char mldsa_sk[MLDSA87_SK_LEN];
	unsigned char mldsa_seed[MLDSA_SEED_LEN];
	ecc_key *ecdsa_key;
	int has_priv;
} dropbear_mldsa87_p384_key;

dropbear_mldsa87_p384_key *gen_mldsa87_p384_priv_key(void);
int buf_get_mldsa87_p384_pub_key(buffer *buf,
	dropbear_mldsa87_p384_key *key);
int buf_get_mldsa87_p384_priv_key(buffer *buf,
	dropbear_mldsa87_p384_key *key);
void buf_put_mldsa87_p384_pub_key(buffer *buf,
	const dropbear_mldsa87_p384_key *key);
void buf_put_mldsa87_p384_priv_key(buffer *buf,
	const dropbear_mldsa87_p384_key *key);
void mldsa87_p384_key_free(dropbear_mldsa87_p384_key *key);
void buf_put_mldsa87_p384_sign(buffer *buf,
	const dropbear_mldsa87_p384_key *key, const buffer *data_buf);
#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa87_p384_verify(buffer *buf,
	const dropbear_mldsa87_p384_key *key, const buffer *data_buf);
#endif

#endif /* DROPBEAR_MLDSA87_P384 */

#endif /* DROPBEAR_COMPSIG_MLDSA87_P384_H_ */
