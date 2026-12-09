#ifndef DROPBEAR_COMPSIG_MLDSA44_ED25519_H_
#define DROPBEAR_COMPSIG_MLDSA44_ED25519_H_

#include "includes.h"
#include "buffer.h"
#include "mldsa.h"
#include "ed25519.h"

#if DROPBEAR_MLDSA44_ED25519

#define COMPSIG_SIG_NAME_44_ED25519 "ssh-mldsa44-ed25519"
#define COMPSIG_SIG_NAME_44_ED25519_LEN \
	((unsigned int)(sizeof(COMPSIG_SIG_NAME_44_ED25519) - 1))
#define COMPSIG_LABEL_44_ED25519 "COMPSIG-MLDSA44-Ed25519-SHA512"
#define COMPSIG_LABEL_44_ED25519_LEN \
	((unsigned int)(sizeof(COMPSIG_LABEL_44_ED25519) - 1))

typedef struct dropbear_MLDSA44_ED25519_Key {
	unsigned char mldsa_pk[MLDSA44_PK_LEN];
	unsigned char mldsa_sk[MLDSA44_SK_LEN];
	unsigned char mldsa_seed[MLDSA_SEED_LEN];
	dropbear_ed25519_key ed25519;
	int has_priv;
} dropbear_mldsa44_ed25519_key;

dropbear_mldsa44_ed25519_key *gen_mldsa44_ed25519_priv_key(void);
int buf_get_mldsa44_ed25519_pub_key(buffer *buf,
	dropbear_mldsa44_ed25519_key *key);
int buf_get_mldsa44_ed25519_priv_key(buffer *buf,
	dropbear_mldsa44_ed25519_key *key);
void buf_put_mldsa44_ed25519_pub_key(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key);
void buf_put_mldsa44_ed25519_priv_key(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key);
void mldsa44_ed25519_key_free(dropbear_mldsa44_ed25519_key *key);
void buf_put_mldsa44_ed25519_sign(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf);
#if DROPBEAR_SIGNKEY_VERIFY
int buf_mldsa44_ed25519_verify(buffer *buf,
	const dropbear_mldsa44_ed25519_key *key, const buffer *data_buf);
#endif

#endif /* DROPBEAR_MLDSA44_ED25519 */

#endif /* DROPBEAR_COMPSIG_MLDSA44_ED25519_H_ */
