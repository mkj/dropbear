#ifndef DROPBEAR_BOUNDS_H_
#define DROPBEAR_BOUNDS_H_

#include "mldsa.h"

/*
 * Compile-time upper bounds for enabled public-key, private-key, and
 * signature wire blobs derived from protocol encodings rather than magic
 * constants. Each algorithm's inherent size is always defined to its actual
 * wire bound; union sizes select the maximum over enabled algorithms.
 *
 * MAX_PUBKEY_SIZE, MAX_PRIVKEY_SIZE, MAX_OSSH_PRIVKEY_SIZE, and MAX_SIG_SIZE
 * are all raw serialized blob bounds without an outer 4-byte SSH string
 * length prefix; callers that frame them as an SSH string use SSH_STRING_LEN().
 */

enum {
	/* RSA up to 4096 bits (genrsa.c / dropbearkey.c enforce bits <= 4096) */
	RSA_MAX_MODULUS_BYTES = 4096 / 8,
	RSA_MAX_EXPONENT_BYTES = 8,
	RSA_MAX_PUBKEY_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-rsa") - 1)
		+ SSH_MPINT_MAX_LEN(RSA_MAX_EXPONENT_BYTES)
		+ SSH_MPINT_MAX_LEN(RSA_MAX_MODULUS_BYTES),
	RSA_MAX_PRIVKEY_BLOB_LEN = RSA_MAX_PUBKEY_BLOB_LEN
		+ SSH_MPINT_MAX_LEN(RSA_MAX_MODULUS_BYTES)
		+ 2 * SSH_MPINT_MAX_LEN(RSA_MAX_MODULUS_BYTES / 2),
	RSA_MAX_OSSH_PRIVKEY_BLOB_LEN = RSA_MAX_PRIVKEY_BLOB_LEN
		+ SSH_MPINT_MAX_LEN(RSA_MAX_MODULUS_BYTES / 2),
	RSA_MAX_SIG_BLOB_LEN = SSH_STRING_LEN(sizeof("rsa-sha2-256") - 1)
		+ SSH_STRING_LEN(RSA_MAX_MODULUS_BYTES),

	/* DSS (1024-bit p/g/y, 160-bit q/x) */
	DSS_P_BYTES = 1024 / 8,
	DSS_Q_BYTES = 160 / 8,
	DSS_MAX_PUBKEY_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-dss") - 1)
		+ 3 * SSH_MPINT_MAX_LEN(DSS_P_BYTES)
		+ SSH_MPINT_MAX_LEN(DSS_Q_BYTES),
	DSS_MAX_PRIVKEY_BLOB_LEN = DSS_MAX_PUBKEY_BLOB_LEN
		+ SSH_MPINT_MAX_LEN(DSS_Q_BYTES),
	DSS_MAX_SIG_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-dss") - 1)
		+ SSH_STRING_LEN(2 * DSS_Q_BYTES),

	/* ECDSA up to NIST P-521 (66-byte coordinates) */
	ECDSA_P521_COORD_LEN = 66,
	ECDSA_P521_POINT_LEN = 1 + 2 * ECDSA_P521_COORD_LEN,
	ECDSA_MAX_PUBKEY_BLOB_LEN =
		SSH_STRING_LEN(sizeof("ecdsa-sha2-nistp521") - 1)
		+ SSH_STRING_LEN(sizeof("nistp521") - 1)
		+ SSH_STRING_LEN(ECDSA_P521_POINT_LEN),
	ECDSA_MAX_PRIVKEY_BLOB_LEN = ECDSA_MAX_PUBKEY_BLOB_LEN
		+ SSH_MPINT_MAX_LEN(ECDSA_P521_COORD_LEN),
	ECDSA_MAX_SIG_BLOB_LEN =
		SSH_STRING_LEN(sizeof("ecdsa-sha2-nistp521") - 1)
		+ SSH_STRING_LEN(2 * SSH_MPINT_MAX_LEN(ECDSA_P521_COORD_LEN)),

	/* Ed25519 (RFC 8709 / OpenSSH PROTOCOL.key) */
	ED25519_KEY_LEN = 32,
	ED25519_SIG_LEN = 64,
	ED25519_PUB_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-ed25519") - 1)
		+ SSH_STRING_LEN(ED25519_KEY_LEN),
	ED25519_PRIV_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-ed25519") - 1)
		+ SSH_STRING_LEN(2 * ED25519_KEY_LEN),
	ED25519_OSSH_PRIV_BLOB_LEN = ED25519_PUB_BLOB_LEN
		+ SSH_STRING_LEN(2 * ED25519_KEY_LEN),
	ED25519_SIG_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-ed25519") - 1)
		+ SSH_STRING_LEN(ED25519_SIG_LEN),

	/* Composite ssh-mldsa44-ed25519 */
	MLDSA44_ED25519_RAW_PUB_LEN = MLDSA44_PK_LEN + ED25519_KEY_LEN,
	MLDSA44_ED25519_RAW_PRIV_LEN = MLDSA_SEED_LEN + ED25519_KEY_LEN,
	MLDSA44_ED25519_RAW_SIG_LEN = MLDSA44_SIG_LEN + ED25519_SIG_LEN,
	MLDSA44_ED25519_PUB_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-mldsa44-ed25519") - 1)
		+ SSH_STRING_LEN(MLDSA44_ED25519_RAW_PUB_LEN),
	MLDSA44_ED25519_PRIV_BLOB_LEN = MLDSA44_ED25519_PUB_BLOB_LEN
		+ SSH_STRING_LEN(MLDSA44_ED25519_RAW_PRIV_LEN),
	MLDSA44_ED25519_SIG_BLOB_LEN = SSH_STRING_LEN(sizeof("ssh-mldsa44-ed25519") - 1)
		+ SSH_STRING_LEN(MLDSA44_ED25519_RAW_SIG_LEN)
};

union dropbear_max_pubkey_blob {
#if DROPBEAR_RSA
	char rsa[RSA_MAX_PUBKEY_BLOB_LEN];
#endif
#if DROPBEAR_DSS
	char dss[DSS_MAX_PUBKEY_BLOB_LEN];
#endif
#if DROPBEAR_ECDSA
	char ecdsa[ECDSA_MAX_PUBKEY_BLOB_LEN];
#endif
#if DROPBEAR_ED25519
	char ed25519[ED25519_PUB_BLOB_LEN];
#endif
#if DROPBEAR_MLDSA44_ED25519
	char mldsa44_ed25519[MLDSA44_ED25519_PUB_BLOB_LEN];
#endif
};

union dropbear_max_privkey_blob {
#if DROPBEAR_RSA
	char rsa[RSA_MAX_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_DSS
	char dss[DSS_MAX_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_ECDSA
	char ecdsa[ECDSA_MAX_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_ED25519
	char ed25519[ED25519_PRIV_BLOB_LEN];
#endif
#if DROPBEAR_MLDSA44_ED25519
	char mldsa44_ed25519[MLDSA44_ED25519_PRIV_BLOB_LEN];
#endif
};

union dropbear_max_ossh_privkey_blob {
#if DROPBEAR_RSA
	char rsa[RSA_MAX_OSSH_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_DSS
	char dss[DSS_MAX_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_ECDSA
	char ecdsa[ECDSA_MAX_PRIVKEY_BLOB_LEN];
#endif
#if DROPBEAR_ED25519
	char ed25519[ED25519_OSSH_PRIV_BLOB_LEN];
#endif
#if DROPBEAR_MLDSA44_ED25519
	char mldsa44_ed25519[MLDSA44_ED25519_PRIV_BLOB_LEN];
#endif
};

union dropbear_max_sig_blob {
#if DROPBEAR_RSA
	char rsa[RSA_MAX_SIG_BLOB_LEN];
#endif
#if DROPBEAR_DSS
	char dss[DSS_MAX_SIG_BLOB_LEN];
#endif
#if DROPBEAR_ECDSA
	char ecdsa[ECDSA_MAX_SIG_BLOB_LEN];
#endif
#if DROPBEAR_ED25519
	char ed25519[ED25519_SIG_BLOB_LEN];
#endif
#if DROPBEAR_MLDSA44_ED25519
	char mldsa44_ed25519[MLDSA44_ED25519_SIG_BLOB_LEN];
#endif
};

enum {
	MAX_PUBKEY_SIZE = sizeof(union dropbear_max_pubkey_blob),
	MAX_PRIVKEY_SIZE = sizeof(union dropbear_max_privkey_blob),
	MAX_OSSH_PRIVKEY_SIZE = sizeof(union dropbear_max_ossh_privkey_blob),
	MAX_SIG_SIZE = sizeof(union dropbear_max_sig_blob)
};

#endif /* DROPBEAR_BOUNDS_H_ */
