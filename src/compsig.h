#ifndef DROPBEAR_COMPSIG_H_
#define DROPBEAR_COMPSIG_H_

#include "includes.h"
#include "buffer.h"

#if DROPBEAR_COMPSIG_DEP

#define COMPSIG_M_PRIME_PREFIX "CompositeAlgorithmSignatures2025"
#define COMPSIG_M_PRIME_PREFIX_LEN \
	((unsigned int)(sizeof(COMPSIG_M_PRIME_PREFIX) - 1))
#define COMPSIG_M_PRIME_HASH_LEN 64U
#define COMPSIG_M_PRIME_LEN(label_len) \
	(COMPSIG_M_PRIME_PREFIX_LEN + (label_len) + 1U + COMPSIG_M_PRIME_HASH_LEN)

int compsig_buf_expect_str(buffer *buf, const char *expected,
	unsigned int expected_len);

int compsig_build_m_prime(const char *label, unsigned int label_len,
	const unsigned char *msg, unsigned int msg_len,
	unsigned char *out, unsigned int out_size, unsigned int *out_len);

#endif /* DROPBEAR_COMPSIG_DEP */

#endif /* DROPBEAR_COMPSIG_H_ */
