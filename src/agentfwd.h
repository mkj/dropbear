/*
 * Dropbear - a SSH2 server
 * 
 * Copyright (c) 2002,2003 Matt Johnston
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
#ifndef DROPBEAR_AGENTFWD_H_
#define DROPBEAR_AGENTFWD_H_

#include "includes.h"
#include "chansession.h"
#include "channel.h"
#include "auth.h"
#include "list.h"

#if DROPBEAR_CLI_AGENTFWD

/* From OpenSSH authfd.h */
#define SSH_AGENT_RSA_SHA2_256          0x02

/*
 * RFC 9987 Section 5 / 5.5 / 5.6 SSH agent response bounds (excluding the
 * outer 4-byte message length prefix read before MAX_AGENT_REPLY check).
 * RFC 9987 does not mandate key-count or comment limits; these are Dropbear's
 * resource-protection bounds for SSH_AGENT_IDENTITIES_ANSWER and
 * SSH_AGENT_SIGN_RESPONSE.
 */
#define MAX_AGENT_KEYS 16
#define MAX_AGENT_COMMENT_LEN 256
#define MAX_AGENT_IDENTITIES_LEN \
	(1 + 4 + MAX_AGENT_KEYS * (SSH_STRING_LEN(MAX_PUBKEY_SIZE) + SSH_STRING_LEN(MAX_AGENT_COMMENT_LEN)))
#define MAX_AGENT_SIGN_RESP_LEN (1 + SSH_STRING_LEN(MAX_SIG_SIZE))
#define MAX_AGENT_REPLY MAX(MAX_AGENT_IDENTITIES_LEN, MAX_AGENT_SIGN_RESP_LEN)

/* client functions */
void cli_load_agent_keys(m_list * ret_list);
void agent_buf_sign(buffer *sigblob, sign_key *key, 
		const buffer *data_buf, enum signature_type type);
void cli_setup_agent(const struct Channel *channel);

#ifdef __hpux
#define seteuid(a)       setresuid(-1, (a), -1)
#define setegid(a)       setresgid(-1, (a), -1)
#endif

extern const struct ChanType cli_chan_agent;

#endif /* DROPBEAR_CLI_AGENTFWD */

#if DROPBEAR_SVR_AGENTFWD

int svr_agentreq(struct ChanSess * chansess);
void svr_agentcleanup(struct ChanSess * chansess);
void svr_agentset(const struct ChanSess *chansess);

#endif /* DROPBEAR_SVR_AGENTFWD */

#endif /* DROPBEAR_AGENTFWD_H_ */
