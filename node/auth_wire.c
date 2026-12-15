/* A login's question and its verdict between hosts. node/auth.h; the layout
 * is node/login_wire.situ's. */

#include "auth.h"

#include <string.h>

#include "../constant_time/constant_time.h"
#include "../wire/generated/login_wire.h"
#include "../wire/generated/login_wire_build.h"

#define QUESTION_MAX FZN_AUTH_WIRE_MAX

/* `len` bytes as a word of at most `max`, NUL ended: 1, or 0 for one with a
 * NUL in it, which the words here never have. */
static int word_kept(char *out, size_t max, const uint8_t *from, size_t len)
{
	if (len > max || memchr(from, '\0', len))
		return 0;
	memcpy(out, from, len);
	out[len] = '\0';
	return 1;
}

static uint32_t length(const char *word)
{
	return (uint32_t)strlen(word);
}

size_t fzn_node_auth_question_write(const fzn_node_auth_question_t *q, uint8_t *out, size_t cap)
{
	uint8_t proof[QUESTION_MAX], body[QUESTION_MAX];
	const uint8_t *audience;
	uint32_t n = 0, b = 0, wrote = 0, a_len;
	situ_err_t err = SITU_ERR_BOUNDS;

	if (!q || !out || !q->audience || !q->method || !q->principal || !q->credential)
		return 0;
	audience = (const uint8_t *)q->audience;
	a_len = length(q->audience);
	if (!strcmp(q->method, "password")) {
		if (fzn_login_wire_password_build(proof, sizeof(proof), (const uint8_t *)q->principal,
		                                  length(q->principal), q->credential,
		                                  (uint32_t)q->credential_len, &n)
		    == SITU_OK)
			err = fzn_login_wire_question_build_password(body, sizeof(body), audience, a_len, proof, n, &b);
	} else if (!strcmp(q->method, "challenge")) {
		if (q->form && q->challenge
		    && fzn_login_wire_challenge_build(proof, sizeof(proof), (const uint8_t *)q->principal,
		                                      length(q->principal), (const uint8_t *)q->form,
		                                      length(q->form), q->challenge, (uint32_t)q->challenge_len,
		                                      q->credential, (uint32_t)q->credential_len, &n)
		               == SITU_OK)
			err = fzn_login_wire_question_build_challenge(body, sizeof(body), audience, a_len, proof, n,
			                                              &b);
	} else if (q->credential_len == FZN_PUBKEY_LEN
	           && fzn_login_wire_proved_build(proof, sizeof(proof), q->credential, &n) == SITU_OK) {
		if (!strcmp(q->method, "key"))
			err = fzn_login_wire_question_build_key(body, sizeof(body), audience, a_len, proof, n, &b);
		else if (!strcmp(q->method, "certificate"))
			err = fzn_login_wire_question_build_certificate(body, sizeof(body), audience, a_len, proof, n,
			                                                &b);
	}
	if (err == SITU_OK && q->guesser) {
		err = fzn_login_wire_asked_by_build(proof, sizeof(proof), q->guesser, body, b, &n);
		if (err == SITU_OK)
			err = fzn_login_wire_message_build_asked_by(out, cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap,
			                                            proof, n, &wrote);
	} else if (err == SITU_OK) {
		err = fzn_login_wire_message_build_question(out, cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap, body,
		                                            b, &wrote);
	}
	fzn_wipe(proof, sizeof(proof));
	fzn_wipe(body, sizeof(body));
	return err == SITU_OK ? wrote : 0u;
}

/* THE MESSAGE IN `in`, copied to `copy` and checked whole: its view, or 0. */
static int message(const uint8_t *in, size_t len, uint8_t copy[QUESTION_MAX], situ_msg_t *m, situ_view_t *v)
{
	uint32_t need = 0;

	/* ITS LENGTH IS EXACTLY the datagram's: bytes past its end are no part
	 * of any question. */
	if (!in || !len || len > QUESTION_MAX
	    || fzn_login_wire_message_required(in, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	memcpy(copy, in, len);
	situ_msg_init(m, copy, (uint32_t)len);
	return fzn_login_wire_message_view(m, 0u, (uint32_t)len, v) == SITU_OK
	       && fzn_login_wire_message_validate(*v) == SITU_OK;
}

int fzn_node_auth_question_read(const uint8_t *in, size_t len, fzn_node_auth_asked_t *a)
{
	uint8_t copy[QUESTION_MAX];
	situ_msg_t m;
	situ_view_t v, q, p, by;
	const uint8_t *credential = NULL;
	size_t n = 0;
	int ok = 0;

	if (!a)
		return 0;
	memset(a, 0, sizeof(*a));
	if (!message(in, len, copy, &m, &v))
		goto done;
	if (fzn_login_wire_message_op_get(v) == FZN_LOGIN_WIRE_OP_ASKED_BY) {
		if (fzn_login_wire_message_body_asked_by_view(v, &by) != SITU_OK
		    || fzn_login_wire_asked_by_question_view(by, &q) != SITU_OK)
			goto done;
		memcpy(a->guesser, fzn_login_wire_asked_by_guesser_ptr(by), sizeof(a->guesser));
		a->q.guesser = a->guesser;
	} else if (fzn_login_wire_message_op_get(v) != FZN_LOGIN_WIRE_OP_QUESTION
	           || fzn_login_wire_message_body_question_view(v, &q) != SITU_OK) {
		goto done;
	}
	if ( !word_kept(a->audience, FZN_AUTH_AUDIENCE_MAX, fzn_login_wire_question_audience_ptr(q),
	                  fzn_login_wire_question_audience_len_get(q)))
		goto done;
	a->q.audience = a->audience;
	a->q.principal = a->principal;
	switch (fzn_login_wire_question_method_get(q)) {
	case FZN_LOGIN_WIRE_METHOD_PASSWORD:
		if (fzn_login_wire_question_by_password_view(q, &p) != SITU_OK
		    || !word_kept(a->principal, FZN_AUTH_PRINCIPAL_MAX, fzn_login_wire_password_principal_ptr(p),
		                  fzn_login_wire_password_principal_len_get(p)))
			goto done;
		a->q.method = "password";
		credential = fzn_login_wire_password_password_ptr(p);
		n = fzn_login_wire_password_password_len_get(p);
		break;
	case FZN_LOGIN_WIRE_METHOD_CHALLENGE:
		if (fzn_login_wire_question_by_challenge_view(q, &p) != SITU_OK
		    || !word_kept(a->principal, FZN_AUTH_PRINCIPAL_MAX, fzn_login_wire_challenge_principal_ptr(p),
		                  fzn_login_wire_challenge_principal_len_get(p))
		    || !word_kept(a->form, FZN_AUTH_FORM_MAX, fzn_login_wire_challenge_form_ptr(p),
		                  fzn_login_wire_challenge_form_len_get(p)))
			goto done;
		a->q.method = "challenge";
		a->q.form = a->form;
		a->q.challenge_len = fzn_login_wire_challenge_challenge_len_get(p);
		memcpy(a->challenge, fzn_login_wire_challenge_challenge_ptr(p), a->q.challenge_len);
		a->q.challenge = a->challenge;
		credential = fzn_login_wire_challenge_answer_ptr(p);
		n = fzn_login_wire_challenge_answer_len_get(p);
		break;
	case FZN_LOGIN_WIRE_METHOD_KEY:
		if (fzn_login_wire_question_by_key_view(q, &p) != SITU_OK)
			goto done;
		a->q.method = "key";
		credential = fzn_login_wire_proved_key_ptr(p);
		n = FZN_PUBKEY_LEN;
		break;
	case FZN_LOGIN_WIRE_METHOD_CERTIFICATE:
		if (fzn_login_wire_question_by_certificate_view(q, &p) != SITU_OK)
			goto done;
		a->q.method = "certificate";
		credential = fzn_login_wire_proved_key_ptr(p);
		n = FZN_PUBKEY_LEN;
		break;
	default:
		goto done;
	}
	if (n > sizeof(a->credential))
		goto done;
	memcpy(a->credential, credential, n);
	a->q.credential = a->credential;
	a->q.credential_len = n;
	ok = 1;
done:
	fzn_wipe(copy, sizeof(copy));
	if (!ok)
		fzn_wipe(a, sizeof(*a));
	return ok;
}

size_t fzn_node_auth_verdict_write(const fzn_node_auth_verdict_t *v, uint8_t *out, size_t cap)
{
	uint8_t body[QUESTION_MAX];
	const uint32_t room = cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap;
	uint32_t b = 0, wrote = 0;
	situ_err_t err;

	if (!v || !out)
		return 0;
	if (v->busy) {
		err = fzn_login_wire_busy_build(body, sizeof(body), (uint16_t)(v->busy > 65535u ? 65535u : v->busy),
		                                v->decider, &b);
		if (err == SITU_OK)
			err = fzn_login_wire_message_build_busy(out, room, body, b, &wrote);
	} else if (!v->admit) {
		err = fzn_login_wire_refuse_build(body, sizeof(body), (const uint8_t *)v->why, length(v->why),
		                                  v->decider, &b);
		if (err == SITU_OK)
			err = fzn_login_wire_message_build_refuse(out, room, body, b, &wrote);
	} else {
		err = fzn_login_wire_admit_build(body, sizeof(body), (const uint8_t *)v->principal,
		                                 length(v->principal), (const uint8_t *)v->source, length(v->source),
		                                 v->decider, (const uint8_t *)v->attributes, length(v->attributes),
		                                 v->proof, (uint32_t)v->proof_len, &b);
		if (err == SITU_OK)
			err = fzn_login_wire_message_build_admit(out, room, body, b, &wrote);
	}
	fzn_wipe(body, sizeof(body));
	return err == SITU_OK ? wrote : 0u;
}

int fzn_node_auth_verdict_read(const uint8_t *in, size_t len, fzn_node_auth_verdict_t *v)
{
	uint8_t copy[QUESTION_MAX];
	situ_msg_t m;
	situ_view_t mv, b;
	int ok = 0;

	if (!v)
		return 0;
	memset(v, 0, sizeof(*v));
	if (!message(in, len, copy, &m, &mv))
		goto done;
	switch (fzn_login_wire_message_op_get(mv)) {
	case FZN_LOGIN_WIRE_OP_BUSY:
		if (fzn_login_wire_message_body_busy_view(mv, &b) != SITU_OK)
			break;
		v->busy = fzn_login_wire_busy_seconds_get(b);
		memcpy(v->decider, fzn_login_wire_busy_decider_ptr(b), FZN_PUBKEY_LEN);
		ok = 1;
		break;
	case FZN_LOGIN_WIRE_OP_REFUSE:
		if (fzn_login_wire_message_body_refuse_view(mv, &b) != SITU_OK)
			break;
		memcpy(v->decider, fzn_login_wire_refuse_decider_ptr(b), FZN_PUBKEY_LEN);
		ok = word_kept(v->why, FZN_AUTH_WHY_MAX, fzn_login_wire_refuse_why_ptr(b),
		               fzn_login_wire_refuse_why_len_get(b));
		break;
	case FZN_LOGIN_WIRE_OP_ADMIT:
		if (fzn_login_wire_message_body_admit_view(mv, &b) != SITU_OK)
			break;
		memcpy(v->decider, fzn_login_wire_admit_decider_ptr(b), FZN_PUBKEY_LEN);
		v->proof_len = fzn_login_wire_admit_proof_len_get(b);
		memcpy(v->proof, fzn_login_wire_admit_proof_ptr(b), v->proof_len);
		ok = word_kept(v->principal, FZN_AUTH_PRINCIPAL_MAX, fzn_login_wire_admit_principal_ptr(b),
		               fzn_login_wire_admit_principal_len_get(b))
		     && fzn_node_auth_principal_ok(v->principal, strlen(v->principal))
		     && word_kept(v->source, sizeof(v->source) - 1u, fzn_login_wire_admit_source_ptr(b),
		                  fzn_login_wire_admit_source_len_get(b))
		     && word_kept(v->attributes, FZN_AUTH_ATTRIBUTES_MAX, fzn_login_wire_admit_attributes_ptr(b),
		                  fzn_login_wire_admit_attributes_len_get(b));
		v->admit = ok;
		break;
	default:
		break;
	}
done:
	fzn_wipe(copy, sizeof(copy));
	if (!ok)
		fzn_wipe(v, sizeof(*v));
	return ok;
}
