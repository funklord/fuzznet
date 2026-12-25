/* See cause.h. */

#include "cause.h"

#include "../wire/bytes.h"
#include "../wire/generated/cause_wire.h"
#include "../wire/generated/cause_wire_build.h"

#include <string.h>

const char *fzn_cause_err_str(fzn_cause_err_t err)
{
	switch (err) {
	case FZN_CAUSE_OK:
		return "ok";
	case FZN_CAUSE_NONE:
		return "not an envelope";
	case FZN_CAUSE_ERR_MALFORMED:
		return "malformed";
	case FZN_CAUSE_ERR_ROOM:
		return "the envelope does not fit";
	}
	return "unknown";
}

fzn_cause_err_t fzn_cause_wrap(const fzn_entry_name_t *cause, const fzn_entry_name_t *origin,
                               const uint8_t *inner, size_t inner_len, uint8_t *out, size_t cap,
                               size_t *len)
{
	uint8_t c[FZN_ENTRY_NAME_RECORD_MAX], o[FZN_ENTRY_NAME_RECORD_MAX];
	size_t cl = 0, ol = 0;
	uint32_t wrote = 0;
	situ_err_t err;

	if (!cause || !origin || !inner || inner_len == 0u || inner_len > 0xffffu || !out || !len
	    || fzn_entry_name_pack(cause, c, sizeof(c), &cl) != FZN_ENTRY_OK
	    || fzn_entry_name_pack(origin, o, sizeof(o), &ol) != FZN_ENTRY_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	if (1u + cl + ol + 2u + inner_len > cap)
		return FZN_CAUSE_ERR_ROOM;
	/* BUILT BY THE CODE situ GENERATES from `log/cause_wire.situ`, sec
	 * 1362. Its copies are memmove's, so a caller may still wrap a request
	 * already sitting in `out`'s tail. */
	err = fzn_cause_wire_fzn_cause_envelope_build(out, cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap,
	                                              FZN_CMD_CAUSE, c, (uint32_t)cl, o, (uint32_t)ol, inner,
	                                              (uint32_t)inner_len, &wrote);
	if (err == SITU_ERR_BOUNDS)
		return FZN_CAUSE_ERR_ROOM;
	if (err != SITU_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	*len = wrote;
	return FZN_CAUSE_OK;
}

fzn_cause_err_t fzn_cause_wrap_rule(const uint8_t rule[FZN_CAUSE_RULE_LEN], const uint8_t *inner,
                                    size_t inner_len, uint8_t *out, size_t cap, size_t *len)
{
	uint32_t wrote = 0;
	situ_err_t err;

	if (!rule || !inner || inner_len == 0u || inner_len > 0xffffu || !out || !len)
		return FZN_CAUSE_ERR_MALFORMED;
	if (1u + FZN_CAUSE_RULE_LEN + 2u + inner_len > cap)
		return FZN_CAUSE_ERR_ROOM;
	/* memmove's, as the names' envelope's: `inner` may sit in `out`'s tail. */
	err = fzn_cause_wire_fzn_cause_rule_envelope_build(out, cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap,
	                                                   FZN_CMD_RULE, rule, inner, (uint32_t)inner_len, &wrote);
	if (err == SITU_ERR_BOUNDS)
		return FZN_CAUSE_ERR_ROOM;
	if (err != SITU_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	*len = wrote;
	return FZN_CAUSE_OK;
}

/* THE NAMES' ENVELOPE ALONE, version 3. */
static fzn_cause_err_t unwrap_names(const uint8_t *payload, size_t len, fzn_entry_name_t *cause,
                                    fzn_entry_name_t *origin, const uint8_t **inner, size_t *inner_len);

fzn_cause_err_t fzn_cause_open(const uint8_t *payload, size_t len, uint8_t rule[FZN_CAUSE_RULE_LEN],
                               int *ruled, fzn_entry_name_t *cause, fzn_entry_name_t *origin,
                               int *named, const uint8_t **inner, size_t *inner_len)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	const uint8_t *in;
	size_t in_len;
	fzn_cause_err_t err;

	if (!payload || !rule || !ruled || !cause || !origin || !named || !inner || !inner_len)
		return FZN_CAUSE_ERR_MALFORMED;
	if (len == 0u || (payload[0] != FZN_CMD_CAUSE && payload[0] != FZN_CMD_RULE))
		return FZN_CAUSE_NONE;
	if (payload[0] == FZN_CMD_CAUSE) {
		err = unwrap_names(payload, len, cause, origin, inner, inner_len);
		if (err == FZN_CAUSE_OK) {
			*ruled = 0;
			*named = 1;
		}
		return err;
	}
	/* EVERY BYTE ACCOUNTED FOR, as the names' envelope's. */
	if (len > UINT32_MAX || fzn_cause_wire_fzn_cause_rule_envelope_required(payload, (uint32_t)len, &need) != SITU_OK
	    || (size_t)need != len)
		return FZN_CAUSE_ERR_MALFORMED;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)payload, (uint32_t)len);
	if (fzn_cause_wire_fzn_cause_rule_envelope_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_cause_wire_fzn_cause_rule_envelope_validate(v) != SITU_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	in = fzn_cause_wire_fzn_cause_rule_envelope_inner_ptr(v);
	in_len = fzn_cause_wire_fzn_cause_rule_envelope_inner_len_get(v);
	/* NAMES INSIDE, or the request bare: a rule's request in a rule's
	 * request is none of ours. */
	if (in[0] == FZN_CMD_RULE)
		return FZN_CAUSE_ERR_MALFORMED;
	if (in[0] == FZN_CMD_CAUSE) {
		err = unwrap_names(in, in_len, cause, origin, inner, inner_len);
		if (err != FZN_CAUSE_OK)
			return FZN_CAUSE_ERR_MALFORMED;
		*named = 1;
	} else {
		memset(cause, 0, sizeof(*cause));
		memset(origin, 0, sizeof(*origin));
		*named = 0;
		*inner = in;
		*inner_len = in_len;
	}
	memcpy(rule, fzn_cause_wire_fzn_cause_rule_envelope_rule_ptr(v), FZN_CAUSE_RULE_LEN);
	*ruled = 1;
	return FZN_CAUSE_OK;
}

fzn_cause_err_t fzn_cause_unwrap(const uint8_t *payload, size_t len, fzn_entry_name_t *cause,
                                 fzn_entry_name_t *origin, const uint8_t **inner,
                                 size_t *inner_len)
{
	uint8_t rule[FZN_CAUSE_RULE_LEN];
	int ruled = 0, named = 0;

	return fzn_cause_open(payload, len, rule, &ruled, cause, origin, &named, inner, inner_len);
}

static fzn_cause_err_t unwrap_names(const uint8_t *payload, size_t len, fzn_entry_name_t *cause,
                                    fzn_entry_name_t *origin, const uint8_t **inner, size_t *inner_len)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0, at;
	size_t used = 0;

	if (!payload || !cause || !origin || !inner || !inner_len)
		return FZN_CAUSE_ERR_MALFORMED;
	if (len == 0u || payload[0] != FZN_CMD_CAUSE)
		return FZN_CAUSE_NONE;
	/* READ AS THE SCHEMA SAYS, sec 1362: EVERY BYTE ACCOUNTED FOR -- a
	 * request's length that disagrees with the frame is no envelope of
	 * ours -- and the names' layouts the generated validate's; the names
	 * themselves the entry codec's, which gives the C strings. */
	if (len > UINT32_MAX || fzn_cause_wire_fzn_cause_envelope_required(payload, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_CAUSE_ERR_MALFORMED;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)payload, (uint32_t)len);
	if (fzn_cause_wire_fzn_cause_envelope_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_cause_wire_fzn_cause_envelope_validate(v) != SITU_OK
	    || fzn_entry_name_unpack(payload + 1, len - 1u, cause, &used) != FZN_ENTRY_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	at = fzn_cause_wire_fzn_cause_envelope_origin_offset(v);
	if (at > len || fzn_entry_name_unpack(payload + at, len - at, origin, &used) != FZN_ENTRY_OK)
		return FZN_CAUSE_ERR_MALFORMED;
	*inner = fzn_cause_wire_fzn_cause_envelope_inner_ptr(v);
	*inner_len = fzn_cause_wire_fzn_cause_envelope_inner_len_get(v);
	return FZN_CAUSE_OK;
}
