#include "presets.h"
#include "schema.h"
#include "permit.h"
#include "ring_held.h"
#include "wake_words.h"
#include "rule.h"
#include "word.h"
#include "../state/scope.h"
#include "../local/escape.h"
#include "../wire/generated/settings_registry.h"

#include <stdio.h>
#include <string.h>

/* `K+M`: each 1 to 31, together at most 32, as `fzn_node_settings_erasure`
 * reads it. */
static const char *erasure_check(const uint8_t *value, size_t len)
{
	uint64_t k = 0, m = 0;
	size_t plus;

	for (plus = 0; plus < len && value[plus] != '+'; plus++)
		;
	if (plus == len || !fzn_schema_count(value, plus, 1u, 31u, &k)
	    || !fzn_schema_count(value + plus + 1u, len - plus - 1u, 1u, 31u, &m) || k + m > 32u)
		return "not K+M, each 1 to 31 and together at most 32";
	return NULL;
}

/* THE LOG'S LEVELS BY NAME, most severe first, as `--log-level` takes them:
 * a name, or the letter a log line carries. */
static const char *const LOG_LEVELS[] = { "critical", "error",   "warning", "note",
	                                  "info",     "verbose", "debug",   "trace" };
static const char LOG_LETTERS[] = "CEWNIVDT";

int fzn_node_schema_log_level(const uint8_t *value, size_t len)
{
	int l;

	if (!value)
		return 0;
	for (l = 0; l < 8; l++)
		if ((len == strlen(LOG_LEVELS[l]) && memcmp(value, LOG_LEVELS[l], len) == 0)
		    || (len == 1u && value[0] == (uint8_t)LOG_LETTERS[l]))
			return l + 1;
	return 0;
}

/* ONE WORD OF A LIST node/settings_registry.situ declares, sec 1414: the
 * generated validator `validate`'s verdict on `value`. */
static int one_word(situ_err_t (*validate)(situ_view_t), const uint8_t *value, size_t len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!value || len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)value, (uint32_t)len);
	return situ_view_at(&m, 0u, (uint32_t)len, &v) == SITU_OK && validate(v) == SITU_OK;
}

/* WHERE A RULE PUTS A KIND OF WORK, sec 917: nothing it says reaches what must
 * work, which `node/pressure.h` keeps out of a rule's reach. The words are
 * the registry's `pressure_rank_word`. */
static const char *pressure_rank_check(const uint8_t *value, size_t len)
{
	return one_word(fzn_settings_registry_pressure_rank_validate, value, len) ? NULL : "trace, copy or user";
}

static const char *remote_permit_check(const uint8_t *value, size_t len)
{
	return fzn_node_remote_permit_check(value, len);
}

static const char *permit_check(const uint8_t *value, size_t len)
{
	return fzn_node_permit_check(value, len);
}

static const char *visit_rule_check(const uint8_t *value, size_t len)
{
	fzn_rule_t rule;

	return fzn_rule_read(value, len, &rule);
}

static const char *visit_member_check(const uint8_t *value, size_t len)
{
	char group[FZN_RULE_GROUP_MAX + 1u], who[FZN_AUTH_PRINCIPAL_MAX + 1u];

	return fzn_rule_member_read(value, len, group, who);
}

static const char *visit_default_check(const uint8_t *value, size_t len)
{
	return fzn_rule_default_read(value, len) >= -1 ? NULL : "allow, deny or machine";
}

static const char *visit_permit_check(const uint8_t *value, size_t len)
{
	return fzn_node_visit_permit_check(value, len);
}

static const char *visit_admin_check(const uint8_t *value, size_t len)
{
	return fzn_node_visit_admin_check(value, len);
}

/* AN AUDIENCE, spelled as node/auth.h says: 1 to 16 of a-z, 0-9 and `-`. */
static const char *visit_audience_check(const uint8_t *value, size_t len)
{
	size_t i;

	for (i = 0; value && i < len; i++)
		if (!((value[i] >= 'a' && value[i] <= 'z') || (value[i] >= '0' && value[i] <= '9') || value[i] == '-'))
			break;
	return value && len && len <= 16u && i == len ? NULL : "an audience is 1 to 16 of a-z, 0-9 and -";
}

static const char *events_permit_check(const uint8_t *value, size_t len)
{
	return fzn_node_permit_events_check(value, len);
}

/* `group/member`, sec 868: group names apart by single spaces, each one
 * `fzn_scope_group_id` takes, none twice -- node/permit.situ's group_list
 * since sec 1441. */
static const char *member_check(const uint8_t *value, size_t len)
{
	return fzn_node_group_list_check(value, len);
}

/* The registry's `log_level_word`, which `fzn_node_schema_log_level` reads. */
static const char *log_level_check(const uint8_t *value, size_t len)
{
	return one_word(fzn_settings_registry_log_level_validate, value, len)
	               ? NULL
	               : "one of critical, error, warning, note, info, verbose, debug, trace, "
	                 "or its letter";
}

/* The registry's `log_scope_word`. */
static const char *log_scope_check(const uint8_t *value, size_t len)
{
	return one_word(fzn_settings_registry_log_scope_validate, value, len) ? NULL : "host-private or estate";
}

/* WORDS OF ONE OF THE REGISTRY'S TOKEN LISTS apart by single spaces, none
 * twice: `why` where they are not. `library/keep` (sec 1473), and
 * `library/duplicates-by` and `library/trump` (sec 1704). */
static const char *words_check(situ_err_t (*validate)(situ_view_t), const char *why, const uint8_t *value,
                               size_t len)
{
	size_t at = 0, end, k;

	if (!value || !len)
		return why;
	while (at < len) {
		for (end = at; end < len && value[end] != ' '; end++)
			;
		if (end == at || !one_word(validate, value + at, end - at))
			return why;
		/* none twice: an earlier word the same */
		for (k = 0; k < at;) {
			size_t e2 = k;

			while (e2 < len && value[e2] != ' ')
				e2++;
			if (e2 - k == end - at && !memcmp(value + k, value + at, end - at))
				return why;
			k = e2 + 1u;
		}
		if (end < len && end + 1u == len)
			return why; /* a trailing space */
		at = end + 1u;
	}
	return NULL;
}

static const char *keep_check(const uint8_t *value, size_t len)
{
	return words_check(fzn_settings_registry_keep_validate,
	                   "music, video, photos or all, apart by single spaces, none twice", value, len);
}

/* `library/duplicates`, sec 1704: one word. */
static const char *duplicates_check(const uint8_t *value, size_t len)
{
	return one_word(fzn_settings_registry_duplicates_validate, value, len) ? NULL : "off, list or remove";
}

static const char *duplicates_by_check(const uint8_t *value, size_t len)
{
	return words_check(fzn_settings_registry_duplicates_by_validate,
	                   "recording, sound or looks, apart by single spaces, none twice", value, len);
}

/* `library/trump`: and never both larger and smaller, which contradict. */
static const char *trump_check(const uint8_t *value, size_t len)
{
	static const char *const why = "lossless, pixels, rate, longer, said, and larger or smaller, apart by single "
	                               "spaces, none twice";
	const char *bad = words_check(fzn_settings_registry_trump_validate, why, value, len);
	size_t i;
	int larger = 0, smaller = 0;

	if (bad)
		return bad;
	for (i = 0; i + 6u <= len; i++) {
		if ((!i || value[i - 1u] == ' ') && !memcmp(value + i, "larger", 6u) && (i + 6u == len || value[i + 6u] == ' '))
			larger = 1;
		if (i + 7u <= len && (!i || value[i - 1u] == ' ') && !memcmp(value + i, "smaller", 7u)
		    && (i + 7u == len || value[i + 7u] == ' '))
			smaller = 1;
	}
	return larger && smaller ? why : NULL;
}

/* `auth/decide`, sec 1737, as node/auth.c's deciders_of reads it: `local`;
 * or host keys, none twice, or one `group=NAME`; then `k=K`, at most the
 * keys named. Refused as it is written, where the reader would refuse every
 * login instead. */
static const char *decide_check(const uint8_t *value, size_t len)
{
	static const char *const why = "local; or hosts' keys, none twice, or group=NAME; then k=K, at most as many";
	uint8_t id[FZN_SUBJECT_LEN];
	size_t at = 0, end, keys = 0, k = 0, i, j;
	int group = 0;

	if (value && len == 5u && !memcmp(value, "local", 5u))
		return NULL;
	if (!value || !len)
		return why;
	for (; at < len; at = end + 1u) {
		const uint8_t *w = value + at;

		for (end = at; end < len && value[end] != ' '; end++)
			;
		/* A space doubled, or at either end. */
		if (end == at || k || end + 1u == len)
			return why;
		if (end - at >= 3u && end - at <= 4u && !memcmp(w, "k=", 2u)) {
			for (i = 2u; i < end - at; i++) {
				if (w[i] < '0' || w[i] > '9')
					return why;
				k = k * 10u + (size_t)(w[i] - '0');
			}
			if (!k || (!group && k > keys))
				return why;
		} else if (end - at > 6u && !memcmp(w, "group=", 6u)) {
			if (group || keys || !fzn_scope_group_id(w + 6, end - at - 6u, id))
				return why;
			group = 1;
		} else {
			if (group || end - at != 2u * FZN_PUBKEY_LEN)
				return why;
			for (i = 0; i < end - at; i++)
				if (!((w[i] >= '0' && w[i] <= '9') || (w[i] >= 'a' && w[i] <= 'f')))
					return why;
			for (j = 0; j < at; j += 2u * FZN_PUBKEY_LEN + 1u)
				if (!memcmp(value + j, w, 2u * FZN_PUBKEY_LEN))
					return why;
			keys++;
		}
	}
	return group || keys ? NULL : why;
}

/* `auth/method/AUDIENCE`, sec 1753: the challenge forms an audience takes. */
static const char *method_check(const uint8_t *value, size_t len)
{
	static const char why[] = "the forms' names apart by single spaces, each once: mschap";
	size_t at = 0, end, i, had;

	if (!value || !len)
		return why;
	for (; at <= len; at = end + 1u) {
		for (end = at; end < len && value[end] != ' '; end++)
			if (!((value[end] >= 'a' && value[end] <= 'z') || (value[end] >= '0' && value[end] <= '9')
			      || value[end] == '-'))
				return why;
		if (end == at || end - at > 9u)
			return why;
		for (i = 0; i < at; i = had + 1u) {
			for (had = i; value[had] != ' '; had++)
				;
			if (had - i == end - at && !memcmp(value + i, value + at, end - at))
				return why;
		}
	}
	return NULL;
}

/* A COUNT'S DIGITS from `*at`, at most `max`: 1 with `*out`, or 0. */
static int digits(const uint8_t *value, size_t len, size_t *at, uint64_t max, uint64_t *out)
{
	const size_t from = *at;

	for (*out = 0; *at < len && value[*at] >= '0' && value[*at] <= '9'; (*at)++) {
		*out = *out * 10u + (uint64_t)(value[*at] - '0');
		if (*out > max)
			return 0;
	}
	return *at > from;
}

int fzn_node_mute_read(const uint8_t *value, size_t len, uint64_t *until, uint64_t *span)
{
	size_t at = 6u;
	const int flag = fzn_schema_flag(value, len);

	*until = *span = 0;
	if (flag >= 0)
		return flag;
	if (!value || len < 6u || memcmp(value, "until ", 6u) != 0
	    || !digits(value, len, &at, FZN_NODE_MUTE_UNTIL_MAX, until) || !*until
	    || len - at < 5u || memcmp(value + at, " for ", 5u) != 0)
		return -1;
	at += 5u;
	if (!digits(value, len, &at, FZN_NODE_MUTE_FOR_MAX, span) || !*span || at != len)
		return -1;
	return 1;
}

int fzn_node_mute_stands(const uint8_t *value, size_t len, uint64_t now, uint64_t *left)
{
	uint64_t until, span;

	*left = 0;
	if (fzn_node_mute_read(value, len, &until, &span) != 1)
		return 0;
	if (!until)
		return 1;
	if (until <= now || until - now > 2u * span)
		return 0;
	*left = until - now;
	return 1;
}

static const char HOURS_DAYS[] = "mtwtfss";

/* `HH:MM` at `at`, as minutes after midnight, or -1. */
static int day_minute(const uint8_t *at)
{
	const int ok = at[0] >= '0' && at[0] <= '2' && at[1] >= '0' && at[1] <= '9' && at[2] == ':' && at[3] >= '0' && at[3] <= '5'
	               && at[4] >= '0' && at[4] <= '9';
	const int hour = (at[0] - '0') * 10 + (at[1] - '0');

	return ok && hour < 24 ? hour * 60 + (at[3] - '0') * 10 + (at[4] - '0') : -1;
}

int fzn_node_hours_read(const uint8_t *value, size_t len, fzn_node_hours_t *out)
{
	int from, to;
	size_t i;

	memset(out, 0, sizeof(*out));
	if (value && len == 3u && !memcmp(value, "off", 3u))
		return 0;
	if (!value || (len != 11u && len != 19u) || (from = day_minute(value)) < 0 || value[5] != '-'
	    || (to = day_minute(value + 6)) < 0 || (len == 19u && value[11] != ' '))
		return -1;
	out->days = len == 11u ? 0x7fu : 0u;
	for (i = 0; len == 19u && i < 7u; i++) {
		if (value[12u + i] == (uint8_t)HOURS_DAYS[i])
			out->days |= (uint8_t)(1u << i);
		else if (value[12u + i] != '-')
			return -1;
	}
	out->from = (uint16_t)from;
	out->to = (uint16_t)to;
	return out->days ? 1 : -1;
}

size_t fzn_node_hours_write(char out[FZN_NODE_HOURS_LEN], const fzn_node_hours_t *h)
{
	size_t n, i;

	if (!h->days || h->days > 0x7fu || h->from >= 1440u || h->to >= 1440u)
		return 0;
	n = (size_t)snprintf(out, FZN_NODE_HOURS_LEN, "%02u:%02u-%02u:%02u", h->from / 60u % 24u, h->from % 60u, h->to / 60u % 24u,
	                     h->to % 60u);
	if (h->days == 0x7fu)
		return n;
	out[n++] = ' ';
	for (i = 0; i < 7u; i++)
		out[n++] = h->days >> i & 1u ? HOURS_DAYS[i] : '-';
	out[n] = '\0';
	return n;
}

int fzn_node_hours_stand(const fzn_node_hours_t *h, unsigned weekday, uint32_t second, uint32_t *left, uint32_t *since, uint32_t *next)
{
	const int64_t from = (int64_t)h->from * 60, now = second,
	              length = ((h->to + 1440 - h->from) % 1440 ? (h->to + 1440 - h->from) % 1440 : 1440) * (int64_t)60;
	int64_t begun = -1, ends = -1;
	int day, held = 0;

	*left = *since = *next = 0;
	/* FROM YESTERDAY'S, which may run on into today, to the same day next week. */
	for (day = -1; day <= 7; day++) {
		const int64_t begin = (int64_t)day * 86400 + from;

		if (!(h->days >> ((weekday + 7u + (unsigned)(day + 7)) % 7u) & 1u))
			continue;
		if (held && begin <= ends)
			ends = begin + length;
		else if (!held && begin <= now && now < begin + length) {
			held = 1;
			begun = begin;
			ends = begin + length;
		} else if (!held && begin > now) {
			*next = (uint32_t)(begin - now);
			return 0;
		}
	}
	if (!held)
		return 0;
	/* A WEEK AT THE MOST, as for hours of whole days, every day, which never end. */
	*left = (uint32_t)(ends - now > 7 * 86400 ? 7 * 86400 : ends - now);
	*since = (uint32_t)(now - begun);
	return 1;
}

uint64_t fzn_node_wall_away(const struct tm *t, uint64_t now, int64_t by)
{
	const int64_t flat = by < 0 ? -by : by;
	struct tm to = *t;
	time_t then;

	/* IN DAYS, HOURS AND MINUTES: `mktime` takes seconds past the minute as seconds that pass. */
	by += (int64_t)t->tm_hour * 3600 + t->tm_min * 60 + (t->tm_sec > 59 ? 59 : t->tm_sec) + 8 * 86400;
	to.tm_mday += (int)(by / 86400) - 8;
	to.tm_hour = (int)(by % 86400 / 3600);
	to.tm_min = (int)(by % 3600 / 60);
	to.tm_sec = (int)(by % 60);
	to.tm_isdst = -1;
	then = mktime(&to);
	if (then == (time_t)-1)
		return (uint64_t)flat;
	return (uint64_t)then > now ? (uint64_t)then - now : now - (uint64_t)then;
}

/* 64 HEX DIGITS, lower case. */
static int whole_key(const uint8_t *at, uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	memset(key, 0, FZN_PUBKEY_LEN);
	for (i = 0; i < 2u * FZN_PUBKEY_LEN; i++) {
		const int d = at[i] >= '0' && at[i] <= '9' ? at[i] - '0' : at[i] >= 'a' && at[i] <= 'f' ? at[i] - 'a' + 10 : -1;

		if (d < 0)
			return 0;
		key[i / 2u] = (uint8_t)(key[i / 2u] << 4 | d);
	}
	return 1;
}

/* A LINE'S TIME IS ITS WRITER'S WORD, so any 64 bits: past this it is held at it. */
#define AWAY_AFTER_MAX 999999999999999999ull
#define AWAY_AT_MAX 99999999999999ull

int fzn_node_away_read(const uint8_t *value, size_t len, uint64_t *at, uint64_t *after, uint8_t key[FZN_PUBKEY_LEN])
{
	size_t p = 5u;

	*at = *after = 0;
	memset(key, 0, FZN_PUBKEY_LEN);
	if (!value || len < 6u)
		return -1;
	if (!memcmp(value, "back ", 5u))
		return digits(value, len, &p, AWAY_AT_MAX, at) && *at && p == len ? 0 : -1;
	if (memcmp(value, "away ", 5u) != 0 || !digits(value, len, &p, AWAY_AT_MAX, at) || !*at || len - p < 7u
	    || memcmp(value + p, " after ", 7u) != 0)
		return -1;
	p += 7u;
	if (!digits(value, len, &p, AWAY_AFTER_MAX, after) || len - p != 4u + 2u * FZN_PUBKEY_LEN
	    || memcmp(value + p, " of ", 4u) != 0)
		return -1;
	p += 4u;
	return whole_key(value + p, key) ? 1 : -1;
}

int fzn_node_blocked_read(const uint8_t *value, size_t len, uint8_t key[FZN_PUBKEY_LEN], const uint8_t **name, size_t *name_len)
{
	const size_t n = 2u * FZN_PUBKEY_LEN;

	*name = value;
	*name_len = 0;
	if (value && len == 3u && !memcmp(value, "off", 3u))
		return 0;
	if (!value || len < n || !whole_key(value, key) || len == n + 1u || (len > n && value[n] != ' '))
		return -1;
	if (len > n) {
		*name = value + n + 1u;
		*name_len = len - n - 1u;
	}
	return 1;
}

int fzn_node_refused_read(const uint8_t *value, size_t len, uint64_t *until)
{
	size_t p = 6u;

	*until = 0;
	if (!value || len < 7u || memcmp(value, "until ", 6u) != 0 || !digits(value, len, &p, AWAY_AT_MAX, until) || !*until)
		return 0;
	return p == len ? 1 : len - p == 6u && !memcmp(value + p, " known", 6u) ? 2 : 0;
}

int fzn_node_refused_covers(const uint8_t *value, size_t len, uint64_t expires, int knows)
{
	uint64_t until;
	const int said = fzn_node_refused_read(value, len, &until);

	return knows ? said == 2 : said && expires <= until;
}

size_t fzn_node_away_write(char *out, uint64_t at, uint64_t after, const uint8_t *key)
{
	char hex[2u * FZN_PUBKEY_LEN + 1u];
	size_t i;
	int n;

	if (!at || at > AWAY_AT_MAX)
		return 0;
	if (!key)
		return (size_t)snprintf(out, FZN_NODE_AWAY_LEN, "back %llu", (unsigned long long)at);
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", key[i]);
	n = snprintf(out, FZN_NODE_AWAY_LEN, "away %llu after %llu of %s", (unsigned long long)at,
	             (unsigned long long)(after < AWAY_AFTER_MAX ? after : AWAY_AFTER_MAX), hex);
	return n > 0 && (size_t)n < FZN_NODE_AWAY_LEN ? (size_t)n : 0u;
}

int fzn_node_away_stays(uint64_t after, uint64_t said, int muted)
{
	return muted || said <= after || after >= AWAY_AFTER_MAX;
}

int fzn_node_picture_word_read(const uint8_t *value, size_t len, uint8_t hash[32])
{
	size_t i;

	if (!value || !hash)
		return 0;
	memset(hash, 0, 32u);
	if (len == 4u && memcmp(value, "none", 4u) == 0)
		return 1;
	if (len != 64u)
		return 0;
	for (i = 0; i < len; i++) {
		const uint8_t c = value[i];
		const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;

		if (d < 0)
			return 0;
		hash[i / 2u] = (uint8_t)(hash[i / 2u] << 4 | d);
	}
	return 1;
}

int fzn_node_name_word_read(const uint8_t *value, size_t len, const uint8_t **name, size_t *name_len)
{
	if (!value || !name || !name_len)
		return 0;
	*name = value;
	*name_len = 0;
	if (len == 4u && memcmp(value, "none", 4u) == 0)
		return 1;
	if (len < 8u || len > 39u || memcmp(value, "called ", 7u) != 0)
		return 0;
	*name = value + 7;
	*name_len = len - 7u;
	return 1;
}

static const char *name_check(const uint8_t *value, size_t len)
{
	const uint8_t *name;
	size_t name_len;

	return fzn_node_name_word_read(value, len, &name, &name_len) ? NULL : "`called NAME`, or none; `name-set` writes it";
}

static const char *picture_check(const uint8_t *value, size_t len)
{
	uint8_t hash[32];

	return fzn_node_picture_word_read(value, len, hash) ? NULL
	                                                      : "a picture's hash in 64 lowercase hex digits, or none; "
	                                                        "`picture-set` and `picture-clear` write it";
}

static const char *away_check(const uint8_t *value, size_t len)
{
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t at, after;

	return fzn_node_away_read(value, len, &at, &after, key) < 0
	               ? "away T after A of KEY, or back T: T and A in ms, KEY 64 hex; `set away KEY` and `remove away KEY` write it"
	               : NULL;
}

static const char *refused_check(const uint8_t *value, size_t len)
{
	uint64_t until;

	return fzn_node_refused_read(value, len, &until) ? NULL : "until T, in seconds, or until T known; `remove request ROOT` writes it";
}

static const char *blocked_check(const uint8_t *value, size_t len)
{
	uint8_t key[FZN_PUBKEY_LEN];
	const uint8_t *name;
	size_t name_len;

	return fzn_node_blocked_read(value, len, key, &name, &name_len) < 0
	               ? "their key in 64 hex and, after a space, what they are called, or off; blocking them writes it"
	               : NULL;
}

static const char *mute_check(const uint8_t *value, size_t len)
{
	uint64_t until, span;

	return fzn_node_mute_read(value, len, &until, &span) < 0
	               ? "on, off, or until T for S: seconds since 1970, and for how many, a year and a day at the most"
	               : NULL;
}

static const char *hours_check(const uint8_t *value, size_t len)
{
	fzn_node_hours_t h;

	return fzn_node_hours_read(value, len, &h) < 0
	               ? "HH:MM-HH:MM, each day, or on the days said after it, as 22:00-07:00 mtwtf-- from Monday; or off"
	               : NULL;
}

static const char *beside_check(const uint8_t *value, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (i % 17u == 16u ? value[i] != ' ' : !((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f')))
			break;
	return i < len || len % 17u != 16u ? "hosts by their first sixteen hex digits, a space between each" : NULL;
}

static const char *ring_held_check(const uint8_t *value, size_t len)
{
	fzn_ring_held_t held;

	return fzn_ring_held_read(value, len, &held) ? NULL : "barred AT, refused STEP UNTIL AT, or let AT: AT in milliseconds, UNTIL in seconds since 1970";
}

static const char *ring_let_check(const uint8_t *value, size_t len)
{
	size_t i;

	for (i = 0; i < len && ((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f')); i++)
		;
	return i < len || len != 16u ? "sixteen hex digits, new each time" : NULL;
}

static const char *wake_check(const uint8_t *value, size_t len)
{
	fzn_wake_t how;

	return fzn_wake_parse(value, len, &how) ? NULL
	                                        : "lan and the address of its network card, as lan 52:54:00:12:34:56, with ADDRESS[:PORT] "
	                                          "after it for another network than its own; or object NAME";
}

/* THE HAND-ONLY CHECKS, by key: the grammars the registry types as
 * printable text of their bounds (sec 1330), attached to its rows here. */
static const struct {
	const char *key;
	const char *(*check)(const uint8_t *value, size_t len);
} hand_checks[] = {
	{ "archive/erasure", erasure_check },   { "local/permit/", permit_check },
	{ "local/permit-at/", permit_check },
	{ "remote/permit/", remote_permit_check }, { "remote/permit", remote_permit_check },
	{ "local/events", events_permit_check }, { "group/member", member_check },
	{ "library/keep", keep_check },           { "library/duplicates", duplicates_check },
	{ "library/duplicates-by", duplicates_by_check }, { "library/trump", trump_check },
	{ "message/mute/", mute_check },          { "message/away/", away_check },
	{ "message/muteall/", mute_check },       { "message/hours/", hours_check },
	{ "auth/decide", decide_check },         { "auth/method/", method_check },
	{ "host/beside", beside_check },         { "ring/refused/", ring_held_check },
	{ "ring/let/", ring_let_check },         { "host/wake", wake_check },
	{ "person/picture", picture_check },     { "person/name", name_check },
	{ "contact/refused/", refused_check },    { "contact/blocked/", blocked_check },
	{ "visit/audience", visit_audience_check }, { "visit/permit/", visit_permit_check },
	{ "visit/admin", visit_admin_check },     { "visit/rule/", visit_rule_check }, { "visit/default", visit_default_check }, { "visit/member/", visit_member_check },
};

/* A REGISTRY CELL'S TYPE, by situ's name for it (situ 7febf9ed): a cell
 * situ adds that this table has no type for reads as none, which
 * `fzn_node_schema_refused` would refuse in an extension's table and
 * settings_registry_test refuses here. */
static fzn_schema_type_t type_of(uint32_t cell)
{
	switch (cell) {
	case FZN_SETTINGS_REGISTRY_NODE_CELL_COUNT:
		return FZN_SCHEMA_COUNT;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_TEXT:
		return FZN_SCHEMA_TEXT;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_WORDS:
		return FZN_SCHEMA_WORDS;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_DURATION:
		return FZN_SCHEMA_DURATION;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_FLAG:
		return FZN_SCHEMA_FLAG;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_ADDRESS:
		return FZN_SCHEMA_ADDRESS;
	/* ONE WORD OF A LIST, sec 1414: text to a client, its grammar the
	 * registry's, checked by the cell's own (`check_of`). */
	case FZN_SETTINGS_REGISTRY_NODE_CELL_PRESSURE_RANK:
	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_LEVEL:
	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_SCOPE:
		return FZN_SCHEMA_TEXT;
	default:
		return (fzn_schema_type_t)0;
	}
}

/* A CELL'S OWN CHECK, where its grammar is the registry's: NULL for none. */
static const char *(*check_of(uint32_t cell))(const uint8_t *, size_t)
{
	switch (cell) {
	case FZN_SETTINGS_REGISTRY_NODE_CELL_PRESSURE_RANK:
		return pressure_rank_check;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_LEVEL:
		return log_level_check;
	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_SCOPE:
		return log_scope_check;
	default:
		return NULL;
	}
}

static void row_of_registry(const fzn_settings_registry_node_entry_t *g, fzn_schema_entry_t *e)
{
	size_t k;

	memset(e, 0, sizeof(*e));
	e->key = g->key;
	e->type = type_of(g->cell);
	e->scopes = (g->scope & FZN_SETTINGS_REGISTRY_SCOPE_ESTATE ? FZN_SCHEMA_ESTATE : 0u)
	            | (g->scope & FZN_SETTINGS_REGISTRY_SCOPE_HOST ? FZN_SCHEMA_HOST : 0u);
	/* TEXT AND AN ADDRESS ARE BOUNDED IN BYTES, the others in value. */
	if (e->type == FZN_SCHEMA_TEXT || e->type == FZN_SCHEMA_WORDS || e->type == FZN_SCHEMA_ADDRESS) {
		e->min = g->min_size;
		e->max = g->max_size == UINT32_MAX ? 0u : g->max_size;
	} else {
		e->min = g->has_min ? (uint64_t)g->min : 0u;
		e->max = g->has_max ? (uint64_t)g->max : 0u;
	}
	e->def = g->def ? g->def : "";
	e->unit = g->unit ? g->unit : "";
	e->flags = (g->display & FZN_SETTINGS_REGISTRY_DISPLAY_RESTART ? FZN_SCHEMA_RESTART : 0u)
	           | (g->display & FZN_SETTINGS_REGISTRY_DISPLAY_SENSITIVE ? FZN_SCHEMA_SENSITIVE : 0u)
	           | (g->display & FZN_SETTINGS_REGISTRY_DISPLAY_ADVANCED ? FZN_SCHEMA_ADVANCED : 0u)
	           | (g->display & FZN_SETTINGS_REGISTRY_DISPLAY_VERB ? FZN_SCHEMA_VERB : 0u)
	           | (g->display & FZN_SETTINGS_REGISTRY_DISPLAY_ADVERTISED ? FZN_SCHEMA_ADVERTISED : 0u)
	           | (g->safe == FZN_SETTINGS_REGISTRY_SAFE_LOWER ? FZN_SCHEMA_SAFE_LOWER : 0u)
	           | (g->safe == FZN_SETTINGS_REGISTRY_SAFE_HIGHER ? FZN_SCHEMA_SAFE_HIGHER : 0u);
	e->summary = g->summary;
	e->every_ms = g->window_ms;
	e->check = check_of(g->cell);
	for (k = 0; k < sizeof(hand_checks) / sizeof(hand_checks[0]); k++)
		if (strcmp(hand_checks[k].key, g->key) == 0)
			e->check = hand_checks[k].check;
}

/* EVERY CELL A READER HERE READS, sec 1412: node/settings_registry.situ's
 * rows, made once into the entries an extension's table is written in, in
 * the registry's order, which `list schema` gives. Built on first use; a
 * host reads its settings from one thread. */
const fzn_schema_entry_t *fzn_node_schema_own(void)
{
	static fzn_schema_entry_t own[FZN_SETTINGS_REGISTRY_NODE_COUNT];
	static int built;
	size_t i;

	if (!built) {
		for (i = 0; i < FZN_SETTINGS_REGISTRY_NODE_COUNT; i++)
			row_of_registry(&fzn_settings_registry_node_entries[i], &own[i]);
		built = 1;
	}
	return own;
}

const size_t fzn_node_schema_own_n = FZN_SETTINGS_REGISTRY_NODE_COUNT;

const fzn_schema_entry_t *fzn_node_schema_find(const fzn_node_schema_t *schema, const uint8_t *key,
                                               size_t len)
{
	const fzn_schema_entry_t *e = fzn_schema_find(fzn_node_schema_own(), fzn_node_schema_own_n,
	                                              key, len);

	if (!e && schema)
		e = fzn_schema_find(schema->extra, schema->n_extra, key, len);
	return e;
}

const char *fzn_node_schema_unusable(const fzn_node_schema_t *schema, const fzn_setting_t *s,
                                     const uint8_t own[FZN_PUBKEY_LEN],
                                     const fzn_schema_entry_t **entry)
{
	const fzn_schema_entry_t *e;

	if (entry)
		*entry = NULL;
	if (!s || !s->set
	    || !(s->scope == FZN_SCOPE_ESTATE
	         || (s->scope == FZN_SCOPE_HOST && own && s->about
	             && memcmp(s->about, own, FZN_PUBKEY_LEN) == 0)))
		return NULL;
	e = fzn_node_schema_find(schema, s->key, s->key_len);
	if (!e)
		return NULL;
	if (entry)
		*entry = e;
	return fzn_schema_check(e, s->value, s->value_len);
}

const char *fzn_node_schema_refused(const fzn_schema_entry_t *extra, size_t n)
{
	size_t i, j;

	for (i = 0; i < n; i++) {
		const char *key = extra[i].key;

		if (!key || !key[0] || !extra[i].scopes
		    || (extra[i].scopes & ~(unsigned)(FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST))
		    || extra[i].type < FZN_SCHEMA_FLAG || extra[i].type > FZN_SCHEMA_WORDS)
			return key ? key : "(no key)";
		for (j = 0; j < fzn_node_schema_own_n; j++)
			if (fzn_schema_overlap(key, fzn_node_schema_own()[j].key))
				return key;
		for (j = 0; j < i; j++)
			if (fzn_schema_overlap(key, extra[j].key))
				return key;
	}
	return NULL;
}

static int all_digits(const uint8_t *w, size_t n)
{
	size_t i;

	if (!n || n > 10u)
		return 0;
	for (i = 0; i < n; i++)
		if (w[i] < '0' || w[i] > '9')
			return 0;
	return 1;
}

/* TEXT ESCAPED into `out`, or `-` for none: 0 when it does not fit. */
static size_t escaped(const char *text, char *out, size_t cap)
{
	size_t n = text ? strlen(text) : 0u, written = 0;

	if (!n)
		return cap > 1u ? (size_t)snprintf(out, cap, "-") : 0u;
	if (fzn_escape((const uint8_t *)text, n, out, cap, &written) != n || written >= cap)
		return 0;
	out[written] = '\0';
	return written;
}

/* ONE ROW, into `out`: its length, or 0 when it does not fit. */
size_t fzn_node_schema_row(const fzn_schema_entry_t *e, char *out, size_t cap)
{
	char def[96], unit[96], summary[600], flags[96];
	int n;

	flags[0] = '\0';
	if (e->flags & FZN_SCHEMA_RESTART)
		(void)strcat(flags, "+restart");
	if (e->flags & FZN_SCHEMA_SENSITIVE)
		(void)strcat(flags, "+sensitive");
	if (e->flags & FZN_SCHEMA_ADVANCED)
		(void)strcat(flags, "+advanced");
	if (e->flags & FZN_SCHEMA_VERB)
		(void)strcat(flags, "+verb");
	if (e->flags & FZN_SCHEMA_SAFE_LOWER)
		(void)strcat(flags, "+safe-lower");
	if (e->flags & FZN_SCHEMA_SAFE_HIGHER)
		(void)strcat(flags, "+safe-higher");
	if (e->flags & FZN_SCHEMA_ADVERTISED)
		(void)strcat(flags, "+advertised");
	if (!escaped(e->def, def, sizeof(def)) || !escaped(e->unit, unit, sizeof(unit))
	    || !escaped(e->summary, summary, sizeof(summary)))
		return 0;
	n = snprintf(out, cap, "%s,%s,%s,%llu,%llu,%s,%s,%s,%s", e->key, fzn_schema_type_name(e->type),
	             e->scopes == (FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST) ? "estate+host"
	             : e->scopes == FZN_SCHEMA_ESTATE                   ? "estate"
	                                                                : "host",
	             (unsigned long long)e->min, (unsigned long long)e->max, def, unit,
	             flags[0] ? flags + 1 : "-", summary);
	return n < 0 || (size_t)n >= cap ? 0u : (size_t)n;
}

static int opens(const fzn_schema_entry_t *e, const uint8_t *prefix, size_t len)
{
	return !len || (strlen(e->key) >= len && memcmp(e->key, prefix, len) == 0);
}

#define REPLY(...) ((size_t)snprintf(reply, cap, __VA_ARGS__))

size_t fzn_node_schema_each(const fzn_node_schema_t *schema, const uint8_t *key, size_t len, int exact,
                            int (*each)(void *ctx, const fzn_schema_entry_t *e), void *ctx)
{
	const fzn_schema_entry_t *tables[2] = { fzn_node_schema_own(), schema ? schema->extra : NULL };
	size_t sizes[2] = { fzn_node_schema_own_n, schema ? schema->n_extra : 0u };
	size_t handed = 0, t, i;

	if (exact) {
		const fzn_schema_entry_t *e = len ? fzn_node_schema_find(schema, key, len) : NULL;

		if (!e)
			return 0;
		(void)each(ctx, e);
		return 1;
	}
	for (t = 0; t < 2u; t++)
		for (i = 0; i < sizes[t]; i++) {
			if (!opens(&tables[t][i], key, len))
				continue;
			handed++;
			if (!each(ctx, &tables[t][i]))
				return handed;
		}
	return handed;
}

/* ONE REPLY'S PAGE of the rows from FROM, as `list schema` writes it. */
struct schema_page {
	char *reply;
	size_t cap, at, from, index;
	int full;
};

static int counted(void *ctx, const fzn_schema_entry_t *e)
{
	(void)ctx;
	(void)e;
	return 1;
}

static int paged(void *ctx, const fzn_schema_entry_t *e)
{
	struct schema_page *p = ctx;
	char row[900];
	size_t n;

	if (p->index++ < p->from)
		return 1;
	n = fzn_node_schema_row(e, row, sizeof(row));
	/* ROOM FOR THE ROW, its space and the newline. */
	if (!n || p->at + 1u + n + 1u >= p->cap) {
		p->full = 1;
		return 0;
	}
	p->reply[p->at++] = ' ';
	memcpy(p->reply + p->at, row, n);
	p->at += n;
	return 1;
}

static size_t list_schema(const fzn_node_schema_t *schema, const uint8_t *prefix, size_t prefix_len,
                          size_t from, char *reply, size_t cap)
{
	const size_t total = fzn_node_schema_each(schema, prefix, prefix_len, 0, counted, NULL);
	struct schema_page p;

	memset(&p, 0, sizeof(p));
	p.reply = reply;
	p.cap = cap;
	p.from = from;
	p.at = (size_t)snprintf(reply, cap, "ok %zu %zu", total, from);
	(void)fzn_node_schema_each(schema, prefix, prefix_len, 0, paged, &p);
	reply[p.at++] = '\n';
	reply[p.at] = '\0';
	return p.at;
}

size_t fzn_node_schema_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                             char *reply, size_t cap)
{
	const fzn_node_schema_t *schema = ctx;
	const uint8_t *at = request ? request->arg : NULL, *w, *prefix = NULL;
	size_t left = request ? request->arg_len : 0u, n, prefix_len = 0, from = 0, i;

	(void)origin;
	if (!at || !fzn_next_word(&at, &left, &w, &n) || n != 6u || memcmp(w, "schema", 6u) != 0)
		return 0;
	if (request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET)
		return 0;
	if (!reply || cap < 2u)
		return 0;
	if (request->parsed == FZN_VERB_GET) {
		const fzn_schema_entry_t *e;
		char row[900];

		if (!fzn_next_word(&at, &left, &w, &n) || left)
			return REPLY("malformed get schema KEY\n");
		e = fzn_node_schema_find(schema, w, n);
		if (!e)
			return REPLY("error no such setting is declared\n");
		n = fzn_node_schema_row(e, row, sizeof(row));
		return n && n + 4u < cap ? REPLY("ok %s\n", row) : REPLY("error the row does not fit\n");
	}
	/* `list schema [PREFIX] [FROM]`: a FROM is all digits. */
	if (fzn_next_word(&at, &left, &w, &n)) {
		if (!all_digits(w, n)) {
			prefix = w;
			prefix_len = n;
			if (!fzn_next_word(&at, &left, &w, &n))
				return list_schema(schema, prefix, prefix_len, 0u, reply, cap);
		}
		if (left || !all_digits(w, n))
			return REPLY("malformed list schema [PREFIX] [FROM]\n");
		for (i = 0; i < n; i++)
			from = from * 10u + (size_t)(w[i] - '0');
	}
	return list_schema(schema, prefix, prefix_len, from, reply, cap);
}
