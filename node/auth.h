/*
 * WHO MAY LOG IN: the estate's authentication subsystem, project.md sec
 * 1737, on the holder's of 2026-12-08 ("auth belongs in fuzznet"), against
 * the ten properties netcfgd collected (its sec 10.947).
 *
 * A PRINCIPAL is whoever logs in, spelled `SOURCE:NAME` -- the source a
 * namespace, so `alice` of two realms is two people (property 1). A
 * PRINCIPAL IS NOT A MEMBER: users and the estate diverge here (the holder,
 * 2026-12-08). A wifi user of netcfgd's need have no key, no device and
 * nothing else in fuzznet; a login admits to an audience and makes nobody
 * a host, a contact or an admin.
 *   login:NAME       a user this estate keeps a login for, nobody else
 *   fuzznet:KEYHEX   a person by their identity root, any of whose devices
 *                    presents its own key. FULLY INTEGRATED users (the
 *                    holder, 2026-12-08): a key holding
 *                    `fuzznet.login/AUDIENCE` by a chain that verifies is
 *                    admitted from the capability graph itself -- granted,
 *                    delegated, expired and revoked as every capability is
 *                    -- with SOURCE `chain`; a kept login row for the same
 *                    principal adds its attributes, and admits too where no
 *                    chain does
 *   local:NAME       a user of this machine (sec 904)
 *   any other word   an outside authority's: `radius:corp`, `ldap:...`,
 *                    `krb:REALM` -- answered by the outside seam below
 * SOURCE is 1 to 16 of a-z, 0-9 and `-`; NAME 1 to 96 bytes, %XX escaped
 * where the grammar needs it.
 *
 * AN AUDIENCE is what the login is for, a consumer's word of 1 to 16 of a-z,
 * 0-9 and `-`: netcfgd's `network`, an operator's `raidcfgd`. A login
 * admits to one audience only, and the capability that may answer for one
 * (`fzn_node_auth_capability`) answers for no other and grants nothing on
 * any host (property 5).
 *
 * KEPT AS ESTATE SETTINGS, at an admin's rank (sec 540): so a login is
 * carried to every host of the estate as every setting is, decided on from
 * what a host holds through a partition, withdrawn by a clear carried on
 * contact (properties 3 and 4), and set only by those who may set the
 * estate's configuration.
 *   auth/login/AUDIENCE/ID   PRINCIPAL [ATTRIBUTES], both %XX escaped
 *   auth/password/ID         a verifier the `verifier` ops made and read;
 *                            ALWAYS SEALED (the holder, 2026-12-10) to each
 *                            of the principal's AUTHORITIES, in that host's
 *                            own cell, and shown by no verb; `-` for a
 *                            password taken away
 *   auth/password-mark/ID  a mark of the password now kept, another each time
 *                            it is set or removed, for whoever was let in by
 *                            one to be known by (sec 1838)
 *   auth/form/FORM/ID        the secret that form is checked by, sealed and
 *                            unshown as a password is; made when the
 *                            password is set, and only where ...
 *   auth/method/AUDIENCE     ... an audience of the principal's takes the
 *                            form: the forms' names, apart by spaces. Unset,
 *                            none
 *   auth/certificate/PRINT   SHA256 PRINCIPAL [LABEL]: whose a certificate
 *                            is, PRINT the first 24 digits of its SHA-256
 * AN AUTHORITY FOR AN AUDIENCE is a host that holds its ANSWER capability,
 * fzn_node_auth_capability's: a root's host, and each one a root gave it
 * by `grant auth AUDIENCE KEY`. A principal's authorities are those of every
 * audience they have a login to. No other host can check a password, or be
 * made to guess at one: it asks an authority.
 * ID is 24 hex digits of a hash of the principal. ATTRIBUTES are the
 * consumer's, carried and never read here (property 2): a zone, a VLAN, a
 * session's length.
 *
 * THE VERBS, this node's own user only:
 *
 *   set login AUDIENCE PRINCIPAL [ATTRIBUTES]
 *                         PRINCIPAL may log in to AUDIENCE, answered with
 *                         ATTRIBUTES, the rest of the line, %XX undone
 *   remove login AUDIENCE PRINCIPAL
 *                         and, where that was their last login, their
 *                         password and certificates, which would otherwise
 *                         come back with the name
 *   set login-password PRINCIPAL PASSWORD
 *                         PRINCIPAL's password, PASSWORD %XX undone; only a
 *                         verifier is kept
 *   remove login-password PRINCIPAL
 *   get login-password PRINCIPAL   ->  ok none|kept|short|managed
 *                         how it stands, never what it is: `short` and
 *                         `managed` open no machine's door (sec 1847). One set
 *                         before that says `kept` whatever its length
 *   set login-certificate PRINCIPAL SHA256 [LABEL]
 *                         the certificate whose DER hashes to SHA256 is
 *                         PRINCIPAL's, LABEL the device it is on. One
 *                         person has as many as they have devices, each
 *                         taken away alone
 *   remove login-certificate SHA256
 *   list login-certificate [FROM | after PRINCIPAL,SHA256]
 *                         ok FROM SHOWN MORE, then PRINCIPAL,SHA256,LABEL
 *                         per certificate, by principal
 *   list login AUDIENCE [FROM | after PRINCIPAL]
 *                         ok FROM SHOWN MORE, then PRINCIPAL,ATTRIBUTES per
 *                         login, by principal; `-` for none
 *   ask login AUDIENCE password PRINCIPAL PASSWORD
 *   ask login AUDIENCE challenge PRINCIPAL FORM CHALLENGE ANSWER
 *                         a password proved and not shown, by a FORM the
 *                         audience takes; both in hex
 *   ask login AUDIENCE key KEYHEX
 *   ask login AUDIENCE certificate SHA256
 *                         the verdict, property 2:
 *                           ok admit PRINCIPAL SOURCE DECIDER ATTRIBUTES
 *                             and for a challenge PROOF, in hex, `-` for a
 *                             form that has none
 *                           ok refuse WHY DECIDER
 *                           ok busy SECONDS DECIDER
 *                         `busy` is no verdict: whoever would decide has
 *                         spent what it gives this host for now (THE LOOP'S
 *                         TIME, below), and answers again in SECONDS.
 *                         Nobody was refused, so a consumer asks again and
 *                         takes nothing from who is already in.
 *                         SOURCE `chain` (the capability graph),
 *                         `kept` (this estate's logins) or `outside`; DECIDER the deciding host's key; WHY
 *                         and ATTRIBUTES escaped, `-` when empty.
 *
 * fuzznetd adds, beside these, `list login-authority AUDIENCE`: `ok N`, then
 * HOST,HOW per authority it knows of, HOW `here`, `answers`, `waiting`
 * (not sealed every password yet, sec 1756), `away` (it answered none of the
 * last asks), or `unmet` (never reached from here) --
 * so an operator sees that one laptop switched off keeps every password
 * out. And `grant login AUDIENCE KEY` and `grant auth
 * AUDIENCE KEY` (a root's, one hop each) and the `auth` procedure a relay
 * asks (stage 2, fzn_node_auth_decide).
 *
 * A LONG LIST IS CONTINUED `after` the last row's name, as it was listed:
 * none missed or repeated, whatever changed between pages, where a number is
 * a place that moves.
 *
 * A KEY AND A CERTIFICATE ARE ALREADY PROVED when asked about: whoever ended
 * the TLS saw the far end sign with it. So `ask` says whose it is and
 * whether they may log in, and fuzznet reads no X.509: who signed the
 * certificate, and until when it is good, are the TLS end's (sec 1737
 * stage 4). Taking one away here refuses it at once, with no CRL.
 *
 * `ask` is a word of its own, so its verb parses to FZN_VERB_NONE (local/
 * vocabulary.h), as a consumer's would.
 *
 * EVERY DECISION IS TOLD to `decided` -- which host decided, from which
 * source, for which principal and audience, and why a refusal -- for the
 * host's log (property 9). A password is never told.
 *
 * Crypto-free, as node/'s cores are: the hash and the password verifier
 * are the caller's ops.
 */

#ifndef FZN_NODE_AUTH_H
#define FZN_NODE_AUTH_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../chain/chain.h"
#include "../local/vocabulary.h"
#include "../session/commitment.h"

#define FZN_AUTH_SOURCE_MAX 16u
#define FZN_AUTH_NAME_MAX 96u
#define FZN_AUTH_PRINCIPAL_MAX (FZN_AUTH_SOURCE_MAX + 1u + FZN_AUTH_NAME_MAX)
#define FZN_AUTH_AUDIENCE_MAX 16u
#define FZN_AUTH_ATTRIBUTES_MAX 160u
#define FZN_AUTH_PASSWORD_MAX 128u
#define FZN_AUTH_LABEL_MAX 48u
#define FZN_AUTH_WHY_MAX 96u
/* The capability that may ANSWER for an audience, before its name:
 * `fuzznet.auth/network`. */
#define FZN_AUTH_CAPABILITY_PREFIX "fuzznet.auth/"
/* The capability that may LOG IN to one: `fuzznet.login/network`. */
#define FZN_AUTH_LOGIN_PREFIX "fuzznet.login/"

/*
 * A CHALLENGE'S FORM, sec 1753: a way to prove a password by answering a
 * challenge instead of showing it, for a device that can do nothing else.
 * Its check needs a secret of its own made from the password, worth more to
 * a thief than a verifier is, so one is made and kept ONLY for somebody with
 * a login to an audience that takes the form (`auth/method/AUDIENCE`, the
 * forms' names), and goes with the password, with the last such login, and
 * with the audience's word. Sealed to the authorities as a verifier is, and
 * shown by no verb.
 *
 * The caller's op, as the verifier is, so this file knows no cipher:
 * node/challenge_mschap.h is the one there is.
 */
#define FZN_AUTH_FORM_MAX 9u
#define FZN_AUTH_FORM_SECRET_MAX 32u
#define FZN_AUTH_CHALLENGE_MAX 64u
#define FZN_AUTH_ANSWER_MAX 64u
#define FZN_AUTH_PROOF_MAX 32u
typedef struct fzn_node_auth_form {
	const char *name; /* 1 to FZN_AUTH_FORM_MAX of a-z, 0-9 and `-` */
	size_t secret_len, challenge_len, answer_len, proof_len;
	/* The secret of `password` into `out`: 1, or 0 for one it has none of. */
	int (*secret)(const uint8_t *password, size_t len, uint8_t *out);
	/* 1 when `answer` is `secret`'s to `challenge`, with `proof`: what shows
	 * the device in turn that its password is known here. */
	int (*check)(const uint8_t *secret, const uint8_t *challenge, const uint8_t *answer,
	             uint8_t *proof);
} fzn_node_auth_form_t;

/* A VERDICT, property 2. */
typedef struct fzn_node_auth_verdict {
	int admit;
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u];
	/* As the question named it, or as the login's row spells it. */
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	/* `chain`, `kept` or `outside`; empty when nothing answered. */
	char source[16];
	char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u];
	/* Why a refusal, in words for an operator reading a failed login. */
	char why[FZN_AUTH_WHY_MAX + 1u];
	/* A challenge's, for the device in turn; never logged. */
	uint8_t proof[FZN_AUTH_PROOF_MAX];
	size_t proof_len;
	/* NOT DECIDED: ask again in this many seconds. 0 for a verdict. */
	uint32_t busy;
	/* The host that decided, property 9. */
	uint8_t decider[FZN_PUBKEY_LEN];
} fzn_node_auth_verdict_t;

/* THE REFUSALS A PASSWORD QUESTION IS COUNTED BY, word for word, so that a
 * host that relayed one counts it too. WHY is for the operator and the log:
 * whoever is being let in or not is told only that they are not, or the
 * words tell them which names exist. */
#define FZN_AUTH_WHY_WRONG "wrong password"
#define FZN_AUTH_WHY_NOBODY "no login for that principal"
#define FZN_AUTH_WHY_UNSET "no password is kept here for that principal"
/* NO VERDICT, sec 1756: this authority was not sealed the password yet, where
 * another was. Not checked, not counted, and the next authority is asked. */
#define FZN_AUTH_WHY_UNSEALED "the password has not reached this host yet"
/* NOR THIS, sec 2331: this host has just joined, or was put back from a backup, and has yet to
 * hear which devices were taken back. */
#define FZN_AUTH_WHY_UNHEARD \
	"this device has not heard yet which devices were taken back: turn another of yours on, or wait"
#define FZN_AUTH_WHY_ANEW "their password was set before it could be used so: set it again"

/* THE QUESTION, as the outside seam receives it. */
typedef struct fzn_node_auth_question {
	const char *audience;
	const char *principal; /* empty for a key or a certificate */
	const char *method;    /* `password`, `challenge`, `key` or `certificate` */
	/* The password, the answer, the key or the certificate's SHA-256. */
	const uint8_t *credential;
	size_t credential_len;
	/* A challenge's: its form's name, and what the device was asked. */
	const char *form;
	const uint8_t *challenge;
	size_t challenge_len;
	/* THE HOST ASKING, FZN_PUBKEY_LEN, as the caller proved it; NULL for
	 * this one. Never read from the question's own words. */
	const uint8_t *asker;
	/* WHO WAITS FOR ITS WRONG ONES, where that is narrower than the host asking:
	 * one address at a door, so a stranger guessing at a name from theirs does not
	 * keep its owner out from another (sec 1841). 32 bytes; NULL for `asker`. The
	 * host that decides counts every one of them together all the same. */
	const uint8_t *guesser;
} fzn_node_auth_question_t;

/* A QUESTION READ, with the room its words are kept in: `q` points into it,
 * so it is wiped as a whole and never copied. */
typedef struct fzn_node_auth_asked {
	fzn_node_auth_question_t q;
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u], principal[FZN_AUTH_PRINCIPAL_MAX + 1u],
	     form[FZN_AUTH_FORM_MAX + 1u];
	uint8_t credential[FZN_AUTH_PASSWORD_MAX + 1u], challenge[FZN_AUTH_CHALLENGE_MAX], guesser[FZN_PUBKEY_LEN];
} fzn_node_auth_asked_t;

/*
 * WRONG PASSWORDS COUNTED, per principal AND HOST ASKING (sec 1750), on the
 * host that checks them and on the one that asked. A check is Argon2id's 19
 * MiB and about 0.1 s of the caller's one loop, and whoever stands by an
 * access point may ask for as many as they like. So after
 * FZN_AUTH_WRONG_FREE in a row the next are refused unchecked, for 1 s and
 * twice as long after each further wrong one, to FZN_AUTH_WAIT_MAX_S. A right
 * password, a new one set here, or FZN_AUTH_WRONG_FORGET_S without a wrong
 * one starts again. The cost, said: while somebody guesses at a
 * principal through one host, that principal waits there too, a minute at
 * most at a time -- and nowhere else.
 *
 * AND LOCKED BY THE HOST THAT DECIDES, alone, sec 1750: a guesser at many
 * hosts has each one's ten, so FZN_AUTH_LOCK_WRONG wrong ones in an hour
 * through all of them together refuse that principal's password, the right
 * one too, for FZN_AUTH_LOCK_S; then the count starts again. One host's waits
 * let through about 75 an hour, so a phone left with an old password locks
 * nobody out. A new password lifts it, once the host that decides has it. A key
 * and a certificate are not guessed at and are never kept out, and whoever
 * is in already stays. `guessed` tells of it, and from
 * FZN_AUTH_GUESSED_TELL on at each doubling.
 *
 * A NAME NOBODY HAS IS TREATED AS A REAL ONE, sec 1750: checked against
 * nothing at the same cost, counted, made to wait and relayed the same. A
 * refusal at once for such a name told a stranger, by the clock alone,
 * which names are real.
 *
 * So the counts are a table of plain slots, a name and a host finding theirs
 * by a hash under `guess_key`, the caller's secret: made-up names push no
 * real one out, and nobody can choose names that share a victim's. Two that
 * do share one wait together, which is rare in a table as large as
 * FZN_AUTH_GUESSES: the loop's time, below, bounds how many are ever counted.
 */
#define FZN_AUTH_WRONG_FREE 10u
#define FZN_AUTH_WAIT_MAX_S 60u
#define FZN_AUTH_WRONG_FORGET_S 3600u
#define FZN_AUTH_GUESSED_TELL 50u
#define FZN_AUTH_LOCK_WRONG 200u
#define FZN_AUTH_LOCK_S 900u
#define FZN_AUTH_GUESSES 8192u
#define FZN_AUTH_GUESS_KEY 32u
typedef struct fzn_node_auth_guess {
	uint32_t wrong; /* in a row; 0 for a slot unused */
	/* The last of them; for a principal's through every host, the first,
	 * or when it was locked. */
	uint64_t at_ms;
} fzn_node_auth_guess_t;

/*
 * THE LOOP'S TIME, sec 1750: what a host may spend deciding, in the time
 * spent rather than questions counted, so a slow board gives fewer. Checking
 * a password, and asking an outside authority, take FZN_AUTH_SHARE_MS of
 * each second at most, over all who ask; shared evenly among the hosts that
 * asked within FZN_AUTH_ASKING_S, each with FZN_AUTH_BURST_MS saved up at
 * most. So strangers hammering one access point spend that one's share, the
 * rest of the estate logs in, and the node has the rest of its second for
 * everything else. A host out of its share is told `busy`.
 */
#define FZN_AUTH_SHARE_MS 400u
#define FZN_AUTH_BURST_MS 1000u
#define FZN_AUTH_ASKING_S 10u
typedef struct fzn_node_auth_asker {
	uint8_t host[FZN_PUBKEY_LEN];
	int64_t left_us; /* below 0 once overspent */
	uint64_t at_ms;  /* when last asked; 0 for a slot unused */
} fzn_node_auth_asker_t;

typedef struct fzn_node_auth {
	/* SET while somebody only let manage logins asks, sec 1842: the password they
	 * set is marked as theirs (`p`), and a machine's door takes none such. */
	int by_grant;
	/* THE ESTATE CELL `key` IN FORCE: 1 with its value
	 * (FZN_SETTING_VALUE_MAX), or 0. */
	int (*get)(void *ctx, const char *key, size_t key_len, uint8_t *value, size_t *value_len);
	/* WRITE the estate cell, `set` 0 a clear: NULL when written, else the
	 * refusal's words. */
	const char *(*put)(void *ctx, const char *key, size_t key_len, int set, const uint8_t *value,
	                   size_t value_len);
	/* A LOGIN IS BEING TAKEN AWAY, sec 1865, and what it let `principal` do at this
	 * host's own door is to go first, or whoever is next let in by that name has it:
	 * NULL when gone or never there, else why not, and the login stays. NULL, and
	 * this host has no door. */
	const char *(*leaving)(void *ctx, const char *audience, const char *principal);
	/* EVERY ESTATE CELL IN FORCE whose key opens with `prefix`, each to
	 * `fn`: 1, or 0 when the store cannot be walked. */
	int (*each)(void *ctx, const char *prefix, size_t prefix_len,
	            void (*fn)(void *fn_ctx, const char *key, size_t key_len, const uint8_t *value,
	                       size_t value_len),
	            void *fn_ctx);
	/* WHOSE DEVICE `key` IS: 1 with the person's identity root in `root`,
	 * or 0 for nobody this host knows, when the key is itself a person, as a
	 * login may name it; a key refused here is answered 1 with zeros, which is
	 * nobody's login, and let in by no grant to the key itself either (sec
	 * 2223). NULL: a key is its own root only. */
	int (*whose)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], uint8_t root[FZN_PUBKEY_LEN]);
	/* WHETHER THIS HOST IS YET TO HEAR which devices were taken back, sec 2331
	 * (`node/unheard.h`): it decides about no key until it has. NULL: it has. */
	int (*unheard)(void *ctx);
	/* WHETHER `key` HOLDS `capability` -- fzn_node_auth_login_capability's
	 * -- by a chain that verifies now. NULL: no chain admits. */
	int (*holds)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const fzn_cap_id_t *capability);
	/* The capability `holds` is asked for, per audience: the caller derives
	 * it with fzn_node_auth_login_capability. 1 with it, or 0. */
	int (*login_capability)(void *ctx, const char *audience, size_t len, fzn_cap_id_t *out);
	/* A VERIFIER for `password`: its length in `out` (at most `cap`
	 * printable bytes, no space), or 0. */
	size_t (*verifier_make)(void *ctx, const uint8_t *password, size_t len, char *out, size_t cap);
	/* 1 when `password` is the one `verifier` was made from. `verifier`
	 * NULL, for a name that has none: 0, having taken as long. */
	int (*verifier_check)(void *ctx, const uint8_t *verifier, size_t verifier_len,
	                      const uint8_t *password, size_t len);
	/* THE OUTSIDE SEAM, property 3's third way: a consumer's own authority
	 * -- a RADIUS server, a directory, a realm -- asked for a principal
	 * this estate keeps no login for, and whose source is not fuzznet's
	 * own (`login`, `fuzznet`, `local`). 1 with `*verdict` filled, or 0 when
	 * it has no answer. NULL: none, and such a principal is refused. fuzznet
	 * speaks no outside protocol itself; a consumer that does plugs in
	 * here, and its answer is carried and accounted for as the estate's. */
	int (*outside)(void *ctx, const fzn_node_auth_question_t *question,
	               fzn_node_auth_verdict_t *verdict);
	/* THE VALUE IN FORCE HERE for `key` -- this host's cell, else its
	 * group's, else the estate's (sec 868): 1 with it, or 0. Read for
	 * `auth/decide`. NULL: this host decides every question itself. */
	int (*here)(void *ctx, const char *key, size_t key_len, uint8_t *value, size_t *value_len);
	/* THE HOSTS OF GROUP `name` that may decide, into `hosts`: how many,
	 * at most `cap`. Only hosts an admin or a root put in the group, and
	 * that still stand (sec 879). NULL: `auth/decide` names no group. */
	size_t (*group_hosts)(void *ctx, const char *name, size_t len, uint8_t (*hosts)[FZN_PUBKEY_LEN],
	                      size_t cap);
	/* ASK HOST `host` the question, stage 2: 1 with its verdict -- read by
	 * fzn_node_auth_verdict_read from its answer -- or 0 when it did not
	 * answer. The question travels inside the node's sealed hop, never
	 * outside it (property 8). */
	int (*relay)(void *ctx, const uint8_t host[FZN_PUBKEY_LEN], const fzn_node_auth_question_t *q,
	             fzn_node_auth_verdict_t *verdict);
	/* The capability that may ANSWER for an audience, as
	 * `login_capability` is the one that may log in: 1 with it, or 0. */
	int (*answer_capability)(void *ctx, const char *audience, size_t len, fzn_cap_id_t *out);
	/* Milliseconds, for the offline bound. NULL: no bound can be kept,
	 * and a relay none of whose deciders answers refuses. */
	uint64_t (*now_ms)(void *ctx);
	/* When K deciders last answered this host, kept by the caller: the
	 * start of the offline bound (stage 2). May be NULL, as `now_ms`. */
	uint64_t *heard_ms;
	/* SEAL `value` under `key` (`auth/password/ID`) to each of the
	 * principal's authorities, and keep what a later one is sealed it from:
	 * NULL, or the refusal's words. NULL: this host seals nothing, so it
	 * sets no password. */
	const char *(*seal)(void *ctx, const char *key, size_t key_len, const uint8_t *value, size_t len);
	/* TAKE AWAY what `seal` put anywhere under `key`: NULL, also where there
	 * was nothing, or the refusal's words. */
	const char *(*unseal)(void *ctx, const char *key, size_t key_len);
	/* THE FORMS A CHALLENGE MAY HAVE here, sec 1753. None: no challenge is
	 * taken. */
	const fzn_node_auth_form_t *const *forms;
	size_t n_forms;
	/* WHETHER ANOTHER HOST HOLDS what `seal` put under `key` and this one
	 * does not: 1 for an authority whose box is still on its way. NULL: never. */
	int (*elsewhere)(void *ctx, const char *key, size_t key_len);
	/* THE AUTHORITIES FOR `audience` this host knows of, into `hosts`: how
	 * many, at most `cap`. Where this host is one, itself alone, unless
	 * `others`: then every other. NULL: this host decides. */
	size_t (*authorities)(void *ctx, const char *audience, size_t len, int others,
	                      uint8_t (*hosts)[FZN_PUBKEY_LEN], size_t cap);
	/* The counts above, the caller's, zeroed at first. NULL or no
	 * `now_ms`: nothing is counted. */
	fzn_node_auth_guess_t *guesses;
	size_t n_guesses;
	/* FZN_AUTH_GUESS_KEY random bytes nobody else has. NULL: the slots can
	 * be foreseen. */
	const uint8_t *guess_key;
	/* WHAT EACH ASKING HOST HAS LEFT, the caller's, zeroed at first. NULL
	 * or no `now_ms`: every question is taken. */
	fzn_node_auth_asker_t *askers;
	size_t n_askers;
	/* A PRINCIPAL WITH A LOGIN HERE GUESSED AT, `wrong` times within the
	 * hour through every host, as above; `locked` for this many seconds, or
	 * 0. May be NULL. */
	void (*guessed)(void *ctx, const char *principal, uint32_t wrong, uint32_t locked);
	/* EVERY DECISION, property 9. May be NULL. */
	void (*decided)(void *ctx, const fzn_node_auth_verdict_t *verdict);
	const fzn_hash_ops_t *hash;
	/* The deciding host's key, as a verdict names it. */
	const uint8_t *self;
	void *ctx;
} fzn_node_auth_t;

/* WHETHER `principal`, `len` bytes, is one: `SOURCE:NAME` as above. */
int fzn_node_auth_principal_ok(const char *principal, size_t len);

/* WHETHER `audience` is one. */
int fzn_node_auth_audience_ok(const char *audience, size_t len);

/* THE CAPABILITY THAT MAY ANSWER FOR `audience`, property 5: named
 * FZN_AUTH_CAPABILITY_PREFIX and the audience, under `service` and
 * `product` as every node capability is (chain/service.h). It is none of
 * admin, retention or the node's own, so a host holding it commands
 * nothing. FZN_CHAIN_OK, or as fzn_service_capability refuses; MALFORMED
 * for an audience out of shape. */
fzn_chain_err_t fzn_node_auth_capability(uint32_t service, uint32_t product, const char *audience,
                                         size_t len, const fzn_hash_ops_t *hash,
                                         fzn_cap_id_t *out);

/* THE CAPABILITY THAT MAY LOG IN TO `audience`: FZN_AUTH_LOGIN_PREFIX and
 * the audience, as fzn_node_auth_capability derives its own. */
fzn_chain_err_t fzn_node_auth_login_capability(uint32_t service, uint32_t product,
                                               const char *audience, size_t len,
                                               const fzn_hash_ops_t *hash, fzn_cap_id_t *out);

/* DECIDE `question` from what this host holds, telling `decided`: 1 with
 * `*verdict` filled, admit or refuse, or 0 for a question out of shape. */
int fzn_node_auth_decide_here(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *question,
                              fzn_node_auth_verdict_t *verdict);

/*
 * DECIDE `question` WHERE THIS HOST'S CONFIGURATION SAYS, stage 2 of sec
 * 1737 -- the relay, and k of n. `auth/decide`, read by `here`:
 *
 *   absent                   this host decides, fzn_node_auth_decide_here;
 *                            but a PASSWORD where it is no authority for the
 *                            audience is asked of those that are, the first
 *                            to answer deciding
 *   local                    this host decides, passwords too, which only an
 *                            authority can
 *   HOST... [k=K]            each HOST, 64 hex digits, asked in turn, this
 *                            host deciding here where it is one; in an order
 *                            the principal's hash gives, the same wherever
 *                            it is asked, so people are spread over them,
 *                            and one person's guesses, lock and logins meet
 *                            on one host (each host's own where it decides
 *                            itself);
 *                            admitted once K admit the same principal with
 *                            the same attributes (sec 2223), refused once K
 *                            can no longer; K 1 when unsaid, at most the hosts'
 *                            count. A setting's value holds three keys; the
 *                            same key twice is out of shape
 *   group=NAME [k=K]         the hosts of group NAME instead (sec 868), at
 *                            most 64 of them; fewer than K, refused
 *
 * A HOST IS ASKED ONLY WHILE IT HOLDS the audience's ANSWER capability
 * (`answer_capability` and `holds`, property 5). The question carries the
 * password, so one that may not answer is never sent it; it counts as a
 * refusal of its own.
 *
 * THROUGH A PARTITION (property 4): when fewer than K answered and none
 * refused, this host decides from its own copy of the logins, which every
 * host of the estate holds -- if K answered it within the estate's
 * `auth/offline` (a count and d, h, m or s; 1d when unset; 0s never).
 * That is the stated bound on how late a revocation may arrive: a login
 * removed while the deciders cannot be reached is still admitted here at
 * most that long after K last answered. Past it, refused.
 *
 * A PASSWORD CHECKED AND WRONG ENDS IT, whatever K: every authority holds
 * the same verifier, so the next would say the same for another 0.1 s and
 * count the guess again.
 *
 * A BUSY DECIDER IS NOT A PARTITION: the next is asked, and where K cannot
 * be had for it the answer is `busy`, never this host's own copy -- or
 * whoever floods a decider could have a login it has withdrawn let in.
 */
int fzn_node_auth_decide(const fzn_node_auth_t *auth, const fzn_node_auth_question_t *question,
                         fzn_node_auth_verdict_t *verdict);

/*
 * THE SAME, A STEP AT A TIME, sec 2050: for a caller that serves others while
 * a decider is asked, rather than waiting for it in place as `relay` does.
 *
 *   d = fzn_node_auth_ask_begin(auth, line, len);   `ask login`'s words after those two
 *   while (fzn_node_auth_ask_next(d, host, &q))    ask HOST the question Q ...
 *       fzn_node_auth_ask_took(d, verdict);        ... its verdict, or NULL for none
 *   n = fzn_node_auth_ask_said(d, reply, cap);     `ask login`'s answer, word for word
 *   fzn_node_auth_ask_end(d);
 *
 * Exactly the hosts `fzn_node_auth_decide` would ask, in its order, each asked
 * only after the one before has answered or not; `decided` is told once. NULL
 * from begin where there is no room. The question is kept inside, so `line`
 * may go; end wipes it. A decision left before `ask_said` counts every decider
 * not yet heard as not answering.
 */
typedef struct fzn_node_auth_deciding fzn_node_auth_deciding_t;
fzn_node_auth_deciding_t *fzn_node_auth_ask_begin(const fzn_node_auth_t *auth, const uint8_t *line, size_t len);
int fzn_node_auth_ask_next(fzn_node_auth_deciding_t *d, uint8_t host[FZN_PUBKEY_LEN],
                           const fzn_node_auth_question_t **question);
void fzn_node_auth_ask_took(fzn_node_auth_deciding_t *d, const fzn_node_auth_verdict_t *verdict);
size_t fzn_node_auth_ask_said(fzn_node_auth_deciding_t *d, char *reply, size_t cap);
void fzn_node_auth_ask_end(fzn_node_auth_deciding_t *d);

/* WHETHER THE QUESTION `line` (`ask login`'s words after those two) would be
 * asked of other hosts. */
int fzn_node_auth_relays(const fzn_node_auth_t *auth, const uint8_t *line, size_t len);

/* WHETHER `principal`'S LOGIN TO `audience` STILL STANDS by what is kept here,
 * for somebody let in before and asking again, sec 1835: 1 where its row is
 * there. For an outside authority's principal there is none to ask. */
int fzn_node_auth_stands(const fzn_node_auth_t *auth, const char *audience, const char *principal);
/* WHAT THAT LOGIN CARRIES, its consumer's words, into `out`: "" for none. */
void fzn_node_auth_attributes(const fzn_node_auth_t *auth, const char *audience, const char *principal,
                              char out[FZN_AUTH_ATTRIBUTES_MAX + 1u]);
/* THE SAME OF SOMEBODY LET IN BY `key`: the whole verdict asked again here and
 * told to no log, as a key costs nothing to judge -- so a device its owner
 * revoked is out though the owner's login stands. 1 while `key` is admitted as
 * `principal`. */
int fzn_node_auth_key_stands(const fzn_node_auth_t *auth, const char *audience, const uint8_t key[FZN_PUBKEY_LEN],
                             const char *principal);
/* WHAT A MACHINE'S DOOR TAKES (sec 1841): a password of this many characters, and
 * none set by somebody only granted `login`. */
#define FZN_AUTH_DOOR_PASSWORD_MIN 15u
size_t fzn_node_auth_characters(const uint8_t *text, size_t len);
/* ITS FIRST LETTER `p` where somebody only granted `login` set it, and else `s`
 * for one under FZN_AUTH_DOOR_PASSWORD_MIN. */
/* A MARK OF `principal`'S PASSWORD as last set or removed, carried to every host
 * (`auth/password-mark/ID`): equal while it is the same one, "" where none was
 * ever made. Whoever came in under another is out, sec 1838. It is of the
 * verifier's hash, whose salt no host but an authority has, so it helps nobody
 * guess. */
#define FZN_AUTH_MARK_LEN 16u
void fzn_node_auth_password_mark(const fzn_node_auth_t *auth, const char *principal, char out[FZN_AUTH_MARK_LEN + 1u]);

/* WHETHER A LOGIN TO `audience` WANTS the secret `key` names, for the host that
 * seals them: a password's verifier always, a form's secret where the
 * audience takes that form. */
int fzn_node_auth_secret_wanted(const fzn_node_auth_t *auth, const char *audience, size_t audience_len,
                                const uint8_t *key, size_t len);

/* WHETHER `key` NAMES A LOGIN'S SECRET, opened for a check and never shown. */
int fzn_node_auth_secret_key(const uint8_t *key, size_t len);

/* THE QUESTION AS A LINE, what `ask login` takes after its audience-first
 * words, escaped, for the outside authority's procedure: a password's, a key's
 * or a certificate's. Its length, or 0 when it does not fit, or a challenge,
 * which is asked outside of nobody. */
size_t fzn_node_auth_question_line(const fzn_node_auth_question_t *question, char *out, size_t cap);

/* BETWEEN HOSTS, node/login_wire.situ: the question a relay sends as the
 * `auth` procedure's arguments, and the verdict that answers it. Each writer
 * its length, or 0 for what does not fit; each reader 1, or 0 for bytes out
 * of shape, with nothing left behind. */
#define FZN_AUTH_WIRE_MAX 512u
size_t fzn_node_auth_question_write(const fzn_node_auth_question_t *q, uint8_t *out, size_t cap);
int fzn_node_auth_question_read(const uint8_t *in, size_t len, fzn_node_auth_asked_t *asked);
size_t fzn_node_auth_verdict_write(const fzn_node_auth_verdict_t *v, uint8_t *out, size_t cap);
int fzn_node_auth_verdict_read(const uint8_t *in, size_t len, fzn_node_auth_verdict_t *v);

/* ANSWER A RELAYED QUESTION, the `auth` procedure's body: `args` decided HERE
 * (a decider never relays further, so no question goes round) for `asker`, the
 * host that proved itself by asking, the verdict written into `out`. Its
 * length, or 0 for a question out of shape. */
size_t fzn_node_auth_answer(const fzn_node_auth_t *auth, const uint8_t asker[FZN_PUBKEY_LEN],
                            const uint8_t *args, size_t len, uint8_t *out, size_t cap);

/* THE PROCEDURE A CONSUMER ANSWERS AN OUTSIDE LOGIN BY, stage 3: an
 * extension's or a follower's (node/daemon.h, sec 853), of this name.
 * fuzznetd's `outside` hands it fzn_node_auth_question_line's words and
 * reads its answer, the rest of the line as it stands:
 *   admit [ATTRIBUTES]
 *   refuse [WHY]
 *   unknown                  a principal it knows nothing of
 * Anything else, or no answer, is an authority that failed, and is said as
 * one: a refusal either way. It runs in the node's
 * loop, so it answers within the 3 s a call has. Only this node asks it;
 * another host asks `auth`, whose relay carries the verdict back. */
#define FZN_AUTH_OUTSIDE_PROCEDURE "outsidelogin"

/* READ THAT ANSWER: 1 with `*verdict`'s admit, and attributes or why; -1
 * for `unknown`; 0 for one out of shape or longer than a verdict holds, which admits nobody. */
int fzn_node_auth_outside_read(const uint8_t *answer, size_t len, fzn_node_auth_verdict_t *verdict);

/* THE VERBS above: the reply's length, or 0 for a line not this module's. */
size_t fzn_node_auth_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                           char *reply, size_t cap);

#endif /* FZN_NODE_AUTH_H */
