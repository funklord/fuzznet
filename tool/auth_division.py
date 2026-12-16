#!/usr/bin/env python3
"""User, host, machine and estate, beside today's rules: sec 1819's question put
to sec 1829's instrument. Part of `python3 tool/auth_model.py`; alone,

    python3 tool/auth_division.py            the tables
    python3 tool/auth_division.py --cases    every case of the division's judge,
                                             one a line, for the C skeleton
                                             (`chain/test/division_test.c`)

THE DIVISION: every host -- one account on one machine, or one app on a phone --
belongs to a MACHINE or to a USER, said by a record its owner signed; an
estate's roots say which machines are its own, and grant each user a level.

THE WORLD of the tables, small enough to try whole: three machines (m1 the one
asked, m2 a laptop people use, m3 where the estate's root key is); funk, granted
manage, with a host on m2 and two apps on a phone, each its own host; alex,
granted look, with a host on m2 and an app on a phone, installed since; bea, granted use, with an account on m2 and no
host; a visitor with a login, and a stranger.

Eight families, each a rule tried in variants, today's first where there is one:

    judging     who is let do what, by what decides it
    reach       what one stolen key, account or machine gives, and as whom
    superuser   an everyday admin, one who elevates, and one apart
    no host     a person whose requests go by the machine's own host
    claiming    a user signing for a host that is not theirs
    lost        a phone gone, by where the user's own key is kept
    granting    who may grant, and what stands when a granter goes
    keeping     who holds a person's own notes, and who reads them, by whose
                estate their hosts are in

The model is the rules alone: keys are names, signatures sound, and a unix
account's boundary holds except against its machine's root. BOUNDED: every space
below is finite and small; no files, no processes.
"""

import itertools
import sys

LEVELS = ("nothing", "look", "use", "manage")
NOTHING, LOOK, USE, MANAGE = range(4)

TARGET = "m1"
MACHINES = ("m1", "m2", "m3")
GRANT = {"funk": MANAGE, "alex": LOOK, "bea": USE}
# host: (its user or None for the machine's own, the machine it is on)
HOSTS = {
	"m1": (None, "m1"), "m2": (None, "m2"), "m3": (None, "m3"),
	"funk@m2": ("funk", "m2"), "alex@m2": ("alex", "m2"),
	"funk/hydra": ("funk", "phone"), "funk/snurra": ("funk", "phone"),
	"alex/snurra": ("alex", "alex's phone"),
}
ACCOUNTS = {"bea": "m2"}  # people with an account there and no host
VISITOR = LOOK


# ---- judging ---------------------------------------------------------------
#
# A request reaches TARGET signed by a host's key, perhaps saying for which
# user. Each rule answers with the most that request may do there.

def judge_member(key, claim):
	"""TODAY, as netcfgd's `remote { root = true }` has it: any key of the estate."""
	return MANAGE if key in HOSTS else NOTHING


def judge_claim(key, claim):
	"""The grant of whoever the request SAYS it is for; a machine's own with none."""
	if key not in HOSTS:
		return NOTHING
	return GRANT.get(claim, NOTHING) if claim else MANAGE


def judge_listed(key, claim, listed=("funk@m2", "alex@m2", "funk/hydra", "funk/snurra")):
	"""Each machine keeps a list of whose host is whose, written by hand: one not
	on it yet -- alex/snurra, installed since -- is taken for a machine, as today."""
	if key not in HOSTS:
		return NOTHING
	return GRANT[HOSTS[key][0]] if key in listed else MANAGE


def judge_division(key, claim):
	"""The owner the host's own record names, and that owner's grant. A machine's
	host is a peer and no administrator: what machines do for each other is not a
	level of a person's."""
	if key not in HOSTS or HOSTS[key][0] is None:
		return NOTHING
	return GRANT[HOSTS[key][0]]


def judge_division_strong(key, claim):
	"""The same, with machines administering each other as they do today."""
	if key in HOSTS and HOSTS[key][0] is None:
		return MANAGE
	return judge_division(key, claim)


JUDGES = {
	"member (today)": judge_member,
	"claimed user": judge_claim,
	"listed by hand": judge_listed,
	"division, machines manage": judge_division_strong,
	"division, machines peers": judge_division,
}


def judging(judge):
	"""Every person at every host of theirs, saying the truth or any lie: how often
	more is let than they were granted, and how often an honest one is let less."""
	over = under = asked = 0
	for key, (user, _) in HOSTS.items():
		if user is None:
			continue
		for claim in (None,) + tuple(GRANT):
			got = judge(key, claim)
			asked += 1
			over += got > GRANT[user]
			under += claim == user and got < GRANT[user]
	return {"asked": asked, "over": over, "under": under}


# ---- what one thing stolen reaches -----------------------------------------

THEFTS = {
	"alex's account, infected": ("host", "alex@m2"),
	"funk's account, infected": ("host", "funk@m2"),
	"one app on the phone": ("host", "funk/snurra"),
	"the laptop's root": ("machine", "m2"),
	"m1's neighbour m3's root": ("machine", "m3"),
	"alex's own key": ("user", "alex"),
}


def keys_of(theft, hosts=None):
	"""THE KEYS a theft gives: an account its own, a machine's root every account's
	on it -- the kernel keeps accounts apart and root from none of them."""
	hosts = hosts or HOSTS
	kind, what = theft
	if kind == "host":
		return {what}
	if kind == "machine":
		return {h for h, (_, m) in hosts.items() if m == what}
	return set()


def reach(judge, theft):
	"""The most it may do at TARGET, whatever it claims. A user's own key makes hosts
	for that user, so it is worth their grant under the division and, where
	membership decides, nothing: it is no member."""
	if theft[0] == "user":
		return GRANT[theft[1]] if judge in (judge_division, judge_division_strong) else NOTHING
	return max((judge(k, c) for k in keys_of(theft) for c in (None,) + tuple(GRANT)), default=NOTHING)


# ---- a superuser -----------------------------------------------------------
#
# funk works every day at m2. Each shape gives what funk's everyday grant is,
# where manage can be reached from, and the hosts that hold it.

SUPERUSERS = {
	# name: (everyday grant, hosts holding manage: (account, machine), elevated in the everyday session?)
	"everyday is admin (today)": (MANAGE, (), False),
	"elevates when needed": (LOOK, (), True),
	"a user apart, by su": (LOOK, (("admin", "m2"),), True),
	"apart, own login on m2": (LOOK, (("admin", "m2"),), False),
	"apart, on another device": (LOOK, (("admin", "m3"),), False),
}


def superuser(shape):
	"""What each theft reaches. What is typed or done in an infected session is the
	infection's too: elevating there, or going to another account from it, hands it
	over. An account apart falls with its machine and not with its neighbour."""
	everyday, apart, from_session = SUPERUSERS[shape]
	hosts = {"funk@m2": ("funk", "m2"), "funk/app": ("funk", "phone")}
	for user, machine in apart:
		hosts["%s@%s" % (user, machine)] = (user, machine)
	grants = {"funk": everyday, "admin": MANAGE}
	row = {}
	for name, theft in (("infected session", ("host", "funk@m2")), ("phone app", ("host", "funk/app")),
	                    ("laptop's root", ("machine", "m2"))):
		got = max((grants[hosts[k][0]] for k in keys_of(theft, hosts)), default=NOTHING)
		if from_session and "funk@m2" in keys_of(theft, hosts):
			got = MANAGE
		row[name] = got
	return row


# ---- a person with no host -------------------------------------------------
#
# bea has an account on m2 and no host: a request of hers goes by m2's own host.

def by_machine(rule, user, machine, people_there):
	"""What TARGET lets a request of `machine`'s own host do, said to be `user`'s."""
	if rule == "as the machine (today)":
		return MANAGE
	if rule == "refused":
		return NOTHING
	if rule == "the machine vouches":
		return GRANT.get(user, NOTHING)
	if rule == "vouches for its own people":
		return GRANT.get(user, NOTHING) if user in people_there else NOTHING
	raise KeyError(rule)


NO_HOST = ("as the machine (today)", "refused", "the machine vouches", "vouches for its own people")


def no_host(rule, funk_on_laptop):
	"""bea's own request, and the most the laptop's root may then do at TARGET: by
	its own host's word, or by the key of any host on it. Where funk has a host
	there, that key is worth funk's grant whatever the rule."""
	there = {u for u, m in ACCOUNTS.items() if m == "m2"} | {"alex"} | ({"funk"} if funk_on_laptop else set())
	served = by_machine(rule, "bea", "m2", there) >= GRANT["bea"]
	word = max(by_machine(rule, u, "m2", there) for u in GRANT)
	keys = GRANT["funk"] if funk_on_laptop else GRANT["alex"]
	return {"bea served": served, "bea over": by_machine(rule, "bea", "m2", there) > GRANT["bea"],
	        "laptop's root": max(word, keys)}


# ---- claiming a host -------------------------------------------------------

CLAIM_RULES = ("a user's record wins", "a machine's record wins", "two owners, refused", "the host shows its own")


def owner_by(rule, host, records):
	"""Whose `host` is, from every ownership record held: {(owner, host)}, owner None
	for a machine. "Shows its own": the host sends the record it means with the
	request it signs, so another's record about it is never read."""
	own = HOSTS[host][0]
	if rule == "the host shows its own":
		return own
	owners = {o for o, h in records if h == host}
	if len(owners) == 1:
		return owners.pop()
	if rule == "two owners, refused":
		return "nobody"
	if rule == "a machine's record wins":
		return None if None in owners else sorted(owners)[0]
	return sorted(o for o in owners if o is not None)[0]


def claiming(rule):
	"""alex signs "this host is mine" for each host not alex's, in turn: the hosts
	whose standing that changes. A key is signed for by anybody who knows it."""
	true = {(u, h) for h, (u, _) in HOSTS.items()}
	moved = [h for h in HOSTS if HOSTS[h][0] != "alex"
	         and owner_by(rule, h, true | {("alex", h)}) != HOSTS[h][0]]
	return moved


# ---- a phone gone ----------------------------------------------------------
#
# The user's own key is what says which hosts are theirs, and takes that back.

KEPT = {
	# where: (does the thief get it?, can the user still act?)
	"on the phone alone": (True, False),
	"one key, on two devices": (True, True),
	"in a drawer alone": (False, True),
	# SEVERAL KEYS OF ONE'S OWN, as an estate has several roots: what the
	# recovery family says of two roots and a theft, with the owner present.
	"a key on each of two": "k1 (today)",
	"two, and one in a drawer": "k2+offline-root",
}


def lost(kept, estate_blocks):
	"""The phone stolen, two apps of funk's on it. Who can end its standing in the
	estate, what that takes, and whether funk is still funk after it."""
	if isinstance(KEPT[kept], str):
		from auth_model import recovery_outcome
		held = recovery_outcome(KEPT[kept], 2, "theft", 0.0) == "held"
	else:
		thief, user = KEPT[kept]
		# A THIEF WITH THE USER'S KEY signs a new host as fast as one is taken back.
		held = user and not thief
	if held:
		return {"ended by": "the user", "acts": 2, "identity": "kept"}  # one a host
	# THE ESTATE ends it by the user's whole membership, as no host is the last;
	# and they come back as somebody new.
	return {"ended by": "the estate" if estate_blocks else "nobody", "acts": int(estate_blocks), "identity": "lost"}


# ---- granting --------------------------------------------------------------
#
# WHERE a grant holds: a machine, or the whole estate. The estate's root grants
# funk manage everywhere and alex manage on m1 alone; then grants are made.

PLACES = ("m1", "m2", "estate")
GRANT_RULES = ("any manager, anywhere", "a manager, within their own", "the estate's roots alone")


def covers(place, at):
	return place == "estate" or place == at


def level_of(user, at, grants):
	return max((lv for _, u, lv, p in grants if u == user and covers(p, at)), default=NOTHING)


def may_grant(rule, by, level, place, grants):
	if by == "root":
		return True
	if rule == "the estate's roots alone":
		return False
	if rule == "any manager, anywhere":
		return any(level_of(by, m, grants) == MANAGE for m in MACHINES)
	if place == "estate":
		return any(u == by and lv == MANAGE and p == "estate" for _, u, lv, p in grants)
	return level_of(by, place, grants) == MANAGE


def granting(rule, depth=2):
	"""Every sequence of `depth` grants by alex or by whom alex let in: how many leave
	somebody managing a machine alex was never given."""
	begin = (("root", "funk", MANAGE, "estate"), ("root", "alex", MANAGE, "m1"))
	tried = beyond = made = 0
	acts = [(by, to, MANAGE, place) for by in ("alex", "mallory") for to in ("alex", "mallory") for place in PLACES]
	for seq in itertools.product(acts, repeat=depth):
		grants = begin
		for by, to, level, place in seq:
			if may_grant(rule, by, level, place, grants):
				grants += ((by, to, level, place),)
				made += 1
		tried += 1
		beyond += any(level_of(u, "m2", grants) > NOTHING for u in ("alex", "mallory"))
	return {"tried": tried, "beyond": beyond, "made": made}


def after_granter(falls):
	"""alex, managing m1, lets bea use it, and mallory; then alex is removed. With
	grants that FALL with their maker both lose it; that stand, both keep it."""
	made = {"bea (honestly)": USE, "mallory (a way back in)": MANAGE}
	return {who: (NOTHING if falls else level) for who, level in made.items()}


# ---- keeping a person's own data -------------------------------------------
#
# funk writes a note at m2. Who holds it, and who reads it, is a matter of which
# hosts share a stream. `tool/live_division.py` d measures the first two.

SHAPES = {
	# name: (hosts that hold funk's note, those that hold it sealed to him)
	"one estate (today)": (lambda h: True, lambda h: False),
	"machines apart, people contacts": (lambda h: HOSTS[h][0] == "funk", lambda h: False),
	"users within, machines keep all": (lambda h: HOSTS[h][0] in ("funk", None), lambda h: False),
	"users within, machines sealed": (lambda h: HOSTS[h][0] in ("funk", None), lambda h: HOSTS[h][0] is None),
}


def keeping(shape):
	holds, sealed = SHAPES[shape]
	clear = {h for h in HOSTS if holds(h) and not sealed(h)}
	copies = {m for h, (_, m) in HOSTS.items() if holds(h)}
	return {"alex reads it": any(HOSTS[h][0] == "alex" for h in clear),
	        "m3's root reads it": bool(clear & keys_of(("machine", "m3"))),
	        # WHAT IS LEFT when both of funk's own devices are gone.
	        "survives funk's devices": bool(copies - {"m2", "phone"}),
	        "hosts holding it": sum(1 for h in HOSTS if holds(h))}


# ---- the judge, case by case, for the C skeleton ---------------------------

PRESENTS = ("none", "machine", "user")


def verdict(present, own_key, right_signer, user_revoked, blocked, grant, grant_revoked, one_root, want):
	"""THE SKELETON'S RULE, whole. Level wanted: 1 to 3, or 0 for what machines do for
	each other.

	A host presents the record that says whose it is. It must name the key that
	signed the request, be signed by the estate's root for a machine or by a user's
	root, and not be taken back by whoever signed it; the estate may block a host
	whoever signed it. A machine is then a peer, and no more. A user has the level
	the estate granted, unless taken back; where the estate's root IS the user's
	-- one person, one estate, as today -- they manage, and no grant is written."""
	if present == "none" or not own_key or not right_signer or blocked:
		return False
	if present == "machine":
		return want == 0
	if user_revoked or want == 0:
		return False
	if one_root:
		return True
	return not grant_revoked and grant >= want


def cases():
	for c in itertools.product(PRESENTS, (0, 1), (0, 1), (0, 1), (0, 1), range(4), (0, 1), (0, 1), range(4)):
		yield c, verdict(*c)


# ---- the tables, and what is pinned ----------------------------------------

def tables():
	t = {"judging": {n: judging(j) for n, j in JUDGES.items()},
	     "reach": {n: {th: reach(j, what) for th, what in THEFTS.items()} for n, j in JUDGES.items()},
	     "superuser": {s: superuser(s) for s in SUPERUSERS},
	     "no host": {(r, f): no_host(r, f) for r in NO_HOST for f in (False, True)},
	     "claiming": {r: claiming(r) for r in CLAIM_RULES},
	     "lost": {(k, b): lost(k, b) for k in KEPT for b in (False, True)},
	     "granting": {r: granting(r) for r in GRANT_RULES},
	     "keeping": {s: keeping(s) for s in SHAPES}}
	every = list(cases())
	t["cases"] = (len(every), sum(v for _, v in every))
	return t


EXPECT = (
	("judging", "member (today)", "over", 8),
	("judging", "claimed user", "over", 6),
	("judging", "listed by hand", "over", 4),
	("judging", "division, machines peers", "over", 0),
	("judging", "division, machines peers", "under", 0),
	("reach", "member (today)", "alex's account, infected", MANAGE),
	("reach", "division, machines peers", "alex's account, infected", LOOK),
	("reach", "division, machines peers", "the laptop's root", MANAGE),
	("reach", "division, machines peers", "m1's neighbour m3's root", NOTHING),
	("lost", ("a key on each of two", True), "identity", "lost"),
	("lost", ("two, and one in a drawer", True), "identity", "kept"),
	("superuser", "apart, own login on m2", "infected session", LOOK),
	("superuser", "a user apart, by su", "infected session", MANAGE),
	("granting", "any manager, anywhere", "beyond", 84),
	("granting", "a manager, within their own", "beyond", 0),
	("keeping", "one estate (today)", "alex reads it", True),
	("keeping", "machines apart, people contacts", "alex reads it", False),
	("keeping", "machines apart, people contacts", "survives funk's devices", False),
	("keeping", "users within, machines sealed", "survives funk's devices", True),
)


def show(t):
	print("division: who may do what at %s, by what decides it (persons granted manage, look, use):" % TARGET)
	print("%-28s %6s %6s %6s" % ("rule", "asked", "over", "under"))
	for n, r in t["judging"].items():
		print("%-28s %6d %6d %6d" % (n, r["asked"], r["over"], r["under"]))
	print("division: the most one theft may do at %s:" % TARGET)
	print("%-28s %s" % ("rule", " ".join("%-25s" % th for th in THEFTS)))
	for n, r in t["reach"].items():
		print("%-28s %s" % (n, " ".join("%-25s" % LEVELS[r[th]] for th in THEFTS)))
	print("division: a superuser, and what is reached from funk's everyday things:")
	for s, r in t["superuser"].items():
		print("%-28s %s" % (s, " ".join("%s: %-9s" % (k, LEVELS[v]) for k, v in r.items())))
	print("division: bea, with an account on the laptop and no host:")
	for (r, f), row in t["no host"].items():
		print("%-28s funk %-10s bea served %-5s over %-5s the laptop's root: %s"
		      % (r, "on it too" if f else "not on it", row["bea served"], row["bea over"], LEVELS[row["laptop's root"]]))
	print("division: alex signs for hosts not alex's; whose standing that changes:")
	for r, moved in t["claiming"].items():
		print("%-28s %d of %d%s" % (r, len(moved), sum(1 for h in HOSTS if HOSTS[h][0] != "alex"),
		                             " (%s)" % ", ".join(moved) if moved else ""))
	print("division: funk's phone stolen, by where funk's own key is:")
	for (k, b), r in t["lost"].items():
		print("%-25s estate %-9s ended by %-10s in %d act(s), identity %s"
		      % (k, "may block" if b else "may not", r["ended by"], r["acts"], r["identity"]))
	print("division: alex manages m1; grants made from there that reach beyond it:")
	for r, row in t["granting"].items():
		print("%-28s %d of %d sequences" % (r, row["beyond"], row["tried"]))
	print("division: alex removed, what alex granted: falls %s; stands %s"
	      % tuple(", ".join("%s %s" % (w, LEVELS[v]) for w, v in after_granter(f).items()) for f in (True, False)))
	print("division: a note of funk's, by whose estate the hosts are in:")
	for n, row in t["keeping"].items():
		print("%-32s %s" % (n, "  ".join("%s: %-5s" % kv for kv in row.items())))
	print("division: the judge's %d cases, %d let in (the C skeleton agrees with each: division_test)" % t["cases"])


def moved(t):
	"""What no longer reads as pinned, as lines."""
	out = []
	for family, row, column, want in EXPECT:
		got = t[family][row][column]
		if got != want:
			out.append("%s, %s, %s: %r, pinned %r" % (family, row, column, got, want))
	if t["claiming"]["the host shows its own"] or not t["claiming"]["two owners, refused"]:
		out.append("claiming: %r" % t["claiming"])
	return out


def main(argv):
	if argv == ["--cases"]:
		for c, v in cases():
			print(PRESENTS.index(c[0]), *c[1:], int(v))
		return 0
	if argv:
		print(__doc__.split("\n\n")[1], file=sys.stderr)
		return 2
	t = tables()
	show(t)
	for line in moved(t):
		print("auth_division: moved: " + line)
	return 1 if moved(t) else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
