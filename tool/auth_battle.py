#!/usr/bin/env python3
"""Who keeps an account when one of its devices is in other hands: sec 1859, beside
`tool/auth_rules.py` in `make model`.

    python3 tool/auth_battle.py            the tables

Alice has n trusted devices, of which k must agree on who is trusted. Eve has one of
them. Six families, each a rule tried in variants:

    agreeing    n and k, by what is lost and what is stolen
    the word    an emergency secret, by what Eve can try it against, and how long
    halting     machines that go silent when too much is changed, against an Eve with
                a script and one with patience
    alarms      honest days that would set the same thing off
    lifting     every order in which a halt, its end and the acts around them can
                arrive at one machine
    small       an app as a host of its own, as one of an untrusted group, and as a
                mini-peer that uses one host and holds nothing

Rules and arithmetic alone: keys are names, signatures sound, nothing sent. BOUNDED:
the largest loop is 5040 orders times 8 rules; no files, no processes. Delays between
hosts are those measured (sec 1856, 4 to 8 s), drawn from a fixed seed.
"""

import itertools
import random
import sys

DAY = 86400.0
HOUR = 3600.0

# ---- agreeing ----------------------------------------------------------------

def outcome(n, k, lost, stolen):
	mine = n - lost - stolen
	if mine >= k:
		return "a fight" if stolen >= k else "kept"
	return "taken" if stolen >= k else "stuck"


EVENTS = (("one lost", 1, 0), ("two lost", 2, 0), ("one stolen", 0, 1), ("one lost, one stolen", 1, 1), ("two stolen", 0, 2))


def agreeing():
	out = {}
	for n in range(1, 8):
		for rule, k in (("one", 1), ("majority", n // 2 + 1)):
			out[(n, rule, k)] = {e: outcome(n, k, lo, st) for e, lo, st in EVENTS if lo + st <= n}
	return out


# ---- the word ------------------------------------------------------------------
#
# k is 1, so the two devices can each put the other out, and the word decides. Eve
# holds one and works on the word until Alice answers, `away` later. The first right
# answer wins, and a right one from the other side within REOPEN makes it a tie, for
# the spare to settle: Eve wins only by a right answer more than REOPEN before Alice's.

MACHINES = 1000
REOPEN = 3 * DAY
WORDS = {"6 digits": 10 ** 6, "2 words": 7776 ** 2, "3 words": 7776 ** 3}
AWAY = (("an hour", HOUR), ("a day", DAY), ("two weeks", 14 * DAY))

# What Eve can try a word against by herself: None, nothing, so one guess in the open;
# else seconds a guess costs one machine.
AGAINST = {
	"the box tells, 1 s": 1.0,
	"the box tells, 1 h": HOUR,
	"the box cannot tell": None,
	"cannot tell, a contact helps Eve": HOUR,
	"judges, all honest": None,
	"judges, ONE helps Eve, 1 s": 1.0,
	"judges, ONE helps Eve, 1 h": HOUR,
}


def word(size, cost, away):
	"""(Eve knows it by the time Alice answers, Eve has won for good by then)"""
	def knows(seconds):
		if seconds <= 0:
			return 0.0
		return 1.0 / size if cost is None else min(1.0, max(1.0, seconds * MACHINES / cost) / size)
	return knows(away), knows(away - REOPEN)


def the_word():
	return {(how, w, a): word(size, cost, t) for how, cost in AGAINST.items() for w, size in WORDS.items() for a, t in AWAY}


# ---- halting ---------------------------------------------------------------------
#
# Twenty machines, two of them off. Eve's key manages them all, and she takes them one
# after another, an act each. A machine stops listening once LIMIT acts of a day are
# known to it.

FLEET, OFF, LIMIT, SEED = 20, 2, 3, 1859

HALTS = {
	"none": (False, False, 0.0),
	"each counts what is done to it": (True, False, 0.0),
	"each is told of every act": (True, True, 0.0),
	"told, and an act waits 30 s": (True, True, 30.0),
}
PACES = (("by hand, one a minute", 60.0), ("one a second", 1.0), ("a script, all at once", 0.01))


def taken(counts, told, wait, pace, runs=200):
	rng, total = random.Random(SEED), 0
	on = FLEET - OFF
	for _ in range(runs):
		for i in range(on):
			effect = i * pace + wait
			known = 1
			if told:
				known += sum(1 for j in range(on) if j != i and j * pace + rng.uniform(4.0, 8.0) <= effect)
			total += not (counts and known >= LIMIT)
	return total / runs


def halting():
	return {(h, p): taken(*HALTS[h], pace) for h in HALTS for p, pace in PACES}


def patient():
	"""EVE KNOWS THE RULE and stays under it: days to take all that are on, by how many a
	day she dares. Shown, the limit is LIMIT + 2; hidden, it is any of 3 to 8."""
	on = FLEET - OFF
	shown = LIMIT + 1
	out = {"shown, 5 a day": (on / shown, 0.0)}
	for dare in (2, 4, 6):
		trips = sum(1 for limit in range(3, 9) if dare >= limit) / 6.0
		out["hidden, 3 to 8, she dares %d" % dare] = (on / dare, trips)
	return out


# ---- alarms -------------------------------------------------------------------------

HONEST = (("an ordinary day", 1), ("a new computer", 2), ("a person joins an office", 3), ("ten laptops replaced, one act each", 20),
          ("the same by one rule for a group", 1), ("an office set up, 45 people", 100), ("software to 2000 machines, one act", 1))


def alarms():
	return {name: {limit: acts >= limit for limit in (3, 5, 8)} for name, acts in HONEST}


# ---- lifting ---------------------------------------------------------------------------
#
# What reaches one machine, in any order at all, as some are off and come back late.

ARRIVE = ("honest, before", "Eve's, before the halt", "HALT", "Eve's, after it", "LIFT", "Eve's, after the lift", "honest, after the lift")


def lifting(numbered, cut, again):
	"""Over every order: ends silent for ever; keeps an act of Eve's; misses an honest one.
	`numbered`: a halt says which it is, and one already lifted is ignored. `cut`: the
	lift puts Eve's key out and undoes what it did. `again`: what was refused in silence
	is asked for once the machine listens."""
	silent = eves = missing = 0
	for order in itertools.permutations(ARRIVE):
		halted, lifted, has, refused = False, False, set(), []
		for m in order:
			if m == "HALT":
				halted = halted or not (numbered and lifted)
			elif m == "LIFT":
				halted, lifted = False, True
				if cut:
					has = {a for a in has if not a.startswith("Eve")}
				if again:
					has |= {a for a in refused if not (cut and a.startswith("Eve"))}
			elif halted:
				refused.append(m)
			elif not (cut and lifted and m.startswith("Eve")):
				has.add(m)
		silent += halted
		eves += any(a.startswith("Eve") for a in has)
		missing += not {"honest, before", "honest, after the lift"} <= has
	return silent, eves, missing


LIFTS = {
	"plain words": (False, False, False),
	"and Eve's key put out": (False, True, False),
	"and the halt numbered": (True, True, False),
	"and what was refused asked for again": (True, True, True),
}


# ---- small -------------------------------------------------------------------------------
#
# What each app needs, of everything its person may do (24 things, as a program ships
# them), and what somebody has who takes over the app.

EVERYTHING = 24
APPS = {"a terminal": 2, "a browser": 3, "a music player": 3, "a settings window": 8}

# how: (what it may do, what it holds, must its host be on, can one app pass for another)
SMALL = {
	"a host of its own, as today": ("all", "all", False, False),
	"one of an untrusted group": ("group", "chosen", False, False),
	"a mini-peer with a key of its own": ("app", "nothing", True, False),
	"on the host's own socket, as today": ("all", "nothing", True, True),
	"there, saying which app it is": ("app", "nothing", True, True),
	"there, under an account or sandbox of its own": ("app", "nothing", True, False),
}


def small():
	out = {}
	union = 16  # what the apps need between them, as a group's rules have to give all
	for how, (may, holds, needs_host, passes) in SMALL.items():
		reach = EVERYTHING if may == "all" else union if may == "group" else None
		out[how] = {
			"honest app": {a: reach or need for a, need in APPS.items()},
			"taken over": {a: (max(APPS.values()) if passes and may == "app" else reach or need) for a, need in APPS.items()},
			"holds": holds, "host must be on": needs_host,
		}
	return out


# ---- tables, pinned ---------------------------------------------------------------------------

def tables():
	return {"agreeing": agreeing(), "word": the_word(), "halting": halting(), "patient": patient(), "alarms": alarms(),
	        "lifting": {n: lifting(*r) for n, r in LIFTS.items()}, "small": small()}


def odds(p):
	return "never" if p == 0 else "certain" if p >= 1 else "%.0f%%" % (100 * p) if p >= 0.01 else "1 in %s" % format(round(1 / p), ",")


def show(t):
	print("battle: n trusted, k of them to agree:")
	print("%-18s %s" % ("", " ".join("%-21s" % e[0] for e in EVENTS)))
	for (n, rule, k), row in t["agreeing"].items():
		print("%d, %-8s (%d)    %s" % (n, rule, k, " ".join("%-21s" % row.get(e[0], "-") for e in EVENTS)))
	print("battle: the word, Eve with %d machines: she knows it when Alice answers / has won for good by then:" % MACHINES)
	for how in AGAINST:
		for w in WORDS:
			print("%-34s %-9s %s" % (how, w, "  ".join("after %s: %s / %s" % ((a,) + tuple(odds(p) for p in t["word"][(how, w, a)])) for a, _ in AWAY)))
	print("battle: of %d machines that are on, Eve takes, where %d acts a day bring silence:" % (FLEET - OFF, LIMIT))
	for h in HALTS:
		print("%-34s %s" % (h, "  ".join("%s: %.1f" % (p, t["halting"][(h, p)]) for p, _ in PACES)))
	for how, (days, trips) in t["patient"].items():
		print("a patient Eve, the limit %-34s all in %4.1f days, found out %s" % (how, days, odds(trips)))
	print("battle: honest days that would bring silence, at 3, 5 and 8 acts:")
	for name, row in t["alarms"].items():
		print("%-40s %s" % (name, " ".join("silence" if row[x] else "-      " for x in (3, 5, 8))))
	print("battle: a halt and its end, 5040 orders of arrival -- silent for ever, an act of Eve's kept, an honest one missed:")
	for name, row in t["lifting"].items():
		print("%-40s %5d %5d %5d" % ((name,) + row))
	print("battle: an app taken over, and what it then may do of %d:" % EVERYTHING)
	for how, row in t["small"].items():
		print("%-46s %s  holds %-8s its host must be on: %s" % (how, " ".join("%s %d" % (a.split()[-1], v) for a, v in row["taken over"].items()),
		                                                       row["holds"], "yes" if row["host must be on"] else "no"))


def moved(t):
	out = []

	def hold(what, ok):
		if not ok:
			out.append(what)
	a, w, h = t["agreeing"], t["word"], t["halting"]
	hold("agreeing: one stolen of three is no longer kept by a majority", a[(3, "majority", 2)]["one stolen"] == "kept")
	hold("agreeing: one stolen at k 1 is no fight", a[(3, "one", 1)]["one stolen"] == "a fight")
	hold("word: a box that tells in a second holds", w[("the box tells, 1 s", "6 digits", "a day")][0] == 1.0)
	hold("word: a box that cannot tell gives more than one guess", w[("the box cannot tell", "3 words", "two weeks")][0] == 1.0 / 7776 ** 3)
	hold("word: an answer within three days still loses", all(v[1] == 0 for (_, _, x), v in w.items() if x != "two weeks"))
	hold("halting: a script no longer outruns being told", h[("each is told of every act", "a script, all at once")] == FLEET - OFF)
	hold("halting: waiting no longer stops a script", h[("told, and an act waits 30 s", "a script, all at once")] == 0)
	hold("lifting: the full rule fails", t["lifting"]["and what was refused asked for again"] == (0, 0, 0))
	hold("lifting: the plain one does not", all(t["lifting"]["plain words"]))
	return out


def main(argv):
	if argv:
		print("usage: auth_battle.py", file=sys.stderr)
		return 2
	t = tables()
	show(t)
	for line in moved(t):
		print("auth_battle: moved: " + line)
	return 1 if moved(t) else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
