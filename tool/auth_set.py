#!/usr/bin/env python3
"""The trusted set: who a person, or an estate, is. Sec 1863, step 1 of sec 1862;
beside `tool/auth_battle.py` in `make model`.

    python3 tool/auth_set.py            the tables
    python3 tool/auth_set.py --cases    records and the verdict on them, one case a line,
                                        for the C (`chain/test/trusted_set_test.c`)

A FOUNDING record names members and k. A CHANGE names the record it follows, its
round, and the whole set as it is after: members and k. It is signed by members of
the set it follows, and is nothing with fewer than that set's k.

THE JUDGE, from the records held and never from the order they came in: begin at the
founding and go from a record to the change that follows it. Where several do:

  - TWO ARE AT ODDS when one leaves out somebody who signed the other.
  - Where any are, the one signed by most goes. With as many, the one that leaves the
    other's signer out goes: a device taken out that had made a change of its own
    unheard is an ordinary day. Two that leave EACH OTHER's out are a FIGHT, and the set
    stays where it was, in doubt.
  - Where none are, the later round goes, then the lower id; whoever signed another
    offers it again on top.

So at k = 1 one device changes the set alone, and in a fight the rest are counted: a
thief that put her own devices in is answered from BEFORE them, by a change that
leaves her out, and all that followed hers goes with it.

BOUNDED: every loop is over the subsets of at most five keys; no files, no processes.
"""

import itertools
import random
import sys

KEYS = 5


def subsets(keys, least=1):
	keys = list(keys)
	for n in range(least, len(keys) + 1):
		yield from itertools.combinations(keys, n)


class Change:
	"""`parent`: an index into the records, -1 the founding. `order` stands for the id."""

	def __init__(self, parent, members, k, signers, round_=0, order=0):
		self.parent, self.members, self.k = parent, frozenset(members), k
		self.signers, self.round, self.order = frozenset(signers), round_, order


def leaves_out(a, b):
	return bool(b.signers - a.members)


def at_odds(a, b):
	return leaves_out(a, b) or leaves_out(b, a)


def judge(members, k, changes):
	"""(index of the record in force, -1 the founding; whether it is in doubt)"""
	at, now, need = -1, frozenset(members), k
	while True:
		able = [(i, c, len(c.signers & now)) for i, c in enumerate(changes)
		        if c.parent == at and c.members and 1 <= c.k <= len(c.members) and len(c.signers & now) >= need]
		if not able:
			return at, False
		# ONLY A MEMBER'S SIGNATURE COUNTS, for or against.
		able = [(i, Change(c.parent, c.members, c.k, c.signers & now, c.round, c.order), n) for i, c, n in able]
		if any(at_odds(a[1], b[1]) for a, b in itertools.combinations(able, 2)):
			most = max(n for _, _, n in able)
			top = [x for x in able if x[2] == most]
			able = [x for x in top if not any(leaves_out(y[1], x[1]) and not leaves_out(x[1], y[1]) for y in top)]
			if not able or any(at_odds(a[1], b[1]) for a, b in itertools.combinations(able, 2)):
				return at, True
		i, c, _ = min(able, key=lambda x: (-x[1].round, x[1].order))
		at, now, need = i, c.members, c.k


def state(members, changes, at):
	return frozenset(members) if at < 0 else changes[at].members


# ---- a thief ---------------------------------------------------------------------
#
# n members, the first `has` of them Eve's. She signs whatever she can, up to two records,
# one on another or side by side, bringing in a key of her own. Then Alice answers with one
# record signed by all of hers, following the founding and leaving Eve out.

def eves(members, has, k, own):
	"""Every record Eve can make on a set she holds `has` of."""
	for who in subsets(has):
		for after in subsets(list(members) + [own]):
			for after_k in {1, len(after) // 2 + 1}:
				yield after, after_k, who


def theft(n, has, k):
	"""Over every one of her plays: Alice keeps it, a fight that stays, Eve has it."""
	members, hers = tuple(range(n)), tuple(range(has))
	mine = tuple(range(has, n))
	out = {"kept": 0, "a fight": 0, "taken": 0, "no answer": 0}
	plays = []
	for after, after_k, who in eves(members, hers, k, KEYS):
		first = Change(-1, after, after_k, who, 0, 1)
		plays.append([first])
		# AND MORE ON TOP, signed by every key she then has: the most she can bring.
		if KEYS in after:
			both = tuple(x for x in after if x in hers or x == KEYS)
			plays.append([first, Change(0, both, 1, both, 0, 2)])
	for play in plays:
		if len(mine) < k:
			out["no answer"] += 1
			continue
		changes = play + [Change(-1, mine, min(k, len(mine)), mine, 0, 3)]
		at, doubt = judge(members, k, changes)
		now = state(members, changes, at)
		out["a fight" if doubt else "kept" if now == frozenset(mine) else "taken"] += 1
	return out


def thefts():
	out = {}
	for n in (2, 3, 4, 5):
		for has in range(1, n):
			for k in sorted({1, n // 2 + 1}):
				out[(n, has, k)] = theft(n, has, k)
	return out


# ---- no thief -----------------------------------------------------------------------

def honest():
	"""Two members, neither having heard of the other, each make one honest change of a set
	of three at k 1: what comes of it."""
	members = (0, 1, 2)
	acts = {"lets one in": lambda me: members + (3 + me,), "takes out the third": lambda me: (0, 1),
	        "takes out the other": lambda me: (me, 2)}
	out = {}
	for (a, f), (b, g) in itertools.combinations_with_replacement(acts.items(), 2):
		changes = [Change(-1, f(0), 1, (0,), 0, 1), Change(-1, g(1), 1, (1,), 0, 2)]
		at, doubt = judge(members, 1, changes)
		out[(a, b)] = "a fight" if doubt else "one goes, the other is offered again"
	return out


# ---- long after ------------------------------------------------------------------------

def long_after():
	"""A set of three changed whole, device by device, over the years; the old three sold,
	and their keys with them. Whoever has `old` of them signs another history from the
	founding. What a host makes of it that holds both, and one that let the first change
	stand for good some days after hearing it."""
	members = (0, 1, 2)
	real = [Change(-1, (1, 2, 3), 2, (1, 2), 0, 1), Change(0, (2, 3, 4), 2, (2, 3), 0, 2)]
	out = {}
	for old in (1, 2, 3):
		forged = Change(-1, (5,), 1, tuple(range(old)), 0, 0)
		for kept in (False, True):
			changes = real + ([] if kept else [forged])
			at, doubt = judge(members, 2, changes)
			now = state(members, changes, at)
			out[(old, kept)] = "in doubt" if doubt else "taken" if now == frozenset((5,)) else "kept"
	return out


# ---- cases for the C ---------------------------------------------------------------------

def cases(count=3000, seed=1863):
	"""FOUNDED MEMBERS K | PARENT MEMBERS K SIGNERS ROUND ... > AT DOUBT, sets as bit masks.
	Where two go by their id alone the C's ids are hashes, so such a case is left out."""
	rng = random.Random(seed)
	mask = lambda s: sum(1 << x for x in s)
	made = 0
	while made < count:
		n = rng.randint(1, 4)
		members, k = tuple(range(n)), rng.choice((1, n // 2 + 1))
		changes = []
		for i in range(rng.randint(1, 4)):
			parent = rng.randint(-1, i - 1)
			base = state(members, changes, parent)
			after = tuple(x for x in range(KEYS) if rng.random() < (0.8 if x in base else 0.3)) or (0,)
			signers = tuple(x for x in range(KEYS) if rng.random() < (0.6 if x in base else 0.1)) or (rng.randrange(KEYS),)
			changes.append(Change(parent, after, rng.choice((1, len(after) // 2 + 1)), signers, rng.randint(0, 1), i))
		one = judge(members, k, changes)
		for c in changes:
			c.order = -c.order
		if judge(members, k, changes) != one:
			continue
		# THE SAME RECORD TWICE is one record in the C.
		if len({(c.parent, c.members, c.k, c.round) for c in changes}) != len(changes):
			continue
		made += 1
		yield "%d %d | %s > %d %d" % (mask(members), k, " ".join("%d %d %d %d %d" % (c.parent, mask(c.members), c.k, mask(c.signers), c.round)
		                                                        for c in changes), one[0], one[1])


# ---- tables, pinned --------------------------------------------------------------------------

def tables():
	return {"thefts": thefts(), "honest": honest(), "long after": long_after()}


def show(t):
	print("set: n trusted, some of them Eve's, every play of hers, and Alice's one answer:")
	for (n, has, k), r in t["thefts"].items():
		print("%d, Eve has %d, k %d    kept %4d  a fight %4d  taken %4d  no answer %4d" % (n, has, k, r["kept"], r["a fight"], r["taken"], r["no answer"]))
	print("set: two honest changes made apart, at k 1:")
	for (a, b), r in t["honest"].items():
		print("%-22s and %-22s %s" % (a, b, r))
	print("set: the keys of devices long gone, signing another history:")
	for (old, kept), r in t["long after"].items():
		print("%d of 3 old keys, the first change %-24s %s" % (old, "let stand for good" if kept else "open for ever", r))


def moved(t):
	out = []
	for (n, has, k), r in t["thefts"].items():
		mine = n - has
		if mine > has and mine >= k and (r["a fight"] or r["taken"]):
			out.append("set: of %d, Eve with %d at k %d is not put out: %r" % (n, has, k, r))
		if mine == has and r["taken"]:
			out.append("set: of %d, Eve with half takes it: %r" % (n, r))
	if any(r != "kept" for (_, kept), r in t["long after"].items() if kept):
		out.append("set: old keys rewrite what was let stand")
	if t["long after"][(3, False)] != "taken":
		out.append("set: the control for old keys no longer fails")
	if [p for p, r in t["honest"].items() if r == "a fight"] != [("takes out the other", "takes out the other")]:
		out.append("set: an ordinary day is a fight: %r" % t["honest"])
	return out


def main(argv):
	if argv == ["--cases"]:
		for line in cases():
			print(line)
		return 0
	if argv:
		print("usage: auth_set.py [--cases]", file=sys.stderr)
		return 2
	t = tables()
	show(t)
	for line in moved(t):
		print("auth_set: moved: " + line)
	return 1 if moved(t) else 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
