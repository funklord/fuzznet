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

A HALT (sec 1931) is a person's button: a record that follows like a change and keeps the
set as it is. It freezes the line it is on. While one follows the record in force, the set is
in doubt and nothing that follows it goes but a LIFT: a change signed by more than one device
can give -- two at k 1, k above -- or the halt's own signers taking it back with the set as it
was. Before it, off its line only a lift goes, so a change forked from earlier does not walk
round it; and where two lines each lead to a halt, the set is in doubt there.

A FALLBACK (sec 1939, sec 1862's question 2) is a member that is a machine's own key in an
estate's set, so that the estate is not islanded with its people. What fallbacks alone sign is
SLOW: it goes only once it has stood a week where it is judged (`aged`), and never where
somebody else in the set has answered it -- any change following the same record with a
signature of one who is no fallback. A halt by fallbacks alone is no halt.

SETTLED (sec 1868) is a record that has stood where it is judged for long enough: it is what
follows, whatever comes later, and the answer to a fallback is one of those things (sec 2220).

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

	def __init__(self, parent, members, k, signers, round_=0, order=0, halt=False, fallback=(), aged=True, settled=False):
		self.parent, self.members, self.k = parent, frozenset(members), k
		self.signers, self.round, self.order, self.halt = frozenset(signers), round_, order, halt
		# THE FALLBACKS OF THE SET AFTER IT, and whether it has stood a week where judged.
		self.fallback, self.aged = frozenset(fallback) & self.members, aged
		# WHETHER IT HAS STOOD where judged for good: one at the most of those that follow another.
		self.settled = settled


def leaves_out(a, b):
	return bool(b.signers - a.members)


def at_odds(a, b):
	return leaves_out(a, b) or leaves_out(b, a)


def line_of(changes, i):
	"""`i` and every record before it, -1 the founding."""
	out = set()
	while i not in out:
		out.add(i)
		if i < 0:
			break
		i = changes[i].parent
	return out


def halts_below(members, k, changes, at, fallback=()):
	"""The records at or after `at` that a halt follows, of the set as it is and signed by its k,
	and not by its fallbacks alone."""
	out = set()
	for c in changes:
		if not c.halt or at not in line_of(changes, c.parent):
			continue
		base, need, fb = ((frozenset(members), k, frozenset(fallback) & frozenset(members)) if c.parent < 0
		                  else (changes[c.parent].members, changes[c.parent].k, changes[c.parent].fallback))
		if c.members == base and c.k == need and len(c.signers & base) >= need and not (c.signers & base) <= fb:
			out.add(c.parent)
	return out


def judge(members, k, changes, fallback=()):
	"""(index of the record in force, -1 the founding; whether it is in doubt)"""
	at, now, need, fb = -1, frozenset(members), k, frozenset(fallback) & frozenset(members)
	while True:
		able = [(i, c, len(c.signers & now)) for i, c in enumerate(changes)
		        if c.parent == at and c.members and 1 <= c.k <= len(c.members) and len(c.signers & now) >= need]
		stood = [(i, c) for i, c, _ in able if c.settled and not c.halt]
		if stood:
			at, now, need, fb = stood[0][0], stood[0][1].members, stood[0][1].k, stood[0][1].fallback
			continue
		# SLOW, what fallbacks alone sign: a week, and nobody else answering it.
		answered = any(c.parent == at and (c.signers & now) - fb for c in changes)
		able = [x for x in able if not (x[1].signers & now) <= fb
		        or (not x[1].halt and x[1].aged and not answered)]
		if not able:
			return at, False
		# ONLY A MEMBER'S SIGNATURE COUNTS, for or against.
		able = [(i, Change(c.parent, c.members, c.k, c.signers & now, c.round, c.order, c.halt, c.fallback, c.aged), n)
		        for i, c, n in able]
		# A HALT, of the set as it is: silence but for a lift. One further on freezes the line to it.
		halts = [x for x in able if x[1].halt and x[1].members == now and x[1].k == need]
		able = [x for x in able if not x[1].halt]
		frozen = halts_below(members, k, changes, at, fallback) - {at}
		lift = lambda x: x[2] >= max(need, 2) or (halts and x[1].members == now and x[1].k == need
		                                         and frozenset().union(*(h[1].signers for h in halts)) <= x[1].signers)
		if halts:
			able = [x for x in able if lift(x)]
			if not able:
				return at, True
		elif frozen:
			toward = [x for x in able if not lift(x) and any(x[0] in line_of(changes, n) for n in frozen)]
			able = [x for x in able if lift(x)] or toward
			if len(toward) > 1 and not any(lift(x) for x in able):
				return at, True
		if not able:
			return at, False
		if any(at_odds(a[1], b[1]) for a, b in itertools.combinations(able, 2)):
			most = max(n for _, _, n in able)
			top = [x for x in able if x[2] == most]
			able = [x for x in top if not any(leaves_out(y[1], x[1]) and not leaves_out(x[1], y[1]) for y in top)]
			if not able or any(at_odds(a[1], b[1]) for a, b in itertools.combinations(able, 2)):
				return at, True
		i, c, _ = min(able, key=lambda x: (-x[1].round, x[1].order))
		at, now, need, fb = i, c.members, c.k, c.fallback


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


# ---- a halt ------------------------------------------------------------------------------

def halted():
	"""Three in charge at k 1, device 0 stolen. Somebody presses the halt, and then each of the
	others' acts: what the set comes to."""
	members = (0, 1, 2)
	out = {}
	plays = {
		"Eve takes the others out": [Change(-1, (0,), 1, (0,), 0, 1)],
		"Eve lets one of hers in": [Change(-1, (0, 1, 2, 3), 1, (0,), 0, 1)],
		"two of Alice's take Eve out": [Change(-1, (1, 2), 1, (1, 2), 0, 1)],
		"one of Alice's takes Eve out": [Change(-1, (1, 2), 1, (1,), 0, 1)],
		"the presser takes it back": [Change(-1, members, 1, (1,), 0, 1)],
		"Eve takes it back": [Change(-1, members, 1, (0,), 0, 1)],
	}
	forked = {
		"Eve forks from before it": [Change(-1, (0,), 1, (0,), 0, 2)],
		"Eve forks and halts hers": [Change(-1, (0,), 1, (0,), 0, 2), Change(2, (0,), 1, (0,), 0, 3, True)],
		"two of Alice's fork from before": [Change(-1, (1, 2), 1, (1, 2), 0, 2)],
	}
	for presser, who in ((1, "Alice"), (0, "Eve")):
		for name, play in plays.items():
			changes = [Change(-1, members, 1, (presser,), 0, 0, True)] + play
			at, doubt = judge(members, 1, changes)
			out[(who, name)] = "silent" if doubt else "as it was" if state(members, changes, at) == frozenset(members) else \
			                   "Eve out" if state(members, changes, at) == frozenset((1, 2)) else "Eve's"
	# AND FORKED FROM BEFORE IT: Alice let a fourth in, and halted that.
	for name, play in forked.items():
		changes = [Change(-1, (0, 1, 2, 3), 1, (1,), 0, 0), Change(0, (0, 1, 2, 3), 1, (1,), 0, 1, True)] + play
		at, doubt = judge(members, 1, changes)
		now = state(members, changes, at)
		out[("Alice", name)] = "silent" if doubt else "Alice's" if now == frozenset((0, 1, 2, 3)) else \
		                       "Eve out" if now == frozenset((1, 2)) else "Eve's"
	return out


# ---- a fallback --------------------------------------------------------------------------

def fallbacks():
	"""An estate of a person's device P (0) and the machine's own key M (1), a fallback, at k 1.
	Each play, M's change aged a week or not, and whether P answered it: what the set comes to."""
	members, fb = (0, 1), (1,)
	out = {}
	plays = {
		"P lost, M lets a new person in": lambda aged: [Change(-1, (1, 2), 1, (1,), 0, 1, False, fb, aged)],
		"M stolen, lets the thief in": lambda aged: [Change(-1, (0, 1, 3), 1, (1,), 0, 1, False, fb, aged)],
		"M stolen, takes P out": lambda aged: [Change(-1, (1,), 1, (1,), 0, 1, False, fb, aged)],
	}
	for name, play in plays.items():
		for aged in (False, True):
			for answered in (False, True):
				changes = play(aged) + ([Change(-1, (0,), 1, (0,), 0, 2)] if answered else [])
				at, doubt = judge(members, 1, changes, fb)
				now = state(members, changes, at)
				out[(name, aged, answered)] = ("in doubt" if doubt else "as it was" if now == frozenset(members)
				                               else "P's answer" if now == frozenset((0,)) else "M's")
	# P ITSELF, and M halting alone.
	at, _ = judge(members, 1, [Change(-1, (0, 1, 4), 1, (0,), 0, 1, False, fb, False)], fb)
	out[("P lets a device in", False, False)] = "at once" if at == 0 else "not"
	# THE PERSON'S LOST DEVICE FOUND BY SOMEBODY, a year after M let a new one in.
	for settled in (False, True):
		at, _ = judge(members, 1, [Change(-1, (1, 2), 1, (1,), 0, 1, False, fb, True, settled),
		                           Change(-1, (0, 3), 1, (0,), 0, 2)], fb)
		out[("P lost and found, M's change " + ("settled" if settled else "a week old"), True, True)] = "M's" if at == 0 else "P's answer"
	_, doubt = judge(members, 1, [Change(-1, members, 1, (1,), 0, 1, True, fb, True)], fb)
	out[("M halts alone", True, False)] = "silent" if doubt else "not heard"
	return out


# ---- cases for the C ---------------------------------------------------------------------

def cases(count=3000, seed=1863):
	"""MEMBERS K FALLBACKS | PARENT MEMBERS K SIGNERS ROUND HALT FALLBACKS AGED SETTLED ... > AT DOUBT, sets
	as bit masks. Where two go by their id alone the C's ids are hashes, so such a case is left
	out. One in four that could have stood for good has (sec 2220). One record in five is a halt, of the set it follows as that set is. One case in three has
	fallbacks (sec 1939), and then a record is a week old or not by the toss of a coin."""
	rng = random.Random(seed)
	mask = lambda s: sum(1 << x for x in s)
	made = 0
	while made < count:
		n = rng.randint(1, 4)
		members, k = tuple(range(n)), rng.choice((1, n // 2 + 1))
		with_fb = rng.random() < 0.34
		pick_fb = lambda among: frozenset(x for x in among if with_fb and rng.random() < 0.4)
		founded_fb = pick_fb(members)
		changes = []
		for i in range(rng.randint(1, 4)):
			parent = rng.randint(-1, i - 1)
			base = state(members, changes, parent)
			base_k = k if parent < 0 else changes[parent].k
			base_fb = founded_fb if parent < 0 else changes[parent].fallback
			aged = not with_fb or rng.random() < 0.5
			signers = tuple(x for x in range(KEYS) if rng.random() < (0.6 if x in base else 0.1)) or (rng.randrange(KEYS),)
			if rng.random() < 0.2:
				changes.append(Change(parent, base, base_k, signers, rng.randint(0, 1), i, True, base_fb, aged))
				continue
			after = tuple(x for x in range(KEYS) if rng.random() < (0.8 if x in base else 0.3)) or (0,)
			changes.append(Change(parent, after, rng.choice((1, len(after) // 2 + 1)), signers, rng.randint(0, 1), i, False,
			                      pick_fb(after), aged,
			                      # WITH ALL BEFORE IT, and one alone of those that follow the same.
			                      (parent < 0 or changes[parent].settled) and rng.random() < 0.25
			                      and not any(c.parent == parent and c.settled for c in changes)))
		one = judge(members, k, changes, founded_fb)
		for c in changes:
			c.order = -c.order
		if judge(members, k, changes, founded_fb) != one:
			continue
		# THE SAME RECORD TWICE is one record in the C, whether it is a week old or not.
		if len({(c.parent, c.members, c.k, c.round, c.halt, c.fallback) for c in changes}) != len(changes):
			continue
		made += 1
		yield "%d %d %d | %s > %d %d" % (mask(members), k, mask(founded_fb),
		                                 " ".join("%d %d %d %d %d %d %d %d %d" % (c.parent, mask(c.members), c.k, mask(c.signers), c.round,
		                                                                       int(c.halt), mask(c.fallback), int(c.aged), int(c.settled))
		                                          for c in changes), one[0], one[1])


# ---- tables, pinned --------------------------------------------------------------------------

def tables():
	return {"thefts": thefts(), "honest": honest(), "long after": long_after(), "halted": halted(), "fallback": fallbacks()}


def show(t):
	print("set: n trusted, some of them Eve's, every play of hers, and Alice's one answer:")
	for (n, has, k), r in t["thefts"].items():
		print("%d, Eve has %d, k %d    kept %4d  a fight %4d  taken %4d  no answer %4d" % (n, has, k, r["kept"], r["a fight"], r["taken"], r["no answer"]))
	print("set: two honest changes made apart, at k 1:")
	for (a, b), r in t["honest"].items():
		print("%-22s and %-22s %s" % (a, b, r))
	print("set: a halt pressed by Alice or by Eve, at k 1 of three, and each act after it:")
	for (who, name), r in t["halted"].items():
		print("pressed by %-5s %-30s %s" % (who, name, r))
	print("set: a person's device P and the machine's own key M as a fallback, at k 1:")
	for (name, aged, answered), r in t["fallback"].items():
		print("%-46s %-14s %-14s %s" % (name, "a week on" if aged else "at once", "P answered" if answered else "", r))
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
	h = t["halted"]
	if any(h[(w, n)] != "silent" for w in ("Alice",) for n in ("Eve takes the others out", "Eve lets one of hers in",
	                                                        "one of Alice's takes Eve out", "Eve takes it back")):
		out.append("set: one device is heard through Alice's halt: %r" % h)
	if h[("Alice", "two of Alice's take Eve out")] != "Eve out" or h[("Eve", "two of Alice's take Eve out")] != "Eve out":
		out.append("set: two of Alice's devices cannot lift a halt: %r" % h)
	if h[("Alice", "Eve forks from before it")] != "silent" and h[("Alice", "Eve forks from before it")] != "Alice's":
		out.append("set: a fork from before a halt walks round it: %r" % h)
	if h[("Alice", "Eve forks and halts hers")] != "silent" or h[("Alice", "two of Alice's fork from before")] != "Eve out":
		out.append("set: two halted lines are not silence, or two devices cannot lift: %r" % h)
	if h[("Alice", "the presser takes it back")] != "as it was" or h[("Eve", "Eve takes it back")] != "as it was":
		out.append("set: a halt cannot be taken back by who pressed it: %r" % h)
	f = t["fallback"]
	if f[("P lost, M lets a new person in", True, False)] != "M's" or f[("P lost, M lets a new person in", False, False)] != "as it was":
		out.append("set: a fallback does not bring an estate back after a week, or does at once: %r" % f)
	if any(f[(n, a, True)] != "P's answer" for n in ("M stolen, lets the thief in", "M stolen, takes P out") for a in (False, True)):
		out.append("set: a person's answer does not stop a fallback in other hands: %r" % f)
	if any(f[(n, False, False)] != "as it was" for n in ("M stolen, lets the thief in", "M stolen, takes P out")):
		out.append("set: a fallback alone changes the set before its week: %r" % f)
	if f[("P lets a device in", False, False)] != "at once" or f[("M halts alone", True, False)] != "not heard":
		out.append("set: a person waits beside a fallback, or a fallback alone halts: %r" % f)
	if f[("P lost and found, M's change settled", True, True)] != "M's":
		out.append("set: a lost device undoes what a fallback changed and has stood for good: %r" % f)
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
