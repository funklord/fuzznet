#!/usr/bin/env python3
"""Evaluate how the estate's trust rules behave, variant against variant.

An instrument for design decisions, not only a test (sec 1829): a change to
how roots, revocation or standing work is written here as a VARIANT -- a few
rule functions -- and run over the same scenario space as today's rules, so
the decision cites a table of outcomes rather than an argument.

    python3 tool/auth_model.py [--depth N] [--machines N]

Each scenario is an estate of N machines, some of them roots, and a sequence
of acts by standing roots up to DEPTH long: `revoke machine` of another
machine, or a setting written. Every sequence is tried (exhaustive at this
size). For each variant the run reports:

    safety    invariants broken, each with its shortest counterexample
    outcome   how often the estate is left with no standing root (wrecked)
    cost      records written per scenario, on average

Invariants:

    revocation-complete  a machine revoked is told nothing written after the
                         revocation (live_here phase g, sec 1816)
    others-unchanged     revoking one machine leaves every other machine's
                         root standing as it was (the roots are symmetric:
                         none carries more value than another)

A second family, THEFT: one root machine stolen, the thief and the honest
roots removing each other, each act made having seen every record before it
or concurrently with the one just before; then every honest root answers.
Outcomes: kept (thief stands alone), wrecked, held. Sec 403 claims a thief
"can wreck the estate but never keep it".

A fourth, RECOVERY (the holder, 2026-12-15): k = 1 against k = 2 alone,
with a cooperative downgrade, with an offline third root, and with a timed
unilateral removal, over theft (the owner present, away less than the wait,
away longer), loss and planned retirement, on 2 and 3 roots.

A fifth, MANUAL (the holder, 2026-12-15): the owner removes a stolen root
by hand on each device reached -- all, some or none, as it is not always
possible -- a local override stronger than a signed removal; the share of
devices left held, and whether they disagree meanwhile.

A sixth, the DIVISION into users, hosts, machines and estates (sec 1819), is
`tool/auth_division.py`, its tables printed and pinned with these.

A third, COLLATERAL: every add tree over the roots, each root removed in
turn with its acts kept to its head or none kept; counted, the other roots
that fall with it. Symmetric roots would lose none.

The model is the rules alone: keys are names, signatures are assumed sound.
Full delivery order and forks are the next dimensions to add. Today's variant must agree with the C
library on the same traces; that check is not built yet.

BOUNDED: the scenario space is finite (machines <= 5, depth <= 6 enforced);
no files, no processes. Exit 0 when the CURRENT variant's results match
the expectations pinned below, 1 otherwise -- so a change to the model that
moves today's numbers is seen.
"""

import argparse
import itertools
import sys

sys.dont_write_bytecode = True

import auth_division  # noqa: E402
import auth_battle  # noqa: E402
import auth_rules  # noqa: E402
import auth_set  # noqa: E402


class Estate:
	"""One estate's machines and the records written so far."""

	def __init__(self, n, roots, genesis_is_identity):
		self.n = n
		# A MACHINE'S KEYS: host key `h<i>`; a root machine also holds a
		# root key -- the genesis machine's own host key when the variant
		# keeps sec 409's genesis shape, otherwise `r<i>` beside it.
		self.root_key = {}
		for i in roots:
			self.root_key[i] = "h%d" % i if (genesis_is_identity and i == 0) else "r%d" % i
		self.standing = set(self.root_key.values())
		self.revoked_hosts = set()
		self.records = 0
		self.writes = []  # (seq, writer machine, set of revoked hosts at the time)

	def holds_standing_root(self, m):
		return self.root_key.get(m) in self.standing

	def told(self, m, write_index):
		"""Today's serving rule: a host is told a setting while its host key
		is not revoked, or while it holds a standing root (a standing root is
		entitled to the estate)."""
		return ("h%d" % m) not in self.revoked_hosts or self.holds_standing_root(m)


def revoke_current(est, by, target):
	"""`revoke machine` as daemon.c host_voted_out does it: the host key is
	voted out, and `remove root` is cast only where the host key itself is a
	root key."""
	est.revoked_hosts.add("h%d" % target)
	est.records += 1
	if ("h%d" % target) in est.standing:
		est.standing.discard("h%d" % target)
		est.records += 1


def revoke_bound(est, by, target):
	"""PROPOSED: each machine's root key is bound to its host key by a record
	signed by both, so `revoke machine` removes the root it holds too."""
	est.revoked_hosts.add("h%d" % target)
	est.records += 1
	key = est.root_key.get(target)
	if key in est.standing:
		est.standing.discard(key)
		est.records += 1


VARIANTS = {
	# name: (genesis acts with its identity?, revoke rule, binding records per root)
	"current": (True, revoke_current, 0),
	"bound-root-key": (False, revoke_bound, 1),
}


def run(variant, n, roots, acts):
	"""Play `acts` -- ("revoke", by, target) or ("write", by) -- on a fresh
	estate. An act by a machine that no longer holds a standing root is
	skipped, as it would be refused. Returns (estate, violations)."""
	genesis_is_identity, revoke, binding = VARIANTS[variant]
	est = Estate(n, roots, genesis_is_identity)
	est.records += binding * len(roots)
	violations = []
	for act in acts:
		by = act[1]
		if not est.holds_standing_root(by) or ("h%d" % by) in est.revoked_hosts:
			continue
		if act[0] == "revoke":
			target = act[2]
			before = {m: est.holds_standing_root(m) for m in range(n) if m != target}
			revoke(est, by, target)
			after = {m: est.holds_standing_root(m) for m in range(n) if m != target}
			if before != after:
				violations.append(("others-unchanged", act))
		else:
			est.writes.append((len(est.writes), by, set(est.revoked_hosts)))
			est.records += 1
			for m in range(n):
				if ("h%d" % m) in est.writes[-1][2] and est.told(m, len(est.writes) - 1):
					violations.append(("revocation-complete", act, m))
	return est, violations


def scenarios(machines, depth):
	"""Every estate shape and act sequence in bound: 2..machines machines,
	every non-empty set of roots containing the genesis (machine 0), every
	sequence of acts up to `depth`."""
	for n in range(2, machines + 1):
		others = list(range(1, n))
		for k in range(0, len(others) + 1):
			for extra in itertools.combinations(others, k):
				roots = (0,) + extra
				alphabet = [("write", b) for b in roots]
				alphabet += [("revoke", b, t) for b in roots for t in range(n) if t != b]
				for d in range(1, depth + 1):
					for acts in itertools.product(alphabet, repeat=d):
						yield n, roots, acts


def evaluate(variant, machines, depth):
	result = {"scenarios": 0, "violations": {}, "first": {}, "wrecked": 0, "records": 0}
	for n, roots, acts in scenarios(machines, depth):
		est, violations = run(variant, n, roots, acts)
		result["scenarios"] += 1
		result["records"] += est.records
		if not est.standing:
			result["wrecked"] += 1
		for v in violations:
			name = v[0]
			result["violations"][name] = result["violations"].get(name, 0) + 1
			shortest = result["first"].get(name)
			if shortest is None or len(acts) < len(shortest[2]):
				result["first"][name] = (n, roots, acts)
	return result


# ---- theft: who ends up holding the estate (sec 403's claim) -------------
#
# One root machine is stolen. The thief removes honest roots; honest roots
# remove the thief. An act is made either having SEEN every record before it
# or CONCURRENTLY with the one just before (made on the view before that
# record arrived). The claim under test, sec 403: "a thief can wreck the
# estate but never keep it". Outcomes per scenario:
#
#     kept     the thief's root stands and no honest root does
#     wrecked  no root stands
#     held     an honest root stands and the thief's does not
#     split    both stand

def removal_counts_refused(by_removed_before, concurrent):
	"""BEFORE sec 1829's fix: the library counted a removal by a removed
	member (chain/root_log.h), but the node signed only as a standing root
	(fzn_node_roots_acting), so a root that had seen its own removal could
	not answer it."""
	return not by_removed_before or concurrent


def removal_counts_mutual(by_removed_before, concurrent):
	"""TODAY, since sec 1829: a removed member root still signs a removal
	(fzn_node_roots_change), so two roots removing each other both fall,
	sequential or not."""
	return True


THEFT_VARIANTS = {
	"current": (removal_counts_mutual, 1),
	"refused-before-1829": (removal_counts_refused, 1),
	"two-to-remove": (removal_counts_mutual, 2),
}


def theft_run(variant, n_roots, acts):
	"""Roots 0..n_roots-1; the last is the thief. `acts`: (by, target,
	concurrent). Returns the outcome."""
	counts, k = THEFT_VARIANTS[variant]
	thief = n_roots - 1
	removed = set()
	votes = {}
	# AND THEN THE OWNERS ANSWER: every honest root, having seen everything,
	# removes the thief -- an outcome read before they could is not one.
	acts = tuple(acts) + tuple((h, thief, False) for h in range(n_roots - 1))
	for i, (by, target, concurrent) in enumerate(acts):
		# WHAT THE SIGNER HAD SEEN: everything, or all but the act before.
		seen_removed = set(removed)
		if concurrent and i > 0:
			prev = acts[i - 1]
			if prev[1] == by and prev[1] in removed:
				seen_removed.discard(by)
		# A ROOT THAT KNOWS IT IS REMOVED is refused at its own node, unless
		# the variant counts its removal anyway.
		if not counts(by in seen_removed or by in removed, concurrent and i > 0):
			continue
		votes.setdefault(target, set()).add(by)
		if len(votes[target]) >= min(k, n_roots - 1):
			removed.add(target)
	thief_stands = thief not in removed
	honest_stands = any(r not in removed for r in range(n_roots) if r != thief)
	if thief_stands and not honest_stands:
		return "kept"
	if not thief_stands and not honest_stands:
		return "wrecked"
	return "held" if not thief_stands else "split"


def theft_evaluate(variant, max_roots, depth):
	out = {"scenarios": 0}
	first_kept = None
	for n in range(2, max_roots + 1):
		thief = n - 1
		alphabet = [(thief, h, c) for h in range(n - 1) for c in (False, True)]
		alphabet += [(h, thief, c) for h in range(n - 1) for c in (False, True)]
		for d in range(1, depth + 1):
			for acts in itertools.product(alphabet, repeat=d):
				o = theft_run(variant, n, acts)
				out["scenarios"] += 1
				out[o] = out.get(o, 0) + 1
				if o == "kept" and (first_kept is None or len(acts) < len(first_kept[1])):
					first_kept = (n, acts)
	out["first_kept"] = first_kept
	return out


# ---- collateral: what else falls when one root machine is removed --------
#
# The roots are added one by one, each by an earlier root (every add tree
# over n roots). One root is removed, with its cut at its head as held (the
# verb's default since sec 707) or with none of its acts kept (`none`, as a
# lost or stolen root's removal may be). Counted: the OTHER roots that fall.
# Symmetric roots -- none worth more than another -- would lose none.

def collateral_ancestry(parent, removed, keep_acts):
	"""Today (sec 405): membership is the least fixed point from the genesis
	-- an add counts only while its adder is a member whose act still
	stands -- so a removal keeping none of its acts takes every root it added,
	and theirs."""
	fallen = set()
	if keep_acts:
		return fallen
	stack = [removed]
	while stack:
		x = stack.pop()
		for child, p in parent.items():
			if p == x and child not in fallen:
				fallen.add(child)
				stack.append(child)
	return fallen


def collateral_set_log(parent, removed, keep_acts):
	"""PROPOSED: an add, once made by a root standing at the time, stands in
	the set's log for itself; a removal takes its subject and nothing else."""
	return set()


COLLATERAL_VARIANTS = {"current": collateral_ancestry, "set-log": collateral_set_log}


def collateral_evaluate(variant, max_roots):
	rule = COLLATERAL_VARIANTS[variant]
	out = {"removals": 0, "fallen": 0, "worst": 0, "genesis_worst": 0}
	for n in range(2, max_roots + 1):
		# EVERY ADD TREE: root i (i >= 1) added by some root before it.
		for parents in itertools.product(*[range(i) for i in range(1, n)]):
			parent = {i: parents[i - 1] for i in range(1, n)}
			for removed in range(n):
				for keep in (True, False):
					f = len(rule(parent, removed, keep))
					out["removals"] += 1
					out["fallen"] += f
					out["worst"] = max(out["worst"], f)
					if removed == 0:
						out["genesis_worst"] = max(out["genesis_worst"], f)
	return out


# ---- recovery: how an estate gets rid of a root it should not keep --------
#
# The holder, 2026-12-15: with two roots, may the estate be brought down to
# one on purpose, both agreeing? And when they cannot agree -- one device
# lost, or stolen -- what then? Three situations, on 2 and 3 roots:
#
#   theft    one root stolen; the thief at once removes every honest root
#            and contests every removal of itself. The owner answers after
#            ABSENCE: present (0), away less than T, or away longer than T.
#   loss     one root's device lost: it never acts. The owner removes it.
#   retire   both sides honest and present: one root is retired, its owner
#            co-signing; afterwards, can the one left act alone?
#
# A removal takes effect when it carries k signatures of roots (a removed
# member's counts, sec 1829), or -- in the TIMED variant -- one signature
# and no contest by its subject within T. Outcomes: held (an honest root
# stands, the bad one does not), kept (the thief stands alone), wrecked
# (no root stands), stranded (the bad root still stands beside the honest
# ones: the estate cannot shed it), frozen (retired, but the root left needs
# a second signature it can never get).

RECOVERY_VARIANTS = {
	# name: (k, cooperative downgrade?, offline third root?, timed?)
	"k1 (today)": (1, False, False, False),
	"k2": (2, False, False, False),
	"k2+downgrade": (2, True, False, False),
	"k2+offline-root": (2, True, True, False),
	"k2+timed": (2, True, False, True),
}

ABSENCES = (("present", 0.0), ("away<T", 0.5), ("away>T", 2.0))


def recovery_removed(variant, signers, subject_contests_at, posted_at):
	"""Whether a removal posted at `posted_at` with `signers` (a count) takes
	effect, the subject contesting at `subject_contests_at` (None: never)."""
	k, _, _, timed = RECOVERY_VARIANTS[variant]
	if signers >= k:
		return True
	if timed and signers >= 1:
		return subject_contests_at is None or subject_contests_at > posted_at + 1.0
	return False


def recovery_outcome(variant, n_roots, situation, absence):
	k, downgrade, offline, timed = RECOVERY_VARIANTS[variant]
	honest = n_roots - 1
	# THE OFFLINE ROOT is honest, kept in a drawer: it signs for the owner,
	# never for a thief, and counts as one more root.
	honest_signers = honest + (1 if offline else 0)
	if situation == "retire":
		# BOTH SIGN the retirement; with the downgrade the record also says
		# k is now 1, so the one left acts alone after.
		gone = recovery_removed(variant, 2, None, 0.0)
		left = n_roots - 1 + (1 if offline else 0)
		alone = left >= k or downgrade or timed
		return "held" if gone and alone else ("frozen" if gone else "stuck")
	if situation == "loss":
		bad_gone = recovery_removed(variant, honest_signers, None, 0.0)
		return "held" if bad_gone else "stranded"
	# THEFT: the thief, at 0, removes each honest root by itself, and
	# contests at once; the owner returns at `absence` and answers --
	# contesting what it still can, and removing the thief.
	owner_back = absence
	honest_gone = recovery_removed(variant, 1, owner_back, 0.0)
	thief_gone = recovery_removed(variant, honest_signers, 0.0, owner_back)
	honest_stands = not honest_gone
	if thief_gone and honest_stands:
		return "held"
	if thief_gone and not honest_stands:
		return "wrecked"
	if not thief_gone and not honest_stands:
		return "kept"
	return "stranded"


def recovery_table():
	rows = {}
	for v in RECOVERY_VARIANTS:
		row = {}
		for n in (2, 3):
			for name, a in ABSENCES:
				row["theft %d %s" % (n, name)] = recovery_outcome(v, n, "theft", a)
			row["loss %d" % n] = recovery_outcome(v, n, "loss", 0.0)
			row["retire %d" % n] = recovery_outcome(v, n, "retire", 0.0)
		rows[v] = row
	return rows


# ---- manual removal: the owner goes to the devices (the holder, 2026-12-15)
#
# A root stolen; the owner removes it BY HAND on each device reached -- a
# local decision, no signature, binding only that device, and stronger than
# a signed removal: its cut covers the thief's acts after the theft, its
# removals of the owner's roots included. Not always possible: the owner
# reaches ALL, SOME (half) or NONE of the devices. A device not reached
# judges by the signed rules alone (the recovery family's theft outcome,
# owner present). Per variant: the share of devices left HELD, and whether
# the devices disagree -- some held by hand, others not -- which lasts until
# the signed records settle it.

MANUAL_REACH = (("none", 0.0), ("some", 0.5), ("all", 1.0))


def manual_row(variant, devices=4, n_roots=2):
	signed = recovery_outcome(variant, n_roots, "theft", 0.0)
	row = {}
	for name, reach in MANUAL_REACH:
		visited = int(round(devices * reach))
		held = visited + (devices - visited if signed == "held" else 0)
		row[name] = (held / devices, 0 < visited < devices and signed != "held")
	return signed, row


# TODAY'S NUMBERS, pinned: a change that moves them is a change to the model
# or to the rules it reads, and must be seen. machines=3, depth=3.
EXPECT_CURRENT = {"revocation-complete": True, "others-unchanged": False}
EXPECT_THEFT_KEPT = {"current": False, "refused-before-1829": True, "two-to-remove": False}
# WHAT ONE ROOT'S REMOVAL TAKES WITH IT, up to 5 roots: the C root set gives
# the same two totals (root_log_test's test_as_the_model_has_it).
EXPECT_COLLATERAL = {"removals": 304, "fallen": 186}
EXPECT_MANUAL = {
	("k1 (today)", "none"): 0.0,
	("k1 (today)", "all"): 1.0,
	("k2+offline-root", "none"): 1.0,
}
EXPECT_RECOVERY = {
	("k1 (today)", "theft 2 present"): "wrecked",
	("k1 (today)", "loss 2"): "held",
	("k2", "retire 2"): "frozen",
	("k2+downgrade", "retire 2"): "held",
	("k2+downgrade", "loss 2"): "stranded",
	("k2+offline-root", "theft 2 away>T"): "held",
	("k2+timed", "theft 2 away>T"): "kept",
}


def main(argv):
	p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
	p.add_argument("--machines", type=int, default=3)
	p.add_argument("--depth", type=int, default=3)
	a = p.parse_args(argv)
	if not 2 <= a.machines <= 5 or not 1 <= a.depth <= 6:
		print("auth_model: --machines 2..5 and --depth 1..6, so the space stays finite and small")
		return 2
	results = {v: evaluate(v, a.machines, a.depth) for v in VARIANTS}
	print("auth_model: %d machines at most, %d acts deep" % (a.machines, a.depth))
	print("%-16s %10s %10s %10s  %s" % ("variant", "scenarios", "wrecked", "rec/scen", "violations"))
	for v, r in results.items():
		viol = ", ".join("%s %d" % kv for kv in sorted(r["violations"].items())) or "none"
		print("%-16s %10d %10d %10.2f  %s" % (v, r["scenarios"], r["wrecked"],
		                                       r["records"] / r["scenarios"], viol))
	for v, r in results.items():
		for name, (n, roots, acts) in sorted(r["first"].items()):
			print("  %s, %s: shortest -- %d machines, roots %s, acts %s" % (v, name, n, list(roots), list(acts)))
	print("theft, %d roots at most, %d acts deep:" % (a.machines, a.depth))
	print("%-16s %10s %8s %8s %8s %8s" % ("variant", "scenarios", "kept", "wrecked", "held", "split"))
	theft = {v: theft_evaluate(v, a.machines, a.depth) for v in THEFT_VARIANTS}
	for v, r in theft.items():
		print("%-16s %10d %8d %8d %8d %8d" % (v, r["scenarios"], r.get("kept", 0), r.get("wrecked", 0),
		                                      r.get("held", 0), r.get("split", 0)))
	for v, r in theft.items():
		if r["first_kept"]:
			n, acts = r["first_kept"]
			print("  %s: the thief KEEPS the estate -- %d roots (thief %d), acts %s"
			      % (v, n, n - 1, [("%d removes %d" % (b, t)) + (" concurrently" if c else "") for b, t, c in acts]))
	print("collateral, %d roots at most (other roots lost per removal):" % a.machines)
	print("%-16s %10s %10s %8s %14s" % ("variant", "removals", "mean lost", "worst", "genesis worst"))
	for v in COLLATERAL_VARIANTS:
		r = collateral_evaluate(v, a.machines)
		print("%-16s %10d %10.2f %8d %14d" % (v, r["removals"], r["fallen"] / r["removals"], r["worst"],
		                                      r["genesis_worst"]))
	rec = recovery_table()
	cols = list(next(iter(rec.values())).keys())
	print("recovery (2 and 3 roots; T the timed variant's wait):")
	print("%-16s %s" % ("variant", " ".join("%-15s" % c for c in cols)))
	for v, row in rec.items():
		print("%-16s %s" % (v, " ".join("%-15s" % row[c] for c in cols)))
	print("manual removal by hand, theft on 2 roots, 4 devices (share held; ! devices disagree):")
	print("%-16s %-10s %8s %8s %8s" % ("variant", "signed", "none", "some", "all"))
	manual = {}
	for v in RECOVERY_VARIANTS:
		signed, row = manual_row(v)
		manual[v] = row
		print("%-16s %-10s %s" % (v, signed, " ".join("%7.2f%s" % (row[c][0], "!" if row[c][1] else " ")
		                                               for c, _ in MANUAL_REACH)))
	division = auth_division.tables()
	auth_division.show(division)
	rules = auth_rules.tables()
	auth_rules.show(rules)
	battle = auth_battle.tables()
	auth_battle.show(battle)
	trusted = auth_set.tables()
	auth_set.show(trusted)
	broken = set(results["current"]["violations"])
	ok = all((name in broken) == want for name, want in EXPECT_CURRENT.items())
	ok = ok and all((theft[v].get("kept", 0) > 0) == want for v, want in EXPECT_THEFT_KEPT.items())
	ok = ok and all(rec[v][c] == want for (v, c), want in EXPECT_RECOVERY.items())
	ok = ok and all(manual[v][c][0] == want for (v, c), want in EXPECT_MANUAL.items())
	today = collateral_evaluate("current", 5)
	ok = ok and all(today[name] == want for name, want in EXPECT_COLLATERAL.items())
	for line in auth_division.moved(division):
		print("auth_model: division moved: " + line)
		ok = False
	for line in auth_rules.moved(rules):
		print("auth_model: rules moved: " + line)
		ok = False
	for line in auth_battle.moved(battle):
		print("auth_model: battle moved: " + line)
		ok = False
	for line in auth_set.moved(trusted):
		print("auth_model: set moved: " + line)
		ok = False
	if a.machines == 3 and a.depth == 3 and not ok:
		print("auth_model: results moved from the pinned %r, %r" % (EXPECT_CURRENT, EXPECT_THEFT_KEPT))
		return 1
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
