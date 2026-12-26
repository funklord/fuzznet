#!/usr/bin/env python3
"""The load each rule makes, counted against it: `make livecheck`, sec 2068.

Run against `make fuzznetd-faults`' daemon, whose rounds FZN_TUNE_PULL_EVERY
makes short. Two stores over loopback: A, a root, and B, a device joined to
A's estate, each with a retention rule of its own over the copies it keeps
of the other's log -- A's `keep * copy count 50`, B's `keep * copy count 40`
-- and segments of 4 KiB, so each closes and packs segments in seconds.

    a  `list rule-load` answers at both: before any copy is kept, a list
    b  A grants B retention; B pulls A's packed segments under its rule: at
       B that rule has asked, received and stored bytes, and at A, which
       answered, the same rule's id has served requests and sent bytes --
       one rule's load read at both ends, by one id; and no fewer bytes
       received for it than it stored, every request of a fetch carrying it
    c  and nothing of one rule is another's: A's rule at A has asked and
       stored nothing for B's pulls, B's rule at A has stored nothing, and
       at B nothing is counted against A's rule but what it served
    d  `get rule-cost ID` at B says B's rule's counts, and B restarted says
       them still: the counts are kept across a restart
    e  the command line's `rule-load --estate` at A sums B's rule over both
       hosts, and names it held on two
    f  both started again pushing their logs and fetching none: A's pushes
       are counted for B's rule at both ends -- asks at A, the pusher, as
       B names the rule in its answers (sec 2102), and served at B, which
       took them (sec 2099) -- and still nothing of one rule is another's:
       at A B's rule serves and stores nothing more and A's own asks
       nothing more, at B B's rule asks nothing more and A's serves and
       stores nothing more

Through a to e each host only fetches the other's log (FZN_TUNE_LOG_ROUTE 1),
the way b and c were written for (sec 2068): a copy pushed is counted for
the rule that takes it at both ends since secs 2099 and 2102, so with both
ways at once which host counted what for which rule depended on which round
came first after a segment closed (sec 2118). f takes the other way alone.

At a fuzznet without the counting, phase a is answered as a verb it does not
know.

BOUNDED FROM INSIDE as live_logs.py is: one deadline, each daemon in its own
process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0

# ROUNDS OF TWO SECONDS, the fault build's knob (sec 693).
ROUND_S = "2"
SETTLE = 150.0
RULE_A = "keep * copy count 50"
RULE_B = "keep * copy count 40"
# THE COUNTS IN ORDER, node/rule_load.h's.
COUNTS = ["asks", "up", "down", "served", "served_in", "served_out", "stored", "pruned", "loop_us"]


def rules(sock, tag):
	"""Every row of `list rule-load` at `sock`: {label: (id, class, day, total)},
	each count set a dict by name, and the rows without a label by id."""
	out, start = {}, 0
	while True:
		reply = ask(sock, "list rule-load %d" % start)
		words = reply.split()
		if len(words) < 3 or words[0] != "ok":
			raise failed("%s: list rule-load answered %r" % (tag, reply))
		total, rows = int(words[1]), words[3:]
		for w in rows:
			f = w.split(",")
			if len(f) != 2 + 3 * len(COUNTS) + 1:
				raise failed("%s: a rule-load row of %d fields: %r" % (tag, len(f), w))
			n = len(COUNTS)
			day = dict(zip(COUNTS, map(int, f[2:2 + n])))
			tot = dict(zip(COUNTS, map(int, f[2 + 2 * n:2 + 3 * n])))
			label = f[-1].replace("%20", " ").replace("%2c", ",") if f[-1] != "-" else f[0]
			out[label] = (f[0], f[1], day, tot)
		start += len(rows)
		if not rows or start >= total:
			return out


def main(argv):
	if len(argv) != 3:
		print("usage: live_rule_load.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(43000, 4, 500, 2)
	port = {"a": str(base), "b": str(base + 1)}
	rule = {"a": RULE_A, "b": RULE_B}
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	# EACH LOG FETCHED, NONE PUSHED, through a to e: the way known, sec 2118.
	os.environ["FZN_TUNE_LOG_ROUTE"] = "1"
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		logs = {k: os.path.join(scratch, "log-" + k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag=None):
			started[who] = daemon(run, tag or who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who], "--log-rule=" + rule[who]],
			                      log_dir=logs[who])
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(test, what, within=SETTLE):
			until = time.monotonic() + within
			while not test():
				if time.monotonic() > until:
					raise failed(what)
				time.sleep(0.5)

		def packed_copies(who):
			"""The packed copies `who` holds, of any host's."""
			copies = os.path.join(logs[who], "copy")
			n = 0
			for h in (os.listdir(copies) if os.path.isdir(copies) else []):
				n += len([f for f in os.listdir(os.path.join(copies, h)) if f.endswith(".log.zst")])
			return n

		try:
			os.mkdir(dirs["a"])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			up("a").wait_for(ROUND_DONE_RE, "A's first round")
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			# a: the verb answers at A, before anything is kept.
			reply = said("a", "list rule-load")
			if not reply.startswith("ok "):
				raise failed("a: list rule-load answered %r: this fuzznet counts no rule's load"
				             % reply)

			# B joins A's estate by a card A answers, as live_logs'.
			os.mkdir(dirs["b"])
			up("b")
			got = said("b", "get prekey").split()
			if len(got) != 2 or got[0] != "ok":
				raise failed("b: get prekey answered %r" % got)
			card = said("a", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("a: add peer answered %r" % card)
			path = os.path.join(scratch, "card-b")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			joined = said("b", "add join " + path).split()
			if len(joined) != 2 or joined[0] != "ok":
				raise failed("b: add join answered %r" % joined)
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said("b", "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			polled(lambda: "member,1,1,0" in said("b", "list capability").split()[2:],
			       "b: not member held by one hop", 60.0)
			expect(socks["b"], "b", "set setting host net/address 127.0.0.1 " + port["b"], "ok")
			for who in ("a", "b"):
				expect(socks[who], who, "set setting host log/segment 4096", "ok")
			reply = said("b", "list rule-load")
			if not reply.startswith("ok "):
				raise failed("a: list rule-load at B answered %r" % reply)
			print("livecheck: a: list rule-load answers at both hosts")

			# b: B's own segments reach A, which names B's key; A grants B
			# retention, and B pulls A's under its rule.
			copies = os.path.join(logs["a"], "copy")
			polled(lambda: os.path.isdir(copies) and os.listdir(copies),
			       "b: A held no copy of B's log: B's segments never reached it")
			b_key = os.listdir(copies)[0]
			reply = said("a", "grant retention " + b_key)
			if not reply.startswith("ok h"):
				raise failed("b: grant retention answered %r" % reply)

			def b_pulled():
				r = rules(socks["b"], "b")
				return packed_copies("b") > 0 and RULE_B in r and r[RULE_B][3]["stored"] > 0

			polled(b_pulled, "b: B kept no copy of A's segments under its rule; at B: %r"
			       % (said("b", "list rule-load")[:600],))
			at_b = rules(socks["b"], "b")
			at_a = rules(socks["a"], "a")
			rid, cls, day, tot = at_b[RULE_B]
			if cls != "retain" or tot["asks"] < 1 or tot["down"] <= 0 or tot["up"] <= 0 or tot["stored"] <= 0 \
			   or day["down"] != tot["down"]:
				raise failed("b: B's rule %s at B: %r, %r" % (rid, cls, tot))
			# EVERY BYTE KEPT CAME DOWN IN AN ANSWER FOR IT: each request of a fetch
			# carries the rule, its first and those resumed from an answer alike.
			if tot["down"] < tot["stored"]:
				raise failed("b: B's rule %s stored %d bytes and was counted only %d received: a fetch's "
				             "later requests asked for no rule: %r" % (rid, tot["stored"], tot["down"], tot))
			served = [v for v in at_a.values() if v[0] == rid]
			if not served or served[0][3]["served"] < 1 or served[0][3]["served_out"] <= 0 \
			   or served[0][3]["served_in"] <= 0:
				raise failed("b: A counted nothing served for B's rule %s: %r" % (rid, at_a))
			print("livecheck: b: B's rule %s asked %d request(s), %d bytes received, %d stored; "
			      "A served it %d request(s), %d bytes"
			      % (rid, tot["asks"], tot["down"], tot["stored"], served[0][3]["served"],
			         served[0][3]["served_out"]))

			# c: nothing of one rule counted against another.
			b_at_a = served[0][3]
			if b_at_a["asks"] or b_at_a["stored"] or b_at_a["down"]:
				raise failed("c: A counted asks or stored bytes against B's rule: %r" % b_at_a)
			if RULE_A in at_a:
				a_tot = at_a[RULE_A][3]
				if a_tot["served"] or a_tot["served_out"]:
					raise failed("c: A counted B's pulls served against its own rule: %r" % a_tot)
				a_id = at_a[RULE_A][0]
				a_at_b = [v for v in at_b.values() if v[0] == a_id]
				if a_at_b and (a_at_b[0][3]["asks"] or a_at_b[0][3]["stored"]):
					raise failed("c: B counted its own pulls against A's rule: %r" % a_at_b[0][3])
			print("livecheck: c: neither host counted one rule's work against the other's")

			# d: `get rule-cost`, and kept across B's restart.
			cost = said("b", "get rule-cost " + rid).split()
			if len(cost) < 8 or cost[0] != "ok" or cost[1] != rid or cost[2] != "retain":
				raise failed("d: get rule-cost answered %r" % cost)
			before = [int(x) for x in cost[5].split(",")]
			started.pop("b").stop()
			up("b", "b2")
			cost = said("b", "get rule-cost " + rid).split()
			if len(cost) < 8 or cost[0] != "ok":
				raise failed("d: after a restart, get rule-cost answered %r" % cost)
			after = [int(x) for x in cost[5].split(",")]
			if any(a < b for a, b in zip(after, before)):
				raise failed("d: B's rule's totals went back across a restart: %r, then %r"
				             % (before, after))
			print("livecheck: d: B's rule's totals held across a restart: %r" % after)

			# e: the estate's sum, from A, by the command line.
			p = subprocess.run([cli, "rule-load", "--estate", "--node-socket", socks["a"]],
			                   capture_output=True, text=True, timeout=60)
			lines = p.stdout.splitlines()
			mine = [l for l in lines if l.startswith(rid + " ")]
			if p.returncode != 0 or not mine or "(on 2 hosts)" not in mine[0] or RULE_B not in mine[0]:
				# WHICH HOST'S ANSWER, said: A's own, and B's asked through A.
				here = subprocess.run([cli, "rule-load", "--node-socket", socks["a"]],
				                      capture_output=True, text=True, timeout=60)
				there = subprocess.run([cli, "rule-load", "--host", b_key, "--node-socket", socks["a"]],
				                       capture_output=True, text=True, timeout=60)
				raise failed("e: fuzznet rule-load --estate at A: rc %d, %r, %r; A's own: rc %d %r; "
				             "B's through A: rc %d %r; A's procedure: %r"
				             % (p.returncode, lines[:12], p.stderr[-300:], here.returncode,
				                (here.stdout + here.stderr)[-300:], there.returncode,
				                (there.stdout + there.stderr)[-300:], said("a", "rrpc ruleload")[:500]))
			print("livecheck: e: rule-load --estate at A: %s" % mine[0])

			# f: every copy pushed, none fetched: A's pushes counted for B's
			# rule at both ends, and nothing of one rule another's.
			started.pop("b").stop()
			started.pop("a").stop()
			os.environ["FZN_TUNE_LOG_ROUTE"] = "2"
			up("a", "a-pushing").wait_for(ROUND_DONE_RE, "A's first round, pushing")
			up("b", "b-pushing")

			def totals(who, of):
				got = [v for v in rules(socks[who], who).values() if v[0] == of]
				return got[0][3] if got else dict.fromkeys(COUNTS, 0)

			def grown(before, after):
				return {k: after[k] - before[k] for k in COUNTS}

			# A'S OWN RULE, which has fetched B's copies by now: the other
			# side of every check below.
			polled(lambda: RULE_A in rules(socks["a"], "a"), "f: A has no row for its own rule %r: %r"
			       % (RULE_A, said("a", "list rule-load")[:600]))
			a_id = rules(socks["a"], "a")[RULE_A][0]
			then = {("a", rid): totals("a", rid), ("b", rid): totals("b", rid)}
			then[("a", a_id)] = totals("a", a_id)
			then[("b", a_id)] = totals("b", a_id)

			def pushes_counted():
				return grown(then[("a", rid)], totals("a", rid))["asks"] > 0 \
				       and grown(then[("b", rid)], totals("b", rid))["served"] > 0

			polled(pushes_counted, "f: A's pushes not counted for B's rule at both ends: at A %r, at B %r"
			       % (totals("a", rid), totals("b", rid)))
			now = {k: grown(v, totals(*k)) for k, v in then.items()}
			at_a_b, at_b_b = now[("a", rid)], now[("b", rid)]
			if at_a_b["up"] <= 0 or at_a_b["down"] <= 0 or at_a_b["served"] or at_a_b["stored"]:
				raise failed("f: at A, the pusher, B's rule grew by %r: asks and bytes moved, and nothing "
				             "served or stored, were wanted" % at_a_b)
			if at_b_b["asks"] or at_b_b["served_out"] <= 0 or at_b_b["served_in"] <= 0:
				raise failed("f: at B, which took the pushes, B's rule grew by %r: served bytes, and no "
				             "asks, were wanted" % at_b_b)
			if now[("a", a_id)]["asks"]:
				raise failed("f: A counted its pushing against its own rule: %r" % now[("a", a_id)])
			if now[("b", a_id)]["served"] or now[("b", a_id)]["stored"]:
				raise failed("f: B counted A's pushes against A's rule: %r" % now[("b", a_id)])
			print("livecheck: f: A's pushes counted for B's rule %s: %d asks, %d bytes out at A; %d "
			      "served, %d bytes in at B; nothing against A's rule %s"
			      % (rid, at_a_b["asks"], at_a_b["up"], at_b_b["served"], at_b_b["served_in"], a_id))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: each rule's load is counted against it, at both ends, fetched or pushed, kept, "
	      "and summed over the estate")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
