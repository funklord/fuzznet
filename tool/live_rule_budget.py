#!/usr/bin/env python3
"""A rule too heavy, warned of, suspended by itself and resumed by hand: `make livecheck`,
sec 2081.

Run against `make fuzznetd-faults`' daemon, whose rounds FZN_TUNE_PULL_EVERY makes short and
whose alarm pass FZN_TUNE_ALARMS_EVERY_MS, and the budget's walks of the store
FZN_TUNE_RULE_*_MS. Two stores over loopback as live_rule_load's: A, a
root, and B, a device joined to A's estate, keeping A's log copies under `keep * copy count
40`, and a prune of its own, `prune * copy count 60`; segments of 4 KiB, so A closes segments
in seconds and B keeps pulling them.

    a  `list rule-budget` at B names B's rule, ok against the default budget
    b  the estate's budget for one rule lowered to a byte moved a day, suspension off: B's
       rule is heavy, said in an alarm naming it, its measure and its budget -- and is not
       suspended
    c  suspension on at ten times the budget for two seconds: B suspends its rule -- alone, as
       a device may not write the estate's settings -- and says so in its alarm, which A, the
       root, takes up for the estate; and B asks nothing more for it while A writes on
    d  B's prune lets go and is never suspended: `add rule-suspend` refuses it in words;
       `list rule-evaluate` and the command line's `rule-evaluate` weigh both rules in force,
       the suspended keep first, and the command line exits 2 for it
    e  B may not resume what the estate suspended, and says whose it is; kept running and
       resumed by the command line at A (the binary leg): B's rule is heavy and running at B,
       stays so through more passes than suspended it, and asks again
    f  sec 2097: no longer kept running, B suspends it alone again and A takes it up; with B
       stopped and its alarm still saying so at A, a person resumes it at A -- and A does not
       suspend it again from that alarm, older than the resume, through five of its walks
    g  sec 2097: B started again suspends it alone once more after the resume, in an alarm raised
       anew -- and A takes that one up; the command line's rule-evaluate at B says who suspended
       it, and whose word it is
    h  sec 2097: resumed at A, B started again reading the estate's holds only every ten
       minutes; A suspends it by hand, and as soon as that word has arrived B's rule-evaluate
       reads afresh and says it suspended by hand, A's word, and once A's resume has arrived
       says it running; suspended again at A, B, asked to resume it as soon as that word has
       arrived, reads afresh and refuses
    i  sec 2099: both started again, A only pushing its log and B only taking what is pushed,
       B keeping A's copies under a new rule: every copy comes by A's push, which names no rule,
       and B counts each piece as served for the rule that took it -- moved, as fetched copies
       are -- while asking nothing for it; and sec 2102, B names that rule in its answer, so A
       counts its pushing for it too, moved in A's own day; suspended at B alone, the rule fed
       only by A's pushes is taken up by A for the estate, as A finds it past its budget there

Through a to h each host only fetches the other's log (FZN_TUNE_LOG_ROUTE 1): a copy pushed
before it is fetched is counted against its rule as served rather than asked for, and those
phases count what B asked and A served for the rule, so the way is fixed for them, and i takes
the other way.

At a fuzznet without budgets, phase a is answered as a verb it does not know.

BOUNDED FROM INSIDE as live_rule_load.py is: one deadline, each daemon in its own process
group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0

ROUND_S = "2"
SETTLE = 150.0
RULE_A = "keep * copy count 50"
RULE_B = "keep * copy count 40"
PRUNE_B = "prune * copy count 60"
# B'S RULE IN i, a new id: the one before is suspended there.
RULE_B_PUSHED = "keep * copy count 45"
# `list rule-budget`'s fields, and `list rule-evaluate`'s.
BUDGET = ["id", "cls", "state", "kept", "worst", "moved", "stored", "held", "budget_moved", "budget_stored",
          "budget_held", "label"]
EVALUATE = ["id", "scope", "data", "weighed", "state", "est_stored", "est_moved", "est_grows", "moved", "stored",
            "held", "rule"]


def unescape(word):
	"""A word as the local grammar escapes it (sec 668), `-` for none."""
	return "" if word == "-" else urllib.parse.unquote(word)


def rows(sock, verb, fields, tag):
	"""Every row of `list VERB`, paged, each a dict by field."""
	out, start = [], 0
	while True:
		reply = ask(sock, "list %s %d" % (verb, start))
		words = reply.split()
		if len(words) < 3 or words[0] != "ok":
			raise failed("%s: list %s answered %r" % (tag, verb, reply[:300]))
		total, got = int(words[1]), words[3:]
		for w in got:
			f = w.split(",")
			if len(f) != len(fields):
				raise failed("%s: a %s row of %d fields: %r" % (tag, verb, len(f), w))
			row = dict(zip(fields, f))
			row[fields[-1]] = unescape(row[fields[-1]])
			out.append(row)
		start += len(got)
		if not got or start >= total:
			return out


def main(argv):
	if len(argv) != 3:
		print("usage: live_rule_budget.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(44000, 4, 500, 2)
	port = {"a": str(base), "b": str(base + 1)}
	rule = {"a": RULE_A, "b": RULE_B}
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	os.environ["FZN_TUNE_ALARMS_EVERY_MS"] = "1000"
	# THE STORE'S WALKS, spaced by half a minute and more in a running daemon, every two seconds.
	for knob in ("RULE_HOLDS_READ_MS", "RULE_FORCE_READ_MS", "RULE_ADOPT_EVERY_MS"):
		os.environ["FZN_TUNE_" + knob] = "2000"
	# EACH LOG BY FETCH ALONE through h, sec 2099; i by push alone.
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

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line))
			return got

		def polled(test, what, within=SETTLE):
			until = time.monotonic() + within
			while not test():
				if time.monotonic() > until:
					raise failed(what())
				time.sleep(0.5)

		def mine(who, label):
			for r in rows(socks[who], "rule-budget", BUDGET, who):
				if r["label"] == label:
					return r
			return None

		def counted(who, rid, count):
			"""The rule's total of `count` at `who` (0 asks, 3 served), -1 for none counted."""
			cost = said(who, "get rule-cost " + rid).split()
			return int(cost[5].split(",")[count]) if len(cost) > 5 and cost[0] == "ok" else -1

		def asks(who, rid):
			return counted(who, rid, 0)

		def day_moved(who, rid):
			"""The rule's day at `who` as the budget's moved measure sums it: bytes up and down, served
			in and out; -1 for none counted."""
			cost = said(who, "get rule-cost " + rid).split()
			if len(cost) < 4 or cost[0] != "ok":
				return -1
			day = [int(x) for x in cost[3].split(",")]
			return day[1] + day[2] + day[4] + day[5]

		def alarms(who):
			"""Every alarm `who` holds, as `list alarm` pages them: `HOST,SUBJECT,LEVEL,...` each."""
			out, start = [], 0
			for _ in range(50):
				words = said(who, "list alarm %d" % start).split()
				if len(words) < 4 or words[0] != "ok":
					raise failed("%s: list alarm answered %r" % (who, words[:6]))
				out += words[4:]
				start += int(words[2])
				if words[3] == "0" or words[2] == "0":
					break
			return " ".join(out)

		def fuzznet(who, *args):
			return subprocess.run([cli, *args, "--node-socket", socks[who]], capture_output=True, text=True,
			                      timeout=120)

		try:
			os.mkdir(dirs["a"])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			up("a").wait_for(ROUND_DONE_RE, "A's first round")
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")
			reply = said("a", "list rule-budget")
			if not reply.startswith("ok "):
				raise failed("a: list rule-budget answered %r: this fuzznet judges no rule's load" % reply)

			# B joins A's estate by a card A answers, as live_rule_load's.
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
			       lambda: "a: B not member held by one hop", 60.0)
			expect(socks["b"], "b", "set setting host net/address 127.0.0.1 " + port["b"], "ok")
			for who in ("a", "b"):
				expect(socks[who], who, "set setting host log/segment 4096", "ok")
			does("b", "add retention " + PRUNE_B)
			copies = os.path.join(logs["a"], "copy")
			polled(lambda: os.path.isdir(copies) and os.listdir(copies),
			       lambda: "a: A held no copy of B's log: B's segments never reached it")
			b_key = os.listdir(copies)[0]
			if not said("a", "grant retention " + b_key).startswith("ok h"):
				raise failed("a: grant retention refused")
			polled(lambda: (mine("b", RULE_B) or {}).get("moved", "0") != "0",
			       lambda: "a: B's rule moved nothing: %r" % rows(socks["b"], "rule-budget", BUDGET, "b"))
			r = mine("b", RULE_B)
			rid = r["id"]
			if r["state"] != "ok" or r["cls"] != "retain" or r["kept"] != "0" or int(r["budget_moved"]) != 1 << 30:
				raise failed("a: B's rule against the default budget: %r" % r)
			print("livecheck: a: B's rule %s ok, %s bytes moved of a budget of %s" % (rid, r["moved"], r["budget_moved"]))

			# b: a byte a day, suspension off -- heavy, said, not suspended.
			does("a", "set setting estate rule/suspend/over 0")
			does("a", "set setting estate rule/budget/moved 1")
			polled(lambda: (mine("b", RULE_B) or {}).get("state") == "heavy",
			       lambda: "b: B's rule not heavy against a byte: %r" % mine("b", RULE_B))
			polled(lambda: ("fzn.rule.heavy." + rid + ",warning") in alarms("b"),
			       lambda: "b: no alarm for B's rule: %r" % alarms("b")[:600])
			alarm = alarms("b")
			if "rule/budget/moved" not in urllib.parse.unquote(alarm):
				raise failed("b: the alarm names no budget: %r" % alarm[:600])
			time.sleep(6.0)
			r = mine("b", RULE_B)
			if r["state"] != "heavy":
				raise failed("b: with suspension off, B's rule went %r" % r)
			print("livecheck: b: B's rule heavy at %s bytes a day against 1, alarmed, and still running" % r["moved"])

			# c: ten times for two seconds suspends it, for the estate.
			does("a", "set setting estate rule/suspend/after 2s")
			does("a", "set setting estate rule/suspend/over 10")
			polled(lambda: (mine("b", RULE_B) or {}).get("state") == "suspended",
			       lambda: "c: B's rule not suspended: %r" % mine("b", RULE_B), 60.0)
			polled(lambda: urllib.parse.unquote(said("a", "get setting estate rule/suspended/" + rid)).startswith("ok ")
			               and " auto" in urllib.parse.unquote(said("a", "get setting estate rule/suspended/" + rid)),
			       lambda: "c: A never read B's suspension: %r, A's own count of the rule %r" % (
			               said("a", "get setting estate rule/suspended/" + rid), said("a", "get rule-cost " + rid)),
			       60.0)
			polled(lambda: ("fzn.rule.heavy." + rid + ",error") in alarms("b"),
			       lambda: "c: B's alarm does not say suspended: %r" % alarms("b")[:600], 30.0)
			# NOTHING ASKED: B's asks, and what A was asked for it -- which A refuses too, so B's own
			# passing over is seen only in A's count.
			before, served = asks("b", rid), counted("a", rid, 3)
			time.sleep(16.0)
			after = asks("b", rid)
			if after != before or counted("a", rid, 3) != served:
				raise failed("c: B asked %d more for its suspended rule in 16 s, and A was asked %d more"
				             % (after - before, counted("a", rid, 3) - served))
			print("livecheck: c: B suspended its rule alone, A took it up for the estate (%r), and B asked "
			      "nothing for it in 16 s" % said("a", "get setting estate rule/suspended/" + rid))

			# d: the prune is never suspended; both evaluated.
			evaluated = rows(socks["b"], "rule-evaluate", EVALUATE, "b")
			prune = [e for e in evaluated if e["rule"] == PRUNE_B]
			keep = [e for e in evaluated if e["id"] == rid]
			if not prune or not keep or prune[0]["scope"] != "host" or keep[0]["state"] != "suspended":
				raise failed("d: list rule-evaluate at B: %r" % evaluated)
			if evaluated.index(keep[0]) > evaluated.index(prune[0]):
				raise failed("d: the suspended keep was listed after the prune: %r" % evaluated)
			got = said("b", "add rule-suspend " + prune[0]["id"])
			if not got.startswith("error") or "lets go" not in got:
				raise failed("d: suspending the prune answered %r" % got)
			p = fuzznet("b", "rule-evaluate")
			if p.returncode != 2 or rid not in p.stdout or "suspended" not in p.stdout:
				raise failed("d: fuzznet rule-evaluate: rc %d, %r %r" % (p.returncode, p.stdout[-800:], p.stderr[-300:]))
			# WHO SUSPENDED IT, sec 2097: B alone, taken up by A, in the binary row.
			if "suspended for the estate: auto by " not in p.stdout or "the word of host " not in p.stdout:
				raise failed("d: fuzznet rule-evaluate does not say who suspended it: %r" % p.stdout[-800:])
			print("livecheck: d: the prune refused suspension (%s); rule-evaluate lists %d rule(s), the "
			      "suspended keep first, and exits 2" % (got, len(evaluated)))

			# e: not B's to resume; kept running and resumed at A, by the command line.
			p = fuzznet("b", "rule-resume", "--rule", rid)
			if p.returncode == 0 or "admin" not in p.stderr + p.stdout:
				raise failed("e: B resumed what the estate suspended: rc %d, %r %r" % (p.returncode, p.stdout, p.stderr))
			for args in (("rule-keep", "--rule", rid), ("rule-resume", "--rule", rid)):
				p = fuzznet("a", *args)
				if p.returncode != 0:
					raise failed("e: fuzznet %s: rc %d, %r %r" % (args[0], p.returncode, p.stdout, p.stderr))
			polled(lambda: (mine("b", RULE_B) or {}).get("state") == "heavy",
			       lambda: "e: B's rule not running again: %r" % mine("b", RULE_B), 30.0)
			before = asks("b", rid)
			time.sleep(8.0)
			r = mine("b", RULE_B)
			if r["state"] != "heavy" or r["kept"] != "1":
				raise failed("e: B's rule kept running went %r" % r)
			polled(lambda: asks("b", rid) > before,
			       lambda: "e: B asked nothing for its rule resumed: %d" % asks("b", rid), 90.0)
			p = fuzznet("b", "rule-budget")
			if p.returncode != 2 or rid not in p.stdout or "never suspended" not in p.stdout:
				raise failed("e: fuzznet rule-budget: rc %d, %r" % (p.returncode, p.stdout[-800:]))
			print("livecheck: e: B refused the resume; kept running and resumed at A, B's rule is heavy, "
			      "running, and asks again")

			def heavy_rows(who):
				"""B's alarms for the rule as `who` holds them: (host, level, since) each."""
				out = []
				for w in alarms(who).split():
					f = w.split(",")
					if len(f) >= 4 and f[1] == "fzn.rule.heavy." + rid:
						out.append((f[0], f[2], int(f[3])))
				return out

			def estate_word():
				return urllib.parse.unquote(said("a", "get setting estate rule/suspended/" + rid))

			# f: B suspends it alone again, A takes it up; B stopped, a person resumes it at A, and B's
			# alarm, older than the resume, does not suspend it again.
			p = fuzznet("a", "rule-unkeep", "--rule", rid)
			if p.returncode != 0:
				raise failed("f: fuzznet rule-unkeep: rc %d, %r %r" % (p.returncode, p.stdout, p.stderr))
			polled(lambda: estate_word().startswith("ok ") and " auto" in estate_word(),
			       lambda: "f: A did not take up B's suspension again: %r" % estate_word(), 90.0)
			polled(lambda: any(r[1] == "error" for r in heavy_rows("a")),
			       lambda: "f: A holds no alarm of B's saying it suspended: %r" % heavy_rows("a"), 60.0)
			does("a", "set setting estate rule/suspend/after 1h")
			polled(lambda: "1h" in said("b", "get setting estate rule/suspend/after"),
			       lambda: "f: B never read the hour: %r" % said("b", "get setting estate rule/suspend/after"), 60.0)
			started["b"].stop()
			b_host = [r[0] for r in heavy_rows("a") if r[1] == "error"]
			if not b_host:
				raise failed("f: B's alarm at A no longer says suspended: %r" % heavy_rows("a"))
			b_host = b_host[0]
			resumed_s = int(time.time())
			p = fuzznet("a", "rule-resume", "--rule", rid)
			if p.returncode != 0:
				raise failed("f: fuzznet rule-resume at A: rc %d, %r %r" % (p.returncode, p.stdout, p.stderr))
			for _ in range(10):
				time.sleep(1.0)
				if " auto" in estate_word() or estate_word().startswith("ok hand"):
					raise failed("f: A suspended it again from B's alarm older than the resume: %r, alarms %r"
					             % (estate_word(), heavy_rows("a")))
			if not [r for r in heavy_rows("a") if r[0] == b_host and r[1] == "error"]:
				raise failed("f: B's alarm went from A, so the resume was never tried against it: %r" % heavy_rows("a"))
			print("livecheck: f: resumed at A while B's alarm said it suspended; A did not take it up "
			      "again in 10 s (%r)" % estate_word())

			# g: B again: a new suspension after the resume is taken up, and B says who suspended it.
			up("b", "b-again")
			polled(lambda: not [r for r in heavy_rows("a") if r[0] == b_host and r[1] == "error"],
			       lambda: "g: B's alarm older than the resume still says suspended: %r at A, %r at B, B's rule %r"
			               % (heavy_rows("a"), heavy_rows("b"), mine("b", RULE_B)), 90.0)
			does("a", "set setting estate rule/suspend/after 2s")
			polled(lambda: estate_word().startswith("ok ") and " auto" in estate_word(),
			       lambda: "g: A did not take up B's new suspension: %r, alarms %r" % (estate_word(), heavy_rows("a")),
			       120.0)
			raised = [r for r in heavy_rows("a") if r[0] == b_host and r[1] == "error"]
			if not raised or raised[0][2] < resumed_s:
				raise failed("g: B's new suspension is not an alarm raised anew, since %r against the resume at %d"
				             % (raised, resumed_s))
			polled(lambda: " auto" in urllib.parse.unquote(said("b", "get setting estate rule/suspended/" + rid)),
			       lambda: "g: the estate's word never reached B", 60.0)
			p = fuzznet("b", "rule-evaluate")
			want = "suspended for the estate: auto by %s, the word of host " % b_host[:8]
			if want not in p.stdout:
				raise failed("g: rule-evaluate at B does not say %r: %r" % (want, p.stdout[-800:]))
			setter = p.stdout.split(want, 1)[1][:8]
			if setter == b_host[:8]:
				raise failed("g: rule-evaluate at B says the word is B's own: %r" % p.stdout[-800:])
			print("livecheck: g: a suspension after the resume taken up (alarm since %d, resumed %d), said "
			      "suspended by %s, the word of %s" % (raised[0][2], resumed_s, b_host[:8], setter))

			# h: B, holding the estate's word ten minutes between reads, asked to resume what the estate
			# suspended as soon as that word has arrived: it reads afresh, and refuses.
			does("a", "set setting estate rule/suspend/after 1h")
			polled(lambda: "1h" in said("b", "get setting estate rule/suspend/after"),
			       lambda: "h: B never read the hour: %r" % said("b", "get setting estate rule/suspend/after"), 60.0)
			p = fuzznet("a", "rule-resume", "--rule", rid)
			if p.returncode != 0:
				raise failed("h: fuzznet rule-resume at A: rc %d, %r %r" % (p.returncode, p.stdout, p.stderr))
			polled(lambda: " auto" not in urllib.parse.unquote(said("b", "get setting estate rule/suspended/" + rid)),
			       lambda: "h: the resume never reached B", 60.0)
			started["b"].stop()
			os.environ["FZN_TUNE_RULE_HOLDS_READ_MS"] = "600000"
			try:
				up("b", "b-slow")
			finally:
				os.environ["FZN_TUNE_RULE_HOLDS_READ_MS"] = "2000"
			# B'S HOLDS READ once, as it judges its rule, before the estate's word is written.
			polled(lambda: (mine("b", RULE_B) or {}).get("state") == "heavy",
			       lambda: "h: B's rule not running and heavy after its start: %r" % mine("b", RULE_B), 90.0)
			does("a", "add rule-suspend " + rid)
			polled(lambda: urllib.parse.unquote(said("b", "get setting estate rule/suspended/" + rid)).startswith("ok ")
			               and "hand" in said("b", "get setting estate rule/suspended/" + rid),
			       lambda: "h: A's suspension never reached B: %r" % said("b", "get setting estate rule/suspended/" + rid),
			       60.0)
			p = fuzznet("b", "rule-evaluate")
			want = "suspended for the estate: hand, the word of host "
			if want not in p.stdout or p.stdout.split(want, 1)[1][:8] != setter:
				raise failed("h: rule-evaluate at B does not say %r and %s: %r" % (want, setter, p.stdout[-800:]))
			# AND AGAIN for the resume: resumed at A and suspended again by hand, B asked to resume it as
			# soon as that word has arrived.
			does("a", "remove rule-suspend " + rid)
			polled(lambda: "hand" not in said("b", "get setting estate rule/suspended/" + rid),
			       lambda: "h: A's resume never reached B", 60.0)
			p = fuzznet("b", "rule-evaluate")
			mine_lines = p.stdout.split(rid, 1)[1].split("\n", 2)[:2] if rid in p.stdout else []
			if not mine_lines or " suspended " in mine_lines[0] or "suspended for the estate" in mine_lines[1]:
				raise failed("h: rule-evaluate at B says the rule still suspended once its resume arrived: %r"
				             % p.stdout[-800:])
			does("a", "add rule-suspend " + rid)
			polled(lambda: "hand" in said("b", "get setting estate rule/suspended/" + rid),
			       lambda: "h: A's second suspension never reached B", 60.0)
			got = said("b", "remove rule-suspend " + rid)
			if not got.startswith("denied") or "admin" not in got:
				raise failed("h: B, asked to resume what the estate had just suspended, answered %r" % got)
			print("livecheck: h: B, its holds read ten minutes apart, says the rule suspended by hand, the "
			      "word of %s, as soon as that word has arrived, and refuses to resume it (%s)" % (setter, got))

			# i: every copy by A's push, which names no rule: B counts it as moved for the rule that
			# took it, sec 2099.
			started["b"].stop()
			started["a"].stop()
			rule["b"] = RULE_B_PUSHED
			os.environ["FZN_TUNE_LOG_ROUTE"] = "2"
			up("a", "a-pushing").wait_for(ROUND_DONE_RE, "A's first round, pushing")
			up("b", "b-pushed")

			def pushed_moved():
				return int((mine("b", RULE_B_PUSHED) or {}).get("moved", "0"))

			polled(lambda: mine("b", RULE_B_PUSHED) is not None and counted("b", mine("b", RULE_B_PUSHED)["id"], 3) > 0
			               and pushed_moved() > 0,
			       lambda: "i: B's rule took A's pushed copies and counted nothing moved: %r, %r"
			               % (mine("b", RULE_B_PUSHED),
			                  said("b", "get rule-cost " + (mine("b", RULE_B_PUSHED) or {}).get("id", "0"))))
			pushed = mine("b", RULE_B_PUSHED)
			if int(pushed["stored"]) == 0 or asks("b", pushed["id"]) != 0:
				raise failed("i: B's rule fed by pushes alone stored %s and asked %d: %r"
				             % (pushed["stored"], asks("b", pushed["id"]), said("b", "get rule-cost " + pushed["id"])))
			print("livecheck: i: every copy pushed: B's rule %s counted %d pieces served, %s bytes moved, %s "
			      "stored, and asked nothing" % (pushed["id"], counted("b", pushed["id"], 3), pushed["moved"],
			                                     pushed["stored"]))
			# A, THE PUSHER, counts its pushing for B's rule, as B names it, sec 2102.
			pid = pushed["id"]
			polled(lambda: asks("a", pid) > 0 and day_moved("a", pid) > 0,
			       lambda: "i: A pushed for B's rule and counted nothing for it: %r" % said("a", "get rule-cost " + pid),
			       60.0)
			print("livecheck: i: A counted %d pushes, %d bytes moved, for B's rule %s that took them"
			      % (asks("a", pid), day_moved("a", pid), pid))
			# AND TAKES UP B'S SUSPENSION of it, as A's own day finds it past the byte's budget.
			does("a", "set setting estate rule/suspend/after 2s")
			polled(lambda: (mine("b", RULE_B_PUSHED) or {}).get("state") == "suspended",
			       lambda: "i: B's pushed rule not suspended: %r" % mine("b", RULE_B_PUSHED), 60.0)

			def word():
				return urllib.parse.unquote(said("a", "get setting estate rule/suspended/" + pid))

			polled(lambda: word().startswith("ok ") and " auto by " in word(),
			       lambda: "i: A never took up B's suspension of the pushed rule: %r, A's own count of it %r, A's "
			               "alarms %r" % (word(), said("a", "get rule-cost " + pid), alarms("a")[:600]), 60.0)
			print("livecheck: i: B suspended the rule fed by pushes alone, and A took it up for the estate (%r)"
			      % word())
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						lines = f.read().splitlines()
					# WHAT THE BUDGET SAID, and the last lines.
					tail = [l for l in lines if "suspend" in l or "budget" in l][-8:] + lines[-8:]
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
	print("livecheck: a rule too heavy is warned of, suspended for the estate by itself, and resumed "
	      "by hand; a prune is never suspended")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
