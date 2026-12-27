#!/usr/bin/env python3
"""Every kind of rule's load counted, judged, stopped and begun again: `make livecheck`,
secs 2136 and 2137.

Run against `make fuzznetd-faults`' daemon, its rounds, its alarm pass and the budget's walks
made short as live_rule_budget.py makes them. Two stores over loopback, A a root and B a device
joined to A's estate. A byte moved a day is the estate's budget for one rule, so each kind's
rule is heavy once it has moved anything; suspension is off while a kind is first counted, and
on at ten times the budget for two seconds after. For each kind:

    lines     a conversation's lines A writes, fetched by B by bucket (FZN_TUNE_LINES_ROUTE 1,
              and no line taken from the journal, FZN_TUNE_LINES_NOT_ABSORBED), for B's
              `keep messages age 1000d`
    named     a named file A publishes and B lands
    kept      a file of A's B copies as its `library/keep` says
    stream    a stream of A's, fetched by B over and over as a view watching it does
    load      every host's load, looked at from B over and over
    catalog   a file catalog of A's, pulled by B

the rule is COUNTED AT BOTH ENDS -- asked and stored at B, served at A, by one id -- found HEAVY
and SUSPENDED, by B alone and taken up by A for the estate; while it is, there is new work for it
and B ASKS NOTHING and A serves nothing, over several rounds; and kept running and RESUMED at A,
the work waiting is done and B asks again. What a person asks -- a stream, a catalog's pull -- is
refused in words naming the resume. A pull suspended as it runs stops.

And     records   the records' exchange is counted at both ends, and never suspended: not by the
                  budget, nor by hand
        pushed    A only pushing its lines and B only taking what is pushed: B counts them served
                  for its rule, A its pushing for the same rule; suspended, A pushes none
        pruned    a messages rule and a records rule count what their trims let go

BOUNDED FROM INSIDE as live_rule_budget.py is: one deadline, each daemon in its own process
group, and every daemon checked gone.

KIND,... runs those alone, for working on one.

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
from live_rule_budget import BUDGET, rows  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1200.0

SETTLE = 120.0
STILL = 12.0
CONTACT = "5c" * 32
PUSHED_TO = "5d" * 32
KEEP_LINES = "keep messages age 1000d"
KEEP_PUSHED = "keep messages contact=%s age 900d" % PUSHED_TO
# THE COUNTS' PLACES in a rule's total: node/rule_load.h's order.
ASKS, SERVED, STORED, PRUNED = 0, 3, 6, 7


def main(argv):
	if len(argv) not in (3, 4):
		print("usage: live_rule_kinds.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET [KIND,...]", file=sys.stderr)
		return 2
	only = argv[3].split(",") if len(argv) == 4 else None

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(45100, 4, 400, 2)
	port = {"a": str(base), "b": str(base + 1)}
	knobs = {"PULL_EVERY": "2", "ALARMS_EVERY_MS": "1000", "RULE_HOLDS_READ_MS": "1000", "RULE_FORCE_READ_MS": "2000",
	         "RULE_ADOPT_EVERY_MS": "2000", "NAMED_EVERY_MS": "1000", "TRIM_EVERY": "3", "LINES_ROUTE": "1",
	         "LINES_NOT_ABSORBED": "1"}
	for k, v in knobs.items():
		os.environ["FZN_TUNE_" + k] = v
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started, key, lines = {}, {}, [0]

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "kinds-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who], "--log-level=debug"],
			                      log_dir=os.path.join(scratch, "log-" + who))
			return started[who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line))
			return got

		def polled(test, what, within=SETTLE, every=0.5):
			until = time.monotonic() + within
			while not test():
				if time.monotonic() > until:
					raise failed(what())
				time.sleep(every)

		def row(who, label):
			for r in rows(socks[who], "rule-budget", BUDGET, who):
				if r["label"] == label:
					return r
			return None

		def count(who, rid, which):
			"""The rule's total of one count at `who`, 0 where it is not counted there."""
			cost = said(who, "get rule-cost " + rid).split()
			return int(cost[5].split(",")[which]) if len(cost) > 5 and cost[0] == "ok" else 0

		def fuzznet(who, *args, within=120.0):
			# BY THE ENVIRONMENT, which `catalog-scan` takes too: it asks no node, and refuses the option.
			return subprocess.run([cli, *args], capture_output=True, text=True, timeout=within,
			                      env={**os.environ, "FUZZNET_NODE_SOCKET": socks[who]})

		def estate(name, value):
			does("a", "set setting estate %s %s" % (name, value))

		def line(contact=CONTACT):
			lines[0] += 1
			does("a", "add message %s out %032x line-%d" % (contact, lines[0], lines[0]))

		def held_lines(who, contact=CONTACT):
			got = said(who, "list message " + contact)
			return got.count("line-")

		def kind(name, label, work, done, stores=True, asked_on=None, still=STILL):
			"""One kind through: `work(n)` gives its rule its nth work, `done(n)` says it is done, and
			`asked_on(refused)` asks for it again while it is watched, told whether it is suspended."""
			def going(test, refused=False):
				def step():
					if asked_on:
						asked_on(refused)
					return test()
				return step

			if only and name not in only:
				return None
			estate("rule/suspend/over", "0")
			work(1)
			polled(going(lambda: done(1)), lambda: "%s: its first work was not done: %r" % (
			       name, rows(socks["b"], "rule-budget", BUDGET, "b")))
			polled(going(lambda: row("b", label) is not None),
			       lambda: "%s: no rule %r counted at B: %r" % (name, label, rows(socks["b"], "rule-budget", BUDGET, "b")))
			rid = row("b", label)["id"]
			polled(going(lambda: count("b", rid, ASKS) and count("a", rid, SERVED)
			             and (not stores or count("b", rid, STORED))),
			       lambda: "%s: not counted at both ends: B %r, A %r" % (
			       name, said("b", "get rule-cost " + rid), said("a", "get rule-cost " + rid)), 30.0)
			counted = "B asked %d and stored %d, A served %d" % (
			        count("b", rid, ASKS), count("b", rid, STORED), count("a", rid, SERVED))
			polled(going(lambda: row("b", label)["state"] == "heavy"),
			       lambda: "%s: not heavy against a byte: %r" % (name, row("b", label)), 30.0)
			# SUSPENDED, by itself.
			estate("rule/suspend/over", "10")
			polled(going(lambda: row("b", label)["state"] == "suspended", True),
			       lambda: "%s: never suspended: %r" % (name, row("b", label)), 60.0)
			# B ASKS NO MORE FROM HERE, not only once A has heard: a host refused is asked less often
			# each time, and a window begun later may hold none of those asks.
			time.sleep(2.0)
			before = count("b", rid, ASKS)

			def word():
				return urllib.parse.unquote(said("a", "get setting estate rule/suspended/" + rid))

			polled(lambda: word().startswith("ok ") and " auto" in word(),
			       lambda: "%s: A never took the suspension up: %r" % (name, word()), 60.0)
			time.sleep(3.0)
			served = count("a", rid, SERVED)
			work(2)
			until = time.monotonic() + still
			while time.monotonic() < until:
				if asked_on:
					asked_on(True)
				time.sleep(1.0)
			more = count("b", rid, ASKS) - before, count("a", rid, SERVED) - served
			if more != (0, 0):
				raise failed("%s: suspended, B asked %d more and A served %d more in %d s" % ((name,) + more + (still,)))
			if stores and done(2):
				raise failed("%s: its second work was done while it was suspended" % name)
			# RESUMED, kept running so the byte's budget does not take it again.
			for args in (("rule-keep", "--rule", rid), ("rule-resume", "--rule", rid)):
				p = fuzznet("a", *args)
				if p.returncode != 0:
					raise failed("%s: fuzznet %s: rc %d, %r" % (name, args[0], p.returncode, p.stderr))
			polled(lambda: row("b", label)["state"] == "heavy",
			       lambda: "%s: not running again: %r" % (name, row("b", label)), 30.0)
			polled(going(lambda: done(2) and count("b", rid, ASKS) > before),
			       lambda: "%s: resumed, its second work was not done: B asked %d, %d before" % (
			       name, count("b", rid, ASKS), before))
			evaluated = said("b", "list rule-evaluate")
			if rid not in evaluated:
				raise failed("%s: rule-evaluate does not list it: %r" % (name, evaluated[:600]))
			print("livecheck: %s: %s (%s), %s; suspended, none of either in %d s with work waiting; resumed, B "
			      "asked %d more and did it" % (name, label, rid, counted, still, count("b", rid, ASKS) - before),
			      flush=True)
			return rid

		try:
			os.mkdir(dirs["a"])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			up("a").wait_for(ROUND_DONE_RE, "A's first round")
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")
			os.mkdir(dirs["b"])
			up("b")
			got = said("b", "get prekey").split()
			card = said("a", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("a: add peer answered %r" % card)
			path = os.path.join(scratch, "card-b")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			does("b", "add join " + path)

			def member():
				try:
					return "member,1,1,0" in said("b", "list capability").split()[2:]
				except OSError:
					return False

			polled(member, lambda: "B not member held by one hop", 60.0)
			expect(socks["b"], "b", "set setting host net/address 127.0.0.1 " + port["b"], "ok")
			for who in ("a", "b"):
				key[who] = said(who, "get identity").split()[1]
			does("b", "add retention " + KEEP_LINES)
			estate("rule/budget/moved", "1")
			estate("rule/suspend/after", "2s")

			# lines: fetched by bucket.
			at = [0, 0, 0]

			def lines_work(n):
				for _ in range(3):
					line()
				at[n] = lines[0]

			kind("lines", KEEP_LINES, lines_work, lambda n: held_lines("b") >= at[n])

			# named: a file landed.
			land = os.path.join(scratch, "landed")
			does("b", "set setting host named/hosts-list " + land)
			versions = {}

			def named_work(n):
				versions[n] = os.urandom(300000)
				path = os.path.join(scratch, "v%d" % n)
				with open(path, "wb") as f:
					f.write(versions[n])
				polled(lambda: said("a", "add named hosts-list " + path).startswith("ok"),
				       lambda: "named: A could not publish", 30.0)

			def named_done(n):
				try:
					with open(land, "rb") as f:
						return f.read() == versions[n]
				except OSError:
					return False

			kind("named", "named file hosts-list", named_work, named_done)

			# kept: library/keep's copies.
			does("b", "set setting host library/keep music")
			roots = {}

			def kept_work(n):
				path = os.path.join(scratch, "tune%d.bin" % n)
				with open(path, "wb") as f:
					f.write(os.urandom(300000))
				got = does("a", "put file " + path).split()
				roots[n] = got[1][:64]
				does("a", "add catalog %s name tune%d.mp3" % (roots[n], n))
				does("a", "add catalog %s kind audio/mpeg" % roots[n])

			def kept_done(n):
				return said("b", "get file %s check" % roots[n]) == said("a", "get file %s check" % roots[n])

			kind("kept", "copies library/keep has made", kept_work, kept_done)

			# stream: watched, refused in words while suspended.
			refusals = []

			def stream_work(_n):
				does("a", "add stream monitor 0102")

			def stream_again(refused):
				got = said("b", "fetch stream monitor")
				if got.startswith("error") and "rule-resume" in got:
					refusals.append(got)
				elif not got.startswith("ok") and "too many" not in got:
					raise failed("stream: fetch stream answered %r" % got)
				del refused

			kind("stream", "stream monitor watched", stream_work, lambda n: True, stores=False, asked_on=stream_again)
			if not refusals and (not only or "stream" in only):
				raise failed("stream: suspended, a fetch was never refused in words")

			# load: a view looking.
			def looks(_refused):
				p = fuzznet("b", "load-show")
				if p.returncode != 0:
					raise failed("load: load-show: rc %d, %r" % (p.returncode, p.stderr))

			# A HOST THAT REFUSED THE WATCH ONCE is asked again a minute later (FZN_LOAD_OLD_MS), so a
			# watch that did not stop shows only past that.
			kind("load", "every host's load watched", lambda n: None, lambda n: True, stores=False, asked_on=looks,
			     still=66.0)

			# catalog: pulled, refused in words, and stopped as it runs.
			src, store = os.path.join(scratch, "src"), os.path.join(scratch, "cat")
			into = os.path.join(scratch, "backup")
			os.mkdir(src)
			pulls = {}

			def catalog_work(n):
				with open(os.path.join(src, "f%d" % n), "wb") as f:
					f.write(os.urandom(400000))
				p = fuzznet("a", "catalog-scan", "--store", store, src)
				if p.returncode:
					raise failed("catalog: scan: %r" % p.stderr[-300:])
				if n == 1:
					p = fuzznet("a", "catalog-grant", "--to", key["b"], "--root", src, "--store", store)
					if p.returncode:
						raise failed("catalog: grant: %r" % p.stderr[-300:])

			def pull(n):
				p = fuzznet("b", "catalog-pull", "--from", key["a"], "--root", src, "--into", into)
				pulls[n] = p
				return p.returncode == 0 and os.path.exists(os.path.join(into, "versions", "%012d" % n))

			wants = lambda name: not only or name in only  # noqa: E731
			cid = kind("catalog", "catalog of %s's %s" % (key["a"][:8], src), catalog_work, pull)
			if wants("catalog"):
				if "rule-resume" not in pulls[2].stderr and pulls[2].returncode != 0:
					raise failed("catalog: a pull refused said %r" % pulls[2].stderr[-300:])
				does("a", "add rule-suspend " + cid)
				polled(lambda: row("b", "catalog of %s's %s" % (key["a"][:8], src))["state"] == "suspended",
				       lambda: "catalog: not suspended by hand", 30.0)
				p = fuzznet("b", "catalog-pull", "--from", key["a"], "--root", src, "--into", into)
				if p.returncode == 0 or "rule-resume --rule " + cid not in p.stderr:
					raise failed("catalog: suspended, a pull answered rc %d %r" % (p.returncode, p.stderr[-300:]))
				does("a", "remove rule-suspend " + cid)
				polled(lambda: row("b", "catalog of %s's %s" % (key["a"][:8], src))["state"] != "suspended",
				       lambda: "catalog: not resumed", 30.0)
				with open(os.path.join(src, "big"), "wb") as f:
					for _ in range(192):
						f.write(os.urandom(1 << 20))
				p = fuzznet("a", "catalog-scan", "--store", store, src)
				asked = count("b", cid, ASKS)
				env = dict(os.environ)
				env["FUZZNET_NODE_SOCKET"] = socks["b"]
				running = subprocess.Popen([cli, "catalog-pull", "--from", key["a"], "--root", src, "--into", into],
				                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
				try:
					polled(lambda: count("b", cid, ASKS) > asked + 20, lambda: "catalog: the long pull never asked", 60.0, 0.02)
					does("b", "add rule-suspend " + cid)
					_, err = running.communicate(timeout=60)
				finally:
					if running.poll() is None:
						running.kill()
						running.wait()
				if running.returncode == 0 or "suspended" not in err:
					raise failed("catalog: suspended as it ran, the pull ended rc %d %r" % (running.returncode, err[-300:]))
				print("livecheck: catalog: a pull refused in words, and one suspended as it ran stopped: %s"
				      % err.strip().splitlines()[-1], flush=True)

			# records: never suspended.
			if wants("records"):
				label = "every host's records, alarms and objects"
				estate("rule/suspend/over", "10")

				def records_run():
					r = row("b", label)
					return bool(r and count("b", r["id"], ASKS) and count("a", r["id"], SERVED)
					            and r["state"] == "heavy" and r["kept"] == "1")

				polled(records_run, lambda: "records: %r" % (row("b", label),), 40.0)
				r = row("b", label)
				got = said("a", "add rule-suspend " + r["id"])
				if not got.startswith("error") or "alarms" not in got:
					raise failed("records: suspended by hand: %r" % got)
				print("livecheck: records: %s (%s) asked %d at B, served %d at A, heavy and running; by hand: %s"
				      % (label, r["id"], count("b", r["id"], ASKS), count("a", r["id"], SERVED), got), flush=True)

			# pushed: A only pushes its lines, B only takes them.
			if wants("pushed"):
				estate("rule/suspend/over", "0")
				for who in ("a", "b"):
					started[who].stop()
				os.environ["FZN_TUNE_LINES_ROUTE"] = "2"
				for who in ("a", "b"):
					up(who, who + "-pushed")
				# A'S LINES GO BY THE DEFAULT, which the budgets above may have suspended.
				for r in rows(socks["a"], "rule-budget", BUDGET, "a"):
					if r["state"] == "suspended":
						does("a", "remove rule-suspend " + r["id"])
				# B'S FIRST KEEP REACHING A LINE is the one it is counted for: only the one below.
				does("b", "remove retention " + KEEP_LINES)
				does("b", "add retention " + KEEP_PUSHED)
				time.sleep(2.0)
				line(PUSHED_TO)
				polled(lambda: held_lines("b", PUSHED_TO) >= 1, lambda: "pushed: the line never came")
				r = row("b", KEEP_PUSHED)
				if not r or not count("b", r["id"], SERVED) or not count("b", r["id"], STORED) or count("b", r["id"], ASKS):
					raise failed("pushed: at B %r, %r" % (r, r and said("b", "get rule-cost " + r["id"])))
				pid = r["id"]
				polled(lambda: count("a", pid, ASKS), lambda: "pushed: A counted no push for B's rule", 30.0)
				pushes = count("a", pid, ASKS)
				# SUSPENDED AT A, whose own rule holds that conversation, or none: B refuses by its own.
				does("a", "add rule-suspend " + pid)
				does("a", "add retention " + KEEP_PUSHED)
				polled(lambda: row("b", KEEP_PUSHED)["state"] == "suspended", lambda: "pushed: B never heard", 30.0)
				time.sleep(3.0)
				pushes, served = count("a", pid, ASKS), count("b", pid, SERVED)
				line(PUSHED_TO)
				time.sleep(STILL)
				if count("a", pid, ASKS) != pushes or count("b", pid, SERVED) != served or held_lines("b", PUSHED_TO) != 1:
					raise failed("pushed: suspended, A pushed %d more, B served %d more and holds %d lines"
					             % (count("a", pid, ASKS) - pushes, count("b", pid, SERVED) - served, held_lines("b", PUSHED_TO)))
				does("a", "remove rule-suspend " + pid)
				polled(lambda: held_lines("b", PUSHED_TO) == 2, lambda: "pushed: resumed, the line never came")
				print("livecheck: pushed: B counted %d served and %d bytes stored and asked nothing, A %d pushes, for %s; "
				      "suspended, none; resumed, it came" % (served, count("b", pid, STORED), pushes, KEEP_PUSHED), flush=True)

			# pruned: what the trims let go.
			if wants("pruned"):
				prune = "prune records text=gauge count 1"
				does("b", "add retention " + prune)
				for v in ("1", "2", "3"):
					does("b", "add record gauge/level " + v)
					time.sleep(1.2)
				polled(lambda: row("b", prune) is not None and count("b", row("b", prune)["id"], PRUNED) > 0,
				       lambda: "pruned: B's records rule counted nothing: %r" % rows(socks["b"], "rule-budget", BUDGET, "b"), 60.0)
				print("livecheck: pruned: %s let %d bytes go, counted" % (prune, count("b", row("b", prune)["id"], PRUNED)))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						text = f.read().splitlines()
					tail = [t for t in text if "suspend" in t or "budget" in t][-8:] + text[-8:]
					print("livecheck: --- %s" % name)
					for t in tail:
						print("livecheck:     %s" % t[:600])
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
	print("livecheck: every kind of rule is counted at both ends, judged by its budget, stopped by its "
	      "suspension and begun again by its resume; the records never stop")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
