#!/usr/bin/env python3
"""What a retention rule weighs, seen before it is added, and a heavy one refused: `make
livecheck`, sec 2069.

    a  A and B, two hosts of one estate; A's log holds a fixture program's ten days of
       segments, one an hour, as a busy daemon's are
    b  `get weigh` of `prune fixture age 3d` says what goes at once and what is held in the
       long run, and both reach the estate's two hosts; scoped to B, one
    c  the rule added, A's next pass removes what the weighing said, within a factor of 1.25,
       and holds what it said in the long run, within the same
    d  the estate's bound lowered: `keep fixture age 3650d` for every host is too heavy --
       refused by `add estate-retention` saying the estimate, by the command line, which says
       to force it, and `rule-weigh` exits 2 -- and added with force

    e  the kinds that are no log (sec 2138): two records under each of twenty keys, `prune records
       text=gauge/ count 1` weighed, and what goes once it is added is what the weighing said,
       by the rule's own count of it; lines under `policy messages drop`, and a keep of ten
       years for every host weighed as more held and moved, and refused past the bound; and a
       file in A's library, which B is told the size of by `library/keep music` before it is
       set, and holds once it is
    f  a kind nothing is held of is said as not weighed, not as nothing

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import random
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 500.0
WHO = ("a", "b")
HOUR_US = 3600 * 1000000
FIELDS = ("data", "weighed", "bound", "heavy", "hosts", "machines", "reached_hosts", "reached_machines",
          "here_now", "here_then", "stored_now", "stored_then", "moved_now", "moved_then", "grows_now",
          "grows_then", "gone", "stored_max", "moved_max")


def near(estimate, measured):
	"""Within a factor of 1.25 either way: the estimate's stated accuracy."""
	return estimate * 4 <= measured * 5 and measured * 4 <= estimate * 5


def main(argv):
	if len(argv) != 3:
		print("usage: live_weigh.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	# A ROUND EVERY TWO SECONDS, so a rule added applies at once: the faults build reads it.
	os.environ["FZN_TUNE_PULL_EVERY"] = "2"
	os.environ["FZN_TUNE_TRIM_EVERY"] = "3"
	base = free_slot(61900, 2, 140, 2)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		logs = {k: os.path.join(scratch, "log-" + k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def weigh(who, scope, rule):
			got = does(who, "get weigh %s %s" % (scope, rule)).split()[1:]
			if len(got) != len(FIELDS):
				raise failed("get weigh answered %d fields, not %d: %r" % (len(got), len(FIELDS), got))
			return dict(zip(FIELDS, (int(v) for v in got)))

		def cli(who, *args):
			return subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True,
			                      timeout=60)

		def fixture_held():
			"""The fixture's segments still in A's log, by their closing time: plain or packed."""
			held = set()
			for name in os.listdir(logs["a"]):
				if name.startswith("fixture.") and (name.endswith(".log") or name.endswith(".log.zst")):
					held.add(int(name.split(".")[1]))
			return held

		try:
			# a: the fixture, written before A starts: ten days of hourly segments, a fifth either
			# way of 80 KB, the newest closed an hour ago.
			os.mkdir(logs["a"])
			rng = random.Random(2069)
			now_us = int(time.time() * 1000000)
			sizes = {}
			for h in range(240):
				closed = now_us - (240 - h) * HOUR_US
				sizes[closed] = rng.randint(65536, 98304)
				with open(os.path.join(logs["a"], "fixture.%d.4242.log" % closed), "wb") as f:
					f.write(rng.randbytes(sizes[closed]))
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "weigh-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]],
				                      log_dir=logs[who])
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			root = said("a", "get identity").split()[2]
			code = does("a", "add invite delegable").split()[1]
			until("b's asking to join was not taken", lambda: said("b", "add join " + code).startswith("ok"), 20.0)
			until("b never joined", lambda: said("b", "get identity").split()[2] == root, 90.0)
			key_b = said("b", "get identity").split()[1]
			until("a never counted b among the estate's hosts",
			      lambda: weigh("a", "estate-retention", "prune fixture age 3d")["hosts"] == 2, 60.0)
			print("livecheck: a: two hosts, A's log holding ten days of a fixture's segments")

			# b: weighed, nothing changed.
			rule = "prune fixture age 3d"
			w = weigh("a", "estate-retention", rule)
			held = sum(sizes.values())
			older = sum(b for t, b in sizes.items() if now_us - t > 3 * 24 * HOUR_US)
			if not w["weighed"] or w["reached_hosts"] != 2 or w["heavy"] or w["bound"]:
				raise failed("b: the weighing of %r: %r" % (rule, w))
			if not near(w["gone"], older):
				raise failed("b: %d bytes said to go at once, where %d of the fixture are past three days" % (
				             w["gone"], older))
			if w["grows_then"] >= w["grows_now"] or w["stored_then"] >= w["stored_now"]:
				raise failed("b: a prune weighed as holding no less: %r" % w)
			if w["stored_now"] - w["stored_then"] != 2 * (w["here_now"] - w["here_then"]):
				raise failed("b: both hosts not counted alike: %r" % w)
			if len(fixture_held()) != 240:
				raise failed("b: weighing removed something")
			scoped = weigh("a", "estate-retention", "prune fixture host=%s age 3d" % key_b)
			if scoped["reached_hosts"] != 1 or scoped["gone"]:
				raise failed("b: a rule for B alone weighed as %r" % scoped)
			print("livecheck: b: %d of %d bytes said to go at once, both hosts reached, one when scoped to B" % (
			      w["gone"], held))

			# c: added, and A's pass does what the weighing said.
			does("a", "add retention " + rule)
			until("c: A's pass never removed the fixture's old segments",
			      lambda: len(fixture_held()) <= 74, 60.0)
			kept = fixture_held()
			gone = sum(b for t, b in sizes.items() if t not in kept)
			kept_bytes = held - gone
			if not near(w["gone"], gone):
				raise failed("c: %d bytes went, where the weighing said %d" % (gone, w["gone"]))
			if not near(w["here_then"], kept_bytes):
				raise failed("c: %d bytes held, where the weighing said %d in the long run" % (
				             kept_bytes, w["here_then"]))
			print("livecheck: c: %d bytes went (weighed %d) and %d are held (weighed %d)" % (
			      gone, w["gone"], kept_bytes, w["here_then"]))

			# d: a heavy one, past a bound lowered to a megabyte.
			does("a", "set setting estate weigh/stored 1048576")
			until("d: the bound never took", lambda: weigh("a", "estate-retention", "keep fixture age 3650d")["stored_max"]
			      == 1048576, 30.0)
			heavy = "keep fixture age 3650d"
			w = weigh("a", "estate-retention", heavy)
			if not w["heavy"]:
				raise failed("d: ten years kept on every host not heavy: %r" % w)
			got = said("a", "add estate-retention " + heavy)
			if not got.startswith("error too heavy:") or "force" not in got:
				raise failed("d: a heavy rule answered %r" % got[:300])
			if heavy in said("a", "list estate-retention").replace("%20", " "):
				raise failed("d: the refused rule stands")
			r = cli("a", "rule-weigh", "--rule", heavy, "--estate")
			if r.returncode != 2 or "too heavy" not in r.stdout:
				raise failed("d: rule-weigh ended %d: %r" % (r.returncode, (r.stdout + r.stderr)[:300]))
			r = cli("a", "retention-add", "--rule", heavy, "--estate")
			if r.returncode == 0 or "--force" not in r.stderr:
				raise failed("d: retention-add of a heavy rule ended %d: %r" % (r.returncode, (r.stdout + r.stderr)[:300]))
			# WHOLE ON THE BINARY LEG, sec 2086: a STATUS carries 200 bytes of words, and the
			# refusal was cut there, its bounds and its force with it ("1.0 GB more m").
			# The command line names a setting with its dot, `weigh.stored`.
			words = got[len("error "):].strip()
			if len(words.encode()) > 200 or words.replace("weigh/", "weigh.") not in r.stderr \
			   or not words.startswith("too heavy: add it with force"):
				raise failed("d: the refusal on the binary leg is not the node's whole words, force first: %r, %r" % (
				             words, r.stderr[:400]))
			r = cli("a", "retention-add", "--rule", heavy, "--estate", "--force")
			if r.returncode != 0:
				raise failed("d: retention-add --force ended %d: %r" % (r.returncode, (r.stdout + r.stderr)[:300]))
			if heavy not in said("a", "list estate-retention").replace("%20", " "):
				raise failed("d: the forced rule does not stand")
			print("livecheck: d: a heavy rule refused with its estimate, rule-weigh exits 2, and --force adds it")
			# e: a record's key's older values.
			for turn in range(2):
				for i in range(20):
					does("a", "add record gauge/%02d %04d" % (i, turn))
				time.sleep(1.2)  # a key is kept no oftener than once a second (sec 1049)
			rule = "prune records text=gauge/ count 1"
			w = weigh("a", "retention", rule)
			if not w["weighed"] or w["data"] != 4 or not w["gone"] or w["here_then"] >= w["here_now"]:
				raise failed("e: a records rule weighed as %r" % w)
			does("a", "add retention " + rule)

			def pruned():
				for r in said("a", "list rule-load").split()[3:]:
					f = r.split(",")
					if f[-1].replace("%20", " ") == rule:
						return int(f[2 + 18 + 7])
				return 0

			until("e: nothing was counted as let go by the records rule: %r" % said("a", "list rule-load"),
			      lambda: pruned() > 0, 60.0)
			if not near(w["gone"], pruned()):
				raise failed("e: %d bytes of records went, where the weighing said %d" % (pruned(), w["gone"]))
			print("livecheck: e: of twenty keys' older records %d bytes went (weighed %d)" % (pruned(), w["gone"]))
			# A CONVERSATION's lines, dropped by default and then kept for ten years.
			for i in range(60):
				does("a", "add message %s out %032x %s" % ("6d" * 32, i + 1, "x" * 300))
			does("a", "add retention policy messages drop")
			long = "keep messages age 3650d"
			w = weigh("a", "estate-retention", long)
			if not w["weighed"] or w["stored_then"] <= w["stored_now"] or w["moved_then"] <= w["moved_now"] \
			   or not w["heavy"]:
				raise failed("e: ten years of every conversation weighed as %r" % w)
			got = said("a", "add estate-retention " + long)
			if not got.startswith("error too heavy:"):
				raise failed("e: a heavy messages rule answered %r" % got[:300])
			r = cli("a", "rule-weigh", "--rule", long, "--estate")
			if r.returncode != 2 or "moved a day between hosts" not in r.stdout:
				raise failed("e: rule-weigh of a messages rule ended %d: %r" % (r.returncode, r.stdout))
			print("livecheck: e: ten years of lines on every host: %d bytes held where %d, %d moved a day where %d; "
			      "refused" % (w["stored_then"], w["stored_now"], w["moved_then"], w["moved_now"]))
			# WHAT library/keep WOULD FETCH, before it is set.
			tune = os.path.join(scratch, "tune.mp3")
			with open(tune, "wb") as f:
				f.write(rng.randbytes(300000))
			file = does("a", "put file " + tune).split()[1][:64]
			does("a", "add catalog %s name tune.mp3" % file)
			does("a", "add catalog %s kind audio/mpeg" % file)
			until("e: B was never told what keeping music would fetch",
			      lambda: weigh("b", "retention", "library/keep music")["here_then"] == 300000, 60.0)
			w = weigh("b", "retention", "library/keep photos video")
			if w["here_then"] or w["here_now"]:
				raise failed("e: keeping photos and video weighed as fetching a tune: %r" % w)
			if not said("b", "get weigh retention library/keep music music").startswith("malformed"):
				raise failed("e: a class named twice was weighed")
			r = cli("b", "rule-weigh", "--rule", "library/keep all")
			if r.returncode != 0 or "to fetch, once" not in r.stdout:
				raise failed("e: rule-weigh of library/keep ended %d: %r %r" % (r.returncode, r.stdout, r.stderr))
			does("b", "set setting host library/keep music")
			until("e: B never fetched the tune", lambda: weigh("b", "retention", "library/keep music")["here_now"] == 300000, 90.0)
			print("livecheck: e: library/keep music weighed on B as the tune's 300000 bytes, and as nothing more once held")
			# f: nothing held of it.
			w = weigh("a", "retention", "prune streams age 1d")
			if w["weighed"]:
				raise failed("f: a kind nothing is held of was weighed: %r" % w)
			r = cli("a", "rule-weigh", "--rule", "prune streams age 1d")
			if r.returncode != 0 or "not weighed" not in r.stdout:
				raise failed("f: rule-weigh of it ended %d: %r" % (r.returncode, r.stdout))
			print("livecheck: f: a kind this host holds nothing of is said as not weighed")
			print("livecheck: what a rule weighs: passed")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-30:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
