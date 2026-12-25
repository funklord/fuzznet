#!/usr/bin/env python3
"""A device in charge stolen, and answered from one other: `make livecheck`, secs 1868-1869.

    a  A, B and C, three machines of one person, each in charge; D one that is not. The
       estate has founded its set with nobody asked
    b  C is stolen: it lets a device of the thief's be in charge and puts A and B out, and
       every device goes by that
    c  at A alone: C is lost, and will not turn up. A and B are in charge again, at A, B and
       D, none of the thief's is, and C is let in nowhere
    c2 A makes a group of this person's alone, which lists B, D and T among its hosts
    d  A and B each put the other out: neither has a say, and the alarm says what to do
    d2 in the fight, T marked lost at A: A says it holds off taking T out of the group,
       and no device has (sec 2052, by sec 1868)
    e  the spare A wrote down before, typed in at A as it was spaced on the paper: A is in
       charge again on every device, and B is not; and now A takes T out of the group
    e3 the spare in hand at D, which is in charge of nothing: D putting itself in charge is
       refused, and said to be a thing the spare does not do (sec 1969)

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 720.0
WHO = ("a", "b", "c", "d", "t")


def main(argv):
	if len(argv) != 3:
		print("usage: live_stolen.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(28700, 5, 60, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def charge(who):
			"""Who is in charge, as `who` has it, by their letters."""
			listed = {w.split(",")[0] for w in said(who, "list root").split()[3:]}
			return "".join(sorted(k for k in key if key[k] in listed))

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed("%s; in charge: %r; alarms at D %r; D's log ends %s" % (
					             what, {k: charge(k) for k in started}, said("d", "list alarm 0")[:400],
					             [l for l in started["d"].log().splitlines() if "charge" in l or "doubt" in l or "say here" in l][-6:]))
				time.sleep(0.25)

		def group_hosts(who, group):
			"""HOST -> STATE (in, taken-out, out) for every host `group` names at `who`."""
			got = said(who, "get group %s host" % group).split()
			if not got or got[0] != "ok":
				return {}
			return {row.split(",")[1]: row.split(",")[3] for row in got[3:]}

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def cli(who, *args):
			r = subprocess.run([fuzznet, *args, "--node-socket", socks[who]], capture_output=True, text=True, timeout=60)
			if r.returncode:
				raise failed("%s at %s ended %d: %r" % (args[0], who, r.returncode, (r.stdout + r.stderr)[:300]))
			return r.stdout

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "stolen-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			root = said("a", "get identity").split()[2]
			for who in WHO[1:]:
				code = does("a", "add invite delegable").split()[1]
				until("%s's asking to join was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
				until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			for who in WHO:
				key[who] = said(who, "get identity").split()[1]
			does("a", "add root " + key["b"])
			does("a", "add root " + key["c"])
			for who in "abcd":
				until("a: %s never had all three in charge" % who, lambda: charge(who) == "abc")
			until("a: the set was never founded", lambda: "trusted set founded with" in started["a"].log(), 90.0)
			until("a: D never went by it", lambda: "in charge now, by a record" in started["d"].log(), 90.0)
			print("livecheck: a: three in charge, by a set nobody was asked about")

			time.sleep(2.0)
			stolen = time.time()
			time.sleep(2.0)
			does("c", "add root " + key["t"])
			does("c", "remove root " + key["a"])
			does("c", "remove root " + key["b"])
			for who in "abd":
				until("b: %s does not go by what C says" % who, lambda: charge(who) == "ct")
			print("livecheck: b: C, stolen, put the others out and the thief's own in, and all go by it")

			# THE PERSON, AT A AND NOWHERE ELSE.
			cli("a", "host-lost", "--host", key["c"], "--seconds", str(int(time.time() - stolen) + 1))
			if charge("a") == "ct":
				raise failed("c: marked lost at A, C is in charge there still")
			out = cli("a", "host-gone", "--host", key["c"])
			if "taken out for all your devices" not in out:
				raise failed("c: host-gone said %r" % out)
			for who in "abd":
				until("c: %s does not have A and B back" % who, lambda: charge(who) == "ab")
			for who in "bd":
				until("c: %s never heard that C is voted out: %r" % (who, said(who, "list vote")[:300]),
				      lambda: key["c"] in said(who, "list vote"))
			# WHETHER C TAKES IT OR NOT, which depends on what it has heard.
			said("c", "set setting estate x/theirs 1")
			does("b", "set setting estate x/ours 1")
			until("c: B, back, is not heard by D", lambda: said("d", "get setting estate x/ours").endswith(" 1"))
			if "absent" not in said("d", "get setting estate x/theirs"):
				raise failed("c: D hears C still: %r" % said("d", "get setting estate x/theirs"))
			print("livecheck: c: answered at A alone, A and B are in charge on every device and C is nobody")

			# c2: A GROUP OF THE PERSON'S ALONE, its hosts A, B and D.
			does("a", "add group ours")
			gid = does("a", "get group ours id").split()[1]
			until("c2: the group at A never listed B, D and T among its hosts: %r" % (said("a", "get group %s host" % gid)[:300],),
			      lambda: {key["b"], key["d"], key["t"]} <= set(group_hosts("a", gid)), 180.0)
			print("livecheck: c2: a group of the person's alone lists B, D and T")

			spare = cli("a", "spare-make").strip()
			until("d: B never heard of the spare", lambda: said("b", "list spare").startswith("ok 1 "))
			# EACH PUTS THE OTHER OUT before it hears the other's word.
			# AGAIN WHERE THE OTHER'S LAST ACT is here and its record is not yet, as a person would.
			until("d: B may not take A out", lambda: said("b", "remove root " + key["a"]).startswith("ok"), 20.0)
			until("d: A may not take B out", lambda: said("a", "remove root " + key["b"]).startswith("ok"), 20.0)
			until("d: no device says that two put each other out", lambda: "fzn.trust" in said("d", "list alarm 0"),
			      150.0) # a round of 60 s, and the look for what is wrong after it
			until("d: one of the two has a say", lambda: charge("d") == "")
			print("livecheck: d: two that put each other out have no say, and the alarm says so")
			# d2: T MARKED LOST AT A IN THE FIGHT, and nobody takes it out of the group while the
			# fight stands, sec 2052 by sec 1868.
			cli("a", "host-lost", "--host", key["t"], "--seconds", "60")
			until("d2: A neither said that it holds off taking T out of the group nor took it out",
			      lambda: "while two in charge have each put the other out" in started["a"].log()
			      or group_hosts("a", gid).get(key["t"]) == "out", 150.0)
			for who in "ad":
				state = group_hosts(who, gid).get(key["t"])
				if state == "out":
					raise failed("d2: in the fight, T was taken out of the group at %s" % who)
			if "while two in charge have each put the other out" not in started["a"].log():
				raise failed("d2: A never said that it holds off taking T out of the group")
			print("livecheck: d2: in the fight no device took T, marked lost, out of the group, and A said it held off")

			if said("a", "put spare " + spare[:-1] + ("A" if spare[-1] != "A" else "B")).startswith("ok"):
				raise failed("e: a spare read wrong was taken")
			r = subprocess.run([fuzznet, "spare-use", "--node-socket", socks["a"]], capture_output=True, text=True, timeout=60,
			                   input=" ".join(spare[i:i + 4] for i in range(0, len(spare), 4)).lower() + "\n")
			if r.returncode:
				raise failed("e: the spare was not taken: %r" % (r.stdout + r.stderr))
			cli("a", "host-gone", "--host", key["b"])
			for who in "ad":
				until("e: %s does not have A alone, with the spare" % who, lambda: charge(who) == "a")
			print("livecheck: e: with the spare beside it A is believed")
			until("e: the fight settled, A never took T out of the group: %r" % (group_hosts("a", gid),),
			      lambda: group_hosts("a", gid).get(key["t"]) == "out", 180.0)
			print("livecheck: e: the fight settled, A took T out of the group")
			# e2: IN HAND, SAID, AND PUT AWAY SOONER (fuzzypickles, 20261223T1358Z).
			got = said("a", "get spare")
			if not got.startswith("ok held "):
				raise failed("e2: the spare in hand is not said: %r" % got)
			r = subprocess.run([fuzznet, "spare-away", "--node-socket", socks["a"]], capture_output=True, text=True, timeout=60)
			if r.returncode or said("a", "get spare") != "ok none":
				raise failed("e2: fuzznet spare-away did not put it away: %r, then %r" % (r.stdout + r.stderr, said("a", "get spare")))
			print("livecheck: e2: the spare in hand was said, and put away")
			# e3: THE SPARE ONLY TAKES OUT (sec 1870), said where it is met (fuzzypickles, item 5).
			r = subprocess.run([fuzznet, "spare-use", "--node-socket", socks["d"]], capture_output=True, text=True,
			                   timeout=60, input=spare + "\n")
			if r.returncode:
				raise failed("e3: the spare was not taken at D: %r" % (r.stdout + r.stderr))
			r = subprocess.run([fuzznet, "estate-root-add", "--key", key["d"], "--node-socket", socks["d"]],
			                   capture_output=True, text=True, timeout=60)
			if r.returncode != 1 or "puts none in charge" not in r.stdout + r.stderr:
				raise failed("e3: D putting itself in charge with the spare answered %d: %r" % (r.returncode, r.stdout + r.stderr))
			print("livecheck: e3: with the spare in hand, putting a device in charge is refused and said not to be its")
			print("livecheck: a device in charge stolen: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
