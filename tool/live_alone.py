#!/usr/bin/env python3
"""The only device in charge lost, and the way out: `make livecheck`, sec 1969.

fuzzypickles' walk of the day something goes wrong, item 4: a pair joined by a
code and left at that has one device in charge, and losing it left the other
saying things that could not be done. Three daemons on loopback, rounds cut
short (the faults build): A the estate's first device, B joined by A's code,
and C, a device nobody has used, where A's backup is restored.

    a  A and B joined by a code: A alone is in charge, and `host-list` says so
       at both -- at A with B's key to put in charge, at B with its own
    b  A writes its backup and is lost. At B, `host-lost` says nobody in charge
       is left and names the way; `host-gone` is refused and names it too
    c  the way: A's backup restored at C, and C puts B in charge; B, where A
       is marked lost, takes none of it until A is said found there, and then
       acts in charge
    d  at B, A marked lost again, and `host-gone` takes it out for all your
       devices

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, every
daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_alone.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(51200, 3, 200, 3)
	port = {k: str(base + i) for i, k in enumerate("abc")}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		os.environ["FZN_TUNE_PULL_EVERY"] = "4"

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "alone-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def said(who, line):
			return ask(socks[who], line).strip()

		def cli(who, *args):
			r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]),
			                   capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
				except OSError:
					got = None
				if got:
					return got
				if time.monotonic() > end:
					raise failed("%s; roots %r" % (what, {k: said(k, "list root")[:300] for k in started}))
				time.sleep(0.3)

		def roots(who):
			return {w.split(",")[0] for w in said(who, "list root").split()[3:]}

		def acts(who):
			return ",acting" in said(who, "list root")

		try:
			for who in "ab":
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			code = said("a", "add invite delegable").split()
			if code[:1] != ["ok"] or not said("b", "add join " + code[1]).startswith("ok"):
				raise failed("a: B did not join by A's code: %r" % code)
			estate = said("a", "get identity").split()[2]
			until("a: B never joined", lambda: said("b", "get identity").split()[2] == estate, 30.0)
			key = {k: said(k, "get identity").split()[1] for k in "ab"}
			until("a: A and B hold no address of each other",
			      lambda: key["b"] in said("a", "list sibling") and key["a"] in said("b", "list sibling"))
			until("a: B does not have A alone in charge", lambda: roots("b") == {key["a"]} and not acts("b"))
			if roots("a") != {key["a"]} or not acts("a"):
				raise failed("a: A has %r in charge" % said("a", "list root"))
			rc, out = cli("a", "host-list")
			if rc or "only this device is in charge" not in out or "estate-root-add --key " + key["b"] not in out:
				raise failed("a: host-list at A said %r" % out)
			rc, out = cli("b", "host-list")
			if rc or "only %s is in charge" % key["a"][:16] not in out \
			   or "estate-root-add --key " + key["b"] not in out:
				raise failed("a: host-list at B said %r" % out)
			print("livecheck: a: one in charge of a pair joined by a code, said at both with whom to put in charge")

			backup = os.path.join(scratch, "a.fzb")
			if not said("a", "put backup-file %s correct%%20horse" % backup).startswith("ok "):
				raise failed("b: A made no backup")
			started.pop("a").stop()
			rc, out = cli("b", "host-lost", "--host", key["a"])
			if rc or "no device in charge stands" not in out or "estate-root-add --key " + key["b"] not in out \
			   or "host-found --host " + key["a"] not in out \
			   or "host-gone --host " + key["a"] not in out or "host-gone --host KEY here" in out:
				raise failed("b: host-lost at B said %r" % out)
			rc, out = cli("b", "host-gone", "--host", key["a"])
			if rc != 1 or "only device in charge" not in out or "estate-root-add --key " + key["b"] not in out:
				raise failed("b: host-gone at B answered %d: %r" % (rc, out))
			print("livecheck: b: the only one in charge lost: the way out said, and host-gone refused saying it")

			os.mkdir(dirs["c"])
			up("c")
			got = said("c", "put restore %s correct%%20horse" % backup)
			if not got.startswith("ok "):
				raise failed("c: the restore at C answered %r" % got)
			until("c: restored, C is not A", lambda: said("c", "get identity").split()[1] == key["a"], 30.0)
			# CATCHING UP first (sec 1761): a write waits for another device's word, or a minute.
			until("c: C never took its address",
			      lambda: said("c", "set setting host net/address 127.0.0.1 " + port["c"]) == "ok", 90.0)
			rc, out = until("c: C would not put B in charge",
			                lambda: (lambda r: r if r[0] == 0 else None)(cli("c", "estate-root-add", "--key", key["b"])),
			                60.0)
			# MARKED LOST, A's later acts are not taken at B: found there first, as the words say.
			time.sleep(5.0)
			if acts("b"):
				raise failed("c: B took A's word while it was marked lost there")
			rc, out = cli("b", "host-found", "--host", key["a"])
			if rc:
				raise failed("c: host-found at B answered %d: %r" % (rc, out))
			until("c: B never acted in charge", lambda: acts("b") and key["b"] in roots("b"), 120.0)
			print("livecheck: c: A's backup restored elsewhere put B in charge, and B, A found there, acts so")

			rc, out = cli("b", "host-lost", "--host", key["a"])
			if rc or "this device one of them" not in out or "host-gone --host %s here" % key["a"] not in out:
				raise failed("d: host-lost at B, in charge, said %r" % out)
			rc, out = cli("b", "host-gone", "--host", key["a"])
			if rc or "taken out for all your devices" not in out:
				raise failed("d: host-gone at B, in charge, answered %d: %r" % (rc, out))
			print("livecheck: d: B in charge took A out for all your devices")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the only one in charge lost, and the way out works as it is said")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
