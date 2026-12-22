#!/usr/bin/env python3
"""One of this user's machines configured from another: `make livecheck`, sec
1834. Two daemons on loopback, R the estate's root and A a member.

    a  R asks a line of A: refused, in A's words, while A's remote/admin is off
    b  R sets remote/admin on for A, and A runs R's lines: the daemon's own
       verbs as well as the admin's, a setting written on A read back there, a
       listing longer than one answer paged
    c  the command line, `--at` by A's name and by its key; a name nobody has
       is refused
    d  A, a member and no admin, asks a line of R, which has it on too: refused
    e  a call in a call is refused; A's log names who ran what, without its
       arguments
    f  A stopped: R says it did not answer

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_at.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(47200, 2, 300, 2)
	port = {"r": str(base), "a": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		os.environ["FZN_TUNE_PULL_EVERY"] = "4"

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
				except OSError:
					got = None
				if got:
					return got
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.3)

		def cli(*args):
			r = subprocess.run([fuzznet, args[0], "--node-socket", socks["r"]] + list(args[1:]),
			                   capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		try:
			for who in "ra":
				os.mkdir(dirs[who])
				os.environ["FZN_MACHINE_ID"] = "at-" + who
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
				expect(socks[who], who, "set setting host host/name at_" + who, "ok")
			key = {k: said(k, "get identity").split()[1] for k in "ra"}
			card = said("r", "add peer %s delegable" % said("a", "get prekey").split()[1]).split()
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[-1] + "\n")
			if card[0] != "ok" or not said("a", "add join " + path).startswith("ok"):
				raise failed("A did not join by R's card")

			def at(who, other, line):
				return said(who, "rrpc line at %s %s" % (key[other], line))

			# EACH MACHINE SAYS FOR ITSELF, as remote/admin is what this asks: not the estate's start
			# of everything allowed to its own hosts (sec 1935).
			expect(socks["r"], "r", "set rule default none", "ok none")
			until("A never heard each machine says", lambda: said("a", "get rule default") == "ok none", 90.0)

			until("R does not reach A", lambda: at("r", "a", "get identity").startswith("ok denied"))
			print("livecheck: a: A refuses R's line while remote/admin is off")

			expect(socks["r"], "r", "set setting host=%s remote/admin on" % key["a"], "ok")
			got = until("b: A, let, never ran R's line", lambda: (lambda g: g if "ok ok" in g else None)(
				at("r", "a", "get identity")))
			if key["a"] not in got:
				raise failed("b: A's identity answered %r" % got)
			got = at("r", "a", "set setting host host/idle-off 600")
			if got.lower() != "ok ok%0a":
				raise failed("b: A, told a setting by R, answered %r" % got)
			if said("a", "get setting host host/idle-off") != "ok host 600":
				raise failed("b: what R set on A reads %r there" % said("a", "get setting host host/idle-off"))
			if not at("r", "a", "get hostup self").startswith("ok ok"):
				raise failed("b: the daemon's own verb was not answered: %r" % at("r", "a", "get hostup self"))
			long = at("r", "a", "list schema")
			if not long.startswith("ok ok"):
				raise failed("b: a long listing answered %r" % long[:200])
			print("livecheck: b: let, A runs R's lines, a setting and a long listing among them")

			for tag, name in (("byname", "at_a"), ("bykey", key["a"])):
				rc, got = cli("hostup-hold", "--at", name, "--host", "self", "--name", tag, "--seconds", "60")
				if rc or tag not in said("a", "list hostup"):
					raise failed("c: hostup-hold --at %s gave %d: %r; A holds %r" % (name, rc, got, said("a", "list hostup")))
			rc, got = cli("host-list", "--at", "at_a")
			if rc or "at_r" not in got:
				raise failed("c: host-list --at at_a gave %d: %r" % (rc, got))
			rc, got = cli("host-list", "--at", "nobody")
			if rc != 1 or "no machine of yours" not in got:
				raise failed("c: a name nobody has gave %d: %r" % (rc, got))
			print("livecheck: c: the command line asks A by its name and by its key")

			expect(socks["r"], "r", "set setting host remote/admin on", "ok")
			got = at("a", "r", "set setting host host/idle-off 700")
			if not got.startswith("ok denied") or "700" in said("r", "get setting host host/idle-off"):
				raise failed("d: A, no admin, was answered %r by R" % got)
			print("livecheck: d: a member that is no admin changes nothing of R's")

			got = at("r", "a", "rrpc line at %s get identity" % key["r"])
			if not got.startswith("ok malformed"):
				raise failed("e: a call inside a call answered %r" % got)
			log = started["a"].log()
			if "%s ran set setting" % key["r"][:8] not in log or "idle-off 600" in log.split("remote-admin", 1)[-1]:
				raise failed("e: A's log does not say who ran what, or says too much")
			print("livecheck: e: no call inside a call, and A's log says who ran which verb")

			started["a"].stop()
			rc, got = cli("host-list", "--at", key["a"])
			if not rc or "did not answer" not in got or "node at" in got:
				raise failed("f: A stopped, host-list --at it gave %d: %r" % (rc, got))
			print("livecheck: f: A stopped is said to be")
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: one machine configured from another: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
