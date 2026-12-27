#!/usr/bin/env python3
"""A program's procedures over a visit: `make livecheck`, sec 1840. H runs
`node/test/ext_daemon`, a program with procedures of its own, and V visits it.

    a  H's program says it takes visitors in `whovisits`: granted `x`, V calls
       it as its windows do, `rrpc whovisits at H`, and it is told who is
       asking, what their login carries and what they may; `rwx` and
       `visit/admin` say more. Called by H's own user, nobody is visiting
    b  its `echo`, granted the same and not said to take visitors, refuses one
       by fuzznet's word; so do fuzznet's own procedures, its own verbs, and a
       call to go on from H to another host
    c  a follower of H's, offering a procedure the face has none of: told the
       same of the visitor where it takes them, and refusing where it does not
    d  a program that says nothing of visitors refuses one everywhere, an
       admin of the door's included
    e  somebody let in by `visitor-let` alone: in by what it printed, with what it
       gave; its password kept the second time; out by `visitor-forbid`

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
from live_rejoin import daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0

PASSWORD = "a-long-horse-battery"


def main(argv):
	fuzznet = os.path.abspath(argv[2]) if len(argv) == 3 else None
	if len(argv) not in (2, 3):
		print("usage: live_visit_ext.py PATH_TO_EXT_DAEMON [PATH_TO_FUZZNET]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(48500, 2, 300, 2)
	port = {"h": str(base), "v": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in ("h", "v", "f")}
		started = {}

		def until(what, test, within=30.0):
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
				time.sleep(0.1)

		def up(who, tag, visitors, extra=()):
			os.environ["FZN_MACHINE_ID"] = "visit-ext-" + who
			os.environ.pop("FZN_EXT_VISITORS", None)
			if visitors:
				os.environ["FZN_EXT_VISITORS"] = visitors
			started[who] = daemon(run, tag, dirs["h" if who == "f" else who], socks[who], extra=list(extra))
			os.environ.pop("FZN_EXT_VISITORS", None)
			until("%s never answered" % who, lambda: ask(socks[who], "status").startswith("ok "))

		def h(line, want="ok"):
			got = ask(socks["h"], line).strip()
			if not got.startswith(want):
				raise failed("H answered %r to %r" % (got[:200], line[:60]))
			return got

		def v(line):
			return ask(socks["v"], line).strip()

		def enter():
			if v("add visit %s login:al %s" % (code, PASSWORD)) != "ok " + key:
				raise failed("the visit was not begun")
			until("V never came in: %r" % v("list visit"), lambda: ",in,config," in v("list visit"))

		def wants(what, line, want):
			got = v(line)
			if got != want:
				raise failed("%s: %r was answered %r, not %r" % (what, line.replace(key, "H"), got, want))

		def refused(what, line):
			got = v(line)
			if not got.startswith(("denied ", "ok denied")):
				raise failed("%s: %r was answered %r, not refused" % (what, line.replace(key, "H"), got))

		try:
			for who in "hv":
				os.mkdir(dirs[who])
				up(who, who, "1" if who == "h" else None, ["--udp-port=" + port[who]])
			key = h("get identity").split()[1]
			h("set setting host net/address 127.0.0.1 " + port["h"])
			h("set setting host visit/audience config")
			h("set login config login:al zone=lab, two")
			h("set login-password login:al " + PASSWORD)
			code = h("get visit-code").split()[1]
			enter()
			refused("a: granted nothing", "rrpc whovisits at %s x" % key)
			for name in ("whovisits", "echo", "auth", "fwho", "fshy"):
				h("set setting host visit/permit/%s login:al=x" % name)
			who = "login:al|config|zone=lab%%2c%%20two|%s"
			wants("a", "rrpc whovisits at %s x" % key, "ok " + who % "000")
			h("set setting host visit/permit/whovisits login:al=rx")
			wants("a", "rrpc whovisits at %s x" % key, "ok " + who % "010")
			h("set setting host visit/permit/whovisits login:al=rwx")
			wants("a", "rrpc whovisits at %s x" % key, "ok " + who % "011")
			if h("rrpc whovisits") != "ok nobody":
				raise failed("a: H's own user is a visitor: %r" % h("rrpc whovisits"))
			print("livecheck: a: a procedure that takes visitors is told who, with what login, and what they may")

			refused("b: echo", "rrpc echo at %s hello" % key)
			h("set setting host visit/admin login:al")
			wants("b", "rrpc whovisits at %s x" % key, "ok " + who % "111")
			refused("b: echo, an admin", "rrpc echo at %s hello" % key)
			refused("b: fuzznet's own", "rrpc auth at %s x" % key)
			refused("b: its own verb", "rrpc line at %s get greeting" % key)
			refused("b: on to a third", "rrpc line at %s rrpc whovisits at %s x" % (key, key))
			if not v("rrpc line at %s get setting host visit/audience" % key).startswith("ok ok"):
				raise failed("b: an admin's line of fuzznet's was refused")
			print("livecheck: b: a procedure, a verb and a call onward that judge no visitor refuse one, an admin too")

			for tag, visitors, name in (("f1", "1", "fwho"), ("f2", None, "fshy")):
				up("f", tag, visitors, ["--visits-as=" + name])
				want = "ok " + who % "111" if visitors else "denied %s takes no visitors here" % name
				until("c: %s through the face answered %r" % (name, v("rrpc %s at %s x" % (name, key))),
				      lambda: v("rrpc %s at %s x" % (name, key)) == want, 15.0)
				if h("rrpc %s x" % name) != "ok nobody":
					raise failed("c: H's own call of its follower's %s answered %r" % (name, h("rrpc %s x" % name)))
				started["f"].stop()
			print("livecheck: c: a follower is told the same of the face's visitor, and refuses where it takes none")

			started["h"].stop()
			up("h", "h2", None, ["--udp-port=" + port["h"]])
			if not v("rrpc whovisits at %s x" % key).startswith("error that visit is over"):
				raise failed("d: H started again still has V")
			enter()
			refused("d", "rrpc whovisits at %s x" % key)
			print("livecheck: d: a program that says nothing of visitors is never reached by one")

			# e: IN ONE ACT, sec 1847, by what the command prints and nothing else.
			if fuzznet:
				started["h"].stop()
				up("h", "h3", "1", ["--udp-port=" + port["h"]])
				# `said` among them since the program's own verb takes a visitor.
				if h("get visit-subjects") != "ok whovisits said":
					raise failed("e: what takes a visitor here is %r" % h("get visit-subjects"))
				h("remove setting host visit/audience")

				def cli(who, *args, pipe=""):
					r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]), input=pipe,
					                   capture_output=True, text=True, timeout=60)
					return r.returncode, r.stdout, r.stderr

				rc, out, err = cli("h", "visitor-let", "--name", "eve", "--value", "change")
				got = dict(l.split("\t", 1) for l in out.splitlines() if "\t" in l)
				if rc or sorted(got) != ["code", "name", "password"] or got["name"] != "eve" or "the door is open" not in err:
					raise failed("e: visitor-let gave %d %r %r" % (rc, out, err))

				def eve():
					end = time.monotonic() + 40.0
					while True:
						r = cli("v", "visit", "--code", got["code"], "--name", got["name"], pipe=got["password"] + "\n")
						if r[0] != 3 or "try again" not in r[2] or time.monotonic() > end:
							return r
						time.sleep(1.0)

				if eve()[0] != 0:
					raise failed("e: eve was not let in by what she was given: %r" % (eve(),))
				wants("e", "rrpc whovisits at %s x" % key, "ok login:eve|config||011")
				again = cli("h", "visitor-let", "--name", "eve")
				if again[0] or "password\t" in again[1]:
					raise failed("e: let in again, eve's password was changed: %r" % (again,))
				wants("e: less", "rrpc whovisits at %s x" % key, "ok login:eve|config||010")
				# A FOLLOWER'S SUBJECT, which the node does not list, is lessened too, and
				# a door shut meanwhile keeps no login.
				h("set setting host visit/permit/fwho login:eve=rwx any=x")
				if cli("h", "visitor-let", "--name", "eve")[0] or "login:eve=rx" not in h("get setting host visit/permit/fwho").replace("%20", " ").replace("%3d", "="):
					raise failed("e: told to look, eve may change a follower's: %r" % h("get setting host visit/permit/fwho"))
				h("remove setting host visit/audience")
				if cli("h", "visitor-forbid", "--name", "eve")[0] or "login:eve" in h("list login config") \
				   or "login:eve" in h("get setting host visit/permit/fwho"):
					raise failed("e: forbidden with the door shut, eve keeps a login or a grant")
				h("set setting host visit/audience config")
				if cli("h", "visitor-forbid", "--name", "eve")[0]:
					raise failed("e: eve could not be forbidden")
				until("e: eve is in still", lambda: not v("rrpc whovisits at %s x" % key).startswith("ok login:eve"), 10.0)
				if eve()[0] != 2 or "login:eve" in h("get setting host visit/permit/whovisits"):
					raise failed("e: eve, forbidden, gets in or keeps a grant")
				print("livecheck: e: let in by one command and what it prints, and out by another")
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a program's procedures over a visit: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
