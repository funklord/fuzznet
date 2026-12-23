#!/usr/bin/env python3
"""The face to the program that carries most of the node: `make livecheck`, sec 1886.

One store. L is a program built with fewer of the node's parts (FZN_TUNE_CARRIES_LESS on
the faults build), F one with all of them.

    a  L, started first, is the face
    b  F started after it waits, and within seconds L hands it the face and follows it:
       the store's face is F's, and a setting written through L is F's
    c  L started again follows at once, and never takes the face back while F runs
    d  F stopped, L takes the face
    e  as on the ml350 (fuzzypickles, 20261218T1122Z), both programs with an extension and on
       the one socket a person's programs use: F is handed the face, listens there and stays,
       L waits to follow it there, and what is asked there is answered
    f  L told a UDP port and F none: F, handed the face, serves where L did (sec 1909); both
       stopped, L started anew with no port serves none; and the face alone holds a socket
       on the network, the follower none (the holder, 2026-12-23: only one of a machine's
       host programs talks to the network)

BOUNDED FROM INSIDE: one deadline; each daemon in its own process group, stopped by
SIGTERM then SIGKILL, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

DEADLINE_S = 300.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_face_carries.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FAULTS_EXT_DAEMON", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	program = {"l": fuzznetd, "f": fuzznetd}
	deadline = time.monotonic() + DEADLINE_S
	procs = {}
	extra = {"l": [], "f": []}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzc.", dir="/tmp") as sock_dir:
		store = os.path.join(scratch, "store")
		os.mkdir(store)
		socks = {k: os.path.join(sock_dir, k) for k in ("l", "f")}

		def start(who):
			env = dict(os.environ)
			if who == "l":
				env["FZN_TUNE_CARRIES_LESS"] = "3"
			log = open(os.path.join(scratch, who + ".err"), "a")
			procs[who] = subprocess.Popen([program[who], "--socket=" + socks[who], "--fuzznet-dir=" + store,
			                               "--log-dir=" + os.path.join(scratch, "log-" + who),
			                               "--fuzznet-service=1", "--fuzznet-product=1"] + extra[who],
			                              stdout=log, stderr=subprocess.STDOUT, start_new_session=True, env=env, preexec_fn=live_trim.goes_with_us)

		def stop(who):
			p = procs.pop(who)
			if p.poll() is None:
				os.killpg(p.pid, signal.SIGTERM)
				try:
					p.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(p.pid, signal.SIGKILL)
					p.wait(timeout=10)

		def udp_sockets(who, tables=("/proc/net/udp", "/proc/net/udp6")):
			"""The sockets the program holds in `tables`, by its own descriptors against the kernel's."""
			inodes = set()
			fd_dir = "/proc/%d/fd" % procs[who].pid
			for fd in os.listdir(fd_dir):
				try:
					target = os.readlink(os.path.join(fd_dir, fd))
				except OSError:
					continue
				if target.startswith("socket:["):
					inodes.add(target[8:-1])
			held = 0
			for table in tables:
				try:
					with open(table) as f:
						for line in f.readlines()[1:]:
							fields = line.split()
							if len(fields) > 9 and fields[9] in inodes:
								held += 1
				except OSError:
					pass
			return held

		def face():
			try:
				with open(os.path.join(store, "face")) as f:
					return f.read().strip()
			except OSError:
				return None

		def until(what, test, within=60.0):
			end = min(time.monotonic() + within, deadline)
			while time.monotonic() < end:
				try:
					if test():
						return
				except OSError:
					pass
				time.sleep(0.25)
			raise failed(what)

		def said(who):
			with open(os.path.join(scratch, who + ".err")) as f:
				return f.read()

		try:
			start("l")
			until("a: L never became the face", lambda: face() == socks["l"], 30.0)
			print("livecheck: a: L, carrying less, is the face while it is alone")

			start("f")
			until(lambda: "b: F is not the face: %r; L said %r" % (face(), said("l")[-600:]), lambda: face() == socks["f"], 40.0)
			if "handing it the face" not in said("l"):
				raise failed("b: L did not say why it handed the face over")
			until("b: L does not answer for F", lambda: ask(socks["l"], "set setting host x/through-l 1").strip() == "ok", 30.0)
			if not ask(socks["f"], "get setting host x/through-l").strip().endswith(" 1"):
				raise failed("b: what was written through L is not F's")
			print("livecheck: b: F, carrying more, was handed the face, and L follows it")

			stop("l")
			start("l")
			until("c: L, started again, never served", lambda: ask(socks["l"], "status").startswith("ok"), 30.0)
			time.sleep(8.0)
			if face() != socks["f"] or "waits to be its face; following it" not in said("l"):
				raise failed("c: L started again took the face from F: %r" % face())
			print("livecheck: c: L started again follows at once, and takes nothing from F")

			stop("f")
			until("d: L never took the face back", lambda: face() == socks["l"], 40.0)
			print("livecheck: d: F gone, L is the face again")

			# e: ONE SOCKET for both, as each program finds the default; programs with an
			# extension, as fzpd and dirigentd are, since fuzznetd alone does not follow there.
			stop("l")
			socks["f"] = socks["l"]
			program["l"] = program["f"] = os.path.abspath(argv[2])
			start("l")
			until("e: L never served alone", lambda: ask(socks["l"], "status").startswith("ok"), 30.0)
			was = said("l").count("handing it the face")
			start("f")
			until("e: L never handed F the face on one socket: F said %r" % said("f")[-700:], lambda: said("l").count("handing it the face") > was, 40.0)
			time.sleep(8.0)
			if procs["f"].poll() is not None:
				raise failed("e: F, handed the face, ended: %r" % said("f")[-500:])
			until("e: the one socket does not answer", lambda: ask(socks["l"], "set setting host x/one-socket 1").strip() == "ok", 30.0)
			if "could not listen" in said("f") or "following it there" not in said("l"):
				raise failed("e: F could not listen: %r" % said("f")[-500:])
			print("livecheck: e: on the one socket, F takes the face and serves there")

			# f: THE PORT, sec 1909: L told one, F none; F handed the face serves where L did.
			stop("f")
			stop("l")
			socks["f"] = os.path.join(sock_dir, "f2")
			udp = str(49700 + os.getpid() % 200)
			extra["l"] = ["--udp-port=" + udp]
			start("l")
			until("f: L told a port never served", lambda: face() == socks["l"], 30.0)
			start("f")
			until(lambda: "f: F was never handed the face: %r" % said("f")[-500:], lambda: face() == socks["f"], 40.0)
			until(lambda: "f: F, told no port, does not serve where L did: %r" % said("f")[-700:],
			      lambda: "serving on udp port %s, where this node last served" % udp in said("f"), 20.0)
			# ONLY THE FACE ON THE NETWORK: L, following now, holds no UDP socket; F does.
			until(lambda: "f: L, following, still holds %d UDP socket(s)" % udp_sockets("l"),
			      lambda: udp_sockets("l") == 0, 20.0)
			if not udp_sockets("f"):
				raise failed("f: F, the face, holds no UDP socket")
			if udp_sockets("l", ("/proc/net/tcp", "/proc/net/tcp6")):
				raise failed("f: L, following, holds a TCP socket")
			print("livecheck: f: F, told no port, serves where L, told one, did; L, following, holds no socket on the network")

			# AND NOT AFRESH: stopped, a program told no port and started anew serves none, as
			# netcfgd starts its node to shut the port (its 20261221T0000Z).
			stop("f")
			stop("l")
			extra["l"] = []
			had = said("l").count("where this node last served")
			start("l")
			until("f: L, started anew, never served", lambda: face() == socks["l"], 30.0)
			time.sleep(6.0)
			if said("l").count("where this node last served") != had:
				raise failed("f: started afresh with no port, L served where the node last did")
			print("livecheck: f: started afresh with no port, it serves none")
			print("livecheck: the face goes to the program that carries most: passed")
			return 0
		finally:
			for who in list(procs):
				stop(who)


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
