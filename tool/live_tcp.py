#!/usr/bin/env python3
"""Hosts of one estate that reach each other over TCP where UDP gets nowhere: `make livecheck`,
sec 1898.

    a  A and B, one estate, each with a `net/tcp`; both started again on UDP ports nobody was
       told of, their addresses still saying the old ones, which is what a network that lets
       no UDP out looks like from here: neither hears the other
    b  each reaches the other over TCP by itself, and a setting written at either arrives
    c  an invite for this machine's own programs (`add invite here`), asked with over TCP,
       through fuzznet-bridge and a command that is a byte stream to the port as `ssh -W` is,
       is refused; one for any device is taken that way
    d  B told to give its port up does, and A killed outright leaves nothing listening

BOUNDED FROM INSIDE: one deadline; each daemon and the bridge gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import base64
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

# A BYTE STREAM TO A TCP PORT on stdin and stdout, as `ssh -W 127.0.0.1:PORT HOST` is one.
STREAM = """
import os, select, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
while True:
	for r in select.select([0, s], [], [])[0]:
		b = os.read(0, 65536) if r == 0 else s.recv(65536)
		if not b:
			sys.exit(0)
		s.sendall(b) if r == 0 else os.write(1, b)
"""


def elsewhere(code, port):
	"""The invite `code` with its port another: where the bridge listens."""
	body = code[5:]
	raw = bytearray(base64.b32decode(body + "=" * (-len(body) % 8)))
	raw[80:82] = port.to_bytes(2, "big")
	return "FZI1:" + base64.b32encode(bytes(raw)).decode().rstrip("=")


def listening(port):
	try:
		socket.create_connection(("127.0.0.1", port), timeout=2).close()
		return True
	except OSError:
		return False


def main(argv):
	if len(argv) != 3:
		print("usage: live_tcp.py PATH_TO_FUZZNETD PATH_TO_FUZZNET_BRIDGE", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	bridge = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(46000, 8, 100, 8)
	told = {"a": base, "b": base + 1}
	real = {"a": base + 2, "b": base + 3, "c": base + 4}
	tcp = {"a": base + 5, "b": base + 6}
	via = base + 7
	carrier = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in "abc"}
		socks = {k: os.path.join(sock_dir, k) for k in "abc"}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.5)

		def start(who, port):
			os.environ["FZN_MACHINE_ID"] = "tcp-" + who
			started[who] = daemon(run, "%s-%d" % (who, port), dirs[who], socks[who], extra=["--udp-port=%d" % port])

		try:
			for who in "abc":
				os.mkdir(dirs[who])
			os.environ["FZN_MACHINE_ID"] = "tcp-a"
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			start("a", told["a"])
			start("b", told["b"])
			said("a", "set setting host net/address 127.0.0.1 %d" % told["a"])
			said("b", "add join " + said("a", "add invite delegable").split()[1])
			until("a: B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
			key = {w: said(w, "get identity").split()[1] for w in "ab"}
			until("a: B never said where it is", lambda: said("b", "set setting host net/address 127.0.0.1 %d" % told["b"]) == "ok")
			for who in "ab":
				if said(who, "set setting host net/tcp %d" % tcp[who]) != "ok":
					raise failed("a: %s would not take a TCP port" % who)
			for who, other in (("a", "b"), ("b", "a")):
				until("a: %s never learned %s's TCP port" % (who, other),
				      lambda: said(who, "get setting host=%s net/tcp" % key[other]).endswith(str(tcp[other])))
				until("a: %s does not listen on its TCP port" % who, lambda: listening(tcp[who]), 20.0)
			for who in "ab":
				started.pop(who).stop()
				# WITHIN A MOMENT, as the kernel lets a killed program's go: once in a few at load.
				until("a: %s stopped, and its TCP port is still listened on" % who, lambda: not listening(tcp[who]), 10.0)
			print("livecheck: a: two hosts with a TCP port each, stopped")

			start("a", real["a"])
			start("b", real["b"])
			for who, other in (("a", "b"), ("b", "a")):
				until(lambda: "b: %s never reached %s over TCP: %s" % (who, other, started[who].log()[-1500:]),
				      lambda: "%s is reached over TCP at 127.0.0.1 %d" % (key[other][:8], tcp[other]) in started[who].log(), 150.0)
			until("b: A's call to B is not answered", lambda: said("a", "rrpc status at " + key["b"]).startswith("error no procedure"), 60.0)
			for who, other, name in (("a", "b", "first"), ("b", "a", "second")):
				if not said(who, "set setting host host/name " + name).startswith("ok"):
					raise failed("b: %s would not be named" % who)
				until("b: what %s wrote never came to %s" % (who, other),
				      lambda: said(other, "get setting host=%s host/name" % key[who]).endswith(name), 90.0)
			# WHERE THIS HOST IS SEEN, asked over the port: nowhere it might be found.
			if not said("a", "fetch address").startswith("ok"):
				raise failed("b: A would not ask where it is seen")
			time.sleep(6.0)
			if "127.90." in said("a", "get address"):
				raise failed("b: A was told it is seen at a connection's own address: %r" % said("a", "get address"))
			# THE WAY NAMED, sec 1910: `list leg` said the TCP way was at 127.0.0.1, and no more.
			ways = [r.split(",")[18] for r in said("a", "list leg").split(" ")[3:] if len(r.split(",")) > 18]
			if "tcp:127.0.0.1:%d" % tcp["b"] not in ways:
				raise failed("b: A's legs do not name the TCP way to B: %r" % ways)
			print("livecheck: b: neither heard over UDP, each reached the other over TCP, and what each wrote arrived")

			# c: WHO A FRAME OFF THE PORT IS FROM: never this machine.
			script = os.path.join(scratch, "stream.py")
			with open(script, "w") as f:
				f.write(STREAM)
			carrier = subprocess.Popen([bridge, "--unit=1200", "--listen=127.0.0.1:%d" % via, "--", sys.executable, script, str(tcp["a"])],
			                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=live_trim.goes_with_us)
			start("c", real["c"])
			here = said("a", "add invite here").split()[1]
			if said("c", "add join " + elsewhere(here, via)) != "ok asking":
				raise failed("c: C would not ask")
			time.sleep(8.0)
			if said("c", "get identity").split()[2] == said("a", "get identity").split()[2] or said("a", "get invite") != "ok 1":
				raise failed("c: an invite for this machine's own programs let in one that came over TCP")
			said("a", "remove invite")
			any_one = said("a", "add invite delegable open").split()[1]
			if said("c", "add join " + elsewhere(any_one, via)) != "ok asking in place of another code":
				raise failed("c: C would not ask again")
			until("c: an invite for any device was not taken over TCP",
			      lambda: said("c", "get identity").split()[2] == said("a", "get identity").split()[2])
			print("livecheck: c: over TCP an invite for this machine is refused, and one for any device taken")

			# d: GIVEN UP, and gone with the node.
			if said("b", "remove setting host net/tcp") != "ok":
				raise failed("d: the port's setting would not be removed")
			until("d: B told to give its port up listens on", lambda: not listening(tcp["b"]), 20.0)
			until("d: A does not listen", lambda: listening(tcp["a"]), 20.0)
			os.kill(started["a"].proc.pid, signal.SIGKILL)
			until("d: A was killed, and its TCP port is still listened on", lambda: not listening(tcp["a"]), 15.0)
			print("livecheck: d: the port given up with its setting, and with the node")
			print("livecheck: reached over TCP where UDP gets nowhere: passed")
			return 0
		finally:
			if carrier and carrier.poll() is None:
				os.killpg(carrier.pid, signal.SIGTERM)
				try:
					carrier.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(carrier.pid, signal.SIGKILL)
					carrier.wait(timeout=10)
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
