#!/usr/bin/env python3
"""A host reached only over a stream, as over ssh: `make livecheck`, sec 1891.

    a  A and B, one estate; B says it is at a port where nothing answers; a setting A writes for
       B is at B in seconds (sec 1913)
    b  a bridge listens at A's side and carries A's frames over a command's stdin and stdout
       to a bridge beside B -- here the second bridge itself, where a person would put
       `ssh -J jump hostb fuzznet-bridge ...`; A told by its own net/via/ that B is there
       asks B there, and is answered over it; told a wrong way and the right one again, it
       takes it up within seconds (sec 1906), and B its own word of where A is
    c  the bridge gone, A's calls to B are not answered: they went that way and no other
    d  sec 1893: A told by its own net/ssh/ to reach B over ssh runs the bridge itself, ssh
       here a script that runs the far command as it is, and reaches B by it
    d2 sec 1919: that link gone, another is made in seconds, not at the next round
    e  that setting removed, A ends the bridge

BOUNDED FROM INSIDE: one deadline; each daemon and the bridge gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 460.0
WHO = ("a", "b")


def main(argv):
	if len(argv) != 3:
		print("usage: live_via.py PATH_TO_FUZZNETD PATH_TO_FUZZNET_BRIDGE", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	bridge = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(44000, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	nowhere, listen = str(base + 2), str(base + 3)
	carrier = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			# ASKED AGAIN where the node is a while in a round that asks one nobody answers, as
			# this test makes it on purpose.
			for _ in range(5):
				try:
					return ask(socks[who], line).strip()
				except TimeoutError:
					pass
			return ask(socks[who], line).strip()

		def until(what, test, within=60.0):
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

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "via-" + who
				os.mkdir(dirs[who])
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			said("a", "set setting host net/address 127.0.0.1 " + port["a"])
			code = said("a", "add invite delegable").split()[1]
			said("b", "add join " + code)
			until("B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
			b = said("b", "get identity").split()[1]
			until("B never said where it is", lambda: said("b", "set setting host net/address 127.0.0.1 " + nowhere) == "ok")
			until("A never learned where B says it is",
			      lambda: said("a", "get setting host=" + b + " net/address").endswith(nowhere), 90.0)

			def reaches():
				return said("a", "rrpc status at " + b).startswith("error no procedure")

			print("livecheck: a: B says it is where nothing answers")

			# A SETTING FOR ANOTHER HOST goes at once, sec 1913, not at the next timed round:
			# remote/admin turned on from A was off at B for up to a minute.
			began = time.monotonic()
			if said("a", "set setting host=%s remote/admin on" % b) != "ok":
				raise failed("a: A would not turn on B's remote/admin")
			until("a: B's remote/admin, turned on from A, was not on at B within 15 s",
			      lambda: said("b", "get setting host remote/admin").endswith(" on"), 15.0)
			print("livecheck: a: a setting A wrote for B was at B in %.1f s" % (time.monotonic() - began))

			def over_bridge():
				for row in said("a", "list leg").split(" "):
					f = row.split(",")
					if f[0] == "127.0.0.1:" + listen and len(f) > 6 and int(f[6]) > 0:
						return True
				return False

			carrier = subprocess.Popen([bridge, "--unit=1200", "--listen=127.0.0.1:" + listen, "--",
			                            bridge, "--unit=1200", "--udp=127.0.0.1:" + port["b"]],
			                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=live_trim.goes_with_us)
			if said("a", "set setting host net/via/%s 127.0.0.1 %s" % (b[:32], listen)) != "ok":
				raise failed("b: A would not be told where B is reached")
			until("b: A does not reach B over the bridge: %r" % (said("a", "list leg")[:600],), lambda: reaches() and over_bridge(), 90.0)
			print("livecheck: b: A, told by net/via/, reaches B over a stream")

			# THERE AND THEN, sec 1906: told wrong, B is not reached; told right, it is, well
			# before a timed round could have read it.
			said("a", "set setting host net/via/%s 127.0.0.1 %s" % (b[:32], nowhere))
			until("b: A told a way where nothing answers still reaches B", lambda: not reaches(), 30.0)
			time.sleep(8.0)
			at = time.monotonic()
			said("a", "set setting host net/via/%s 127.0.0.1 %s" % (b[:32], listen))
			until("b: the way said right again was not taken up at once", reaches, 6.0)
			print("livecheck: b: a way said anew is gone by at once, in %.1f s" % (time.monotonic() - at))

			# AND ROUND BY ROUND, for the host one joined by, which keeps its place in them.
			a_key = said("a", "get identity").split()[1]
			said("b", "set setting host net/via/%s 127.0.0.1 %s" % (a_key[:32], nowhere))
			until("b: the host B joined by is reached whatever B's own net/via/ says",
			      lambda: not said("b", "rrpc status at " + a_key).startswith("error no procedure"), 30.0)
			said("b", "remove setting host net/via/" + a_key[:32])
			until("b: that setting removed, the host B joined by is not reached as before",
			      lambda: said("b", "rrpc status at " + a_key).startswith("error no procedure"), 90.0)
			print("livecheck: b: the host one joined by is asked where a person says, and back")

			os.killpg(carrier.pid, signal.SIGTERM)
			carrier.wait(timeout=10)
			until("c: with the bridge gone A still reaches B", lambda: not reaches(), 90.0)
			if said("a", "remove setting host net/via/" + b[:32]) != "ok":
				raise failed("c: the setting would not be removed")
			print("livecheck: c: the bridge gone, B is not reached: it was the way")

			# d: THE NODE RUNS IT. ssh a script that runs what it is asked to run, here.
			# IN /tmp, not TMPDIR, which may be /dev/shm and let nothing run.
			fake = os.path.join(sock_dir, "bin")
			os.mkdir(fake)
			with open(os.path.join(fake, "ssh"), "w") as f:
				f.write("#!/bin/sh\nwhile [ $# -gt 0 ] && [ \"$1\" != fuzznet-bridge ]; do shift; done\n"
				        "shift\nexec %s \"$@\"\n" % bridge)
			os.chmod(os.path.join(fake, "ssh"), 0o755)
			started.pop("a").stop()
			os.environ["PATH"] = fake + ":" + os.environ["PATH"]
			os.environ["FZN_MACHINE_ID"] = "via-a"
			started["a"] = daemon(run, "a-ssh", dirs["a"], socks["a"], extra=["--udp-port=" + port["a"]])
			said("b", "set setting host net/address 127.0.0.1 " + port["b"])
			until(lambda: "d: A never learned where B is:\n" + "\n".join(x[-220:] for x in started["a"].log().splitlines()
			                                                          if "sibling" in x or "round" in x or "hello" in x)[-2500:],
			      lambda: said("a", "get setting host=" + b + " net/address").endswith(port["b"]), 90.0)
			if said("a", "set setting host net/ssh/%s - hostb" % b[:32]) != "ok":
				raise failed("d: A would not be told to reach B over ssh")
			until("d: A never ran the bridge itself", lambda: "over ssh to hostb" in started["a"].log(), 90.0)
			local = started["a"].log().split("listening on 127.0.0.1:")[1].split(",")[0]

			def over_ssh():
				for row in said("a", "list leg").split(" "):
					f = row.split(",")
					# AND SAID TO BE THE BRIDGE, sec 1910: 127.0.0.1 alone says nothing of the way.
					if f[0] == "127.0.0.1:" + local and len(f) > 18 and int(f[6]) > 0 and f[18] == "ssh:hostb":
						return True
				return False

			until("d: A does not reach B by the bridge it runs", lambda: reaches() and over_ssh(), 90.0)
			print("livecheck: d: A, told by net/ssh/, runs the bridge and reaches B by it")
			# d2: A LINK THAT WORKED AND WENT, a lid shut or a network changed, is made again in
			# seconds (sec 1919) and not at A's next round, which may be a minute away.
			was = re.findall(r"over ssh to hostb, by a bridge .* pid (\d+)", started["a"].log())[-1]
			time.sleep(12.0)
			os.kill(int(was), signal.SIGTERM)
			began = time.monotonic()
			until("d2: the link gone, A did not make another in 25 s",
			      lambda: re.findall(r"over ssh to hostb, by a bridge .* pid (\d+)", started["a"].log())[-1] != was, 25.0)
			until("d2: the link made again, A does not reach B", reaches, 30.0)
			print("livecheck: d2: the ssh link gone, it is made again in %.1f s" % (time.monotonic() - began))
			said("a", "remove setting host net/ssh/" + b[:32])
			until("e: the bridge outlived its setting", lambda: "its setting is gone" in started["a"].log(), 90.0)
			print("livecheck: e: the setting gone, so is the bridge")
			print("livecheck: a host reached over a stream: passed")
			return 0
		finally:
			# KEPT FOR WHOEVER LOOKS, where asked: the stores and the logs.
			if os.environ.get("FZN_LIVE_KEEP"):
				shutil.copytree(scratch, os.environ["FZN_LIVE_KEEP"], dirs_exist_ok=True, ignore_dangling_symlinks=True)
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
