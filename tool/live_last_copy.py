#!/usr/bin/env python3
"""No copy goes by itself for one that may be gone: `make livecheck`, sec 2216.

Two hosts of one user over loopback, A holding a picture as a large PNG and
B the same as a small JPEG, which the PNG trumps. A is stopped, and is not
heard for longer than a holder may be silent (FZN_TUNE_HOLDER_HEARD_MS):

    a  the user says to keep the PNG only: B goes on holding the JPEG, the
       one picture there is to be had
    b  A back, B lets go of it, and A still has the PNG

A copy made by playing is live_keep.py's e1. Needs the faults build and
ffmpeg, without which it says SKIP.

BOUNDED FROM INSIDE as live_keep.py is, whose daemon handling this reuses.
Exit 0 on a pass or a skip, 1 on a failure.
"""

import os
import signal
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_duplicates import ffmpeg  # noqa: E402
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
SILENT_S = 15
os.environ["FZN_TUNE_HOLDER_HEARD_MS"] = str(SILENT_S * 1000)
PREKEY_HOST = slice(4, 68)


def main(argv):
	if len(argv) != 2:
		print("usage: live_last_copy.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(41000, 2, 400, 2)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		args = {"a": ["--udp-port=" + port["a"]],
		        "b": ["--udp-port=" + port["b"], "--root-at", "127.0.0.1", port["a"]]}
		started = {}
		turns = [0]

		def turn(who):
			if who in started:
				started.pop(who).stop()
			turns[0] += 1
			started[who] = daemon(run, "%s%d" % (who, turns[0]), dirs[who], socks[who], extra=args[who])
			started[who].wait_for(ROUND_DONE_RE, "%s's round" % who.upper())

		def until(check, what, within=60.0):
			end = time.monotonic() + within
			while not check():
				if time.monotonic() > min(end, live_trim.DEADLINE):
					raise failed("%s: not in %d s" % (what, within))
				time.sleep(0.5)

		def whole(who, root):
			return ask(socks[who], "get file %s check" % root).strip() == "ok intact"

		def printed(who, root):
			return ",printed," in ask(socks[who], "list catalog " + root)

		png, jpg = os.path.join(scratch, "a.png"), os.path.join(scratch, "a.jpg")
		try:
			if not (ffmpeg("-f", "lavfi", "-i", "mandelbrot=s=640x480", "-frames:v", "1", png)
			        and ffmpeg("-i", png, "-vf", "scale=320:240", "-q:v", "20", jpg)):
				print("livecheck: SKIP -- no ffmpeg program to make copies with")
				return 0
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + dirs["b"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey, "--delegable"],
			               None)
			command(run, ["--fuzznet-dir=" + dirs["b"], "--accept=" + card, "--join"], None)
			for who in ("a", "b"):
				turn(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			root = {}
			for who, path, kind in (("a", png, "image/png"), ("b", jpg, "image/jpeg")):
				reply = ask(socks[who], "put file " + path)
				if not reply.startswith("ok "):
					raise failed("put file %s answered %r" % (path, reply))
				root[who] = reply.split()[1][:64]
				expect(socks[who], "put", "add catalog %s kind %s" % (root[who], kind), "ok")
			until(lambda: printed("a", root["a"]) and printed("b", root["b"]), "the pictures not printed")
			turn("a")
			turn("b")
			until(lambda: root["a"] in ask(socks["b"], "list duplicates"), "B found no duplicates", 90.0)

			started.pop("a").stop()
			time.sleep(SILENT_S + 3)
			expect(socks["b"], "a", "set duplicates kept %s only" % root["a"], "ok")
			time.sleep(14) # past a pass that finds nothing changed
			if not whole("b", root["b"]):
				raise failed("a: B let go of the one picture to be had, for a copy on a host not heard")
			print("livecheck: a: the other copy with a silent host, B's stayed")

			turn("a")
			until(lambda: not ask(socks["b"], "get file " + root["b"]).startswith("ok "), "b: B's copy not let go", 100.0)
			if not whole("a", root["a"]):
				raise failed("b: A's copy, kept only, went too")
			print("livecheck: b: heard again, B let its copy go, and A has the one kept")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for d in started.values():
				print("\n".join("livecheck:     " + l for l in d.log().splitlines()[-12:]))
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: no copy goes by itself for one that may be gone")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
