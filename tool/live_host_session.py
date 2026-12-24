#!/usr/bin/env python3
"""Two hosts in a session, saying words both ways: sec 1018, sec 1017's first step.

Two stores over loopback, each running the extension daemon, whose `add said HOST
WORD` says a word to a host and whose `get heard` tells the last word heard: R a
root, M joined to it and pulling from it (`--root-at`).

    a  M says a word to R. It holds no session with R, so it asks one (`ok asked`),
       and a word said again once R has granted it goes (`ok said`); R hears it,
       from M
    b  R says a word to M in the same session, unasked, and M hears it, from R
    c  a word R echoes: M says it, R says it back, and M hears it
    d  R started again: M, heard from no more, asks anew and is heard (sec 1904)
    e  R silent and not started again: M asks anew all the same, and every word R
       says right after the grant is heard, before M says another (sec 2005); R's
       program never hears the empty word that moved the session
    f  R started again speaks first after M's grant: its word goes in the session M
       asked, which the empty word made stand (sec 2005)

Against a daemon that asks no session of a host, a never goes; against one whose
asked session is checked against a key no peer row holds, b is never heard.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one
deadline, each daemon in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_files_many import answering  # noqa: E402
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 300.0

WAIT = 30.0


def until(what, test, wait=WAIT):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s, after %.0f s" % (what, wait))
		time.sleep(0.25)


def main(argv):
	if len(argv) != 2:
		print("usage: live_host_session.py PATH_TO_EXT_DAEMON", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(48000, 4, 300, 2)
	port = {"r": base, "m": base + 1}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			key = {"r": command(run, ["--fuzznet-dir=" + dirs["r"], "--prekey"], None)[PREKEY_HOST]}
			prekey = command(run, ["--fuzznet-dir=" + dirs["m"], "--prekey"], None)
			key["m"] = prekey[PREKEY_HOST]
			card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey, "--delegable"],
			               None)
			command(run, ["--fuzznet-dir=" + dirs["m"], "--accept=" + card, "--join"], None)
			started["r"] = daemon(run, "r", dirs["r"], socks["r"],
			                      extra=["--udp-port=%d" % port["r"]])
			answering(socks["r"], "r")
			started["m"] = daemon(run, "m", dirs["m"], socks["m"],
			                      extra=["--udp-port=%d" % port["m"],
			                             "--root-at", "127.0.0.1", str(port["r"])])
			answering(socks["m"], "m")

			# a: M SAYS TO R, asking a session first.
			first = ask(socks["m"], "add said %s noecho:m-to-r" % key["r"])
			if first not in ("ok asked", "ok said"):
				raise failed("a: add said answered %r" % first)
			began = time.monotonic()
			until("a: M's word never went",
			      lambda: ask(socks["m"], "add said %s noecho:m-to-r" % key["r"]) == "ok said")
			heard = until("a: R never heard M",
			              lambda: (lambda w: w if len(w) == 4 and w[3] == "noecho:m-to-r" else None)(
			                      ask(socks["r"], "get heard").split()))
			if heard[2] != key["m"]:
				raise failed("a: R heard it from %s, not M" % heard[2][:16])
			print("livecheck: a: M asked R for a session (first answer %r) and said a word in it, "
			      "%.1f s; R heard it, from M" % (first, time.monotonic() - began))

			# b: R SAYS TO M, unasked, in the same session.
			expect(socks["r"], "r", "add said %s noecho:r-to-m" % key["m"], "ok said")
			heard = until("b: M never heard R",
			              lambda: (lambda w: w if len(w) == 4 and w[3] == "noecho:r-to-m" else None)(
			                      ask(socks["m"], "get heard").split()))
			if heard[2] != key["r"]:
				raise failed("b: M heard it from %s, not R" % heard[2][:16])
			print("livecheck: b: R said a word back in M's session, and M heard it, from R")

			# c: A WORD R ECHOES.
			before = int(ask(socks["m"], "get heard").split()[1])
			expect(socks["m"], "m", "add said %s ping" % key["r"], "ok said")
			until("c: M never heard its word echoed",
			      lambda: (lambda w: len(w) == 4 and int(w[1]) > before and w[3] == "ping")(
			              ask(socks["m"], "get heard").split()))
			print("livecheck: c: M said a word, and R said it back")

			# d: R STARTED AGAIN, sec 1904: it holds none of its sessions, and M finds out.
			started.pop("r").stop()
			started["r"] = daemon(run, "r-again", dirs["r"], socks["r"],
			                      extra=["--udp-port=%d" % port["r"]])
			answering(socks["r"], "r")
			began = time.monotonic()

			def heard_again():
				ask(socks["m"], "add said %s noecho:again" % key["r"])
				return ask(socks["r"], "get heard").split()[-1] == "noecho:again"

			until("d: R, started again, never heard M", heard_again)
			print("livecheck: d: R started again, M was heard once more after %.1f s" % (time.monotonic() - began))

			# e: R SILENT, NOT STARTED AGAIN, sec 2005: M asks anew for want of a word back, and
			# what R says right after the grant is heard, every word, before M says another.
			def count(sock):
				w = ask(sock, "get heard").split()
				return int(w[1]) if len(w) == 4 else 0

			asked_before = started["m"].log().count("asked anew")
			granted_before = started["m"].log().count("asked and granted")
			began = time.monotonic()
			while started["m"].log().count("asked anew") == asked_before:
				if time.monotonic() - began > 40.0:
					raise failed("e: M said words for 40 s, R silent, and never asked anew")
				ask(socks["m"], "add said %s noecho:one-way" % key["r"])
				time.sleep(1.0)
			until("e: M asked anew and was never granted",
			      lambda: started["m"].log().count("asked and granted") > granted_before, 10.0)
			time.sleep(0.5)
			last = ask(socks["r"], "get heard").split()
			if len(last) != 4 or last[3] != "noecho:one-way":
				raise failed("e: R's program heard %r after the grant, not M's last word: the empty "
				             "word that moves a session was handed to it" % " ".join(last))
			before = count(socks["m"])
			words = 5
			for i in range(words):
				expect(socks["r"], "r", "add said %s noecho:right-after-%d" % (key["m"], i), "ok said")
				time.sleep(0.3)
			try:
				until("e", lambda: count(socks["m"]) >= before + words, 5.0)
			except failed:
				raise failed("e: R said %d words right after M's session was asked anew and granted, "
				             "and M heard %d" % (words, count(socks["m"]) - before))
			print("livecheck: e: M asked anew of a silent R, and all %d words R said right after "
			      "were heard" % words)

			# f: R STARTED AGAIN, and the first to speak after M's grant: it holds the session
			# granted alone, which stands there once a frame of M's opens in it -- the empty word M
			# says at the grant, sec 2005, and not M's next word, which may be long in coming.
			started.pop("r").stop()
			started["r"] = daemon(run, "r-third", dirs["r"], socks["r"],
			                      extra=["--udp-port=%d" % port["r"]])
			answering(socks["r"], "r")
			asked_before = started["m"].log().count("asked anew")
			granted_before = started["m"].log().count("asked and granted")
			began = time.monotonic()
			while started["m"].log().count("asked anew") == asked_before:
				if time.monotonic() - began > 40.0:
					raise failed("f: M said words for 40 s to R started again, and never asked anew")
				ask(socks["m"], "add said %s noecho:to-the-restarted" % key["r"])
				time.sleep(1.0)
			until("f: M asked anew and was never granted",
			      lambda: started["m"].log().count("asked and granted") > granted_before, 10.0)
			time.sleep(0.5)
			before = count(socks["m"])
			got = ask(socks["r"], "add said %s noecho:first-after-restart" % key["m"])
			if got != "ok said":
				raise failed("f: R, started again and granted M's ask, answered %r to its first word "
				             "before M said another: its session never stood" % got)
			until("f: M never heard R's first word after the restart",
			      lambda: count(socks["m"]) > before, 5.0)
			print("livecheck: f: R started again spoke first after M's grant, in the session M asked, "
			      "and was heard")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in ("m", "r"):
				if who in started:
					started[who].stop()
	print("livecheck: two hosts held a session and said words both ways")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
