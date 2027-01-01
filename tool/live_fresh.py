#!/usr/bin/env python3
"""Keys two hosts make to talk under and never write down: `make livecheck`, sec 2245.

    python3 tool/live_fresh.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

N and R are two people's hosts, contacts of each other, and L is N's second device.

    a  each asks the others for keys before it says anything else, and what it says goes under them
    b  made again while they are used, and what is said meanwhile comes through
    c  R killed and started again has none of them: N hears that, says the same again, and the two
       make new ones; a line written then is at R in seconds
    d  R killed and back with its clock two hours fast, as from a flat battery: whatever N seals
       by R's old clock is stale there, and only a time ask by the lasting key says what it reads
       (sec 2247)
    e  R as a host from before all this, its clock right again, put back to it while N has keys
       with it: it cannot say that it has not, and N asks once nothing is answered; refused, said
       once, and a line comes through all the same
    f  N started while R is off, and R started while N's ask waits for it: the keys are made in
       seconds, and not a minute after the ask, when that is given up on (sec 2285)

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import KEPT_RE, PREKEY_HOST  # noqa: E402
from live_later import LIBFAKETIME  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 270.0
WHO = ("n", "l", "r")
MADE = "what is said to %s goes under keys made just now"
ASKED = "%s asked for keys to talk under, and has them"
UNOPENED = "a frame of %s is under keys this host has not"
TOLD = "a host has not the keys it was asked under"
REFUSED = "%s refused an ask for keys to talk under"


def main(argv):
	if len(argv) != 2:
		print("usage: live_fresh.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	base = free_slot(46900, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		keys = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=40.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.2)

		def start(who):
			os.environ["FZN_MACHINE_ID"] = "fresh-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def short(who):
			return keys[who][:8]

		def count(who, text):
			return started[who].log().count(text)

		def logged(who, text, phase, least=1, within=40.0):
			until(lambda: "%s: %s logged %r %d time(s), not %d: %s" % (phase, who, text, count(who, text), least, [
			      l for l in started[who].log().splitlines() if "node/fresh" in l][-12:]), lambda: count(who, text) >= least, within)

		def line(k, word, phase, within=20.0):
			"""N writes WORD to R, who has it once within that many seconds."""
			began = time.monotonic()
			does("n", "add message rae out %032x %s" % (k, word))
			until("%s: %r never came to R" % (phase, word), lambda: word in said("r", "list message nan"), within)
			return time.monotonic() - began

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "l":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
					keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
				if who == "n":
					os.environ["FZN_TUNE_FRESH_RENEW_MS"] = "4000"
				start(who)
				os.environ.pop("FZN_TUNE_FRESH_RENEW_MS", None)
				if who == "l":
					code = does("n", "add invite delegable").split()[1]
					until("L's asking was not taken", lambda: said(who, "add join " + code).startswith("ok"), 30.0)
					until("L never joined", lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
					keys["l"] = does("l", "get identity").split()[1]
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)
			card = does("r", "get card rae").split(" ", 1)[1]
			if does("n", "add contact rae " + card) != "ok " + keys["r"]:
				raise failed("fixture: N's contact is not R")
			started["r"].wait_for(KEPT_RE, "R keeping N's request", within=30.0)
			does("r", "grant request %s nan" % keys["n"])

			line(1, "hello", "a", 60.0)
			for who, other in (("n", "r"), ("n", "l"), ("l", "n")):
				logged(who, MADE % short(other), "a")
				logged(other, ASKED % short(who), "a")
			print("livecheck: a: each host talks to the others under keys the two made")

			had = count("n", MADE % short("r"))
			logged("n", MADE % short("r"), "b", had + 2)
			for k in range(8):
				line(10 + k, "meanwhile%d" % k, "b")
			if count("r", UNOPENED % short("n")) or count("n", TOLD):
				raise failed("b: a frame went under keys the other had not")
			print("livecheck: b: made again while used, and nothing lost by it")

			# N RENEWS HOURLY FROM HERE, or its asking every few seconds comes before what c is of.
			started.pop("n").stop()
			start("n")
			logged("n", MADE % short("r"), "c")
			line(19, "underthem", "c")
			started["r"].proc.kill()
			started.pop("r").stop()
			started_at = time.monotonic()
			start("r")
			took = line(20, "again", "c")
			logged("r", UNOPENED % short("n"), "c")
			logged("n", TOLD, "c")
			logged("r", ASKED % short("n"), "c")
			print("livecheck: c: killed and started again, told so and given new keys: a line there %.1f s after it was "
			      "written, %.1f s after the start" % (took, time.monotonic() - started_at))

			if os.path.exists(LIBFAKETIME):
				started["r"].proc.kill()
				started.pop("r").stop()
				os.environ.update(LD_PRELOAD=LIBFAKETIME, FAKETIME="+7200s", FAKETIME_DONT_FAKE_MONOTONIC="1")
				start("r")
				for k in ("LD_PRELOAD", "FAKETIME", "FAKETIME_DONT_FAKE_MONOTONIC"):
					os.environ.pop(k)
				took = line(25, "byitsclock", "d", 30.0)
				print("livecheck: d: back with its clock two hours fast: a line there %.1f s after it was "
				      "written" % took)
			else:
				print("livecheck: SKIPPED d: no libfaketime here")

			started.pop("r").stop()
			os.environ["FZN_TUNE_FRESH_NONE"] = "1"
			start("r")
			os.environ.pop("FZN_TUNE_FRESH_NONE")
			line(30, "tooldforit", "e", 40.0)
			logged("n", REFUSED % short("r"), "e")
			line(31, "andagain", "e")
			time.sleep(5.0)
			if count("n", REFUSED % short("r")) != 1:
				raise failed("e: a host that makes no keys was asked %d times" % count("n", REFUSED % short("r")))
			print("livecheck: e: a host from before them is talked to as before")

			started.pop("r").stop()
			started.pop("n").stop()
			start("n")
			# ITS ASK WAITS 3 s, sent for the last time after about 1.5: R comes back between.
			until("f: N never asked R", lambda: "node/round" in started["n"].log())
			time.sleep(2.2)
			start("r")
			began = time.monotonic()
			logged("n", MADE % short("r"), "f", 1, 20.0)
			print("livecheck: f: back while an ask waited for it: keys %.1f s after its start" % (time.monotonic() - began))
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
