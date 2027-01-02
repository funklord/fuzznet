#!/usr/bin/env python3
"""What is asked of one contact goes to nobody else while the contacts change, sec 2211.

    python3 tool/live_targets_moved.py FUZZNETD_WITH_FAULTS

M knows two of three people, each with a device of their own, held by M in the order of
their keys.

    a  the second's device is stopped, and M writes them a line; while it waits for the
       answer M says yes to the FIRST, who asked to be a contact and whose device is paired
       by it, which moves the other two down a place. The line reaches neither of them then nor after, and is not
       marked delivered
    b  the second's device goes on, and has the line
    c  sixty contacts more, past the room M has for their devices, which moves the table all of
       them are in (sec 2324): M goes on, and a line to the third is delivered

The faults build lets nobody read a table where it was, so a daemon that does ends in c.
Against a daemon that gives each place's questions to whoever is in it, the first holds the
line within a second, under M's name, and M shows it delivered to the second.

Every wait ends: 240 s for the whole. Daemons are ended by the script and die with it.
"""

import os
import signal
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 240.0
WHO = ("m", "x", "y", "z")
USER = 2 # the person's key, of `get identity`


def main(argv):
	if len(argv) != 2:
		print("usage: live_targets_moved.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(50000, 5, 130, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	more = str(base + len(WHO))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}
		stopped = None

		def until(what, test, within=60.0, every=0.1):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "moved-" + who
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			device = {who: does(who, "get identity").split()[1] for who in WHO}

			# IN THE ORDER M HOLDS THEM: by the person's key.
			first, second, third = sorted(WHO[1:], key=lambda k: does(k, "get identity").split()[USER])

			def asked(other):
				path = os.path.join(scratch, "card-" + other)
				with open(path, "w") as f:
					f.write(does(other, "get card " + other).split(" ", 1)[1])
				does("m", "add contact %s %s" % (other, path))
				until("M's request never reached " + other, lambda: device["m"] in ask(socks[other], "list request"))

			def paired(other):
				until("M never learned of %s's device" % other,
				      lambda: device[other] in ask(socks["m"], "list device " + other), 90.0)

			ids = iter("%032x" % (0xabc000 + i) for i in range(50))
			for other in (second, third):
				asked(other)
				does(other, "grant request %s m" % device["m"])
				paired(other)
				does("m", "add message %s out %s hello-%s" % (other, next(ids), other))
				until("M's first line never came to " + other,
				      lambda: "hello-" + other in ask(socks[other], "list message m"), 60.0)

			# THE FIRST KNOWS M ALREADY, and so takes what M says; M has yet to say yes.
			path = os.path.join(scratch, "card-m")
			with open(path, "w") as f:
				f.write(does("m", "get card m").split(" ", 1)[1])
			does(first, "add contact m " + path)
			until("%s's request never reached M" % first, lambda: device[first] in ask(socks["m"], "list request"))

			# M QUIET: a round of its own asks the same hosts, and builds them anew itself.
			def quiet():
				had = started["m"].log().count("a round's end")
				time.sleep(4.0)
				return started["m"].log().count("a round's end") == had

			until("M's rounds never paused", quiet, 60.0)
			stopped = started[second].proc.pid
			os.kill(stopped, signal.SIGSTOP)
			line = next(ids)
			does("m", "add message %s out %s for-the-second-alone" % (second, line))
			time.sleep(0.4)
			does("m", "grant request %s %s" % (device[first], first))
			paired(first)
			end = time.monotonic() + 12.0
			while time.monotonic() < end:
				for other in (first, third):
					if "for-the-second-alone" in ask(socks[other], "list message m"):
						raise failed("a: a line to one contact was given to another")
				row = [x for x in ask(socks["m"], "list message " + second).split(" ") if line in x]
				if row and ",delivered," in row[0]:
					raise failed("a: a line nobody it was for has seen is marked delivered: " + row[0])
				time.sleep(0.2)
			if "held to its own host" not in started["m"].log():
				raise failed("a: nobody was told, and no question was out as the places moved either")
			print("livecheck: a: a contact's device paired while a line to the next waited: it went to nobody else")

			os.kill(stopped, signal.SIGCONT)
			stopped = None
			until("b: the line never came to whom it was for",
			      lambda: "for-the-second-alone" in ask(socks[second], "list message m"), 75.0)
			print("livecheck: b: and to whom it was for once their device went on")
			cards = []
			for i in range(60):
				who = "c%d" % i
				dirs[who], socks[who] = os.path.join(scratch, who), os.path.join(sock_dir, who)
				os.environ["FZN_MACHINE_ID"] = "moved-" + who
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				one = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + more])
				try:
					does(who, "set setting host net/address 127.0.0.1 " + more)
					cards.append(does(who, "get card " + who).split(" ", 1)[1])
				finally:
					one.stop()
			for i, card in enumerate(cards):
				does("m", "add contact c%d %s" % (i, card))
			until("c: M's room for contact hosts never grew", lambda: "contact hosts" in started["m"].log(), 60.0)
			does("m", "add message %s out %s after-the-sixty" % (third, next(ids)))
			until("c: the room grown, M's line never came", lambda: "after-the-sixty" in ask(socks[third], "list message m"), 75.0)
			print("livecheck: c: and with sixty contacts more, past the room there was")
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			if "m" in started:
				print("\n".join(x for x in started["m"].log().splitlines()
				                if "messages/deliver" in x or "contact/devices" in x or "node/round" in x)[-6000:], file=sys.stderr)
			return 1
		finally:
			if stopped:
				os.kill(stopped, signal.SIGCONT)
			for d in started.values():
				d.stop()
	print("livecheck: what waits on one contact goes to no other: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
