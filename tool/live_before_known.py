#!/usr/bin/env python3
"""What was given to somebody a device has not heard of yet: `make livecheck`, sec 2340.

    python3 tool/live_before_known.py PATH_TO_FUZZNETD      (the faults build: it is tuned)

S and S2 are one person's two devices.

    a  a group made at S and given a folder at once, six times: each time S2, which hears of
       the share before it knows the group, comes to serve it too

Against a daemon from before this, S2 has no share with one of them until some setting is
written.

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
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("s", "s2")
TOP = "0" * 64


def main(argv):
	if len(argv) != 2:
		print("usage: live_before_known.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(43900, 2, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzb.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.2)

		def start(who, every, again=""):
			os.environ["FZN_MACHINE_ID"] = "known-" + who
			os.environ["FZN_TUNE_PULL_EVERY"] = str(every)
			started[who] = daemon(run, who + again, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def stop(who):
			started.pop(who).stop()

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				if who != "s2":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				start(who, 4)
			does("s", "set setting host net/address 127.0.0.1 " + port["s"])
			code = does("s", "add invite delegable").split()[1]
			until("S2's asking was not taken", lambda: said("s2", "add join " + code).startswith("ok"))
			until("S2 never joined", lambda: said("s2", "get identity").split()[2] == said("s", "get identity").split()[2])
			until("S2 took no address", lambda: said("s2", "set setting host net/address 127.0.0.1 " + port["s2"]) == "ok")
			time.sleep(6.0)

			for i in range(6):
				folder = does("s", "add note %s folder" % TOP).split()[1]
				does("s", "add group crew%d" % i)
				does("s", "add share %s @crew%d" % (folder, i))
				until("a: fixture: S2 never knew the group", lambda: "crew%d" % i in said("s2", "list group"))
				until(lambda: "a: S shares with the group of %d, and S2 says it shares %r" % (i, said("s2", "list share")),
				      lambda: folder in said("s2", "list share"), 15.0)
			print("livecheck: a: what is shared with a group as it is made is shared by every device", flush=True)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: what somebody is given before a device knows them stands there too")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
