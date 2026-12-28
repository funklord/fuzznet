#!/usr/bin/env python3
"""Where one's own devices were last, held on another of them: `make
livecheck`, sec 2190.

Three daemons on loopback, each a machine of one user's (the faults build):
R the first, P and T joined by R's cards. P is told from R to keep its
position; T kept one and keeps none now.

    a  nothing asked for: R holds nobody's position, however long it runs
    b  asked for, in binary, by a person: R holds P's, and T's old one too
    c  `location/follow-own` on at R: P's next position comes with nobody
       asking; T's, which does not keep it, is not asked for by it
    d  P marked lost on R: its next does not come, unasked or asked; what R
       held of it still stands
    e  `location/follow-own` off: P, found again, is asked no more unasked

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, every
daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_rpc import binary  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0


def main(argv):
	if len(argv) != 2:
		print("usage: live_places.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(47100, 3, 400, 3)
	port = {k: str(base + i) for i, k in enumerate("rpt")}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started, runs = {}, [0]
		os.environ["FZN_TUNE_PULL_EVERY"] = "4"
		os.environ["FZN_TUNE_FOLLOW_OWN_EVERY"] = "3"
		key = {}

		def up(who):
			runs[0] += 1
			os.environ["FZN_MACHINE_ID"] = "place-" + who
			started[who] = daemon(run, "%s%d" % (who, runs[0]), dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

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
					raise failed("%s; held at R: %r" % (what, held()))
				time.sleep(0.2)

		def held():
			"""Each host of the user's own whose position R holds, and its newest latitude."""
			got = said("r", "list location 0").split()
			if got[:1] != ["ok"]:
				raise failed("R listed %r" % got)
			own = [w.split(",") for w in got[3:] if w.split(",")[-1] == "-"]
			return {k: max((r for r in own if key[k].startswith(r[0])), key=lambda r: int(r[5]))[3][:5]
			        for k in key if [r for r in own if key[k].startswith(r[0])]}

		def is_at(who, lat):
			got = said(who, "add location %s.0 18.0 acc 5 5" % lat)
			if not got.startswith("ok "):
				raise failed("%s did not keep its position: %r" % (who, got))

		try:
			for who in "rpt":
				os.mkdir(dirs[who])
				up(who)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			key.update({k: said(k, "get identity").split()[1] for k in "rpt"})
			for who in "pt":
				card = said("r", "add peer %s delegable" % said(who, "get prekey").split()[1]).split()
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card[-1] + "\n")
				if card[0] != "ok" or not said(who, "add join " + path).startswith("ok"):
					raise failed("a: %s did not join by R's card: %r" % (who, card[:1]))
				until("a: %s never came back as R's" % who, lambda: said(who, "status").startswith("ok "), 30.0)
			until("a: R holds no address of P or T",
			      lambda: all(key[k] in said("r", "list sibling") for k in "pt") and key["r"] in said("p", "list sibling"))
			until("a: P is not heard by R", lambda: all(
			    [w for w in said("r", "list sibling").split() if w.startswith(key[k]) and w.split(",")[3] != "-"] for k in "pt"))

			expect(socks["r"], "r", "set setting host=" + key["p"] + " location/enabled on", "ok")
			until("a: P does not keep its position as R told it",
			      lambda: said("p", "add location 10.0 18.0 acc 5 5").startswith("ok "), 40.0)
			expect(socks["t"], "t", "set setting host location/enabled on", "ok")
			is_at("t", 20)
			expect(socks["t"], "t", "set setting host location/enabled off", "ok")
			until("a: R never heard that T keeps no position",
			      lambda: said("r", "get setting host=" + key["t"] + " location/enabled") == "ok host off", 40.0)
			time.sleep(12.0)
			if held():
				raise failed("a: with nothing asked for, R holds %r" % held())
			print("livecheck: a: nothing asked for, nothing held")

			binary(socks["r"], b"\x0e\x84")
			until("b: asked for, P's and T's positions did not come", lambda: held() == {"p": "10.00", "t": "20.00"}, 40.0)
			print("livecheck: b: asked for, each device's position came")

			is_at("p", 11)
			expect(socks["t"], "t", "set setting host location/enabled on", "ok")
			is_at("t", 21)
			expect(socks["t"], "t", "set setting host location/enabled off", "ok")
			time.sleep(12.0)
			if held() != {"p": "10.00", "t": "20.00"}:
				raise failed("c: with following off, R took %r" % held())
			until("c: R never heard that T keeps no position",
			      lambda: said("r", "get setting host=" + key["t"] + " location/enabled") == "ok host off", 40.0)
			expect(socks["r"], "r", "set setting host location/follow-own on", "ok")
			until("c: P's next position did not come unasked", lambda: held().get("p") == "11.00", 40.0)
			is_at("p", 12)
			until("c: nor the one after it", lambda: held().get("p") == "12.00", 40.0)
			if held()["t"] != "20.00":
				raise failed("c: T, which keeps no position, was asked for it: %r" % held())
			print("livecheck: c: those that keep their position are asked on, and no other")

			if not said("r", "add lost machine " + key["p"]).startswith("ok 1 "):
				raise failed("d: P was not marked lost")
			is_at("p", 13)
			time.sleep(9.0)
			binary(socks["r"], b"\x0e\x84")
			time.sleep(9.0)
			if held().get("p") != "12.00":
				raise failed("d: P, marked lost, left R with %r" % held())
			print("livecheck: d: one marked lost is asked no more, and where it was last stands")

			expect(socks["r"], "r", "set setting host location/follow-own off", "ok")
			if not said("r", "remove lost machine " + key["p"]).startswith("ok 1 "):
				raise failed("e: P was not found")
			time.sleep(12.0)
			if held().get("p") != "12.00":
				raise failed("e: turned off, R asked on: %r" % held())
			binary(socks["r"], b"\x0e\x84")
			until("e: found again, P is not asked", lambda: held().get("p") == "13.00", 40.0)
			print("livecheck: e: turned off, only a person asks")
		finally:
			for d in started.values():
				d.stop()
	for d in started.values():
		if d.proc.poll() is None:
			raise failed("a daemon outlived the run")
	print("livecheck: one's own devices' positions: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
