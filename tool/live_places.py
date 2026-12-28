#!/usr/bin/env python3
"""Where one's own devices were last, held on another of them: `make
livecheck`, secs 2190 and 2200.

Four daemons on loopback, each a machine of one user's (the faults build):
R the first, P, T and at last U joined by R's cards. P is told from R to keep its
position; T kept one and keeps none now.

    a  nothing asked for: R holds nobody's position, however long it runs
       P says that R turned it on, in words and in binary, and T that itself
       did (sec 2197), and `fuzznet` at each names whoever did
    b  asked for, in binary, by a person: R holds P's, and T's old one too
    c  `location/follow-own` on at R: P's next position comes with nobody
       asking; T's, which does not keep it, is not asked for by it
    d  P marked lost on R: its next does not come, unasked or asked; what R
       held of it still stands
    e  `location/follow-own` off: P, found again, is asked no more unasked
    f  a round's turn cut to one host, and no round to come: one ask reaches
       P, T and U, those outside the turn one at a time; one marked lost is
       still not reached
    g  and followed, each of the three is asked again and again, no round
       having come
    h  P put back from a copy of before d: where it is now comes at the next
       ask, and the one after that too; and so where R asked before P had
       been anywhere

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, every
daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_rpc import binary  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 480.0


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_places.py PATH_TO_FAULTS_FUZZNETD [PATH_TO_FUZZNET]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(47100, 4, 300, 4)
	port = {k: str(base + i) for i, k in enumerate("rptu")}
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
			own, at = [], 0
			while True:
				got = said("r", "list location %d" % at).split()
				if got[:1] != ["ok"]:
					raise failed("R listed %r" % got)
				own += [w.split(",") for w in got[3:] if w.split(",")[-1] == "-"]
				at += len(got[3:])
				if not got[3:] or at >= int(got[1]):
					break
			return {k: max((r for r in own if key[k].startswith(r[0])), key=lambda r: int(r[5]))[3][:5]
			        for k in key if [r for r in own if key[k].startswith(r[0])]}

		def is_at(who, lat):
			got = said(who, "add location %s.0 18.0 acc 5 5" % lat)
			if not got.startswith("ok "):
				raise failed("%s did not keep its position: %r" % (who, got))

		def new(who):
			os.mkdir(dirs[who])
			up(who)
			expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			key[who] = said(who, "get identity").split()[1]
			if who != "r":
				card = said("r", "add peer %s delegable" % said(who, "get prekey").split()[1]).split()
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card[-1] + "\n")
				if card[0] != "ok" or not said(who, "add join " + path).startswith("ok"):
					raise failed("a: %s did not join by R's card: %r" % (who, card[:1]))
				until("a: %s never came back as R's" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def heard(who):
			return [w for w in said("r", "list sibling").split() if w.startswith(key[who]) and w.split(",")[3] != "-"]

		try:
			for who in "rpt":
				new(who)
			until("a: R holds no address of P or T",
			      lambda: all(key[k] in said("r", "list sibling") for k in "pt") and key["r"] in said("p", "list sibling"))
			until("a: P is not heard by R", lambda: all(heard(k) for k in "pt"))

			expect(socks["r"], "r", "set setting host=" + key["p"] + " location/enabled on", "ok")
			until("a: P does not keep its position as R told it",
			      lambda: said("p", "add location 10.0 18.0 acc 5 5").startswith("ok "), 40.0)
			by = said("p", "get setting-by location/enabled").split()
			if by[:4] != ["ok", "host", key["r"], "0"] or abs(int(by[4]) - time.time()) > 300:
				raise failed("a: P says of who turned its position on: %r" % by)
			got = binary(socks["p"], b"\x18\xa3\x10location/enabled")
			if got[0][:4] != b"\x18\xa4\x01\x00" or got[0][4:36].hex() != key["r"] or int.from_bytes(got[0][36:44], "big") != int(by[4]):
				raise failed("a: and in binary: %r" % got)
			expect(socks["t"], "t", "set setting host location/enabled on", "ok")
			is_at("t", 20)
			by = said("t", "get setting-by location/enabled").split()
			if by[:4] != ["ok", "host", key["t"], "1"]:
				raise failed("a: T, which turned its own on, says %r" % by)
			if len(argv) == 3:
				expect(socks["r"], "r", "set setting host host/name kitchen", "ok")
				until("a: P never heard what R is called", lambda: "kitchen" in said("p", "get setting host=" + key["r"] + " host/name"))
				for who, by_whom in (("p", "kitchen"), ("t", "this machine")):
					words = subprocess.run([os.path.abspath(argv[2]), "location-status", "--node-socket", socks[who]],
					                       stdout=subprocess.PIPE, timeout=30, text=True).stdout
					if not re.search("turned on: .* by %s\n" % by_whom, words) or "nobody else" not in words:
						raise failed("a: at %s `fuzznet location-status` says %r" % (who, words))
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
			started["p"].stop()
			shutil.copytree(dirs["p"], dirs["p"] + "-old")
			up("p")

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

			new("u")
			for who in "tu":
				expect(socks[who], who, "set setting host location/enabled on", "ok")
			until("f: R never heard U, or that T and U keep their position", lambda: heard("u") and all(
			    said("r", "get setting host=" + key[k] + " location/enabled") == "ok host on" for k in "tu"))
			if not said("r", "add lost machine " + key["t"]).startswith("ok 1 "):
				raise failed("f: T was not marked lost")
			for who, lat in (("p", 30), ("t", 31), ("u", 32)):
				is_at(who, lat)
			before = held().get("t")
			os.environ.update({"FZN_TUNE_PULL_EVERY": "3600", "FZN_TUNE_SIBLINGS_A_ROUND": "1", "FZN_TUNE_STREAM_AWAY": "1"})
			started["r"].stop()
			up("r")
			time.sleep(12.0)
			binary(socks["r"], b"\x0e\x84")
			until("f: one ask, and P and U did not both come", lambda: (held().get("p"), held().get("u")) == ("30.00", "32.00"), 40.0)
			time.sleep(3.0)
			if held().get("t") != before:
				raise failed("f: T, marked lost, left R with %r" % held())
			if not said("r", "remove lost machine " + key["t"]).startswith("ok 1 "):
				raise failed("f: T was not found")
			binary(socks["r"], b"\x0e\x84")
			until("f: found again, T is not asked", lambda: held().get("t") == "31.00", 40.0)
			print("livecheck: f: one ask reached every device, a turn of one and no round")

			expect(socks["r"], "r", "set setting host location/follow-own on", "ok")
			for lat in (40, 41):
				for who in "ptu":
					is_at(who, lat)
				until("g: followed, not each came to %d" % lat, lambda: set(held().values()) == {"%d.00" % lat}, 60.0)
			expect(socks["t"], "t", "set setting host location/enabled off", "ok")
			until("g: R never heard that T keeps no position", lambda:
			      said("r", "get setting host=" + key["t"] + " location/enabled") == "ok host off", 40.0)
			expect(socks["t"], "t", "set setting host location/enabled on", "ok")
			is_at("t", 42)
			expect(socks["t"], "t", "set setting host location/enabled off", "ok")
			for lat in (43, 44):
				is_at("p", lat)
				is_at("u", lat)
				until("g: P and U are followed no more", lambda: held().get("p") == held().get("u") == "%d.00" % lat, 60.0)
			if held().get("t") != "41.00":
				raise failed("g: T, which keeps no position, was asked for it: %r" % held())
			expect(socks["r"], "r", "set setting host location/follow-own off", "ok")
			print("livecheck: g: followed, each device is asked again in time")

			# Asked before it is anywhere new, and after.
			for asked_first, lats in ((False, (50, 51)), (True, (60, 61))):
				started["p"].stop()
				shutil.rmtree(dirs["p"])
				shutil.copytree(dirs["p"] + "-old", dirs["p"])
				up("p")
				if asked_first:
					time.sleep(3.5)
					binary(socks["r"], b"\x0e\x84")
				for lat in lats:
					# Asked again within FZND_STREAM_EVERY_S, a device says that it was too soon.
					time.sleep(3.5)
					is_at("p", lat)
					binary(socks["r"], b"\x0e\x84")
					until("h: put back from an older copy, P is still where it was", lambda: held().get("p") == "%d.00" % lat, 30.0)
			print("livecheck: h: put back from an older copy, where P is now came at the next ask")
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
