#!/usr/bin/env python3
"""A device named by a contact who does not own it: `make livecheck-faults`,
sec 2221.

Five stores over loopback on the faults build, A (al), M (mel), V (vic) and W (wes),
each its own person's, and T, A's tablet. M, started with FZN_TUNE_OFFER_ANOTHERS=1, offers
every device its contacts have as its own, under a chain it signs itself,
which anybody can.

    a  V is M's contact and nobody else's; M offers V's device to A, who
       keeps it as M's and, putting M into crew, lists it as M's there too.
       M stops. V then asks A to be a contact, and A approves and adds V to
       crew. V's own word must bring its device to V at A within 60 s, and
       in crew too, so that a line V writes to A and one it writes to crew
       are both filed as V's. A daemon that keeps the first who names a
       device in charge of it files V's words as M's, or never. V's device
       names itself in crew only some time after it could
       (FZN_TUNE_GROUP_NAME_LATE), so its line comes to A while crew lists
       it as M's: A must say that it waits, and file it once V has
       W is as V, but is asked by A instead: W approves, and its device is
       its own at A by what it offers over its session alone
    b  M starts again, offering V's device as before. A must refuse it by
       name, and V's device stay V's, and a line V then writes come as V's
    c  T joins A's estate, and M, told of it as any contact is, offers it as
       its own. A must refuse that by name, and list T as none of M's

BOUNDED FROM INSIDE as live_group_newcomer.py is: one deadline, each daemon
in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure, 2 on bad arguments.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import PREKEY_HOST, epoch, members  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 900.0

SETTLE = 150.0
OFFER = {"FZN_TUNE_OFFER_ANOTHERS": "1"}
LATE = {"FZN_TUNE_GROUP_NAME_LATE": "45"}


def until(what, test, within=SETTLE):
	"""`test()` true within `within` seconds, or failed naming `what`, a
	string or a call that says it as it then stands."""
	end = time.monotonic() + within
	while not test():
		if time.monotonic() > end:
			raise failed("%s, not within %.0f s" % (what() if callable(what) else what, within))
		time.sleep(1.0)
	return within - (end - time.monotonic())


def tail(d):
	told = [l[-240:] for l in d.log().splitlines()
	        if "contact/devices" in l or "node/groups" in l or "request" in l or "refus" in l]
	return "".join("\n  " + l for l in told[-25:])


def main(argv):
	if len(argv) != 2:
		print("usage: live_device_of_another.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(56100, 5, 48, 5)
	name = {"a": "al", "m": "mel", "v": "vic", "w": "wes", "t": "al"}
	port = {k: str(base + i) for i, k in enumerate(name)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}
		turns = {k: 0 for k in port}

		def up(who, knobs={}):
			turns[who] += 1
			os.environ.update(knobs)
			try:
				started[who] = daemon(run, "%s%d" % (who, turns[who]), dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
			finally:
				for k in knobs:
					os.environ.pop(k, None)
			return started[who]

		def pair(asker, asked):
			"""`asker` asks `asked` by the card, who approves."""
			card = ask(socks[asked], "get card " + name[asked])
			if not card.startswith("ok FZC1:"):
				raise failed("get card at %s answered %r" % (asked.upper(), card))
			got = ask(socks[asker], "add contact %s %s" % (name[asked], card.split(" ", 1)[1].strip()))
			if got.strip() != "ok " + keys[asked]:
				raise failed("%s's add contact %s answered %r" % (asker.upper(), name[asked], got))
			started[asked].wait_for(re.compile(r"a contact request from %s, waiting" % keys[asker][:16]),
			                        "%s keeping %s's request" % (asked.upper(), asker.upper()), within=90.0)
			expect(socks[asked], asked, "grant request %s %s" % (keys[asker], name[asker]), "ok")

		def devices(of):
			"""The keys A lists as `of`'s devices, none while it has no such contact."""
			got = ask(socks["a"], "list device " + name[of]).split()
			return {row.split(",")[0] for row in got[3:]} if got[:1] == ["ok"] else set()

		def crew_hosts():
			return ask(socks["a"], "get group crew water")

		def filed(where, text):
			return "," + text in ask(socks["a"], "list message " + where)

		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				if who == "t":
					continue
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"], None)[PREKEY_HOST]
			a = up("a")
			up("v", LATE)
			up("w")
			m = up("m", OFFER)
			for who in started:
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")

			# a: M OFFERS V'S DEVICE before A knows V.
			pair("m", "v")
			pair("m", "w")
			pair("m", "a")
			until(lambda: "a: fixture: A never took V's and W's devices from M: %r; A's log%s" % (devices("m"), tail(a)),
			      lambda: {keys["v"], keys["w"]} <= devices("m"))
			made = ask(socks["a"], "add group crew").split()
			if len(made) != 2 or made[0] != "ok":
				raise failed("a: add group crew answered %r" % made)
			expect(socks["a"], "a", "add member crew mel", "ok")
			until("a: M never held crew's secret", lambda: len(members_or(socks["m"], "m")) == 2
			      and epoch(socks["m"], "m", "crew")[1])
			listed = crew_hosts()
			if keys["v"][:16] not in listed:
				raise failed("a: fixture: A's crew does not list V's device as M's: %r" % listed)
			started.pop("m").stop()
			pair("v", "a")
			took = until(lambda: "a: V's device is not V's at A, by its own word: V's %r, M's %r; A's log%s"
			             % (devices("v"), devices("m"), tail(a)),
			             lambda: keys["v"] in devices("v") and keys["v"] not in devices("m"), 60.0)
			expect(socks["v"], "v", "add message al out %s privately" % ("5a" * 16), "ok")
			until(lambda: "a: V's line to A is not filed as V's: from V %r, from M %r; A's log%s"
			      % (ask(socks["a"], "list message vic"), ask(socks["a"], "list message mel"), tail(a)),
			      lambda: filed("vic", "privately"))
			pair("a", "w")
			until(lambda: "a: W, whom A asked, is not in charge of its device at A: W's %r, M's %r; A's log%s"
			      % (devices("w"), devices("m"), tail(a)),
			      lambda: keys["w"] in devices("w") and keys["w"] not in devices("m"), 60.0)
			expect(socks["a"], "a", "add member crew vic", "ok")
			until("a: V never held crew's secret", lambda: len(members_or(socks["v"], "v")) == 3
			      and epoch(socks["v"], "v", "crew")[1])
			expect(socks["v"], "v", "add message @crew out %s to_the_crew" % ("5b" * 16), "ok")
			a.wait_for(re.compile(r"a line of group [0-9a-f]+ from host %s, its \d+, waits for its host to be "
			                      r"listed for its sender" % keys["v"][:8]),
			           "A holding V's line back while crew lists V's device as M's", within=SETTLE)
			until(lambda: "a: V's line to crew is not filed at A: %r, hosts %r; A's log%s\nV's log%s"
			      % (ask(socks["a"], "list message @crew"), crew_hosts(), tail(a), tail(started["v"])),
			      lambda: filed("@crew", "to_the_crew"))
			print("livecheck: a: V's device, listed as M's at A and in crew, was V's %.0f s after V asked, "
			      "and its lines came as V's" % took)

			# b: AND AGAIN, V now a contact.
			m = up("m", OFFER)
			a.wait_for(re.compile(r"the device %s was named as .*'s, and is another contact's here: not taken"
			                      % keys["v"][:16]), "A refusing V's device from M", within=SETTLE)
			if keys["v"] not in devices("v") or keys["v"] in devices("m"):
				raise failed("b: M took V's device: V's %r, M's %r" % (devices("v"), devices("m")))
			expect(socks["v"], "v", "add message al out %s still_vic" % ("5c" * 16), "ok")
			until("b: V's line is not filed as V's", lambda: filed("vic", "still_vic"))
			if filed("mel", "still_vic"):
				raise failed("b: V's line is filed as M's too")
			print("livecheck: b: M's offer of V's device was refused, and V's words stayed V's")

			# c: AND A'S OWN TABLET.
			up("t", {"FZN_MACHINE_ID": "another-t"})
			code = ask(socks["a"], "add invite delegable").split()[1]
			until("c: T never joined A", lambda: ask(socks["t"], "add join " + code).startswith("ok"), 20.0)
			until("c: T is not of A's estate", lambda: ask(socks["t"], "get identity").split()[2]
			      == ask(socks["a"], "get identity").split()[2])
			tablet = ask(socks["t"], "get identity").split()[1]
			expect(socks["t"], "t", "set setting host net/address 127.0.0.1 " + port["t"], "ok")
			until(lambda: "c: A never refused its own tablet as M's: M's %r; A's log%s" % (devices("m"), tail(a)),
			      lambda: re.search(r"the device %s was named as .*'s, and is this user's own here: not taken"
			                        % tablet[:16], a.log()) or tablet in devices("m"))
			if tablet in devices("m"):
				raise failed("c: A's own tablet is listed as M's: %r" % devices("m"))
			print("livecheck: c: M's offer of A's own tablet was refused")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, socket.timeout) as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a device is its own person's, whoever else names it")
	return 0


def members_or(sock, who):
	"""`who`'s members of crew, none while it holds no such group."""
	try:
		return members(sock, who, "crew")
	except failed:
		return []


if __name__ == "__main__":
	sys.exit(main(sys.argv))
