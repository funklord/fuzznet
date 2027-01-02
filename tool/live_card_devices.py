#!/usr/bin/env python3
"""A contact request made by a card, on every device of whoever's card it is: sec 2335.

Over loopback, each daemon a machine of its own: carol's phone, whose card she gives; her
tablet and her desk, which joined by the phone's code; and bob, dan, erin and three more, who
have that card and have met none of her other devices.

    a  bob asks by the card: within 40 s on the phone and on the tablet, by the name he
       gives himself; the tablet tells of it once, and over two rounds not again
    b  the phone is off, and she lets him in on the tablet: he is told within 60 s, and a
       line goes each way
    c  the phone is on again: he is a contact there within 90 s, and it asks no more
    d  dan asks by the card, and is refused on the tablet: gone from the phone within 60 s,
       and shown on neither over two rounds
    e  erin asks while the desk is off, and the phone is off before the desk is on: the
       desk has it within 90 s, from the tablet
    f  with one request passed on at a time (FZN_TUNE_REQUESTS_PASSED): of two that come,
       the first is on the tablet and the second is not, until the first is answered
    g  hal, who is refused and not told, has a request that runs out in seconds: not asked anew while
       it stands, and once it has run out asked again with no card, by the name given first
    h  bob, whom the tablet let in, is removed there and asked anew by his card, his machine
       off: he is waited for, sec 2460

Against a daemon that keeps a card's request to itself, a never sees it on the tablet.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_groups import PREKEY_HOST  # noqa: E402
from live_member_contact import binary  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0
WHO = ("phone", "tablet", "desk", "bob", "dan", "erin", "fay", "gus", "hal")
OTHERS = WHO[3:]


def main(argv):
	if len(argv) != 2:
		print("usage: live_card_devices.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	# ANOTHER BUILD FOR HER TABLET, where one is named: a device from before.
	old = os.environ.get("FZN_LIVE_TABLET")
	run.started = []
	base = free_slot(63300, 9, 40, 9)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, keys = {}, {}

		def said(who, line):
			try:
				return ask(socks[who], line).strip()
			except OSError:
				return ""

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within):
			began = time.monotonic()
			while not test():
				if time.monotonic() - began > within:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.1)
			return time.monotonic() - began

		def up(who, **tune):
			os.environ["FZN_MACHINE_ID"] = "cardev-" + who
			for k, v in tune.items():
				os.environ["FZN_TUNE_" + k] = v
			fuzznetd = run.fuzznetd
			if who == "tablet" and old:
				run.fuzznetd = old
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			run.fuzznetd = fuzznetd
			for k in tune:
				os.environ.pop("FZN_TUNE_" + k)
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def off(who):
			started[who].stop()

		def requests(who):
			"""Who waits there to be a contact: the name each gives itself, by key."""
			return {r.split(",")[0]: r.split(",")[1] for r in said(who, "list request").split()[2:]}

		def contacts(who):
			"""The contacts there, by key."""
			return [r.split(",")[1] for r in said(who, "list contact 0").split()[3:]
			        if not r.endswith((",suspended", ",retired", ",absent"))]

		def asks(who, name):
			"""WHO, who calls themselves NAME, asks by the card of carol's phone."""
			does(who, "add contact carol %s as %s" % (card, name))

		def heard(who, other):
			"""Whether WHO has heard from OTHER itself, and so knows where after a start: named
			by the estate alone, one that went off then met nobody again (1 run in 20)."""
			row = [w.split(",") for w in said(who, "list sibling").split() if w.startswith(keys[other])]
			return bool(row) and row[0][3].isdigit()

		def still(what, test, over):
			ends = time.monotonic() + over
			while time.monotonic() < ends:
				if not test():
					raise failed(what)
				time.sleep(0.5)

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			for k in ("phone",) + OTHERS:
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			# HER CARD AS THE PHONE ALONE GIVES IT: with her other devices' addresses too it is
			# longer than a line over the socket, which is how these six ask.
			card = does("phone", "get card carol").split(" ", 1)[1]
			for k in ("tablet", "desk"):
				up(k)
				does(k, "add join " + does("phone", "add invite here").split()[1])
				until("the %s never joined" % k, lambda: said(k, "get identity").split()[2:3] == [keys["phone"]], 60.0)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
				keys[k] = said(k, "get identity").split()[1]
			# HER TABLET AND HER DESK MET, or the one could tell the other nothing with the phone off.
			until("the tablet and the desk never met",
			      lambda: heard("tablet", "desk") and heard("desk", "tablet"), 90.0)
			off("desk")
			print("livecheck: setup: carol's three devices, and six people who have her phone's card")

			told = subscriber(socks["tablet"], "tablet")
			asks("bob", "Bob%20B")
			for k in ("phone", "tablet"):
				took = until("a: the %s has not bob's request" % k, lambda: requests(k).get(keys["bob"]) == "Bob%20B", 40.0)
				print("livecheck: a: on the %s after %.1f s" % (k, took))
			still("a: bob has not been let in, and is asked about no more", lambda: keys["bob"] in requests("tablet")
			      and keys["bob"] in requests("phone"), 25.0)
			times = [l for l in told.lines_within(0.5) if "event request " + keys["bob"] in l]
			if len(times) != 1:
				raise failed("a: the tablet told of bob's request %d times" % len(times))

			off("phone")
			does("tablet", "grant request %s bob" % keys["bob"])
			if said("tablet", "list asked") != "ok 0":
				raise failed("b: she let bob in, and reads as having asked him: %r" % said("tablet", "list asked"))
			took = until("b: bob is not told that carol said yes", lambda: said("bob", "list asked") == "ok 0", 60.0)
			print("livecheck: b: let in on the tablet with the phone off, and bob told after %.1f s" % took)
			does("bob", "add message carol out %s hello%%20there" % ("6d" * 16))
			until("b: bob's line never reached her tablet", lambda: "hello%20there" in said("tablet", "list message bob"), 60.0)
			does("tablet", "add message bob out %s and%%20you" % ("6e" * 16))
			until("b: carol's line never reached bob", lambda: "and%20you" in said("bob", "list message carol"), 60.0)
			if said("tablet", "list asked") != "ok 0":
				raise failed("b: bob is a contact, and the tablet waits for his answer: %r" % said("tablet", "list asked"))

			up("phone")
			took = until("c: the phone does not know bob for a contact", lambda: contacts("phone") == [keys["bob"]], 90.0)
			still("c: bob is let in, and the phone asks about him", lambda: not requests("phone") and not requests("tablet"), 5.0)
			print("livecheck: c: a contact on the phone %.1f s after it is on again, and asked about by neither" % took)

			asks("dan", "Dan")
			until("d: the tablet has not dan's request", lambda: keys["dan"] in requests("tablet"), 60.0)
			does("tablet", "remove request " + keys["dan"])
			took = until("d: refused on the tablet, and the phone asks still", lambda: keys["dan"] not in requests("phone"), 60.0)
			still("d: dan is refused, and is asked about again", lambda: not requests("phone") and not requests("tablet"), 25.0)
			print("livecheck: d: refused on the tablet, gone from the phone after %.1f s" % took)

			asks("erin", "Erin")
			until("e: the tablet has not erin's request", lambda: keys["erin"] in requests("tablet"), 60.0)
			off("phone")
			up("desk")
			took = until("e: the desk has not erin's request", lambda: keys["erin"] in requests("desk"), 90.0)
			print("livecheck: e: on the desk %.1f s after it is on, the phone off" % took)
			does("desk", "remove request " + keys["erin"])
			until("e: refused on the desk, and the tablet asks still", lambda: not requests("tablet"), 90.0)

			off("desk")
			up("phone", REQUESTS_PASSED="1")
			until("f: the phone asks about erin, whom the desk refused", lambda: not requests("phone"), 90.0)
			asks("fay", "Fay")
			until("f: the tablet has not fay's request", lambda: keys["fay"] in requests("tablet"), 60.0)
			asks("gus", "Gus")
			until("f: the phone has not gus's request", lambda: keys["gus"] in requests("phone"), 60.0)
			still("f: one is passed on at a time, and the tablet has two", lambda: keys["gus"] not in requests("tablet"), 25.0)
			does("phone", "remove request " + keys["fay"])
			took = until("f: the one before is answered, and the tablet has not gus's request", lambda: keys["gus"] in requests("tablet"), 90.0)
			print("livecheck: f: of two the second came %.1f s after the first was answered" % took)

			off("hal")
			up("hal", REQUEST_LIFE_S="6")
			asks("hal", "Hal")
			until("g: the phone has not hal's request", lambda: keys["hal"] in requests("phone"), 5.0)
			again = b"\x0b\xbb" + bytes.fromhex(keys["phone"]) + b"\x05carol"
			_, code, why = binary(socks["hal"], again)
			if not code or "may still answer" not in why:
				raise failed("g: asked anew while the last stands: %d %r" % (code, why))
			until("g: hal's request never ran out", lambda: int(said("hal", "list asked").split(",")[1]) < time.time(), 20.0)
			does("phone", "remove request " + keys["hal"])
			still("g: hal's request is refused, and shown", lambda: keys["hal"] not in requests("phone"), 3.0)
			_, code, why = binary(socks["hal"], again)
			if code:
				raise failed("g: not asked anew: %r" % why)
			took = until("g: hal asked anew, and the phone has it not", lambda: requests("phone").get(keys["hal"]) == "Hal", 5.0)
			print("livecheck: g: run out, and asked anew with no card: there after %.1f s" % took)

			his = does("bob", "get card bob").split(" ", 1)[1]
			off("bob")
			does("tablet", "remove contact bob")
			does("tablet", "add contact bob " + his)
			until("h: bob is asked anew, and not waited for, as one let in before: %r" % said("tablet", "list asked"),
			      lambda: keys["bob"] in said("tablet", "list asked"), 5.0)
			print("livecheck: h: removed and asked anew, one let in before is waited for")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if re.search(r"contact/(request|meet)|request", l)]
				print("livecheck: %s said of requests:\n  %s" % (who, "\n  ".join(there[-10:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a card's request on every device: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
