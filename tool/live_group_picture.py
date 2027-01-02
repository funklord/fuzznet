#!/usr/bin/env python3
"""A group's picture, at every member and on all their devices: sec 2265.

Over loopback, each daemon a machine of its own: alice's phone, which makes the
group, and her tablet, which joined by the phone's code; her contacts bob and carol,
who are no contacts of each other's. Bob is in the group from the start.

    a  chosen on the phone: on the tablet and at bob within 40 s, byte for byte, 48
       KiB of it, and each one's subscriber told `event picture GROUP`
    b  changed while bob is off: on the tablet, and at bob once he is back, within 100 s
    c  one who is no admin is refused, and one that says where it was taken, and
       nothing changes
    d  carol, who had none of it, has it within 100 s of being added
    e  the phone off, a second admin's word and bytes come from whoever is there: bob,
       made an admin, chooses, and carol has it from him, and the phone once back; carol, no
       contact of his, is put off once she has been answered 4 KB, and has the next all the same
    f  bob taken out: the next one comes to carol and the tablet and not to him
    g  carol leaves, and hers is let go; taken away on the phone, the tablet has none

Against a daemon that asks nobody for the bytes, a finds them on no other host; against one
that keeps a group's picture once it is left, g finds it at carol.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
import random
import re
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 780.0
WHO = ("phone", "tablet", "bob", "carol")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")
MOST = 49152


def jpeg(seed, size, extra=b""):
	"""A JPEG by its segments, `size` bytes of it, its scan made of `seed`."""
	head = (b"\xff\xd8\xff\xe0\x00\x10JFIF\0\1\1\0\0\1\0\1\0\0" + extra + b"\xff\xdb\0\4\1\2\xff\xc0\0\3\x08"
	        b"\xff\xda\0\3\1")
	return head + bytes((seed + i * 7) % 251 for i in range(size - len(head) - 2)) + b"\xff\xd9"


def binary(sock, msg):
	"""One request in binary: the answers before the STATUS, its code and its words."""
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(min(15.0, live_trim.left()))
	try:
		c.connect(sock)
		c.sendall(len(msg).to_bytes(2, "big") + msg)
		got, rows = b"", []
		while True:
			more = c.recv(65536)
			if not more:
				raise failed("a binary answer was cut short after %d row(s)" % len(rows))
			got += more
			while len(got) >= 2 and len(got) >= 2 + int.from_bytes(got[:2], "big"):
				n = int.from_bytes(got[:2], "big")
				one, got = got[2:2 + n], got[2 + n:]
				if one[0] == 0x13:
					return rows, one[1], one[3:].decode(errors="replace")
				rows.append(one)
	finally:
		c.close()


def give(sock, group, picture):
	"""It given to GROUP there, in its parts: the last STATUS's code and words."""
	draw = os.urandom(16)
	for at in range(0, len(picture), 8000):
		_, code, why = binary(sock, b"\x0b\x8f" + group + draw + len(picture).to_bytes(2, "big") + at.to_bytes(2, "big")
		                      + picture[at:at + 8000])
		if code:
			break
	return code, why


def picture_of(sock, group):
	"""The picture held there of GROUP, b"" for none, None while it does not answer."""
	try:
		rows, code, why = binary(sock, b"\x0b\x8b" + group + bytes(32))
	except (OSError, failed):
		return None
	if code:
		raise failed("a picture was refused: %s" % why)
	return b"".join(r[2 + 36:] for r in rows)


def main(argv):
	if len(argv) != 2:
		print("usage: live_group_picture.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(58500, 4, 60, 4)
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

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "grouppic-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def chosen(who, picture):
			code, why = give(socks[who], group, picture)
			if code:
				raise failed("%s would not give the group a picture of %d bytes: %s" % (who, len(picture), why))

		def comes(phase, picture, to, within):
			"""The group's picture at each of `to`: how long the slowest took."""
			began = time.monotonic()
			for who in to:
				until("%s: %s has not the picture, but %s bytes" % (phase, who, len(picture_of(socks[who], group) or b"")),
				      lambda: picture_of(socks[who], group) == picture, max(0.2, within - (time.monotonic() - began)))
				print("livecheck: %s: at %s after %.1f s" % (phase, who, time.monotonic() - began))

		def has_group(who):
			return said(who, "get epoch kin").endswith(" held")

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			for k in ("phone", "bob", "carol"):
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			alice = bytes.fromhex(keys["phone"])
			up("tablet")
			tablet = said("tablet", "get identity").split()[1]
			does("tablet", "add join " + does("phone", "add invite here").split()[1])
			until("the tablet never joined", lambda: said("tablet", "get identity").split()[2:3] == [keys["phone"]], 60.0)
			does("tablet", "set setting host net/address 127.0.0.1 " + port["tablet"])
			for k in ("bob", "carol"):
				card = does("phone", "get card alice").split(" ", 1)[1]
				does(k, "add contact alice " + card)
				until("the phone never kept %s's request" % k,
				      lambda: said("phone", "grant request %s %s" % (keys[k], k)) == "ok", 60.0)
			for k in WHO:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			group = bytes.fromhex(does("phone", "add group kin").split()[1])
			does("phone", "add member kin bob")
			for k in ("tablet", "bob"):
				until("setup: %s has not the group" % k, lambda: has_group(k), 100.0)
			heard = {k: subscriber(socks[k], k + "'s events") for k in WHO}

			first = jpeg(1, MOST)
			chosen("phone", first)
			comes("a", first, ("phone", "tablet", "bob"), 40.0)
			for k in ("phone", "tablet", "bob"):
				if "event picture " + group.hex() not in heard[k].lines_within(5.0):
					raise failed("a: %s's subscriber was not told of the group's picture" % k)

			started["bob"].stop()
			second = jpeg(2, 9000)
			chosen("phone", second)
			comes("b", second, ("tablet",), 40.0)
			up("bob")
			if picture_of(socks["bob"], group) not in (first, second):
				raise failed("b: bob, started again, has not the picture he had")
			comes("b", second, ("bob",), 100.0)

			code, why = give(socks["bob"], group, jpeg(3, 3000))
			if not code or "admin" not in why:
				raise failed("c: bob, no admin, gave the group a picture: %d %r" % (code, why))
			code, why = give(socks["phone"], group, jpeg(4, 3000, b"\xff\xe1\x00\x08Exif\0\0"))
			if not code or any(picture_of(socks[k], group) != second for k in ("phone", "tablet", "bob")):
				raise failed("c: one that says where it was taken was given to the group, or a refused one took its place")
			print("livecheck: c: bob is refused, and one that says where it was taken")

			if picture_of(socks["carol"], group) != b"":
				raise failed("d: carol, in no group, has its picture")
			does("phone", "add member kin carol")
			comes("d", second, ("carol",), 100.0)

			does("phone", "add admin kin bob")
			until("e: bob was not made an admin", lambda: "*" + keys["bob"] in said("bob", "get group kin"), 100.0)
			until("e: carol does not know bob for an admin", lambda: "*" + keys["bob"] in said("carol", "get group kin"), 100.0)
			started["phone"].stop()
			# BOB'S ROOM FOR A STRANGER MADE SMALL, sec 2283: 4 KB at once and 200 bytes a second.
			started["bob"].stop()
			os.environ["FZN_TUNE_ASKER_ROOM_KB"], os.environ["FZN_TUNE_ASKER_ROOM_A_SECOND"] = "4", "200"
			up("bob")
			del os.environ["FZN_TUNE_ASKER_ROOM_KB"], os.environ["FZN_TUNE_ASKER_ROOM_A_SECOND"]
			third = jpeg(5, 12345)
			chosen("bob", third)
			comes("e", third, ("bob", "carol"), 100.0)
			again = jpeg(7, 12000)
			chosen("bob", again)
			until("e: bob answered carol, no contact of his, as much as she asked for",
			      lambda: "has been answered as much as such a one is for now" in started["bob"].log(), 60.0)
			comes("e: past the room he had for her", again, ("carol",), 160.0)
			# A FILE NEEDS NO ROOM, sec 2316: she gives back what bob's word that it is here carried,
			# which shows that she is where she asks from. At 200 bytes a second it took an hour.
			plan = os.path.join(scratch, "plan")
			with open(plan, "wb") as f:
				f.write(random.Random(11).randbytes(700000))
			ref = does("bob", "put file " + plan).split()[1]
			root = ref[:64]
			does("bob", "add message @kin out %s attach %s plan.txt" % (os.urandom(16).hex(), root))
			until("e: carol never had the line of it", lambda: root in said("carol", "list message @kin"), 60.0)
			does("carol", "fetch file " + ref)
			until("e: carol never had a file of bob's whole, past the room he had for her",
			      lambda: said("carol", "get file %s check" % root).startswith("ok") and root in said("carol", "list file"), 60.0)
			print("livecheck: e: a file past that room, to one who shows where they are")
			third = again
			up("phone")
			comes("e", third, ("phone", "tablet"), 100.0)

			# AN ADMIN IS TAKEN OUT only once both have said that he is one no more.
			does("phone", "remove admin kin bob")
			does("bob", "remove admin kin " + keys["bob"])
			until("f: bob is an admin still", lambda: "*bob" not in said("phone", "get group kin"), 100.0)
			does("phone", "remove member kin bob")
			until("f: bob is in it still", lambda: "bob" not in said("phone", "get group kin"), 40.0)
			fourth = jpeg(6, 8000)
			chosen("phone", fourth)
			comes("f", fourth, ("tablet", "carol"), 100.0)
			ends = time.monotonic() + 70.0
			while time.monotonic() < ends:
				if picture_of(socks["bob"], group) == fourth:
					raise failed("f: bob, taken out, got the group's next picture")
				time.sleep(0.5)
			print("livecheck: f: bob, taken out, did not get the next one")

			does("carol", "remove group kin")
			until("g: carol left, and its picture is there still", lambda: picture_of(socks["carol"], group) == b"", 10.0)
			_, code, why = binary(socks["phone"], b"\x0b\x90" + group)
			if code:
				raise failed("g: taking it away was refused: %s" % why)
			comes("g", b"", ("phone", "tablet"), 40.0)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				said_there = [l for l in d.log().splitlines() if "picture" in l]
				print("livecheck: %s said of pictures:\n  %s" % (who, "\n  ".join(said_there[-12:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a group's picture at its members: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
