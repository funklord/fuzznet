#!/usr/bin/env python3
"""A person's picture, on all their devices and at their contacts: sec 2225.

Over loopback, each daemon a machine of its own: alice's phone and her tablet,
which joined by the phone's code and is no admin, and her contacts bob and carol.
A picture is given and read as a window does it, in binary.

    a  chosen on the tablet: on the phone and at bob and carol within 40 s, byte
       for byte, 48 KiB of it, and each one's subscriber told `event picture`
    b  changed on the phone: the same
    c  changed while bob is off: his once he is back, within 100 s
    d  taken away on the tablet: everybody has none
    e  one that says where it was taken, one too large and one that is no picture
       are refused, and nothing changes
    f  bob chooses one, the phone and the tablet have it; removed as a contact, his
       is gone from both, and alice's next one comes to carol and not to bob
    g  the tablet taken out: alice's next one comes to carol and not to the tablet

Against a daemon that tells nobody, a's contacts wait for the day's asking;
against one that keeps what a contact gave when they are removed, f finds it.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import os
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

live_trim.DEADLINE = time.monotonic() + 840.0
WHO = ("phone", "tablet", "bob", "carol")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")
OWN = bytes(32)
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


def give(sock, picture):
	"""It chosen there, in its parts: the last STATUS's code and words."""
	draw = os.urandom(16)
	for at in range(0, len(picture), 8000):
		_, code, why = binary(sock, b"\x0b\x8d" + draw + (len(picture) & 0xffff).to_bytes(2, "big") + at.to_bytes(2, "big")
		                      + picture[at:at + 8000])
		if code:
			break
	return code, why


def picture_of(sock, key=OWN):
	"""The picture held there of `key`, b"" for none, None while it does not answer."""
	try:
		rows, code, why = binary(sock, b"\x0b\x8b" + key + bytes(32))
	except (OSError, failed):
		return None
	if code:
		raise failed("a picture was refused: %s" % why)
	return b"".join(r[2 + 36:] for r in rows)


def main(argv):
	if len(argv) != 2:
		print("usage: live_picture.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(58200, 4, 60, 4)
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
			os.environ["FZN_MACHINE_ID"] = "picture-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def chosen(who, picture):
			code, why = give(socks[who], picture)
			if code:
				raise failed("%s would not take a picture of %d bytes: %s" % (who, len(picture), why))

		def comes(phase, picture, to, within):
			"""Alice's picture at each of `to`: how long the slowest took."""
			began = time.monotonic()
			for who in to:
				key = OWN if who in ("phone", "tablet") else alice
				until("%s: %s has not the picture, but %s bytes" % (phase, who, len(picture_of(socks[who], key) or b"")),
				      lambda: picture_of(socks[who], key) == picture, max(0.2, within - (time.monotonic() - began)))
				print("livecheck: %s: at %s after %.1f s" % (phase, who, time.monotonic() - began))

		def stays(phase, who, key, picture, seconds):
			ends = time.monotonic() + seconds
			while time.monotonic() < ends:
				if picture_of(socks[who], key) != picture:
					raise failed("%s: %s's picture there changed" % (phase, who))
				time.sleep(0.5)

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
			if give(socks["tablet"], jpeg(1, 20)[:18])[0] == 0:
				raise failed("setup: half a picture was taken")
			heard = {k: subscriber(socks[k], k + "'s events") for k in WHO}

			first = jpeg(1, MOST)
			chosen("tablet", first)
			comes("a", first, ("tablet", "phone", "bob", "carol"), 40.0)
			for k in WHO:
				want = "event picture " + ("own" if k in ("phone", "tablet") else keys["phone"])
				if want not in heard[k].lines_within(5.0):
					raise failed("a: %s's subscriber was not told %r" % (k, want))
			print("livecheck: a: chosen on the tablet, it is everywhere, and every subscriber was told")

			second = jpeg(2, 9000)
			chosen("phone", second)
			comes("b", second, ("tablet", "bob", "carol"), 40.0)

			started["bob"].stop()
			third = jpeg(3, 12345)
			chosen("phone", third)
			comes("c", third, ("tablet", "carol"), 40.0)
			# ASKING EACH FIVE SECONDS from here on, for f: not once a day.
			os.environ["FZN_TUNE_PICTURE_EVERY_S"] = "5"
			up("bob")
			os.environ.pop("FZN_TUNE_PICTURE_EVERY_S")
			# WHAT HE KEPT IS READ, by his own word: the next one may be here before he is asked.
			if picture_of(socks["bob"], alice) not in (second, third) \
			        or "the pictures of 1 person(s) are read; 0 would not read" not in started["bob"].log():
				raise failed("c: bob, started again, has not the picture he had")
			comes("c", third, ("bob",), 100.0)

			_, code, why = binary(socks["tablet"], b"\x0b\x8e")
			if code:
				raise failed("d: taking it away was refused: %s" % why)
			comes("d", b"", ("tablet", "phone", "bob", "carol"), 40.0)

			chosen("phone", third)
			comes("e", third, ("tablet", "bob", "carol"), 40.0)
			for what, bad in (("says where it was taken", jpeg(4, 3000, b"\xff\xe1\x00\x08Exif\0\0")),
			                  ("is too large", jpeg(4, MOST + 1)), ("is no picture", b"GIF89a" + bytes(300))):
				code, why = give(socks["phone"], bad)
				if not code:
					raise failed("e: one that %s was taken" % what)
				print("livecheck: e: one that %s is refused: %s" % (what, why))
			if picture_of(socks["phone"]) != third:
				raise failed("e: a refused picture took the place of the one before")

			bobs = jpeg(5, 7000)
			chosen("bob", bobs)
			bob = bytes.fromhex(keys["bob"])
			for k in ("phone", "tablet"):
				until("f: %s has not bob's picture" % k, lambda: picture_of(socks[k], bob) == bobs, 130.0)
			does("phone", "remove contact bob")
			until("f: bob's picture is still on the phone", lambda: picture_of(socks["phone"], bob) == b"", 5.0)
			until("f: bob's picture is still on the tablet", lambda: picture_of(socks["tablet"], bob) == b"", 100.0)
			fourth = jpeg(6, 8000)
			chosen("phone", fourth)
			comes("f", fourth, ("tablet", "carol"), 40.0)
			stays("f", "bob", alice, third, 75.0)
			if "refused: no longer a contact" not in started["bob"].log():
				raise failed("f: bob, no contact any more, asked for nothing, so nothing was refused him")
			print("livecheck: f: bob's gone with him, and alice's next one did not come to him")

			does("phone", "revoke peer " + tablet)
			fifth = jpeg(7, 8001)
			chosen("phone", fifth)
			comes("g", fifth, ("carol",), 40.0)
			stays("g", "tablet", OWN, fourth, 65.0)
			print("livecheck: g: the tablet, taken out, did not get the next one")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				said_there = [l for l in d.log().splitlines() if "contact/picture" in l]
				print("livecheck: %s said of pictures:\n  %s" % (who, "\n  ".join(said_there[-12:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a person's picture on their devices and at their contacts: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
