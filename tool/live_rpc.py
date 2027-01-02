#!/usr/bin/env python3
"""The typed client against a running node: `make livecheck`, sec 1098.

    a  a fresh host's fuzznetd answers every fzn_rpc_ call rpc_probe makes, and
       each answer parses: the client's grammar is the daemon's
    b  named objects asked in binary (sec 1152), in bytes written here rather
       than by the client: `get` answers the row the text verb reads, and
       `list` a row each then a STATUS ok -- so the probe's object calls are
       known to have a binary node to speak to, not only a text one
    c  every conversation's newest line and count asked in binary (sec 1155),
       in bytes written here: as many rows as the text verbs' totals, then ok
    d  the lines asked in binary (sec 1159): a line written to the probe's
       group, everyone's lines the text listing's by id and in order, then
       ok, and the group's own asked by its key, marked a group's
    e  a line sent in binary (sec 1161) to that group by its key, taken with
       a STATUS ok and then listed by the text verb by its text, under the
       members' id (sec 1285)
    f  this user's contacts in binary (sec 1162): a contact added, and as many
       rows as `list contact` counts, the contact among them by name and key
    g  a contact added, renamed and removed in binary (sec 1167), each
       answered ok and seen by `list contact`
    h  the contact requests in binary (sec 1169): as many rows as `list
       request` counts, then ok; a grant and a refusal of a key no request
       came from each refused in the node's words
    i  this user's groups in binary (sec 1170): as many rows as `list group`
       counts, the probe's group among them by name, then ok
    j  a file's acts in binary (sec 1303): a file put is shared with every
       contact (ok), its shares one row saying so, then ok; a share with a
       name that is no contact refused in the node's words, never as
       malformed; described in bytes, a name with a space listed by `list
       catalog` (sec 1309); the file removed (ok), and the text verb no
       longer has it
    k  a governance act in binary (sec 1305): `set quorum 1` on the estate's
       one root answered ok, and `add root` with a key that is no key
       refused in the verb's words, never as malformed
    l  a setting in binary (sec 1306): `message/unsend` read as its default,
       set with the client's spelling `true` (ok) and read back `on` as this
       host's own, as `get setting here` says it; cleared, the default again;
       a key nobody declared refused in words
    m  conversations muted (sec 1766): three by `message/mute/`, one said `off`,
       and `list muted` naming the three, from the third the third alone; not a
       thing the estate sets; one unmuted, gone from the list;
       and one muted for a time, gone from it by itself (sec 2153)
    p  a fresh device joins a fresh root through the typed client (sec 2048):
       asked with its name and address, let in, and the approval installed --
       no step asked as a verb -- and it then serves under the root's user
    q  one setting of every host asked at once (sec 2355): the groups of the root
       and of the device joined in one ask, and the fuzznet the root runs, which
       it said by itself; a key that is none refused

rpc_test checks the client against the grammar it believes, over a scripted
node; this checks the belief. A verb renamed or a field moved on the daemon's
side fails here by the call's name.

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, the daemon in its own
process group, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 90.0

OBJECTS = 0x15  # FZN_CMD_OBJECTS, wire/cmd.h
MESSAGES = 0x0A  # FZN_CMD_MESSAGES
CONTACTS = 0x0B  # FZN_CMD_CONTACTS
GROUPS = 0x0D    # FZN_CMD_GROUPS
STATUS = 0x13   # FZN_CMD_STATUS
IDENTITY = 0x20  # FZN_CMD_IDENTITY, the local leg's alone (sec 2002)
FILES = 0x01    # FZN_CMD_FILES
MEMBERS = 0x09  # FZN_CMD_MEMBERS
SETTINGS = 0x18  # FZN_CMD_SETTINGS


def binary(sock_path, msg):
	"""MSG framed and sent on its own connection; every framed answer, until the
	node closes."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(10.0)
	s.connect(sock_path)
	try:
		s.sendall(len(msg).to_bytes(2, "big") + msg)
		s.shutdown(socket.SHUT_WR)
		buf = b""
		while True:
			got = s.recv(65536)
			if not got:
				break
			buf += got
	finally:
		s.close()
	out = []
	while buf:
		n = int.from_bytes(buf[:2], "big")
		if n == 0 or len(buf) < 2 + n:
			raise failed("b: an answer cut short: %r" % buf[:40])
		out.append(buf[2:2 + n])
		buf = buf[2 + n:]
	return out


def row(m):
	"""A row message's name, value and allowed words."""
	if len(m) < 3 or m[0] != OBJECTS or m[1] != 0x85:
		raise failed("b: not a row: %r" % m[:16])
	at = 2
	n = m[at]
	name = m[at + 1:at + 1 + n]
	at += 1 + n
	n = m[at]
	value = m[at + 1:at + 1 + n]
	at += 1 + n + 8 + 32
	n = m[at]
	return name.decode(), value.decode(), m[at + 1:at + 1 + n].decode()


def main(argv):
	if len(argv) != 3:
		print("usage: live_rpc.py PATH_TO_FUZZNETD PATH_TO_RPC_PROBE", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	probe = os.path.abspath(argv[2])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "s")
		sock = os.path.join(sock_dir, "s")
		os.mkdir(store)
		d = None
		joining = []
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "s0", store, sock)
			r = subprocess.run([probe, sock], capture_output=True, text=True, timeout=60)
			if r.returncode != 0:
				raise failed("a: rpc_probe answered %d:\n%s" % (r.returncode, r.stderr.rstrip()))
			print("livecheck: a: %s" % r.stdout.strip())

			# b: the same object, asked in bytes.
			text = ask(sock, "get object probe_lamp").split()
			got = binary(sock, bytes([OBJECTS, 0x82, 10]) + b"probe_lamp")
			if len(got) != 1 or row(got[0])[:2] != ("probe_lamp", text[1]):
				raise failed("b: a binary get answered %r where the text verb said %r" % (got, text))
			got = binary(sock, bytes([OBJECTS, 0x83]))
			names = [row(m)[0] for m in got[:-1]]
			if not got or got[-1][:2] != bytes([STATUS, 0]) or "probe_lamp" not in names:
				raise failed("b: a binary list answered %r" % got)
			got = binary(sock, bytes([OBJECTS, 0x82, 6]) + b"nobody")
			if got != [bytes([STATUS, 0, 0])]:
				raise failed("b: a binary get of nothing answered %r" % got)
			print("livecheck: b: in binary, probe_lamp read %s as the text verb does, and a"
			      " list of %d ended with ok" % (text[1], len(names)))

			# c: the conversation list's two listings, in bytes.
			for op, verb, row_op in ((0x80, "newest", 0x82), (0x81, "unread", 0x83)):
				total = int(ask(sock, "list message " + verb).split()[1])
				got = binary(sock, bytes([MESSAGES, op]))
				rows = [m for m in got[:-1] if m[:2] == bytes([MESSAGES, row_op])]
				if not got or got[-1][:2] != bytes([STATUS, 0]) or len(rows) != len(got) - 1 \
				   or len(rows) != total or (verb == "newest" and total < 1):
					raise failed("c: %s in binary answered %d message(s) where the text verb"
					             " counts %d: %r" % (verb, len(got), total, got[:3]))
			print("livecheck: c: newest and unread in binary, as many rows as the text verbs count"
			      " (the probe's group among them)")

			# d: the lines, in bytes, against the text listing's.
			said = ask(sock, "add message @probe_crew out " + "d1" * 16 + " hello")
			if not said.startswith("ok"):
				raise failed("d: a line to the probe's group was not written: %r" % said)
			text = ask(sock, "list message").split()
			shown = int(text[2])
			ids = [item.split(",")[2] for item in text[4:4 + shown]]
			got = binary(sock, bytes([MESSAGES, 0x84, 0]) + bytes(32) + bytes(4) + (20).to_bytes(2, "big"))
			rows = [m for m in got[:-1] if m[:2] == bytes([MESSAGES, 0x85])]
			if shown < 1 or not got or got[-1][:2] != bytes([STATUS, 0]) or len(rows) != len(got) - 1 \
			   or [m[34:50].hex() for m in rows] != ids:
				raise failed("d: everyone's lines in binary were %r where the text listing has %r"
				             % ([m[34:50].hex() for m in rows], ids))
			mine = binary(sock, bytes([MESSAGES, 0x84, 1]) + rows[0][2:34] + bytes(4)
			              + (20).to_bytes(2, "big"))
			if len(mine) != 2 or mine[0][34:50].hex() != ids[0] or mine[0][50] != 1:
				raise failed("d: the group's lines asked by its key answered %r" % mine)
			print("livecheck: d: %d line(s) in binary, the text listing's by id and in order, and"
			      " the group's own asked by its key" % shown)

			# e: a line sent in bytes, read back by the verb.
			got = binary(sock, bytes([MESSAGES, 0x86]) + rows[0][2:34] + bytes([0xe1] * 16) + bytes(33)
			             + (5).to_bytes(2, "big") + b"howdy")
			listed = ask(sock, "list message")
			# LISTED UNDER THE MEMBERS' ID, sec 1285, not the id it was written
			# under: a group's own line is listed as every member files it.
			if got != [bytes([STATUS, 0, 0])] or "howdy" not in listed:
				raise failed("e: a line sent in binary answered %r and listed %r" % (got, listed[:200]))
			print("livecheck: e: a line sent in binary to the group by its key, and listed by the verb")

			# f: the contacts, in bytes, against the text listing's.
			pal = "5a" * 32
			said = ask(sock, "add contact probe_pal " + pal)
			if not said.startswith("ok"):
				raise failed("f: a contact was not added: %r" % said)
			total = int(ask(sock, "list contact").split()[1])
			got = binary(sock, bytes([CONTACTS, 0x80]))
			rows = [m for m in got[:-1] if m[:2] == bytes([CONTACTS, 0x81])]
			named = [(m[36:36 + m[35]].decode(), m[2:34].hex()) for m in rows]
			if not got or got[-1][:2] != bytes([STATUS, 0]) or len(rows) != len(got) - 1 \
			   or len(rows) != total or ("probe_pal", pal) not in named:
				raise failed("f: contacts in binary were %r where the text verb counts %d" % (named, total))
			print("livecheck: f: %d contact(s) in binary, as many as the text verb counts, probe_pal"
			      " by name and key" % total)

			# g: a contact added, renamed and removed, in bytes.
			two = bytes([0x6b] * 32)
			for msg, want, what in (
			        (bytes([CONTACTS, 0x82]) + two + bytes([9]) + b"probe_two", "probe_two,", "added"),
			        (bytes([CONTACTS, 0x82]) + two + bytes([9]) + b"probe_new", "probe_new,", "renamed"),
			        (bytes([CONTACTS, 0x83]) + two, None, "removed")):
				got = binary(sock, msg)
				listed = ask(sock, "list contact")
				shown = want in listed if want else ("6b" * 32) not in listed
				if not got or got[-1][:2] != bytes([STATUS, 0]) or not shown:
					raise failed("g: a contact %s in binary answered %r and listed %r"
					             % (what, got, listed[:200]))
			print("livecheck: g: a contact added, renamed and removed in binary, each seen by the"
			      " text verb")

			# h: the requests, in bytes.
			total = int(ask(sock, "list request").split()[1])
			got = binary(sock, bytes([CONTACTS, 0x85]))
			rows = [m for m in got[:-1] if m[:2] == bytes([CONTACTS, 0x86])]
			if not got or got[-1][:2] != bytes([STATUS, 0]) or len(rows) != total:
				raise failed("h: the requests in binary were %r where the text verb counts %d"
				             % (got, total))
			nobody = bytes([0x7a] * 32)
			for msg, what in ((bytes([CONTACTS, 0x87]) + nobody + bytes([3]) + b"zed", "let in"),
			                  (bytes([CONTACTS, 0x88]) + nobody, "turned away")):
				got = binary(sock, msg)
				if len(got) != 1 or got[0][:2] != bytes([STATUS, 3]) or b"no request" not in got[0]:
					raise failed("h: a key no request came from %s answered %r" % (what, got))
			print("livecheck: h: %d request(s) in binary as the text verb counts, and a key with"
			      " none refused both ways" % total)

			# i: the groups, in bytes.
			total = int(ask(sock, "list group").split()[1])
			got = binary(sock, bytes([GROUPS, 0x80]))
			rows = [m for m in got[:-1] if m[:2] == bytes([GROUPS, 0x81])]
			names = [m[48:48 + m[47]].decode() for m in rows]
			if not got or got[-1][:2] != bytes([STATUS, 0]) or len(rows) != total or total < 1 \
			   or "probe_crew" not in names:
				raise failed("i: the groups in binary were %r where the text verb counts %d"
				             % (names, total))
			print("livecheck: i: %d group(s) in binary as the text verb counts, probe_crew among"
			      " them" % total)

			# j: a file's acts, in bytes (sec 1303).
			path = os.path.join(scratch, "probe.bin")
			with open(path, "wb") as f:
				f.write(os.urandom(3000))
			put = ask(sock, "put file %s" % path).split()
			if len(put) < 2 or put[0] != "ok":
				raise failed("j: put file answered %r" % put)
			root = bytes.fromhex(put[1][:64])
			got = binary(sock, bytes([FILES, 0x86]) + root + bytes([1, 0]))
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("j: a share with every contact in binary answered %r" % got)
			got = binary(sock, bytes([FILES, 0x87]) + root)
			if len(got) != 2 or got[0][:3] != bytes([FILES, 0x88, 0]) or got[1][:2] != bytes([STATUS, 0]):
				raise failed("j: the shares in binary were %r" % got)
			got = binary(sock, bytes([FILES, 0x86]) + root + bytes([1, 6]) + b"nobody")
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] in (0, 2):
				raise failed("j: a share with no contact in binary answered %r" % got)
			# DESCRIBED IN BINARY, sec 1309: a name holding a space, raw in the
			# bytes and escaped by the node as the verb reads it.
			got = binary(sock, bytes([FILES, 0x89]) + root + bytes([4]) + b"name" + (14).to_bytes(2, "big")
			             + b"probe file.bin")
			listed = ask(sock, "list catalog %s" % root.hex())
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]) or "probe%20file.bin" not in listed:
				raise failed("j: a file described in binary answered %r, listed %r" % (got, listed[:200]))
			got = binary(sock, bytes([FILES, 0x85]) + root)
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("j: a file removed in binary answered %r" % got)
			still = ask(sock, "get file %s" % root.hex())
			if still.startswith("ok"):
				raise failed("j: the file removed in binary is still answered %r" % still)
			print("livecheck: j: a file shared, its shares listed, a stranger refused and the file"
			      " removed, in binary")

			# k: a governance act, in bytes (sec 1305).
			got = binary(sock, bytes([MEMBERS, 0x98, 2, 0, 1]) + b"1")
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("k: set quorum 1 in binary answered %r" % got)
			got = binary(sock, bytes([MEMBERS, 0x98, 0, 0, 2]) + b"zz")
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] in (0, 2):
				raise failed("k: add root with no key in binary answered %r" % got)
			print("livecheck: k: a quorum set in binary, and a root that is no key refused in the"
			      " verb's words")

			# k2: MORE VOTES THAN ONE REPLY OF THE VERB HOLDS, sec 2420: each listed in binary,
			# once. Seven were, and not a word of the rest.
			away_keys = ["%064x" % (0xabc000 + i) for i in range(9)]
			for gone in away_keys:
				got = ask(sock, "revoke peer " + gone)
				if not got.startswith("ok"):
					raise failed("k2: a vote against %s was answered %r" % (gone[-6:], got))
			got = binary(sock, bytes([MEMBERS, 0x8e]))
			if got[-1][:2] != bytes([STATUS, 0]):
				raise failed("k2: the votes in binary answered %r" % got[-1])
			counted = [sum(bytes.fromhex(gone) in m for m in got) for gone in away_keys]
			if counted != [1] * 9:
				raise failed("k2: nine votes cast, the binary list holds them %r times" % counted)
			print("livecheck: k2: nine votes, more than a reply of the verb holds, listed in binary")

			# l: a setting, in bytes (sec 1306).
			key = b"message/unsend"
			def value():
				got = binary(sock, bytes([SETTINGS, 0x86, len(key)]) + key)
				if len(got) != 2 or got[0][:2] != bytes([SETTINGS, 0x87]) or got[1][:2] != bytes([STATUS, 0]):
					raise failed("l: the setting's value in binary was %r" % got)
				return got[0][2], got[0][6:6 + int.from_bytes(got[0][4:6], "big")].decode()
			if value() != (0, "off"):
				raise failed("l: message/unsend unset read %r, not the default" % (value(),))
			got = binary(sock, bytes([SETTINGS, 0x88, 0, len(key)]) + key + (4).to_bytes(2, "big") + b"true")
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("l: message/unsend set in binary answered %r" % got)
			here = ask(sock, "get setting here message/unsend")
			if value() != (1, "on") or not here.startswith("ok host ") or not here.endswith(" on"):
				raise failed("l: set in binary read %r where the verb says %r" % (value(), here))
			got = binary(sock, bytes([SETTINGS, 0x88, 1, len(key)]) + key + bytes(2))
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]) or value() != (0, "off"):
				raise failed("l: cleared in binary answered %r and read %r" % (got, value()))
			got = binary(sock, bytes([SETTINGS, 0x86, 7]) + b"no/such")
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] in (0, 2):
				raise failed("l: a key nobody declared answered %r" % got)
			print("livecheck: l: a setting read, set and cleared in binary, as the verb reads it")

			# m: the conversations muted here (sec 1766).
			muted = ["%048x" % (n + 1) for n in range(3)]
			if ask(sock, "list muted") != "ok 0 0":
				raise failed("m: %r muted before anything was" % ask(sock, "list muted"))
			for name in muted:
				said = ask(sock, "set setting host message/mute/%s on" % name)
				if not said.startswith("ok"):
					raise failed("m: muting one answered %r" % said)
			if not ask(sock, "set setting host message/mute/%048x off" % 9).startswith("ok"):
				raise failed("m: one said not muted was refused")
			got = ask(sock, "list muted").split()
			if got[:3] != ["ok", "3", "0"] or sorted(got[3:]) != muted:
				raise failed("m: three muted are listed as %r" % got)
			if len(ask(sock, "list muted 2").split()) != 4:
				raise failed("m: from the third on is %r" % ask(sock, "list muted 2"))
			if ask(sock, "set setting estate message/mute/%s on" % muted[0]).startswith("ok"):
				raise failed("m: a conversation was muted for every device")
			if not ask(sock, "remove setting host message/mute/%s" % muted[0]).startswith("ok") \
			        or ask(sock, "list muted").split()[:2] != ["ok", "2"]:
				raise failed("m: one unmuted is still listed: %r" % ask(sock, "list muted"))
			# KEPT AT THE TOP AND MARKED UNREAD, sec 2145: each its own list, in
			# words and in binary; a mark nobody knows refused.
			for noun, part, what in (("pinned", "pin", 0), ("marked", "unread", 1)):
				key = "%048x" % (0x70 + what)
				got = binary(sock, bytes([10, 168, what]) + bytes.fromhex(key) + bytes([1]))
				if got != [bytes([STATUS, 0])] and (len(got) != 1 or got[0][:2] != bytes([STATUS, 0])):
					raise failed("m: marking %s in binary answered %r" % (noun, got))
				if ask(sock, "list " + noun).split() != ["ok", "1", "0", key]:
					raise failed("m: %s is %r" % (noun, ask(sock, "list " + noun)))
				got = binary(sock, bytes([10, 169, what]))
				if len(got) != 2 or got[0] != bytes([10, 161]) + bytes.fromhex(key):
					raise failed("m: %s in binary is %r" % (noun, got))
				if ask(sock, "set setting estate message/%s/%s on" % (part, key)).startswith("ok"):
					raise failed("m: %s for every device" % noun)
				# LET GO TWICE: the second has nothing to let go, and is no error.
				for _ in range(2):
					got = binary(sock, bytes([10, 168, what]) + bytes.fromhex(key) + bytes([0]))
					if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
						raise failed("m: %s let go answered %r" % (noun, got))
				if ask(sock, "list " + noun) != "ok 0 0":
					raise failed("m: let go and still %s" % noun)
			got = binary(sock, bytes([10, 169, 7]))
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] == 0:
				raise failed("m: a mark nobody knows was listed: %r" % got)
			# FOR A TIME, sec 2153: asked for a length, listed with what is left,
			# and gone from both lists once it has passed with nobody asking; one
			# made by a clock far ahead of this one is none; a length past a year
			# and a time that does not read refused.
			key = bytes.fromhex("%048x" % 0x80)
			said = binary(sock, bytes([10, 176]) + key + struct.pack(">I", 3600))
			if len(said) != 1 or said[0][:2] != bytes([STATUS, 0]):
				raise failed("m: muting for an hour answered %r" % said)
			rows = {r[2:26]: struct.unpack(">I", r[26:])[0] for r in binary(sock, bytes([10, 177]))[:-1]}
			if not 3540 <= rows.get(key, 0) <= 3600 or rows.get(bytes.fromhex(muted[1])) != 0:
				raise failed("m: the mutes with what is left: %r" % rows)
			if key.hex() not in ask(sock, "list muted").split():
				raise failed("m: one muted for an hour is not muted")
			said = binary(sock, bytes([10, 176]) + key + struct.pack(">I", 2))
			ends = time.monotonic() + 2
			if len(said) != 1 or said[0][:2] != bytes([STATUS, 0]) or key.hex() not in ask(sock, "list muted").split():
				raise failed("m: muting for two seconds: %r, %r" % (said, ask(sock, "list muted")))
			while key.hex() in ask(sock, "list muted").split() and time.monotonic() < ends + 20:
				time.sleep(0.1)
			if time.monotonic() < ends - 1 or key.hex() in ask(sock, "list muted") or key.hex() in ask(sock, "list mutes"):
				raise failed("m: a mute of two seconds ended early, or never")
			far = "set setting host message/mute/%s until %d for 60" % (key.hex(), time.time() + 86400)
			if not ask(sock, far).startswith("ok") or key.hex() in ask(sock, "list muted"):
				raise failed("m: a minute's mute with a day to go stands")
			said = binary(sock, bytes([10, 176]) + key + struct.pack(">I", 31622401))
			if len(said) != 1 or said[0][1] == 0 \
			   or ask(sock, "set setting host message/mute/%s tomorrow" % key.hex()).startswith("ok"):
				raise failed("m: a mute for ever and a day was taken: %r" % said)
			# ON EVERY HOST OF THIS USER'S OR ON THIS ONE ALONE, sec 2180: which of
			# the muted are this one's; the later of the two words heard here, a
			# host told to be heard staying so until the user mutes it again; and
			# lifted for all, this one's own with it.
			key = "%048x" % 0x81
			def mutes(what, muted_so, here_so):
				got = [key in ask(sock, "list " + noun).split()[3:] for noun in ("muted", "muted-here")]
				rows = [r[2:26].hex() for r in binary(sock, bytes([10, 171]))[:-1]]
				if got != [muted_so, here_so] or (key in rows) != here_so:
					raise failed("m: %s: muted and muted here are %r, in binary %r" % (what, got, rows))
			own, every = "message/mute/" + key, "message/muteall/" + key
			for bad in ("set mute", "set mute 77", "set mute %s for" % key, "set mute %s for 0" % key,
			            "set mute %s for 31622401" % key, "set mute %s till 5" % key, "remove mute %s now" % key):
				if not ask(sock, bad).startswith("malformed"):
					raise failed("m: %r answered %r" % (bad, ask(sock, bad)))
			if ask(sock, "remove mute " + key) != "ok unchanged":
				raise failed("m: one not muted was unmuted")
			for ask_it, want in (("set mute %s for 3600" % key, (True, False)),
			                     ("remove setting host " + own, (False, False)),
			                     ("set mute " + key, (True, False)),
			                     ("set setting host %s off" % own, (False, False)),
			                     ("set setting host %s on" % own, (True, True)),
			                     ("remove mute " + key, (False, False)),
			                     ("set mute " + key, (True, False)),
			                     ("set setting host %s until 5 for 5" % own, (False, False)),
			                     ("remove mute " + key, (False, False)),
			                     ("set setting host %s on" % own, (True, True)),
			                     ("set setting host %s on" % every, (True, False)),
			                     ("remove setting host " + every, (True, True)),
			                     ("remove mute " + key, (False, False))):
				if not ask(sock, ask_it).startswith("ok"):
					raise failed("m: %r answered %r" % (ask_it, ask(sock, ask_it)))
				mutes(ask_it, *want)
			for on, for_s, want in ((1, 3600, (True, False)), (0, 0, (False, False))):
				got = binary(sock, bytes([10, 170]) + bytes.fromhex(key) + bytes([on]) + struct.pack(">I", for_s))
				if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
					raise failed("m: muted on every host in binary answered %r" % got)
				mutes("in binary, %d" % on, *want)
				rows = {r[2:26].hex(): struct.unpack(">I", r[26:])[0] for r in binary(sock, bytes([10, 177]))[:-1]}
				if on and not 3540 <= rows.get(key, 0) <= 3600:
					raise failed("m: what is left of a mute of every host: %r" % rows)
			print("livecheck: m: the conversations muted on this host, listed in one ask, by its own mute and by the user's")

			# m2: PUT AWAY, sec 2168: out of the list until somebody else says
			# something in it. Of a conversation that is here, by this user; ended
			# by keeping it at the top, and ending that; a muted one stays away,
			# and muting one that came back does not hide it again.
			who, short = "c7" * 32, "c7" * 24
			lines = [0]

			def line(direction, text, at=None):
				lines[0] += 1
				got = ask(sock, "add message %s %s %032x at %d %s"
				          % (who, direction, 0x216800 + lines[0], at or 1700000000000 + lines[0] * 1000, text))
				if not got.startswith("ok"):
					raise failed("m2: fixture: a line %s answered %r" % (direction, got))
				return "%032x" % (0x216800 + lines[0])

			def away(want, what):
				got = ask(sock, "list away").split()
				if got != (["ok", "1", "0", short] if want else ["ok", "0", "0"]):
					raise failed("m2: %s: %r" % (what, got))

			def put(on, key=who):
				got = ask(sock, "%s away %s" % ("set" if on else "remove", key))
				if got != "ok":
					raise failed("m2: %s answered %r" % ("putting it away" if on else "bringing it back", got))

			if not ask(sock, "set away " + who).startswith("error no conversation"):
				raise failed("m2: a key nobody has was put away: %r" % ask(sock, "set away " + who))
			if not ask(sock, "add contact putaway " + who).startswith("ok"):
				raise failed("m2: fixture: the contact was not added")
			for bad in ("set away " + short, "set away", "remove away 77", "set away " + "C7" * 32, "set away %s on" % who):
				if not ask(sock, bad).startswith("malformed"):
					raise failed("m2: %r answered %r" % (bad, ask(sock, bad)))
			if ask(sock, "remove away " + who) != "ok unchanged":
				raise failed("m2: one not put away was brought back: %r" % ask(sock, "remove away " + who))
			first = line("in", "hello")
			put(1)
			away(1, "put away, with a line in it already")
			line("out", "a%20line%20of%20one's%20own")
			line("in", "fzn:react/%s%%20ok" % first)
			away(1, "after one's own line and their reaction")
			line("in", "late", 1600000000000)
			away(1, "after a line written long before it was put away")
			line("in", "news")
			away(0, "after somebody else's line")
			put(1)
			away(1, "put away again")
			put(0, short)
			away(0, "brought back")
			# IN BINARY, as the verbs.
			got = binary(sock, bytes([10, 179]) + bytes.fromhex(who) + bytes([1]))
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("m2: put away in binary answered %r" % got)
			got = binary(sock, bytes([10, 189]))
			if len(got) != 2 or got[0] != bytes([10, 161]) + bytes.fromhex(short):
				raise failed("m2: what is put away in binary is %r" % got)
			got = binary(sock, bytes([10, 179]) + bytes.fromhex(who) + bytes([0]))
			if len(got) != 1 or got[0][:2] != bytes([STATUS, 0]):
				raise failed("m2: brought back in binary answered %r" % got)
			away(0, "brought back in binary")
			# WHAT BROUGHT IT BACK, LET GO: it is back by a word of its own, which a
			# host that never held the line hears too, sec 2180.
			for how in ("all", "in"):
				put(1)
				ident = line("in", "gone%20again")
				away(0, "a line about to be let go")
				got = ask(sock, "remove message %s here %s" % (who, how if how == "all" else "in " + ident))
				if not got.startswith("ok") or " back%20" not in ask(sock, "get setting here message/away/" + short):
					raise failed("m2: %r: the line that brought it back is gone and nothing says so: %r"
					             % (got, ask(sock, "get setting here message/away/" + short)))
				away(0, "the line that brought it back let go")
			# AT THE TOP OR AWAY, the later word.
			pin, mute = "message/pin/" + short, "message/mute/" + short
			ask(sock, "set setting host %s on" % pin)
			put(1)
			if ask(sock, "list pinned") != "ok 0 0" or not ask(sock, "get setting here " + pin).endswith(" off"):
				raise failed("m2: put away and still at the top: %r" % ask(sock, "list pinned"))
			ask(sock, "set setting host %s on" % pin)
			away(0, "kept at the top")
			if ask(sock, "list pinned").split() != ["ok", "1", "0", short]:
				raise failed("m2: kept at the top, it is not: %r" % ask(sock, "list pinned"))
			# MUTED, it stays; the mute lifted, what was said brings it back.
			put(1)
			ask(sock, "set setting host %s on" % mute)
			line("in", "muted%20news")
			away(1, "muted, and somebody else's line")
			ask(sock, "remove setting host " + mute)
			away(0, "unmuted after somebody else's line")
			ask(sock, "set setting host %s on" % mute)
			away(0, "muted after it came back")
			ask(sock, "remove setting host " + mute)
			# CLEARED WHILE AWAY, sec 2159, it is away still, and comes back by a
			# line as before; marked unread by hand, it is where it was.
			put(1)
			if not ask(sock, "remove message %s here all" % who).startswith("ok"):
				raise failed("m2: fixture: clearing it answered %r" % ask(sock, "remove message %s here all" % who))
			away(1, "cleared while it was away")
			ask(sock, "set setting host message/unread/%s on" % short)
			away(1, "marked unread by hand")
			ask(sock, "remove setting host message/unread/" + short)
			line("in", "after%20it%20was%20cleared")
			away(0, "cleared, and then somebody else's line")
			# A GROUP MUTED AND PUT AWAY comes back by a line that names this user,
			# as they are told of it though it is muted: by no other, not where
			# they chose not to be told, and it is back when that line is read.
			made = ask(sock, "add group awaycrew").split()
			me = ask(sock, "get identity").split()
			if made[:1] != ["ok"] or me[:1] != ["ok"]:
				raise failed("m2: fixture: a group: %r, %r" % (made, me))
			crew = [w.split(",")[2] for w in ask(sock, "list group").split()[3:] if w.startswith("awaycrew,")]
			if len(crew) != 1:
				raise failed("m2: fixture: the group's id: %r" % ask(sock, "list group"))
			crew, contact = crew[0], who
			who, short, mute = "@" + crew, crew[:48], "message/mute/" + crew[:48]
			named = "message/named/" + crew[:48]
			nabs = "@nabs%%20come%%20fzn:names/0101000005%s" % me[2][:32]
			line("in", "hello%20all")
			put(1, crew)
			ask(sock, "set setting host %s on" % mute)
			line("in", "chatter")
			away(1, "a muted group, and a line that names nobody")
			line("in", nabs.replace(me[2][:32], "ab" * 16))
			away(1, "a muted group, and a line that names another")
			ask(sock, "set setting host %s off" % named)
			at = line("in", nabs)
			away(1, "named in a muted group, and not to be told of it")
			ask(sock, "remove setting host " + named)
			away(0, "named in a muted group")
			if not ask(sock, "set message @awaycrew read " + at).startswith("ok"):
				raise failed("m2: fixture: the line was not read")
			line("in", "chatter")
			away(0, "named in a muted group, and that line read")
			put(1, crew)
			away(1, "put away again after it")
			line("in", "chatter")
			away(1, "put away again, and a line that names nobody")
			line("in", nabs)
			away(0, "named once more")
			ask(sock, "remove setting host " + mute)
			who = contact
			print("livecheck: m2: a conversation put away until somebody else says something in it, and a"
			      " muted group until a line names this user")

			# n: this host's identity and its prekey in binary, as the verbs say them
			# (sec 2002); a reset guarded by a key that is no host's refused, the
			# host still serving.
			words = ask(sock, "get identity").split()
			got = binary(sock, bytes([IDENTITY, 0x80]))
			if len(words) != 3 or len(got) != 2 or got[0][:2] != bytes([IDENTITY, 0x81]) \
			        or got[0][2:].hex() != words[1] + words[2] or got[1][:2] != bytes([STATUS, 0]):
				raise failed("n: the identity in binary answered %r where the verb said %r" % (got, words))
			words = ask(sock, "get prekey").split()
			got = binary(sock, bytes([IDENTITY, 0x82]))
			if len(got) != 2 or got[0][:2] != bytes([IDENTITY, 0x83]) or got[0][2:].hex() != words[1]:
				raise failed("n: the prekey in binary answered %r where the verb said %r" % (got[:1], words))
			got = binary(sock, bytes([IDENTITY, 0x84]) + bytes(32))
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] == 0 \
			        or not ask(sock, "get identity").startswith("ok"):
				raise failed("n: a reset with a key that is no host's answered %r" % got)
			print("livecheck: n: the identity and the prekey read in binary as the verbs say them,"
			      " and a reset for no host refused")

			# o: another host's setting in binary, answered as the verb answers the
			# same for a second host (sec 2002), then cleared both ways.
			one, two = "a5" * 32, "b6" * 32
			said = ask(sock, "set setting host=%s host/unlinked on" % one)
			got = binary(sock, bytes([SETTINGS, 0x96]) + bytes.fromhex(two) + bytes([0, 13]) + b"host/unlinked"
			             + bytes([0, 2]) + b"on")
			if len(got) != 1 or got[0][0] != STATUS or (got[0][1] == 0) != said.startswith("ok"):
				raise failed("o: a host's setting in binary answered %r where the verb said %r" % (got, said))
			gone = binary(sock, bytes([SETTINGS, 0x96]) + bytes.fromhex(two) + bytes([1, 13]) + b"host/unlinked"
			              + bytes([0, 0]))
			left = ask(sock, "remove setting host=%s host/unlinked" % one)
			if len(gone) != 1 or gone[0][0] != STATUS or (gone[0][1] == 0) != left.startswith("ok"):
				raise failed("o: a host's setting cleared in binary answered %r where the verb said %r" % (gone, left))
			print("livecheck: o: another host's setting set and cleared in binary as the verb answers it (%s)"
			      % ("ok" if said.startswith("ok") else "refused"))

			# p: a fresh device joins a fresh root, every step in binary.
			base = free_slot(54200, 2, 200, 2)
			socks = []
			for k, tag in enumerate(("p-root", "p-device")):
				where = os.path.join(scratch, tag)
				os.mkdir(where)
				command(run, ["--fuzznet-dir=" + where, "--new-root"], None)
				socks.append(os.path.join(sock_dir, tag))
				joining.append(daemon(run, tag, where, socks[-1], extra=["--udp-port=%d" % (base + k)]))
			r = subprocess.run([probe, socks[0], "join", socks[1], "127.0.0.1:%d" % base,
			                    "127.0.0.1:%d" % (base + 1)], capture_output=True, text=True, timeout=60)
			if r.returncode != 0 or not r.stdout.startswith("joined"):
				raise failed("p: the join answered %d:\n%s" % (r.returncode, r.stderr.rstrip()))
			root_user = ask(socks[0], "get identity").split()[2]
			if ask(socks[1], "get identity").split()[2] != root_user:
				raise failed("p: the device joined does not serve under the root's user")
			print("livecheck: p: a device joined through the typed client, every step in binary (%s)"
			      % r.stdout.strip())

			# q: a setting of each, set at the root, and the fuzznet it runs, which it says itself.
			mine = [ask(s, "get identity").split()[1] for s in socks]

			def at_once(key):
				got = binary(socks[0], bytes([SETTINGS, 165, len(key)]) + key)
				if got[-1][:2] != bytes([STATUS, 0]) or any(m[:2] != bytes([SETTINGS, 166]) for m in got[:-1]):
					raise failed("q: %r of every host was answered %r" % (key, got))
				return [(m[2:34].hex(), m[36:].decode()) for m in got[:-1]]

			for host, groups in zip(mine, ("till shop", "shop")):
				if not ask(socks[0], "set setting host=%s group/member %s" % (host, groups)).startswith("ok"):
					raise failed("q: fixture: a host was put in no group")
			rows = at_once(b"group/member")
			if rows != list(zip(mine, ("till shop", "shop"))):
				raise failed("q: each host's groups at once were %r" % rows)
			rows = dict(at_once(b"host/version"))
			one = ask(socks[0], "get setting host=%s host/version" % mine[0]).split()
			if not rows.get(mine[0]) or one[-1] != rows[mine[0]]:
				raise failed("q: the fuzznet each runs was %r, where the verb said %r" % (rows, one))
			got = binary(socks[0], bytes([SETTINGS, 165, 3]) + b"a b")
			if len(got) != 1 or got[0][0] != STATUS or got[0][1] == 0:
				raise failed("q: a key that is none was answered %r" % got)
			print("livecheck: q: one setting of both hosts in one ask, and the fuzznet a host runs (%s), said by itself"
			      % one[-1])
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for one in joining:
				one.stop()
			if d:
				d.stop()
	print("livecheck: the typed client reads what a running node says")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
