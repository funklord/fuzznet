#!/usr/bin/env python3
"""A user's library across its own hosts: `make livecheck`, sec 633.

Two stores over loopback, one user's two machines: A its root, B joined
with a grant it can pass on, pulling from A.

    a  A puts a file and names it in the catalogue; B, at its next round,
       lists A's name for it and A as the one host holding it
    a2 B holds the file's reference, carried from A (sec 634)
    b  B fetches the file by its root alone, exports it whole and equal to
       what A put, and names it too: both hosts list the two names, each by
       its own host, and two holders
    b2 the library in binary says what the text listings say, at both
       hosts (sec 1174): one row, the file's size, whole there, two holders,
       and the name `list catalog` gives first -- B's own, at B, since a
       host's catalogue is rebuilt at each start with its own stream first
    b3 one file asked by its root in binary is the listing's row, byte for
       byte, and a root nobody names is refused (sec 1190)
    b4 one file's state in binary is what `get file ROOT` says, field for
       field, and a root nobody holds is a STATUS ok alone (sec 1203)
    c  A takes its name back: B lists B's alone, and one holder
    c2 B removes its copy: its names go with it, at B at once and at A at
       its next round, and nobody is listed holding the file (sec 1009)
    d0 B's legs over budget (sec 1210): with `net/budget` one byte, B is
       asked to fetch a file and does not, saying why in its log; with the
       budget taken away the fetch below goes ahead
    d  A names a second file and B fetches it, naming nothing; B takes up
       A's name as it holds the file whole, so when A removes its copy the
       file keeps its name in the library, B's, and B holding it (sec 1014);
       and a word A gave on it (sec 1715) is not taken up as B's, and
       stays when A's copy goes
    w  a person's word on the clip's title (sec 1715), the music listing
       read with the command line where it is given: A, holding none of
       it, says one, and B lists the clip by it; B says a newer one, and A
       lists that; A takes the words back, and both list the file's own
       title again; a word on what is no label, a time taken that is no
       time (sec 1718), and on a file nobody names, refused; `music-list
       --root` lists the clip alone, and says a root nothing names is no
       music (sec 1725)
    g  A makes a group; B, holding none, learns it from its sibling at its
       next round, with the same members (sec 626)
    l  A catalogues 400 files of three names, past the 1024 entries a table
       held, and lists every entry once, a page at a time (sec 953)

`--loss P` runs both daemons at FZN_FAULT_LOSS=P, one seed per run, against
a daemon built by `make fuzznetd-faults`, with three times the rounds: sec
689's scenario bar for the catalogue (sec 850).

Against a daemon that does not follow its siblings' catalogue stream, B
never lists A's name; against one that does not sync its siblings' groups,
B never lists A's group.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_rpc import binary  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_END_RE = ROUND_DONE_RE
WHOLE_RE = re.compile(r"file [0-9a-f]{8}, (\d+) bytes, whole from (\d+) peer\(s\)")
PREKEY_HOST = slice(4, 68)
PAYLOAD_LEN = 20000
ROUNDS = 4


LIBRARY_FILES = 400

def main(argv):
	global ROUNDS
	if len(argv) == 4 and argv[2] == "--loss" and argv[3].isdigit():
		# UNDER LOSS a round may miss what it asked for: three times the
		# rounds, and the time for them (sec 850).
		os.environ["FZN_FAULT_LOSS"] = argv[3]
		# NO SEED GIVEN, sec 850: each daemon seeds its loss from its own pid.
		# Given one, every start replayed the same drops, and a script that
		# restarts a daemon each round met the same loss every round.
		ROUNDS *= 3
		live_trim.DEADLINE = time.monotonic() + 1500.0
		argv = argv[:2]
	cli = os.path.abspath(argv[2]) if len(argv) == 3 else None
	if cli:
		argv = argv[:2]
	if len(argv) != 2:
		print("usage: live_catalog.py PATH_TO_FUZZNETD [PATH_TO_FUZZNET]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(1900, 4, 25, 4)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		args = {"a": ["--udp-port=" + port["a"]],
		        "b": ["--udp-port=" + port["b"], "--root-at", "127.0.0.1", port["a"]]}
		started = {}

		def turn(who, tag):
			if who in started:
				started.pop(who).stop()
			started[who] = daemon(run, tag, dirs[who], socks[who], extra=args[who])
			started[who].wait_for(ROUND_END_RE, "%s's round" % who.upper())

		def listed(who, root):
			reply = ask(socks[who], "list catalog " + root).split()
			if not reply or reply[0] != "ok":
				raise failed("%s: list catalog answered %r" % (who, reply))
			# `ok TOTAL FROM ROW ...` since sec 652.
			return sorted((e.split(",")[2], e.split(",")[3]) for e in reply[3:])

		def named(who, root):
			"""`who`'s claims on `root` as (NAME, VALUE, ISSUER), sorted."""
			reply = ask(socks[who], "list catalog " + root).split()
			if not reply or reply[0] != "ok":
				raise failed("%s: list catalog answered %r" % (who, reply))
			return sorted(tuple(e.split(",")[1:4]) for e in reply[3:])

		def holders(who, root):
			reply = ask(socks[who], "get catalog " + root).split()
			if not reply or reply[0] != "ok":
				raise failed("%s: get catalog answered %r" % (who, reply))
			return sorted(reply[2:])

		def groups(who):
			"""`who`'s groups, each as what follows its name -- B names a
			group it learned by its id."""
			reply = ask(socks[who], "list group").split()
			if len(reply) < 3 or reply[0] != "ok":
				raise failed("%s: list group answered %r" % (who, reply))
			return sorted(w.split(",")[1:3] for w in reply[3:])

		def until(check, what):
			for rnd in range(ROUNDS):
				if check():
					return
				for who in ("a", "b"):
					turn(who, "%s-%s%d" % (who, what, rnd))
			if not check():
				raise failed("%s: not after %d rounds" % (what, ROUNDS))

		try:
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			key_a = command(run, ["--fuzznet-dir=" + dirs["a"], "--prekey"], None)[PREKEY_HOST]
			prekey = command(run, ["--fuzznet-dir=" + dirs["b"], "--prekey"], None)
			key_b = prekey[PREKEY_HOST]
			card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey, "--delegable"],
			               None)
			command(run, ["--fuzznet-dir=" + dirs["b"], "--accept=" + card, "--join"], None)
			for who in ("a", "b"):
				turn(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")

			# a: A names a file; B learns it.
			payload = os.path.join(scratch, "song")
			with open(payload, "wb") as f:
				f.write(os.urandom(PAYLOAD_LEN))
			put = ask(socks["a"], "put file " + payload)
			if not put.startswith("ok "):
				raise failed("a: put file answered %r" % put)
			ref = put.split()[1]
			root = ref[:64]
			expect(socks["a"], "a", "add catalog %s name song" % root, "ok")
			until(lambda: listed("b", root) == [("song", key_a[:16])], "a")
			if holders("b", root) != [key_a[:16]]:
				raise failed("a: B's holders are %r, not A alone" % holders("b", root))
			print("livecheck: a: A named a file, and B lists A's name and A holding it")

			# a2: B comes to hold the file's reference from A, sec 634, and so
			# fetches by the root alone and opens what it fetched.
			until(lambda: ask(socks["b"], "get reference " + root).strip() == "ok " + ref,
			      "a2")
			print("livecheck: a2: B holds the file's reference, carried from A")

			# b: B fetches it by its root, opens it, and names it too.
			expect(socks["b"], "b", "fetch file " + root, "ok")
			# WHOLE BY B'S OWN ANSWER, not by a line in one daemon's log: a
			# fetch moves in steps the loop answers between (sec 694), so it
			# may end after the round's end marker, and the daemon that said
			# so is replaced by the next turn, its successor finding the file
			# already whole and saying nothing -- sec 675's unexplained
			# failure, found in a kept run.
			until(lambda: ask(socks["b"], "get file %s check" % root).strip() == "ok intact",
			      "b-fetch")
			out = os.path.join(scratch, "song-at-b")
			expect(socks["b"], "b", "get file %s %s" % (root, out), "ok")
			with open(payload, "rb") as f, open(out, "rb") as g:
				if f.read() != g.read():
					raise failed("b: the file B exported is not the file A put")
			# THE SCRUB BY ITS ROOT, sec 650: a check, never an export of the
			# plaintext to `./check` in the daemon's working directory, which
			# is this script's -- as it was while the reference was held.
			stray = os.path.join(os.getcwd(), "check")
			if os.path.exists(stray):
				raise failed("b: a file named check is already at %s" % stray)
			said = ask(socks["b"], "get file %s check" % root).strip()
			# THE STRAY REMOVED FIRST, whatever was answered: a failure here
			# must not leave a plaintext in the working directory.
			if os.path.exists(stray):
				os.remove(stray)
				raise failed("b: get file ROOT check exported the plaintext to %s, "
				             "answering %r" % (stray, said))
			if said != "ok intact":
				raise failed("b: get file ROOT check answered %r, not ok intact" % said)
			# AND NO EXPORT TO A RELATIVE PATH at all.
			got = ask(socks["b"], "get file %s song-relative" % root).split()
			if not got or got[0] != "malformed" or os.path.exists("song-relative"):
				raise failed("b: an export to a relative path answered %r" % got)
			expect(socks["b"], "b", "add catalog %s name tune" % root, "ok")
			# A VALUE IS ONE ESCAPED WORD, sec 652: a space and a comma kept,
			# and shown escaped so a row is not split; two words refused, not
			# cut. A duration is a fact, whole milliseconds.
			base = int(ask(socks["b"], "list catalog " + root).split()[1])
			# UPPER CASE IN, LOWER CASE OUT: the value is kept unescaped and
			# escaped afresh, in the lower case every listing here writes (sec
			# 654), not stored as it was written.
			expect(socks["b"], "b", "add catalog %s kind Holiday%%20Movie%%2C1" % root, "ok")
			got = ask(socks["b"], "add catalog %s kind Holiday Movie" % root).split()
			if not got or got[0] != "malformed":
				raise failed("b: a two-word value answered %r" % got)
			expect(socks["b"], "b", "add catalog %s duration 125000" % root, "ok")
			got = ask(socks["b"], "add catalog %s duration long" % root).split()
			if not got or got[0] != "malformed":
				raise failed("b: a duration that is no number answered %r" % got)
			rows = ask(socks["b"], "list catalog " + root).split()
			if rows[:3] != ["ok", str(base + 2), "0"] \
			   or not any(",kind,Holiday%20Movie%2c1," in r for r in rows[3:]) \
			   or not any(",duration,125000," in r for r in rows[3:]):
				raise failed("b: B's list catalog ROOT answered %r" % rows)
			last = base + 1
			paged = ask(socks["b"], "list catalog %s %d" % (root, last)).split()
			if paged[:3] != ["ok", str(base + 2), str(last)] or len(paged) != 4:
				raise failed("b: B's page from %d answered %r" % (last, paged))
			got = ask(socks["b"], "list catalog %s %d" % (root, base + 3)).split()
			if not got or got[0] != "malformed":
				raise failed("b: a page past the last answered %r" % got)
			for name in ("kind", "duration"):
				expect(socks["b"], "b", "remove catalog %s %s" % (root, name), "ok")
			both = sorted([("song", key_a[:16]), ("tune", key_b[:16])])
			until(lambda: listed("a", root) == both and listed("b", root) == both, "b")
			if holders("a", root) != sorted([key_a[:16], key_b[:16]]):
				raise failed("b: A's holders are %r" % holders("a", root))
			print("livecheck: b: B fetched it by its root, opened it whole, and named it; both list "
			      "both names, two holders")

			# b2: THE LIBRARY IN BINARY, sec 1174, the join the client did over
			# the text listings now the node's: at each host one row, the
			# file's size, whole there, two holders, and the name its own
			# `list catalog` gives first -- not a name fixed here, since the
			# order is each host's: B rebuilds its own stream first.
			names = {}
			for who in ("a", "b"):
				rows = ask(socks[who], "list catalog " + root).split()[3:]
				first = [r.split(",")[2] for r in rows if r.split(",")[1] == "name"][:1]
				got = binary(socks[who], bytes([0x01, 0x80]))
				row = got[0] if got else b""
				if not first or len(got) != 2 or row[:2] != bytes([0x01, 0x81]) \
				   or row[2:34].hex() != root \
				   or int.from_bytes(row[34:42], "big") != PAYLOAD_LEN \
				   or int.from_bytes(row[50:52], "big") != 2 or row[52] != 1 \
				   or row[53:55] != b"\0\0" or row[55] != 0 \
				   or row[57:57 + row[56]] != first[0].encode() \
				   or got[1][:2] != bytes([0x13, 0]):
					raise failed("b2: %s's library in binary was %r, its text listing %r"
					             % (who.upper(), got, rows))
				names[who] = first[0]
				# b3: ONE FILE BY ITS ROOT, sec 1190: the listing's row, byte
				# for byte, then ok; a root nobody names refused, with no row.
				one = binary(socks[who], bytes([0x01, 0x82]) + bytes.fromhex(root))
				if one != got:
					raise failed("b3: %s's one file in binary was %r, its listing %r"
					             % (who.upper(), one, got))
				none = binary(socks[who], bytes([0x01, 0x82]) + bytes(32))
				if len(none) != 1 or none[0][:2] != bytes([0x13, 3]):
					raise failed("b3: %s answered a root nobody names %r" % (who.upper(), none))
				# b4: ONE FILE'S STATE, sec 1203: `get file ROOT`'s words,
				# field for field, then ok; a root nobody holds, ok alone.
				said = ask(socks[who], "get file " + root).split()
				state = binary(socks[who], bytes([0x01, 0x83]) + bytes.fromhex(root))
				row = state[0] if state else b""
				words = {0: "fetching", 1: "partial", 2: "whole"}
				# the row ends in WHY_LEN and its words since sec 1998 (none
				# for a whole file): 34 bytes here
				if len(said) < 7 or len(state) != 2 or len(row) < 34 or len(row) != 34 + row[33] \
				   or row[:2] != bytes([0x01, 0x84]) \
				   or [int.from_bytes(row[i:i + 8], "big") for i in (2, 10, 18)] \
				      != [int(w) for w in said[1:4]] \
				   or words.get(row[26]) != said[4] or row[26] != 2 \
				   or ("public" if row[27] else "private") != said[5] \
				   or int.from_bytes(row[28:32], "big") != int(said[6]) \
				   or row[32] != (1 if "busy" in said[7:] else 0) or row[33] != 0 \
				   or state[1][:2] != bytes([0x13, 0]):
					raise failed("b4: %s's file state in binary was %r, `get file` %r"
					             % (who.upper(), state, said))
				nowhere = binary(socks[who], bytes([0x01, 0x83]) + bytes(32))
				if len(nowhere) != 1 or nowhere[0][:2] != bytes([0x13, 0]):
					raise failed("b4: %s answered a root nobody holds %r" % (who.upper(), nowhere))
			print("livecheck: b2: the library in binary at both: one row, whole, two holders, "
			      "the text listing's first name (%s at A, %s at B)" % (names["a"], names["b"]))
			print("livecheck: b3: one file by its root at both: the listing's row, and a root "
			      "nobody names refused")
			print("livecheck: b4: one file's state in binary at both: `get file`'s fields, whole, "
			      "and a root nobody holds ok alone")

			# c: A takes its name back.
			expect(socks["a"], "a", "remove catalog %s name" % root, "ok")
			until(lambda: listed("b", root) == [("tune", key_b[:16])], "c")
			if holders("b", root) != [key_b[:16]]:
				raise failed("c: B's holders are %r, not B alone" % holders("b", root))
			print("livecheck: c: A took its name back; B lists its own alone, one holder")

			# c2: B lets its copy go, and its claims with it (sec 1009).
			expect(socks["b"], "b", "remove file " + root, "ok")
			if holders("b", root) or listed("b", root):
				raise failed("c2: B removed the file and still lists %r, holders %r"
				             % (listed("b", root), holders("b", root)))
			until(lambda: not holders("a", root), "c2")
			print("livecheck: c2: B removed its copy, and no host is listed holding it, at B "
			      "or at A")

			# d: A names a file B only fetches; A lets its copy go, and the file
			# stays in the library, B having taken up its name (sec 1014).
			clip = os.path.join(scratch, "clip")
			with open(clip, "wb") as f:
				f.write(os.urandom(20000))
			put = ask(socks["a"], "put file " + clip).split()
			if len(put) < 2 or put[0] != "ok":
				raise failed("d: put file answered %r" % put)
			clip_root = put[1][:64]
			expect(socks["a"], "a", "add catalog %s name clip" % clip_root, "ok")
			# A PERSON'S WORD on it at A, the holder (sec 1715): neither taken
			# up by B as B's when B fetches, nor let go when A's copy goes.
			expect(socks["a"], "a", "set tag %s title Said%%20at%%20A" % clip_root, "ok")
			word = ("said/title", "Said%20at%20A", key_a[:16])
			until(lambda: named("b", clip_root) == sorted([("name", "clip", key_a[:16]), word]), "d-name")
			# d0: OVER BUDGET, sec 1210: B's leg to A has carried more than
			# one byte this window, so no file is fetched over it, said.
			expect(socks["b"], "b", "set setting host net/budget 1", "ok")
			expect(socks["b"], "b", "fetch file " + clip_root, "ok")
			until(lambda: "not fetching over" in started["b"].log(), "d0-said")
			if ask(socks["b"], "get file %s check" % clip_root).strip() == "ok intact":
				raise failed("d0: B fetched a file over a leg past its budget")
			expect(socks["b"], "b", "remove setting host net/budget", "ok")
			print("livecheck: d0: B, its legs over budget, fetched nothing and said why")
			expect(socks["b"], "b", "fetch file " + clip_root, "ok")
			until(lambda: ask(socks["b"], "get file %s check" % clip_root).strip() == "ok intact",
			      "d-fetch")
			until(lambda: ("clip", key_b[:16]) in listed("b", clip_root), "d-adopt")
			if any(n.startswith("said/") and i == key_b[:16] for n, _, i in named("b", clip_root)):
				raise failed("d: B took A's word up as its own: %r" % named("b", clip_root))
			expect(socks["a"], "a", "remove file " + clip_root, "ok")
			until(lambda: named("a", clip_root) == sorted([("name", "clip", key_b[:16]), word]), "d-left")
			if holders("a", clip_root) != [key_b[:16]]:
				raise failed("d: A's holders are %r, not B" % holders("a", clip_root))
			print("livecheck: d: A let go of a file B fetched; its name stays, B's, and B holds it; A's word on "
			      "it was not taken up by B, and stayed when A's copy went")

			# w: A PERSON'S WORD, sec 1715, on the clip B holds and A does not.
			if not cli:
				print("livecheck: w: SKIP -- no command line given to read the music with")
			else:
				def titled(who, title):
					r = subprocess.run([cli, "music-list", "--node-socket", socks[who]], capture_output=True,
					                   text=True, timeout=30)
					return any(clip_root in l and (" %s  " % title) in l for l in r.stdout.splitlines())

				expect(socks["b"], "b", "add catalog %s kind audio/mpeg" % clip_root, "ok")
				expect(socks["b"], "b", "add catalog %s title Original" % clip_root, "ok")
				# A's word from d stands over a title asserted after it.
				until(lambda: titled("a", "Said at A"), "w-tags")
				expect(socks["a"], "a", "set tag %s title Fixed%%20at%%20A" % clip_root, "ok")
				until(lambda: titled("b", "Fixed at A"), "w-a")
				expect(socks["b"], "b", "set tag %s title Fixed%%20at%%20B" % clip_root, "ok")
				until(lambda: titled("a", "Fixed at B") and titled("b", "Fixed at B"), "w-b")

				# THE WORD IN BINARY, sec 1957: as `set tag`, taken up at both;
				# a word on what a person may not say refused in the verb's.
				def word(name, value):
					return bytes([0x01, 0x96]) + bytes.fromhex(clip_root) + bytes([1, len(name)]) + name \
					       + len(value).to_bytes(2, "big") + value
				got = binary(socks["a"], word(b"title", b"Said in binary"))
				if got != [bytes([0x13, 0, 0])]:
					raise failed("w: a title said in binary answered %r" % got)
				until(lambda: titled("a", "Said in binary") and titled("b", "Said in binary"), "w-binary")
				got = binary(socks["a"], word(b"kind", b"video/mp4"))
				if len(got) != 1 or got[0][:1] != bytes([0x13]) or got[0][1] == 0:
					raise failed("w: a kind said in binary answered %r" % got)
				expect(socks["a"], "a", "remove tag %s title" % clip_root, "ok")
				until(lambda: titled("a", "Original") and titled("b", "Original"), "w-back")
				for line in ("set tag %s kind video/mp4" % clip_root, "set tag %s title" % clip_root,
				             "set tag %s taken yesterday" % clip_root,
				             "set tag %s title x" % ("ab" * 32)):
					reply = ask(socks["a"], line)
					if reply.startswith("ok"):
						raise failed("w: %r answered %r" % (line, reply))
				# ONE TUNE BY ITS ROOT, sec 1725: its line alone; a root
				# nothing names, no line and said so.
				one = subprocess.run([cli, "music-list", "--root", clip_root, "--node-socket", socks["a"]],
				                     capture_output=True, text=True, timeout=30)
				lines = [l for l in one.stdout.splitlines() if l.startswith("  ")]
				if one.returncode or len(lines) != 1 or clip_root not in lines[0] or " Original  " not in lines[0]:
					raise failed("w: music-list --root answered %r %r" % (one.returncode, one.stdout))
				none = subprocess.run([cli, "music-list", "--root", "5f" * 32, "--node-socket", socks["a"]],
				                      capture_output=True, text=True, timeout=30)
				if none.returncode or "not music" not in none.stdout:
					raise failed("w: music-list --root of nothing answered %r %r" % (none.returncode, none.stdout))
				print("livecheck: w: a word given where the file is not held stood at both hosts, a newer "
				      "one from the other host stood over it, taken back the tags' title again; four "
				      "bad words refused; the tune asked by its root alone, a root nothing names said so")

			# g: a group made at A, learned by its sibling B (sec 626).
			# ITS ID ANSWERED, sec 648.
			made = ask(socks["a"], "add group family").split()
			if len(made) != 2 or made[0] != "ok" or len(made[1]) != 64:
				raise failed("add group family answered %r, not ok and an id" % made)
			until(lambda: len(groups("b")) == 1 and groups("b") == groups("a"), "g")
			print("livecheck: g: A made a group, and its sibling B learned it")

			# l: a library past the old table (sec 953): 400 files of three
			# names, 1200 entries, where 1024 kept about 340 files and `add`
			# answered ok for the rest. Read a page at a time, every entry once.
			lib = os.path.join(scratch, "lib")
			for i in range(LIBRARY_FILES):
				with open(lib, "wb") as f:
					f.write(b"track %d\n" % i)
				put = ask(socks["a"], "put file " + lib)
				if not put.startswith("ok "):
					raise failed("l: put file %d answered %r" % (i, put))
				for name, value in (("name", "t%d.ogg" % i), ("kind", "song"),
				                    ("duration", "%d" % (1000 + i))):
					expect(socks["a"], "a", "add catalog %s %s %s" % (put.split()[1][:64], name,
					                                                  value), "ok")
			seen, frm, total = set(), 0, None
			while True:
				page = ask(socks["a"], "list catalog %d" % frm).split()
				if page[:1] != ["ok"] or page[2] != str(frm):
					raise failed("l: the page from %d answered %r" % (frm, page[:3]))
				total = int(page[1])
				for row in page[3:]:
					if row in seen:
						raise failed("l: %r listed twice" % row)
					seen.add(row)
				frm += len(page) - 3
				if len(page) == 3 or frm >= total:
					break
			if total < 3 * LIBRARY_FILES or len(seen) != total:
				raise failed("l: %d of %d entries listed, of at least %d" %
				             (len(seen), total, 3 * LIBRARY_FILES))
			print("livecheck: l: %d entries listed a page at a time, each once" % total)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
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
						# STILL OUR CHILD, sec 741: a reaped daemon's pid, handed to
						# another run's daemon of the same binary, is not this run's.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a user's library was carried across its own hosts")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
