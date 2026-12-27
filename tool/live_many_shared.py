#!/usr/bin/env python3
"""A folder of thousands reaches who it was shared with: `make livecheck`, sec 942.

S shares a folder of 2200 notes with R, a contact, past what one index page holds.

    a  R holds them all. A full page is 69132 bytes in 68 pieces, which a slot of 69132
       refused as too large, so a share past about 2000 notes never arrived, and the
       only sign was "the peer did not answer" each round
    b  every note's text held in minutes, the loop answering throughout: asked 16 a
       round, this was over two hours
    c  each page of the tree read back, each note once, in CPU ticks that are not
       the view loaded again a page, the least of a few listings
    c2 the folder in binary by the sharer's key, `list sharer`'s (sec 1191): every
       note, in the pages' order, then ok
    c4 the notebook's writes in binary over the socket (secs 1218, 1219): a
       note added and its id answered, its title changed, read back by the
       verb, and 20000 bytes of text saved in pieces and read back whole
    c3 one note whole in binary over the socket (sec 1201): S's own, 20000 bytes,
       its fields and three pieces under the local leg's bound, in order, then ok;
       and one of the shared notes at R, by the sharer's key
    d  a collection of the shelf in CPU ticks that are not every tree read a text

Against a daemon whose reply slot is not in whole pieces, a holds nothing.

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, each daemon in its own process
group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_many_contacts import cpu_ticks  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_rpc import binary  # noqa: E402
from live_shares import PREKEY_HOST  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 410.0

NOTES = 2200
WAIT_S = 150.0
# CPU ticks a listing may take, the least of LISTINGS. The view loaded a page is
# thousands on every listing. A listing is 4 to 8; one a round lands in was 258 and 347
# of 355 measured, and 590 in a full livecheck, so one listing alone says nothing.
LISTING_TICKS = 150
LISTINGS = 4
# CPU ticks a collection of the whole shelf may take. Read for each text, every tree came
# from disk again: 92 at 16 texts, 56 ms each, or two minutes of the loop a round.
COLLECT_TICKS = 40
# The wants are a batch of 16. Asked once a round, this share took over two hours.
TEXTS_WAIT_S = 120.0


def retried(sock, line):
	"""`line` answered, through what a first large pull holds the loop for."""
	for _ in range(6):
		try:
			return ask(sock, line)
		except TimeoutError:
			continue
	raise failed("%r went unanswered" % line)


def listed(sock, parent):
	seen, at, total = [], 0, None
	while total is None or at < total:
		words = retried(sock, "list shared sam %s %d" % (parent, at)).split()
		if len(words) < 3 or words[0] != "ok":
			raise failed("c: a page at %d answered %r" % (at, words[:3]))
		total = int(words[1])
		seen += [w.split(",")[0] for w in words[3:]]
		at += len(words) - 3
	return seen


def main(argv):
	if len(argv) != 2:
		print("usage: live_many_shared.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port = str(free_slot(26000, 1, 2000, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in "sr"}
		socks = {k: os.path.join(sock_dir, k) for k in "sr"}
		for d in dirs.values():
			os.mkdir(d)
		s = r = None
		try:
			for who in "sr":
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			s_key = command(run, ["--fuzznet-dir=" + dirs["s"], "--prekey"], None)[PREKEY_HOST]
			r_prekey = command(run, ["--fuzznet-dir=" + dirs["r"], "--prekey"], None)
			s = daemon(run, "s1", dirs["s"], socks["s"], extra=["--udp-port=" + port])
			ask(socks["s"], "add contact rory " + r_prekey[PREKEY_HOST])
			folder = ask(socks["s"], "add folder top big").split()[1]
			for i in range(NOTES):
				reply = ask(socks["s"], "add note %s n%d" % (folder, i))
				if not reply.startswith("ok"):
					raise failed("note %d answered %r" % (i, reply))
			ask(socks["s"], "add share %s rory" % folder)
			card = ask(socks["s"], "grant share rory " + r_prekey)
			if not card.startswith("ok "):
				raise failed("grant share answered %r" % card)
			card_path = os.path.join(scratch, "card")
			with open(card_path, "w") as f:
				f.write(card.split(" ", 1)[1])

			r = daemon(run, "r1", dirs["r"], socks["r"])
			ask(socks["r"], "add contact sam " + s_key)
			reply = ask(socks["r"], "add received sam 127.0.0.1 %s %s" % (port, card_path))
			if not reply.startswith("ok"):
				raise failed("add received answered %r" % reply)
			began = time.monotonic()
			held = 0
			while time.monotonic() - began < WAIT_S and held < NOTES:
				words = retried(socks["r"], "list shared sam %s" % folder).split()
				held = int(words[1]) if words[0] == "ok" and words[1].isdigit() else 0
				time.sleep(1.0)
			if held < NOTES:
				raise failed("a: R holds %d of %d after %.0f s" % (held, NOTES, WAIT_S))
			print("livecheck: a: R took a share of %d notes in %.0f s"
			      % (NOTES, time.monotonic() - began))

			# b: every text here, with the loop answering through it.
			began = time.monotonic()
			kept, worst = 0, 0.0
			while time.monotonic() - began < TEXTS_WAIT_S and kept < NOTES:
				asked = time.monotonic()
				words = retried(socks["r"], "remove text unused").split()
				worst = max(worst, time.monotonic() - asked)
				kept = int(words[2]) if len(words) == 3 and words[0] == "ok" else kept
				time.sleep(0.5)
			if kept < NOTES:
				raise failed("b: R holds %d texts of %d after %.0f s"
				             % (kept, NOTES, TEXTS_WAIT_S))
			print("livecheck: b: all %d texts held in %.0f s, the worst answer %.2f s"
			      % (NOTES, time.monotonic() - began, worst))

			# c: rounds come a minute apart, so they cannot land in every listing.
			ticks = None
			for _ in range(LISTINGS):
				before = cpu_ticks(r.proc.pid)
				seen = listed(socks["r"], folder)
				took = cpu_ticks(r.proc.pid) - before
				ticks = took if ticks is None else min(ticks, took)
			if len(seen) != NOTES or len(set(seen)) != NOTES:
				raise failed("c: %d rows, %d notes, of %d" % (len(seen), len(set(seen)), NOTES))
			if ticks > LISTING_TICKS:
				raise failed("c: a listing of %d took %d CPU ticks" % (NOTES, ticks))
			print("livecheck: c: every page of %d read back in %d CPU ticks" % (NOTES, ticks))

			# c2: THE SAME FOLDER IN BINARY, sec 1191, by the sharer's key as
			# `list sharer` gives it: each note in the pages' order, then ok.
			sharers = [w.split(",") for w in retried(socks["r"], "list sharer").split()[3:]]
			keys = [w[0] for w in sharers if len(w) >= 3 and w[2] == "sam"]
			if len(keys) != 1:
				raise failed("c2: list sharer named sam %d times: %r" % (len(keys), sharers))
			got = binary(socks["r"], bytes([0x08, 0x80]) + bytes.fromhex(keys[0])
			             + bytes.fromhex(folder))
			rows = [m[2:34].hex() for m in got[:-1] if m[:2] == bytes([0x08, 0x81])]
			if len(rows) != len(got) - 1 or got[-1][:2] != bytes([0x13, 0]) or rows != seen:
				raise failed("c2: %d rows in binary, %d answers, ending %r; the pages listed %d"
				             % (len(rows), len(got), got[-1][:8] if got else b"", len(seen)))
			print("livecheck: c2: the folder in binary by the sharer's key: all %d, in order"
			      % len(rows))

			# c3: ONE NOTE WHOLE, sec 1201, through the daemon's own writer,
			# which refuses a message past 0x1fff.
			text = bytes(ord("a") + i % 26 for i in range(20000))
			text_path = os.path.join(scratch, "long.txt")
			with open(text_path, "wb") as f:
				f.write(text)
			own = ask(socks["s"], "add note top long").split()[1]
			reply = ask(socks["s"], "set note %s file %s" % (own, text_path))
			if not reply.startswith("ok"):
				raise failed("c3: set note file answered %r" % reply)
			got = binary(socks["s"], bytes([0x08, 0x86]) + bytes(32) + bytes.fromhex(own))
			pieces = [m for m in got if m[:2] == bytes([0x08, 0x88])]
			body, at, ok = b"", 0, True
			for m in pieces:
				off = int.from_bytes(m[2:6], "big")
				n = int.from_bytes(m[6:8], "big")
				ok = ok and off == at and len(m) == 8 + n and len(m) + 2 <= 0x1fff + 2
				body += m[8:8 + n]
				at += n
			if not got or got[0][:2] != bytes([0x08, 0x87]) or len(pieces) != 3 or not ok \
			   or body != text or got[-1][:2] != bytes([0x13, 0]):
				raise failed("c3: S's own note in binary was %d answers, %d pieces, %d bytes, "
				             "ending %r" % (len(got), len(pieces), len(body),
				                             got[-1][:8] if got else b""))
			shared_one = binary(socks["r"], bytes([0x08, 0x86]) + bytes.fromhex(keys[0])
			                    + bytes.fromhex(seen[0]))
			if not shared_one or shared_one[0][:2] != bytes([0x08, 0x87]) \
			   or shared_one[-1][:2] != bytes([0x13, 0]):
				raise failed("c3: a shared note at R in binary answered %r" % shared_one[:2])
			print("livecheck: c3: one note whole in binary: 20000 bytes in 3 pieces, and a shared "
			      "one by its sharer's key")

			# c4: THE WRITES, sec 1218: add then change, each answered as the
			# verb would, read back by the verb.
			title = b"made in binary"
			got = binary(socks["s"], bytes([0x08, 0x89]) + bytes(32) + (1).to_bytes(2, "big")
			             + bytes([len(title)]) + title)
			if len(got) != 2 or got[0][:2] != bytes([0x08, 0x8A]) or got[1][:2] != bytes([0x13, 0]):
				raise failed("c4: an add in binary answered %r" % got)
			made = got[0][2:34].hex()
			renamed = b"renamed in binary"
			got = binary(socks["s"], bytes([0x08, 0x8B]) + bytes.fromhex(made) + bytes([1])
			             + len(renamed).to_bytes(2, "big") + renamed
			             # no version chosen, and none said to be seen (sec 2023)
			             + bytes(2) + bytes(16))
			said = ask(socks["s"], "get note " + made)
			if len(got) != 1 or got[0][:2] != bytes([0x13, 0]) or not said.endswith("renamed%20in%20binary"):
				raise failed("c4: a title changed in binary answered %r, and the verb %r" % (got, said))
			# AND ITS TEXT IN PIECES, sec 1219, read back whole in binary.
			text = bytes(ord("A") + i % 26 for i in range(20000))
			for at in range(0, len(text), 8000):
				piece = text[at:at + 8000]
				got = binary(socks["s"], bytes([0x08, 0x8D]) + bytes.fromhex(made) + len(text).to_bytes(4, "big")
				             + at.to_bytes(4, "big") + len(piece).to_bytes(2, "big") + piece
				             + bytes(2) + bytes(16))
				if len(got) != 1 or got[0][:2] != bytes([0x13, 0]):
					raise failed("c4: a piece of text at %d answered %r" % (at, got))
			got = binary(socks["s"], bytes([0x08, 0x86]) + bytes(32) + bytes.fromhex(made))
			body = b"".join(m[8:8 + int.from_bytes(m[6:8], "big")] for m in got if m[:2] == bytes([0x08, 0x88]))
			if body != text:
				raise failed("c4: the text saved in pieces read back as %d bytes" % len(body))
			print("livecheck: c4: a note added, renamed and given 20000 bytes of text in binary, "
			      "read back by the verb and whole")

			# d: a collection reads the trees once, not once a text.
			ticks = None
			for _ in range(LISTINGS):
				before = cpu_ticks(r.proc.pid)
				retried(socks["r"], "remove text unused")
				took = cpu_ticks(r.proc.pid) - before
				ticks = took if ticks is None else min(ticks, took)
			if ticks > COLLECT_TICKS:
				raise failed("d: a collection of %d texts took %d CPU ticks" % (kept, ticks))
			print("livecheck: d: a collection of %d texts took %d CPU ticks" % (kept, ticks))
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in (r, s):
				if d:
					d.stop()
	print("livecheck: a folder of thousands reached who it was shared with")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
