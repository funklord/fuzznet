#!/usr/bin/env python3
"""Local subscribers told what changed: `make livecheck`, sec 609.

One daemon over one store, and clients of its local socket:

    a  two clients ask `get events` and are answered `ok events`; a third
       sets a setting and adds a note, and each subscriber reads `event
       setting -` and `event note -`, in that order
    a2 a note added in binary over the socket raises `event note -` as the
       verb does, and a binary write refused raises nothing (sec 1221)
    a3 a group made in binary is answered with its id and raises `event
       group -` (sec 1222)
    b  one subscriber hangs up; the next change still reaches the other,
       and the daemon answers a request as before
    c  thousands of subscribers are each told, and thousands of connections
       that say nothing hold no request back (sec 903)
    d2 a conversation read in binary raises it once, and again `unchanged`
       raises nothing (sec 1223)
    d  one line added to a conversation raises `event message` once, not
       again when the node absorbs its own record (sec 876); and one
       catalogue assertion raises `event catalog` once
    e  `add event PARENT SUMMARY` makes a calendar event, a 64-hex parent or `top` being
       no subject, and `add event SUBJECT` still publishes one (sec 1631)
    f  an imported event's alarm three seconds off is said, `event alarm ID`,
       once as it comes (sec 1632)
    g  a mail with a 300 KiB photo, past what a note holds, lists the photo
       by name, type and decoded size -- measured from the file it was set
       aside to -- and writes it out alone, byte for byte (sec 1643)
    g1 that mail in `list mail`: its id, its time of import (it has no
       Date), unread, its sender's name and its subject (sec 1653); marked
       read and unread, a mark already so `ok unchanged`, and counted by
       `get mail unread` (sec 1693); and its folder written as one mbox,
       the photo fetched back into it (sec 1655)
    g2 that mail purged, its photo's file goes with it (sec 1645)
    g3 an attachment purged, its file goes with it; one the library names,
       or another attachment, stays (sec 1726)
    g4 an import that stops short of its end is among the host's jobs at
       every page, followed to its NEXT, and gone when its last page ends
       it, every mail in once (secs 1729, 2044); an export the same
       (sec 1730)

Against a daemon that keeps no subscribers, phase a waits for nothing to
come; against one that blocks on a subscriber, phase b does.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, every daemon checked
gone, and every socket read under a timeout.

Exit 0 on a pass, 1 on a failure.
"""

import base64
import os
import re
import socket
import subprocess
import resource
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed, left  # noqa: E402
from live_rpc import binary  # noqa: E402

MANY = 3000


# THE HOST'S OWN NEWS as it starts -- the estate's set founded, a manifest signed, its machine
# named -- which comes when it comes, and at load 50 among the lines a phase waits for.
STARTING = ("event estate -", "event routing -", "event power -")


class subscriber:
	"""A local client that asked `get events`."""

	def __init__(self, sock_path, tag):
		self.tag = tag
		self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
		self.s.settimeout(min(5.0, left()))
		self.s.connect(sock_path)
		self.s.sendall(b"get events\n")
		self.buf = b""
		self.first = self.line()

	def line(self):
		"""The next line but for the host's own as it starts, or None at end of stream."""
		while True:
			one = self.any_line()
			if one not in STARTING:
				return one

	def any_line(self):
		until = time.monotonic() + 5.0
		while b"\n" not in self.buf:
			if time.monotonic() > until or left() < 0.1:
				raise failed("%s: no line within 5 s (held %r)" % (self.tag, self.buf))
			try:
				chunk = self.s.recv(4096)
			except socket.timeout:
				continue
			if not chunk:
				return None
			self.buf += chunk
		line, self.buf = self.buf.split(b"\n", 1)
		return line.decode()

	def lines_within(self, seconds):
		"""Every line that arrives within `seconds`."""
		got = []
		until = time.monotonic() + seconds
		while time.monotonic() < until and left() > 0.1:
			while b"\n" in self.buf:
				line, self.buf = self.buf.split(b"\n", 1)
				got += [line.decode()] if line.decode() not in STARTING else []
			self.s.settimeout(max(0.05, min(0.5, until - time.monotonic())))
			try:
				chunk = self.s.recv(4096)
			except socket.timeout:
				continue
			if not chunk:
				break
			self.buf += chunk
		while b"\n" in self.buf:
			line, self.buf = self.buf.split(b"\n", 1)
			got += [line.decode()] if line.decode() not in STARTING else []
		return got

	def close(self):
		self.s.close()


def main(argv):
	if len(argv) != 2:
		print("usage: live_events.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	subs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "n")
		sock = os.path.join(sock_dir, "n")
		os.mkdir(store)
		try:
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "n", store, sock)
			try:
				# a: two subscribers, told of two changes.
				for i in range(2):
					subs.append(subscriber(sock, "s%d" % i))
					if subs[-1].first != "ok events":
						raise failed("a: `get events` answered %r" % subs[-1].first)
				expect(sock, "a", "set setting host x/seen 1", "ok")
				reply = ask(sock, "add note top a-note")
				if not reply.startswith("ok "):
					raise failed("a: add note answered %r" % reply)
				for sub in subs:
					got = [sub.line(), sub.line()]
					if got != ["event setting -", "event note -"]:
						raise failed("a: %s read %r" % (sub.tag, got))
				print("livecheck: a: two subscribers each read the setting's and the note's "
				      "events, in order")

				# a2: A BINARY WRITE TELLS THEM TOO, sec 1221: a note added in
				# binary, then a change to a note nobody holds, refused -- one
				# event, then the setting's that follows, nothing between.
				title = b"binary-note"
				got = binary(sock, bytes([0x08, 0x89]) + bytes(32) + (1).to_bytes(2, "big")
				             + bytes([len(title)]) + title)
				if not got or got[-1][:2] != bytes([0x13, 0]):
					raise failed("a2: a note added in binary answered %r" % got)
				# WHOLE, with the version and the one seen of sec 2023: without
				# them it was refused as no notes request, and told nothing.
				got = binary(sock, bytes([0x08, 0x8B]) + bytes([0x5e]) * 32 + bytes([7, 0, 0])
				             + bytes(2) + bytes(16))
				if not got or got[-1][:2] != bytes([0x13, 3]):
					raise failed("a2: a change to nobody's note was answered %r" % got)
				expect(sock, "a2", "set setting host x/seen 3", "ok")
				for sub in subs:
					got = [sub.line(), sub.line()]
					if got != ["event note -", "event setting -"]:
						raise failed("a2: %s read %r after the binary writes" % (sub.tag, got))
				print("livecheck: a2: a note added in binary told both subscribers, and a "
				      "refused one told nobody")

				# a3: A GROUP MADE IN BINARY, sec 1222: its id, then ok, and the
				# subscribers told.
				got = binary(sock, bytes([0x0D, 0x84, 1, 4]) + b"band" + bytes([0]))
				if len(got) != 2 or got[0][:2] != bytes([0x0D, 0x85]) or got[1][:2] != bytes([0x13, 0]):
					raise failed("a3: a group made in binary answered %r" % got)
				listed = ask(sock, "list group")
				if got[0][2:34].hex() not in listed:
					raise failed("a3: the group made, %s, was not in %r" % (got[0][2:34].hex(), listed))
				for sub in subs:
					line = sub.line()
					if line != "event group -":
						raise failed("a3: %s read %r after a group was made in binary" % (sub.tag, line))
				print("livecheck: a3: a group made in binary answered its id and told both subscribers")


				# b: one hangs up; the other is still told, and the daemon
				# still answers.
				subs.pop(0).close()
				expect(sock, "b", "set setting host x/seen 2", "ok")
				got = subs[0].line()
				if got != "event setting -":
					raise failed("b: the remaining subscriber read %r" % got)
				reply = ask(sock, "get setting host x/seen")
				if not (reply.startswith("ok ") and reply.endswith(" 2")):
					raise failed("b: the daemon answered %r after a subscriber left" % reply)
				print("livecheck: b: one subscriber gone, the other still told and the "
				      "daemon still answering")

				# c: THOUSANDS, sec 903: as many subscribers as ask, each told, and
				# as many connections that have said nothing, none of which holds a
				# request back.
				soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
				resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
				# AS MANY AS THIS MACHINE LETS ONE PROCESS HOLD, each twice over: a test
				# account's limit stopped this with "Too many open files".
				many = MANY if hard == resource.RLIM_INFINITY else min(MANY, (hard - 100) // 2)
				if many < 100:
					raise failed("c: %d open files is too few to ask of" % hard)
				if many < MANY:
					print("livecheck: c: %d of each, not %d: a process here holds %d files" % (many, MANY, hard))
				for i in range(many):
					subs.append(subscriber(sock, "c%d" % i))
					if subs[-1].first != "ok events":
						raise failed("c: subscriber %d answered %r" % (i, subs[-1].first))
				expect(sock, "c", "set setting host x/seen 3", "ok")
				if any(sub.line() != "event setting -" for sub in subs):
					raise failed("c: a subscriber among %d was not told" % len(subs))
				quiet = []
				for _ in range(many):
					q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
					q.connect(sock)
					quiet.append(q)
				began = time.monotonic()
				said = ask(sock, "status")
				took = time.monotonic() - began
				if not said.startswith("ok ") or took > 1.0:
					raise failed("c: behind %d silent connections, status took %.1f s: %r"
					             % (many, took, said))
				for q in quiet:
					q.close()
				for sub in subs[2:]:
					sub.close()
				del subs[2:]
				# A WINDOW APART, sec 1034: the closing of them all was one.
				time.sleep(1.1)
				expect(sock, "c", "set setting host x/seen 4", "ok")
				# WHATEVER ELSE CAME FIRST: a round that ended meanwhile says `estate`.
				for sub in subs:
					heard = [sub.line()]
					while heard[-1] not in ("event setting -", None):
						heard.append(sub.line())
					if heard[-1] is None:
						raise failed("c: after %d left, the rest were not told, but %r" % (many, heard))
				print("livecheck: c: %d subscribers told, and %d silent connections held "
				      "nothing back: status in %.3f s" % (many, many, took))

				# d: ONE LINE, ONE EVENT, sec 876 -- fuzzypickles saw two, the
				# second when the node absorbed its own record.
				expect(sock, "d", "add contact alice " + "5a" * 32, "ok")
				for sub in subs:
					sub.lines_within(0.5)
				reply = ask(sock, "add message alice in %032x hello" % 1)
				if reply != "ok":
					raise failed("d: add message answered %r" % reply)
				got = [l for l in subs[0].lines_within(3.0) if l.startswith("event message")]
				if got != ["event message -"]:
					raise failed("d: one line raised %r" % got)
				# d2: READ IN BINARY, sec 1223: alice's conversation read to that
				# line raises `event message -` once; read there again it is
				# `unchanged`, and tells nobody.
				read = bytes([0x0A, 0x87]) + bytes.fromhex("5a" * 32) + (1).to_bytes(16, "big")
				got = binary(sock, read)
				if got != [bytes([0x13, 0, 0])]:
					raise failed("d2: a read in binary answered %r" % got)
				got = [l for l in subs[0].lines_within(3.0) if l.startswith("event message")]
				if got != ["event message -"]:
					raise failed("d2: a read in binary raised %r" % got)
				got = binary(sock, read)
				if got != [bytes([0x13, 0, 9]) + b"unchanged"]:
					raise failed("d2: a read again answered %r" % got)
				got = [l for l in subs[0].lines_within(2.0) if l.startswith("event")]
				if got:
					raise failed("d2: a read that changed nothing raised %r" % got)
				print("livecheck: d2: a read in binary told the subscribers once, and "
				      "the same read again told nobody")
				# AND THE CATALOGUE, the same shape: the verb indexes its own
				# record as it answers.
				src = os.path.join(scratch, "song")
				with open(src, "wb") as f:
					f.write(b"la" * 600)
				put = ask(sock, "put file " + src).split()
				if len(put) != 3 or put[0] != "ok":
					raise failed("d: put file answered %r" % put)
				for sub in subs:
					sub.lines_within(0.5)
				reply = ask(sock, "add catalog %s name song" % put[1][:64])
				if reply != "ok":
					raise failed("d: add catalog answered %r" % reply)
				got = [l for l in subs[0].lines_within(3.0) if l.startswith("event catalog")]
				if len(got) != 1:
					raise failed("d: one catalogue assertion raised %r" % got)
				print("livecheck: d: one line added raised `event message` once, and one "
				      "catalogue assertion `event catalog` once")
				# e: `add event PARENT SUMMARY` is a calendar event (sec 1631),
				# not an event published: a 64-hex parent is no subject.
				reply = ask(sock, "add event %s Standup" % ("0" * 64))
				if not re.match(r"^ok [0-9a-f]{64}$", reply):
					raise failed("e: add event with a parent answered %r" % reply)
				got = ask(sock, "get note %s" % reply.split()[1])
				if not got.startswith("ok 6 "):
					raise failed("e: the event made is %r, not of type 6" % got)
				# AND AT THE TOP, sec 1633: a client names the top level `top`,
				# and a summary of hex digits is still a summary.
				for summary in ("Retro", "cafe"):
					reply = ask(sock, "add event top %s" % summary)
					if not re.match(r"^ok [0-9a-f]{64}$", reply):
						raise failed("e: add event top %s answered %r" % (summary, reply))
					got = ask(sock, "get note %s" % reply.split()[1])
					if not got.startswith("ok 6 "):
						raise failed("e: the event made at the top is %r" % got)
				reply = ask(sock, "add event build-done")
				if not reply.startswith("ok "):
					raise failed("e: an event published answered %r" % reply)
				print("livecheck: e: add event with a parent, or at the top, made a calendar event, "
				      "and one with a subject was still published")

				# f: AN ALARM SAID AS IT COMES, sec 1632: an event whose alarm
				# is three seconds off is imported, and each subscriber is told
				# `event alarm ID` once, the note's id.
				when = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() + 3))
				ics = os.path.join(scratch, "alarm.ics")
				with open(ics, "w") as f:
					f.write("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20300101T120000Z\r\n"
					        "SUMMARY:Soon\r\nBEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:%s\r\n"
					        "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n" % when)
				for sub in subs:
					sub.lines_within(0.5)
				reply = ask(sock, "add import %s %s" % ("0" * 64, ics))
				if not reply.startswith("ok 1 "):
					raise failed("f: the calendar imported answered %r" % reply)
				soonest = ask(sock, "get alarm").split()
				if len(soonest) != 4 or soonest[0] != "ok":
					raise failed("f: get alarm answered %r" % soonest)
				got = [l for l in subs[0].lines_within(8.0) if l.startswith("event alarm")]
				if got != ["event alarm " + soonest[2]]:
					raise failed("f: the alarm was said as %r, the soonest being %r" % (got, soonest))
				print("livecheck: f: an event's alarm was said once as it came, by the note's id")

				# g: A MAIL's ATTACHMENT, sec 1643: imported past a note, so set
				# aside as a file; listed, then written out alone and decoded.
				photo = bytes((i * 7) & 0xff for i in range(300 * 1024))
				encoded = base64.encodebytes(photo).replace(b"\n", b"\r\n")
				eml = os.path.join(scratch, "harbour.eml")
				with open(eml, "wb") as f:
					f.write(b"From: Grace <grace@example.org>\r\nMessage-ID: <harbour@example.org>\r\n"
					        b"Subject: harbour\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
					        b"--b\r\nContent-Type: text/plain\r\n\r\nHere is the photo of the harbour.\r\n"
					        b"--b\r\nContent-Type: image/jpeg\r\n"
					        b"Content-Disposition: attachment; filename=harbour.jpg\r\n"
					        b"Content-Transfer-Encoding: base64\r\n\r\n" + encoded + b"--b--\r\n")
				reply = ask(sock, "add import %s %s" % ("0" * 64, eml))
				if not reply.startswith("ok 1 "):
					raise failed("g: the mail imported answered %r" % reply)
				mail = [r.split(",")[0] for r in ask(sock, "list note " + "0" * 64).split()[3:]
				        if r.split(",")[1:2] == ["8"]]
				if len(mail) != 1:
					raise failed("g: the mail was not listed once: %r" % mail)
				text = ask(sock, "get note %s text" % mail[0])
				if "X-Fuzznet-Part:" not in text.replace("%20", " "):
					raise failed("g: the photo was not set aside: %r" % text[:200])
				parts = ask(sock, "get note %s parts" % mail[0])
				if parts != "ok 1 0 %d,image/jpeg,harbour.jpg" % len(photo):
					raise failed("g: the parts were listed as %r" % parts)
				out = os.path.join(scratch, "harbour.jpg")
				reply = ask(sock, "get note %s part 0 %s" % (mail[0], out))
				with open(out, "rb") as f:
					written = f.read()
				if reply != "ok %d" % len(photo) or written != photo:
					raise failed("g: the photo written out answered %r, %d bytes, %s"
					             % (reply, len(written), "the same" if written == photo else "not the same"))
				print("livecheck: g: a mail's photo set aside was listed by name, type and size, "
				      "and written out alone, byte for byte")

				# g1: THE MAIL AS A LIST, sec 1653: with no Date, as of its
				# import; its sender by name, its subject as its title.
				rows = ask(sock, "list mail").split()
				if rows[:3] != ["ok", "1", "0"] or len(rows) != 4:
					raise failed("g1: list mail answered %r" % rows)
				row = rows[3].split(",")
				if len(row) != 6 or row[0] != mail[0] or row[2:] != ["0", "0", "Grace", "harbour"] \
				   or not row[1].isdigit() or abs(int(row[1]) - time.time()) > 120:
					raise failed("g1: the mail was listed as %r" % rows[3])
				print("livecheck: g1: the mail listed by its id, its time of import, unread, its sender and its subject")

				# g1: READ AND UNREAD, sec 1693: a list of the host's records.
				expect(sock, "g1", "get mail unread", "ok 1")
				stamp = ask(sock, "get notes")
				expect(sock, "g1", "set mail %s read" % mail[0], "ok")
				# A VIEW READS THE NOTES AGAIN on `get notes` alone: a mark moves it.
				if ask(sock, "get notes") == stamp:
					raise failed("g1: get notes stood at %r after a mail was marked read" % stamp)
				expect(sock, "g1", "set mail %s read" % mail[0], "ok unchanged")
				rows = ask(sock, "list mail").split()
				if len(rows) != 4 or rows[3].split(",")[2] != "1":
					raise failed("g1: the mail marked read was listed as %r" % rows)
				expect(sock, "g1", "get mail unread", "ok 0")
				expect(sock, "g1", "set mail %s unread" % mail[0], "ok")
				expect(sock, "g1", "get mail unread", "ok 1")
				print("livecheck: g1: the mail marked read and unread, a mark already so unchanged, and counted")

				# g1: AND THE FOLDER AS ONE MBOX, sec 1655: the photo fetched
				# back into the mail from the file it was set aside to.
				box = os.path.join(scratch, "top.mbox")
				reply = ask(sock, "get note %s mbox %s" % ("0" * 64, box))
				with open(box, "rb") as f:
					written = f.read()
				if reply != "ok 1 0 %d 0" % len(written) or not written.startswith(b"From grace@example.org ") \
				   or encoded not in written or b"X-Fuzznet-Part" in written:
					raise failed("g1: the mbox answered %r, %d bytes: %r" % (reply, len(written), written[:120]))
				print("livecheck: g1: the folder written as one mbox, the photo back in its mail")

				# g2: PURGED, ITS FILE GOES WITH IT, sec 1645: held while the
				# mail is, removed when the trash is emptied.
				m = re.search(r"X-Fuzznet-Part:%20([0-9a-f]{144})", text)
				if not m:
					raise failed("g2: no part named in %r" % text[:300])
				root = m.group(1)[:64]
				# `ok HELD COUNT LENGTH whole|partial ...`: the state word.
				reply = ask(sock, "get file " + root)
				if not reply.startswith("ok ") or " whole " not in reply:
					raise failed("g2: the part's file before the purge answered %r" % reply)
				expect(sock, "g2", "set note %s trash" % mail[0], "ok")
				reply = ask(sock, "remove note trash")
				if not reply.startswith("ok "):
					raise failed("g2: emptying the trash answered %r" % reply)
				reply = ask(sock, "get file " + root)
				if reply.startswith("ok ") and " whole " in reply:
					raise failed("g2: the part's file was still held after the purge: %r" % reply)
				print("livecheck: g2: the mail purged, its photo's file went with it")

				# g3: AN ATTACHMENT PURGED, ITS FILE GOES TOO, sec 1726 --
				# unless the library names the file, or another note does.
				def attach(name, times=1):
					src = os.path.join(scratch, name)
					with open(src, "wb") as f:
						f.write(os.urandom(4096))
					put = ask(sock, "put file " + src).split()
					if len(put) < 2 or put[0] != "ok":
						raise failed("g3: put file answered %r" % put)
					ids = []
					for _ in range(times):
						added = ask(sock, "add attachment %s %s %s" % ("0" * 64, put[1], name)).split()
						if len(added) != 2 or added[0] != "ok":
							raise failed("g3: add attachment answered %r" % added)
						ids.append(added[1])
					return put[1][:64], ids

				def whole(root):
					reply = ask(sock, "get file " + root)
					return reply.startswith("ok ") and " whole " in reply

				def purge(note):
					expect(sock, "g3", "set note %s trash" % note, "ok")
					reply = ask(sock, "remove note trash")
					if not reply.startswith("ok "):
						raise failed("g3: emptying the trash answered %r" % reply)

				alone, (note,) = attach("alone.bin")
				kept, (filed,) = attach("filed.bin")
				twice, (one, other) = attach("twice.bin", 2)
				expect(sock, "g3", "add catalog %s name filed" % kept, "ok")
				if not (whole(alone) and whole(kept) and whole(twice)):
					raise failed("g3: the attached files were not held before any purge")
				purge(note)
				if whole(alone):
					raise failed("g3: an attachment purged, its file was still held")
				purge(filed)
				if not whole(kept):
					raise failed("g3: an attachment purged took a file the library names")
				purge(one)
				if not whole(twice):
					raise failed("g3: one attachment purged took a file another names")
				purge(other)
				if whole(twice):
					raise failed("g3: the last attachment naming a file purged, the file was still held")
				print("livecheck: g3: an attachment purged, its file went; one the library or "
				      "another attachment names was kept")

				# g4: AN IMPORT UNDER WAY AMONG THE HOST'S LONG WORK, sec 1729:
				# a page that stops short is said by `jobs`, the last page ends it.
				box = os.path.join(scratch, "many.mbox")
				with open(box, "wb") as f:
					for i in range(300):
						f.write(b"From a@example.org Mon Jan  1 00:00:00 2024\r\n"
						        b"From: a@example.org\r\nMessage-ID: <many%d@example.org>\r\n"
						        b"Subject: many %d\r\n\r\nline %d\r\n\r\n" % (i, i, i))
				many = ask(sock, "add folder top many").split()
				if len(many) != 2 or many[0] != "ok":
					raise failed("g4: add folder answered %r" % many)
				# EVERY PAGE TO ITS NEXT, sec 2044: a page ends by its count, its bytes or its
				# 50 ms (sec 2013), so how many pages 300 take is the host's load, not the
				# script's to assume. Each short page is among the jobs, at the NEXT it
				# named; the 300 come in once each and the pages move on.
				first = ask(sock, "add import %s %s" % (many[1], box)).split()
				if len(first) < 9 or first[0] != "ok" or first[8] == "0":
					raise failed("g4: a first page of 300 mails answered %r" % first[:9])
				page, imported, already, pages = first, 0, 0, 1
				while True:
					imported += int(page[1])
					already += int(page[2])
					at = int(page[8])
					if at == 0:
						break
					jobs = ask(sock, "rrpc jobs").replace("%20", " ").replace("%0a", "\n")
					if "importing %d 0 entries" % at not in jobs or "many.mbox" not in jobs:
						raise failed("g4: the import part way, at %d, was not among the jobs: %r" % (at, jobs[:300]))
					if pages >= 300:
						raise failed("g4: 300 mails took more than 300 pages, the last at %d" % at)
					page = ask(sock, "add import %s %d %s" % (many[1], at, box)).split()
					pages += 1
					if len(page) < 9 or page[0] != "ok" or (page[8] != "0" and int(page[8]) <= at):
						raise failed("g4: the page from %d answered %r" % (at, page[:9]))
				if imported != 300 or already:
					raise failed("g4: 300 mails in %d pages imported %d, %d of them held already"
					             % (pages, imported, already))
				jobs = ask(sock, "rrpc jobs").replace("%20", " ").replace("%0a", "\n")
				if "importing" in jobs:
					raise failed("g4: the import ended was still among the jobs: %r" % jobs[:300])
				print("livecheck: g4: an import part way was among the host's jobs at every page, and gone "
				      "once its last page, the %dth, ended it" % pages)
				# AND AN EXPORT, sec 1730: the 300 written out a page at a time.
				out = os.path.join(scratch, "many-out.mbox")
				first = ask(sock, "get note %s mbox %s" % (many[1], out)).split()
				if len(first) != 5 or first[0] != "ok" or first[4] == "0":
					raise failed("g4: a first export page of 300 answered %r" % first)
				jobs = ask(sock, "rrpc jobs").replace("%20", " ").replace("%0a", "\n")
				if "exporting %s 300 entries" % first[4] not in jobs or "many-out.mbox" not in jobs:
					raise failed("g4: the export part way was not among the jobs: %r" % jobs[:300])
				# A PAGE ENDS AFTER 50 ms TOO, however few it wrote: on a loaded host there are more.
				at = first[4]
				while at != "0":
					rest = ask(sock, "get note %s mbox %s %s" % (many[1], at, out)).split()
					if len(rest) != 5 or rest[0] != "ok" or (rest[4] != "0" and int(rest[4]) <= int(at)):
						raise failed("g4: the export page from %s answered %r" % (at, rest))
					at = rest[4]
				jobs = ask(sock, "rrpc jobs").replace("%20", " ").replace("%0a", "\n")
				if "exporting" in jobs:
					raise failed("g4: the export ended was still among the jobs: %r" % jobs[:300])
				print("livecheck: g4: an export part way was among the host's jobs, and gone once it ended")
			finally:
				for sub in subs:
					sub.close()
				d.stop()
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except (subprocess.TimeoutExpired, OSError) as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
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
	print("livecheck: local subscribers were told what changed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
