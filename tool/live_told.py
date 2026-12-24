#!/usr/bin/env python3
"""What changed without this host's asking, told to its clients: sec 2012.

Two hosts of one person, R the estate's root and A joined to it, and a third
store, T, of its own:

    m  a mail imported on R reaches A; with A's client subscribed, R marks it
       read by the text verb, and A's subscriber reads `event mail -` and A
       lists it read; then R marks it unread in binary (`fuzznet
       notes-mail-read`), and A's subscriber reads `event mail -` again and A
       lists it unread. Against a host that tells nothing of a mark filed from
       another, A lists the mark and its subscriber reads no event
    t  T, a line in each of two conversations written sixty-odd days back
       under faketime and started again on the real clock with its trim due
       every 2 s and no rule: subscribed, the rule `prune messages contact=X
       age 1d` set as T's setting, its subscriber reads `event message X` once
       the next round's trim runs, within a round of 60 s, and x's line is a shell while y's reads, and no event names
       y. Against a host whose trim tells nothing, the line is a shell and the
       subscriber reads no event

The faults build, for `FZN_TUNE_TRIM_EVERY`. SKIPPED for t, said, when
faketime is absent.

BOUNDED FROM INSIDE as live_named.py is: one deadline, each daemon in its own
process group, every daemon checked gone, and every socket read under a
timeout.

Exit 0 on a pass, 1 on a failure.
"""

import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import CONTACT, LINE_ID, OTHER_CONTACT, ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0

# A RECORD REACHES A SIBLING in a round of its writer's or of the reader's: 60 s
# each, and twice that at load.
ROUND_S = 150.0


def main(argv):
	if len(argv) != 3:
		print("usage: live_told.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(44000, 4, 500, 3)
	port = {"r": str(base), "a": str(base + 1), "t": str(base + 2)}
	subs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who, tag=None, fake=None):
			started[tag or who] = daemon(run, tag or who, dirs[who], socks[who], fake=fake,
			                             extra=["--udp-port=" + port[who]])
			return started[tag or who]

		def said(who, line):
			return ask(socks[who], line).strip()

		def polled(who, line, test, what, wait=15.0):
			until = time.monotonic() + wait
			while True:
				got = said(who, line)
				if test(got):
					return got
				if time.monotonic() > until:
					raise failed("%s: %s answered %r, %s" % (who, line, got, what))
				time.sleep(0.3)

		def read_mark(who, mail):
			"""The mail's READ field in `who`'s `list mail`, None where it is not listed."""
			for r in said(who, "list mail").split()[3:]:
				f = r.split(",")
				if f[0] == mail and len(f) > 2:
					return f[2]
			return None

		def told(sub, want, what, wait):
			"""Every line `sub` reads until `want` is among them, within `wait`."""
			got = []
			until = time.monotonic() + wait
			while want not in got:
				if time.monotonic() > until:
					raise failed("%s: no %r within %.0f s; read %r" % (what, want, wait, got))
				got += sub.lines_within(1.0)
			return got

		try:
			# THE ESTATE: R a root, A joined to it as live_named.py joins.
			os.mkdir(dirs["r"])
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			up("r")
			polled("r", "status", lambda g: g.startswith("ok "), "not answering", 30.0)
			expect(socks["r"], "r", "set setting host net/address 127.0.0.1 " + port["r"], "ok")
			os.mkdir(dirs["a"])
			up("a")
			got = said("a", "get prekey").split()
			card = said("r", "add peer %s delegable" % got[1]).split()
			if len(card) != 2 or card[0] != "ok":
				raise failed("r: add peer answered %r" % card)
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			if not said("a", "add join " + path).startswith("ok"):
				raise failed("a: add join did not take")
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				try:
					if said("a", "status").startswith("ok "):
						break
				except OSError:
					pass
				time.sleep(0.2)
			polled("a", "list capability", lambda g: "member,1,1,0" in g.split()[2:],
			       "not a member", 60.0)
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			# m: A MAIL ON R, reaching A.
			eml = os.path.join(scratch, "harbour.eml")
			with open(eml, "wb") as f:
				f.write(b"From: Grace <grace@example.org>\r\nMessage-ID: <harbour@example.org>\r\n"
				        b"Subject: harbour\r\n\r\nThe boats are in.\r\n")
			reply = said("r", "add import %s %s" % ("0" * 64, eml))
			if not reply.startswith("ok 1 "):
				raise failed("m: the mail imported answered %r" % reply)
			mail = [r.split(",")[0] for r in said("r", "list mail").split()[3:]]
			if len(mail) != 1:
				raise failed("m: R lists %r, not the one mail" % mail)
			mail = mail[0]
			polled("a", "list mail", lambda g: mail + "," in g, "the mail never reached A", ROUND_S)
			if read_mark("a", mail) != "0":
				raise failed("m: A lists the mail %r, not unread" % said("a", "list mail"))
			sub = subscriber(socks["a"], "a")
			subs.append(sub)
			if sub.first != "ok events":
				raise failed("m: A's `get events` answered %r" % sub.first)

			# READ BY THE TEXT VERB on R: A's client told.
			expect(socks["r"], "r", "set mail %s read" % mail, "ok")
			try:
				told(sub, "event mail -", "m: A's subscriber, R's mark read", ROUND_S)
			except failed as e:
				raise failed("%s; A lists the mail's mark as %r" % (e, read_mark("a", mail)))
			polled("a", "list mail", lambda g: read_mark("a", mail) == "1",
			       "the mark read was told and not listed", 15.0)
			print("livecheck: m: a mail marked read on R was told to A's client as event mail, "
			      "and A lists it read")

			# UNREAD IN BINARY on R, by the command line.
			r = subprocess.run([cli, "notes-mail-read", "--id", mail, "--kind", "unread",
			                    "--node-socket", socks["r"]], capture_output=True, timeout=30)
			if r.returncode != 0:
				raise failed("m: notes-mail-read --kind unread ended %d: %r"
				             % (r.returncode, r.stdout + r.stderr))
			try:
				told(sub, "event mail -", "m: A's subscriber, R's mark unread in binary", ROUND_S)
			except failed as e:
				raise failed("%s; A lists the mail's mark as %r" % (e, read_mark("a", mail)))
			polled("a", "list mail", lambda g: read_mark("a", mail) == "0",
			       "the mark unread was told and not listed", 15.0)
			print("livecheck: m: marked unread in binary on R, told to A's client again, "
			      "and A lists it unread")
			for who in ("a", "r"):
				started.pop(who).stop()

			# t: LINES ENDED BY THE RULES, told.
			if not shutil.which("faketime"):
				print("livecheck: t: SKIPPED, faketime is not installed")
			else:
				os.mkdir(dirs["t"])
				command(run, ["--fuzznet-dir=" + dirs["t"], "--new-root"], None)
				then = datetime.datetime.now() - datetime.timedelta(days=62)
				up("t", "t-old", fake="@" + then.strftime("%Y-%m-%d") + " 12:00:00")
				for contact in (CONTACT, OTHER_CONTACT):
					expect(socks["t"], "t", "add message %s out %s an%%20old%%20line"
					       % (contact, LINE_ID), "ok")
				written = said("t", "list message " + CONTACT).split(" ", 4)[4].split(",")
				if int(written[6]) > (time.time() - 31 * 86400) * 1000:
					raise failed("t: the line was written at %s ms: faketime did not take" % written[6])
				started.pop("t-old").stop()
				os.environ["FZN_TUNE_TRIM_EVERY"] = "2"
				up("t")
				sub = subscriber(socks["t"], "t")
				subs.append(sub)
				if sub.first != "ok events":
					raise failed("t: `get events` answered %r" % sub.first)
				if said("t", "list message " + CONTACT).split(" ", 4)[4].split(",")[7] != "1":
					raise failed("t: x's line did not read with no rule")
				expect(socks["t"], "t", "set setting host retention/1 prune messages contact=%s age 1d"
				       % CONTACT, "ok")
				try:
					got = told(sub, "event message " + CONTACT, "t: the trim's event", ROUND_S)
				except failed as e:
					passes = [l for l in started["t"].log().splitlines() if "trim" in l]
					raise failed("%s; x's line reads %s; T logged %r" % (
						e, said("t", "list message " + CONTACT).split(" ", 4)[4].split(",")[7],
						passes[-3:]))
				got += sub.lines_within(5.0)
				readable = [said("t", "list message " + c).split(" ", 4)[4].split(",")[7]
				            for c in (CONTACT, OTHER_CONTACT)]
				if readable != ["0", "1"]:
					raise failed("t: after the trim x's line reads %s and y's %s" % tuple(readable))
				if "event message " + OTHER_CONTACT in got:
					raise failed("t: y, which the rule does not reach, was told trimmed: %r" % got)
				print("livecheck: t: x's month trimmed by T's setting was told as event message X, "
				      "and y's, kept, was not")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-30:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			for s in subs:
				s.close()
			for d in started.values():
				d.stop()
	print("livecheck: what changed without the client's asking was told")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
