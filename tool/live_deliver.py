#!/usr/bin/env python3
"""A line delivered to a contact: `make livecheck`, sec 613.

Two stores over loopback, S and R, neither in the other's estate. S grants
R the contact capability and R accepts the card, so R holds the pairing it
delivers under:

    a  R writes a line to S: it goes at once, S answers held and files it
       IN under R's key, and R marks it delivered
    b  S restarted under `policy messages drop`: R's next line is refused,
       stays being sent, and S files nothing
    c  S, having no other device, settled the first line at its first pass
       after filing it; restarted with no rule, and R restarted, R offers the
       waiting line again and the first for settlement: one is held, the
       other answered settled (sec 615)
    d  S down, R's next line goes unanswered; a client subscribed at R, S started
       again: R delivers it, and the client is told `event message` naming S, with
       nothing asked (sec 1988)

Against a daemon whose contact branch never reaches the messages, phase a
is refused in words and nothing is delivered; against one that files
regardless of the rules, phase b files.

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
from live_events import subscriber  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 420.0

OFFERED_RE = re.compile(r"(\d+) line\(s\) offered to 127\.0\.0\.1: (\d+) delivered, "
                        r"(\d+) settled, (\d+) refused, (\d+) unanswered")
# A ROUND'S OWN END, after its fetches and log pass: "history pass" comes
# before them (sec 637).
ROUND_RE = ROUND_DONE_RE
LINE_1 = "31" * 16
LINE_2 = "32" * 16
LINE_3 = "33" * 16
# A prekey's text: version and object, a byte each, then the host's key.
PREKEY_HOST = slice(4, 68)


def offers(d):
	"""Every delivery `d` has logged, as (offered, delivered, refused, unanswered)."""
	return [tuple(int(g) for g in m.groups()) for m in OFFERED_RE.finditer(d.log())]


def lines(sock, who, key):
	"""`who`'s lines with `key`, as {id: (direction, state, text)}."""
	reply = ask(sock, "list message " + key)
	head = reply.split("\n", 1)[0].split(" ")
	if len(head) < 4 or head[0] != "ok":
		raise failed("%s: list message answered %r" % (who, reply))
	out = {}
	for row in reply.split(" ", 4)[4:] if head[2] != "0" else []:
		for line in row.split(" "):
			f = line.split(",", 8)
			if len(f) == 9:
				out[f[2]] = (f[3], f[4], f[8])
	return out


def main(argv):
	if len(argv) != 2:
		print("usage: live_deliver.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port_s = str(free_slot(18000, 1, 2000, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ("s", "r")}
		socks = {k: os.path.join(sock_dir, k) for k in ("s", "r")}
		for d in dirs.values():
			os.mkdir(d)
		try:
			for who in ("s", "r"):
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			s_key = command(run, ["--fuzznet-dir=" + dirs["s"], "--prekey"], None)[PREKEY_HOST]
			r_prekey = command(run, ["--fuzznet-dir=" + dirs["r"], "--prekey"], None)
			r_key = r_prekey[PREKEY_HOST]
			s_args = ["--udp-port=" + port_s]

			# a: R delivers a line, and S files it.
			s = daemon(run, "s1", dirs["s"], socks["s"], extra=s_args)
			try:
				expect(socks["s"], "s", "add contact rory " + r_key, "ok")
				card = ask(socks["s"], "grant share rory " + r_prekey)
				if not card.startswith("ok "):
					raise failed("a: grant share answered %r" % card)
				card_path = os.path.join(scratch, "card")
				with open(card_path, "w") as f:
					f.write(card.split(" ", 1)[1])
				r = daemon(run, "r1", dirs["r"], socks["r"])
				try:
					expect(socks["r"], "r", "add contact sam " + s_key, "ok")
					expect(socks["r"], "r", "add received sam 127.0.0.1 %s %s"
					       % (port_s, card_path), "ok")
					expect(socks["r"], "r", "add message sam out %s hello%%20sam" % LINE_1, "ok")
					got = r.wait_for(OFFERED_RE, "R's delivery")
					if tuple(int(g) for g in got.groups()) != (1, 1, 0, 0, 0):
						raise failed("a: R's delivery was %r, not one line delivered"
						             % (got.groups(),))
					held = lines(socks["r"], "r", s_key)
					if held.get(LINE_1, ("", "", ""))[:2] != ("out", "delivered"):
						raise failed("a: R's line is %r" % (held,))
					filed = lines(socks["s"], "s", r_key)
					if filed != {LINE_1: ("in", "-", "hello%20sam")}:
						raise failed("a: S holds %r" % (filed,))
				finally:
					r.stop()
			finally:
				s.stop()
			print("livecheck: a: R's line was delivered, and S filed it IN under R")

			# b: S keeps no messages: refused, nothing filed.
			s = daemon(run, "s2", dirs["s"], socks["s"],
			           extra=s_args + ["--log-rule=policy messages drop"])
			try:
				r = daemon(run, "r2", dirs["r"], socks["r"])
				try:
					expect(socks["r"], "r", "add message sam out %s again" % LINE_2, "ok")
					got = r.wait_for(OFFERED_RE, "R's offer to S")
					if tuple(int(g) for g in got.groups()) != (1, 0, 0, 1, 0):
						raise failed("b: R's offer was %r, not one line refused"
						             % (got.groups(),))
					held = lines(socks["r"], "r", s_key)
					if held.get(LINE_2, ("", "", ""))[:2] != ("out", "-"):
						raise failed("b: R's refused line is %r" % (held,))
					filed = lines(socks["s"], "s", r_key)
					if LINE_2 in filed:
						raise failed("b: S, keeping no messages, filed %r" % (filed,))
				finally:
					r.stop()
			finally:
				s.stop()
			print("livecheck: b: S keeping no messages refused the line, and filed nothing")

			# c: S keeps them again: the waiting line goes, and the first,
			# settled at S -- which has no other device -- is answered so.
			s = daemon(run, "s3", dirs["s"], socks["s"], extra=s_args)
			try:
				s.wait_for(ROUND_RE, "S's round")
				r = daemon(run, "r3", dirs["r"], socks["r"])
				try:
					got = r.wait_for(OFFERED_RE, "R's re-offer")
					if tuple(int(g) for g in got.groups()) != (2, 1, 1, 0, 0):
						raise failed("c: R's re-offer was %r, not the waiting line "
						             "delivered and the first settled" % (got.groups(),))
					held = lines(socks["r"], "r", s_key)
					if held.get(LINE_1, ("", "", ""))[:2] != ("out", "settled"):
						raise failed("c: R's first line is %r" % (held,))
					filed = lines(socks["s"], "s", r_key)
					if sorted(filed) != sorted([LINE_1, LINE_2]):
						raise failed("c: S holds %r" % (filed,))
				finally:
					r.stop()
			finally:
				s.stop()
			print("livecheck: c: the waiting line was offered again and S holds both; the "
			      "first settled")

			# d: S away, R's line unanswered; S back, and R's client told of the delivery.
			r = daemon(run, "r4", dirs["r"], socks["r"])
			try:
				expect(socks["r"], "r", "add message sam out %s while%%20away" % LINE_3, "ok")
				got = r.wait_for(OFFERED_RE, "R's offer to S away", 60.0)
				if tuple(int(g) for g in got.groups()) != (1, 0, 0, 0, 1):
					raise failed("d: R's offer to S away was %r, not one line unanswered"
					             % (got.groups(),))
				sub = subscriber(socks["r"], "d")
				if sub.first != "ok events":
					raise failed("d: get events answered %r" % sub.first)
				s = daemon(run, "s4", dirs["s"], socks["s"], extra=s_args)
				try:
					def delivered():
						return [o for o in offers(r) if o[1]]

					until = time.monotonic() + 120.0
					while not delivered():
						if time.monotonic() > until or live_trim.left() < 1.0:
							raise failed("d: R never delivered its line to S come back: %r"
							             % (offers(r),))
						time.sleep(0.2)
					told = sub.lines_within(3.0)
					sub.close()
					if "event message " + s_key not in told:
						raise failed("d: R delivered %r and its client was told %r, not "
						             "event message %s" % (delivered(), told, s_key))
					held = lines(socks["r"], "r", s_key)
					if held.get(LINE_3, ("", "", ""))[:2] != ("out", "delivered"):
						raise failed("d: R's line is %r" % (held,))
				finally:
					s.stop()
			finally:
				r.stop()
			print("livecheck: d: S came back, R delivered the waiting line, and its client "
			      "was told event message naming S")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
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
	print("livecheck: a line was delivered to a contact, refused by a host keeping none, "
	      "and offered again")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
