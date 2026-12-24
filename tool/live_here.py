#!/usr/bin/env python3
"""One person's programs on one machine, each with a store of its own: `make
livecheck`, sec 1758. What two apps on one Android phone are: two unix users
there, so no shared store, and one person's estate all the same.

Every daemon takes the first free port of fuzznet's span, as apps do.

    a  A is a person's first program: its own estate. `add invite here` gives
       a code, with no `net/address` set; a plain invite is refused for want
       of one. The code says 127.0.0.1, and an ask from another address of
       this machine's is refused
    b  B, fresh, joins by it: it reads A's setting, A reads B's, and both are
       named as one machine and stand as roots. What one changes the other
       has within 20 s, not at the next timed round
    c  B restarted on a port nobody told A of: they find each other again
    d  A and B restarted in the other order, each on the other's old port:
       the same
    e  A gone for good, its store with it: B, a root, still writes the
       estate's settings, and C, a third program, joins B. C removed and
       installed again by its name takes the place of the one that was,
       which is voted out and no root
    f  L, a laptop joined by an ordinary card and made a root, sees the phone's programs as
       one machine; `revoke machine` votes every one of them out, the one
       gone too, and not L; with no authority, L is refused for each that is a root
    g  G lets H in, and H votes G out in the middle of asking it, which goes
       on running: G is told nothing written after, and what it writes is taken by nobody, I, let
       in by H later, included
    h  M, a computer, makes the estate, P, a phone's program, joins it by a card
       and is no root, and P lets Q in: M, P and Q each say P and Q are one
       machine, Q its program; Q installed again, the old one is voted out; and
       M votes the phone out whole (sec 1771)

Against a daemon with no `here`, a fails.

BOUNDED: one deadline; each daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import base64
import hashlib
import os
import shutil
import signal
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1080.0

SPAN = ["--udp-port=span"]
# Well inside the minute between timed rounds, which is what it tells from.
SOON = 20.0


def until(what, test, within=150.0):
	end = time.monotonic() + within
	while True:
		try:
			got = test()
		except OSError:
			got = None	# starting again in place
		if got:
			return got
		if time.monotonic() > end:
			raise failed(what)
		time.sleep(0.5)


def outside():
	"""This machine's address on a network, or None where it is on none. Nothing
	is sent: a datagram socket is only told where it would send."""
	with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
		try:
			s.connect(("192.0.2.1", 9))
		except OSError:
			return None
		got = s.getsockname()[0]
	return None if got.startswith("127.") else got


def main(argv):
	if len(argv) != 2:
		print("usage: live_here.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in "abclghizmpq"}
		socks = {k: os.path.join(sock_dir, k) for k in "abclghizmpq"}
		started, runs = {}, [0]

		# WHICH MACHINE EACH IS (sec 1816): the programs of one phone share
		# an OS id, every other letter is a machine of its own -- all run
		# here, where one /etc/machine-id would make them one machine.
		machine_of = {"a": "phone1", "b": "phone1", "c": "phone1", "p": "phone2", "q": "phone2"}

		def start(who):
			runs[0] += 1
			os.environ["FZN_MACHINE_ID"] = hashlib.sha256(
				machine_of.get(who, "machine-" + who).encode()).hexdigest()
			started[who] = daemon(run, "%s%d" % (who, runs[0]), dirs[who], socks[who], extra=SPAN)

		def stop(who):
			started.pop(who).stop()

		def key(who):
			return ask(socks[who], "get identity").split()[1]

		def reads(who, name, value):
			return lambda: ask(socks[who], "get setting estate " + name) == "ok root " + value

		def said(who, name, value, to, within=150.0):
			expect(socks[who], who, "set setting estate %s %s" % (name, value), "ok")
			for other in to:
				until("%s's %s did not reach %s in %d s" % (who, name, other, within),
				      reads(other, name, value), within)

		def let_in(host, device, program=""):
			code = ask(socks[host], "add invite here" + program).split()
			if code[:1] != ["ok"] or not code[1].startswith("FZI1:"):
				raise failed("add invite here on %s answered %r" % (host, code))
			got = ask(socks[device], "add join " + code[1])
			if not got.startswith("ok"):
				raise failed("%s's add join answered %r" % (device, got))
			return code[1]

		try:
			for who in "abclz":
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			start("a")
			a = key("a")
			expect(socks["a"], "a", "set setting estate x/before 1", "ok")
			got = ask(socks["a"], "add invite")
			if not got.startswith("error this host has no net/address"):
				raise failed("a: a plain invite with no address said %r" % got)
			code = ask(socks["a"], "add invite here").split()[1]
			raw = base64.b32decode(code[5:] + "=" * (-len(code[5:]) % 8))
			if not raw.endswith(b"127.0.0.1"):
				raise failed("a: an invite for here says it is at %r" % raw[82:])
			# THE SAME CODE BY ANOTHER WAY IN, this machine's own address on a
			# network, which is how anyone else on it would come.
			out = outside()
			if out:
				start("z")
				moved = base64.b32encode(raw[:-len(b"127.0.0.1")] + out.encode()).decode().rstrip("=")
				got = ask(socks["z"], "add join " + code[:5] + moved)
				if not got.startswith("ok"):
					raise failed("a: the code moved to %s was not even asked by: %r" % (out, got))
				until("a: an ask from %s was not refused" % out,
				      lambda: "an invite's ask refused" in started["a"].log(), 20.0)
				if "joined by an invite" in started["a"].log():
					raise failed("a: a code for this machine let one in from %s" % out)
				stop("z")
			else:
				print("livecheck: a: NOT tried from outside: this machine has no address but its own")
			ask(socks["a"], "remove invite")
			print("livecheck: a: a code for this machine alone, from a host that has no address")

			start("b")
			b = key("b")
			let_in("a", "b", " as se.vibes.b")
			until("b: B never read A's setting", reads("b", "x/before", "1"))
			said("a", "x/one", "1", "b")

			def one_machine(who, keys):
				w = ask(socks[who], "list machine").split()
				at = dict(reversed(r.split(",")) for r in w[2:])
				return w[0] == "ok" and all(k in at for k in keys) and len(set(at[k] for k in keys)) == 1
			until("b: A and B are not one machine as A sees it", lambda: one_machine("a", (a, b)))
			until("b: A and B are not one machine as B sees it", lambda: one_machine("b", (a, b)))
			# DERIVED, NOT DRAWN (sec 1816): the id is BLAKE2b-8 of "fuzznet
			# machine", the estate's genesis root (A, which made it) and the
			# OS's machine id, so a program joined another way works it out
			# alike.
			os_id = hashlib.sha256(b"phone1").hexdigest().encode()
			if os_id and len(os_id) >= 32:
				w = ask(socks["a"], "list machine").split()
				at = dict(reversed(r.split(",")) for r in w[2:])
				want = hashlib.blake2b(b"fuzznet machine" + bytes.fromhex(a) + os_id,
				                       digest_size=8).hexdigest()
				if at.get(a) != want:
					raise failed("b: A's machine is %r, not the id derived from the estate and "
					             "this machine's, %s" % (at.get(a), want))
			# THE SAME STANDING: B's word is a root's.
			until("b: B never wrote as a root",
			      lambda: ask(socks["b"], "set setting estate x/by-b 2") == "ok"
			      and reads("b", "x/by-b", "2")())
			until("b: B's setting never reached A", reads("a", "x/by-b", "2"))
			# AT ONCE, not at a timed round a minute off: one hand holds both.
			# EACH AFTER A QUIET WHILE, or the rounds a joining or the write
			# before it started carry it, and it says nothing.
			time.sleep(10)
			said("a", "x/soon-a", "1", "b", SOON)
			time.sleep(10)
			said("b", "x/soon-b", "1", "a", SOON)
			print("livecheck: b: a second program joined by it, named as the same machine, with the "
			      "same standing")

			def port(who):
				got = [l for l in started[who].log().splitlines() if "serving on udp port" in l]
				return got[-1].split("udp port ")[1].split(",")[0] if got else None
			was = port("a"), port("b")
			stop("b")
			# SOMETHING ELSE TAKES B's PORT, so it comes back on another.
			start("c")
			if port("c") != was[1]:
				raise failed("c: the fixture's third program took %s, not B's %s" % (port("c"), was[1]))
			start("b")
			if port("b") == was[1]:
				raise failed("c: B came back on its old port")
			said("a", "x/two", "1", "b")
			said("b", "x/three", "1", "a")
			print("livecheck: c: B back on another port, and each found the other")
			stop("c")
			stop("a")
			stop("b")
			start("b")
			start("a")
			if (port("a"), port("b")) == was:
				raise failed("d: started in the other order they took the same ports")
			said("a", "x/four", "1", "b")
			said("b", "x/five", "1", "a")
			print("livecheck: d: started the other way round, each on the other's port, and found")

			stop("a")
			shutil.rmtree(dirs["a"])
			said("b", "x/alone", "1", "")
			if not reads("b", "x/alone", "1")():
				raise failed("e: with A gone, B wrote nothing")
			start("c")
			let_in("b", "c", " as se.vibes.c")
			until("e: C never joined", reads("c", "x/before", "1"))
			# REMOVED AND INSTALLED AGAIN: a new key by the old name.
			was_c = key("c")
			stop("c")
			shutil.rmtree(dirs["c"])
			os.mkdir(dirs["c"])
			start("c")
			c = key("c")
			let_in("b", "c", " as se.vibes.c")
			until("e: the C removed was not voted out for the one in its place",
			      lambda: was_c in ask(socks["b"], "list vote") and was_c not in ask(socks["b"], "list root"))
			# ON THE PORT OF THE ONE REMOVED, and answered by its own name there.
			said("b", "x/soon-again", "1", "c", SOON)
			# IN CHARGE AFTER ITS WAIT: A, gone but still in the set, could object (sec 1936).
			until("e: C was never in charge, with the same standing as B", lambda: c in ask(socks["c"], "list root"), 90.0)
			said("c", "x/soon-back", "1", "b", SOON)
			if not ask(socks["b"], "add invite here as no/name").startswith("malformed NAME"):
				raise failed("e: a program's name out of shape was taken")
			until("e: C never read what A once wrote", reads("c", "x/before", "1"))
			until("e: B and C are not one machine", lambda: one_machine("b", (b, c)))
			print("livecheck: e: the first program gone with its store, the second carries on and "
			      "lets a third in")

			start("l")
			card = ask(socks["b"], "add peer %s delegable" % ask(socks["l"], "get prekey").split()[1]).split()
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			if not ask(socks["l"], "add join %s 127.0.0.1 %s" % (path, port("b"))).startswith("ok"):
				raise failed("f: L did not join")
			until("f: L never saw the phone's programs as one machine", lambda: one_machine("l", (b, c)))
			l = key("l")
			# NAMED AS ITS OWN MACHINE, derived (sec 1816), never the phone's.
			w = ask(socks["l"], "list machine").split()
			at = dict(reversed(r.split(",")) for r in w[2:])
			if l in at and at[l] == at.get(b):
				raise failed("f: L, joined by a card, was named as of the phone's machine")
			got = ask(socks["l"], "revoke machine " + b)
			# A MEMBER'S VOTE may be cast on a member, which the C removed is, a
			# root no more; on the three that stand as roots, no.
			if got.startswith("ok") and got != "ok 1 3 0 0":
				raise failed("f: a laptop with no authority voted a machine out: %r" % got)
			expect(socks["b"], "b", "add root " + l, "ok " + l)
			# A AND THE OLD C, GONE, ARE OF IT STILL, voted out with the two left.
			end = time.monotonic() + 150.0
			while True:
				got = ask(socks["l"], "revoke machine " + b)
				if got == "ok 4 0 0 0":
					break
				if time.monotonic() > end:
					raise failed("f: L, made a root, voting the machine out said %r" % got)
				time.sleep(1.0)
			gone = ask(socks["l"], "list vote")
			if set(r.split(",")[0] for r in gone.split()[3:]) != {a, b, c, was_c}:
				raise failed("f: the votes held are %r" % gone[:300])
			print("livecheck: f: from a laptop, the phone's programs were one machine, voted out together")

			# THE FIRST DEVICE STOLEN, and still running: the one every other
			# joined through, which each asks from its start on.
			for who in ("g", "h", "i"):
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["g"], "--new-root"], None)
			start("g")
			start("h")
			g = key("g")
			let_in("g", "h")
			until("g: H never joined", lambda: one_machine("h", (g, key("h"))))
			said("g", "x/ours", "1", "h")
			# CAUGHT MID-CONVERSATION (sec 1833): G stopped while H's round
			# asks it, the vote cast and a setting written meanwhile, and G
			# let go on. A round took what it pushed from the store as it
			# stood by then, so G was told, the once in some runs the vote
			# happened to fall there.
			rounds = started["h"].log().count("a round with")
			os.kill(started["g"].proc.pid, signal.SIGSTOP)
			try:
				expect(socks["h"], "h", "set setting estate x/kick 1", "ok")
				until("g: H began no round", lambda: started["h"].log().count("a round with") > rounds, 20.0)
				time.sleep(0.3)
				expect(socks["h"], "h", "revoke machine " + g, "ok 1 0 0 0")
				said("h", "x/after", "1", "")
			finally:
				os.kill(started["g"].proc.pid, signal.SIGCONT)
			time.sleep(6.0)
			if ask(socks["g"], "get setting estate x/after") != "ok absent":
				raise failed("g: voted out while H was asking it, G was told what H wrote after")
			start("i")
			let_in("h", "i")
			until("g: I never joined", reads("i", "x/after", "1"))
			said("i", "x/after-i", "1", "h")
			ask(socks["g"], "set setting estate x/theirs 1")
			# PAST A TIMED ROUND of each.
			time.sleep(75)
			for name in ("x/after", "x/after-i"):
				if ask(socks["g"], "get setting estate " + name) != "ok absent":
					# WHO TOLD IT, AND WHAT EACH HOLDS of the vote: the
					# failure is intermittent, so it says enough to chase.
					told = [l[-220:] for l in started["g"].log().splitlines()
					        if name in l or "revok" in l or "voted" in l][-12:]
					raise failed("g: a first device voted out was told %s; G holds %r of it; "
					             "G's roots %r, H's roots %r, H's votes %r; G said %r"
					             % (name, ask(socks["g"], "get setting estate " + name),
					                ask(socks["g"], "list root")[:300], ask(socks["h"], "list root")[:300],
					                ask(socks["h"], "list vote")[:300], told))
			for who in ("h", "i"):
				if ask(socks[who], "get setting estate x/theirs") != "ok absent":
					raise failed("g: %s took what a device voted out wrote" % who)
			if g in ask(socks["i"], "list peer"):
				raise failed("g: a device let in after the vote serves the one voted out")
			print("livecheck: g: the first device, voted out and still running, hears nothing more "
			      "and is heard by nobody")

			# A COMPUTER FIRST AND THEN A PHONE, the usual order.
			for who in "ghi":
				stop(who)
			for who in "mpq":
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["m"], "--new-root"], None)
			start("m")
			start("p")
			card = ask(socks["m"], "add peer %s delegable" % ask(socks["p"], "get prekey").split()[1]).split()
			with open(path, "w") as f:
				f.write(card[1] + "\n")
			if not ask(socks["p"], "add join %s 127.0.0.1 %s" % (path, port("m"))).startswith("ok"):
				raise failed("h: P did not join")
			expect(socks["m"], "m", "set setting estate x/h 1", "ok")
			until("h: P never joined", reads("p", "x/h", "1"))
			start("q")
			let_in("p", "q", " as se.vibes.q")
			until("h: Q never joined", reads("q", "x/h", "1"))
			p, q, m = key("p"), key("q"), key("m")
			for who in "qpm":
				until("h: P and Q are not one machine as %s sees it" % who, lambda: one_machine(who, (p, q)))
			until("h: which program Q is was not said to M",
			      lambda: ask(socks["m"], "get setting host=%s host/program" % q).endswith(" se.vibes.q"))
			if os.path.exists(os.path.join(dirs["q"], ".here")):
				raise failed("h: Q goes on saying it")
			# NAMED AS ITS OWN MACHINE, as L is above: listed at all, once it has
			# derived that, is no fault.
			w = ask(socks["m"], "list machine").split()
			at = dict(reversed(r.split(",")) for r in w[2:])
			if m in at and at[m] == at.get(p):
				raise failed("h: the computer is named as of the phone")
			# Q REMOVED AND INSTALLED AGAIN: the old one voted out by P's word.
			stop("q")
			shutil.rmtree(dirs["q"])
			os.mkdir(dirs["q"])
			start("q")
			let_in("p", "q", " as se.vibes.q")
			until("h: Q, installed again, never joined", reads("q", "x/h", "1"))
			until("h: M never heard that the Q removed is voted out", lambda: q in ask(socks["m"], "list vote"))
			until("h: M does not see the new Q on the phone", lambda: one_machine("m", (p, key("q"))))
			got = ask(socks["m"], "revoke machine " + p)
			if not got.startswith("ok ") or not all(k in ask(socks["m"], "list vote") for k in (p, q, key("q"))):
				raise failed("h: the phone voted out said %r" % got)
			print("livecheck: h: a phone that is no root lets a program in, and is voted out with it")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			if os.environ.get("FZN_LIVE_LOGS"):
				for who, d in started.items():
					print("== %s\n%s" % (who, d.log()[-6000:]), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: one person's programs on one machine are one estate, whichever of them is left")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
