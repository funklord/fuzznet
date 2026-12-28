#!/usr/bin/env python3
"""A device of one's own made to ring from another, so that it is found:
`make livecheck`, secs 2183 and 2194. Nothing here plays a sound: a program at the
device only says that it does.

Three daemons on loopback, each a machine of one user's (the faults build):
R the first, P and T joined by R's cards.

    a  R asks P: P's programs are told `event ring KEY` and it is listed there;
       none takes it up, so R says that nothing there can sound
    b  asked again by the command line, a program at P saying it sounds: R says
       that it rings; ended at P, R says that somebody ended it there, and is
       refused nothing; asked anew at once it rings, and ended again R says until
       when it is refused; asked anew meanwhile P does not ring, and does once
       its person lets it
    c  asked, taken up, and ended by R: P is told, and rings no more
    d  P not running: R says that it was not reached and asks on; P started,
       it rings with nobody asking anew
    e  P makes R ring and is marked lost there meanwhile: R rings no more. R makes it ring all the same, and its row says lost;
       P asking R to ring gets nothing, and R's programs are told nothing
    i  ended by hand at P, which is then started again: refused still; barred at P
       by its command line while it rings, which ends it, and still after another
       start; and let again
    j  barred at P, R, in charge of all, insists: P is told by a setting, lets it
       and rings; barred there again, the same word lets nobody; T, in charge of
       nothing, insists in vain
    k  Q, a second program of P's machine: both ring for R; barred at P, R rings
       Q neither, and let at Q, P again; T calls itself P's machine from another:
       it is asked nothing when R asks P, and what P holds against T is not held
       against R, whose machine T calls itself next
    f  T's own rule, `remote/permit/ring none`: T is not made to ring, said
    g  asked for again and again, T refuses after its burst, said as busy, and
       P, which asked nothing of it, is still let
    h  given a fourth argument, a fuzznetd of before: T runs it, and R says
       that it is too old

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, every
daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_rejoin import daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1100.0


def main(argv):
	if len(argv) not in (3, 4):
		print("usage: live_ring.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET [PATH_TO_OLDER_FUZZNETD]", file=sys.stderr)
		return 2

	class run:
		pass

	new = run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(45900, 4, 400, 4)
	port = {k: str(base + i) for i, k in enumerate("rptq")}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started, runs = {}, [0]
		os.environ["FZN_TUNE_PULL_EVERY"] = "4"

		def up(who, binary=new):
			runs[0] += 1
			os.environ["FZN_MACHINE_ID"] = "ring-" + ("p" if who == "q" else who)
			run.fuzznetd = binary
			started[who] = daemon(run, "%s%d" % (who, runs[0]), dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]])
			run.fuzznetd = new
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def said(who, line):
			return ask(socks[who], line).strip()

		def cli(who, *args):
			r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]),
			                   capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					got = test()
				except OSError:
					got = None
				if got:
					return got
				if time.monotonic() > end:
					raise failed("%s; ringing %r" % (what, {k: said(k, "list ring")[:600] for k in started}))
				time.sleep(0.2)

		def rows(who, where):
			"""Each ring of `who`'s that is `here` or `there`, as (key, state, left, lost)."""
			got = said(who, "list ring").split()
			if got[:2] != ["ok", "0"]:
				raise failed("%s listed %r" % (who, got))
			return [tuple(w.split(",")[1:5]) for w in got[4:] if w.startswith(where + ",")]

		def stands(of, state):
			"""Whether R says `state` of the one it asked."""
			return lambda: [r for r in rows("r", "there") if r[0] == key[of] and r[1] == state]

		def taken(who, how="sounds"):
			return said(who, "set ring " + how)

		def heard(sub, who, within=15.0):
			end = time.monotonic() + within
			while time.monotonic() < end:
				if "event ring " + key[who] in sub.lines_within(0.05):
					return
			raise failed("%s: its programs were not told `event ring` of %s" % (sub.tag, who))

		try:
			# T FIRST, whose key is known then: the others take it for one on another machine.
			for who in "trp":
				os.mkdir(dirs[who])
				up(who)
				if who == "t":
					os.environ["FZN_TUNE_ELSEWHERE"] = str(int(said("t", "get identity").split()[1][:4], 16) + 1)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")
			key = {k: said(k, "get identity").split()[1] for k in "rpt"}
			for who in "pt":
				card = said("r", "add peer %s delegable" % said(who, "get prekey").split()[1]).split()
				path = os.path.join(scratch, "card-" + who)
				with open(path, "w") as f:
					f.write(card[-1] + "\n")
				if card[0] != "ok" or not said(who, "add join " + path).startswith("ok"):
					raise failed("a: %s did not join by R's card: %r" % (who, card[:1]))
				until("a: %s never came back as R's" % who, lambda: said(who, "status").startswith("ok "), 30.0)
			until("a: R holds no address of P or T",
			      lambda: all(key[k] in said("r", "list sibling") for k in "pt") and key["r"] in said("p", "list sibling"))
			until("a: P is not heard by R", lambda: all(
			    [w for w in said("r", "list sibling").split() if w.startswith(key[k]) and w.split(",")[3] != "-"] for k in "pt"))

			told = subscriber(socks["p"], "P")
			for bad, why in (("add ring " + key["r"], "very device"), ("add ring " + "0" * 64, "none of this user's"),
			                 ("add ring " + key["p"][:16], "64 hex"), ("add ring " + key["p"] + " twice", "malformed")):
				if why not in said("r", bad):
					raise failed("a: `%s` answered %r" % (bad, said("r", bad)))
			began = time.monotonic()
			got = said("r", "add ring " + key["p"]).split(",")
			if got[:3] != ["ok there", key["p"], "asking"] or got[4:8] != ["-", "-", "-", "0"]:
				raise failed("a: R answered %r" % got)
			heard(told, "r")
			took = time.monotonic() - began
			if [r[0] for r in rows("p", "here")] != [key["r"]]:
				raise failed("a: P lists %r" % said("p", "list ring"))
			until("a: R never said that nothing at P can sound", stands("p", "silent"), 30.0)
			print("livecheck: a: P's programs were told within %d ms; none can sound, and R says so after %.1f s"
			      % (1000.0 * took, time.monotonic() - began))

			expect(socks["r"], "r", "remove ring " + key["p"], "ok 1")
			until("b: P still rings", lambda: not rows("p", "here"))
			one = subprocess.Popen([fuzznet, "host-ring", "--node-socket", socks["r"], "--host", key["p"]],
			                       stdout=subprocess.PIPE, text=True)
			try:
				until("b: P was not asked again", lambda: rows("p", "here"))
				if taken("p") != "ok 1":
					raise failed("b: nothing to take up at P")
				out = one.communicate(timeout=30)[0]
			finally:
				if one.poll() is None:
					one.kill()
			if one.returncode or "it rings, for " not in out:
				raise failed("b: host-ring gave %d: %r" % (one.returncode, out))
			rc, out = cli("p", "host-ring-here", "--value", "sounds")
			rc2, out2 = cli("p", "host-ring-here", "--value", "stop")
			if rc or rc2 or "rings no more" not in out2:
				raise failed("b: host-ring-here gave %r, %r" % (out, out2))
			held = until("b: R never said that it was ended at P", stands("p", "ended"), 15.0)
			if held[0][2] != "0" or rows("p", "here"):
				raise failed("b: found, and R is refused for it: %r, P %r" % (held, said("p", "list ring")))

			def rung(phase, by="r"):
				said(by, "add ring " + key["p"])
				until("%s: P does not ring" % phase, rings_at_p, 45.0)

			def ended_again(phase):
				"""Rung at once each time it is ended at P, until R is refused for that."""
				for _ in range(3):
					rung(phase)
					expect(socks["p"], "p", "remove ring here", "ok 1")
					left = int(until("%s: R never said that it was ended at P" % phase, stands("p", "ended"), 15.0)[0][2])
					if left:
						return left
				raise failed("%s: asked again at once and ended three times, R is refused nothing" % phase)

			def refused(phase, state):
				"""R asks P anew, and is refused as `state` with nothing at P told or ringing."""
				told.lines_within(0.3)
				said("r", "add ring " + key["p"])
				until("%s: R was not refused as %s" % (phase, state), stands("p", state), 30.0)
				if rings_at_p() or [w for w in told.lines_within(0.5) if w.startswith("event ring")]:
					raise failed("%s: P rings though it refuses: %r" % (phase, said("p", "list ring")))

			def rings_at_p():
				return [r for r in rows("p", "here") if r[1] not in ("refused", "barred")]

			left = ended_again("b")
			if not 500 < left <= 600:
				raise failed("b: R was told that it is refused %d s" % left)

			refused("b", "ended")
			if [r[:2] for r in rows("p", "here")] != [(key["r"], "refused")]:
				raise failed("b: P does not list what it refuses: %r" % said("p", "list ring"))
			expect(socks["p"], "p", "set ring allowed " + key["r"], "ok 1")
			print("livecheck: b: it rang where a program said so, was ended there, and rang for the same one no more until let")

			if not said("r", "add ring " + key["p"]).startswith("ok there," + key["p"] + ",asking"):
				raise failed("c: a ring that had ended was not begun anew")
			until("c: P was not asked", lambda: rows("p", "here"))
			taken("p")
			until("c: R never said that it rings", stands("p", "rings"), 15.0)
			told.lines_within(0.5)
			rc, out = cli("r", "host-ring", "--host", key["p"], "--value", "stop")
			heard(told, "r")
			if rc or rows("p", "here") or not stands("p", "stopped")():
				raise failed("c: ended by R (%r), P lists %r, R %r" % (out, said("p", "list ring"), said("r", "list ring")))
			rc, out = cli("r", "host-ring-list")
			if rc or "ended from here" not in out:
				raise failed("c: host-ring-list gave %d: %r" % (rc, out))
			print("livecheck: c: ended by the one who asked, at once")

			started["p"].stop()
			if not said("r", "add ring " + key["p"]).startswith("ok there,"):
				raise failed("d: R would not ask one that is not running")
			time.sleep(12.0)
			if not stands("p", "asking")():
				raise failed("d: R says %r of one not running" % rows("r", "there"))
			up("p")
			until("d: P, started, was not asked", lambda: rows("p", "here"), 45.0)
			taken("p")
			until("d: R never said that it rings", stands("p", "rings"), 15.0)
			expect(socks["p"], "p", "remove ring here", "ok 1")
			until("d: not ended", stands("p", "ended"), 15.0)
			expect(socks["p"], "p", "set ring allowed " + key["r"], "ok 1")
			print("livecheck: d: not reached, asked on, and it rang once it was there")

			if not said("p", "add ring " + key["r"]).startswith("ok there,"):
				raise failed("e: P would not ask R")
			until("e: R was not asked by P", lambda: rows("r", "here"), 30.0)
			if not said("r", "add lost machine " + key["p"]).startswith("ok 1 "):
				raise failed("e: P was not marked lost")
			until("e: R rings on for P, marked lost", lambda: not rows("r", "here"), 3.0)
			said("p", "remove ring " + key["r"])
			mine = subscriber(socks["r"], "R")
			if not said("r", "add ring " + key["p"]).startswith("ok there,"):
				raise failed("e: R would not ask one marked lost")
			until("e: P, marked lost, was not asked", lambda: rows("p", "here"), 30.0)
			taken("p")
			if until("e: R never said that it rings", stands("p", "rings"), 15.0)[0][3] != "lost":
				raise failed("e: R's row does not say lost: %r" % rows("r", "there"))
			expect(socks["r"], "r", "remove ring " + key["p"], "ok 1")
			until("e: P rings on", lambda: not rows("p", "here"), 15.0)
			mine.lines_within(0.5)
			if not said("p", "add ring " + key["r"]).startswith("ok there,"):
				raise failed("e: P did not ask")
			# NOT ANSWERED AT ALL, or refused: either way it learns nothing and nothing rings.
			time.sleep(12.0)
			if rows("p", "there")[0][1] not in ("asking", "denied"):
				raise failed("e: P, marked lost, was told %r" % rows("p", "there"))
			if rows("r", "here") or [w for w in mine.lines_within(1.0) if w.startswith("event ring")]:
				raise failed("e: R rings for a device marked lost: %r" % said("r", "list ring"))
			if not said("r", "remove lost machine " + key["p"]).startswith("ok 1 "):
				raise failed("e: P was not found")
			said("p", "remove ring " + key["r"])
			print("livecheck: e: one marked lost is made to ring, and makes none ring")

			def again():
				started["p"].stop()
				up("p")
				return subscriber(socks["p"], "P")

			ended_again("i")
			told = again()
			refused("i", "ended")
			expect(socks["p"], "p", "set ring allowed " + key["r"], "ok 1")
			rung("i")
			rc, out = cli("p", "host-ring-here", "--value", "barred", "--host", key["r"])
			if rc or "ring no more" not in out or rings_at_p():
				raise failed("i: barred gave %d: %r, P %r" % (rc, out, said("p", "list ring")))
			until("i: R, barred while it rang, was not told", stands("p", "denied"), 15.0)
			told = again()
			refused("i", "denied")
			if said("p", "set ring barred " + key["p"]).startswith("ok"):
				raise failed("i: P barred itself")
			rc, out = cli("p", "host-ring-here", "--value", "allowed", "--host", key["r"])
			if rc or [r for r in rows("p", "here")]:
				raise failed("i: not let again: %d %r %r" % (rc, out, rows("p", "here")))
			rung("i")
			expect(socks["r"], "r", "remove ring " + key["p"], "ok 1")
			print("livecheck: i: refused and barred, also by a daemon started again, until let")

			# P IS NOT IN HAND: somebody there said "no more" of its owner.
			expect(socks["p"], "p", "set ring barred " + key["r"], "ok 1")
			refused("j", "denied")
			rc, out = cli("t", "host-ring", "--host", key["p"], "--value", "insist")
			if not rc or "in charge" not in out:
				raise failed("j: T, in charge of nothing, insisted: %d %r" % (rc, out))
			one = subprocess.Popen([fuzznet, "host-ring", "--node-socket", socks["r"], "--host", key["p"], "--value", "insist"],
			                       stdout=subprocess.PIPE, text=True)
			try:
				until("j: P, told by one in charge to let R, does not ring", rings_at_p, 80.0)
				taken("p")
				out = one.communicate(timeout=100)[0]
			finally:
				if one.poll() is None:
					one.kill()
			if one.returncode or "it rings, for " not in out:
				raise failed("j: insisting gave %d: %r" % (one.returncode, out))
			expect(socks["p"], "p", "set ring barred " + key["r"], "ok 1")
			refused("j", "denied")
			told = again()
			refused("j", "denied")
			expect(socks["p"], "p", "set ring allowed " + key["r"], "ok 1")
			# SAID WHILE NOBODY REFUSED, it is no word on what is refused afterwards.
			name = "ring/let/" + key["r"][:32]
			if not said("r", "set setting host=%s %s 0123456789abcdef" % (key["p"], name)).startswith("ok"):
				raise failed("j: R could not say it of P")
			until("j: P never heard it", lambda: said("p", "get setting host " + name).split()[-1] == "0123456789abcdef", 60.0)
			expect(socks["p"], "p", "set ring barred " + key["r"], "ok 1")
			refused("j", "denied")
			expect(socks["p"], "p", "set ring allowed " + key["r"], "ok 1")
			print("livecheck: j: refused by whoever holds it, and let by the word of one in charge, once for each time it is said")

			os.mkdir(dirs["q"])
			up("q")
			expect(socks["q"], "q", "set setting host net/address 127.0.0.1 " + port["q"], "ok")
			key["q"] = said("q", "get identity").split()[1]
			card = said("r", "add peer %s delegable" % said("q", "get prekey").split()[1]).split()
			path = os.path.join(scratch, "card-q")
			with open(path, "w") as f:
				f.write(card[-1] + "\n")
			if card[0] != "ok" or not said("q", "add join " + path).startswith("ok"):
				raise failed("k: Q did not join by R's card: %r" % card[:1])
			until("k: Q never came back as R's", lambda: said("q", "status").startswith("ok "), 30.0)

			def of(at, who, name):
				got = said(at, "get setting host=%s %s" % (key[who], name)).split()
				return " ".join(got[2:]) if got[:1] == ["ok"] else ""

			until("k: P and Q did not hear that they are one machine", lambda: all(
			    key["q"][:16] in of(at, "p", "host/beside") and key["p"][:16] in of(at, "q", "host/beside") for at in "rpq"), 200.0)
			print("livecheck: k: P says %r is beside it" % of("r", "p", "host/beside"))
			for claims in ("p", "r"):
				name = until("k: %s names no machine" % claims, lambda: of("p", claims, "host/machine"), 150.0)
				if not said("t", "set setting host host/machine " + name).startswith("ok"):
					raise failed("k: T could not call itself %s's machine" % claims)
				until("k: nobody heard what T calls itself", lambda: all(of(at, "t", "host/machine") == name for at in "rp"), 90.0)
				time.sleep(3.0)
				if [at for at in "rpqt" for other in "rpqt" if key["t"][:16] in of(at, other, "host/beside")]:
					raise failed("k: one on another machine is said to be beside: %r" % [of("r", k, "host/beside") for k in "rpqt"])
				if claims == "p":
					said("r", "add ring " + key["p"])
					until("k: P and Q do not both ring", lambda: rings_at_p() and rows("q", "here"), 60.0)
					time.sleep(3.0)
					if rows("t", "here"):
						raise failed("k: T, calling itself P's machine, is asked for P: %r" % rows("t", "here"))
					expect(socks["r"], "r", "remove ring " + key["p"], "ok 1")
					until("k: they ring on", lambda: not rows("p", "here") and not rows("q", "here"), 20.0)
					continue
				expect(socks["p"], "p", "set ring barred " + key["t"], "ok 1")
				rung("k")
				expect(socks["r"], "r", "remove ring " + key["p"], "ok 1")
				until("k: P rings on", lambda: not rings_at_p(), 20.0)
				expect(socks["p"], "p", "set ring allowed " + key["t"], "ok 1")
			print("livecheck: k: one that calls itself another's machine is neither asked for it nor held against it")

			said("r", "add ring " + key["q"])
			until("k: P and Q do not both ring for Q", lambda: rings_at_p() and rows("q", "here"), 60.0)
			expect(socks["p"], "p", "set ring barred " + key["r"], "ok 1")
			until("k: barred at P, it still rings Q", lambda: [r[1] for r in rows("q", "here")] == ["barred"], 60.0)
			expect(socks["q"], "q", "set ring allowed " + key["r"], "ok 1")
			until("k: let at Q, P refuses still", lambda: not rows("p", "here"), 60.0)
			started["q"].stop()
			print("livecheck: k: what is said at one program of a machine is said at every one")

			expect(socks["t"], "t", "set setting host remote/permit/ring none", "ok")
			said("r", "add ring " + key["t"])
			until("f: T's rule was not told", stands("t", "denied"), 30.0)
			if rows("t", "here"):
				raise failed("f: T rings: %r" % rows("t", "here"))
			expect(socks["t"], "t", "set setting host remote/permit/ring member", "ok")
			print("livecheck: f: a device's own rule keeps it quiet, and that is said")

			for i in range(14):
				said("r", "add ring " + key["t"])
				got = until("g: T answered nothing", lambda: [r for r in rows("r", "there")
				                                              if r[0] == key["t"] and r[1] not in ("asking", "stopped")], 20.0)
				if got[0][1] == "busy":
					break
				said("r", "remove ring " + key["t"])
				until("g: T rings on", lambda: not rows("t", "here"), 15.0)
			else:
				raise failed("g: T was made to ring 14 times and never left off")
			if i < 8:
				raise failed("g: T refused the ring number %d, and lets ten" % (i + 1))
			said("p", "add ring " + key["t"])
			until("g: P is refused for what R did", lambda: rows("t", "here"), 60.0)
			expect(socks["t"], "t", "remove ring here", "ok 1")
			print("livecheck: g: after %d rings T leaves off for R, and not for P" % i)

			if len(argv) == 4:
				started["t"].stop()
				up("t", os.path.abspath(argv[3]))
				said("r", "add ring " + key["t"])
				until("h: R did not say that T is too old", stands("t", "older"), 60.0)
				rc, out = cli("r", "host-ring-list")
				if "older fuzznet" not in out:
					raise failed("h: host-ring-list gave %r" % out)
				rc, out = cli("t", "host-ring", "--host", key["r"])
				if not rc or "from before" not in out:
					raise failed("h: the new command line on the old node gave %d: %r" % (rc, out))
				print("livecheck: h: one of before is said to be too old")
		finally:
			for d in started.values():
				d.stop()
	for d in started.values():
		if d.proc.poll() is None:
			raise failed("a daemon outlived the run")
	print("livecheck: a device made to ring: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
