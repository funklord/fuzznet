#!/usr/bin/env python3
"""A host that was off, asleep or cut off hears the others before it acts, sec 2214.

    python3 tool/live_away.py PATH_TO_FAULTS_FUZZNETD [PHASES]

A is the first of one person's devices and B joined it. A sleep is B stopped (SIGSTOP), or the
clock that runs through one put forward, with the wall's, by a file the faults build reads.

    a  a staged change confirmed at A while B is off, and B started past its deadline: B asks
       first, and the change stands on both, where B put it back for everybody
    b  the same with B stopped over the deadline instead, as a machine asleep is
    c  B cut off and awake over the deadline: it puts the change back there, as it is to, and
       with the way open again what A confirmed stands on both
    d  a change not confirmed, B off over the deadline and nobody there when it starts: it puts
       the change back when it has waited, not before
    e  B told to switch off while asleep: awake it stays on, and told again it goes
    f  B, to switch off a minute after nothing holds it, asleep longer than that, held meanwhile:
       awake it hears of the hold and stays on
    g  one host alone, asleep for half an hour: the reminder of five minutes ago is said and not
       that of twenty-five; an offer of ten minutes is over; a spare in hand is not any more, and
       signs nothing (skipped where libfaketime is not installed)
    h  B, stolen, takes A out and C hears it; C is off for as long as a change stands before it is
       settled, and A answers meanwhile. On again, with nobody to hear at first, C settles nothing,
       and then has the two against each other, where it settled the thief's word for good

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import signal
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_events import subscriber  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1080.0
LIBFAKETIME = "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1"
FAKED = ("LD_PRELOAD", "FAKETIME_TIMESTAMP_FILE", "FAKETIME_NO_CACHE", "FAKETIME_DONT_FAKE_MONOTONIC",
         "FZN_FAULT_SLEPT_FILE")
# LONGER THAN A LOOP IN THE MIDDLE OF A ROUND may take: stopped so long it was away.
STOPPED_S = 33.0
HEAR_S = 10.0


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_away.py PATH_TO_FAULTS_FUZZNETD [PHASES]", file=sys.stderr)
		return 2
	phases = argv[2] if len(argv) == 3 else "abcdefgh"

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(41640, 3, 100, 3)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		# NO BUS, so what this machine's own login1 is told to keep up decides nothing.
		os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=" + os.path.join(sock_dir, "no-bus")
		os.environ["FZN_TUNE_PULL_EVERY"] = "5"
		os.environ["FZN_TUNE_BACK_HEAR_MS"] = str(int(HEAR_S * 1000))
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		off = os.path.join(scratch, "switched-off")
		mute = os.path.join(scratch, "mute")
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.2)

		def start(who):
			os.environ["FZN_MACHINE_ID"] = "away-" + who
			os.environ["FZN_FAULT_MUTE_FILE"] = mute if who == "b" else mute + ".none"
			started[who] = daemon(run, who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]]
			                      + (["--switch-off=touch " + off] if who == "b" else []))
			until("%s does not answer" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def stop(who):
			started.pop(who).stop()

		def sleeps(who):
			os.kill(started[who].proc.pid, signal.SIGSTOP)

		def wakes(who):
			os.kill(started[who].proc.pid, signal.SIGCONT)

		def setting(who, key):
			return said(who, "get setting estate " + key)

		def staged(key, seconds):
			"""KEY `before` and staged to `after` at A, and held at B: the token, and when it is due."""
			does("a", "set setting estate %s before" % key)
			until("%s never reached B" % key, lambda: setting("b", key).endswith(" before"))
			# THE CHANGE IN A SECOND OF ITS OWN, as a person's is.
			time.sleep(1.1)
			token = does("a", "set staged %d estate %s after" % (seconds, key)).split()[1]
			due = time.monotonic() + seconds
			until("B never held the change of %s" % key, lambda: token in said("b", "list staged"))
			return token, due

		def stands(phase, key, value, seconds=3.0 * 5):
			"""KEY is VALUE on both, B holds no stage, and it stays so for some rounds."""
			until(lambda: "%s: %s is %s at A and %s at B, held at B: %s" % (phase, key, setting("a", key), setting("b", key),
			                                                             said("b", "list staged")),
			      lambda: all(setting(w, key).endswith(" " + value) for w in "ab") and said("b", "list staged") == "ok 0")
			end = time.monotonic() + seconds
			while time.monotonic() < end:
				for who in "ab":
					if not setting(who, key).endswith(" " + value):
						raise failed("%s: %s turned to %r at %s" % (phase, key, setting(who, key), who))
				time.sleep(0.5)

		def past(when):
			time.sleep(max(0.0, when - time.monotonic()))

		def two():
			for who in "ab":
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			for who in "ab":
				start(who)
				if who == "b":
					code = does("a", "add invite delegable").split()[1]
					until("B's asking was not taken", lambda: said("b", "add join " + code).startswith("ok"), 30.0)
					until("B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
				until("%s took no address" % who,
				      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)
			does("b", "set setting host host/name bee")

		def phase_a():
			token, due = staged("away/a", 15)
			stop("b")
			does("a", "add confirm " + token)
			past(due + 1.0)
			start("b")
			stands("a", "away/a", "after")
			print("livecheck: a: confirmed while B was off, the change stands on both")

		def phase_b():
			token, due = staged("away/b", 15)
			sleeps("b")
			began = time.monotonic()
			does("a", "add confirm " + token)
			past(max(due + 1.0, began + STOPPED_S))
			wakes("b")
			stands("b", "away/b", "after")
			if not re.search(r"asleep \d+ s; asking the others now", started["b"].log()):
				raise failed("b: B did not say that it was asleep")
			print("livecheck: b: confirmed while B slept, the change stands on both")

		def phase_c():
			token, due = staged("away/c", 15)
			with open(mute, "w"):
				pass
			does("a", "add confirm " + token)
			past(due)
			until(lambda: "c: B, cut off, has %r past the deadline" % setting("b", "away/c"),
			      lambda: setting("b", "away/c").endswith(" before"), 10.0)
			os.unlink(mute)
			stands("c", "away/c", "after")
			print("livecheck: c: B, cut off, put the change back, and what A confirmed stands on both once they met")

		def phase_d():
			token, due = staged("away/d", 15)
			stop("b")
			stop("a")
			past(due + 1.0)
			start("b")
			began = time.monotonic()
			if not setting("b", "away/d").endswith(" after"):
				raise failed("d: B put the change back at once, asking nobody")
			until(lambda: "d: B, with nobody there, has %r" % setting("b", "away/d"),
			      lambda: setting("b", "away/d").endswith(" before"), HEAR_S + 10.0)
			waited = time.monotonic() - began
			start("a")
			stands("d", "away/d", "before")
			print("livecheck: d: nobody there, B put the change back after %.0f s" % waited)

		def heard(who):
			"""WHO has been answered a round since its last start."""
			until("%s never caught up" % who, lambda: "caught up: " in started[who].log(), 60.0)

		def phase_e():
			stop("b")
			start("b")
			heard("b")
			sleeps("b")
			does("a", "set hostup bee off")
			time.sleep(STOPPED_S)
			wakes("b")
			time.sleep(20.0)
			if os.path.exists(off):
				raise failed("e: B, told to switch off while it slept, did so when it woke")
			if "turned off while this machine slept" not in started["b"].log():
				raise failed("e: B did not say why it stays on")
			does("a", "set hostup bee off")
			until("e: B, told again, did not switch off", lambda: os.path.exists(off), 40.0)
			os.unlink(off)
			print("livecheck: e: told to switch off while asleep B stayed on; told again it went")

		def phase_f():
			# HELD AS IT STARTS, so that no person switched it on (sec 1827).
			until("f: B's name never reached A", lambda: said("a", "add hostup bee job 600") == "ok")
			stop("b")
			start("b")
			does("b", "set setting host host/idle-off 60")
			until("f: B never heard of the first hold", lambda: said("b", "get hostup self").startswith("ok held"))
			heard("b")
			does("a", "remove hostup bee job")
			until("f: B never heard it was let go", lambda: said("b", "get hostup self").startswith("ok idle"))
			sleeps("b")
			does("a", "add hostup bee again 600")
			time.sleep(65.0)
			wakes("b")
			until("f: B never heard of the hold", lambda: said("b", "get hostup self").startswith("ok held"))
			time.sleep(6.0)
			if os.path.exists(off):
				raise failed("f: B switched itself off as it woke, before it heard of the hold")
			print("livecheck: f: held while asleep B heard of it, and stayed on")

		def phase_h():
			key = {}

			def charge(who):
				listed = {w.split(",")[0] for w in said(who, "list root").split()[3:]}
				return "".join(sorted(k for k in key if key[k] in listed))

			os.environ.update(FZN_TUNE_TRUSTED_SETTLES_S="30", FZN_TUNE_SETTLE_HEARD_MS="15000", FZN_TUNE_POWER_WAITS_S="1")
			for who in "abc":
				if who in started:
					stop(who)
				if who == "c":
					os.mkdir(dirs[who])
				start(who)
			code = does("a", "add invite delegable").split()[1]
			until("h: C's asking was not taken", lambda: said("c", "add join " + code).startswith("ok"), 30.0)
			until("h: C never joined", lambda: said("c", "get identity").split()[2] == said("a", "get identity").split()[2])
			until("h: C took no address", lambda: said("c", "set setting host net/address 127.0.0.1 " + port["c"]) == "ok", 30.0)
			for who in "abc":
				key[who] = said(who, "get identity").split()[1]
			does("a", "add root " + key["b"])
			until("h: C never settled who is in charge, hearing the others", lambda: "are settled here" in started["c"].log()
			      and charge("c") == "ab", 180.0)
			# THE NEWS OF IT HEARD BY ALL, so that B's word follows it.
			until("h: B does not have the two in charge", lambda: charge("b") == "ab")
			stop("a")
			does("b", "remove root " + key["a"])
			until(lambda: "h: C has %r in charge" % charge("c"), lambda: charge("c") == "b")
			stop("c")
			stop("b")
			heard = time.monotonic()
			start("a")
			if charge("a") != "ab":
				raise failed("h: A heard of it already: %r" % charge("a"))
			does("a", "remove root " + key["b"])
			# ON AGAIN WITH NO NETWORK YET, as a laptop opened on a train.
			until("h: A has not both sides", lambda: "a" in charge("a"))
			stop("a")
			past(heard + 32.0)
			start("c")
			time.sleep(14.0)
			start("a")
			until(lambda: "h: C, on again, never heard A's answer, %r in charge; settled: %r" % (
			      charge("c"), [l[-90:] for l in started["c"].log().splitlines() if "settled" in l]),
			      lambda: charge("c") == "", 90.0)
			print("livecheck: h: off while a thief's word stood its time, C heard the answer to it before it settled anything")

		def phase_g():
			if not os.path.exists(LIBFAKETIME):
				print("livecheck: g: no libfaketime here (skipped)")
				return
			store = os.path.join(scratch, "n")
			sock = os.path.join(sock_dir, "n")
			clock = os.path.join(scratch, "clock")
			slept = os.path.join(scratch, "slept")
			os.mkdir(store)
			for path in (clock, slept):
				with open(path, "w") as f:
					f.write("+0s\n")

			def alarm(seconds, name):
				"""An event whose alarm is so far off; its note's id."""
				when = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() + seconds))
				ics = os.path.join(scratch, name + ".ics")
				with open(ics, "w") as f:
					f.write("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20300101T120000Z\r\nSUMMARY:%s\r\n"
					        "BEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:%s\r\nEND:VALARM\r\nEND:VEVENT\r\n"
					        "END:VCALENDAR\r\n" % (name, when))
				got = ask(sock, "add import %s %s" % ("0" * 64, ics))
				if not got.startswith("ok 1 "):
					raise failed("g: the calendar %s answered %r" % (name, got))

			def at_once(lines):
				"""Each line put to the host while it sleeps, so that it is the first thing it does awake."""
				waiting = []
				for line in lines:
					s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
					s.settimeout(20.0)
					s.connect(sock)
					s.sendall(line.encode() + b"\n")
					waiting.append(s)
				return waiting

			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			os.environ.update(LD_PRELOAD=LIBFAKETIME, FAKETIME_TIMESTAMP_FILE=clock, FAKETIME_NO_CACHE="1",
			                  FAKETIME_DONT_FAKE_MONOTONIC="1", FZN_FAULT_SLEPT_FILE=slept)
			try:
				started["n"] = daemon(run, "n", store, sock)
			finally:
				for k in FAKED:
					os.environ.pop(k, None)
			until("g: no answer", lambda: ask(sock, "status").startswith("ok "), 30.0)
			ask(sock, "set setting host net/address 127.0.0.1 1")
			spare, other = (ask(sock, "add spare").split() for _ in range(2))
			if spare[0] != "ok" or other[0] != "ok":
				raise failed("g: add spare answered %r and %r" % (spare, other))
			if not ask(sock, "put spare " + spare[1]).startswith("ok ") or not ask(sock, "get spare").startswith("ok held "):
				raise failed("g: the spare is not in hand")
			got = ask(sock, "add offer 600")
			if not got.startswith("ok "):
				raise failed("g: add offer answered %r" % got)
			sub = subscriber(sock, "s")
			# IN THIS ORDER, the soonest last: `get alarm` names the soonest.
			ids = {}
			for name, seconds in (("late", 1830), ("soon", 1500), ("old", 300)):
				alarm(seconds, name)
				ids[name] = ask(sock, "get alarm").split()[2]
			sub.lines_within(1.5)
			pid = started["n"].proc.pid
			os.kill(pid, signal.SIGSTOP)
			for path in (slept, clock):
				with open(path + ".new", "w") as f:
					f.write("+1800s\n")
				os.replace(path + ".new", path)
			waiting = at_once(["remove root %s none" % other[2], "get spare", "get offer"])
			os.kill(pid, signal.SIGCONT)
			took, spare_now, offer_now = (s.recv(4096).decode().strip() for s in waiting)
			for s in waiting:
				s.close()
			wrong = []
			if not took.startswith("ok") or ("signed by %s" % spare[2][:8]) in started["n"].log() \
			   or "is past its time: it signs nothing here" not in started["n"].log():
				wrong.append("a spare in hand before it signed after it: %r" % took)
			if spare_now != "ok none":
				wrong.append("the spare is %r" % spare_now)
			if offer_now != "ok closed":
				wrong.append("an offer of ten minutes is %r" % offer_now)
			told = [l.split()[2] for l in sub.lines_within(8.0) if l.startswith("event alarm ")]
			if told != [ids["soon"]]:
				wrong.append("the alarms said as it woke were %r, of %r" % (told, ids))
			told = [l.split()[2] for l in sub.lines_within(35.0) if l.startswith("event alarm ")]
			if told != [ids["late"]]:
				wrong.append("those said after it were %r, of %r" % (told, ids))
			if not re.search(r"asleep 180\d s", started["n"].log()) or "clock was set" in started["n"].log():
				wrong.append("the sleep was not taken for one: %r" % [l[-140:] for l in started["n"].log().splitlines()
				                                                    if "asleep" in l or "clock was set" in l])
			if wrong:
				raise failed("g: after half an hour asleep " + "; ".join(wrong))
			sub.close()
			print("livecheck: g: after half an hour asleep the last reminder was said, and the offer and the spare are over")

		try:
			if set(phases) & set("abcdefh"):
				two()
			for one, does_it in (("a", phase_a), ("b", phase_b), ("c", phase_c), ("d", phase_d), ("e", phase_e),
			                     ("f", phase_f), ("g", phase_g), ("h", phase_h)):
				if one in phases:
					does_it()
			print("livecheck: a host that was away hears the others before it acts: passed")
			return 0
		except (failed, OSError, ValueError, IndexError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in list(started):
				try:
					os.kill(started[who].proc.pid, signal.SIGCONT)
				except OSError:
					pass
				stop(who)


if __name__ == "__main__":
	sys.exit(main(sys.argv))
