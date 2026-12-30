#!/usr/bin/env python3
"""The road back from a backup, walked as a person walks it: `make livecheck`, sec 2192.

    python3 tool/live_road_back.py PATH_TO_FUZZNETD PATH_TO_FUZZNET      (the faults build: it is tuned)

A and B are two devices of one person, F a friend's. Everything the person does is done with
`fuzznet`:

    a  `fuzznet backup` of A, with large files in it: A answers all the while and lists the
       work, the file is of that moment, and one whose asker goes away leaves nothing and is
       not counted as a backup
    b  more written, A lost and B off: `fuzznet restore` on a new machine says of when it is
       and what is not in it, comes back once the device answers again as A, and has every
       line of before; a second restore over it is refused
       And a command that opens the store and ends, run beside it all, takes nothing of it
       away and moves none of it; the state stays that one process's (sec 2219)
    c  the friend and the restored device hear each other, with nothing added again
    d  G, a friend added after the backup, whom the restored device cannot know: G's device, not
       answered, says that they are contacts, and it stands at the restored one as an ask
       marked so; no line of theirs is taken before they are let in, and those written meanwhile
       come once they are
    e  G removed on purpose while B is still away, and B comes back: what was written after the
       backup, and what the restored device wrote alone, is on both, each line once, and G is a
       contact on neither, though B gives back the add of G from before the loss
    f  F removed too: the devices of both say that they are contacts, and no ask is shown

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import fcntl
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 760.0
PASS = "correct horse battery"
BIG = 48 << 20 # each of FILES
FILES = 4
LINES = 60


def main(argv):
	if len(argv) != 3:
		print("usage: live_road_back.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_CATCH_UP_S"] = "10"
	os.environ["FZN_TUNE_KNOWN_UNHEARD_S"] = "5"
	base = free_slot(42100, 4, 100, 4)
	port = {"a": str(base), "b": str(base + 1), "f": str(base + 2), "g": str(base + 3)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		socks = {k: os.path.join(sock_dir, k) for k in port}
		dirs = {k: os.path.join(scratch, k) for k in ("a", "b", "f", "g", "new")}
		started = {}
		wrote = []

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

		def put_large(path):
			"""One line answered once all of the file is taken in, which `ask` does not wait for."""
			with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
				s.settimeout(120.0)
				s.connect(socks["a"])
				s.sendall(("put file %s\n" % path).encode())
				got = s.recv(4096).decode(errors="replace")
			if not got.startswith("ok"):
				raise failed("a large file was not taken in: %r" % got[:300])

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError, ValueError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.3)

		def person(who, *words, given=PASS + "\n"):
			"""What a person types, and what they read."""
			r = subprocess.run([cli, words[0], "--node-socket", socks[who]] + list(words[1:]), input=given,
			                   capture_output=True, text=True, timeout=240)
			return r.returncode, r.stdout + r.stderr

		def start(who, where, log):
			os.environ["FZN_MACHINE_ID"] = "road-" + where
			started[who] = daemon(run, log, dirs[where], socks[who], extra=["--udp-port=" + port[who]])

		def address(who):
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")

		def line(who, to, words):
			until("%s takes no line" % who,
			      lambda: said(who, "add message %s out %s %s" % (to, os.urandom(16).hex(), words)).startswith("ok"))
			wrote.append(words)

		def lines(who, contact):
			"""The words of the conversation, as listed."""
			got = []
			while True:
				words = does(who, "list message %s %d" % (contact, len(got))).split()
				shown = words[4:4 + int(words[2])]
				got += [w.split(",")[8] for w in shown]
				if words[3] != "1" or not shown:
					return got

		def whole(who, contact, what, within=120.0):
			until(lambda: "%s: %s has not each line once: lacks %s" % (what, who, sorted(set(wrote) - set(lines(who, contact)))),
			      lambda: sorted(lines(who, contact)) == sorted(wrote), within)

		def jobs(who, kind):
			got = said(who, "rrpc jobs")
			if not got.startswith("ok"):
				raise failed("%s does not list its jobs: %r" % (who, got[:200]))
			return kind in got

		try:
			for d in dirs.values():
				os.mkdir(d)
			for who in ("a", "f", "g"):
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			for who in port:
				start(who, who, who + "1")
				until("%s is not up" % who, lambda: said(who, "status").startswith("ok "), 30.0)
			for who in ("a", "f", "g"):
				address(who)
			code = does("a", "add invite delegable").split()[1]
			until("B's asking was not taken", lambda: said("b", "add join " + code).startswith("ok"), 30.0)
			until("B never joined", lambda: said("b", "get identity").split()[2] == said("a", "get identity").split()[2])
			address("b")
			card = os.path.join(scratch, "card")
			with open(card, "w") as o:
				o.write(does("a", "get card ann").split(" ", 1)[1])
			does("f", "add contact ann " + card)
			friend = said("f", "get identity").split()
			until("A was not asked", lambda: friend[1] in said("a", "list request"))
			does("a", "grant request %s fred" % friend[1])
			for who in ("a", "b"):
				until("%s does not know the friend" % who, lambda: friend[2] in said(who, "list contact"))
			for k in range(LINES):
				line("a", "fred", "before%d" % k)
			line("f", "ann", "before-f")
			for who, contact in (("a", "fred"), ("b", "fred"), ("f", "ann")):
				whole(who, contact, "fixture")
			for n in range(FILES):
				big = os.path.join(scratch, "big%d" % n)
				with open(big, "wb") as o:
					for k in range(BIG >> 20):
						o.write(os.urandom(1 << 20))
				put_large(big)
				os.unlink(big)
			mine = said("a", "get identity").split()[1]

			# a
			never = said("a", "get backup")
			gone = os.path.join(scratch, "gone.fzb")
			told = open(os.path.join(scratch, "gone.said"), "w+")
			p = subprocess.Popen([cli, "backup", "--node-socket", socks["a"], "--out", gone], stdin=subprocess.PIPE,
			                     stdout=told, stderr=subprocess.STDOUT)
			p.stdin.write((PASS + "\n").encode())
			p.stdin.close()
			# NOT EVERY THIRD OF A SECOND: a fast disk is done in less.
			end = time.monotonic() + 30.0
			while not jobs("a", "backing-up"):
				if p.poll() is not None or time.monotonic() > end:
					told.seek(0)
					raise failed("a: no backup under way is listed, but %r; it ended with %r: %r"
					             % (said("a", "rrpc jobs"), p.poll(), told.read()[:300]))
			told.close()
			p.send_signal(signal.SIGKILL)
			p.wait()
			until("a: a backup nobody waits for goes on", lambda: not jobs("a", "backing-up"), 30.0)
			left = [n for n in os.listdir(scratch) if n.startswith("gone.fzb") or n.startswith(".backup")]
			if left or said("a", "get backup") != never:
				raise failed("a: a backup that was stopped left %r, or is counted: %r" % (left, said("a", "get backup")))
			slowest, listed, stop = [0.0], [0], threading.Event()

			def look():
				while not stop.is_set():
					s = time.monotonic()
					try:
						listed[0] += jobs("a", "backing-up")
					except (OSError, failed):
						pass
					slowest[0] = max(slowest[0], time.monotonic() - s)
					time.sleep(0.05)

			t = threading.Thread(target=look)
			t.start()
			file = os.path.join(scratch, "ann.fzb")
			began = time.time()
			try:
				rc, words = person("a", "backup", "--out", file)
			finally:
				stop.set()
				t.join()
			took = time.time() - began
			if rc or not os.path.isfile(file) or os.stat(file).st_size < BIG * FILES:
				raise failed("a: `fuzznet backup` answered %d %r" % (rc, words[:300]))
			if not listed[0] or slowest[0] > 5.0:
				raise failed("a: the host listed its backup %d times, and once answered in %.1f s" % (listed[0], slowest[0]))
			print("livecheck: a: backed up in %.1f s, its host answering within %.1f s; one given up left nothing"
			      % (took, slowest[0]))

			# b
			with open(card, "w") as o:
				o.write(does("a", "get card ann").split(" ", 1)[1])
			does("g", "add contact ann %s as gina" % card)
			late = said("g", "get identity").split()
			until("A was not asked by G", lambda: late[1] in said("a", "list request"))
			does("a", "grant request %s gina" % late[1])
			until("G and A are no contacts", lambda: late[2] in said("a", "list contact") and said("g", "list asked") == "ok 0")
			does("g", "add message ann out %s gina-before" % os.urandom(16).hex())
			until("A has no line of G's", lambda: lines("a", "gina") == ["gina-before"])
			line("a", "fred", "after-a")
			line("f", "ann", "after-f")
			for who, contact in (("a", "fred"), ("b", "fred"), ("f", "ann")):
				whole(who, contact, "after the backup")
			started.pop("b").stop()
			started.pop("a").stop()
			# THE FILE CARRIED to another machine, with the time of that on it.
			os.utime(file, (began - 90 * 86400, began - 90 * 86400))
			aside = [run.fuzznetd, "--prekey", "--fuzznet-dir=" + dirs["new"]]
			ready = os.path.join(dirs["new"], ".restored")
			os.mkdir(ready)
			r = subprocess.run(aside, capture_output=True, text=True, timeout=60)
			if r.returncode != 1 or "another state is being put in place" not in r.stderr or os.listdir(dirs["new"]) != [".restored"]:
				raise failed("b: a command beside a restore to be put in place answered %d %r, and left %r"
				             % (r.returncode, r.stderr[-300:], os.listdir(dirs["new"])))
			os.rmdir(ready)
			start("a", "new", "a2")
			until("the new machine is not up", lambda: said("a", "status").startswith("ok "), 30.0)
			beside, over = [], threading.Event()

			def look_aside():
				while not over.is_set():
					under = os.path.isdir(os.path.join(dirs["new"], ".restore-new"))
					r = subprocess.run(aside, capture_output=True, text=True, timeout=60)
					beside.append((under, r.returncode, r.stderr[-300:]))
					time.sleep(0.02)

			t = threading.Thread(target=look_aside)
			t.start()
			try:
				rc, words = person("a", "restore", "--from", file, "--value", "yes")
			finally:
				over.set()
				t.join()
			told = re.search(r"as it was at (\d+-\d+-\d+ \d+:\d+)", words)
			made = time.mktime(time.strptime(told.group(1), "%Y-%m-%d %H:%M")) if told else 0
			if rc or abs(made - began) > 120 or "not in it" not in words or "answers again" not in words:
				raise failed("b: `fuzznet restore` answered %d %r" % (rc, words[:900]))
			if said("a", "get identity").split()[1] != mine:
				raise failed("b: it said that it answers as the device restored, and is another")
			held = sum(os.stat(os.path.join(at, n)).st_size for at, _, names in os.walk(dirs["new"]) for n in names)
			if held < BIG * FILES:
				raise failed("b: with a command run beside it %d times, the restore has %d MiB of %d"
				             % (len(beside), held >> 20, (BIG * FILES) >> 20))
			if not [1 for under, _, _ in beside if under]:
				raise failed("b: no command was run while the restore was unpacked, of %d" % len(beside))
			with open(os.path.join(dirs["new"], "claim"), "rb") as c:
				try:
					fcntl.flock(c, fcntl.LOCK_EX | fcntl.LOCK_NB)
					raise failed("b: another process may take the state the restored device runs on")
				except BlockingIOError:
					pass
			until("b: the lines of before are not all there",
			      lambda: set(w for w in wrote if w.startswith("before")) == set(w for w in lines("a", "fred")
			                                                                   if w.startswith("before")), 30.0)
			# AS LONG AS IT CATCHES UP it answers "try again in a moment", which is a refusal too.
			end = time.monotonic() + 60.0
			while True:
				rc, words = person("a", "restore", "--from", file, "--value", "yes")
				if not rc or "try again in a moment" not in words or time.monotonic() > end:
					break
				time.sleep(1.0)
			if not rc or "in use already" not in words:
				raise failed("b: a restore over a device in use answered %d %r" % (rc, words[:300]))
			print("livecheck: b: restored on a new machine, and said of when it is and what is not in it")

			# c
			address("a")
			line("a", "fred", "alone-a")
			until("c: the friend does not hear the restored device", lambda: "alone-a" in lines("f", "ann"))
			line("f", "ann", "alone-f")
			until("c: the restored device does not hear the friend", lambda: "alone-f" in lines("a", "fred"))
			print("livecheck: c: it and the friend hear each other, with nothing added again")

			# d, before the device that knows G is back
			if late[2] in said("a", "list contact"):
				raise failed("d: fixture: the restored device knows G")
			does("g", "add message ann out %s gina-unheard" % os.urandom(16).hex())
			until("d: G, who counts it a contact, does not show at the restored device as asking",
			      lambda: late[1] in said("a", "list request"), 120.0)
			row = [r.split(",") for r in said("a", "list request").split()[2:] if r.startswith(late[1])][0]
			if row[1] != "gina" or row[-1] != "knows":
				raise failed("d: G's ask is not said to be of one who says they are a contact: %r" % row)
			rc, words = person("a", "peer-request-list", given="")
			if rc or "they say you are contacts already" not in words:
				raise failed("d: `fuzznet peer-request-list` answered %d %r" % (rc, words[:300]))
			if "gina-unheard" in said("a", "list message"):
				raise failed("d: a line of one who only says they are a contact was taken")
			does("a", "grant request %s gina" % late[1])
			until("d: let in again, G's line does not come", lambda: "gina-unheard" in lines("a", "gina"), 120.0)
			print("livecheck: d: a friend added after the backup asks to be known again")

			# e, G REMOVED BEFORE B IS HEARD, which holds an add of G this device knows nothing of
			does("a", "remove contact gina")
			start("b", "b", "b2")
			for who, contact in (("b", "fred"), ("a", "fred"), ("f", "ann")):
				whole(who, contact, "e", 180.0)

			def stands(who):
				"""Whether G is a contact on WHO: listed, with no word after the key that it is none."""
				return any(r.split(",")[1:] == [late[2]] for r in said(who, "list contact").split())

			# B HOLDS THE ADD OF BEFORE THE LOSS from its start, so G stands there until A's removal of it comes.
			until(lambda: "e: G, removed at the restored device, is a contact still: at it %s, at the other %s"
			      % (stands("a"), stands("b")), lambda: not stands("a") and not stands("b"), 60.0)
			if late[2] in said("a", "list contact"):
				raise failed("e: G is listed at the restored device after the removal: %r" % said("a", "list contact")[:300])
			print("livecheck: e: the other device back, every line is on all three, each once, and G stays removed")

			# f
			again = "a refused request from %s, sent again" % late[1][:16]
			before = started["a"].log().count(again)
			# WHILE THE TWO CATCH UP it says to try again.
			until("f: fred is not removed", lambda: said("a", "remove contact fred").startswith("ok"))
			until("f: F's device, whose person was removed, never said that they are a contact",
			      lambda: "%s, who was removed here, says that they are a contact" % friend[1][:16] in started["a"].log(), 120.0)
			until("f: G's device never said it again",
			      lambda: started["a"].log().count(again) > before, 120.0)
			for who in ("a", "b"):
				got = said(who, "list request")
				if friend[1] in got or late[1] in got:
					raise failed("f: %s shows one who was removed as asking: %r" % (who, got[:300]))
			print("livecheck: f: of those removed on purpose, whose devices say it too, nothing is shown")
		except (failed, OSError) as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the road back from a backup, sec 2192")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
