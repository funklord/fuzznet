#!/usr/bin/env python3
"""Lines a person keeps, on all of their devices: `make livecheck`, sec 2185.

    python3 tool/live_kept.py PATH_TO_FUZZNETD PATH_TO_FUZZNET      (the faults build: it is tuned)

N and L are one person's two devices, M a third that joins late. Lines of one contact,
sixty days old and new, are filed on N and carried to L.

    a  N keeps two old lines and a new one, one of them by the command: both devices list
       the same three, newest kept first, with their words
    b  a rule for messages a day old on every device: the old month's words go, and what is
       kept of it stays, listed, with its words, and found by a search for lines kept
    c  M joins: the month is not here to be given it, and it has the three, words and all
    d  N clears the conversation and says how many lines it kept stay: they do, on each
    e  L keeps one no more: it is kept nowhere, and its words are out of L's store
    f  a file sent and kept: a rule for attachments a day old, and the conversation cleared,
       leave it, whole; kept no more, it goes
    g  a line under a time agreed is not kept, said so; and one its sender takes back goes
    h  every device started again keeps what it kept
    i  a voice message heard on N, by the command, is heard on L and M, still after each is
       started again; another is not, and the command's listing says so; words are refused
    j  one heard and let go on L says nothing of itself on any device

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script, scratch removed.
Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 400.0
WHO = ("n", "l", "m")
ONE = "c1" * 32
TWO = "c2" * 32
NOW = int(time.time() * 1000)
OLD = NOW - 65 * 86400000


def line_id(k):
	return "%032x" % k


def main(argv):
	if len(argv) != 3:
		print("usage: live_kept.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	cli = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "3"
	os.environ["FZN_TUNE_LETGO_HOLD_MS"] = "4000"
	os.environ["FZN_TUNE_FADE_MIN_S"] = "2"
	os.environ["FZN_TUNE_TRIM_EVERY"] = "2"
	base = free_slot(41640, 3, 100, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def said(who, line):
			return ask(socks[who], line).strip()

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:300], line[:80]))
			return got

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
				time.sleep(0.5)

		def commanded(who, *words):
			got = subprocess.run([cli, words[0], "--node-socket", socks[who]] + list(words[1:]), capture_output=True, text=True, timeout=30)
			if got.returncode:
				raise failed("fuzznet %s: %d %r" % (words[0], got.returncode, (got.stdout + got.stderr)[:300]))
			return got.stdout

		def kept(who):
			"""What WHO keeps, last kept first: (id, text, whether its conversation holds it)."""
			got = []
			while True:
				words = does(who, "list message kept %d" % len(got)).split()
				rows = [w.split(",") for w in words[3:]]
				got += [(r[2], r[9], r[6]) for r in rows]
				if len(got) >= int(words[1]) or not rows:
					return got

		def listed(who, of=ONE):
			got = []
			while True:
				words = does(who, "list message %s %d" % (of, len(got))).split()
				got += [(w.split(",")[2], w.split(",")[8]) for w in words[4:]]
				if words[3] == "0" or not words[4:]:
					return got

		def everywhere(what, want, hosts):
			for who in hosts:
				until(lambda: "%s: %s keeps %s, not %s" % (what, who, kept(who), want),
				      lambda: [(i[-2:], t) for i, t, _ in kept(who)] == want)

		def words_in(who, word):
			for at, _, names in os.walk(dirs[who]):
				for name in names:
					try:
						with open(os.path.join(at, name), "rb") as f:
							if word.encode() in f.read():
								return True
					except OSError:
						continue
			return False

		def start(who, fake=None):
			os.environ["FZN_MACHINE_ID"] = "kept-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], fake=fake, extra=["--udp-port=" + port[who]])

		def arrive(who):
			os.mkdir(dirs[who])
			if who == "n":
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				# A LINE'S MONTH is the one it was written down in, so the old ones are written then.
				start(who, fake="@" + time.strftime("%Y-%m-%d", time.gmtime(OLD / 1000)) + " 12:00:00")
				for k in range(1, 6):
					does("n", "add message %s in %s at %d oldword%d" % (ONE, line_id(k), OLD + 1000 * k, k))
				started[who].stop()
			start(who)
			if who != "n":
				code = does("n", "add invite delegable").split()[1]
				until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 30.0)
				until("%s never joined" % who,
				      lambda: said(who, "get identity").split()[2] == said("n", "get identity").split()[2])
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 30.0)

		def found(who, words, want):
			does(who, "fetch search in lines where mark=kept " + words)

			def page():
				got = does(who, "get search").split()
				return int(got[4]) >= int(got[3]) and got[1] == str(want)
			until(lambda: "a search for lines kept at %s said %s" % (who, said(who, "get search")[:200]), page, 20.0)

		try:
			arrive("n")
			arrive("l")
			does("n", "add message %s in %s at %d newword" % (ONE, line_id(9), NOW - 60000))
			until("fixture: L's lines have no words", lambda: ("%032x" % 9, "newword") in listed("l")
			      and ("%032x" % 2, "oldword2") in listed("l"))

			does("n", "set message %s keep in %s" % (ONE, line_id(2)))
			if does("n", "set message %s keep in %s" % (ONE, line_id(2))) != "ok unchanged":
				raise failed("a: a line kept twice was said to be kept anew")
			commanded("n", "message-keep", "--to", ONE, "--id", line_id(4))
			does("n", "set message %s keep in %s" % (ONE, line_id(9)))
			want = [("09", "newword"), ("04", "oldword4"), ("02", "oldword2")]
			everywhere("a", want, ("n", "l"))
			shown = commanded("l", "message-kept").splitlines()
			if len(shown) != 3 or "oldword4" not in shown[1] or line_id(4) not in shown[1]:
				raise failed("a: the command lists %s" % shown)
			print("livecheck: a: lines kept on one device are kept on the other, last kept first, with their words")

			for who in ("n", "l"):
				does(who, "set setting host retention/1 prune messages age 1d")
			for who in ("n", "l"):
				until(lambda: "b: %s still lists the old month: %s" % (who, listed(who)),
				      lambda: not any(t.startswith("oldword") for _, t in listed(who)))
			everywhere("b", want, ("n", "l"))
			found("n", "oldword4", 1)
			found("l", "", 3)
			found("l", "oldword1", 0)
			print("livecheck: b: a rule let the month go and not what is kept of it, which a search finds")

			arrive("m")
			everywhere("c", want, ("m",))
			print("livecheck: c: a device that joined after the month had gone has the lines kept, with their words")

			got = does("n", "remove message %s here all" % ONE)
			if got != "ok kept 3":
				raise failed("d: a clear said %r of the lines it leaves" % got)
			for who in WHO:
				until(lambda: "d: %s still lists %s" % (who, listed(who)), lambda: not listed(who))
			everywhere("d", want, WHO)
			if any(here != "0" for _, _, here in kept("n")):
				raise failed("d: a line cleared from its conversation is said to be there: %s" % kept("n"))
			print("livecheck: d: a conversation cleared left the three kept of it, and said so")

			commanded("l", "message-keep-no-more", "--to", ONE, "--id", line_id(4))
			want.pop(1)
			everywhere("e", want, WHO)
			if words_in("l", "oldword4"):
				raise failed("e: L's store has the words of a line it keeps no more")
			until("e: N's store has the words of a line L keeps no more", lambda: not words_in("n", "oldword4"), 60.0)
			print("livecheck: e: a line kept no more on one device is kept on none, and its words are gone")

			roots = []
			for k in (20, 21):
				path = os.path.join(scratch, "file%d.bin" % k)
				with open(path, "wb") as f:
					f.write(os.urandom(50000))
				# ONE THAT CAME IN: a line of this user's own waits to be sent before it goes.
				ref = does("n", "put file " + path).split()[1]
				roots.append(ref[:64])
				does("n", "add message %s in %s at %d fzn:file/%s/%s/50000%%20file%d.bin"
				     % (ONE, line_id(k), NOW, ref[:64], ref[64:128], k))
			root = roots[0]
			does("n", "set message %s keep in %s" % (ONE, line_id(20)))
			does("n", "remove message %s here all" % ONE)
			until("f: the file of a line cleared and not kept is still here",
			      lambda: said("n", "get file %s check" % roots[1]) != "ok intact", 30.0)
			if said("n", "get file %s check" % root) != "ok intact":
				raise failed("f: the file of a line kept went with its conversation: %r" % said("n", "get file %s check" % root))
			does("n", "set message %s keep-no-more in %s" % (ONE, line_id(20)))
			until(lambda: "f: the file of a line kept no more is still here: %r" % said("n", "get file %s check" % root),
			      lambda: said("n", "get file %s check" % root) != "ok intact", 30.0)
			everywhere("f", want, WHO)
			print("livecheck: f: a file whose line is kept stays when the conversation is cleared, and goes when it is not")

			does("n", "set message %s fade 600" % ONE)
			does("n", "add message %s out %s goesintenminutes" % (ONE, line_id(22)))
			got = said("n", "set message %s keep out %s" % (ONE, line_id(22)))
			if not got.startswith("denied "):
				raise failed("g: a line that goes after a time was kept: %r" % got)
			does("n", "set message %s fade 0" % ONE)
			does("n", "set setting host message/unsend on")
			does("n", "add message %s out %s takenback" % (ONE, line_id(23)))
			does("n", "set message %s keep out %s" % (ONE, line_id(23)))
			everywhere("g, before it is taken back", [("17", "takenback")] + want, WHO)
			does("n", "remove message %s %s" % (ONE, line_id(23)))
			everywhere("g", want, WHO)
			print("livecheck: g: a line agreed to go is not kept, and one taken back by its sender is kept nowhere")

			for who in WHO:
				started[who].stop()
			for who in WHO:
				start(who)
			everywhere("h", want, WHO)
			print("livecheck: h: started again, every device keeps what it kept")

			voices = [30, 31, 32]
			for k in voices:
				does("n", "add message %s in %s at %d fzn:file/%s/%s/9000%%20voice-%ds.opus"
				     % (TWO, line_id(k), NOW + k, "%064x" % k, "%064x" % k, k))
			does("n", "add message %s in %s at %d words" % (TWO, line_id(33), NOW + 33))

			def heard(who):
				"""Which of TWO's lines WHO says were heard."""
				return [int(w, 16) for w in does(who, "list message heard %s %s"
				        % (TWO, " ".join(line_id(k) for k in voices + [33]))).split()[1:]]

			def heard_everywhere(what, want):
				for who in WHO:
					until(lambda: "%s: %s says %s were heard, not %s" % (what, who, heard(who), want),
					      lambda: heard(who) == want)

			for who in WHO:
				until(lambda: "i: %s has not the voice messages: %s" % (who, listed(who, TWO)),
				      lambda: len([t for _, t in listed(who, TWO) if "voice-" in t]) == 3)
			heard_everywhere("i, before", [])
			commanded("n", "message-heard", "--to", TWO, "--id", line_id(30))
			heard_everywhere("i", [30])
			if does("l", "set message %s heard %s" % (TWO, line_id(30))) != "ok unchanged":
				raise failed("i: L took one heard on N for new")
			if not said("n", "set message %s heard %s" % (TWO, line_id(33))).startswith("error "):
				raise failed("i: words were heard")
			does("l", "add contact vox " + TWO)
			shown = {line[:32]: line for line in commanded("l", "inbox", "--peer", "vox", "--ids").splitlines()}
			if "not heard" in shown[line_id(30)] or "(not heard yet)" not in shown[line_id(31)] or "not heard" in shown[line_id(33)]:
				raise failed("i: the command lists %s" % shown)
			for who in WHO:
				started[who].stop()
			for who in WHO:
				start(who)
			heard_everywhere("i, started again", [30])
			print("livecheck: i: a voice message heard on one device is heard on every one, and stays so")

			does("m", "set message %s heard %s" % (TWO, line_id(31)))
			heard_everywhere("j, before", [30, 31])
			does("l", "remove message %s here in %s" % (TWO, line_id(31)))
			heard_everywhere("j", [30])
			print("livecheck: j: with its line let go, that it was heard is let go")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: lines kept stay on every device, past rules and clears, until they are kept no more")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
