#!/usr/bin/env python3
"""The estate that holds a person and their machines, taken apart: `make livecheck`, sec 1883.

N is a machine, and the first device this person ever had; L is their laptop, in charge
beside it; N2 another machine; C a contact of theirs. All of one estate but C.

    a  with notes, conversations, a group, a file and a login there, N is asked to leave before
       it has asked: refused. L is asked, and lacks the file alone: N says what L is
       to do about it
    b  L does it, and then has everything. N2, a member and not in charge, is no one to ask
    c  N leaves: another key, an estate of its own, its own settings and the login with it and
       none of the notes. L grants the one request, comes in, and manages it
    d  nothing here was lost: L has the note, the line and the file, writes to C and is answered
    e  N2, all of it typed at L: asked, sent out, logged in to, and back as it was
    f  N2 sent out again, to stand beside N, by the same command, and managed by the same rule
    g  the last act, typed at L: nothing of the person's is on N's disk, there is no way back,
       and the old key is out
    h  each started again, it is as it was

N2 is a root of its own before it joins, as fuzzypickles' nodes are: what it wrote as one
counts for nothing once it has joined, and is not asked about when it leaves (sec 1889).

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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

live_trim.DEADLINE = time.monotonic() + 560.0
WHO = ("n", "l", "n2", "c")
TEXT = "the-cat-is-called-misse"


def main(argv):
	if len(argv) != 3:
		print("usage: live_apart.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = "5"
	base = free_slot(31000, 4, 100, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}

		def up(who, tag=None):
			os.environ["FZN_MACHINE_ID"] = "apart-" + who
			started[who] = daemon(run, tag or who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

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
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(0.25)

		def me(who, word=1):
			return said(who, "get identity").split()[word]

		def at(to, line):
			return said("l", "rrpc line at %s %s" % (to, line))

		def comes(to):
			end = time.monotonic() + 60.0
			while True:
				code = said(to, "get visit-code").split()
				if len(code) < 2 or code[0] != "ok":
					return False
				r = subprocess.run([fuzznet, "visit", "--node-socket", socks["l"], "--code", code[1]],
				                   capture_output=True, text=True, timeout=60)
				if r.returncode != 3 or time.monotonic() > end:
					return r.returncode == 0
				time.sleep(1.0)

		def asked(who, want, whom=""):
			"""Whether another device has everything: asked until it is as wanted."""
			end = time.monotonic() + 150.0
			while True:
				does(who, ("fetch apart " + whom).strip())
				until("%s never finished asking" % who, lambda: not said(who, "get apart").startswith("ok asking"), 120.0)
				got = said(who, "get apart")
				if got.startswith("ok " + want):
					return got
				if time.monotonic() > end:
					raise failed("%s asked, and was told %r, not %s; its log ends %s" % (
					             who, got[:400], want, [x for x in started[who].log().splitlines() if "apart" in x][-4:]))
				time.sleep(3.0)

		def types(*args):
			"""What a person types at the laptop."""
			r = subprocess.run([fuzznet, *args, "--node-socket", socks["l"]], capture_output=True, text=True, timeout=400)
			if r.returncode:
				raise failed("%s ended %d: %r" % (" ".join(args)[:80], r.returncode, (r.stdout + r.stderr)[-800:]))
			return r.stdout

		def files_under(who, sub=""):
			for d, _, names in os.walk(os.path.join(dirs[who], sub)):
				for name in names:
					yield os.path.join(d, name)

		try:
			for who in WHO:
				os.mkdir(dirs[who])
				# N2 AS fuzzypickles' scenarios make every node, sec 1889: a root of its own
				# first, its settings written as one, and only then joined.
				if who in ("n", "c", "n2"):
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			for who in ("n", "c", "n2"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			does("n2", "set setting host host/name n2-alone")
			for who in ("l", "n2"):
				code = does("n", "add invite delegable").split()[1]
				until("%s's asking was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
				until("%s never joined" % who, lambda: me(who, 2) == me("n", 2))
				until("%s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			key.update((k, me(k)) for k in WHO)
			person = me("n", 2)
			does("n", "add root " + key["l"])
			until("L never knew it was in charge", lambda: key["l"] in said("l", "list root"))
			does("n", "set setting host host/name nas")
			does("n", "set login config login:guest")
			does("n", "add note %s %s" % ("0" * 64, TEXT))
			card = os.path.join(scratch, "card")
			with open(card, "w") as f:
				f.write(does("n", "get card funk").split(" ", 1)[1])
			does("c", "add contact funk " + card)
			until("C's request never came", lambda: key["c"] in said("n", "list request"))
			does("n", "grant request %s carl" % key["c"])
			until("C never had funk", lambda: person in said("c", "list contact"))
			does("n", "add message carl out %s from-the-nas" % os.urandom(16).hex())
			until("C never had the line", lambda: "from-the-nas" in said("c", "list message funk"))
			kept = os.path.join(scratch, "photo")
			with open(kept, "wb") as f:
				f.write(os.urandom(200000))
			ref = does("n", "put file " + kept).split()[1]
			# AND WHAT ELSE A PERSON HAS: a note edited, one shared and one shared with them, a
			# group and a line in it, a file sent, a login with a password.
			edited = does("n", "add note %s first-version" % ("0" * 64)).split()[1]
			does("n", "set note %s title second-version" % edited)
			does("n", "set note %s text a%%20longer%%20text" % edited)
			does("n", "add share %s carl" % edited)
			theirs = does("c", "add note %s carls-note" % ("0" * 64)).split()[1]
			does("c", "add share %s funk" % theirs)
			group = does("n", "add group walk").split()[1]
			does("n", "add member walk carl")
			does("n", "add message @walk out %s group-line" % os.urandom(16).hex())
			until("C never had the group's line", lambda: "group-line" in said("c", "list message " + group), 120.0)
			does("n", "add message carl out %s attach %s photo.jpg" % (os.urandom(16).hex(), ref[:64]))
			does("n", "set login-password login:guest a-long-enough-password")
			until("N never had carl's note", lambda: "carls-note" in said("n", "list shared carl top"), 150.0)
			if said("n", "add apart").startswith("ok") or said("n", "get apart") != "ok none":
				raise failed("a: N leaves with nobody asked: %r" % said("n", "get apart"))
			until("a: L never had what N wrote", lambda: TEXT in said("l", "list note top") and
			      "from-the-nas" in said("l", "list message carl"))
			asked("n", "lacking")
			until(lambda: "a: more than a file is lacking at L: %r" % said("n", "get apart"),
			      lambda: [w.split(":")[:2] for w in asked("n", "lacking").split()[4].split(",")] == [["0", "1"]], 120.0)
			todo = said("n", "list apart").split()[3:]
			if [w.split("+")[0] for w in todo] != ["fetch"] or ref[:64] not in todo[0] or edited not in said("l", "list share"):
				raise failed("a: N says this is to be done: %r" % todo)
			print("livecheck: a: N may not leave unasked, and L lacks one file alone, what N shares being shared there")

			for w in todo:
				until("b: L will not %r: %r" % (w, said("l", w.replace("+", " "))),
				      lambda: said("l", w.replace("+", " ")).startswith("ok"), 60.0)
			got = asked("n", "all")
			if got.split()[2] != key["l"]:
				raise failed("b: not L but %r was asked" % got)
			# AN ANSWER NOT YET READ is not asked over (sec 2189): N2's asker waits until L's
			# has looked, or ten seconds.
			does("n", "fetch apart " + key["l"])
			began = time.monotonic()
			while "has answered and its asker has not looked" not in started["n"].log():
				got = said("n", "fetch apart " + key["n2"])
				if not got.startswith("error another device is being asked") or time.monotonic() - began > 9.0:
					raise failed("b: N2 was asked over L's answer: %r after %.1f s" % (got, time.monotonic() - began))
				time.sleep(0.3)
			got = said("n", "get apart")
			if got.split()[:3] != ["ok", "all", key["l"]]:
				raise failed("b: whoever asked of L reads %r" % got)
			# ANOTHER ASKED ABOUT MEANWHILE is refused, and L's ask goes on (sec 2189).
			# N2, not in charge, is looked for for a minute and more, so it is asked about still.
			does("n", "fetch apart " + key["n2"])
			got = said("n", "fetch apart " + key["l"])
			if not got.startswith("error another device is being asked"):
				raise failed("b: L asked over N2: %r" % got)
			until("b: N2 is asked for ever", lambda: not said("n", "get apart").startswith("ok asking"), 150.0)
			got = said("n", "get apart")
			if not got.startswith("ok failed") or not got.endswith("[%s]" % key["n2"]):
				raise failed("b: N2, not in charge, was asked, or the failure is nobody's: %r" % got)
			# ONE NOBODY LOOKS AT gives way in ten seconds, not in ninety.
			does("n", "fetch apart " + key["n2"])
			began = time.monotonic()
			until("b: L is held up by an asking nobody looks at",
			      lambda: said("n", "fetch apart " + key["l"]).startswith("ok"), 45.0)
			if time.monotonic() - began < 5.0:
				raise failed("b: L asked over N2 after %.1f s" % (time.monotonic() - began))
			print("livecheck: b: the file fetched, L has everything N holds of the person's; N2 is no one to ask")

			asked("n", "all", key["l"])
			now = does("n", "add apart").split()[1]
			until(lambda: "c: N never left: %r; %s" % (said("n", "get apart"), started["n"].log()[-1500:]),
			      lambda: me("n") == now)
			until(lambda: "c: N was not told everything: %r" % said("n", "get apart"),
			      lambda: said("n", "get apart") == "ok apart %s %s 0" % (key["n"], key["l"]))
			if me("n", 2) != now or TEXT in said("n", "list note top") or "carl" in said("n", "list contact"):
				raise failed("c: N is %r, with notes %r" % (said("n", "get identity"), said("n", "list note top")[:200]))
			if not said("n", "get setting host host/name").endswith(" nas") or "login:guest" not in said("n", "list login config"):
				raise failed("c: N lost its name or its login: %r, %r" % (
				             said("n", "get setting host host/name"), said("n", "list login config")))
			if "not taken over" in started["n"].log():
				raise failed("c: %s" % [x for x in started["n"].log().splitlines() if "not taken over" in x])
			until("c: N never asked to be a contact of the person's", lambda: now in said("l", "list request"))
			does("l", "grant request %s nas" % now)
			until("c: L does not come in at N", lambda: comes("n"), 60.0)
			does("l", "set visited %s nas" % now)
			if not at(now, "set setting host x/seen 1").startswith("ok ok"):
				raise failed("c: L is in, and manages nothing")
			print("livecheck: c: N is another host in an estate of its own, knows none of the notes, and is the person's to manage")

			if TEXT not in said("l", "list note top") or "from-the-nas" not in said("l", "list message carl"):
				raise failed("d: L lost the note or the line")
			back = os.path.join(scratch, "photo-back")
			does("l", "get file %s %s" % (todo[0].split("+")[2], back))
			if open(back, "rb").read() != open(kept, "rb").read():
				raise failed("d: the file L has is another")
			does("l", "add message carl out %s from-the-laptop" % os.urandom(16).hex())
			until("d: C never heard from L", lambda: "from-the-laptop" in said("c", "list message funk"))
			does("c", "add message funk out %s and-from-carl" % os.urandom(16).hex())
			until("d: L never heard from C", lambda: "and-from-carl" in said("l", "list message carl"))
			print("livecheck: d: the note, the line and the file are at L, and C notices nothing")

			# N2 FROM THE LAPTOP, by the command a person types, which needs no one at N2.
			does("n2", "set setting host remote/admin on")
			out = types("machine-apart", "--at", key["n2"], "--name", "attic")
			if "this device has everything" not in out or me("n2") != key["n2"]:
				raise failed("e: asked without --value yes, it did %r" % out)
			out = types("machine-apart", "--at", key["n2"], "--name", "attic", "--value", "yes")
			if "you are logged in there" not in out or me("n2") == key["n2"] or TEXT in said("n2", "list note top"):
				raise failed("e: N2 is %r after %r" % (me("n2"), out))
			types("machine-apart-back", "--at", "attic")
			until("e: N2 never came back", lambda: me("n2") == key["n2"])
			if me("n2", 2) != person or TEXT not in said("n2", "list note top") or said("n2", "get apart") != "ok none":
				raise failed("e: N2 is back as %r with %r" % (said("n2", "get identity"), said("n2", "list note top")[:200]))
			does("l", "add note %s after-all" % ("0" * 64))
			until("e: N2, back, hears nothing", lambda: "after-all" in said("n2", "list note top"))
			if "attic" in said("l", "list contact"):
				raise failed("e: the host that is no more is a contact still: %r" % said("l", "list contact"))
			print("livecheck: e: N2 sent out from the laptop, and back as it was, going on with the rest")

			out = types("machine-apart", "--at", key["n2"], "--name", "attic", "--to", "nas", "--value", "yes")
			now2 = me("n2")
			until(lambda: "f: N2 never joined N: %r" % said("n2", "get apart"), lambda: me("n2", 2) == now, 120.0)
			until(lambda: "f: N2 was not told everything: %r" % said("n2", "get apart"),
			      lambda: said("n2", "get apart").endswith(" 0"), 120.0)
			until("f: L is in at N2, and manages nothing", lambda: at(now2, "set setting host x/seen 1").startswith("ok ok"))
			if "attic" in said("l", "list contact") or key["n2"] == now2:
				raise failed("f: N2, beside N, is a contact by itself: %r" % said("l", "list contact"))
			print("livecheck: f: N2 sent to stand beside N, and the one rule covers it")

			if said("l", "remove apart old").startswith("ok") or TEXT not in said("l", "list note top"):
				raise failed("g: a host that has not left let its own go")
			old = [p for p in files_under("n", "apart-old")]
			if len(old) < 20:
				raise failed("g: N set %d file(s) aside" % len(old))
			out = types("machine-apart-end", "--at", "nas", "--value", "yes")
			if os.path.exists(os.path.join(dirs["n"], "apart-old")) or "let go: %d file(s)" % len(old) not in started["n"].log():
				raise failed("g: of %d file(s), %r" % (len(old), [x for x in started["n"].log().splitlines() if "let go" in x][-2:]))
			for p in files_under("n"):
				with open(p, "rb") as f:
					if TEXT.encode() in f.read():
						raise failed("g: the note is in %s still" % p)
			if said("n", "get apart") != "ok none" or said("n", "remove apart").startswith("ok"):
				raise failed("g: a way back to nothing: %r" % said("n", "get apart"))
			until(lambda: "g: the old key is in charge still: %r, %r, %r" % (out, said("l", "list root"), said("l", "list vote")[:400]),
			      lambda: key["n"] in said("l", "list vote") and key["n"] not in said("l", "list root"), 30.0)
			does("l", "add message carl out %s the-old-one-is-gone" % os.urandom(16).hex())
			until("g: C no longer hears L", lambda: "the-old-one-is-gone" in said("c", "list message funk"))
			does("c", "add message funk out %s still-here" % os.urandom(16).hex())
			until("g: L no longer hears C", lambda: "still-here" in said("l", "list message carl"))
			print("livecheck: g: let go, nothing of the person's is on N's disk; the old key is out and C goes on")

			for who, was in (("n", now), ("n2", now2)):
				started.pop(who).stop()
				up(who, who + "-again")
				until("h: %s is somebody else" % who, lambda: me(who) == was, 20.0)
			until("h: L does not manage N any more", lambda: at(now, "list hostup").startswith("ok ok"), 60.0)
			print("livecheck: h: started again, each is as it was")
			print("livecheck: an estate of a person and machines, taken apart: passed")
			return 0
		finally:
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
