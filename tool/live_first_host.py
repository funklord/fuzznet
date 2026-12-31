#!/usr/bin/env python3
"""A person's FIRST host taken back by their others, as their contacts see it, sec 1864:
its key is the name they know that person by, and it must not go on speaking for them.

    python3 tool/live_first_host.py FUZZNETD_WITH_FAULTS FUZZNET

M1 is a machine of somebody's, which funk, a contact, manages; F1 is funk's first host,
F2 the next and F3 one let in later.

    a  funk manages M1 from F1 and from F2
    b  an ordinary day: F2 is put in charge and F1 is no longer, an old computer still
       in use. M1 goes on letting F1 do what it did
    c  F1 is stolen: F2 takes it back, and M1 lets it do nothing and lets it in no more,
       while funk goes on from F2 under the name he had
    d  F3, let in by F2 with F1 gone, is funk's at M1 too
    e  S, a stranger, is handed F3's card: F3's chain runs from F1, taken back, through F2's
       invite, and S, knowing nothing of that, takes it, asks, and once funk lets S in, has F3
       as funk's (sec 1927)
    f  F3, not funk's first, is granted a login at M1 itself, by its key. F2 takes it back:
       that grant lets it in no more, nor after M1 starts anew. F2 undoes it, and it is let
       in again (sec 2223)

Every wait ends: 1000 s for the whole, less for each. Daemons are ended by the script and
die with it.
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

live_trim.DEADLINE = time.monotonic() + 1000.0
WHO = ("m1", "f1", "f2", "f3", "s")


def main(argv):
	if len(argv) != 3:
		print("usage: live_first_host.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(27800, 5, 104, 5)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "first-" + who
			os.mkdir(dirs[who])
			if who in ("m1", "f1", "s"):
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def until(what, test, within=90.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return time.monotonic()
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def does(who, line, want="ok"):
			got = ask(socks[who], line).strip()
			if not got.startswith(want):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def key(who, word=1):
			return ask(socks[who], "get identity").split()[word]

		def joins(who, to):
			root = key(to, 2)
			code = does(to, "add invite delegable").split()[1]
			until("%s never joined %s" % (who, to), lambda: ask(socks[who], "add join " + code).startswith("ok"), 20.0)
			until("%s never joined %s" % (who, to), lambda: key(who, 2) == root)
			until("%s took no address" % who, lambda: ask(
			      socks[who], "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 60.0)

		def visits(who, code):
			"""By one's own key, again where the door is busy: in, or not let in."""
			end = time.monotonic() + 60.0
			while True:
				r = subprocess.run([fuzznet, "visit", "--node-socket", socks[who], "--code", code],
				                   capture_output=True, text=True, timeout=60)
				if r.returncode != 3 or time.monotonic() > end:
					return r.returncode == 0
				time.sleep(1.0)

		def at(who, host, line):
			return ask(socks[who], "rrpc line at %s %s" % (host, line)).strip()

		try:
			for who in WHO:
				up(who)
			for who in ("m1", "f1", "s"):
				does(who, "set setting host net/address 127.0.0.1 " + port[who])
			joins("f2", "f1")
			m1, f1, f2 = (key(k) for k in ("m1", "f1", "f2"))
			path = os.path.join(scratch, "card")
			with open(path, "w") as f:
				f.write(does("m1", "get card home").split(" ", 1)[1])
			does("f1", "add contact home " + path)
			until("funk's request never reached M1", lambda: f1 in ask(socks["m1"], "list request"))
			does("m1", "grant request %s funk" % f1)
			does("m1", "set setting host visit/audience config")
			does("m1", "set login config fuzznet:" + f1)
			does("m1", "set setting host visit/admin fuzznet:" + f1)
			code = does("m1", "get visit-code").split()[1]
			CHANGE = "set setting host x/seen 1"
			until("a: M1 never learned that F2 is funk's", lambda: f2 in ask(socks["m1"], "list device funk"))
			for who in ("f1", "f2"):
				if not visits(who, code) or not at(who, m1, CHANGE).startswith("ok ok"):
					raise failed("a: funk, at %s, may not: %r" % (who, at(who, m1, CHANGE)))
			print("livecheck: a: funk manages the machine from either of his hosts")

			does("f1", "add root " + f2)
			until("b: F2 never came to be in charge", lambda: "acting" in ask(socks["f2"], "list root"))
			does("f2", "remove root " + f1)
			end = time.monotonic() + 75.0
			while time.monotonic() < end:
				if not at("f1", m1, CHANGE).startswith("ok ok"):
					raise failed("b: F1, in charge no more, may not: %r" % at("f1", m1, CHANGE))
				time.sleep(3.0)
			print("livecheck: b: an old first computer no longer in charge goes on as it did")

			does("f2", "revoke peer " + f1)
			began = time.monotonic()
			until("c: M1 goes on letting funk's stolen first host in", lambda: not at("f1", m1, CHANGE).startswith("ok"), 80.0)
			print("livecheck: c: M1 turned it away after %.0f s" % (time.monotonic() - began))
			if visits("f1", code):
				raise failed("c: the stolen first host was let in again")
			until("c: funk may not from F2", lambda: at("f2", m1, CHANGE).startswith("ok ok") or (visits("f2", code) and False), 60.0)
			if f1 not in ask(socks["m1"], "list contact"):
				raise failed("c: funk is no contact of M1's any more: %r" % ask(socks["m1"], "list contact"))
			print("livecheck: c: and funk goes on from his other host, the contact he was")

			joins("f3", "f2")
			f3 = key("f3")
			until("d: M1 never learned that F3 is funk's", lambda: f3 in ask(socks["m1"], "list device funk"), 140.0)
			until("d: funk may not from F3", lambda: visits("f3", code) and at("f3", m1, CHANGE).startswith("ok ok"), 60.0)
			print("livecheck: d: a host let in after that is his as well")

			# e: A STRANGER HANDED F3's CARD, F3 let in by F2's invite after F1 was taken back.
			with open(path, "w") as f:
				f.write(does("f3", "get card funk").split(" ", 1)[1])
			got = ask(socks["s"], "add contact funk " + path).strip()
			if not got.startswith("ok"):
				raise failed("e: the stranger refused F3's card: %r" % got)
			until("e: S's request never reached F3", lambda: key("s") in ask(socks["f3"], "list request"), 60.0)
			does("f3", "grant request %s stranger" % key("s"))
			until("e: S never had F3 as funk's", lambda: f3 in ask(socks["s"], "list device funk"), 140.0)
			print("livecheck: e: a stranger takes the card of a host let in after the first was taken back")

			# f: A LOGIN GRANTED TO F3's OWN KEY, for an audience nobody else has one for.
			def let_in():
				return ask(socks["m1"], "ask login network key " + f3).split()

			does("m1", "grant login network " + f3)
			until("f: F3 is not let in by the grant made to it", lambda: let_in()[:3] == ["ok", "admit", "fuzznet:" + f1], 60.0)
			does("f2", "revoke peer " + f3)
			until("f: M1 never dropped F3 as funk's", lambda: f3 not in ask(socks["m1"], "list device funk"), 140.0)
			got = let_in()
			if got[:2] != ["ok", "refuse"]:
				raise failed("f: F3, which funk took back, is let in by the grant to its key: %r" % got)
			started["m1"].stop()
			os.environ["FZN_MACHINE_ID"] = "first-m1"
			started["m1"] = daemon(run, "m1", dirs["m1"], socks["m1"], extra=["--udp-port=" + port["m1"]])
			got = let_in()
			if got[:2] != ["ok", "refuse"]:
				raise failed("f: started anew, M1 lets F3 in by the grant to its key: %r" % got)
			print("livecheck: f: a device its person took back is let in by no grant to its key")
			does("f2", "remove revocation " + f3)
			until("f: F3, put back, is not let in", lambda: let_in()[:3] == ["ok", "admit", "fuzznet:" + f1], 140.0)
			print("livecheck: f: and put back, it is let in as funk again")
			print("livecheck: a first host taken back: passed")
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
