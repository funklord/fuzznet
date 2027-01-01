#!/usr/bin/env python3
"""What was said of somebody, or by a device, ends with them: sec 2289.

    python3 tool/live_no_contact.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET

Over loopback. alice and bob are contacts, bob and carol too, and the three are in bob's group kin;
d, e and f are one person's machines, d and e in charge.

    a  a login taken away leaves the groups of the estate's rules; the one who alone keeps
       somebody managing everything is not taken away
    b  a retention rule suspended and kept running, taken out and made again with the same words,
       is neither; while the estate has the rule too, both stay
    c  as b, where the rule is another host's too; and e holds f up each night, and is gone: at d
       and f nothing holds f, and nothing is listed
    d  alice sends bob, who is off, a file, shares a note and a file with him by name, makes one
       public, and shares a folder with kin; she removes him. What kin is given reaches bob and
       carol, and nothing else of it does; nor does he tick or add in a list of hers but kin's
    e  what alice said of his conversation ends as she removes him, but for her mute of him, and
       what is unread in it is in no count, kin's being; added back, no stream is his that was before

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
from live_groups import PREKEY_HOST  # noqa: E402
from live_member_contact import HOSTS_RE  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0
PEOPLE = ("alice", "bob", "carol")
HOSTS = ("d", "e", "f")
# WHAT A LOST DEVICE HELD is looked for each minute as shipped.
os.environ["FZN_TUNE_HOSTUP_PASS_MS"] = "1000"
os.environ["FZN_TUNE_HOSTUP_OUT_MS"] = "4000"


def main(argv):
	if len(argv) != 3:
		print("usage: live_no_contact.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	everyone = PEOPLE + HOSTS
	base = free_slot(58400, 6, 30, 6)
	port = {k: str(base + i) for i, k in enumerate(everyone)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in everyone}
		socks = {k: os.path.join(sock_dir, k) for k in everyone}
		started, keys = {}, {}

		def said(who, line):
			try:
				return ask(socks[who], line).strip()
			except OSError:
				return ""

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:80]))
			return got

		def until(what, test, within):
			began = time.monotonic()
			while not test():
				if time.monotonic() - began > within:
					raise failed("%s within %.0f s" % (what, within))
				time.sleep(0.5)

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "no-contact-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.returncode, r.stdout + r.stderr

		def rules(who, *words):
			rc, out = cli(who, *words)
			if rc:
				raise failed("%s: %s said %r" % (who, " ".join(words), out[:300]))
			return out

		def card(who):
			return does(who, "get card " + who).split(" ", 1)[1]

		def logins():
			a = "alice"
			does(a, "set setting host visit/audience config")
			does(a, "set login config login:al")
			does(a, "set login config login:bo")
			rules(a, "rule-member", "--value", "admins", "--name", "login:al")
			rules(a, "rule-member", "--value", "readers", "--name", "login:bo")
			rules(a, "rule-add", "--name", "group:admins", "--value", "manage")
			if does(a, "set rule default deny") != "ok deny":
				raise failed("a: the estate would not start from nothing allowed")
			got = said(a, "remove login config login:al")
			if got.startswith("ok") or "nobody would manage everything" not in got:
				raise failed("a: the login that alone kept the estate went: %r" % got)
			if "login:al is in the group admins" not in rules(a, "rule-list"):
				raise failed("a: a login that stayed lost its group")
			does(a, "remove login config login:bo")
			if "login:bo" in rules(a, "rule-list"):
				raise failed("a: a login taken away is in its group still: %r" % rules(a, "rule-list"))
			rules(a, "rule-default", "--value", "none")
			does(a, "remove login config login:al")
			does(a, "set login config login:al")
			if "login:al" in rules(a, "rule-list"):
				raise failed("a: a login made anew is in the group the last of its name was in: %r" % rules(a, "rule-list"))
			does(a, "remove login config login:al")
			print("livecheck: a: a login's groups end with it, but for the one that keeps the estate")

		def evaluated(who):
			"""The state of each rule in force, by its id."""
			return {w.split(",")[0]: w.split(",")[4] for w in does(who, "list rule-evaluate").split()[3:]}

		def retention():
			a = "alice"
			words = "keep * age 90d"
			does(a, "add estate-retention force " + words)
			until("b: the rule was never in force", lambda: evaluated(a), 20.0)
			(one,) = evaluated(a)

			def held():
				return [does(a, "get setting estate rule/%s/%s" % (k, one)) != "ok absent" for k in ("suspended", "keep")]

			does(a, "add rule-suspend " + one)
			does(a, "add rule-keep " + one)
			if evaluated(a)[one] != "suspended" or not all(held()):
				raise failed("b: the rule is not suspended and kept: %r, %r" % (evaluated(a), held()))
			does(a, "add retention force " + words)
			does(a, "remove retention " + words)
			if not all(held()):
				raise failed("b: what was said of a rule went while the estate has it still")
			does(a, "remove estate-retention " + words)
			if any(held()):
				raise failed("b: what was said of a rule stays with no such rule left: %r" % held())
			does(a, "add estate-retention force " + words)
			until("b: the rule made anew was never in force", lambda: one in evaluated(a), 20.0)
			if evaluated(a)[one] != "ok":
				raise failed("b: the rule made anew is %s" % evaluated(a)[one])
			if "runs here again" in started[a].log():
				raise failed("b: a rule taken out was said to be resumed")
			does(a, "remove estate-retention " + words)
			print("livecheck: b: a rule made again is neither suspended nor spared by what was said of the one before")

		def hostup():
			for who in HOSTS:
				os.mkdir(dirs[who])
				if who == "d":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				up(who)
			does("d", "set setting host net/address 127.0.0.1 " + port["d"])
			root = said("d", "get identity").split()[2]
			for who in HOSTS[1:]:
				invite = does("d", "add invite delegable").split()[1]
				until("c: %s's asking to join was not taken" % who, lambda: said(who, "add join " + invite).startswith("ok"), 20.0)
				until("c: %s never joined" % who, lambda: said(who, "get identity").split()[2:3] == [root], 60.0)
				until("c: %s took no address" % who, lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok", 60.0)
			for who in HOSTS:
				keys[who] = said(who, "get identity").split()[1]
			does("d", "add root " + keys["e"])
			does("e", "add hostup %s backup 3600 every=86400" % keys["f"])
			for who in ("d", "f"):
				until("c: %s never heard of the hold" % who, lambda: said(who, "get hostup " + keys["f"]).startswith("ok held "), 60.0)
			# A RULE F HAS TOO: what is said of it stays as the estate's is taken out.
			does("f", "set setting host retention/1 keep * age 90d")
			does("d", "add estate-retention force keep * age 90d")
			until("c: d never heard of f's rule", lambda: said("d", "get setting host=%s retention/1" % keys["f"]).startswith("ok host "), 60.0)

			def estates():
				return [w.split(",")[0] for w in does("d", "list rule-evaluate").split()[3:] if w.split(",")[1] == "estate"]

			until("c: the rule was never in force at d", estates, 20.0)
			(one,) = estates()
			does("d", "add rule-suspend " + one)
			does("d", "remove estate-retention keep * age 90d")
			if said("d", "get setting estate rule/suspended/" + one) == "ok absent":
				raise failed("c: what was said of a rule went while f has it still")
			rules("d", "host-gone", "--host", keys["e"])
			for who in ("d", "f"):
				until("c: at %s a device that is gone holds another up: %r" % (who, said(who, "list hostup")),
				      lambda: said(who, "get hostup " + keys["f"]).startswith("ok idle -") and said(who, "list hostup") == "ok 0 0 0", 60.0)
			until("c: d never let the hold go for good", lambda: "is out of the estate: what it held up" in started["d"].log(), 30.0)
			for who in HOSTS:
				started[who].stop()
			print("livecheck: c: a device gone holds nothing up")

		def make(name, tail=""):
			path = os.path.join(scratch, name)
			with open(path, "wb") as f:
				f.write(os.urandom(700))
			return does("alice", "put file " + path + tail).split()[1]

		try:
			for k in PEOPLE:
				os.mkdir(dirs[k])
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
			up("alice")
			does("alice", "set setting host net/address 127.0.0.1 " + port["alice"])
			logins()
			retention()
			hostup()
			for k in PEOPLE[1:]:
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			for who, whom in (("bob", "alice"), ("carol", "bob")):
				does(who, "add contact %s %s" % (whom, card(whom)))
				until("%s never asked %s" % (who, whom),
				      lambda: said(whom, "grant request %s %s" % (keys[who], who)) == "ok", 60.0)
			for k in PEOPLE:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)
			does("bob", "add group kin")
			for k in ("alice", "carol"):
				does("bob", "add member kin " + k)
			for k in ("alice", "carol"):
				until("%s is not in kin" % k, lambda: " kin" in said(k, "list group"), 120.0)

			def folder(name, whom):
				"""A folder of alice's with a list in it, shared with `whom`: their ids."""
				top = does("alice", "add folder top " + name).split()[1]
				shopping = does("alice", "add list %s %s-list" % (top, name)).split()[1]
				does("alice", "add item %s milk" % shopping)
				does("alice", "add share %s %s" % (top, whom))
				return top, shopping

			def notes(who="bob"):
				return "".join(said(who, "list shared alice " + t) for t in (his[0], theirs[0]))

			his, theirs = folder("his", "bob"), folder("theirs", "@kin")
			until("d: bob has neither list", lambda: "his-list" in notes() and "theirs-list" in notes(), 120.0)
			# What was said of his conversation, a line of his unread in it.
			does("bob", "add message alice out %s hello" % os.urandom(16).hex())
			does("bob", "add message @kin out %s all" % os.urandom(16).hex())
			until("e: bob's lines never came", lambda: said("alice", "list message unread").startswith("ok 2 "), 90.0)
			short = keys["bob"][:48]
			does("alice", "add stream steps aa01 bb01 cc01")
			for stream in ("steps", "location"):
				does("alice", "grant stream %s bob 0" % stream)
			does("alice", "set mute " + keys["bob"])
			does("alice", "set setting host message/unread/%s on" % short)
			does("alice", "set away " + keys["bob"])
			if short not in does("alice", "list away") or short not in does("alice", "list marked"):
				raise failed("e: alice's words on the conversation were not kept")
			started["bob"].stop()
			sent, granted, public, kins = make("sent"), make("granted"), make("public", " public"), make("kins")
			does("alice", "add message bob out %s attach %s sent.bin" % (os.urandom(16).hex(), sent[:64]))
			does("alice", "grant file %s bob" % granted[:64])
			does("alice", "grant file %s @kin" % kins[:64])
			does("alice", "remove contact bob")
			if short in does("alice", "list away") or short in does("alice", "list marked"):
				raise failed("e: a removed contact's conversation is put away or marked still")
			if short not in does("alice", "list muted"):
				raise failed("e: alice's mute of bob went with his being a contact")
			if not does("alice", "list message unread").startswith("ok 1 "):
				raise failed("e: lines of nobody here are counted unread, or kin's are not: %r" % does("alice", "list message unread"))
			for top, name in ((his[0], "his-after"), (theirs[0], "theirs-after")):
				does("alice", "add note %s %s" % (top, name))
			up("bob")
			does("bob", "set setting host net/address 127.0.0.1 " + port["bob"])
			until("d: what kin is given no longer reaches bob", lambda: "theirs-after" in notes(), 150.0)
			for who in ("bob", "carol"):
				for ref in (sent, granted, public, kins):
					does(who, "fetch file " + ref)
				until("d: kin's file never reached %s" % who, lambda: "whole" in said(who, "get file " + kins[:64]), 130.0)
			does("bob", "add item %s rum" % his[1])
			does("bob", "add item %s tea" % theirs[1])
			until("d: bob's item never came to kin's list", lambda: "tea" in said("alice", "get note %s items" % theirs[1]), 90.0)
			# A ROUND OR TWO MORE for what must not come.
			ends = time.monotonic() + 15.0
			while time.monotonic() < ends:
				if "his-after" in notes():
					raise failed("d: bob, no contact of alice's, reads what she wrote since")
				if "rum" in said("alice", "get note %s items" % his[1]):
					raise failed("d: bob, no contact of alice's, writes in her list")
				for who in ("bob", "carol"):
					for what, ref in (("sent to bob", sent), ("shared with bob", granted), ("public", public)):
						if "whole" in said(who, "get file " + ref[:64]):
							raise failed("d: %s, no contact of alice's, has the file %s" % (who, what))
				time.sleep(1.0)
			print("livecheck: d: one removed has what the group is given, and no more")

			does("alice", "add contact bob " + card("bob"))
			for stream in ("steps", "location"):
				if said("alice", "get stream %s bob" % stream) != "ok none":
					raise failed("e: bob, added back, has the stream %s: %r" % (stream, said("alice", "get stream %s bob" % stream)))
			if short in does("alice", "list away"):
				raise failed("e: bob, added back, is put away")
			until("d: bob, a contact again, never has what alice shares with him", lambda: "his-after" in notes(), 150.0)
			print("livecheck: e: what was said of his conversation ended with his being a contact, but for the mute")
			print("livecheck: what is somebody's ends with them: passed")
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
