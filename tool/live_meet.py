#!/usr/bin/env python3
"""One contact introduced to another, each deciding: sec 2284.

Over loopback, each daemon a machine of its own: alice, whose contacts bob, carol, dan and erin
are no contacts of each other's and share no group; and carol's tablet, which joined by her
phone's code.

    a  alice says to bob who carol is, and bob asks: within 40 s on her phone and her tablet,
       under the name he gives himself, and said to be introduced by alice; carol is told of
       nobody before, and bob of no host of hers, and has her as asked and not as one who
       said yes
    b  she lets him in on her phone: he is told within 60 s, a line of each reaches the
       other, and her tablet asks her no more
    c  a line that introduces nobody, one asked already, and a contact: each refused in words
    d  dan is off when bob asks for him; alice's host carries it once he is there again
    e  dan refuses, and over two rounds is not asked again, nor when bob asks a second time
    f  erin has bob's request, and his phone is at another address before she agrees: he is
       told within 60 s
    g  mel, whom bob never met, has a second device whose card says it is zoe's, and it asks
       him to be a contact while he waits for zoe: he waits still (the faults build)

Against a daemon that does not carry it, a never sees it.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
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
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 780.0
WHO = ("alice", "bob", "carol", "tablet", "dan", "erin", "zoe", "mel", "pad")
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")

def main(argv):
	if len(argv) != 3:
		print("usage: live_introduce.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	command_line = os.path.abspath(argv[2])
	base = free_slot(58700, 10, 30, 10)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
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
				time.sleep(0.1)
			return time.monotonic() - began

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "meet-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			until("%s never answered" % who, lambda: said(who, "status").startswith("ok "), 30.0)

		def requests(who):
			"""Who waits there to be a contact: the name each gives itself, by key."""
			return {r.split(",")[0]: r.split(",")[1] for r in does(who, "list request").split()[2:]}

		def asked(who):
			return [r.split(",")[0] for r in does(who, "list asked").split()[2:]]

		def cli(who, *words):
			r = subprocess.run([command_line] + list(words), env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]),
			                   capture_output=True, text=True, timeout=60)
			return r.stdout + r.stderr

		def contacts(who):
			"""The contacts there: each key by its name."""
			return {r.split(",")[0]: r.split(",")[1] for r in does(who, "list contact 0").split()[3:]}

		try:
			for k in WHO:
				os.mkdir(dirs[k])
			for k in ("alice", "bob", "carol", "dan", "erin", "zoe", "mel"):
				command(run, ["--fuzznet-dir=" + dirs[k], "--new-root"], None)
				keys[k] = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)[PREKEY_HOST]
				up(k)
				does(k, "set setting host net/address 127.0.0.1 " + port[k])
			up("tablet")
			does("tablet", "add join " + does("carol", "add invite here").split()[1])
			until("the tablet never joined", lambda: said("tablet", "get identity").split()[2:3] == [keys["carol"]], 60.0)
			does("tablet", "set setting host net/address 127.0.0.1 " + port["tablet"])
			os.environ["FZN_TUNE_CARD_OF_CONTACT"] = "1"
			up("pad")
			os.environ.pop("FZN_TUNE_CARD_OF_CONTACT")
			does("pad", "add join " + does("mel", "add invite here").split()[1])
			until("mel's second device never joined", lambda: said("pad", "get identity").split()[2:3] == [keys["mel"]], 60.0)
			does("pad", "set setting host net/address 127.0.0.1 " + port["pad"])
			for k in ("bob", "carol", "dan", "erin", "zoe"):
				card = does("alice", "get card alice").split(" ", 1)[1]
				does(k, "add contact alice " + card)
				until("alice never kept %s's request" % k,
				      lambda: said("alice", "grant request %s %s" % (keys[k], k)) == "ok", 60.0)
			for k in WHO[:-2]:
				started[k].wait_for(HOSTS_RE, "%s holding a contact's host" % k, within=240.0)

			def introduces(name):
				"""The line at bob's that says who NAME is, by its id."""
				got = cli("alice", "message-introduce", "--to", "bob", "--peer", name)
				if "sent to bob" not in got:
					raise failed("alice could not introduce %s: %r" % (name, got))
				line = lambda: [l for l in cli("bob", "inbox", "--ids", "--from", "alice").splitlines()
				                if "introduces " + name in l]
				until("alice's line never reached bob", lambda: line(), 60.0)
				return re.search(r"\b[0-9a-f]{32}\b", line()[0]).group(0)

			def meets(ident, *more):
				return cli("bob", "contact-meet", "--to", "alice", "--id", ident, "--propose-name", "Bob B", *more)

			ident = introduces("carol")
			if requests("carol") or asked("bob"):
				raise failed("a: somebody was asked before bob said so")
			said_there = meets(ident)
			if "carol is asked to be a contact" not in said_there:
				raise failed("a: bob could not ask carol: %r" % said_there)
			for k in ("carol", "tablet"):
				took = until("a: %s has not bob's request" % k, lambda: requests(k).get(keys["bob"]) == "Bob%20B", 40.0)
				print("livecheck: a: at %s after %.1f s" % (k, took))
				said_there = cli(k, "peer-request-list")
				if "proposed-name=Bob B" not in said_there or "introduced by alice" not in said_there:
					raise failed("a: %s does not say who introduced him: %r" % (k, said_there))
			ends = time.monotonic() + 15.0
			while time.monotonic() < ends:
				if asked("bob") != [keys["carol"]] or keys["bob"] in contacts("carol").values():
					raise failed("a: carol has not answered, and bob has %r asked" % asked("bob"))
				time.sleep(0.5)

			does("carol", "grant request %s bob" % keys["bob"])
			took = until("b: bob is not told that carol said yes", lambda: not asked("bob"), 60.0)
			print("livecheck: b: bob is told after %.1f s" % took)
			if contacts("bob").get("carol") != keys["carol"] or contacts("carol").get("bob") != keys["bob"]:
				raise failed("b: the two are not each other's contacts: %r %r" % (contacts("bob"), contacts("carol")))
			does("bob", "add message carol out %s hello%%20there" % ("6d" * 16))
			until("b: bob's line never reached carol", lambda: "hello%20there" in said("carol", "list message bob"), 60.0)
			does("carol", "add message bob out %s and%%20you" % ("6e" * 16))
			until("b: carol's line never reached bob", lambda: "and%20you" in said("bob", "list message carol"), 60.0)
			until("b: the tablet asks carol still", lambda: keys["bob"] not in requests("tablet"), 60.0)
			print("livecheck: b: contacts, a line each way, and the tablet asks no more")

			got = meets(ident, "--name", "zed")
			if "contact already" not in got:
				raise failed("c: a contact was asked again: %r" % got)
			does("alice", "add message bob out %s plain" % ("6f" * 16))
			until("c: a plain line never came", lambda: "plain" in said("bob", "list message alice"), 60.0)
			got = meets("6f" * 16)
			if "introduces anybody" not in got:
				raise failed("c: a plain line was asked by: %r" % got)
			if len(contacts("bob")) != 2:
				raise failed("c: somebody refused was added: %r" % contacts("bob"))

			started["dan"].stop()
			ident = introduces("dan")
			said_there = meets(ident)
			if "dan is asked to be a contact" not in said_there:
				raise failed("d: bob could not ask dan: %r" % said_there)
			time.sleep(12.0)
			up("dan")
			took = until("d: dan has not bob's request", lambda: requests("dan").get(keys["bob"]) == "Bob%20B", 90.0)
			print("livecheck: d: at dan %.1f s after he is there again" % took)
			does("dan", "remove request " + keys["bob"])
			for again in range(2):
				ends = time.monotonic() + 25.0
				while time.monotonic() < ends:
					if requests("dan"):
						raise failed("e: dan refused, and is asked again")
					time.sleep(0.5)
				if not again and "asked to be a contact" not in meets(ident, "--name", "daniel"):
					raise failed("e: bob could not ask a second time")
			if asked("bob") != [keys["dan"]]:
				raise failed("e: bob reads dan's silence as a yes")

			if "erin is asked to be a contact" not in meets(introduces("erin")):
				raise failed("f: bob could not ask erin")
			until("f: erin has not bob's request", lambda: requests("erin").get(keys["bob"]) == "Bob%20B", 60.0)
			started["bob"].stop()
			port["bob"] = str(base + len(WHO))
			up("bob")
			does("bob", "set setting host net/address 127.0.0.1 " + port["bob"])
			until("f: alice is not told where he is now", lambda: "is reached elsewhere now: carried anew" in started["alice"].log(), 60.0)
			time.sleep(3.0)
			does("erin", "grant request %s bob" % keys["bob"])
			took = until("f: bob is not told that erin said yes", lambda: keys["erin"] not in asked("bob"), 60.0)
			print("livecheck: f: at another address, bob is told after %.1f s" % took)

			ident = introduces("zoe")
			started["zoe"].stop()
			if "zoe is asked to be a contact" not in meets(ident):
				raise failed("g: bob could not ask zoe")
			does("pad", "add contact claimed " + keys["zoe"])
			does("pad", "add contact bob " + does("bob", "get card bob").split(" ", 1)[1])
			until("g: bob's host never had the request that is said to be zoe's",
			      lambda: "taken on its card's word" in started["bob"].log(), 30.0)
			ends = time.monotonic() + 10.0
			while time.monotonic() < ends:
				if keys["zoe"] not in asked("bob"):
					raise failed("g: somebody else said yes for zoe, and bob believes it")
				time.sleep(0.2)
			print("livecheck: g: nobody says yes for zoe")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for who, d in started.items():
				there = [l for l in d.log().splitlines() if "contact/meet" in l or "request" in l]
				print("livecheck: %s said of requests:\n  %s" % (who, "\n  ".join(there[-14:])), file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: one contact introduced to another: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
