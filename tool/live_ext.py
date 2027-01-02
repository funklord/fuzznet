#!/usr/bin/env python3
"""A daemon with an extension: `make livecheck`, sec 673.

`node/test/ext_daemon` is fuzznetd's node called with options and verbs of
its own (`node/daemon.h`), as fzpd will call it. One store, one daemon.

    a  its own option refused ends the start in its words; an option
       neither fuzznet nor it takes is refused with the usage, which lists
       its own options
    b  started with `--greeting=howdy --quiet`, it answers `get greeting`
       with `ok howdy`; `status` and `list contact` are fuzznet's, never the
       extension's, so a verb fuzznet answers stays fuzznet's; an
       extension's answer outside
       the reply vocabulary is answered `error`; a verb neither answers is
       `unsupported`
    b2 its own FIFO, named by `--poke`, read when the node's loop says it is
       readable, and its tick called by the loop (sec 831); and, where the
       kernel's transparent huge pages are "always", the daemon holds no
       huge page, having asked for none and run itself again (secs 842, 862)
    b3 a local request asked in-process from its tick is answered by
       fuzznet's handlers, and refused from inside another; a change of its
       own, published from its tick, reaches a `get events` subscriber
       (sec 843); asked by its
       FIFO to stop, the node returns 0 with its socket and `face` file
       removed (sec 835)
    b4 started beside a face on the same store, it follows; its FIFO is
       still read and its tick still runs, a request it asks in-process is
       answered by the face, and asked to stop it returns 0 with its own
       socket removed, the face serving on (sec 838); and it reads the value
       in force, a sealed one included, from its tick and from a procedure
       the face forwards to it (sec 882); and asking the face while the face
       calls it, neither waits the other out (sec 1837)
    b5 started on the face's own socket path, as two daemons told no
       `--socket` both are, it follows with no socket of its own, still
       ticks, and stops leaving the face's socket and the face serving
       (sec 841)
    c  two of them, A the root of an estate and B joined to it by verbs:
       `add stamp hello` at A writes a journal record of the extension's
       kind into A's stream, and B's extension applies it -- `get stamps`
       at B comes to say `ok 1 hello` -- so a kind fuzznet itself does not
       process is carried and handed over (sec 675). B was started with
       `--own-word=kept`, the extension's own option that fuzznet never
       sees, and still says it after the join's restart (sec 835)
    c2c what a follower's procedure says of itself holds at the face, sec 1899: one that says
       `none` refuses B until a rule here says otherwise, though the face has none of that name
    c4 the estate's rules hold for procedures, sec 1899: B's machine given nothing calls none of
       A's, fuzznet's own and a follower's among them; let only to look, it calls what asks no
       more, and a program's only where that judges a visitor, which is told who and how much;
       what it says is heard by a program that judges `said`, told the level, and given
       nothing is not heard (sec 1952); banned and given `use` back by a `still` rule, it
       may use and no more, the default counting for nobody (sec 1954); the rule gone, it
       calls as before
    c5 a host said to be its machine's own, sec 1900: where the estate denies, what its person is
       given is not given to it, whatever it says of itself, but what its machine is given is
    c6 B calls A's procedures in binary, sec 1901: 4000 bytes of every value up and back, 4096
       down, a follower's too, and one that is shut, unknown or asked too much said so; and
       asked wide (sec 2082), 65536 down in one call, 65537 refused there
    c7 what a follower declares is listed by the face and held to there, sec 1903, by a program
       of another name; and stays so when that program is not running
    c8 what B says in a session to A, whose face is fuzznetd alone, is heard by the program
       that follows it, which says it back, sec 1904
    c9 A and its follower started again, B's words are lost for some 15 s and then heard, in a
       session asked anew
    d  at A, the extension's declared setting is listed by `list schema`
       and `get schema`, and `set setting` refuses a value past its
       declaration and takes one inside it (sec 686); in phase a, an
       extension declaring a key of fuzznet's ends the start

Against a daemon that hands nothing to the extension, phase a's option is
refused as unknown and phase b's `get greeting` is `unsupported`; against
one that asks the extension first, phase b's `list contact` is the
extension's; against one that carries no record of an unknown kind, or
hands none to the extension, phase c's `get stamps` at B stays `ok 0`.

BOUNDED FROM INSIDE: one deadline; the daemon in its own process group,
stopped by SIGTERM then SIGKILL, and checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import errno
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

DEADLINE_S = 480.0

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_rejoin import ROUND_DONE_RE, command, daemon, free_slot  # noqa: E402

live_trim.DEADLINE = time.monotonic() + DEADLINE_S


class failed(Exception):
	pass


def ask(sock, line, within=20.0):
	until = time.monotonic() + within
	while True:
		try:
			c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			c.settimeout(10.0)
			c.connect(sock)
			c.sendall(line.encode() + b"\n")
			reply = b""
			while not reply.endswith(b"\n"):
				got = c.recv(4096)
				if not got:
					break
				reply += got
			c.close()
			return reply.decode(errors="replace").strip()
		except OSError:
			if time.monotonic() > until:
				raise failed("%s never answered %r" % (sock, line))
			time.sleep(0.2)


def binary_call(sock, host, name, args):
	"""A procedure of the host `host`, its key in hex, called in binary (sec 1901): the status and
	the answer's bytes, or its reason."""
	msg = bytes([16, 130]) + bytes.fromhex(host) + bytes([len(name)]) + name.encode() + args
	c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	c.settimeout(20.0)
	c.connect(sock)
	c.sendall(len(msg).to_bytes(2, "big") + msg)
	got, said = b"", b""
	while True:
		more = c.recv(65536)
		if not more:
			raise failed("a binary call was cut short after %d bytes" % len(said))
		got += more
		while len(got) >= 2 and len(got) >= 2 + int.from_bytes(got[:2], "big"):
			n = int.from_bytes(got[:2], "big")
			one, got = got[2:2 + n], got[2 + n:]
			if one[:2] == bytes([16, 129]):
				said += one[2:]
			else:
				c.close()
				return one[1], said if one[1] == 0 else one[3:]


def outside_asked(tag, sock, decider):
	"""A login asked of an outside authority, each way it can answer."""
	for who, pw, want in (("radius:corp/bob", "hunter", "ok admit radius:corp/bob outside "),
	                      ("radius:corp/bob", "nope", "ok refuse corp%20says%20no "),
	                      ("radius:corp/down", "x",
	                       "ok refuse the%20outside%20authority%20did%20not%20answer "),
	                      ("radius:corp/eve", "x",
	                       "ok refuse no%20login%20for%20that%20principal "),
	                      ("login:gone", "x", "ok refuse no%20login%20for%20that%20principal ")):
		got = ask(sock, "ask login network password %s %s" % (who, pw))
		# BUSY SAYS WHEN TO ASK AGAIN, as it may on a loaded machine: a login is slow on purpose.
		for _ in range(10):
			if not got.startswith("ok busy "):
				break
			time.sleep(min(5, int(got.split()[2])))
			got = ask(sock, "ask login network password %s %s" % (who, pw))
		if not got.startswith(want) or (decider and decider not in got):
			raise failed("%s: %s with %s was answered %r" % (tag, who, pw, got))
		if who.endswith("bob") and pw == "hunter" and not got.endswith(" vlan=30%20zone=corp"):
			raise failed("%s: the outside attributes were not carried: %r" % (tag, got))


def c_marks(daemon_path, plain, scratch, sock_dir):
	"""Phase c: a mark written at A, applied by B's extension."""

	class run:
		pass

	run.fuzznetd = daemon_path
	run.started = []
	run.scratch = scratch
	base = free_slot(32700, 2, 16, 2)
	port = {"a": str(base), "b": str(base + 1)}
	dirs = {k: os.path.join(scratch, "c-" + k) for k in port}
	socks = {k: os.path.join(sock_dir, "c" + k) for k in port}
	started = {}
	os.environ["FZN_EXT_VISITORS"] = "1" # `whovisits` judges a visitor, and nothing else does
	try:
		for who in port:
			os.mkdir(dirs[who])
		command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
		for who in ("a", "b"):
			os.environ["FZN_MACHINE_ID"] = "ext-" + who
			started[who] = daemon(run, "c" + who, dirs[who], socks[who],
			                      extra=["--udp-port=" + port[who]]
			                      + (["--own-word=kept"] if who == "b" else []))
		started["a"].wait_for(ROUND_DONE_RE, "A's first round", within=60.0)
		got = ask(socks["b"], "get prekey").split()
		if len(got) != 2 or got[0] != "ok":
			raise failed("c: get prekey answered %r" % got)
		card = ask(socks["a"], "add peer %s delegable" % got[1]).split()
		if len(card) != 2 or card[0] != "ok":
			raise failed("c: add peer ... delegable answered %r" % card)
		card_path = os.path.join(scratch, "c-card")
		with open(card_path, "w") as f:
			f.write(card[1] + "\n")
		joined = ask(socks["b"], "add join %s 127.0.0.1 %s" % (card_path, port["a"])).split()
		if len(joined) != 2 or joined[0] != "ok":
			raise failed("c: add join answered %r" % joined)
		until = time.monotonic() + 30.0
		while True:
			try:
				if ask(socks["b"], "status", within=2.0).startswith("ok "):
					break
			except failed:
				pass
			if time.monotonic() > until:
				raise failed("c: B's socket did not come back after the join")
			time.sleep(0.3)
		got = ask(socks["b"], "get own")
		if got != "ok kept":
			raise failed("c: B's own option was lost over the join's restart: %r" % got)
		if ask(socks["b"], "get stamps") != "ok 0":
			raise failed("c: B held a mark before A wrote one")
		# A CALL ACROSS THE ESTATE, sec 853: B calls A's procedure by A's
		# host key, and A answers it as a remote caller's.
		a_host = ask(socks["a"], "get prekey").split()[1][4:68]
		until = time.monotonic() + 60.0
		while True:
			got = ask(socks["b"], "rrpc echo at %s hi there" % a_host)
			if got == "ok remote%20hi%20there":
				break
			if time.monotonic() > until:
				raise failed("c: B's call of A's echo answered %r" % got)
			time.sleep(1.0)
		print("livecheck: c: B called A's procedure by name, and A answered it as a remote "
		      "caller's")
		# c1: WHO ASKED, CLAIMED (sec 1824): A's procedure is told the local user
		# B's node read from its socket -- this script's own.
		me = __import__("pwd").getpwuid(os.getuid()).pw_name
		got = ask(socks["b"], "rrpc whoasked at %s" % a_host)
		if got != "ok claimed%%20%s" % me:
			raise failed("c1: A's procedure was told %r, not B's caller %r" % (got, me))
		print("livecheck: c1: A's procedure was told who asked on B: %s" % me)
		# c2: A FOLLOWER'S PROCEDURE CALLED FROM ANOTHER HOST, sec 853 step 3:
		# A's face has no `fecho`, its follower offers it, and B's call is
		# forwarded there with B as the caller.
		os.environ["FZN_MACHINE_ID"] = "ext-a"
		follower = daemon(run, "cf", dirs["a"], os.path.join(sock_dir, "cf"),
		                  extra=["--echo-as=fecho", "--shut-as=fshut", "--visits-as=fvisits", "--whose-as=fwhose"])
		started["af"] = follower
		until = time.monotonic() + 20.0
		while "procedure(s) to the face" not in follower.stderr():
			if time.monotonic() > until or follower.proc.poll() is not None:
				raise failed("c2: A's follower offered nothing: %r" % follower.stderr()[-300:])
			time.sleep(0.2)
		got = ask(socks["b"], "rrpc fecho at %s from b" % a_host)
		if got != "ok remote%20from%20b":
			raise failed("c2: B's call of A's follower's fecho answered %r" % got)
		print("livecheck: c2: B called a procedure A's follower offered, and A's face "
		      "forwarded it as a remote caller's")
		if not ask(socks["b"], "rrpc fshut at %s x" % a_host).startswith("denied"):
			raise failed("c2c: a follower's procedure saying none was open to a member: %r"
			             % ask(socks["b"], "rrpc fshut at %s x" % a_host))
		if ask(socks["a"], "set setting host remote/permit/fshut member") != "ok":
			raise failed("c2c: the rule was refused")
		got = ask(socks["b"], "rrpc fshut at %s x" % a_host)
		if got != "ok remote%20x":
			raise failed("c2c: a rule opened it and B was answered %r" % got)
		print("livecheck: c2c: a follower's procedure saying none refused a member, until a rule said")

		# c4: THE ESTATE'S RULES, sec 1899, each machine saying for itself: under the start of
		# everything allowed a rule that gives changes nothing for the estate's own (sec 1935).
		if ask(socks["a"], "set rule default none") != "ok none":
			raise failed("c4: the estate would not say each machine says")
		b_key = ask(socks["b"], "get identity").split()[1]
		rules = []

		def rule(line):
			"""This rule and no other, or none."""
			had = rules[:]
			del rules[:]
			for at in ["add rule " + line] * bool(line) + ["remove rule " + i for i in had]:
				got = ask(socks["a"], at)
				if not got.startswith("ok "):
					raise failed("c4: %r was answered %r" % (at, got))
				if at.startswith("add"):
					rules.append(got.split()[1])

		def becomes(call, want, what):
			until = time.monotonic() + 15.0
			while True:
				got = ask(socks["b"], "rrpc %s" % call.replace("@", "at " + a_host))
				if got.startswith(want):
					return
				if time.monotonic() > until:
					raise failed("c4: %s: %s answered %r" % (what, call, got))
				time.sleep(0.5)

		# EVERY MACHINE, and B has not said yet that it is on one.
		rule("nothing everything all machine:all")
		becomes("echo @ x", "denied", "every machine given nothing")
		rule("")
		becomes("echo @ x", "ok remote%20x", "that rule gone")

		# A MACHINE IS NAMED at the first look after a minute, and carried by a round.
		until = time.monotonic() + 150.0
		while True:
			b_machine = ask(socks["a"], "get setting host=%s host/machine" % b_key).split()[-1]
			if len(b_machine) == 16:
				break
			if time.monotonic() > until:
				raise failed("c4: A never knew B's machine: %r" % b_machine)
			time.sleep(1.0)

		becomes("jobs @", "ok", "with no rule")
		rule("nothing everything all machine:" + b_machine)
		for call in ("echo @ x", "fecho @ x", "events @ 0", "jobs @", "fvisits @"):
			becomes(call, "denied", "given nothing")
		# IT CALLS ITSELF ANOTHER MACHINE, and is held to the one the rule was made for.
		got = ask(socks["b"], "set setting host host/machine 0123456789abcdef")
		time.sleep(5.0)
		held = ask(socks["a"], "get setting host=%s host/machine" % b_key).split()[-1]
		if held != b_machine:
			raise failed("c4: B said %r and is on another machine at A: %r" % (got, held))
		becomes("echo @ x", "denied", "given nothing, and calling itself another machine")
		rule("look everything all machine:" + b_machine)
		becomes("jobs @", "ok", "let to look")
		for name in ("whovisits", "fvisits"):
			# A MEMBER, sec 1912, and let to look, in-process and as a follower is told.
			becomes(name + " @", "ok machine:%s|||010|member%%201" % b_machine, "let to look")
		for call in ("echo @ x", "fecho @ x", "line @ list hostup", "object @ on lamp"):
			becomes(call, "denied", "let to look, and what would judge it does not")
		# WHAT B SAYS, let to look, sec 1952: heard by A's program, which welcomes `said`
		# and is told the level; given nothing, not heard.
		def heard(word, want, what):
			"""B says `word` for 30 s, or until A has heard it, let to look (level 1)."""
			until = time.monotonic() + 30.0
			while time.monotonic() < until:
				ask(socks["b"], "add said %s noecho:%s" % (a_host, word))
				time.sleep(0.5)
				got = ask(socks["a"], "get heard"), ask(socks["a"], "get heard-level")
				if got[0].endswith(" noecho:" + word):
					if want and got[1] == "ok 1":
						return
					raise failed("c4: %s: A heard %r" % (what, got))
			if want:
				raise failed("c4: %s: A never heard it: %r" % (what, got))
		heard("c4-look", True, "let to look, said")
		rule("nothing everything all machine:" + b_machine)
		becomes("echo @ x", "denied", "given nothing again")
		heard("c4-nothing", False, "given nothing, said")
		rule("look everything all machine:" + b_machine)
		becomes("jobs @", "ok", "let to look again")
		# A BAN AND ITS EXCEPTION, sec 1954 (vscp): `still use` gives use back, and B's person,
		# whom no rule names, lifts nothing by the estate's default.
		rule("nothing everything all machine:" + b_machine)
		got = ask(socks["a"], "add rule still use everything all machine:" + b_machine)
		if not got.startswith("ok "):
			raise failed("c4: the exception was answered %r" % got)
		rules.append(got.split()[1])
		becomes("jobs @", "ok", "banned, and given use back")
		becomes("echo @ x", "denied", "banned, given use back, and the default lifting nothing")
		# UNDER EVERYTHING ALLOWED too, where the person took the default and so managed.
		if ask(socks["a"], "set rule default allow") != "ok allow":
			raise failed("c4: the estate would not allow everything")
		time.sleep(2.0)
		becomes("echo @ x", "denied", "banned, given use back, everything allowed")
		becomes("jobs @", "ok", "banned, given use back, everything allowed")
		if ask(socks["a"], "set rule default none") != "ok none":
			raise failed("c4: the estate would not say each machine says, again")
		rule("manage everything all machine:" + b_machine)
		becomes("echo @ x", "ok remote%20x", "let to manage")
		rule("")
		becomes("fecho @ x", "ok remote%20x", "the rule gone")
		print("livecheck: c4: the estate's rules held for a program's procedures, a follower's and fuzznet's own")

		# c5: ITS MACHINE'S OWN, sec 1900: the estate denies, and its person manages everything.
		person = ask(socks["a"], "get identity").split()[2]
		rule("manage everything all fuzznet:" + person)
		if not ask(socks["a"], "set rule default deny").startswith("ok"):
			raise failed("c5: the estate would not deny: %r" % ask(socks["a"], "set rule default deny"))
		becomes("echo @ x", "ok remote%20x", "a device of the person's, where the estate denies")
		for name in ("whose", "fwhose"):
			becomes(name + " @", "ok own0", "asked whose B is")
		if ask(socks["a"], "set setting host=%s host/machine-own on" % b_key) != "ok":
			raise failed("c5: A would not say B is its machine's own")
		becomes("echo @ x", "denied", "its machine's own, and no rule for that machine")
		until = time.monotonic() + 60.0
		while not ask(socks["b"], "get setting here host/machine-own").endswith(" on"):
			if time.monotonic() > until:
				raise failed("c5: B never heard what is said of it")
			time.sleep(0.5)
		ask(socks["b"], "remove setting host host/machine-own")
		ask(socks["b"], "set setting host host/machine-own off")
		time.sleep(5.0)
		becomes("echo @ x", "denied", "its machine's own, and saying it is not")
		got = ask(socks["a"], "add rule manage everything all machine:" + b_machine).split()
		for name in ("whose", "fwhose"):
			becomes(name + " @", "ok own1", "its machine's own, that machine let to manage, and a program asking whose it is")
		if got[0] != "ok" or not ask(socks["a"], "remove rule " + got[1]).startswith("ok"):
			raise failed("c5: the machine's rule was not made, or not ended: %r" % got)
		if ask(socks["a"], "remove setting host=%s host/machine-own" % b_key) != "ok":
			raise failed("c5: A would not take it back")
		becomes("echo @ x", "ok remote%20x", "the person's device again")
		if not ask(socks["a"], "set rule default none").startswith("ok"):
			raise failed("c5: the estate would not stop denying")
		rule("")
		# c6: IN BINARY, both ways, what one line and one escaped answer could not hold.
		every = bytes(i * 7 % 256 for i in range(4000))
		for name in ("echo", "fecho"):
			got = binary_call(socks["b"], a_host, name, every)
			if got != (0, b"remote " + every):
				raise failed("c6: %s answered %d and %d bytes: %r" % (name, got[0], len(got[1]), got[1][:80]))
		for n in (4096, 65536):
			got = binary_call(socks["b"], a_host, "fill", b"%d" % n)
			if got != (0, b"a" * n):
				raise failed("c6: fill %d answered %d and %d bytes" % (n, got[0], len(got[1])))
		for name, args, code, word in (("shut", b"x", 1, b"no such procedure"), ("nosuch", b"", 4, b"no such procedure there"),
		                               ("echo", bytes(4097), 2, b"4096"), ("fill", b"65537", 3, b"failed there")):
			got = binary_call(socks["b"], a_host, name, args)
			if got[0] != code or word not in got[1]:
				raise failed("c6: %s of %d bytes answered %r" % (name, len(args), got))
		# c7: A FACE THAT DECLARES NOTHING, fuzznetd itself, on a store of its own, and this
		# program following it.
		only = os.path.join(scratch, "c-only")
		os.mkdir(only)

		class other:
			fuzznetd, scratch, started = plain, run.scratch, run.started

		faced = daemon(other, "c7face", only, os.path.join(sock_dir, "c7"), extra=["--udp-port=0"])
		started["c7face"] = faced
		at = os.path.join(sock_dir, "c7")
		if ask(at, "get schema ext/greeting").startswith("ok"):
			raise failed("c7: the plain node declares the extension's setting by itself")
		started["c7f"] = daemon(run, "c7f", only, os.path.join(sock_dir, "c7f"))
		until = time.monotonic() + 30.0
		while not ask(at, "get schema ext/greeting").startswith("ok ext/greeting,text,host,1,16,hello,"):
			if time.monotonic() > until:
				raise failed("c7: the face never listed what its follower declares: %r" % ask(at, "get schema ext/greeting"))
			time.sleep(0.5)
		started.pop("c7f").stop()
		time.sleep(6.0)
		for line, want in (("get schema ext/greeting", "ok ext/greeting,"), ("set setting host ext/greeting " + "x" * 17, "malformed ext/greeting"),
		                   ("set setting host ext/greeting hi", "ok")):
			got = ask(at, line)
			if not got.startswith(want):
				raise failed("c7: %s was answered %r" % (line, got))
		started.pop("c7face").stop()
		print("livecheck: c7: the face lists and holds to what another program of the node declares, running or not")
		print("livecheck: c6: 4000 bytes up and back and 65536 down, between two hosts in binary")
		print("livecheck: c5: a host that is its machine's own was let nothing for being its person's, and could not say otherwise")
		follower.stop()
		del started["af"]
		# c2a: AN OUTSIDE VERDICT CARRIED, sec 1737 stage 3: B decides by A,
		# which asks its own outside authority; and B may not ask that one.
		if ask(socks["b"], "set setting host auth/decide " + a_host) != "ok":
			raise failed("c2a: B took no auth/decide")
		outside_asked("c2a", socks["b"], a_host)
		got = ask(socks["b"], "rrpc outsidelogin at %s network password radius:corp/bob hunter"
		          % a_host)
		if not got.startswith("denied"):
			raise failed("c2a: B asked A's outside authority past A: %r" % got)
		print("livecheck: c2a: A's outside authority answered a login at B, through A alone")
		got = ask(socks["a"], "add stamp hello")
		if got != "ok":
			raise failed("c: add stamp at A answered %r" % got)
		until = time.monotonic() + 120.0
		while ask(socks["b"], "get stamps") != "ok 1 hello":
			if time.monotonic() > until:
				raise failed("c: B's extension never applied A's mark: %r"
				             % ask(socks["b"], "get stamps"))
			time.sleep(1.0)
		print("livecheck: c: a record of the extension's kind written at A was carried to B "
		      "and applied by B's extension")
		# c3: A'S EVENTS FROM B, sec 866: B asks what A published since 0,
		# and is told A's `add stamp` among them, with a cursor to ask on.
		# c2b: a procedure shut by its own word, sec 921: no member, until a rule.
		got = ask(socks["b"], "rrpc shut at %s x" % a_host)
		if got.startswith("ok"):
			raise failed("c2b: a procedure saying none was answered: %r" % got)
		got = ask(socks["a"], "set setting host remote/permit/shut member")
		if not got.startswith("ok"):
			raise failed("c2b: the rule answered %r" % got)
		got = ask(socks["b"], "rrpc shut at %s x" % a_host)
		if not got.startswith("ok"):
			raise failed("c2b: a rule opened it and B was refused: %r" % got)
		print("livecheck: c2b: a procedure saying none refused a member, until a rule said")

		got = ask(socks["b"], "rrpc events at %s 0" % a_host)
		words = got.split()
		if len(words) < 2 or words[0] != "ok" or "%20stamp%20" not in words[1]:
			raise failed("c3: B's call events at A answered %r" % got[:200])
		print("livecheck: c3: B read A's events since its cursor, A's mark among them")

		# d: ITS SETTING DECLARED, sec 686: listed after fuzznet's, and a
		# value its declaration refuses refused.
		got = ask(socks["a"], "get schema ext/greeting")
		if not got.startswith("ok ext/greeting,text,host,1,16,hello,"):
			raise failed("d: get schema ext/greeting answered %r" % got)
		got = ask(socks["a"], "list schema ext/")
		if not got.startswith("ok 1 0 ext/greeting,"):
			raise failed("d: list schema ext/ answered %r" % got)
		got = ask(socks["a"], "set setting host ext/greeting " + "x" * 17)
		if got != "malformed ext/greeting: text of the wrong length":
			raise failed("d: a greeting past 16 bytes was answered %r" % got)
		if ask(socks["a"], "set setting host ext/greeting hi") != "ok" \
		   or ask(socks["a"], "get setting host ext/greeting") != "ok root hi":
			raise failed("d: a greeting its declaration takes was not set")
		print("livecheck: d: the extension's setting was listed after fuzznet's, a value "
		      "past its declaration refused, and one inside it set")
		# d2: A GROUP OF HOSTS, sec 868: A, the root, sets zone1's value and
		# puts B in zone1; B, carried both, finds the value in force on it
		# is zone1's, while A, in no group, has the estate's.
		b_host = ask(socks["b"], "get prekey").split()[1][4:68]
		for line in ("set setting estate wifi/ssid home",
		             "set setting group=zone1 wifi/ssid upstairs",
		             "set setting host=%s group/member zone1" % b_host):
			if ask(socks["a"], line) != "ok":
				raise failed("d2: A's %s was refused" % line)
		if ask(socks["a"], "get setting here wifi/ssid") != "ok estate root home":
			raise failed("d2: A, in no group, did not have the estate's value")
		until = time.monotonic() + 150.0
		while True:
			got = ask(socks["b"], "get setting here wifi/ssid")
			if got == "ok group=zone1 root upstairs":
				break
			if time.monotonic() > until:
				raise failed("d2: B's value in force stayed %r" % got)
			time.sleep(1.0)
		print("livecheck: d2: a group's value, set at A, stood on B, which A put in the group, "
		      "and not on A")
		# d3: COMMAND PROPAGATION, sec 872: from B, a call at the estate runs
		# on B and on A; at zone1, on B alone, the one host in it.
		got = ask(socks["b"], "rrpc echo at estate fan").split()
		want = {b_host[:16] + ":ok", a_host[:16] + ":ok"}
		if got[:3] != ["ok", "2", "2"] or set(got[3:]) != want:
			raise failed("d3: call echo at estate answered %r" % got)
		got = ask(socks["b"], "rrpc echo at group=zone1 fan").split()
		if got != ["ok", "1", "1", b_host[:16] + ":ok"]:
			raise failed("d3: call echo at group=zone1 answered %r" % got)
		got = ask(socks["b"], "rrpc nosuch at estate").split()
		if got[:3] != ["ok", "2", "2"] or not all(r.endswith(":unknown") for r in got[3:]):
			raise failed("d3: an unknown procedure at the estate answered %r" % got)
		print("livecheck: d3: a call at the estate ran on both hosts, at a group on its one "
		      "member, and an unknown one was said unknown by each")
		# d4: A STAGED CHANGE, sec 873: A stages three changes. Unconfirmed,
		# the first is reverted by each host on its own -- A never sends the
		# revert, so B's is B's; confirmed, the second stands everywhere; the
		# third, written over before its deadline, is not undone.
		def setting(who, key):
			return ask(socks[who], "get setting estate " + key)

		for line in ("set setting estate stage/a before", "set setting estate stage/c before"):
			if ask(socks["a"], line) != "ok":
				raise failed("d4: A's %s was refused" % line)
		tokens = {}
		for key, value in (("stage/a", "after"), ("stage/b", "kept"), ("stage/c", "staged")):
			got = ask(socks["a"], "set staged 20 estate %s %s" % (key, value)).split()
			if len(got) != 2 or got[0] != "ok" or len(got[1]) != 32:
				raise failed("d4: set staged %s answered %r" % (key, got))
			tokens[key] = got[1]
		if ask(socks["a"], "add confirm " + tokens["stage/b"]) != "ok" \
		   or ask(socks["a"], "set setting estate stage/c later") != "ok":
			raise failed("d4: A's confirm or later write was refused")
		if ask(socks["a"], "add confirm " + tokens["stage/b"]) != "ok":
			raise failed("d4: a confirm said again was refused")
		got = ask(socks["a"], "add confirm " + "00" * 16)
		if not got.startswith("error no staged change waits by that token"):
			raise failed("d4: a confirm of no stage answered %r" % got)
		# ANOTHER HOST'S CONFIRM, sec 2189: it was `ok`, and the change was put back.
		until = time.monotonic() + 15.0
		while tokens["stage/a"] not in ask(socks["b"], "list staged"):
			if time.monotonic() > until:
				raise failed("d4: B never held A's stage")
			time.sleep(0.2)
		got = ask(socks["b"], "add confirm " + tokens["stage/a"])
		if not got.startswith("error that change was made on another device"):
			raise failed("d4: B's confirm of A's change answered %r" % got)
		listed = ask(socks["a"], "list staged").split()
		if listed[:2] != ["ok", "2"] or tokens["stage/b"] in " ".join(listed):
			raise failed("d4: A's list staged was %r" % listed)
		until = time.monotonic() + 200.0
		want = {"stage/a": "ok root before", "stage/b": "ok root kept", "stage/c": "ok root later"}
		while True:
			seen = {(w, k): setting(w, k) for w in ("a", "b") for k in want}
			if all(seen[(w, k)] == want[k] for (w, k) in seen):
				break
			if time.monotonic() > until:
				raise failed("d4: after the deadline the settings stood %r" % seen)
			time.sleep(2.0)
		# EACH HOST SWEEPS ITS STAGES ONCE A SECOND, and A's revert can reach B just
		# before B's sweep, so the settings stand before the last stage goes.
		until = time.monotonic() + 5.0
		while True:
			held = {w: ask(socks[w], "list staged") for w in ("a", "b")}
			if all(v == "ok 0" for v in held.values()):
				break
			if time.monotonic() > until:
				raise failed("d4: a stage was still held after its deadline: %r" % held)
			print("livecheck: d4: a stage waiting for its sweep: %r" % held)
			time.sleep(0.5)
		# TOO LATE, sec 2189: said to be, where it was answered `ok` with the change put back.
		for key, words in (("stage/a", "is put back"), ("stage/c", "changed since")):
			got = ask(socks["a"], "add confirm " + tokens[key])
			if not got.startswith("error ") or words not in got:
				raise failed("d4: a confirm of %s after its deadline answered %r" % (key, got))
		if not ask(socks["b"], "add confirm " + tokens["stage/a"]).startswith("error that change was not confirmed"):
			raise failed("d4: B said A's change stands, after both put it back")
		print("livecheck: d4: an unconfirmed staged change was reverted by A and by B each, a "
		      "confirmed one stood, and one written over was not undone")
		# d5: A VALUE SEALED TO A GROUP, sec 874: A seals zone1's passphrase;
		# B, zone1's one member, reads it opened; A, outside the group, holds
		# only the box in B's cell; and a box B cannot open is refused, never
		# read as the value.
		until = time.monotonic() + 120.0
		while True:
			got = ask(socks["a"], "set sealed group=zone1 wifi/psk s3cret%20pass")
			if got == "ok 1 0":
				break
			if time.monotonic() > until:
				raise failed("d5: A's set sealed answered %r" % got)
			time.sleep(2.0)
		raw = ask(socks["a"], "get setting host=%s wifi/psk" % b_host)
		if not raw.startswith("ok root box:") or "s3cret" in raw:
			raise failed("d5: B's cell as A holds it was %r" % raw)
		if ask(socks["a"], "get setting here wifi/psk") != "ok absent":
			raise failed("d5: A, outside the group, had a value of its own")
		until = time.monotonic() + 150.0
		while True:
			got = ask(socks["b"], "get setting here wifi/psk")
			if got == "ok host root s3cret%20pass":
				break
			if time.monotonic() > until:
				raise failed("d5: B's value in force stayed %r" % got)
			time.sleep(1.0)
		if ask(socks["a"], "set setting host=%s wifi/bad box:%s" % (b_host, "00" * 60)) != "ok":
			raise failed("d5: A could not write a bogus box")
		until = time.monotonic() + 150.0
		while True:
			got = ask(socks["b"], "get setting here wifi/bad")
			if got.startswith("error ") and "sealed" in got:
				break
			if time.monotonic() > until:
				raise failed("d5: a box B cannot open was answered %r" % got)
			time.sleep(1.0)
		print("livecheck: d5: a value sealed to zone1 was read opened by its member, held only "
		      "as a box outside it, and a box the member cannot open was refused")
		# d6: A LATER MEMBER, sec 875: A, outside zone1 when the passphrase was
		# sealed, joins it; within a minute the sealer's copy is sealed again
		# to it, and A's value in force is the passphrase.
		if ask(socks["a"], "set setting host group/member zone1") != "ok":
			raise failed("d6: A could not join zone1")
		until = time.monotonic() + 150.0
		while True:
			got = ask(socks["a"], "get setting here wifi/psk")
			if got == "ok host root s3cret%20pass":
				break
			if time.monotonic() > until:
				raise failed("d6: A, joined to zone1, read %r" % got)
			time.sleep(2.0)
		print("livecheck: d6: a host that joined zone1 after the value was sealed was sealed "
		      "it too, by the sealer's copy")
		# d7: THE VALUE IN FORCE READ IN-PROCESS, sec 877, from inside a
		# procedure, where a local request is refused: B's sealed passphrase
		# opened, a box it cannot open said so, and a key nobody set absent.
		for line, want in (("rrpc setting wifi/psk", "ok in%20s3cret%20pass"),
		                   ("rrpc setting wifi/bad", "ok sealed"),
		                   ("rrpc setting wifi/none", "ok absent")):
			got = ask(socks["b"], line)
			if got != want:
				raise failed("d7: B's %s answered %r" % (line, got))
		print("livecheck: d7: a procedure read the value in force in-process, a sealed one "
		      "opened and one it cannot open said so")
		# c8: A'S FACE IS FUZZNETD ALONE, and this program follows it.
		def faced_plain():
			for k in ("af", "a"):
				if k in started:
					started.pop(k).stop()
			os.environ["FZN_MACHINE_ID"] = "ext-a"
			started["a"] = daemon(other, "c8face", dirs["a"], socks["a"], extra=["--udp-port=" + port["a"]])
			# THE SAME PORT, as this one carries more and takes the face within seconds (sec 1886):
			# without it the node then served none.
			started["af"] = daemon(run, "c8f", dirs["a"], os.path.join(sock_dir, "cf8"), extra=["--udp-port=" + port["a"]])

		def said_back(word, within):
			"""B says `word` over and over until it is said back."""
			began = time.monotonic()
			while True:
				ask(socks["b"], "add said %s %s" % (a_host, word))
				time.sleep(0.5)
				if ask(socks["b"], "get heard").endswith(" %s %s" % (a_host, word)):
					return time.monotonic() - began
				if time.monotonic() - began > within:
					raise failed("c8: %s was never said back: %r; %s" % (
					             word, ask(socks["b"], "get heard"), "; ".join(
					                     "%s said:\n%s" % (who, "\n".join(x[-220:] for x in started[who].log().splitlines()
					                                                       if "session" in x or "said" in x)[-1800:])
					                     for who in ("b", "a", "af"))))

		faced_plain()
		took = said_back("by-the-face", 90.0)
		print("livecheck: c8: what B said was heard by the program that follows A's face, and said back after %.1f s" % took)
		faced_plain()
		took = said_back("after-a-restart", 60.0)
		if "asked anew" not in started["b"].log():
			raise failed("c9: A was started again, and B found out some other way")
		print("livecheck: c9: A started again, B was heard once more after %.1f s" % took)
	finally:
		del os.environ["FZN_EXT_VISITORS"]
		os.environ.pop("FZN_MACHINE_ID", None)
		for d in started.values():
			d.stop()


def main(argv):
	if len(argv) != 3:
		print("usage: live_ext.py PATH_TO_EXT_DAEMON PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	daemon = os.path.abspath(argv[1])
	deadline = time.monotonic() + DEADLINE_S
	proc = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fze.", dir="/tmp") as sock_dir:
		store = os.path.join(scratch, "store")
		os.mkdir(store)
		sock = os.path.join(sock_dir, "s")
		# A LOG DIRECTORY OF ITS OWN: told none, the daemon logs into the
		# user's own `~/.local/state/fuzznet/log`.
		base = [daemon, "--socket=" + sock, "--fuzznet-dir=" + store,
		        "--log-dir=" + os.path.join(scratch, "log"),
		        "--fuzznet-service=1", "--fuzznet-product=1"]
		try:
			# a: its own option refused, and one nobody takes.
			r = subprocess.run(base + ["--greeting=no"], capture_output=True, timeout=30)
			said = r.stderr.decode(errors="replace")
			if r.returncode == 0 or "will not say no" not in said:
				raise failed("a: --greeting=no was not refused in the extension's words: "
				             "%r" % said[-300:])
			r = subprocess.run(base + ["--nonsense"], capture_output=True, timeout=30)
			said = r.stderr.decode(errors="replace")
			if r.returncode == 0 or "--greeting=VALUE" not in said:
				raise failed("a: --nonsense was not refused with a usage naming the "
				             "extension's options: %r" % said[-300:])
			# A KEY FUZZNET DECLARES, claimed by the extension, sec 686.
			env = dict(os.environ)
			env["FZN_EXT_CLASH"] = "1"
			r = subprocess.run(base, capture_output=True, timeout=30, env=env)
			said = r.stderr.decode(errors="replace")
			if r.returncode != 2 or "setting location/enabled is fuzznet's" not in said:
				raise failed("a: an extension claiming location/enabled started, or said "
				             "%r" % said[-300:])
			print("livecheck: a: the extension refused its own option in its words, an "
			      "unknown one was refused with a usage naming its options, and a "
			      "setting of fuzznet's it claimed ended the start")

			# b: its verbs, beside fuzznet's.
			log = open(os.path.join(scratch, "daemon.err"), "w")
			fifo = os.path.join(scratch, "poke")
			os.mkfifo(fifo)
			proc = subprocess.Popen(base + ["--greeting=howdy", "--quiet", "--poke=" + fifo],
			                        stdout=log, stderr=subprocess.STDOUT,
			                        start_new_session=True, preexec_fn=live_trim.goes_with_us)
			got = ask(sock, "get greeting")
			if got != "ok howdy":
				raise failed("b: get greeting answered %r" % got)
			got = ask(sock, "status")
			if not got.startswith("ok ") or "extension" in got:
				raise failed("b: status was not fuzznet's: %r" % got)
			got = ask(sock, "list contact")
			if not got.startswith("ok") or "extension" in got:
				raise failed("b: list contact was not fuzznet's: %r" % got)
			got = ask(sock, "get garbled")
			if got != "error the extension's answer is not a reply":
				raise failed("b: an answer outside the vocabulary was passed on as %r" % got)
			got = ask(sock, "get nothing")
			if not got.startswith("unsupported"):
				raise failed("b: a verb nobody answers was answered %r" % got)
			# b1: AN OUTSIDE AUTHORITY, sec 1737 stage 3: the extension's.
			outside_asked("b1", sock, None)
			got = ask(sock, "rrpc outsidelogin network password radius:corp/bob hunter")
			if not got.startswith("ok admit"):
				raise failed("b1: this node's own user could not ask it by name: %r" % got)
			print("livecheck: b1: a principal kept nowhere asked of the extension's outside "
			      "authority, a login of this estate's own kind never")
			# A LOCAL PERMISSION, sec 852: well-formed grants taken, and a
			# malformed one refused when written, as its reader would.
			if ask(sock, "set setting host local/permit/status group:root=r user:#0=rw") != "ok":
				raise failed("b: a well-formed local permit was refused")
			got = ask(sock, "set setting host local/permit/status group:root=w")
			if not got.startswith("malformed"):
				raise failed("b: a malformed local permit was answered %r" % got)
			# A PROCEDURE CALLED BY NAME, sec 853: here, its answer escaped.
			# THE BOUND STATED, sec 863: an answer whose escaped form is
			# FZN_DAEMON_CALL_ESCAPED_MAX (1020) bytes reaches the caller,
			# and one byte more is refused naming it -- plain bytes, and
			# spaces, which escape to three.
			for line, want in (("rrpc fill 1020", "ok " + "a" * 1020),
			                   ("rrpc fill 340 s", "ok " + "%20" * 340)):
				got = ask(sock, line)
				if got != want:
					raise failed("b: %s answered %r" % (line, got[:80]))
			for line in ("rrpc fill 1021", "rrpc fill 341 s"):
				got = ask(sock, line)
				if not got.startswith("error ") or "FZN_DAEMON_CALL_ESCAPED_MAX" not in got:
					raise failed("b: %s answered %r" % (line, got[:120]))
			# FUZZNET'S OWN PROCEDURE, sec 866: `events` from 0 -- NEXT, FIRST,
			# and what this node published since it started.
			got = ask(sock, "rrpc events 0")
			if not got.startswith("ok ") or not got[3:].split("%20")[0].isdigit():
				raise failed("b: call events 0 answered %r" % got[:200])
			got = ask(sock, "rrpc echo hello world")
			if got != "ok local%20hello%20world":
				raise failed("b: call echo answered %r" % got)
			got = ask(sock, "rrpc nosuch")
			if not got.startswith("error no procedure nosuch here"):
				raise failed("b: a call of no procedure answered %r" % got)
			# THE CALLER'S CREDENTIALS, handed to the extension (sec 849).
			got = ask(sock, "get caller")
			if got != "ok %d" % os.getuid():
				raise failed("b: the extension was handed the caller %r, not uid %d"
				             % (got, os.getuid()))
			print("livecheck: b: the extension answered its verb with its option's value; "
			      "status and list contact stayed fuzznet's; a garbled answer became error; "
			      "the rest unsupported")

			# b0h: HOSTUP FOR THE MACHINE'S OWN USERS, AND A SETTING DERIVED, sec 1944: the
			# program hands fuzznet its user's line and its word on who may; fuzznet does the rest.
			got = ask(sock, "get hostup-user hold self 60 backup")
			if got != "ok":
				raise failed("b0h: a user's hold answered %r" % got)
			got = ask(sock, "get hostup self")
			if not got.startswith("ok held "):
				raise failed("b0h: the user's hold does not stand: %r" % got)
			got = ask(sock, "get hostup-user list")
			if ("-%d_backup," % os.getuid()) not in got:
				raise failed("b0h: the list does not name the user's hold by name and uid: %r" % got)
			got = ask(sock, "get hostup-user off self")
			if got != "denied turning off is this test's administrator's":
				raise failed("b0h: off, refused by the program's word, answered %r" % got)
			got = ask(sock, "get hostup-user release self backup")
			if got != "ok" or not ask(sock, "get hostup self").startswith("ok idle"):
				raise failed("b0h: the user's release did not let the hold go: %r" % got)
			# A HOST NAMED PAST ASCII, sec 2094: held by its name, one word with its space %20,
			# and listed by it escaped, so a space or comma cannot break the row. Before, the
			# name was refused as `malformed` and the list said `-` (netcfgd, 2026-12-26).
			if ask(sock, "set setting host host/name \u00c5sas%20telefon") != "ok":
				raise failed("b0h: the host could not be named \"\u00c5sas telefon\"")
			got = ask(sock, "get hostup-user hold \u00c5sas%20telefon 60 named")
			if got != "ok":
				raise failed("b0h: a hold of the host by its name past ASCII answered %r" % got)
			got = ask(sock, "get hostup-user list")
			if not any(r.endswith(",\u00c5sas%20telefon,\u00c5sas%20telefon") and ("-%d_named," % os.getuid()) in r
			           for r in got.split(" ")):
				raise failed("b0h: the list does not name the host \"\u00c5sas%%20telefon\": %r" % got)
			got = ask(sock, "get hostup-user release \u00c5sas%20telefon named")
			if got != "ok" or not ask(sock, "get hostup self").startswith("ok idle"):
				raise failed("b0h: a release by the name past ASCII answered %r" % got)
			if ask(sock, "remove setting host host/name") != "ok":
				raise failed("b0h: the host's name could not be taken back")
			if ask(sock, "set derived host/wake lan aa:bb:cc:dd:ee:01") != "ok 1":
				raise failed("b0h: a setting nobody set was not derived")
			if ask(sock, "set derived host/wake lan aa:bb:cc:dd:ee:02") != "ok 1":
				raise failed("b0h: a setting this program derived was not derived again")
			if ask(sock, "set setting host host/wake lan aa:bb:cc:dd:ee:99") != "ok":
				raise failed("b0h: a person's setting was refused")
			got = ask(sock, "set derived host/wake lan aa:bb:cc:dd:ee:03")
			if not got.startswith("ok 0 another"):
				raise failed("b0h: a setting a person set since was derived over: %r" % got)
			if not ask(sock, "set derived host/wake -").startswith("ok 0 another"):
				raise failed("b0h: a setting a person set was taken back as the program's")
			if ask(sock, "set derived x/derived-test on") != "ok 1" or ask(sock, "set derived x/derived-test -") != "ok 1" \
			        or not ask(sock, "get setting host x/derived-test").startswith("ok absent"):
				raise failed("b0h: a derived setting was not taken back by the program that derived it")
			# ANOTHER PROGRAM'S, sec 2207: the mark names who derived it, so another's empty value
			# takes nothing away (diskcfgd's took netcfgd's wake), and its other value stands aside.
			def value_of(key):
				return ask(sock, "get setting host " + key).replace("%20", " ").split(" ", 2)[-1]
			if ask(sock, "set derived x/derived-test on") != "ok 1":
				raise failed("b0h: fixture: a setting derived")
			digest, _, by = value_of("derived/x/derived-test").partition(" ")
			if len(digest) != 16 or by != "ext_daemon":
				raise failed("b0h: the mark does not name the program that derived it: %r %r" % (digest, by))
			if ask(sock, "set setting host derived/x/derived-test %s other-program" % digest) != "ok":
				raise failed("b0h: fixture: another program's mark")
			got = [ask(sock, "set derived x/derived-test -"), ask(sock, "set derived x/derived-test off"),
			       ask(sock, "set derived x/derived-test on"), ask(sock, "set derived x/derived-test off")]
			if not all(g.startswith("ok 0") for g in got) or "other-program" not in got[0] or "other-program" not in got[1] \
			        or value_of("x/derived-test") != "on" \
			        or value_of("derived/x/derived-test") != digest + " other-program":
				raise failed("b0h: what another program derived was taken back or changed: %r" % got)
			with open(os.path.join(scratch, "daemon.err")) as f:
				if "x/derived-test stands as other-program derived it, `on`" not in f.read():
					raise failed("b0h: the log does not say which of two programs' values stands")
			# A MARK FROM BEFORE, with no name: not taken back by an empty value, and the
			# program's own again once it derives the same value.
			# On a key of its own: one written several times in a moment is held (`ok held`).
			got = [ask(sock, "set setting host x/derived-before on"),
			       ask(sock, "set setting host derived/x/derived-before " + digest),
			       ask(sock, "set derived x/derived-before -"), value_of("x/derived-before"),
			       ask(sock, "set derived x/derived-before on"), value_of("derived/x/derived-before"),
			       ask(sock, "set derived x/derived-before -")]
			want = ["ok", "ok", "ok 0 nothing says which program derived it, so it stays", "on", "ok 0",
			        digest + " ext_daemon", "ok 1"]
			if got != want:
				raise failed("b0h: a mark naming nobody was taken back by an empty value, or not adopted by the "
				             "same one: %r, not %r" % (got, want))
			print("livecheck: b0h: a user of the machine held, listed, was refused off and let go through "
			      "fuzznet's own procedure; a derived setting a person set since was left")

			# b2: ITS OWN DESCRIPTOR AND TIMER, sec 831: three bytes written to
			# the FIFO it watches are read when the node's loop says so, and
			# the loop ticks it.
			wfd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
			try:
				os.write(wfd, b"abc")
			finally:
				os.close(wfd)
			until = time.monotonic() + 10.0
			while ask(sock, "get pokes") != "ok 3":
				if time.monotonic() > until:
					raise failed("b2: the extension's own descriptor was read %r"
					             % ask(sock, "get pokes"))
				time.sleep(0.2)
			first = int(ask(sock, "get ticks").split()[1])
			time.sleep(2.5)
			later = int(ask(sock, "get ticks").split()[1])
			if first < 1 or later <= first:
				raise failed("b2: the extension was ticked %d, then %d times" % (first, later))
			# NO HUGE PAGES ASKED FOR, sec 842: measured, 14,336 kB of them
			# on an empty store before, one page of 2,048 kB faulted before
			# the call after. Only where the kernel would give them.
			try:
				with open("/sys/kernel/mm/transparent_hugepage/enabled") as f:
					always = "[always]" in f.read()
			except OSError:
				always = False
			if always:
				huge = 0
				with open("/proc/%d/smaps_rollup" % proc.pid) as f:
					for line in f:
						if line.startswith("AnonHugePages:"):
							huge = int(line.split()[1])
				# NONE SINCE sec 862: the daemon runs itself again, once,
				# when a huge page was faulted before its main.
				if huge > 0:
					raise failed("b2: the daemon holds %d kB of huge pages" % huge)
			print("livecheck: b2: the extension's own descriptor was read when ready, and the "
			      "node's loop ticked it%s" % (", with no huge page" if always
			                                   else ""))

			# b3: IN-PROCESS, AND A CLEAN STOP, sec 835.
			got = ask(sock, "get nested")
			if got != "ok 0":
				raise failed("b3: a request in-process from inside one was answered: %r" % got)

			def poke(data):
				until = time.monotonic() + 10.0
				while True:
					try:
						wfd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
						break
					except OSError as e:
						# A DAEMON JUST STARTED has it open at its first pass.
						if e.errno != errno.ENXIO or time.monotonic() > until:
							raise
						time.sleep(0.05)
				try:
					os.write(wfd, data)
				finally:
					os.close(wfd)

			poke(b"L")
			until = time.monotonic() + 10.0
			while True:
				got = ask(sock, "get inproc")
				if got != "ok none":
					break
				if time.monotonic() > until:
					raise failed("b3: the tick never asked its request in-process")
				time.sleep(0.2)
			if not got.startswith("ok ") or got == "ok refused" or "extension" in got:
				raise failed("b3: status asked in-process was answered %r" % got)
			# b3b: `local/events`, sec 899: its grammar a permit's. Who it lets in is
			# `local_test`'s, a script having one account.
			if ask(sock, "set setting host local/events local:#%d=r" % os.getuid()) != "ok":
				raise failed("b3b: local/events refused a grant")
			if not ask(sock, "set setting host local/events nobody").startswith("malformed"):
				raise failed("b3b: local/events took what is no grant")
			if ask(sock, "set setting host local/events any=r") != "ok":
				raise failed("b3b: local/events refused any=r")
			if not ask(sock, "set setting host local/permit/status any=r").startswith("malformed"):
				raise failed("b3b: any=r was taken beyond local/events")

			# A CHANGE OF ITS OWN, told to the node's subscribers (sec 843).
			sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			sub.settimeout(10.0)
			try:
				sub.connect(sock)
				sub.sendall(b"get events\n")
				heard = b""
				while not heard.endswith(b"\n"):
					heard += sub.recv(256)
				if heard.strip() != b"ok events":
					raise failed("b3: get events answered %r" % heard)
				poke(b"E")
				heard = b""
				while not heard.endswith(b"\n"):
					got = sub.recv(256)
					if not got:
						break
					heard += got
				if heard.strip() != b"event ext-poke -":
					raise failed("b3: the subscriber heard %r of the extension's change" % heard)
			except socket.timeout:
				raise failed("b3: the subscriber heard nothing of the extension's change")
			finally:
				sub.close()
			face = os.path.join(store, "face")
			if not os.path.exists(face):
				raise failed("b3: the face file was never written")
			poke(b"S")
			try:
				code = proc.wait(timeout=10)
			except subprocess.TimeoutExpired:
				raise failed("b3: asked to stop, the node went on serving")
			if code != 0 or os.path.exists(sock) or os.path.exists(face):
				raise failed("b3: stopped with %d, socket left %s, face left %s"
				             % (code, os.path.exists(sock), os.path.exists(face)))
			print("livecheck: b3: a request asked in-process was fuzznet's, refused inside "
			      "another, and a stop asked removed the socket and the face file")

			# b4: A FOLLOWER IS STILL THE DAEMON, sec 838.
			face_proc = subprocess.Popen(base + ["--outside-as=elsewhere"], stdout=log, stderr=subprocess.STDOUT,
			                             start_new_session=True, preexec_fn=live_trim.goes_with_us)
			try:
				if not ask(sock, "status").startswith("ok "):
					raise failed("b4: the face did not answer")
				fsock = os.path.join(sock_dir, "f")
				ferr_path = os.path.join(scratch, "follower.err")
				ferr = open(ferr_path, "w")
				fargs = [a for a in base if not a.startswith("--socket=")]
				follower = subprocess.Popen(fargs + ["--socket=" + fsock, "--poke=" + fifo,
				                                     "--echo-as=fecho", "--setting-as=fsetting",
				                                     "--asks-as=fasks"],
				                            stdout=ferr, stderr=subprocess.STDOUT,
				                            start_new_session=True, preexec_fn=live_trim.goes_with_us)
				try:
					until = time.monotonic() + 10.0
					while "following the face" not in open(ferr_path).read():
						if time.monotonic() > until or follower.poll() is not None:
							raise failed("b4: the second daemon did not follow: %r"
							             % open(ferr_path).read()[-300:])
						time.sleep(0.2)
					# A PROCEDURE THE FOLLOWER ALONE HAS, sec 853 step 3: the face
					# forwards it, unread, and answers what the follower said.
					until = time.monotonic() + 10.0
					while "procedure(s) to the face" not in open(ferr_path).read():
						if time.monotonic() > until:
							raise failed("b4: the follower offered no procedure: %r"
							             % open(ferr_path).read()[-300:])
						time.sleep(0.2)
					got = ask(sock, "rrpc fecho via the face")
					if got != "ok local%20via%20the%20face":
						raise failed("b4: the face's forward of fecho answered %r" % got)
					# THE FOLLOWER'S OUTSIDE AUTHORITY, sec 1737 stage 3: the
					# face has none by that name.
					outside_asked("b4", sock, None)
					# WHAT ITS PROCEDURE ASKS OF THE NODE, sec 2325, back along the
					# call: it went to the face's socket, which answered nobody
					# until the call's 3 s were out.
					for line, want in (("status", "ok ok%20"), ("set setting host ext/greeting asked", "ok ok"),
					                   ("get setting here ext/greeting", "ok ok%20host%20"),
					                   ("rrpc fecho again", "ok error%20")):
						began = time.monotonic()
						got = ask(sock, "rrpc fasks " + line)
						if not got.startswith(want) or time.monotonic() - began > 2.0:
							raise failed("b4: %r asked of the node by the follower's procedure answered %r "
							             "after %.1f s" % (line, got, time.monotonic() - began))
					if not ask(sock, "get setting here ext/greeting").endswith(" asked"):
						raise failed("b4: what the follower's procedure set is not set")
					ask(sock, "remove setting host ext/greeting")
					got = ask(sock, "rrpc nosuch")
					if got != "error no procedure nosuch here":
						raise failed("b4: an unoffered name answered %r" % got)
					poke(b"L")
					until = time.monotonic() + 10.0
					while "ext_daemon: inproc" not in open(ferr_path).read():
						if time.monotonic() > until:
							raise failed("b4: the follower's tick asked nothing in-process")
						time.sleep(0.2)
					said = [l for l in open(ferr_path).read().splitlines()
					        if l.startswith("ext_daemon: inproc")][-1]
					if not said.startswith("ext_daemon: inproc ok ") or "refused" in said:
						raise failed("b4: the follower's request in-process was %r" % said)
					# THE VALUE IN FORCE, READ BY A FOLLOWER, sec 882: from its tick
					# through the face's socket, and from a procedure the face is
					# waiting on, back along the forward. A sealed value is opened
					# by the face, the follower holding no prekey.
					for line in ("set setting host ext/plain hello%20there",
					             "set setting host group/member fzone",
					             "set sealed group=fzone ext/sealed hush"):
						got = ask(sock, line)
						if got not in ("ok", "ok 1 0"):
							raise failed("b4: %s answered %r" % (line, got))
					poke(b"H")
					until = time.monotonic() + 10.0
					while "ext_daemon: here ext/none" not in open(ferr_path).read():
						if time.monotonic() > until:
							raise failed("b4: the follower's tick read no setting")
						time.sleep(0.2)
					said = [l for l in open(ferr_path).read().splitlines()
					        if l.startswith("ext_daemon: here")]
					if said != ["ext_daemon: here ext/plain 1 hello there",
					            "ext_daemon: here ext/sealed 1 hush",
					            "ext_daemon: here ext/none 0 "]:
						raise failed("b4: the follower's tick read %r" % said)
					began = time.monotonic()
					for line, want in (("rrpc fsetting ext/plain", "ok in%20hello%20there"),
					                   ("rrpc fsetting ext/sealed", "ok in%20hush"),
					                   ("rrpc fsetting ext/none", "ok absent")):
						got = ask(sock, line)
						if got != want:
							raise failed("b4: %s answered %r" % (line, got))
					if time.monotonic() - began > 2.0:
						raise failed("b4: three forwarded reads took %.1f s: one waited out a "
						             "timeout" % (time.monotonic() - began))
					# A CALLER WHOSE ID DOES NOT PARSE is refused, not read as root.
					offers = [os.path.join(d, "fecho") for d, _, names in os.walk(scratch)
					          if os.path.basename(d) == "procedure" and "fecho" in names]
					if len(offers) != 1:
						raise failed("b4: the follower's offer of fecho is at %r" % offers)
					with open(offers[0]) as f:
						offered = f.read().strip()
					for who, want in (("0 0", "ok local%20x"), ("x0 0", "failed"), ("0 4294967296", "failed"),
					                  ("4294967295 0", "failed")):
						got = ask(offered, "rrpc fecho - %s x" % who)
						if got != want:
							raise failed("b4: a forwarded call by %r answered %r, not %r" % (who, got, want))
					# EACH ASKING THE OTHER AT ONCE, sec 1837: the face forwards a
					# client's call while the follower's tick asks the face. Each
					# waited out the other, 3 s a time.
					calls, stop = [], threading.Event()

					def calling():
						while not stop.is_set():
							start = time.monotonic()
							try:
								said = ask(sock, "rrpc fecho again")
							except (OSError, failed) as why:
								said = repr(why)
							calls.append((time.monotonic() - start, said))

					callers = [threading.Thread(target=calling, daemon=True) for _ in range(4)]
					for c in callers:
						c.start()
					time.sleep(0.3)
					poke(b"B")
					until = time.monotonic() + 60.0
					while "ext_daemon: burst" not in open(ferr_path).read() and time.monotonic() < until:
						time.sleep(0.1)
					stop.set()
					for c in callers:
						c.join(timeout=10)
					said = [l for l in open(ferr_path).read().splitlines() if l.startswith("ext_daemon: burst")]
					wrong = [c for c in calls if c[1] != "ok local%20again"]
					slow = max(c[0] for c in calls)
					longest = int(said[0].split()[-2]) if said else -1
					if not said or not said[0].startswith("ext_daemon: burst 100 answered") or longest > 1500 \
					   or wrong or slow > 1.5:
						raise failed("b4: the follower's asks: %r; %d call(s) of it, %d wrong (%r), the slowest %.1f s"
						             % (said, len(calls), len(wrong), wrong[:1], slow))
					print("livecheck: b4: a follower asked the face 100 times while it answered %d of the face's "
					      "calls, neither waiting the other out" % len(calls))
					print("livecheck: b4: a follower read the value in force from its tick and "
					      "from a forwarded procedure, a sealed one opened by the face")
					# A FOLLOWER'S EVENT, sec 1419: published through the face, whose
					# subscribers they are -- the follower's own log says it reached
					# one, and the face's subscriber hears it.
					said_direct = ask(sock, "add event ext-direct")
					if not said_direct.startswith("ok "):
						raise failed("b4: `add event` at the face answered %r" % said_direct)
					sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
					sub.settimeout(10.0)
					try:
						sub.connect(sock)
						sub.sendall(b"get events\n")
						heard = b""
						while not heard.endswith(b"\n"):
							heard += sub.recv(256)
						if heard.strip() != b"ok events":
							raise failed("b4: get events at the face answered %r" % heard)
						poke(b"E")
						heard = b""
						while not heard.endswith(b"\n"):
							got = sub.recv(256)
							if not got:
								break
							heard += got
						if heard.strip() != b"event ext-poke -":
							raise failed("b4: the face's subscriber heard %r of the follower's event" % heard)
						until = time.monotonic() + 10.0
						while "ext_daemon: published" not in open(ferr_path).read():
							if time.monotonic() > until:
								raise failed("b4: the event was the face's own, not the follower's")
							time.sleep(0.2)
						said = [l for l in open(ferr_path).read().splitlines()
						        if l.startswith("ext_daemon: published")][-1]
						if said != "ext_daemon: published 1":
							raise failed("b4: the follower's publish said %r" % said)
					except socket.timeout:
						raise failed("b4: the face's subscriber heard nothing of the follower's event: %r"
						             % open(ferr_path).read()[-400:])
					finally:
						sub.close()
					print("livecheck: b4: a follower's event reached the face's subscriber")
					poke(b"S")
					try:
						code = follower.wait(timeout=10)
					except subprocess.TimeoutExpired:
						raise failed("b4: asked to stop, the follower went on")
					if code != 0 or os.path.exists(fsock):
						raise failed("b4: the follower stopped with %d, socket left %s"
						             % (code, os.path.exists(fsock)))
					if not ask(sock, "status").startswith("ok "):
						raise failed("b4: the face stopped serving with its follower")
					got = ask(sock, "rrpc fecho again")
					if got != "error no procedure fecho here":
						raise failed("b4: the stopped follower's fecho answered %r" % got)
				finally:
					if follower.poll() is None:
						os.killpg(follower.pid, signal.SIGKILL)
						follower.wait(timeout=10)
					ferr.close()
				print("livecheck: b4: following a face, the extension's FIFO was read and its "
				      "tick ran, its request in-process was the face's, the face forwarded "
				      "its procedure, and a stop removed its socket and its offer")

				# b5: ON THE FACE'S OWN SOCKET PATH, sec 841.
				s_err_path = os.path.join(scratch, "shared.err")
				s_err = open(s_err_path, "w")
				shared = subprocess.Popen(base + ["--poke=" + fifo], stdout=s_err,
				                          stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=live_trim.goes_with_us)
				try:
					until = time.monotonic() + 10.0
					while "its clients the face's" not in open(s_err_path).read():
						if time.monotonic() > until or shared.poll() is not None:
							raise failed("b5: a daemon on the face's socket did not follow: %r"
							             % open(s_err_path).read()[-300:])
						time.sleep(0.2)
					poke(b"L")
					until = time.monotonic() + 10.0
					while "ext_daemon: inproc ok " not in open(s_err_path).read():
						if time.monotonic() > until:
							raise failed("b5: the follower on the face's socket did not tick")
						time.sleep(0.2)
					poke(b"S")
					try:
						code = shared.wait(timeout=10)
					except subprocess.TimeoutExpired:
						raise failed("b5: asked to stop, the follower went on")
					if code != 0 or not os.path.exists(sock) \
					   or not ask(sock, "status").startswith("ok "):
						raise failed("b5: stopped with %d, and the face's socket %s"
						             % (code, "there" if os.path.exists(sock) else "gone"))
				finally:
					if shared.poll() is None:
						os.killpg(shared.pid, signal.SIGKILL)
						shared.wait(timeout=10)
					s_err.close()
			finally:
				os.killpg(face_proc.pid, signal.SIGTERM)
				try:
					face_proc.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(face_proc.pid, signal.SIGKILL)
					face_proc.wait(timeout=10)
			print("livecheck: b5: on the face's own socket path it followed with none of its "
			      "own, ticked, and stopped leaving the face's socket serving")

			# b6: NO CAPABILITY, sec 857: started with no --fuzznet-service and
			# --fuzznet-product, its own verbs and procedures still answer,
			# status stays fuzznet's, and the rest is unsupported.
			# ITS OWN STORE KEPT: `--fuzznet-dir` begins `--fuzznet-` too, and dropping
			# it ran this daemon on the person's own default store -- where whatever
			# a real node had there decided the answer, and the test wrote into it.
			bare = [a for a in base if not a.startswith(("--fuzznet-service", "--fuzznet-product"))]
			alone = subprocess.Popen(bare, stdout=log, stderr=subprocess.STDOUT,
			                         start_new_session=True, preexec_fn=live_trim.goes_with_us)
			try:
				if not ask(sock, "status").startswith("ok "):
					raise failed("b6: with no capability, status did not answer")
				got = ask(sock, "get greeting")
				if got != "ok hello":
					raise failed("b6: with no capability, get greeting answered %r" % got)
				got = ask(sock, "get caller")
				if got != "ok %d" % os.getuid():
					raise failed("b6: with no capability, local_from was not asked: %r" % got)
				got = ask(sock, "rrpc echo alone")
				if got != "ok local%20alone":
					raise failed("b6: with no capability, call echo answered %r" % got)
				got = ask(sock, "get garbled")
				if not got.startswith("error "):
					raise failed("b6: a garbled answer with no capability was %r" % got)
				got = ask(sock, "list nothing")
				if not got.startswith("unsupported"):
					raise failed("b6: with no capability, list nothing answered %r" % got)
			finally:
				os.killpg(alone.pid, signal.SIGTERM)
				try:
					alone.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(alone.pid, signal.SIGKILL)
					alone.wait(timeout=10)
			print("livecheck: b6: with no capability its verbs, its caller's credentials and "
			      "its procedure answered, status stayed fuzznet's, the rest unsupported")
			c_marks(daemon_path=daemon, plain=os.path.abspath(argv[2]), scratch=scratch, sock_dir=sock_dir)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			if proc is not None and proc.poll() is None:
				os.killpg(proc.pid, signal.SIGTERM)
				try:
					proc.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(proc.pid, signal.SIGKILL)
					proc.wait(timeout=10)
		if time.monotonic() > deadline:
			print("livecheck: FAILED -- past the deadline")
			return 1
	print("livecheck: a daemon with an extension took its options and answered its verbs "
	      "after fuzznet's")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
