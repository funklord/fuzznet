#!/usr/bin/env python3
"""A machine reached by a login: `make livecheck`, sec 1835. Two daemons on
loopback, each alone in an estate of its own: H, visited, and V, whose person
holds a login at H and no key H knows.

    a  no door: H gives no code, and to V, holding one from before, says nothing
    b  a door, and a wrong password and a name nobody has are refused in the
       same words; the right one is in. The password is in no log
    c  in, V may do nothing; granted `hostup` to read it lists and does not
       change; an admin by name, it changes H's settings, and H says who did.
       Granted `login`, it keeps the wifi's guests and nobody who may come in here
    d  the command line at both ends: the code, logging in with a password from
       a pipe, `--at` by H's key and address, who is in, and putting them out
    e  put out by H, V's next line says the visit is over, and V forgets it;
       the login taken away, or its password set anew, the same
    f  H stopped, V says it did not answer and keeps the visit; started again,
       H has forgotten everybody and V is told so
    g  leaving, H forgets at once; eleven tries one after another are told to
       wait
    i  V's person as themselves, by their key: refused, then let in once H
       keeps a login for that key, and out when it is gone
    l  where V was let in is kept over a start: again by H's key and the password
       alone, and by what V calls it
    m  a code says the address set for people outside, where one is, and the
       command says where a code works on this machine's own network alone
    k  H makes another code: the old one opens nothing, whoever is in stays in,
       and H started again still has the new one
    j  1500 pieces of junk a second sent to H's door, and V still comes in
    h  the door shut, whoever was in is out

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group.
Exit 0 on a pass, 1 on a failure.
"""

import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0

PASSWORD = "correct%20horse%20battery"
WRONG = "wrong%20horse%20battery"


def main(argv):
	if len(argv) != 3:
		print("usage: live_visit.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(47900, 2, 300, 2)
	port = {"h": str(base), "v": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def once(who, line):
			return ask(socks[who], line).strip()

		# ASKED AGAIN where the node was mid-round past what `ask` waits.
		def said(who, line):
			try:
				return once(who, line)
			except OSError:
				return once(who, line)

		def up(who, name):
			os.environ["FZN_MACHINE_ID"] = "visit-" + who
			started[who] = daemon(run, name, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			end = time.monotonic() + 30.0
			while True:
				try:
					if once(who, "status").startswith("ok "):
						return
				except OSError:
					pass
				if time.monotonic() > end:
					raise failed("%s never answered" % who)
				time.sleep(0.2)

		def h(line, want="ok"):
			got = once("h", line)
			if not got.startswith(want):
				raise failed("H answered %r to %r" % (got[:200], line[:60]))
			return got

		def at(line):
			return said("v", "rrpc line at %s %s" % (key, line))

		def attempt(principal="login:al", password=PASSWORD):
			"""How an attempt ended, as `list visit` has it: `in`, `refused`, ...; the
			list answers at once while it is under way, and `asking` is no end."""
			got = once("v", "add visit %s %s %s" % (code, principal, password))
			if got != "ok " + key:
				raise failed("an attempt was answered %r" % got)
			end = time.monotonic() + 12.0
			while True:
				row = [w.split(",") for w in once("v", "list visit").split()[4:]][-1]
				if row[0] != key or row[1].replace("%3a", ":") != principal:
					raise failed("an attempt by %s is listed as %r" % (principal, row))
				if row[3] != "asking":
					return row[3]
				if time.monotonic() > end:
					raise failed("an attempt was never answered: %r" % row)
				time.sleep(0.05)

		def enter(principal="login:al", password=PASSWORD):
			"""AGAIN WHERE H IS BUSY, as a person does: a slow H, or a sanitized
			one, spends its share of the loop on one password."""
			end = time.monotonic() + 60.0
			while True:
				got = attempt(principal, password)
				if not got.startswith("busy:") or time.monotonic() > end:
					return got
				time.sleep(min(int(got.split(":")[1]), 5) + 0.1)

		try:
			for who in "hv":
				os.mkdir(dirs[who])
				up(who, who)
			key = once("h", "get identity").split()[1]
			h("set setting host net/address 127.0.0.1 " + port["h"])
			h("get visit-code", "error nobody may visit here")
			h("set setting host visit/audience config")
			code = h("get visit-code").split()[1]
			h("remove setting host visit/audience")
			got = enter()
			if got != "silent":
				raise failed("a: with no door, V was answered %r" % got)
			print("livecheck: a: no door, and nobody is answered")

			h("set setting host visit/audience config")
			h("set login config login:al")
			h("set login other login:bo")
			for who in ("al", "bo"):
				h("set login-password login:%s %s" % (who, PASSWORD))
			# A STRANGER WITHOUT THE CODE still hears nothing, the door open or not.
			with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
				for mark in (0xFB, 0xF7):
					for size in (16, 80, 400):
						stranger.sendto(bytes([mark, 1, 1]) + os.urandom(size), ("127.0.0.1", int(port["h"])))
				stranger.settimeout(2.0)
				try:
					raise failed("b: a stranger was answered %r" % stranger.recv(2000)[:16])
				except socket.timeout:
					pass
			got = once("v", "add visit %s login:al short%%20horse" % code)
			if not got.startswith("malformed a machine's door takes no password under 15"):
				raise failed("b: a short password was answered %r" % got)
			words = {enter(password=WRONG), enter("login:nobody"), enter("login:bo")}
			if words != {"refused"}:
				raise failed("b: refusals tell one from another: %r" % words)
			got = enter()
			if got != "in" or ",in,config," not in once("v", "list visit"):
				raise failed("b: the right password was answered %r" % got)
			if "login:al," not in h("list visitor") or key not in once("v", "list visit"):
				raise failed("b: H has %r, V %r" % (h("list visitor"), once("v", "list visit")))
			print("livecheck: b: refused alike, whatever was wrong, and let in with the right password")

			if at("get visit") != "ok ok%20login:al%20config%20granted%0a":
				raise failed("c: who V is at H reads %r" % at("get visit"))
			got = at("list hostup")
			if "denied login:al" not in got.replace("%20", " ").replace("%3a", ":").replace("%3A", ":"):
				raise failed("c: granted nothing, V was answered %r" % got)
			h("set setting host visit/permit/hostup login:al=r")
			if not at("list hostup").startswith("ok ok"):
				raise failed("c: granted hostup, its list was answered %r" % at("list hostup"))
			if "denied" not in at("add hostup self x 60"):
				raise failed("c: granted to read, V changed")
			if "denied" not in at("set setting host host/idle-off 600"):
				raise failed("c: V wrote a setting")
			h("set setting host visit/admin login:zed%20login:al")
			got = at("set setting host host/idle-off 600")
			if not got.startswith("ok ok") or not h("get setting host host/idle-off").endswith(" 600"):
				raise failed("c: an admin's setting was answered %r, and H reads %r" % (got, h("get setting host host/idle-off", "")))
			if "denied" not in at("rrpc line here"):
				raise failed("c: a call of fuzznet's own in a visit's line was run")
			# A GRANT ON `login` IS THE WIFI'S GUESTS, and no way to an admin's password.
			h("set setting host visit/admin login:zed")
			h("set setting host visit/permit/login login:al=rw")
			h("set login config login:zed")
			for line in ("set login-password login:zed " + PASSWORD, "set login config login:new",
			             "remove login config login:zed", "remove login-password login:zed"):
				if "denied" not in at(line):
					raise failed("c: V, granted login, was let %r" % line)
			if not at("set login network login:guest").startswith("ok ok") \
			   or not at("set login-password login:guest " + PASSWORD).startswith("ok ok"):
				raise failed("c: V, granted login, could not keep a guest of the wifi's")
			# NOR ARE THE OTHER WAYS TO WRITE A SETTING, nor a verb that opens a file
			# where it is told, sec 1842: granted or not, none is a visitor's.
			for subject in ("note", "file", "text", "visit", "relay", "hostup"):
				h("set setting host visit/permit/%s login:al=rw" % subject)
			mine = os.path.join(scratch, "written-by-a-visitor")
			for line in ("set staged 60 host visit/admin login:al", "add confirm 00", "get note 00 file " + mine,
			             "get file 00 " + mine, "put file /etc/hostname", "add visit %s key" % code, "remove visit all",
			             "list relay", "set hostup self on"):
				if "denied" not in at(line):
					raise failed("c: V was let %r: %r" % (line, at(line)))
			if os.path.exists(mine):
				raise failed("c: a visitor wrote a file as H")
			# A PASSWORD SET BY WHOEVER KEEPS THE GUESTS opens no door later.
			h("set login config login:guest")
			if enter("login:guest") != "refused":
				raise failed("c: a guest was let in by the password their keeper knows")
			h("set login-password login:guest " + PASSWORD)
			if enter("login:guest") != "in":
				raise failed("c: a guest whose password H's user set was not let in")
			h("remove login config login:guest")
			if enter() != "in":
				raise failed("c: V did not come in again")
			h("set setting host visit/admin login:zed%20login:al")
			print("livecheck: c: nothing, then what is granted, then everything, as H's settings say")

			def cli(who, *args, pipe=""):
				r = subprocess.run([fuzznet, args[0], "--node-socket", socks[who]] + list(args[1:]), input=pipe,
				                   capture_output=True, text=True, timeout=60)
				return r.returncode, r.stdout + r.stderr

			rc, got = cli("v", "visit-leave", "--host", key)
			if rc or key in once("v", "list visit"):
				raise failed("d: visit-leave gave %d %r" % (rc, got))
			got = cli("h", "visit-code")
			if got[0] or not got[1].startswith(code + "\n") or "own network alone" not in got[1]:
				raise failed("d: visit-code gave %r" % (cli("h", "visit-code"),))
			def visited(pipe, by=None):
				end = time.monotonic() + 60.0
				while True:
					rc, got = cli("v", "visit", "--code", by or code, "--name", "al", pipe=pipe)
					if rc != 3 or "try again" not in got or time.monotonic() > end:
						return rc, got
					time.sleep(1.0)

			rc, got = visited("wrong horse battery\n")
			if rc != 2 or "not let in" not in got:
				raise failed("d: a wrong password at the command line gave %d %r" % (rc, got))
			rc, got = visited("correct horse battery\n")
			if rc or got != "in at %s\n" % key:
				raise failed("d: visit gave %d %r" % (rc, got))
			rc, made = cli("h", "login-password", "--name", "al", "--value", "new")
			if rc or len(made.strip()) != 23 or visited(made)[0] != 0:
				raise failed("d: a password made was %d %r, and did not let V in" % (rc, made))
			h("set login-password login:al " + PASSWORD)
			if visited("correct horse battery\n")[0] != 0:
				raise failed("d: the old password set again did not let V in")
			for by in (key, "127.0.0.1", "127.0.0.1:" + port["h"]):
				rc, got = cli("v", "hostup-hold", "--at", by, "--host", "self", "--name", "by" + str(len(by)), "--seconds", "60")
				if rc or "by" + str(len(by)) not in h("list hostup"):
					raise failed("d: hostup-hold --at %s gave %d %r" % (by, rc, got))
			if "login:al" not in cli("h", "visitor-list")[1] or "\tin\n" not in cli("v", "visit-list")[1]:
				raise failed("d: the lists read %r and %r" % (cli("h", "visitor-list"), cli("v", "visit-list")))
			rc, got = cli("h", "visitor-out", "--name", "al")
			if rc or "nobody" not in cli("h", "visitor-list")[1]:
				raise failed("d: visitor-out gave %d %r" % (rc, got))
			if "visit is over" not in at("list hostup") or enter() != "in":
				raise failed("d: put out at the command line, V did not have to come in again")
			print("livecheck: d: the command line gives the code, logs in by it, and asks H by key and by address")

			if h("remove visitor login:al") != "ok 1":
				raise failed("e: H did not put V out")
			got = at("list hostup")
			if "visit is over" not in got or key in once("v", "list visit"):
				raise failed("e: put out, V was answered %r and lists %r" % (got, once("v", "list visit")))
			if enter() != "in":
				raise failed("e: V did not come in again")
			h("remove login config login:al")
			got = at("list hostup")
			if "visit is over" not in got:
				raise failed("e: the login gone, V was answered %r" % got)
			if enter() != "refused":
				raise failed("e: the login gone, V came in")
			# THE SAME NAME LET IN AGAIN may do nothing nobody said, sec 1865.
			for key_ in ("visit/admin", "visit/permit/hostup"):
				if "login:al" in h("get setting host " + key_, ""):
					raise failed("e: the login gone, %s still reads %r" % (key_, h("get setting host " + key_, "")))
			h("set login config login:al")
			h("set login-password login:al " + PASSWORD)
			if enter() != "in" or "denied" not in at("list hostup"):
				raise failed("e: let in anew, V may do what it might before")
			h("set setting host visit/permit/hostup login:al=r")
			h("set setting host visit/admin login:zed%20login:al")
			h("set login-password login:al " + PASSWORD)
			# A PASSWORD CHANGED because somebody else has it: they are out.
			if enter() != "in" or not at("list hostup").startswith("ok ok"):
				raise failed("e: V did not come in before its password was changed")
			h("set login-password login:al " + PASSWORD)
			got = at("list hostup")
			if "visit is over" not in got:
				raise failed("e: the password set anew, V was answered %r" % got)
			print("livecheck: e: put out, the login gone or the password changed, the next line says the visit is over")

			if enter() != "in":
				raise failed("f: V did not come in")
			first = started["h"].log()
			started["h"].stop()
			got = at("list hostup")
			if "did not answer" not in got or key not in once("v", "list visit"):
				raise failed("f: H stopped, V was answered %r" % got)
			up("h", "h2")
			got = at("list hostup")
			if "visit is over" not in got:
				raise failed("f: H started again, V was answered %r" % got)
			print("livecheck: f: H stopped did not answer; started again, it has forgotten everybody")

			if enter() != "in" or once("v", "remove visit " + key) != "ok 1":
				raise failed("g: V did not come and go")
			time.sleep(0.5)
			if "login:al" in h("list visitor"):
				raise failed("g: V left and H still has %r" % h("list visitor"))
			got = [attempt(password=WRONG) for _ in range(12)]
			if not any(g.startswith("busy:") for g in got) or got[0] != "refused":
				raise failed("g: twelve tries in a row gave %r" % got)
			print("livecheck: g: left, V is forgotten at once; tries without a pause are told to wait")

			# i: V'S PERSON AS THEMSELVES, the door still busy with g's tries or not.
			def as_oneself():
				end = time.monotonic() + 60.0
				while True:
					rc, got = cli("v", "visit", "--code", code)
					if rc != 3 or time.monotonic() > end:
						return rc, got
					time.sleep(1.0)

			me = once("v", "get identity").split()[1]
			rc, got = as_oneself()
			if rc != 2 or "without a password" not in got:
				raise failed("i: V, known to nobody at H, came as itself and got %d %r" % (rc, got))
			h("set login config fuzznet:" + me)
			h("set setting host visit/permit/hostup fuzznet:%s=r" % me)
			rc, got = as_oneself()
			if rc or not at("list hostup").startswith("ok ok") or "fuzznet:" + me not in h("list visitor"):
				raise failed("i: V, let in by its key, got %d %r and %r" % (rc, got, at("list hostup")))
			h("remove login config fuzznet:" + me)
			if "visit is over" not in at("list hostup"):
				raise failed("i: the login for its key gone, V is still in")
			print("livecheck: i: in by one's own key, and out when that login goes")

			end = time.monotonic() + 60.0
			while enter() != "in":
				if time.monotonic() > end:
					raise failed("h: V never came in after waiting: %r" % enter())
				time.sleep(2.0)
			# l: WHERE V WAS LET IN, kept: again by H's key and the password alone.
			if not at("list visited").startswith("ok ") or (key + "\t") not in cli("v", "visited-list")[1]:
				raise failed("l: V's visits before are %r" % (cli("v", "visited-list"),))
			if cli("v", "visited-name", "--host", key, "--name", "the office")[0]:
				raise failed("l: H could not be named")
			if cli("v", "visit-leave", "--host", key)[0]:
				raise failed("l: V could not leave")
			started["v"].stop()
			up("v", "v2")
			for _ in range(8): # busy so soon after the last, and a person tries again
				rc, got = cli("v", "visit", "--host", key, pipe="correct horse battery\n")
				if rc != 3:
					break
				time.sleep(1.0)
			if rc or "in at " + key not in got or "\tthe office\n" not in cli("v", "visited-list")[1]:
				raise failed("l: again without the code was %d %r" % (rc, got))
			print("livecheck: l: started again, V goes back with the password alone, and knows H by its name")

			# m: A CODE FOR SOMEBODY OUTSIDE, sec 1850: another address, as a router's.
			inner = code
			rc, got = cli("h", "visit-address", "--value", "localhost.example 2900")
			if rc or "from outside" not in got or h("get visit-code").split()[1] == inner:
				raise failed("m: an address for outside is %d %r" % (rc, got))
			rc, got = cli("h", "visit-address", "--value", "127.0.0.1 " + port["h"])
			if rc or "own network alone" not in got or h("get visit-code").split()[1] != inner:
				raise failed("m: an inside address is %d %r" % (rc, got))
			if cli("h", "visit-address", "--value", "none")[0] or not h("get visit-where").endswith(" inside"):
				raise failed("m: the address for outside was not taken away")
			print("livecheck: m: a code says the address given for outside, and one that works inside alone is said to")

			# k: THE CODE WITHDRAWN: the old one opens nothing, whoever is in stays in.
			old = code
			rc, got = cli("h", "visit-code", "--value", "new")
			code = got.split("\n")[0]
			if rc or not code.startswith("FZL1:") or code == old or h("get visit-code").split()[1] != code:
				raise failed("k: another code was %d %r" % (rc, got))
			if not at("list hostup").startswith("ok ok"):
				raise failed("k: another code put V out: %r" % at("list hostup"))
			if visited("correct horse battery\n", old)[0] != 3:
				raise failed("k: the code withdrawn still opens the door")
			if enter() != "in":
				raise failed("k: the new code does not let V in")
			second = started["h"].log()
			started["h"].stop()
			up("h", "h3")
			if h("get visit-code").split()[1] != code:
				raise failed("k: H started again has another code than it gave")
			if enter() != "in":
				raise failed("k: the new code is nothing once H has started again")
			print("livecheck: k: a code withdrawn opens nothing, whoever was in stayed, and the new one is kept")

			# j: JUNK AT THE DOOR, what any stranger can send: 1500 a second, each
			# with a box's first bytes, for as long as somebody takes to come in.
			stop = threading.Event()

			def flood():
				with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
					while not stop.is_set():
						for _ in range(150):
							s.sendto(bytes([random.choice((0xFB, 0xF6)), 1]) + os.urandom(200), ("127.0.0.1", int(port["h"])))
						time.sleep(0.1)

			flooding = threading.Thread(target=flood, daemon=True)
			flooding.start()
			time.sleep(4.0)
			got = enter()
			ran = at("list hostup")
			stop.set()
			flooding.join(timeout=5)
			if got != "in" or not ran.startswith("ok ok"):
				raise failed("j: with 1500 pieces of junk a second at the door, V got %r and %r" % (got, ran))
			print("livecheck: j: 1500 pieces of junk a second at the door, and V comes in")

			# QUIET WHILE IT IS SHUT: nobody asks anything, and nobody is in after.
			h("remove setting host visit/audience")
			time.sleep(7.0)
			h("set setting host visit/audience config")
			if "login:" in h("list visitor"):
				raise failed("h: shut for seven seconds and opened, somebody quiet is still in: %r" % h("list visitor"))
			if enter() != "in":
				raise failed("h: the door opened again, V did not come in")
			h("remove setting host visit/audience")
			got = at("list hostup")
			if not got.startswith("error"):
				raise failed("h: the door shut, V was answered %r" % got)
			h("set setting host visit/audience config")
			if "login:" in h("list visitor"):
				raise failed("h: the door shut and opened, somebody is still in: %r" % h("list visitor"))
			print("livecheck: h: the door shut, whoever was in is out")

			logs = first + second + started["h"].log() + started["v"].log()
			for word in ("login:al is in", "login:al ran set setting", "login:al was refused"):
				if word not in logs:
					raise failed("no log says %r" % word)
			if "correct horse" in logs or PASSWORD in logs:
				raise failed("the password is in a log")
			print("livecheck: H's log says who came in and what they ran, and no log holds the password")
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a machine reached by a login: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
