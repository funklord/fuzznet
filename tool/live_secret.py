#!/usr/bin/env python3
"""The secret, sec 1938: three words, an hour's work (a few seconds here), a key in charge.

    python3 tool/live_secret.py FUZZNETD_WITH_FAULTS FUZZNET

A is somebody's first device and B their second, both in charge.

    a  made at A: three words shown once, the work begun, and at its end a key in charge that
       is a spare, and the salt and steps beside it, which B hears
    b  at B, words with a letter wrong are refused at once; other words, right in shape, are
       worked through and open nothing
    c  at B, the words: worked through, and in hand as a spare is
    d  a fallback, sec 1939: M, a machine's host, put in charge as one; M alone taking A out
       changes nothing, and A says so as the alarm fzn.trust.fallback
    e  the words are in no file of any device, its log included

FZN_TUNE_SECRET_S makes the hour 3 s. Every wait ends: 360 s for the whole. Daemons are ended
by the script and die with it.
"""

import re
import urllib.parse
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

live_trim.DEADLINE = time.monotonic() + 360.0
WHO = ("a", "b", "m")
CONSONANTS, VOWELS = "bdfghjklmnprstvz", "aeiou"


def checked(words):
	"""The words with their last letter made right for the rest, as node/secret.c does."""
	total = 0
	for i, c in enumerate(words[:16]):
		if c != " ":
			total = (total * 31 + ord(c) * (i + 7)) % 65521
	return words[:16] + CONSONANTS[total & 15]


def main(argv):
	if len(argv) != 3:
		print("usage: live_secret.py PATH_TO_FUZZNETD_WITH_FAULTS PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(28400, 4, 75, 4)
	port = {k: str(base + i) for i, k in enumerate(WHO + ("x",))}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started = {}

		def until(what, test, within=60.0):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(0.25)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line[:40], said))
			return said.strip()

		def key(who, at):
			return does(who, "get identity").split()[at]

		def use(who, words):
			r = subprocess.run([fuzznet, "secret-use", "--node-socket", socks[who]], input=words + "\n", capture_output=True,
			                   text=True, timeout=30)
			return r.returncode, r.stdout + r.stderr

		os.environ["FZN_TUNE_SECRET_S"] = "3"
		os.environ["FZN_TUNE_POWER_WAITS_S"] = "1"
		try:
			for who in WHO:
				os.mkdir(dirs[who])
				os.environ["FZN_MACHINE_ID"] = "secret-" + who
				if who == "a":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			does("a", "set setting host net/address 127.0.0.1 " + port["a"])
			code = does("a", "add invite delegable").split()[1]
			until("B never joined A", lambda: ask(socks["b"], "add join " + code).startswith("ok"), 20.0)
			until("B never joined A", lambda: key("b", 2) == key("a", 2))
			until("B took no address", lambda: ask(socks["b"], "set setting host net/address 127.0.0.1 " + port["b"]) == "ok", 60.0)
			b = key("b", 1)
			until("A has not B in charge", lambda: ask(socks["a"], "add root " + b).startswith("ok"), 30.0)
			until("B is not in charge at B", lambda: b in does("b", "list root"), 60.0)

			r = subprocess.run([fuzznet, "secret-make", "--node-socket", socks["a"]], capture_output=True, text=True, timeout=30)
			words = r.stdout.splitlines()[0] if r.stdout else ""
			if r.returncode or len(words) != 17 or words.count(" ") != 2:
				raise failed("a: secret-make said %d %r %r" % (r.returncode, r.stdout, r.stderr))
			# NOT A SECOND OVER IT, sec 2189: those words would have opened nothing.
			for line in ("add secret", "put secret " + words.replace(" ", "-")):
				got = ask(socks["a"], line)
				if not got.startswith("error a secret is being made here already"):
					raise failed("a: %s while a secret is made: %r" % (line[:10], got))
			until("a: the secret was never made: %r" % ask(socks["a"], "get secret"),
			      lambda: does("a", "get secret").startswith("ok made "), 60.0)
			made = does("a", "get secret").split()[2]
			# IN CHARGE AFTER THE WAIT, as B could object (sec 1936).
			until("a: the secret %s is no spare in charge: %r" % (made[:8], ask(socks["a"], "list spare")),
			      lambda: made in does("a", "list spare") and made in does("a", "list root"), 30.0)
			until("a: B never heard of the secret", lambda: does("b", "list secret") == "ok 1", 60.0)
			until("a: B never had the secret in charge", lambda: made in does("b", "list spare"), 60.0)
			print("livecheck: a: three words, the work, and a key in charge that is a spare, which B hears")

			# THE CHECK LETTER WRONG, which is found every time.
			wrong = list(words)
			wrong[16] = "b" if wrong[16] != "b" else "d"
			rc, out = use("b", "".join(wrong))
			if rc == 0 or "wrong" not in out:
				raise failed("b: a letter wrong was taken: %d %r" % (rc, out))
			other = checked(("dabem" if words[:5] != "dabem" else "dibem") + words[5:16])
			rc, out = use("b", other)
			if rc:
				raise failed("b: other words of the right shape were refused: %r" % out)
			until("b: other words were never worked through", lambda: does("b", "get secret") == "ok wrong", 60.0)
			print("livecheck: b: a letter wrong refused at once, and other words open nothing")

			rc, out = use("b", words.upper().replace(" ", "-"))
			if rc:
				raise failed("c: the words as typed were refused: %r" % out)
			until("c: the words never opened the secret: %r" % ask(socks["b"], "get secret"),
			      lambda: does("b", "get secret") == "ok opened " + made, 60.0)
			print("livecheck: c: the words worked through, and in hand")

			# c2: THE KEY B IS IN CHARGE AS, said to the estate (sec 1949): A reads it in B's
			# host/acts-as, as the window offering a lower k must.
			acting = [r.split(",")[0] for r in does("b", "list root").split()[3:] if r.endswith(",acting")]
			if len(acting) != 1:
				raise failed("c2: B says it acts as %r" % acting)
			until("c2: A never read the key B is in charge as",
			      lambda: does("a", "get setting host=%s host/acts-as" % key("b", 1)).endswith(" " + acting[0]), 150.0)
			print("livecheck: c2: B said the key it is in charge as, and A read it")

			# d: A FALLBACK, sec 1939.
			# A CARD A DEVICE CANNOT TAKE, sec 2189: `get join` said `idle`, as if nothing was
			# asked. A device of its own, which A has among its people now and keeps so.
			dirs["x"], socks["x"] = os.path.join(scratch, "x"), os.path.join(sock_dir, "x")
			os.mkdir(dirs["x"])
			os.environ["FZN_MACHINE_ID"] = "secret-x"
			os.environ["FZN_TUNE_REFUSE_CARD"] = "1"
			started["x"] = daemon(run, "x", dirs["x"], socks["x"], extra=["--udp-port=" + port["x"]])
			del os.environ["FZN_TUNE_REFUSE_CARD"]
			code = does("a", "add invite delegable").split()[1]
			until("d: X never asked A", lambda: ask(socks["x"], "add join " + code).startswith("ok"), 20.0)
			until("d: X asks for ever", lambda: ask(socks["x"], "get join") != "ok asking", 60.0)
			got = ask(socks["x"], "get join")
			if not got.startswith("ok refused ") or "joined" not in got:
				raise failed("d: a card X could not take, and `get join` says %r" % got)
			started.pop("x").stop()
			code = does("a", "add invite delegable").split()[1]
			until("d: M never joined A", lambda: ask(socks["m"], "add join " + code).startswith("ok"), 20.0)
			until("d: M never joined A", lambda: key("m", 2) == key("a", 2))
			until("d: M took no address", lambda: ask(socks["m"], "set setting host net/address 127.0.0.1 " + port["m"]) == "ok", 60.0)
			m, a = key("m", 1), key("a", 1)
			# ONE IN CHARGE AS A DEVICE ALREADY is refused in words (fuzzypickles, 20261223T1338Z).
			got = ask(socks["a"], "add fallback " + a)
			if not got.startswith("error that key is in charge already"):
				raise failed("d: a key in charge as a device was taken as a fallback: %r" % got)
			does("a", "add fallback " + m)
			until("d: M is no fallback at A: %r" % ask(socks["a"], "list root"), lambda: m + ",fallback" in does("a", "list root"), 60.0)
			until("d: M never heard it is in charge", lambda: m in does("m", "list root"), 60.0)
			# k, and what would be offered beside taking one out (sec 1937): never above k.
			got = does("a", "get trusted-k").split()
			if len(got) != 5 or got[1] != "1" or got[3] != "1" or got[4] != "1":
				raise failed("d: get trusted-k answered %r, not k 1 with 1 offered either way" % got)
			# AS A PROGRAM READS IT, in binary (the hosts window's way): M marked a fallback.
			shown = subprocess.run([fuzznet, "estate-show", "--node-socket", socks["a"]], capture_output=True, text=True,
			                       timeout=30).stdout
			if not any(l.strip().startswith(m) and "(a fallback" in l for l in shown.splitlines()):
				raise failed("d: estate-show does not mark M a fallback: %r" % shown)
			got = ask(socks["m"], "remove root " + a + " none")
			if not got.startswith("ok"):
				raise failed("d: M could not ask to take A out: %r" % got)
			until("d: A never said a fallback alone asked: %r" % ask(socks["a"], "list alarm 0"),
			      lambda: "fzn.trust.fallback" in ask(socks["a"], "list alarm 0"), 90.0)
			if a not in does("a", "list root"):
				raise failed("d: a fallback alone took A out at once: %r" % does("a", "list root"))
			# WHEN, AND WHAT TO DO: the day it would go, and the advice whole within what an alarm holds.
			said = urllib.parse.unquote(ask(socks["a"], "list alarm 0"))
			if not re.search(r"takes effect on \d{4}-\d\d-\d\d at \d\d:\d\d UTC", said) or "take that machine out" not in said:
				raise failed("d: the alarm does not say when, or what to do: %r" % said)
			print("livecheck: d: a fallback alone changes nothing at once, and is said with its day")

			for who in WHO:
				started[who].stop()
			for root in (scratch,):
				for top, _, names in os.walk(root):
					for name in names:
						path = os.path.join(top, name)
						try:
							with open(path, "rb") as f:
								data = f.read()
						except OSError:
							continue
						for w in (words, words.replace(" ", ""), words.replace(" ", "-")):
							if w.encode() in data:
								raise failed("e: the secret's words are in %s" % os.path.relpath(path, root))
			print("livecheck: e: the words are in no file of any device")
		except (failed, TimeoutError, subprocess.TimeoutExpired) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: the secret: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
