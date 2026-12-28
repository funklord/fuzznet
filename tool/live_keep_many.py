#!/usr/bin/env python3
"""A library of many files kept on another machine: `make livecheck`, sec 2205.

Two stores over loopback, one user's two machines: A its root, holding many
small files, each named, a fifth of them then lost from A's disk, so nobody
has those; B joined, set to keep everything.

    a  every file somebody has is whole at B within 40 seconds:
       their references all come in the rounds of that time, where one round
       brought thirty-two, and files are fetched one after another, where a
       pass of three seconds or more was between two; and those nobody has
       hold up none of the others, where each held its round, and
       one missed waited out a minute
    b  B's `jobs` says how many of all it keeps are here, in files, and A's
       references of the files nobody has came too: it is their bytes that
       are missing, not the way to them. And a file put at A now is at B
       within seconds: B hears of it and looks at its key as they come
    c  B taken out of the estate holds nothing for anybody: a file both had
       is on A alone, and is said so before its last copy is removed

BOUNDED FROM INSIDE as live_keep.py is, whose daemon handling this reuses:
one deadline, the daemons in their own process groups, checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 280.0
MANY, NOBODYS = 160, 40
WITHIN_S = 40.0 # less than the minute between rounds, which nothing here is to wait for


def main(argv):
	if len(argv) != 2:
		print("usage: live_keep_many.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(41800, 2, 200, 2)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		args = {"a": ["--udp-port=" + port["a"]],
		        "b": ["--udp-port=" + port["b"], "--root-at", "127.0.0.1", port["a"]]}
		started = {}
		try:
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + dirs["b"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey, "--delegable"], None)
			command(run, ["--fuzznet-dir=" + dirs["b"], "--accept=" + card, "--join"], None)
			started["a"] = daemon(run, "a", dirs["a"], socks["a"], extra=args["a"])
			expect(socks["a"], "a", "set setting host net/address 127.0.0.1 " + port["a"], "ok")

			# THOSE NOBODY HAS AMONG THE REST, every fifth.
			held, gone = [], []
			adding = time.monotonic()
			for i in range(MANY + NOBODYS):
				path = os.path.join(scratch, "file-%03d.bin" % i)
				with open(path, "wb") as fh:
					fh.write(os.urandom(2000 + i))
				reply = ask(socks["a"], "put file " + path)
				if not reply.startswith("ok "):
					raise failed("a: put file answered %r" % reply)
				root = reply.split()[1][:64]
				expect(socks["a"], "a", "add catalog %s name file-%03d.bin" % (root, i), "ok")
				if i % 5 == 0:
					gone.append(root)
				else:
					held.append(root)
			# THE DUPLICATES LOOKED FOR once a second at most, not at each change.
			times = len(re.findall("duplicates: .* found in ", started["a"].log()))
			if not times or times > time.monotonic() - adding + 5:
				raise failed("a: the duplicates were found %d times in %.0f s of files put"
				             % (times, time.monotonic() - adding))
			# LOST AS A DISK LOSES THEM: `remove file` of an only copy takes it out of the library.
			store = os.path.join(dirs["a"], "files")
			for name in os.listdir(store):
				if name[:64] in gone:
					os.remove(os.path.join(store, name))

			# a: EACH ONE SOMEBODY HAS, here soon.
			started["b"] = daemon(run, "b", dirs["b"], socks["b"], extra=args["b"])
			expect(socks["b"], "a", "set setting host library/keep all", "ok")
			began, left = time.monotonic(), list(held)
			while left:
				left = [r for r in left if not re.match(r"ok (\d+) \1 ", ask(socks["b"], "get file " + r))]
				if left and time.monotonic() - began > WITHIN_S:
					raise failed("a: %d of %d files are not at B after %.0f s" % (len(left), len(held), WITHIN_S))
				time.sleep(0.5)
			print("livecheck: a: %d files kept at B in %.0f s, %d nobody has among them"
			      % (len(held), time.monotonic() - began, len(gone)))

			# b: SAID AS IT STANDS, a walk of the catalogue later.
			want = "keeping %d %d files" % (len(held), len(held) + len(gone))
			until = time.monotonic() + 40.0
			while True:
				said = urllib.parse.unquote(ask(socks["b"], "rrpc jobs").strip()[3:])
				if want in said:
					break
				if time.monotonic() > until:
					raise failed("b: B's jobs never said %r: %r" % (want, said))
				time.sleep(0.5)
			late = [r for r in gone if "key has not come" in ask(socks["b"], "fetch file " + r)]
			if late:
				raise failed("b: the references of %d files have not come to B" % len(late))
			print("livecheck: b: B says how many of them are here, and has the way to each of the rest")

			# SAFE SOON AFTER IT IS TAKEN, three one after another: no minute waited out, neither
			# for B to hear of it nor for its key to be looked at.
			for i in range(3):
				path = os.path.join(scratch, "taken-%d.bin" % i)
				with open(path, "wb") as fh:
					fh.write(os.urandom(3000 + i))
				root = ask(socks["a"], "put file " + path).split()[1][:64]
				expect(socks["a"], "a", "add catalog %s name taken-%d.bin" % (root, i), "ok")
				began = time.monotonic()
				while not re.match(r"ok (\d+) \1 ", ask(socks["b"], "get file " + root)):
					if time.monotonic() - began > 25.0:
						raise failed("b: a file put at A is not at B after 25 s")
					time.sleep(0.2)
				time.sleep(3.0)
			print("livecheck: b: a file put at A is at B within seconds")

			# c: A MACHINE TAKEN OUT HOLDS NOTHING: A's is the one copy of each now.
			holders = ask(socks["a"], "get catalog " + held[0]).split()
			if holders[:2] != ["ok", "2"]:
				raise failed("c: the file both have is held by %r" % holders)
			started["b"].stop()
			lost = ask(socks["a"], "revoke peer " + prekey[PREKEY_HOST])
			if not lost.startswith("ok"):
				raise failed("c: A did not take B out: %r" % lost)
			until = time.monotonic() + 20.0
			while ask(socks["a"], "get catalog " + held[0]).split()[:2] != ["ok", "1"]:
				if time.monotonic() > until:
					raise failed("c: A says B, taken out, has the file yet: %r" % ask(socks["a"], "get catalog " + held[0]))
				time.sleep(0.5)
			print("livecheck: c: a machine taken out of the estate is no holder of a file")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for who, d in started.items():
				print("---- %s's stderr ----\n%s" % (who, d.log()[-3000:]))
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as fh:
							alive = run.fuzznetd.encode() in fh.read()
						with open("/proc/%d/stat" % pid) as fh:
							alive = alive and int(fh.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: many files are kept as fast as they can be carried")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
