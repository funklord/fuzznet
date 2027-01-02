#!/usr/bin/env python3
"""A connection paid by amount: `make livecheck`, sec 2400.

Two stores over loopback, one person's two devices: A the root, B joined and
keeping the library's videos. Each has a system bus of this script's own, on
which a network manager says whether its connection is metered.

    a  B's manager says metered: a small video is copied there by itself, a
       large one waits, and is counted and listed as waiting
    b  a large file a person asks for on B goes all the same
    c  one that a window asked for by itself waits, also across a start of B;
       asked for in person it goes, and is not taken for one that waits after
       another start
    d  the manager says that the connection is free: what waited comes by
       itself, with no start and no round waited for
    e  metered by the setting, whatever the manager says: a large one waits,
       `set metered now` lets it go, and the choice ends with the connection;
       the setting off goes before a manager that says metered
    f  A metered: B, which is not, is refused a large copy it makes by itself
       and told why, gets a small one, gets what its person asks for, and gets
       the copy soon after A's connection is another, by A's word
    g  A started again with its word owed and forgotten: B asks again after a
       while
    h  a program's word, as a phone's: over the manager's, kept across a start
    i  a file catalog's pull waits on either side, before its first ask and
       among its pieces, and goes on by itself
    j  150 files waiting for A, more than are tried in a pass: each is said to
       wait, six a person asks for meanwhile come at once, and all come as A
       is free
    k  nothing metered, 400 files that nobody has, more than are tried in a
       pass: one a person asks for comes at once
    l  a file a person asked for stays theirs where a file named for a path
       turns out to be the same one: B metered, it comes, and one that is
       only named waits
    m  one of a person's that nobody has, and 150 others that nobody has: each
       of them is tried, 64 a pass

Needs the faults build, `make fuzznetd-faults`: phase g shortens how long a
host on such a connection is let be (FZN_TUNE_METERED_THERE_MS).

BOUNDED FROM INSIDE as live_keep.py is, whose daemon handling this reuses: one
deadline, the daemons in their own process groups, checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 880.0
LARGE, SMALL = 5 << 20, 100000


class system_bus:
	"""NetworkManager on a bus of this script's own. `says` is the property's
	number, NM_METERED_*, or None for a machine with no manager; `change` sets
	it and says so, as the manager does."""

	def __init__(self, path, says):
		self.path = path
		self.says = says
		self.asked = 0
		self.conns = []
		self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
		self.listener.bind(path)
		self.listener.listen(8)
		threading.Thread(target=self.run, daemon=True).start()

	def run(self):
		while True:
			try:
				c, _ = self.listener.accept()
			except OSError:
				return
			threading.Thread(target=self.serve, args=(c,), daemon=True).start()

	@staticmethod
	def message(kind, body):
		return b"l" + bytes([kind, 1, 1]) + struct.pack("<III", len(body), 9, 8) + b"\5\1u\0\1\0\0\0" + body

	def serve(self, c):
		try:
			with c, c.makefile("rb") as f:
				f.readline()
				c.sendall(b"OK 1234\r\n")
				f.readline()
				while True:
					head = f.read(16)
					if len(head) < 16:
						return
					body, _, fields = struct.unpack("<III", head[4:])
					rest = f.read(((fields + 7) & ~7) + body)
					if b"Metered" in rest:
						self.asked += 1
						c.sendall(self.message(3, b"") if self.says is None else
						          self.message(2, b"\1u\0\0" + struct.pack("<I", self.says)))
					else:
						c.sendall(self.message(2, b""))
						if b"NameOwnerChanged" in rest:
							self.conns.append(c)
		except (OSError, struct.error, ValueError):
			pass

	def change(self, says):
		self.says = says
		for c in list(self.conns):
			try:
				c.sendall(self.message(4, b""))
			except OSError:
				self.conns.remove(c)


def main(argv):
	if len(argv) != 3:
		print("usage: live_metered.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET_CLI", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(43000, 2, 400, 2)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		bus = {"a": system_bus(os.path.join(sock_dir, "a.bus"), None),
		       "b": system_bus(os.path.join(sock_dir, "b.bus"), 1)}
		args = {"a": ["--udp-port=" + port["a"]],
		        "b": ["--udp-port=" + port["b"], "--root-at", "127.0.0.1", port["a"]]}
		started = {}
		made = [0]

		def turn(who, tag, **env):
			if who in started:
				started.pop(who).stop()
			env["DBUS_SYSTEM_BUS_ADDRESS"] = "unix:path=" + bus[who].path
			was = {k: os.environ.get(k) for k in env}
			os.environ.update(env)
			try:
				started[who] = daemon(run, tag, dirs[who], socks[who], extra=args[who])
			finally:
				for k, v in was.items():
					if v is None:
						del os.environ[k]
					else:
						os.environ[k] = v
			started[who].wait_for(ROUND_DONE_RE, "%s's round" % who.upper())

		def until(check, what, within):
			end = time.monotonic() + within
			while not check():
				if time.monotonic() > end:
					raise failed("%s: not within %.0f s; B: %s A: %s" % (what, within, said("b"), said("a")))
				time.sleep(0.25)

		def put_all(count, size, kind):
			return [put(size, kind) for _ in range(count)]

		def put(size, kind="video/webm"):
			"""A file of its own at A, in the library."""
			made[0] += 1
			path = os.path.join(scratch, "f%d.bin" % made[0])
			with open(path, "wb") as fh:
				fh.write(os.urandom(size))
			reply = ask(socks["a"], "put file " + path)
			os.unlink(path)
			if not reply.startswith("ok "):
				raise failed("put file answered %r" % reply)
			root = reply.split()[1][:64]
			expect(socks["a"], "put", "add catalog %s name f%d" % (root, made[0]), "ok")
			expect(socks["a"], "put", "add catalog %s kind %s" % (root, kind), "ok")
			return root

		def whole(who, root):
			return ask(socks[who], "get file %s check" % root).strip() == "ok intact"

		def known(root):
			"""B could fetch it: its reference has come."""
			return ask(socks["b"], "get reference " + root).startswith("ok ")

		def said(who):
			return ask(socks[who], "get metered").strip()

		def waiting(who, which="waiting"):
			got = re.search(r" %s=(\d+),(\d+) " % which, said(who))
			if not got:
				raise failed("get metered answered %r" % said(who))
			return int(got.group(1)), int(got.group(2))

		def jobs(who):
			return urllib.parse.unquote(ask(socks[who], "rrpc jobs").strip()[3:]).splitlines()

		def still(root, what, secs=6.0):
			end = time.monotonic() + secs
			while time.monotonic() < end:
				if ask(socks["b"], "get file %s" % root).startswith("ok ") and whole("b", root):
					raise failed("%s: it came over a connection paid by amount" % what)
				time.sleep(0.5)

		def cli(who, *words, within=60):
			return subprocess.run([fuzznet, *words], capture_output=True, text=True, timeout=within,
			                      env=dict(os.environ, FUZZNET_NODE_SOCKET=socks[who]))

		try:
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + dirs["b"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey, "--delegable"], None)
			command(run, ["--fuzznet-dir=" + dirs["b"], "--accept=" + card, "--join"], None)
			for who in ("a", "b"):
				turn(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who], "ok")

			# a: a small one comes and a large one waits.
			until(lambda: said("b").startswith("ok metered by=system system=yes "), "a: the manager's word", 20)
			if not said("a").startswith("ok free by=nobody "):
				raise failed("a: A, with no manager, says %r" % said("a"))
			expect(socks["b"], "a", "set setting host library/keep video", "ok")
			large, small = put(LARGE), put(SMALL)
			until(lambda: whole("b", small), "a: the small video", 90)
			until(lambda: waiting("b") == (1, LARGE), "a: the large video counted as waiting", 30)
			still(large, "a")
			if "waiting 0 1 files 0 copies of the library's files" not in jobs("b"):
				raise failed("a: B's jobs do not say what waits: %r" % jobs("b"))
			print("livecheck: a: on a metered connection the small video came by itself and the large one waits")

			# b: in person.
			asked = put(LARGE, "application/zip")
			until(lambda: known(asked), "b: the reference", 90)
			expect(socks["b"], "b", "fetch file " + asked, "ok")
			until(lambda: whole("b", asked), "b: the file asked for", 60)
			print("livecheck: b: a large file asked for in person came over it")

			# c: for a window, and then in person, each across a start.
			shown, mine = put(LARGE, "application/zip"), put(LARGE, "application/zip")
			until(lambda: known(shown) and known(mine), "c: the references", 90)
			expect(socks["b"], "c", "fetch file %s itself" % shown, "ok")
			still(shown, "c", 4.0)
			turn("b", "b-c")
			until(lambda: waiting("b")[0] == 2, "c: both waiting after a start", 60)
			still(shown, "c, after a start")
			if not any(l.startswith("waiting 0 ") and " root=%s " % shown in l for l in jobs("b")):
				raise failed("c: B's jobs do not name the file that waits: %r" % jobs("b"))
			# A'S DAEMON AWAY as it is asked for, so that it is wanted still when B starts.
			started.pop("a").stop()
			expect(socks["b"], "c", "fetch file " + shown, "ok")
			expect(socks["b"], "c", "fetch file " + mine, "ok")
			expect(socks["b"], "c", "fetch file %s itself" % mine, "ok")
			turn("b", "b-c2")
			turn("a", "a-c2")
			until(lambda: whole("b", shown) and whole("b", mine), "c: those asked for in person, after a start", 120)
			print("livecheck: c: one fetched for a window waited across a start, and came once asked for in person, "
			      "across another")

			# d: free, and it comes.
			if whole("b", large):
				raise failed("d: the large video came while it was to wait")
			bus["b"].change(2)
			until(lambda: whole("b", large), "d: what waited", 30)
			if not said("b").startswith("ok free by=system ") or waiting("b") != (0, 0):
				raise failed("d: B says %r" % said("b"))
			print("livecheck: d: the connection free, what waited came by itself")

			# e: the setting before the manager.
			expect(socks["b"], "e", "set setting host net/metered on", "ok")
			until(lambda: said("b").startswith("ok metered by=setting system=no "), "e: the setting", 10)
			second = put(LARGE)
			until(lambda: waiting("b") == (1, LARGE), "e: the second large video waiting", 90)
			still(second, "e", 4.0)
			expect(socks["b"], "e", "set metered now", "ok")
			until(lambda: whole("b", second), "e: the second, by a person's Now", 30)
			bus["b"].change(1)
			expect(socks["b"], "e", "set setting host net/metered off", "ok")
			until(lambda: said("b").startswith("ok free by=setting system=yes "), "e: the setting off", 10)
			reply = ask(socks["b"], "set metered now")
			if not reply.startswith("error "):
				raise failed("e: nothing to wait for, and Now answered %r" % reply)
			expect(socks["b"], "e", "remove setting host net/metered", "ok")
			until(lambda: said("b").startswith("ok metered by=system "), "e: the manager again", 10)
			if " wait " not in said("b"):
				raise failed("e: Now outlived the connection it was said of: %r" % said("b"))
			bus["b"].change(2)
			until(lambda: said("b").startswith("ok free "), "e: free again", 10)
			print("livecheck: e: the setting went before the manager, and Now let the waiting go for that connection alone")

			# f: the other end metered.
			bus["a"].change(3)
			expect(socks["a"], "f", "set setting host net/metered on", "ok")
			until(lambda: said("a").startswith("ok metered by=setting "), "f: A metered", 10)
			third, little = put(LARGE), put(SMALL)
			until(lambda: whole("b", little), "f: a small one from a metered device", 90)
			until(lambda: waiting("b", "there") == (1, LARGE), "f: the large one waiting for A", 60)
			still(third, "f")
			if not re.search(r" asked=[1-9]", said("a")):
				raise failed("f: A does not say that it is waited for: %r" % said("a"))
			if not any(l.startswith("waiting-there 0 ") and " root=%s " % third in l for l in jobs("b")):
				raise failed("f: B's jobs do not say that it waits for A: %r" % jobs("b"))
			wanted = put(LARGE, "application/zip")
			until(lambda: known(wanted), "f: the reference", 90)
			expect(socks["b"], "f", "fetch file " + wanted, "ok")
			until(lambda: whole("b", wanted), "f: what B's person asked of A", 60)
			if whole("b", third):
				raise failed("f: what waits came with what was asked for")
			expect(socks["a"], "f", "set setting host net/metered off", "ok")
			until(lambda: whole("b", third), "f: what waited for A", 30)
			if re.search(r" asked=[1-9]", said("a")) or waiting("b", "there") != (0, 0):
				raise failed("f: it still waits: %r, %r" % (said("a"), said("b")))
			print("livecheck: f: a metered device served its person's other one what was asked for, and the large copy "
			      "once it was free")

			# g: the word owed forgotten.
			expect(socks["a"], "g", "remove setting host net/metered", "ok")
			expect(socks["a"], "g", "set metered system yes", "ok")
			turn("b", "b-g", FZN_TUNE_METERED_THERE_MS="25000")
			fourth = put(LARGE)
			until(lambda: waiting("b", "there") == (1, LARGE), "g: the fourth waiting for A", 60)
			started.pop("a").stop()
			os.unlink(os.path.join(dirs["a"], "metered"))
			bus["a"].says = None
			turn("a", "a-g")
			if not said("a").startswith("ok free "):
				raise failed("g: A says %r" % said("a"))
			until(lambda: whole("b", fourth), "g: the fourth, with no word from A", 90)
			print("livecheck: g: a device that forgot to say so was asked again after a while")

			# h: a program's word.
			turn("b", "b-h0")
			expect(socks["b"], "h", "set metered system yes", "ok")
			until(lambda: said("b").startswith("ok metered by=program system=no program=yes "), "h: the program's word", 10)
			turn("b", "b-h")
			until(lambda: said("b").startswith("ok metered by=program "), "h: the program's word after a start", 10)
			for bad in ("set metered", "set metered system", "set metered system maybe", "set metered now now", "get metered x"):
				if not ask(socks["b"], bad).startswith("malformed "):
					raise failed("h: %r was taken" % bad)
			expect(socks["b"], "h", "set metered system unknown", "ok")
			until(lambda: said("b").startswith("ok free by=system "), "h: the manager's word again", 10)
			print("livecheck: h: a program's word went before the manager's, and was kept")

			# i: a file catalog.
			key = {k: ask(socks[k], "get identity").split()[1] for k in port}
			src, store = os.path.join(scratch, "src"), os.path.join(scratch, "store")
			os.mkdir(src)
			for i in range(3):
				with open(os.path.join(src, "t%d" % i), "wb") as fh:
					fh.write(os.urandom(200000))
			for words in (("catalog-scan", "--store", store, src),
			              ("catalog-grant", "--to", key["b"], "--root", src, "--store", store)):
				done = cli("a", *words)
				if done.returncode:
					raise failed("i: %s: %r" % (words[0], done.stderr[-300:]))

			def pulled(into, hold, free):
				hold()
				p = subprocess.Popen([fuzznet, "catalog-pull", "--from", key["a"], "--root", src, "--into", into],
				                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
				                     env=dict(os.environ, FUZZNET_NODE_SOCKET=socks["b"]))
				try:
					until(lambda: any(l.startswith("waiting 0 0 files 0 catalog of ") for l in jobs("b")),
					      "i: the pull waiting", 30)
					time.sleep(4.0)
					if p.poll() is not None:
						raise failed("i: a pull that waits ended: %r" % p.stdout.read()[-300:])
					free()
					out = p.communicate(timeout=60)[0]
				finally:
					if p.poll() is None:
						p.kill()
						p.wait()
				if p.returncode:
					raise failed("i: the pull failed once it was free: %r" % out[-300:])
				return out

			out = pulled(os.path.join(scratch, "into-1"), lambda: (bus["b"].change(1),
			             until(lambda: said("b").startswith("ok metered "), "i: B metered", 10)), lambda: bus["b"].change(2))
			if "paid by amount" not in out:
				raise failed("i: the pull did not say why it waited: %r" % out[-400:])
			pulled(os.path.join(scratch, "into-2"), lambda: expect(socks["a"], "i", "set metered system yes", "ok"),
			       lambda: expect(socks["a"], "i", "set metered system no", "ok"))

			# AMONG ITS PIECES, as many asks out as there ever are, each refused.
			with open(os.path.join(src, "t3"), "wb") as fh:
				fh.write(os.urandom(48 << 20))
			done = cli("a", "catalog-scan", "--store", store, src)
			if done.returncode:
				raise failed("i: the second scan: %r" % done.stderr[-300:])
			into = os.path.join(scratch, "into-3")

			def size():
				return sum(os.path.getsize(os.path.join(d, n)) for d, _, names in os.walk(into) for n in names)

			def leave():
				"""A goes out of the door as soon as some of the catalog is at B."""
				until(lambda: size() > 4 << 20, "i: some pieces", 30)
				expect(socks["a"], "i", "set metered system yes", "ok")

			out = pulled(into, lambda: threading.Thread(target=leave, daemon=True).start(),
			             lambda: expect(socks["a"], "i", "set metered system no", "ok"))
			if "its source is on a connection paid by amount" not in out:
				raise failed("i: the pull was over before its source was metered: %r" % out[-400:])
			print("livecheck: i: a catalog's pull waited for either side's connection, and went on by itself")

			# j: more files waiting than are tried in a pass.
			for who in port:
				expect(socks[who], "j", "set setting host net/metered-size 10000", "ok")
			until(lambda: all(" limit=10000 " in said(who) for who in port), "j: the size", 10)
			expect(socks["a"], "j", "set metered system yes", "ok")
			until(lambda: said("a").startswith("ok metered "), "j: A metered", 10)
			many = put_all(150, 20000, "video/webm")
			until(lambda: waiting("b", "there") == (150, 150 * 20000), "j: all of them said to wait", 120)
			mine = put_all(6, 20000, "application/zip")
			until(lambda: all(known(r) for r in mine), "j: the references", 90)
			for r in mine:
				expect(socks["b"], "j", "fetch file " + r, "ok")
			began = time.monotonic()
			until(lambda: all(whole("b", r) for r in mine), "j: six asked for in person while 150 wait", 10)
			took = time.monotonic() - began
			if waiting("b", "there")[0] != 150 or any(whole("b", r) for r in many[:20]):
				raise failed("j: what waits came too: %r" % said("b"))
			expect(socks["a"], "j", "set metered system no", "ok")
			until(lambda: all(whole("b", r) for r in many), "j: the 150 once A is free", 60)
			if waiting("b", "there") != (0, 0):
				raise failed("j: they came and wait still: %r" % said("b"))
			print("livecheck: j: 150 files waited for a device, six asked for in person came meanwhile in %.1f s, and all "
			      "150 as it was free" % took)

			# k: and where nothing is metered, of files nobody has.
			wanted = put(20000, "application/zip")
			until(lambda: known(wanted), "k: the reference", 90)
			absent = [os.urandom(64).hex() + "%016x" % 20000 for _ in range(400)]
			for ref in absent:
				expect(socks["b"], "k", "fetch file %s itself" % ref, "ok")
			time.sleep(3.0)
			expect(socks["b"], "k", "fetch file " + wanted, "ok")
			until(lambda: whole("b", wanted), "k: one asked for in person among 400 nobody has", 10)
			print("livecheck: k: of 400 files that nobody has none held up the one a person asked for")
			for ref in absent:
				expect(socks["b"], "k", "remove file " + ref[:64], "ok")

			# l: asked for in person, and then named for a path.
			path = os.path.join(scratch, "named")
			for name, size in (("other", 31000), ("thing", 30000)):
				with open(path, "wb") as fh:
					fh.write(os.urandom(size))
				if not ask(socks["a"], "add named %s %s" % (name, path)).startswith("ok "):
					raise failed("l: the file was not named")
				until(lambda: " %s," % name in ask(socks["b"], "list named"), "l: the name", 90)
			rows, total = [], 1
			while len(rows) < total:
				page = ask(socks["a"], "list file %d" % len(rows)).split()
				if len(page) < 4:
					raise failed("l: the files of A end at %d of %d" % (len(rows), total))
				rows, total = rows + page[3:], int(page[1])
			root, other = (next(r.split(",")[0] for r in rows if size in r) for size in (",30000", ",31000"))
			ref = ask(socks["a"], "get reference " + root).split()[1]
			bus["b"].change(1)
			until(lambda: said("b").startswith("ok metered "), "l: B metered", 10)
			nobodys, size = waiting("b")
			started.pop("a").stop()
			expect(socks["b"], "l", "fetch file " + ref, "ok")
			expect(socks["b"], "l", "set setting host named/thing " + os.path.join(scratch, "landed"), "ok")
			expect(socks["b"], "l", "set setting host named/other " + os.path.join(scratch, "landed-other"), "ok")
			for name in ("thing", "other"):
				until(lambda: "fetching %s," % name in started["b"].log(), "l: wanted for its name", 30)
			if waiting("b") != (nobodys + 1, size + 31000):
				raise failed("l: of a file asked for and one only named, this waits: %r" % said("b"))
			turn("a", "a-l")
			until(lambda: whole("b", root), "l: the file a person asked for and a name wants", 60)
			still(other, "l: one that only a name wants")
			print("livecheck: l: a file asked for in person stayed so when a name wanted it, and another named waited")

			# m: what nobody has is tried in turn, a person's own among it.
			bus["b"].change(2)
			until(lambda: said("b").startswith("ok free "), "m: B free", 10)
			absent = [os.urandom(64).hex() + "%016x" % 20000 for _ in range(151)]
			for i, ref in enumerate(absent):
				expect(socks["b"], "m", "fetch file " + ref + (" itself" if i else ""), "ok")
			def tried():
				log = started["b"].log()
				return sum("file %s: nothing placed" % ref[:8] in log for ref in absent)
			until(lambda: tried() == len(absent), "m: each that nobody has tried", 300)
			print("livecheck: m: of 151 files that nobody has each was tried in its turn")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for who, d in started.items():
				print("---- %s\n%s" % (who, "\n".join(d.log().splitlines()[-25:])))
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
	print("livecheck: metered: a connection paid by amount carries what a person asks for, and the rest waits")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
