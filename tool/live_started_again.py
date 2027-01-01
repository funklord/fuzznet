#!/usr/bin/env python3
"""A host stopped, started again or put back from a copy, and what the others go on
believing of it: `make livecheck`, sec 2303.

D and P are two devices of one person.

    a  P, put back to a copy from before it took a file, says within 20 s that it has
       not got it, where its own words of before told both devices that it had; what the
       file is called stays. Of two files P takes again what it keeps
       (`library/keep`), and says so again once it is there. Started again, or started
       without its files' disk, it takes nothing back

Against a daemon from before these, a: both said P held the file for as long as it was
watched.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import shutil
import signal
import socket
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0

WHO = ("d", "p")
FILES = "files"  # of a store, where its files lie


def until(what, test, within=60.0, step=0.1):
	"""How long until `test` held, and what it gave."""
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return time.monotonic() - began, got
		if time.monotonic() - began > within:
			raise failed("%s within %.0f s" % (what, within))
		time.sleep(step)


class hosts:
	def __init__(self, fuzznetd, scratch, sock_dir):
		self.fuzznetd, self.scratch, self.started = fuzznetd, scratch, []
		base = free_slot(44200, 5, 200, len(WHO))
		self.port = {w: str(base + i) for i, w in enumerate(WHO)}
		self.dirs = {w: os.path.join(scratch, w) for w in WHO}
		self.sock = {w: os.path.join(sock_dir, w) for w in WHO}
		self.key, self.up, self.kept = {}, {}, {}

	def root(self, w):
		os.mkdir(self.dirs[w])
		command(self, ["--fuzznet-dir=" + self.dirs[w], "--new-root"], None)
		self.key[w] = command(self, ["--fuzznet-dir=" + self.dirs[w], "--prekey"], None)[PREKEY_HOST]

	def join(self, old, new):
		os.mkdir(self.dirs[new])
		prekey = command(self, ["--fuzznet-dir=" + self.dirs[new], "--prekey"], None)
		self.key[new] = prekey[PREKEY_HOST]
		card = command(self, ["--fuzznet-dir=" + self.dirs[old], "--pair=" + prekey, "--delegable"], None)
		command(self, ["--fuzznet-dir=" + self.dirs[new], "--accept=" + card, "--join"], None)

	def start(self, w):
		os.environ["FZN_MACHINE_ID"] = "started-again-" + w
		extra = ["--udp-port=" + self.port[w]]
		if w == "p":
			extra += ["--root-at", "127.0.0.1", self.port["d"]]
		if w in self.kept:
			self.kept.pop(w).close()
		self.up[w] = daemon(self, w, self.dirs[w], self.sock[w], extra=extra)
		until("%s never served" % w.upper(), lambda: self.ask(w, "status").startswith("ok"), 30.0)

	def kill(self, w):
		"""Its program gone without a word, as a crash or a machine cut off leaves it."""
		one = self.up.pop(w)
		os.kill(one.proc.pid, signal.SIGKILL)
		one.proc.wait(20)
		# ITS PORT KEPT, or a script beside this one takes it.
		self.kept[w] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		self.kept[w].bind(("0.0.0.0", int(self.port[w])))

	def ask(self, w, line):
		return ask(self.sock[w], line).strip()

	def does(self, w, line):
		got = self.ask(w, line)
		if not got.startswith("ok"):
			raise failed("%s: %r answered %r" % (w, line[:80], got[:160]))
		return got


def phase_a(h):
	"""Said to hold what it has not."""
	files = []
	for name in ("one", "two"):
		path = os.path.join(h.scratch, name)
		with open(path, "wb") as f:
			f.write(os.urandom(200000))
		root = h.does("d", "put file " + path).split()[1][:64]
		h.does("d", "add catalog %s name %s" % (root, name))
		h.does("d", "add catalog %s kind %s" % (root, "audio/flac" if name == "two" else "text/plain"))
		files.append(root)
	one, two = files
	path = os.path.join(h.scratch, "three")
	with open(path, "wb") as f:
		f.write(os.urandom(100000))

	def holders(w, root):
		got = h.ask(w, "get catalog " + root).split()
		return sorted(got[2:]) if got[:1] == ["ok"] else []

	def whole(root):
		return h.ask("p", "get file %s check" % root) == "ok intact"

	until("a: P never heard of the files", lambda: all(h.ask("p", "get reference " + r).startswith("ok") for r in files))
	time.sleep(3.0)
	h.kill("p")
	shutil.copytree(h.dirs["p"], h.dirs["p"] + ".before")
	h.start("p")
	d_alone, both = [h.key["d"][:16]], sorted([h.key["d"][:16], h.key["p"][:16]])
	for root in files:
		h.does("p", "fetch file " + root)
		until("a: P never had a file whole", lambda: whole(root))
	for w in ("d", "p"):
		until("a: %s never heard that P holds both" % w.upper(), lambda: all(holders(w, r) == both for r in files))
	# ONE THAT P ALONE EVER HAD.
	three = h.does("p", "put file " + path).split()[1][:64]
	h.does("p", "add catalog %s name three" % three)
	until("a: D never heard of P's own file", lambda: holders("d", three) == [h.key["p"][:16]])
	h.kill("p")
	os.rename(h.dirs["p"], h.dirs["p"] + ".after")
	os.rename(h.dirs["p"] + ".before", h.dirs["p"])
	h.start("p")
	took = {w: until("a: %s still said, P put back, that P holds a file it has not" % w.upper(),
	                 lambda: holders(w, one) == d_alone and holders(w, two) == d_alone, 20.0)[0] for w in ("p", "d")}
	if whole(one) or whole(two):
		raise failed("a: P, put back to before it took the files, has one")
	for w in ("p", "d"):
		until("a: %s still said that somebody holds a file that is nowhere" % w.upper(), lambda: not holders(w, three), 20.0)
		for name in ("one", "three"):
			if not re.search(r"[, ]%s\b" % name, h.ask(w, "list catalog")):
				raise failed("a: %s no longer knows what file %s is called" % (w.upper(), name))
	h.does("p", "set setting host library/keep music")
	until("a: P, which keeps music, never took the tune again", lambda: whole(two))
	until("a: D never heard that P has the tune again", lambda: holders("d", two) == both)
	if whole(one) or holders("d", one) != d_alone:
		raise failed("a: P took a file it does not keep, or says so")
	# STARTED AGAIN WITH THE FILE THERE, its claim stands.
	h.kill("p")
	h.start("p")
	time.sleep(6.0)
	if holders("d", two) != both or holders("p", two) != both:
		raise failed("a: P, started again, took back its word of a file it has")
	# AND WITH ITS FILES' DISK NOT THERE, which a start cannot tell from files that are gone;
	# seen by a file it does not take again of itself, as it does the tune.
	h.does("p", "fetch file " + one)
	until("a: D never heard that P has the other file again", lambda: whole(one) and holders("d", one) == both)
	h.kill("p")
	store = os.path.join(h.dirs["p"], FILES)
	os.rename(store, store + ".away")
	h.start("p")
	time.sleep(6.0)
	if holders("d", one) != both or holders("p", one) != both:
		raise failed("a: P, started without its files' disk, took back its word of them")
	h.kill("p")
	if os.path.isdir(store):
		shutil.rmtree(store)
	os.rename(store + ".away", store)
	h.start("p")
	print("livecheck: a: P, put back, said after %.1f s that it has not the files, D heard after %.1f s more, and "
	      "P took the one it keeps again" % (took["p"], took["d"]), flush=True)


def main(argv):
	if len(argv) != 2:
		print("usage: live_started_again.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		h = hosts(os.path.abspath(argv[1]), scratch, sock_dir)
		try:
			h.root("d")
			h.join("d", "p")
			for w in WHO:
				h.start(w)
				h.does(w, "set setting host net/address 127.0.0.1 " + h.port[w])
			phase_a(h)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			for w, one in h.up.items():
				print("--- %s\n%s" % (w, one.log()[-3000:]), file=sys.stderr)
			return 1
		finally:
			for one in h.up.values():
				one.stop()
	print("livecheck: what others say of a host started again is so")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
