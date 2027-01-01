#!/usr/bin/env python3
"""A host stopped, started again or put back from a copy, and what the others go on
believing of it: `make livecheck`, secs 2303, 2304 and 2305.

D and P are two devices of one person; B and C are two other people's hosts.

    a  P, put back to a copy from before it took a file, says within 20 s that it has
       not got it, where its own words of before told both devices that it had; what the
       file is called stays. Of two files P takes again what it keeps
       (`library/keep`), and says so again once it is there. Started again, or started
       without its files' disk, it takes nothing back
    b  B, its program killed in a call that D speaks in, is gone from it within 45 s,
       though D goes on speaking, whichever of the two had called
    c  and where B is started again, D's call is over within 20 s
    d  a call of three goes on between two when the third's program is killed, and is
       over when one of the two hangs up
    e  the first edit of a shared note after the sharer was started again is at the
       contact within 15 s, as a later one is, and the contact's client hears
       `event note` of it
    f  a first line written to P's person while P is off: a client at P that lists the
       conversation at each event shows the line's words, whatever came first
    g  a client at P that reads a note at each `event note` shows its text

Against a daemon from before these, a: both said P held the file for as long as it was
watched; b and c: D held the call up for ever; d: it stood with nobody in it; e: 26 and
31 s; f: one time in five the line stood empty; g: the text came after the event.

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
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 840.0

WHO = ("d", "p", "b", "c")
FILES = "files"  # of a store, where its files lie
PASSES = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ paired, ([1-9]\d*) host\(s\) "
                    r"to deliver to")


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


class client:
	"""One that waits for events and reads `line` again at each that says `subject`."""

	def __init__(self, sock, subject, line):
		self.sock, self.subject, self.line = sock, ("event %s " % subject).encode(), line
		self.events = 0
		self.shown = ask(sock, line)
		self.s = socket.socket(socket.AF_UNIX)
		self.s.connect(sock)
		self.s.sendall(b"get events\n")
		threading.Thread(target=self.follow, daemon=True).start()
		time.sleep(0.3)

	def follow(self):
		buf = b""
		while True:
			try:
				got = self.s.recv(4096)
			except OSError:
				return
			if not got:
				return
			buf += got
			while b"\n" in buf:
				word, buf = buf.split(b"\n", 1)
				if word.startswith(self.subject):
					try:
						self.shown = ask(self.sock, self.line)
					except OSError:
						return
					self.events += 1

	def close(self):
		self.s.close()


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

	def befriend(self, a, b):
		card = self.does(b, "get card n" + b).split(" ", 1)[1]
		self.does(a, "add contact n%s %s" % (b, card))
		until("%s never kept %s's request" % (b, a),
		      lambda: self.ask(b, "grant request %s n%s" % (self.key[a], a)) == "ok")

	def calls(self, w):
		rows = self.ask(w, "list call").split()
		return {r.split(",")[0]: r.split(",")[1] for r in rows[2:]} if rows[:1] == ["ok"] else {}

	def speak(self, who, call, within, over):
		"""`who` speak in `call`, four frames a second, until `over()`: after how long, or None."""
		began, n = time.monotonic(), 0
		while time.monotonic() - began < within:
			if over():
				return time.monotonic() - began
			n += 1
			for w in who:
				self.ask(w, "add frame %s 1 %d %d 0 1 ab" % (call, n, n * 20))
			time.sleep(0.25)
		return None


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


def rung(h, tag, callees):
	call = h.does("d", "add call %s audio" % ",".join("n" + w for w in callees)).split()[1]
	for w in callees:
		until("%s: %s never held the ring" % (tag, w.upper()), lambda: h.calls(w).get(call) == "ringing-in")
		h.does(w, "set call %s answer" % call)
		until("%s: D never heard %s answer" % (tag, w.upper()),
		      lambda: ("%d," % (callees.index(w) + 1)) in h.ask("d", "get call %s participants" % call)
		      and h.calls("d").get(call) == "up")
	if h.speak(["d"] + list(callees), call, 4.0, lambda: call not in h.calls("d")) is not None:
		raise failed("%s: the call did not last" % tag)
	return call


def phases_bcd(h):
	"""A call whose end is gone."""
	call = rung(h, "b", ["b"])
	h.kill("b")
	took = h.speak(["d"], call, 45.0, lambda: call not in h.calls("d"))
	if took is None or h.ask("d", "get call " + call) != "ok ended gone":
		raise failed("b: B killed, and 45 s on D says of its call %r" % h.ask("d", "get call " + call))
	if took < 25.0:
		raise failed("b: D let a call go after %.1f s, which a short outage would end too" % took)
	h.start("b")
	# AND WHERE THE ONE WHO PLACED IT IS GONE, the end that answered speaking on.
	until("b: B, started again, knew D no more", lambda: h.ask("b", "list message nd").startswith("ok"))
	call = h.does("b", "add call nd audio").split()[1]
	until("b: D never held B's ring", lambda: h.calls("d").get(call) == "ringing-in")
	h.does("d", "set call %s answer" % call)
	until("b: B never heard D answer", lambda: h.calls("b").get(call) == "up")
	if h.speak(["d", "b"], call, 4.0, lambda: call not in h.calls("d")) is not None:
		raise failed("b: the call B placed did not last")
	h.kill("b")
	back = h.speak(["d"], call, 45.0, lambda: call not in h.calls("d"))
	if back is None or back < 25.0:
		raise failed("b: B, which had called, killed, and D says of its call %r after %s s" % (h.ask("d", "get call " + call), back))
	print("livecheck: b: B killed in a call, D speaking on was told after %.1f s, and after %.1f s where B had called"
	      % (took, back), flush=True)
	h.start("b")

	call = rung(h, "c", ["b"])
	h.kill("b")
	h.start("b")
	took = h.speak(["d"], call, 20.0, lambda: call not in h.calls("d"))
	if took is None:
		raise failed("c: B started again knows nothing of the call, and D holds it up 20 s on")
	print("livecheck: c: B killed and started again, D's call was over after %.1f s" % took, flush=True)

	call = rung(h, "d", ["b", "c"])
	h.kill("b")
	if h.speak(["d", "c"], call, 42.0, lambda: call not in h.calls("d") or call not in h.calls("c")) is not None:
		raise failed("d: a call of three ended for the two that were left")
	h.does("c", "set call %s hangup" % call)
	took = h.speak(["d"], call, 10.0, lambda: call not in h.calls("d"))
	if took is None:
		raise failed("d: C hung up, B was killed, and D's call stands with nobody in it")
	print("livecheck: d: of three in a call one was killed, the others went on, and it was over %.1f s after the last "
	      "hung up" % took, flush=True)
	h.start("b")


def phase_e(h):
	note = h.does("b", "add note top shared-words").split()[1]
	h.does("b", "add share %s nd" % note)
	reads = "get shared nb %s text" % note
	until("e: D never had the shared note", lambda: h.ask("d", reads).startswith("ok"), 90.0)
	took = []
	for again in range(2):
		h.kill("b")
		h.start("b")
		time.sleep(12.0)
		shown = client(h.sock["d"], "note", reads)
		for k in range(2):
			word = "edit-%d-%d" % (again, k)
			h.does("b", "set note %s text %s" % (note, word))
			took.append(until("e: D never had edit %d after B's start" % (k + 1), lambda: word in h.ask("d", reads), 15.0)[0])
			until("e: a client at D that waits for events never showed edit %d" % (k + 1), lambda: word in shown.shown, 3.0)
			time.sleep(4.0)
		shown.close()
	print("livecheck: e: edits of a shared note after the sharer's start were at D in %s s"
	      % ", ".join("%.1f" % t for t in took), flush=True)


def phases_fg(h):
	empty = []
	for k, w in enumerate(("b", "c")):
		h.kill("p")
		h.does(w, "add message nd out %032x first-words-%s" % (0x50 + k, w))
		until("f: D never had %s's line" % w.upper(), lambda: "first-words" in h.ask("d", "list message n" + w))
		h.start("p")
		shown = client(h.sock["p"], "message", "list message n" + w)
		until("f: P never had the line", lambda: "first-words" in h.ask("p", "list message n" + w))
		try:
			until("f", lambda: "first-words" in shown.shown, 3.0)
		except failed:
			empty.append(w)
		shown.close()
	if empty:
		raise failed("f: a client at P showed a line with no words, whose words had come: from %s" % ", ".join(empty))
	print("livecheck: f: first lines came to P with their words, as a client saw them", flush=True)
	note = h.does("d", "add note top first").split()[1]
	reads = "get note %s text" % note
	until("g: P never had the note", lambda: h.ask("p", reads).startswith("ok"))
	for k in range(4):
		shown = client(h.sock["p"], "note", reads)
		h.does("d", "set note %s text words-%d" % (note, k))
		until("g: P never had the text", lambda: "words-%d" % k in h.ask("p", reads))
		until("g: a client at P never showed the text that had come, but %r" % shown.shown,
		      lambda: "words-%d" % k in shown.shown, 3.0)
		shown.close()
	print("livecheck: g: a note's text came to P, and a client that waits for events showed it", flush=True)


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_started_again.py PATH_TO_FUZZNETD [PHASES]", file=sys.stderr)
		return 2
	phases = argv[2] if len(argv) == 3 else "abcdefg"
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		h = hosts(os.path.abspath(argv[1]), scratch, sock_dir)
		try:
			for w in ("d", "b", "c"):
				h.root(w)
			h.join("d", "p")
			for w in WHO:
				h.start(w)
				h.does(w, "set setting host net/address 127.0.0.1 " + h.port[w])
			if "a" in phases:
				phase_a(h)
			if set(phases) - {"a"}:
				for w in ("b", "c"):
					h.befriend("d", w)
				for w in ("d", "b", "c"):
					h.up[w].wait_for(PASSES, "%s holding its contact's host" % w.upper(), within=200)
				for w in ("b", "c"):
					until("P never heard of its person's contact", lambda: h.ask("p", "list message n" + w).startswith("ok"), 120.0)
			if set(phases) & set("bcd"):
				phases_bcd(h)
			if "e" in phases:
				phase_e(h)
			if set(phases) & set("fg"):
				phases_fg(h)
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
