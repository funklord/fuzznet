#!/usr/bin/env python3
"""A call of several whose carrying device goes off, sec 2390.

    python3 tool/live_call_carried.py FAULTS_FUZZNETD FUZZNET [PHASE ...]
    python3 tool/live_call_carried.py FAULTS_FUZZNETD FUZZNET older=OLDER_FUZZNETD [PHASE ...]

ANN, BOB, CAT, DAN and EVE are five people in one group, each with a device of their own in a
network namespace of its own; BOB and CAT are no contacts of each other. Each speaks ten frames
a second into the call, and what each hears of each other is timed.

    a  ann rang the group and her device is killed: the others hear each other again within
       GAP_S, in the same call, with the numbers they had, and see that ann went out of it.
       Her program started again is offered her own call, and is in it again, as number 0
    b  ann's program stands still for 10 s, and for 40: the others go on, and ann is back in
       the same call by herself, nobody else ending it
    c  ann's device changes its address: nobody is cut off for longer than GAP_S
    d  ann leaves: who takes the call is handed it, with no gap to speak of; ann is offered it,
       carried by another, and comes back into it
    e  the network falls apart between ann and cat on one side and the rest on the other: each
       side goes on, and once it is whole there is one call again, all in it
    f  one in the call says it carries it while ann does: nobody goes there, and it is back
    g  one from before this falls out, and the others go on
    h  cat, who did not ring it, has eve, who was lost, rung into it again; not over and over,
       not once eve turned it down, which ann may, and not somebody who is not of it
    i  ann's program killed and started again at once: the others do not wait for its silence
    j  a call of contacts of ann's, no group's: the others go on, bob and cat too, who are no
       contacts and have keys with each other as members of one group
    o  who took it over hangs up: the others go on
    p  cut in two, who took it over leaves, and the next has it when the two meet: one call
       again, ann's
    q  dan rings a call and says that ann rang it: ann, started again since, is offered none; and
       with the id of a call of ann's that he was in, it is offered as dan's and not as ann's own
    r  cut in two, with two on one side: one of the two hangs up as the halves meet, and whichever
       it is, the other of them goes on in ann's
    s  ann leaves and comes back, and says that she carries the call as she did, and eve says so
       with her: nobody goes there
    k  bob, who blocked eve, is not who takes it over though the first in number, as
       eve would be out of it: cat does, and both are in it as they were in ann's. Nor
       is bob handed it where cat leaves. Bob's device says nothing of the call to eve's all the
       while, and not where it is the one that carries it on, as it reaches the most of the others
    l  fay and gus, contacts of ann's and dan's and never heard of by each other, are rung by
       ann: the two go on by dan's machine, which relays and is not in the call, and ann comes
       back to them; and where she leaves, one of them is handed it. Neither is told where the
       other is, and nothing is left of it afterwards
    t  as in l, and fay then lets no friend's machine carry for her: what they say stops going by it
    m  dan's relays nothing: the two do not hear each other, one of them not letting its address
       be told; both letting it, they go on. Ann's tells no address that is not one they said
       hello from
    n  gus, who blocked fay, makes no keys with them

A call's record afterwards, in the group's history of each: once, rung by ann, answered, and as
long as they were in it. BOUNDED FROM INSIDE as live_rejoin.py is. Exit 0 on a pass, 1 on a
failure, 2 where there can be no namespaces.
"""

import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_together  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 2500.0
WHO = ("ann", "bob", "cat", "dan", "eve")
# AND TWO OF NO GROUP, sec 2391, contacts of ann's and of dan's, who never heard of each other.
STRANGERS = ("fay", "gus")
ALL = WHO + STRANGERS
live_together.WHO = ALL
sh = live_together.sh
PORT = 48094
FOUND_S = 200.0
# THE FIRST TAKES IT AFTER 4 S, and the rest answer it in a moment: twice that, on a machine
# with other things to do.
GAP_S = 9.0


class talker:
	"""One person speaking and listening: ten frames a second each way."""

	def __init__(self, who, sock):
		self.who, self.sock = who, sock
		self.lock = threading.Lock()
		self.call, self.seq, self.at, self.on = None, 0, 0, True
		self.heard = {}  # whose -> when each frame of theirs was read
		threading.Thread(target=self.run, daemon=True).start()

	def into(self, call):
		with self.lock:
			self.call, self.at = call, 0

	def run(self):
		letter = ord(self.who[0])
		while True:
			time.sleep(0.1)
			with self.lock:
				call, at = self.call, self.at
			if not call or not self.on:
				continue
			self.seq += 1
			try:
				ask(self.sock, "add frame %s 1 %d %d 0 1 %02x" % (call, self.seq, 100 * self.seq, letter))
				got = ask(self.sock, "list frame %s %d" % (call, at)).split()
			except (OSError, failed, TimeoutError):
				continue
			if got[:1] != ["ok"]:
				continue
			now = time.monotonic()
			with self.lock:
				if self.call != call:
					continue
				for f in got[3:]:
					f = f.split(",")
					if f[0] == "1" and len(f) > 5:
						self.heard.setdefault(chr(int(f[5][:2], 16)), []).append(now)
				self.at = int(got[2]) + len(got) - 3

	def gap(self, whose, since):
		"""The longest silence of WHOSE here from SINCE on, and how long ago the last came."""
		with self.lock:
			at = [t for t in self.heard.get(whose[0], []) if t >= since - 0.5]
		now = time.monotonic()
		if not at:
			return now - since, now - since
		return max([b - a for a, b in zip(at, at[1:])] + [0.0]), now - at[-1]

	def came(self, whose, since):
		with self.lock:
			return sum(t >= since for t in self.heard.get(whose[0], []))


class party:
	def __init__(self, scratch, sock_dir, fuzznetd, older=()):
		class run:
			pass

		run.started, run.scratch, run.fuzznetd = [], scratch, fuzznetd
		self.run, self.sock_dir, self.started, self.stopped = run, sock_dir, {}, set()
		self.dirs = {k: os.path.join(scratch, k) for k in ALL}
		self.socks = {k: os.path.join(sock_dir, k) for k in ALL}
		self.older = dict(older)
		self.says = {}

	def until(self, what, test, within=30.0, every=0.2):
		end = time.monotonic() + within
		began = time.monotonic()
		while True:
			try:
				if test():
					return time.monotonic() - began
			except (OSError, IndexError):
				pass
			if time.monotonic() > end:
				raise failed("%s within %.0f s" % (what() if callable(what) else what, within))
			time.sleep(every)

	def does(self, who, line):
		said = ask(self.socks[who], line)
		if not said.startswith("ok"):
			raise failed("%s: %s: %s" % (who, line, said))
		return said.strip()

	def up(self, who, tag=None, tune=""):
		path = os.path.join(self.sock_dir, "in-" + who)
		with open(path, "w") as f:
			f.write("#!/bin/sh\nexec ip netns exec %s env FZN_MACHINE_ID=carried-%s %s %s \"$@\"\n"
			        % (who, who, tune, self.older.get(who, self.run.fuzznetd)))
		os.chmod(path, 0o755)

		class inside:
			fuzznetd, scratch, started = path, self.run.scratch, self.run.started

		self.started[who] = daemon(inside, tag or who, self.dirs[who], self.socks[who], extra=["--udp-port=%d" % PORT])

	def sig(self, who, what):
		os.kill(self.started[who].proc.pid, what)
		(self.stopped.add if what == signal.SIGSTOP else self.stopped.discard)(who)

	def log(self, who):
		return self.started[who].log()

	def meet(self, strangers=()):
		"""The world, each one's device, all contacts of each other but STRANGERS, one group of ann's."""
		live_together.world()
		for i, who in enumerate(ALL):
			os.mkdir(self.dirs[who])
			command(self.run, ["--fuzznet-dir=" + self.dirs[who], "--new-root"], None)
			self.up(who)
			self.does(who, "set setting host net/address 10.9.0.%d %d" % (i + 1, PORT))
			self.says[who] = talker(who, self.socks[who])
		self.key = {who: self.does(who, "get identity").split()[1] for who in ALL}
		self.user = {who: self.does(who, "get identity").split()[2] for who in ALL}
		pairs = [(a, b) for i, a in enumerate(WHO) for b in WHO[i + 1:] if {a, b} not in [set(s) for s in strangers]]
		pairs += [(a, b) for a in ("ann", "dan") for b in STRANGERS]
		for a, b in pairs:
			self.does(a, "add contact %s %s" % (b, self.does(b, "get card " + b).split(" ", 1)[1]))
		for a, b in pairs:
			self.until("%s was never asked by %s" % (b, a),
			           lambda: ask(self.socks[b], "grant request %s %s" % (self.key[a], a)).startswith("ok"), FOUND_S)
		for a, b in pairs:
			for x, y in ((a, b), (b, a)):
				self.until("%s never learned %s's device" % (x, y), lambda: self.key[y] in ask(self.socks[x], "list device " + y),
				           FOUND_S)
		self.group = self.does("ann", "add group cabin").split()[1]
		for who in WHO[1:]:
			self.does("ann", "add member cabin " + who)
		for who in WHO[1:]:
			self.until("%s never held the group with all in it" % who,
			           lambda: "cabin,%d," % len(WHO) in ask(self.socks[who], "list group"), FOUND_S)

	def state(self, who, call):
		for r in ask(self.socks[who], "list call").split()[2:]:
			f = r.split(",")
			if f[0] == call:
				return f[1]
		got = ask(self.socks[who], "get call " + call).split()
		return " ".join(got[1:]) if got[:2] == ["ok", "ended"] else "-"

	def ring(self, names, by="ann"):
		"""A call of those NAMES by BY, each other of whom answers and speaks."""
		whom = "@cabin" if set(names) == set(WHO) else ",".join(n for n in names if n != by)
		self.until("%s could not ring %s" % (by, whom), lambda: ask(self.socks[by], "list call history").startswith("ok"))
		call = self.does(by, "add call %s audio" % whom).split()[1]
		for who in names:
			if who != by:
				self.until("%s never rang" % who, lambda: self.state(who, call) == "ringing-in", 50.0)
				self.does(who, "set call %s answer" % call)
		for who in names:
			self.until("%s is not in the call" % who, lambda: self.state(who, call) == "up")
			self.says[who].into(call)
		for who in names:
			self.until(lambda: "%s does not hear everybody: %r" % (who, {w: self.says[who].came(w, 0) for w in names}),
			           lambda: all(self.says[who].came(w, time.monotonic() - 2.0) >= 5 for w in names if w != who), 40.0)
		return call

	def people(self, who, call):
		names = {k: n for n, k in self.user.items()}
		got = ask(self.socks[who], "get call %s people" % call).split()
		return {names.get(r.split(",")[4], "?"): int(r.split(",")[1]) for r in got[2:]} if got[:1] == ["ok"] else {}

	def standing(self, who):
		got = ask(self.socks[who], "list call standing").split()
		return {r.split(",")[0]: r.split(",")[1:] for r in got[2:]} if got[:1] == ["ok"] else {}

	def over(self, call):
		"""The call ended wherever it is, and nobody speaking."""
		for t in self.says.values():
			t.into(None)
		for who in ALL:
			if who in self.started and who not in self.stopped:
				ask(self.socks[who], "set call %s hangup" % call)
		for who in ALL:
			self.until("%s holds the call still" % who, lambda: self.state(who, call) not in ("up", "ringing-in", "ringing-out"), 45.0)

	def end(self):
		for who in list(self.stopped):
			self.sig(who, signal.SIGCONT)
		for d in self.started.values():
			d.stop()


def carrier(p, who, call):
	"""`get call CALL carrier` at WHO: (mine, index, turn, moved, since, before, rings)."""
	got = ask(p.socks[who], "get call %s carrier" % call).split()
	return got[1].split(",") if got[:1] == ["ok"] else None


def whole(p, call, names, since, gap=GAP_S, within=25.0, what="the call"):
	"""Those NAMES hear each other now, none silent to another for longer than GAP since SINCE."""
	p.until(lambda: "%s: not everybody hears everybody: %r" % (what, {w: [x for x in names if x != w and p.says[w].came(x, time.monotonic() - 1.0) < 3]
	                                                                   for w in names}),
	        lambda: all(p.says[w].came(x, time.monotonic() - 1.0) >= 3 for w in names for x in names if x != w), within)
	worst = max((p.says[w].gap(x, since)[0], w, x) for w in names for x in names if x != w)
	if worst[0] > gap:
		raise failed("%s: %s heard nothing of %s for %.1f s" % (what, worst[1], worst[2], worst[0]))
	return worst[0]


def one_carrier(p, call, names, which=None, what="the call"):
	"""One of NAMES carries it, and all of them say the same one."""
	def agreed():
		got = {w: carrier(p, w, call) for w in names}
		return None not in got.values() and len({g[1] for g in got.values()}) == 1 and sum(g[0] == "1" for g in got.values()) == 1

	p.until(lambda: "%s: no one carrier: %r" % (what, {w: carrier(p, w, call) for w in names}), agreed, 20.0)
	is_it = [w for w in names if carrier(p, w, call)[0] == "1"][0]
	if which and is_it not in which:
		raise failed("%s: %s carries it, not %r" % (what, is_it, which))
	return is_it


def once_kept(p, call, names, what):
	"""The call in the group's history of each, once: rung by ann, answered."""
	for who in names:
		rows = [r.split(",") for r in ask(p.socks[who], "list call history @cabin").split()[2:]]
		mine = [r for r in rows if r[0] == call]
		if len(mine) != 1 or mine[0][1] != ("out" if who == "ann" else "in") or mine[0][3] != "answered" or mine[0][6] != p.user["ann"]:
			raise failed("%s: %s keeps the call as %r" % (what, who, mine))


def killed(p):
	call = p.ring(WHO)
	rest, t0 = WHO[1:], time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, rest, t0, "a")
	by = one_carrier(p, call, rest, what="a")
	p.until("a: ann is said to be in it still", lambda: p.people("dan", call).get("ann") != 1)
	now = numbered(p, "dan", call)
	if any(now.get(w) != n for w, n in NUMBERS.items()):
		raise failed("a: the numbers were %r and are %r" % (NUMBERS, now))
	if carrier(p, by, call)[3] != "1" or carrier(p, by, call)[5] != p.user["ann"]:
		raise failed("a: %s says of who carries it %r" % (by, carrier(p, by, call)))
	print("live_call_carried: a: ann's device was killed: %s carries the call on, and nobody was silent to another for longer than "
	      "%.1f s" % (by, gap), flush=True)
	p.started["ann"].stop()
	p.up("ann", "ann-again")
	p.until("a: ann is not offered her call", lambda: call in p.standing("ann"), 60.0)
	# AS THE CALL OF WHOSE DEVICE SAYS SO: that it is ann's own is the word of another.
	if p.standing("ann")[call][1] != p.user[by]:
		raise failed("a: ann is offered it as %r" % p.standing("ann")[call])
	p.does("ann", "set call %s answer" % call)
	p.says["ann"].into(call)
	whole(p, call, WHO, time.monotonic(), what="a, ann back")
	if numbered(p, "dan", call).get("ann") != 0:
		raise failed("a: ann came back as another: %r" % numbered(p, "dan", call))
	p.over(call)
	once_kept(p, call, WHO, "a")


def numbered(p, who, call):
	"""The number of each in the call at WHO."""
	names = {k: n for n, k in p.user.items()}
	return {names.get(r.split(",")[4], "?"): int(r.split(",")[0]) for r in ask(p.socks[who], "get call %s people" % call).split()[2:]}


# WHO HAS WHICH NUMBER in a call that ann rings: as the group lists them.
NUMBERS = {}


def whole_after(p, call, names, since, what):
	"""As whole(), once the silence has begun."""
	p.until("%s: nobody was silent" % what, lambda: all(p.says[w].gap(x, since)[1] > 1.0 for w in names[:1] for x in names[1:]), 10.0, 0.05)
	return whole(p, call, names, since, what=what)


def stood_still(p):
	for s in (10.0, 40.0):
		call = p.ring(WHO)
		t0 = time.monotonic()
		p.sig("ann", signal.SIGSTOP)
		gap = whole_after(p, call, WHO[1:], t0, "b")
		while time.monotonic() < t0 + s:
			time.sleep(0.1)
		p.sig("ann", signal.SIGCONT)
		t1 = time.monotonic()
		whole(p, call, WHO, t1, gap=s + GAP_S, what="b, %.0f s" % s)
		back = time.monotonic() - t1
		one_carrier(p, call, WHO, WHO[1:], "b, %.0f s" % s)
		if [r for r in ask(p.socks["ann"], "list call").split()[2:]][1:]:
			raise failed("b: ann has more than one call: %r" % ask(p.socks["ann"], "list call"))
		print("live_call_carried: b: ann's program stood still for %.0f s: the others were silent to each other for %.1f s, and ann was in "
		      "it again after %.1f s" % (s, gap, back), flush=True)
		p.over(call)
		once_kept(p, call, WHO, "b")


def moved(p):
	call = p.ring(WHO)
	t0 = time.monotonic()
	sh("ip -n ann addr flush dev eth0", "ip -n ann addr add 10.9.0.77/24 dev eth0", "ip -n ann route replace default dev eth0")
	time.sleep(12.0)
	gap = whole(p, call, WHO, t0, what="c")
	print("live_call_carried: c: ann's device changed its address: nobody was silent for longer than %.1f s" % gap, flush=True)
	t0 = time.monotonic()
	sh("ip -n ann addr flush dev eth0", "ip -n ann addr add 10.9.0.1/24 dev eth0", "ip -n ann route replace default dev eth0")
	time.sleep(5.0)
	whole(p, call, WHO, t0, what="c, back")
	p.over(call)


def left(p):
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.says["ann"].into(None)
	p.does("ann", "set call %s leave" % call)
	p.until("d: ann is not offered the call, carried by another", lambda: p.standing("ann").get(call, [""] * 6)[5] == "0", 30.0)
	by = one_carrier(p, call, WHO[1:], what="d")
	gap = whole(p, call, WHO[1:], t0, gap=2.5, what="d")
	if carrier(p, by, call)[3] != "2":
		raise failed("d: %s says of who carries it %r" % (by, carrier(p, by, call)))
	p.does("ann", "set call %s leave" % call)  # the answer to the first lost, and said again
	p.does("ann", "set call %s hangup" % call)  # or in the other word for it
	if any(p.state(w, call) != "up" for w in WHO[1:]):
		raise failed("d: ann hung up a call she had left, and it is over for the others")
	p.does("ann", "set call %s answer" % call)
	p.says["ann"].into(call)
	whole(p, call, WHO, time.monotonic(), what="d, ann back")
	print("live_call_carried: d: ann left: %s was handed the call, nobody silent for longer than %.1f s, and ann came back" % (by, gap),
	      flush=True)
	p.over(call)
	once_kept(p, call, WHO, "d")


def cut(a, b, how):
	for x in a:
		for y in b:
			for n, m in ((x, y), (y, x)):
				sh("ip -n %s route %s blackhole 10.9.0.%d" % (n, how, WHO.index(m) + 1))


def apart(p):
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	near, far = ("ann", "cat"), ("bob", "dan", "eve")
	t0 = time.monotonic()
	cut(near, far, "add")
	try:
		gap = whole_after(p, call, far, t0, "e")
		whole(p, call, near, t0, what="e, ann's side")
		by = one_carrier(p, call, far, far, "e")
		time.sleep(4.0)
	finally:
		cut(near, far, "del")
	t1 = time.monotonic()
	whole(p, call, WHO, t1, gap=40.0, within=40.0, what="e, whole again")
	one_carrier(p, call, WHO, ("ann",), "e, whole again")
	print("live_call_carried: e: cut in two, %s carried the call on for three after %.1f s; whole again, all were in ann's after %.1f s"
	      % (by, gap, time.monotonic() - t1), flush=True)
	p.over(call)
	once_kept(p, call, WHO, "e")


def hijacked(p):
	p.started["dan"].stop()
	p.up("dan", "dan-takes", tune="FZN_TUNE_CALL_HIJACK_MS=12000")
	p.until("f: dan is not up", lambda: ask(p.socks["dan"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	t0 = time.monotonic()
	p.until("f: dan never took it", lambda: "is carried on by this host" in p.log("dan"), 40.0)
	p.until("f: nobody refused dan", lambda: any("heard here from who does" in p.log(w) for w in ("bob", "cat", "eve")), 10.0)
	one_carrier(p, call, WHO, ("ann",), "f")
	gap = whole(p, call, ("ann", "bob", "cat", "eve"), t0, gap=2.5, what="f")
	whole(p, call, WHO, t0, what="f, dan")
	for who in ("bob", "cat", "eve"):
		if "followed there" in "".join(p.log(who).split(call[:8])[1:]):
			raise failed("f: %s went with dan" % who)
	print("live_call_carried: f: dan said that it carries a call ann does: nobody went there, nobody silent for longer than %.1f s" % gap,
	      flush=True)
	p.over(call)
	p.started["dan"].stop()
	p.up("dan", "dan-well")
	p.until("f: dan is not up", lambda: ask(p.socks["dan"], "get identity").startswith("ok"))
	time.sleep(5.0)


def older(p, build):
	p.started["eve"].stop()
	if build:
		p.older["eve"] = build
	p.up("eve", "eve-older", tune="FZN_TUNE_CALL_OLDER=1")
	p.until("g: eve is not up", lambda: ask(p.socks["eve"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, ("bob", "cat", "dan"), t0, "g")
	p.until("g: eve, of a build from before, is in the call still", lambda: p.state("eve", call) not in ("up",), 45.0)
	whole(p, call, ("bob", "cat", "dan"), t0, what="g")
	print("live_call_carried: g: eve's build is from before: it falls out as it did, and the other three go on after %.1f s" % gap, flush=True)
	p.started["ann"].stop()
	p.up("ann", "ann-after-g")
	p.over(call)
	p.older.pop("eve", None)
	p.started["eve"].stop()
	p.up("eve", "eve-well")
	p.until("g: eve is not up", lambda: ask(p.socks["eve"], "get identity").startswith("ok"))
	time.sleep(5.0)


def rings(p, who, call, asks, seconds):
	"""How often WHO rings in SECONDS, while each of ASKS has them rung once a second."""
	n, was, end, at = 0, False, time.monotonic() + seconds, 0.0
	while time.monotonic() < end:
		if time.monotonic() >= at:
			at = time.monotonic() + 1.0
			for a in asks:
				ask(p.socks[a], "set call %s ring %s" % (call, p.user[who]))
		now = p.state(who, call) == "ringing-in"
		n, was = n + (now and not was), now
		time.sleep(0.2)
	return n


def brought(p):
	"""A minute between two rings at the word of another is twelve seconds here."""
	p.started["ann"].stop()
	p.up("ann", "ann-before-h", tune="FZN_TUNE_BRING_AGAIN_MS=12000")
	p.until("h: ann is not up", lambda: ask(p.socks["ann"], "get identity").startswith("ok"))
	p.does("eve", "set setting host call/ring 5s")
	time.sleep(5.0)
	call = p.ring(WHO)
	p.says["eve"].into(None)
	p.sig("eve", signal.SIGKILL)
	p.until("h: eve is said to be in it still", lambda: p.people("cat", call).get("eve") not in (1, None), 60.0)
	p.started["eve"].stop()
	p.up("eve", "eve-after-h")
	p.until("h: eve is not up", lambda: ask(p.socks["eve"], "get identity").startswith("ok"))
	if carrier(p, "cat", call)[6] != "1":
		raise failed("h: cat can ring %r" % carrier(p, "cat", call))
	p.until("h: cat could not have eve rung", lambda: ask(p.socks["cat"], "set call %s ring %s" % (call, p.user["eve"])).startswith("ok"), 10.0)
	p.until("h: eve never rang", lambda: p.state("eve", call) == "ringing-in", 20.0)
	p.until("h: eve rings for longer than they let it", lambda: p.state("eve", call) != "ringing-in", 15.0)
	again_n = rings(p, "eve", call, ("cat", "dan"), 9.0)
	if again_n:
		raise failed("h: eve, who did not answer, rang %d time(s) more at once, at the word of two in the call" % again_n)
	p.until("h: eve is never rung again", lambda: rings(p, "eve", call, ("cat",), 1.0) > 0, 25.0)
	p.does("eve", "set call %s decline" % call)
	again_n = rings(p, "eve", call, ("cat", "dan"), 20.0)
	if again_n:
		raise failed("h: eve turned it down, and rang %d time(s) more at the word of two in the call" % again_n)
	p.does("ann", "set call %s ring %s" % (call, p.user["eve"]))
	p.until("h: ann, who carries it, could not ring eve", lambda: p.state("eve", call) == "ringing-in", 20.0)
	p.does("eve", "set call %s answer" % call)
	p.says["eve"].into(call)
	whole(p, call, WHO, time.monotonic(), what="h")
	said = ask(p.socks["cat"], "set call %s ring %s" % (call, "ab" * 32))
	if said.startswith("ok"):
		raise failed("h: cat had a stranger rung: %r" % said)
	print("live_call_carried: h: cat had eve, who was lost, rung into ann's call again: not over and over, nor once eve turned it down",
	      flush=True)
	p.over(call)
	p.does("eve", "set setting host call/ring 45s")


def again(p):
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	p.started["ann"].stop()
	p.up("ann", "ann-at-once")
	gap = whole_after(p, call, WHO[1:], t0, "i")
	p.until("i: ann is not offered her call", lambda: call in p.standing("ann"), 60.0)
	print("live_call_carried: i: ann's program was started again at once: the others were silent for %.1f s" % gap, flush=True)
	p.over(call)


def hung_up(p):
	"""The device that took the call over is somebody's who hangs up, as they would any call. Bob's,
	where it is that, hands it to nobody, and carries it on with bob out of it, who hangs up again."""
	p.started["bob"].stop()
	p.up("bob", "bob-before-o", tune="FZN_TUNE_CALL_NO_HAND_OVER=1")
	p.until("o: bob is not up", lambda: ask(p.socks["bob"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	whole_after(p, call, WHO[1:], t0, "o")
	by = one_carrier(p, call, WHO[1:], what="o")
	rest = tuple(w for w in WHO[1:] if w != by)
	t0 = time.monotonic()
	p.says[by].into(None)
	p.does(by, "set call %s hangup" % call)
	p.until("o: %s hung up and is in it still" % by, lambda: p.state(by, call) != "up")
	ask(p.socks[by], "set call %s hangup" % call)  # and once more, as somebody whose first went unheard
	time.sleep(4.0)
	gap = whole(p, call, rest, t0, gap=2.5, what="o")
	print("live_call_carried: o: %s, whose device carried ann's call on, hung up: the other three were silent for %.1f s" % (by, gap), flush=True)
	p.started["ann"].stop()
	p.up("ann", "ann-after-o")
	p.over(call)
	p.started["bob"].stop()
	p.up("bob", "bob-after-o")
	p.until("o: bob is not up again", lambda: ask(p.socks["bob"], "get identity").startswith("ok"))
	time.sleep(5.0)


def apart_for_long(p):
	"""Cut in two, and the one that took it over leaves before the two meet: it is another's by then."""
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	near, far = ("ann", "eve"), ("bob", "cat", "dan")
	t0 = time.monotonic()
	cut(near, far, "add")
	try:
		whole_after(p, call, far, t0, "p")
		by = one_carrier(p, call, far, far, "p")
		two = tuple(w for w in far if w != by)
		time.sleep(FIRST_S)
		p.says[by].into(None)
		p.does(by, "set call %s leave" % call)
		p.until("p: %s carries it still" % by, lambda: p.standing(by).get(call, [""] * 6)[5] == "0", 30.0)
		then = one_carrier(p, call, two, what="p")
		whole(p, call, two, time.monotonic(), what="p, the two")
	finally:
		cut(near, far, "del")
	t1 = time.monotonic()
	whole(p, call, near + two, t1, gap=40.0, within=40.0, what="p, whole again")
	one_carrier(p, call, near + two, ("ann",), "p, whole again")
	print("live_call_carried: p: cut in two, %s and then %s carried it on; whole again, all were in ann's after %.1f s"
	      % (by, then, time.monotonic() - t1), flush=True)
	p.over(call)


def claimed(p):
	"""Dan rings a call and says of it that ann did; ann's program was started again since."""
	p.started["dan"].stop()
	p.up("dan", "dan-claims", tune="FZN_TUNE_CALL_NAMES_OTHER=1")
	p.until("q: dan is not up", lambda: ask(p.socks["dan"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(("ann",) + STRANGERS + ("dan",), by="dan")
	p.says["ann"].into(None)
	p.does("ann", "set call %s hangup" % call)
	back(p, "ann-claimed")
	end = time.monotonic() + 20.0
	while time.monotonic() < end:
		if call in p.standing("ann"):
			raise failed("q: ann is offered dan's call as their own: %r" % p.standing("ann")[call])
		time.sleep(0.5)
	if p.state("fay", call) != "up":
		raise failed("q: the call did not go on without ann")
	print("live_call_carried: q: dan said that ann rang dan's call: ann was offered nothing for it", flush=True)
	p.over(call)
	# AND BY THE ID OF ONE ANN DID RING.
	names = ("ann",) + STRANGERS + ("dan",)
	old = p.ring(names)
	p.over(old)
	p.started["dan"].stop()
	p.up("dan", "dan-claims-old", tune="FZN_TUNE_CALL_NAMES_OTHER=1 FZN_TUNE_CALL_ID=%d" % int(old, 16))
	p.until("q: dan is not up", lambda: ask(p.socks["dan"], "get identity").startswith("ok"))
	back(p, "ann-before-old")
	for who in STRANGERS:
		p.started[who].stop()
		p.up(who, who + "-before-old")
		p.until("q: %s is not up" % who, lambda: ask(p.socks[who], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(names, by="dan")
	if call != old:
		raise failed("q: dan's call is %s and not by the id of ann's, %s" % (call, old))
	p.says["ann"].into(None)
	p.does("ann", "set call %s hangup" % call)
	back(p, "ann-claimed-old")
	p.until("q: ann is not offered the call dan carries", lambda: call in p.standing("ann"), 30.0)
	if p.standing("ann")[call][1] != p.user["dan"]:
		raise failed("q: ann is offered a call of dan's as %r" % p.standing("ann")[call])
	print("live_call_carried: q: dan said so by the id of a call ann had rung: ann is offered it as dan's", flush=True)
	p.over(call)
	p.started["dan"].stop()
	p.up("dan", "dan-after-q")
	p.until("q: dan is not up again", lambda: ask(p.socks["dan"], "get identity").startswith("ok"))
	time.sleep(5.0)


def one_goes_as_they_meet(p):
	"""Cut in two, bob and cat on one side; and whole again, one of the two hangs up at once."""
	near, far = ("ann", "dan", "eve"), ("bob", "cat")
	for stays_on in (True, False):
		call = p.ring(WHO)
		time.sleep(FIRST_S)
		t0 = time.monotonic()
		cut(near, far, "add")
		try:
			p.until("r: nobody was silent", lambda: p.says["cat"].gap("ann", t0)[1] > 1.0, 10.0, 0.05)
			whole(p, call, far, t0, what="r, the two")
			by = one_carrier(p, call, far, far, "r")
			# THE THREE OF ANN'S HALF WAITED FOR NO MORE: that is 8 s.
			time.sleep(9.0)
			other = [w for w in far if w != by][0]
			was = len(p.log(by))
			# THE ONE WHO CARRIES IT STAYS, or goes and leaves the other, which has heard nothing
			# of ann's half by itself then.
			goes, stays = (other, by) if stays_on else (by, other)
			back_now = far if stays_on else (by,)
			cut(near, back_now, "del")
			far = tuple(w for w in far if w not in back_now)
			p.until("r: %s never heard of ann's half" % by, lambda: "is carried by %s as well" % p.key["ann"][:8] in p.log(by)[was:], 30.0, 0.02)
			p.says[goes].into(None)
			p.does(goes, "set call %s hangup" % call)
			if not stays_on:
				time.sleep(2.0)
		finally:
			cut(near, far, "del")
			far = ("bob", "cat")
		t1 = time.monotonic()
		whole(p, call, near + (stays,), t1, gap=40.0, within=40.0, what="r, %s gone as they met" % goes)
		one_carrier(p, call, near + (stays,), ("ann",), "r, %s gone" % goes)
		p.until("r: %s is not offered the call they left" % goes, lambda: call in p.standing(goes), 30.0)
		print("live_call_carried: r: %s, who %s it in the half of two, hung up as the halves met: %s was in ann's after %.1f s"
		      % (goes, "carried" if goes == by else "did not carry", stays, time.monotonic() - t1), flush=True)
		p.over(call)


def called_back(p):
	for who, n in (("ann", 1), ("eve", 2)):
		p.started[who].stop()
		p.up(who, who + "-calls-back", tune="FZN_TUNE_CALL_CALLS_BACK=%d" % n)
		p.until("s: %s is not up" % who, lambda: ask(p.socks[who], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	p.says["ann"].into(None)
	p.does("ann", "set call %s leave" % call)
	p.until("s: ann is not offered the call, carried by another", lambda: p.standing("ann").get(call, [""] * 6)[5] == "0", 30.0)
	by = one_carrier(p, call, ("bob", "cat", "dan"), what="s")
	p.does("ann", "set call %s answer" % call)
	p.says["ann"].into(call)
	whole(p, call, WHO, time.monotonic(), what="s, ann back")
	t0 = time.monotonic()
	p.until("s: nobody called the others back to ann's", lambda: "is carried by %s as well" % p.key["ann"][:8] in p.log(by), 20.0)
	time.sleep(12.0)
	if one_carrier(p, call, ("bob", "cat", "dan"), what="s") != by:
		raise failed("s: %s carried the call, and it is another's since ann called it back" % by)
	gap = whole(p, call, ("bob", "cat", "dan"), t0, gap=2.5, what="s")
	print("live_call_carried: s: ann, who had left it to %s, said that she carries the call, and eve with her: nobody went there, nobody "
	      "silent for longer than %.1f s" % (by, gap), flush=True)
	p.over(call)
	for who in ("ann", "eve"):
		p.started[who].stop()
		p.up(who, who + "-after-s")
		p.until("s: %s is not up again" % who, lambda: ask(p.socks[who], "get identity").startswith("ok"))
	time.sleep(5.0)


def no_group(p):
	names = ("ann", "bob", "cat", "dan")
	call = p.ring(names)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, names[1:], t0, "j")
	by = one_carrier(p, call, names[1:], what="j")
	row = [r.split(",") for r in ask(p.socks["cat"], "list call").split()[2:] if r.startswith(call)]
	if not row or row[0][3] != p.user["ann"]:
		raise failed("j: cat lists ann's call as %r" % row)
	print("live_call_carried: j: a call of no group: %s carries it on after %.1f s" % (by, gap), flush=True)
	p.started["ann"].stop()
	p.up("ann", "ann-after-j")
	p.over(call)


def blocked(p):
	"""Last, as the two are contacts no more. They have keys with each other yet, from a call before."""
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	p.over(call)
	time.sleep(4.0)
	out = subprocess.run([p.cli, "peer-block", "--name", p.user["eve"]], env=dict(os.environ, FUZZNET_NODE_SOCKET=p.socks["bob"]), capture_output=True, text=True, timeout=20)
	if out.returncode:
		raise failed("k: bob could not block eve: %r" % (out.stdout + out.stderr))
	p.started["bob"].stop()
	p.up("bob", "bob-before-k", tune="FZN_TUNE_CALL_LOG_SAID=1")
	p.until("k: bob is not up", lambda: ask(p.socks["bob"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, WHO[1:], t0, "k")
	by = one_carrier(p, call, WHO[1:], what="k")
	if by == "bob":
		raise failed("k: bob carries the call, whom eve, blocked, cannot reach")
	# AND WHO TOOK IT LEAVES AT ONCE: not handed to bob either.
	p.says[by].into(None)
	p.does(by, "set call %s leave" % call)
	time.sleep(3.0)
	whole(p, call, tuple(w for w in WHO[1:] if w != by), time.monotonic(), what="k, %s gone" % by)
	nothing_to_eve(p, "as one in it")
	print("live_call_carried: k: bob blocked eve: %s carries the call on after %.1f s, with both in it; bob's device said nothing of it to eve's" % (by, gap), flush=True)
	back(p, "ann-in-k")
	p.over(call)
	# AND WHERE IT IS BOB'S ALL THE SAME, as the others say that they reach fewer.
	for who in ("cat", "dan", "eve"):
		p.started[who].stop()
		p.up(who, who + "-reaches-one", tune="FZN_TUNE_CALL_REACHES=1")
		p.until("k: %s is not up" % who, lambda: ask(p.socks[who], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(WHO)
	time.sleep(FIRST_S + 5.0)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, ("bob", "cat", "dan"), t0, "k, bob's")
	one_carrier(p, call, ("bob", "cat", "dan"), ("bob",), "k, bob's")
	time.sleep(12.0)
	back(p, "ann-in-k-again")
	p.until("k: ann is not offered her call", lambda: call in p.standing("ann"), 60.0)
	p.over(call)
	time.sleep(3.0)
	nothing_to_eve(p, "carrying the call on")
	print("live_call_carried: k: bob's carries the call on after %.1f s, and it says nothing of it to eve's" % gap, flush=True)


def nothing_to_eve(p, what):
	"""Bob's device, which logs each word of a call it says and to whom, said some to the others."""
	said = {w: [ln.split("word ")[1].split()[0] for ln in p.log("bob").splitlines() if "of a call is said to " + p.key[w][:8] in ln]
	        for w in ("cat", "dan", "eve")}
	if not said["cat"] or not said["dan"] or said["eve"]:
		raise failed("k: bob's device, %s, said so many words of it to each, and to eve, who is blocked, those of kinds %r: %r"
		             % (what, said["eve"], {w: len(v) for w, v in said.items()}))


def back(p, tag):
	"""Ann's device, killed, up again."""
	p.started["ann"].stop()
	p.up("ann", tag)
	p.until("%s: ann is not up" % tag, lambda: ask(p.socks["ann"], "get identity").startswith("ok"))
	time.sleep(5.0)


def nothing_kept(p, call, what):
	"""Of a stranger in a call, once it is over: no contact, no device and no keys."""
	for who, other in (STRANGERS, STRANGERS[::-1]):
		log = p.log(who)
		if "keys with %s, no contact, for call %s" % (p.key[other][:8], call[:8]) in log:
			p.until("%s: %s keeps the keys made for the call" % (what, who),
			        lambda: "call %s is over: the keys made for it with %s are gone" % (call[:8], p.key[other][:8]) in p.log(who), 60.0)
		for verb in ("list contact", "list device", "list request"):
			if p.key[other] in ask(p.socks[who], verb) or p.user[other] in ask(p.socks[who], verb):
				raise failed("%s: %s holds %s after the call: %r" % (what, who, other, ask(p.socks[who], verb)))


def told_where(p, call):
	"""Whether ann's device passed on where one of the two is."""
	return [ln for ln in p.log("ann").splitlines() if "keys for call " + call[:8] in ln and "with where it is" in ln]


def strangers(p):
	p.does("dan", "set setting host relay/enabled 1")
	names = ("ann",) + STRANGERS
	call = p.ring(names)
	time.sleep(FIRST_S)
	if told_where(p, call):
		raise failed("l: where they are was told, with a relay that both know")
	# ONE WHO GOES OUT OF IT, whom no list names any more: no keys with them are kept.
	p.does("gus", "set call %s hangup" % call)
	p.says["gus"].into(None)
	p.until("l: gus is gone, and fay keeps the keys made with them", lambda: "call %s no more: the keys made" % call[:8] in p.log("fay"), 20.0)
	p.until("l: gus is not offered the call", lambda: call in p.standing("gus"), 20.0)
	p.does("gus", "set call %s answer" % call)
	p.says["gus"].into(call)
	whole(p, call, names, time.monotonic(), what="l, gus back")
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, STRANGERS, t0, "l")
	by = one_carrier(p, call, STRANGERS, what="l")
	print("live_call_carried: l: two of no group and no contacts of each other: %s carries the call on after %.1f s, by the machine of "
	      "somebody both know" % (by, gap), flush=True)
	back(p, "ann-in-l")
	p.until("l: ann is not offered her call", lambda: call in p.standing("ann"), 60.0)
	p.does("ann", "set call %s answer" % call)
	p.says["ann"].into(call)
	whole(p, call, names, time.monotonic(), what="l, ann back")
	# AND ONE OF THE TWO, who is no contact of who carries it, goes out of it and comes back.
	gone = [w for w in STRANGERS if w != by][0]
	p.does(gone, "set call %s hangup" % call)
	p.says[gone].into(None)
	p.until("l: %s is not offered the call they left" % gone, lambda: call in p.standing(gone), 20.0)
	p.does(gone, "set call %s answer" % call)
	p.says[gone].into(call)
	whole(p, call, names, time.monotonic(), what="l, %s back" % gone)
	p.over(call)
	nothing_kept(p, call, "l")
	# AND WHERE SHE LEAVES, it is handed to one of them.
	call = p.ring(names)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.does("ann", "set call %s leave" % call)
	p.says["ann"].into(None)
	p.until("l: neither was handed the call", lambda: any((carrier(p, w, call) or "0")[0] == "1" for w in STRANGERS), 20.0)
	gap = whole(p, call, STRANGERS, t0, what="l, left")
	print("live_call_carried: l: ann left it, and it was handed to one of the two: silent for %.1f s" % gap, flush=True)
	p.over(call)
	nothing_kept(p, call, "l, left")


def by_no_friend(p):
	"""Fay lets no friend carry for her any more, as the two go on by dan's machine."""
	p.does("dan", "set setting host relay/enabled 1")
	names = ("ann",) + STRANGERS
	call = p.ring(names)
	time.sleep(FIRST_S)
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	whole_after(p, call, STRANGERS, t0, "t")
	p.does("fay", "set setting host relay/by-friends off")
	p.until("t: fay's goes on through a friend's machine, and lets none carry", lambda: "says in call %s goes through" % call[:8] in p.log("fay"), 15.0)
	t1 = time.monotonic()
	time.sleep(4.0)
	if p.says["fay"].came("gus", t1 + 1.5) or p.says["gus"].came("fay", t1 + 1.5):
		raise failed("t: the two hear each other through a machine that fay lets carry nothing")
	p.does("fay", "set setting host relay/by-friends on")
	print("live_call_carried: t: fay lets no friend carry any more: nothing of the call goes by dan's machine %.1f s on" % (time.monotonic() - t1), flush=True)
	back(p, "ann-after-t")
	p.over(call)
	nothing_kept(p, call, "t")


def no_way(p):
	p.does("dan", "set setting host relay/enabled 0")
	names = ("ann",) + STRANGERS
	p.does("fay", "set setting host call/address-to-strangers on")
	call = p.ring(names)
	time.sleep(FIRST_S)
	if told_where(p, call):
		raise failed("m: one of the two let its address be told, and it was, or the other's")
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	time.sleep(2.0 * GAP_S)
	if any(p.says[w].came(x, t0 + 3.0) for w, x in (STRANGERS, STRANGERS[::-1])):
		raise failed("m: the two hear each other, by a way nobody let them have")
	ended = {w: p.until("m: %s is in the call still, with nobody" % w, lambda: p.state(w, call) != "up", 60.0) for w in STRANGERS}
	print("live_call_carried: m: with no machine that both know, and one of them not telling where it is, the call is over after %.0f s: %r"
	      % (time.monotonic() - t0, {w: p.state(w, call) for w in ended}), flush=True)
	back(p, "ann-in-m")
	p.over(call)
	nothing_kept(p, call, "m")
	p.does("gus", "set setting host call/address-to-strangers on")
	# ONE THAT HEARD NO HELLO of theirs, as of those who come by a relay, says no address.
	p.started["ann"].stop()
	p.up("ann", "ann-hears-no-hello", tune="FZN_TUNE_HELLOS_UNHEARD=1")
	p.until("m: ann is not up", lambda: ask(p.socks["ann"], "get identity").startswith("ok"))
	time.sleep(5.0)
	call = p.ring(names)
	time.sleep(FIRST_S + 5.0)
	if told_where(p, call):
		raise failed("m: ann's told an address as where one of them is, and had no word from there but the call's")
	p.over(call)
	back(p, "ann-before-told")
	call = p.ring(names)
	time.sleep(FIRST_S + 5.0)
	if not told_where(p, call):
		raise failed("m: both let it be told where they are, and ann's told neither")
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	gap = whole_after(p, call, STRANGERS, t0, "m")
	print("live_call_carried: m: both let it be told, and the call goes on between their devices after %.1f s" % gap, flush=True)
	back(p, "ann-after-m")
	p.over(call)
	nothing_kept(p, call, "m, told")
	for who in STRANGERS:
		p.does(who, "set setting host call/address-to-strangers off")


def not_let(p):
	"""Last, as gus blocks fay."""
	p.does("dan", "set setting host relay/enabled 1")
	out = subprocess.run([p.cli, "peer-block", "--name", p.user["fay"]], env=dict(os.environ, FUZZNET_NODE_SOCKET=p.socks["gus"]), capture_output=True, text=True, timeout=20)
	if out.returncode:
		raise failed("n: gus could not block fay: %r" % (out.stdout + out.stderr))
	call = p.ring(("ann",) + STRANGERS)
	p.until("n: gus was never asked for keys", lambda: "asks for keys in call %s" % call[:8] in p.log("gus"), FIRST_S + 10.0)
	if "no contact, for call " + call[:8] in p.log("gus") + p.log("fay"):
		raise failed("n: gus has keys with fay, whom they blocked")
	t0 = time.monotonic()
	p.sig("ann", signal.SIGKILL)
	time.sleep(2.0 * GAP_S)
	if any(p.says[w].came(x, t0 + 3.0) for w, x in (STRANGERS, STRANGERS[::-1])):
		raise failed("n: gus hears fay, whom they blocked, or fay gus")
	print("live_call_carried: n: gus blocked fay: no keys between them, and the call ends with ann's device as it did", flush=True)
	back(p, "ann-after-n")
	p.over(call)


# THE DEVICES HAVE SAID TO EACH OTHER that they are here, twelve seconds in.
FIRST_S = 15.0
PHASES = {"a": killed, "b": stood_still, "c": moved, "d": left, "e": apart, "f": hijacked, "g": older, "h": brought, "i": again, "j": no_group,
          "l": strangers, "t": by_no_friend, "m": no_way, "o": hung_up, "p": apart_for_long, "q": claimed, "r": one_goes_as_they_meet,
          "s": called_back, "k": blocked, "n": not_let}


def main(argv):
	if len(argv) < 3:
		print("usage: live_call_carried.py PATH_TO_FAULTS_FUZZNETD PATH_TO_FUZZNET [older=PATH] [PHASE ...]", file=sys.stderr)
		return 2
	if not inside(argv, "FZN_LIVE_CALL_CARRIED_IN"):
		print("live_call_carried: no namespaces can be made here", file=sys.stderr)
		return 2
	build = [a[6:] for a in argv[3:] if a.startswith("older=")]
	chosen = [a for a in argv[3:] if a in PHASES] or list(PHASES)
	with tempfile.TemporaryDirectory(prefix="fzn-carried.") as scratch, tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		p = party(scratch, sock_dir, os.path.abspath(argv[1]))
		p.cli = os.path.abspath(argv[2])
		at = None
		try:
			p.meet(strangers=(("bob", "cat"),))
			for i, who in enumerate(WHO):
				NUMBERS[who] = i
			for at in chosen:
				PHASES[at](*((p, build[0] if build else None) if at == "g" else (p,)))
				time.sleep(4.0)
		except failed as e:
			if os.environ.get("KEEP_LOGS"):
				for who in p.started:
					with open(os.path.join(os.environ["KEEP_LOGS"], who + ".log"), "w") as f:
						f.write(p.log(who))
			print("live_call_carried: FAILED in %s: %s" % (at, e), file=sys.stderr)
			for who in p.started:
				lines = [ln[11:23] + ln.split("fuzznetd", 1)[-1][:230] for ln in p.log(who).splitlines() if "node/call" in ln]
				print("  %s said of its calls:\n    %s" % (who, "\n    ".join(lines[-25:])), file=sys.stderr)
			return 1
		finally:
			p.end()
	print("live_call_carried: passed")
	return 0


def inside(argv, name):
	"""In namespaces of an ordinary user's own: True there; None where there can be none."""
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if name in os.environ:
		return True
	try:
		made = subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
		                      capture_output=True, timeout=20).returncode == 0
	except (OSError, subprocess.TimeoutExpired):
		made = False
	if not made:
		return None
	os.environ[name] = "1"
	live_trim.leave_nothing()
	os.execvp("unshare", ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
	                      os.path.abspath(argv[0])] + argv[1:])


if __name__ == "__main__":
	sys.exit(main(sys.argv))
