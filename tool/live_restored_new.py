#!/usr/bin/env python3
"""A phone put back from a backup of before another device joined, and that device: sec 2380.

    python3 tool/live_restored_new.py FUZZNETD_WITH_FAULTS [OLDER_FUZZNETD again|laptop]

Over loopback, each daemon a machine of its own, three homes at once. In each a phone founds
the estate and is backed up, a laptop joins it after that, and the phone is lost and put back
on another machine at the same address.

    a  the two alone, nobody else knowing both. The laptop shows who it is, and what it alone
       holds reaches the phone in under 90 s: a setting of its own, and a setting and a note
       that the lost phone wrote after its backup. The note is of a line that the phone put
       back has written beside by then: it starts again to take its own in, and both have both
       once the laptop is served. Not for two rounds, and then what the phone writes reaches it
    b  a tablet was there before the backup, and the laptop, stolen, has been taken out since,
       which it has not heard. The phone put back takes it for one of its own, the tablet
       being off, and gives it nothing: not what it writes, in the two rounds. The tablet
       comes back within them, and the laptop is out, for good
    c  the tablet, known to the backup, is the one stolen and taken out, as the laptop alone
       has heard: the phone put back hears it from the laptop, and the tablet is out
    d  the phone put back on another address of its network, in network namespaces as
       `live_root_moved` has: the laptop finds it there. Skipped where none can be made

With a second daemon and who runs it, phase a alone with the phone put back, or the laptop, an
older build: the two do not meet, as before, and neither falls over.

BOUNDED FROM INSIDE: one deadline, each daemon gone with this script.
Exit 0 on a pass, 1 on a failure.
"""

import concurrent.futures
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 640.0
WHO = ("phone", "tablet", "laptop", "again")
IN = "FZN_LIVE_RESTORED_NEW_IN"
PORT = 39880
# TWO ROUNDS, as the daemon counts them from its start.
ROUNDS = 130.0
STARTS = threading.Lock()


class home:
	"""One person's devices: daemons by name, in a scratch of their own."""

	def __init__(self, name, scratch, sock_dir, fuzznetd, base, older=None, old=None, spaces=False):
		class run:
			pass

		self.run, self.name, self.old, self.older, self.spaces = run, name, old, older, spaces
		run.scratch = os.path.join(scratch, name)
		os.mkdir(run.scratch)
		run.started = []
		self.fuzznetd = fuzznetd
		self.sock_dir = sock_dir
		self.port = {w: (PORT if spaces else base + i) for i, w in enumerate(WHO)}
		self.port["again"] = self.port["phone"]
		self.at = {w: "192.0.2.%d" % (10 * (i + 1)) if spaces else "127.0.0.1" for i, w in enumerate(WHO)}
		self.up = {}
		self.backup = os.path.join(run.scratch, "one.fzb")

	def sock(self, who):
		return os.path.join(self.sock_dir, self.name + "-" + who)

	def said(self, who, line):
		return ask(self.sock(who), line).strip()

	def does(self, who, line):
		got = self.said(who, line)
		if not got.startswith("ok"):
			raise failed("%s: the %s answered %r to %r" % (self.name, who, got[:200], line[:80]))
		return got

	def key(self, who):
		return self.does(who, "get identity").split()[1]

	def until(self, what, test, within=60.0):
		begun = time.monotonic()
		while True:
			try:
				if test():
					return time.monotonic() - begun
			except (OSError, IndexError):
				pass
			if time.monotonic() > begun + within:
				raise failed("%s: %s, in %.0f s" % (self.name, what, within))
			time.sleep(0.2)

	def start(self, who, root=False):
		store = os.path.join(self.run.scratch, who)
		# ONE AT A TIME: the machine's name is this process's.
		with STARTS:
			os.environ["FZN_MACHINE_ID"] = "new-%s-%s" % (self.name, who)
			program = self.older if self.old == who else self.fuzznetd
			if not os.path.isdir(store):
				os.mkdir(store)
				self.run.fuzznetd = program
				if root:
					command(self.run, ["--fuzznet-dir=" + store, "--new-root"], None)
			if self.spaces:
				path = os.path.join(self.sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, program))
				os.chmod(path, 0o700)
				program = path
			self.run.fuzznetd = program
			self.up[who] = daemon(self.run, who, store, self.sock(who), extra=["--udp-port=%d" % self.port[who]])
		self.until("the %s never answered" % who, lambda: self.said(who, "get identity").startswith("ok"))

	def says_where(self, who):
		self.until("the %s took no address" % who,
		           lambda: self.said(who, "set setting host net/address %s %d" % (self.at[who], self.port[who])) == "ok")

	def joins(self, who):
		root = self.does("phone", "get identity").split()[2]
		self.start(who)
		code = self.does("phone", "add invite delegable").split()[1]
		self.until("the %s never asked to join" % who, lambda: self.said(who, "add join " + code).startswith("ok"))
		self.until("the %s never joined" % who, lambda: self.does(who, "get identity").split()[2] == root)
		self.says_where(who)

	def has(self, who, word, value, host=None):
		return value in self.said(who, "get setting %s app/%s" % ("host=" + host if host else "estate", word)).split()

	def notes(self, who, *titles):
		"""Whether `who` lists each of `titles`, once."""
		got = self.said(who, "list note top")
		return all(got.count(t) == 1 for t in titles)

	def founded(self, others=()):
		"""The phone and `others`, and the backup of the phone; then the laptop."""
		self.start("phone", root=True)
		self.says_where("phone")
		for who in others:
			self.joins(who)
			self.until("the phone never had the %s for its own" % who,
			           lambda: self.key(who) in self.said("phone", "list sibling"))
			self.does("phone", "set setting estate app/there " + who)
			self.until("the %s has nothing of the phone's" % who, lambda: self.has(who, "there", who), 90.0)
		self.does("phone", "add note top early")
		self.does("phone", "put backup-file %s correct%%20horse" % self.backup)
		self.until("no backup was made", lambda: os.path.exists(self.backup))
		# AN ACT OF THE PHONE'S AFTER IT, in its own stream, and the laptop's joining.
		self.joins("laptop")
		for who in ("laptop",) + tuple(others):
			self.until("the %s never had the laptop for one of them" % who,
			           lambda: who == "laptop" or self.key("laptop") in self.said(who, "list sibling"), 150.0)
		self.does("phone", "set setting estate app/late after_the_backup")
		self.until("the laptop never had what the phone wrote last", lambda: self.has("laptop", "late", "after_the_backup"), 90.0)
		self.does("phone", "add note top late")
		self.until("the laptop never had the phone's notes", lambda: self.notes("laptop", "early", "late"), 90.0)

	def put_back(self):
		self.start("again")
		self.does("again", "put restore %s correct%%20horse" % self.backup)
		self.until("the phone was never put back",
		           lambda: self.does("again", "get identity").split()[1:3] == [self.root, self.root])
		return time.monotonic()

	def lost(self):
		self.root = self.key("phone")
		self.up["phone"].stop()

	def knows(self, who, which):
		"""Whether `who` has the host `which` for one of its own: out, it says so, or lists it no more."""
		return any(row.startswith(which) and ",out," not in row for row in self.said(who, "list sibling").split()[1:])

	def stop(self):
		for d in self.up.values():
			d.stop()


def writes_when_it_may(h, who, line, within=60.0):
	"""Done at a host that may be starting again, or catching up."""
	h.until("the %s never took %r" % (who, line), lambda: h.said(who, line).startswith("ok"), within)


def two_alone(h):
	h.founded()
	laptop = h.key("laptop")
	h.lost()
	h.does("laptop", "set setting host app/alone only_here")
	since = h.put_back()
	# ANOTHER LINE THAN THE ONE IT LOST, from the same place in its journal: written before the laptop
	# shows itself, which stands still for it.
	held = h.up["laptop"].proc
	held.send_signal(signal.SIGSTOP)
	try:
		writes_when_it_may(h, "again", "add note top apart")
	finally:
		held.send_signal(signal.SIGCONT)
	if h.old:
		time.sleep(200.0)
		if h.knows("again", laptop) or h.has("again", "alone", "only_here", laptop):
			raise failed("a: with an older %s the two met: this looks at nothing" % h.old)
		for who in ("again", "laptop"):
			h.does(who, "status")
		return "a: an older %s does not meet the other, as before, and both are there" % h.old
	h.until("the phone put back never had what the laptop alone holds",
	        lambda: h.has("again", "alone", "only_here", laptop), 90.0)
	took = time.monotonic() - since
	h.until("nor what it wrote itself after its backup", lambda: h.has("again", "late", "after_the_backup"), 90.0)
	late = time.monotonic() - since
	# ITS OWN LINE MENDED WHILE THE LAPTOP WAITS: whom the lost phone took out may be in it alone.
	h.until("the phone put back never took back what it wrote beside its own line",
	        lambda: "taken back to where it was restored" in h.up["again"].log(), 60.0)
	writes_when_it_may(h, "again", "set setting estate app/new from_the_phone")
	h.until("the laptop never had what the phone wrote once back", lambda: h.has("laptop", "new", "from_the_phone"), 260.0)
	served = time.monotonic() - since
	if served < ROUNDS - 15.0:
		raise failed("a: the laptop was served after %.0f s, before another had its time to say that it is taken out" % served)
	# A NOTE IS READ BY ITS KEY, which goes both ways in one talk, so not before the laptop is served.
	h.until("the phone put back never had its own notes of after the backup, beside what it wrote since",
	        lambda: h.notes("again", "early", "late", "apart"), 120.0)
	h.until("the laptop never had the phone's notes of since, or has one twice", lambda: h.notes("laptop", "early", "late", "apart"), 90.0)
	noted = time.monotonic() - since
	h.does("laptop", "set setting host app/alone and_again")
	h.until("the two do not go on together", lambda: h.has("again", "alone", "and_again", laptop), 90.0)
	return ("a: two alone: the phone put back had what the laptop holds after %.1f s, and what it wrote itself before it was lost "
	        "after %.1f s; the laptop had what it writes after %.0f s, and both had every note after %.0f s" % (took, late, served, noted))


def newcomer_stolen(h):
	h.founded(("tablet",))
	laptop = h.key("laptop")
	h.up["laptop"].stop()
	h.does("phone", "revoke peer " + laptop)
	h.until("the tablet never heard that the laptop is taken out", lambda: not h.knows("tablet", laptop), 120.0)
	h.up["tablet"].stop()
	h.lost()
	h.start("laptop")
	since = h.put_back()
	h.until("the stolen laptop never showed itself, and this looks at nothing", lambda: h.knows("again", laptop), 90.0)
	writes_when_it_may(h, "again", "set setting estate app/secret not_for_a_thief")
	end = since + 30.0
	while time.monotonic() < end:
		if h.has("laptop", "secret", "not_for_a_thief"):
			raise failed("b: the stolen laptop had what the phone wrote %.0f s after it was put back" % (time.monotonic() - since))
		time.sleep(0.5)
	h.start("tablet")
	h.until("the phone put back never heard from the tablet that the laptop is taken out", lambda: not h.knows("again", laptop), 90.0)
	took = time.monotonic() - since
	# PAST THE TWO ROUNDS, and a start of its own, and what it shows still.
	end = time.monotonic() + ROUNDS + 70.0
	while time.monotonic() < end:
		for who in ("again", "tablet"):
			if h.knows(who, laptop):
				raise failed("b: the %s has the stolen laptop for one of its own again" % who)
		if h.has("laptop", "secret", "not_for_a_thief"):
			raise failed("b: the stolen laptop had what the phone wrote")
		time.sleep(1.0)
	h.until("the tablet never had it either, and this looked at nothing", lambda: h.has("tablet", "secret", "not_for_a_thief"), 90.0)
	return "b: a stolen laptop that shows itself is given nothing, and is out for good once the tablet said so, %.0f s in" % took


def known_stolen(h):
	h.founded(("tablet",))
	tablet, laptop = h.key("tablet"), h.key("laptop")
	h.up["tablet"].stop()
	h.does("phone", "revoke peer " + tablet)
	h.until("the laptop never heard that the tablet is taken out", lambda: not h.knows("laptop", tablet), 120.0)
	h.lost()
	since = h.put_back()
	# LOST IN THE MIDDLE OF A ROUND of the laptop's, which it had answered: the next finds it silent, and
	# it is shown who the laptop is as the one after begins.
	h.until("the phone put back never knew the laptop", lambda: h.knows("again", laptop), 150.0)
	h.until("the phone put back never heard from the laptop that the tablet is taken out",
	        lambda: not h.knows("again", tablet), 90.0)
	took = time.monotonic() - since
	h.start("tablet")
	writes_when_it_may(h, "again", "set setting estate app/secret not_for_a_thief")
	h.until("the laptop never had what the phone wrote once back", lambda: h.has("laptop", "secret", "not_for_a_thief"), 260.0)
	if h.knows("again", tablet) or h.has("tablet", "secret", "not_for_a_thief"):
		raise failed("c: the stolen tablet is one of the phone's own, or had what it wrote")
	return "c: that the tablet was stolen, which the laptop alone had heard, reached the phone put back after %.1f s" % took


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def moved(h):
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip link set pub up", "ip link set lo up")
	for w in WHO:
		sh("ip netns add " + w, "ip link add p%s type veth peer name eth0 netns %s" % (w, w), "ip link set p%s master pub up" % w,
		   "ip -n %s link set lo up" % w, "ip -n %s addr add %s/24 dev eth0" % (w, h.at[w]), "ip -n %s link set eth0 up" % w)
	h.founded()
	laptop = h.key("laptop")
	h.lost()
	h.does("laptop", "set setting host app/alone only_here")
	since = h.put_back()
	h.until("the phone put back at another address never had what the laptop alone holds",
	        lambda: h.has("again", "alone", "only_here", laptop), 150.0)
	took = time.monotonic() - since
	writes_when_it_may(h, "again", "set setting estate app/new from_the_phone")
	h.until("the laptop never had what the phone wrote at its new address", lambda: h.has("laptop", "new", "from_the_phone"), 300.0)
	return "d: at another address of its network, after %.1f s, and the laptop had what it writes after %.0f s" \
	       % (took, time.monotonic() - since)


def spaces_to_be_had():
	try:
		return subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
		                      capture_output=True, timeout=20).returncode == 0
	except (OSError, subprocess.TimeoutExpired):
		return False


def phase(h, what):
	try:
		print("livecheck: %s" % what(h), flush=True)
		return True
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr, flush=True)
		for who, d in h.up.items():
			print("livecheck: --- %s %s\n%s" % (h.name, who, "\n".join("    " + l[:300] for l in d.log().split("\n")[-30:])),
			      file=sys.stderr, flush=True)
		return False
	finally:
		h.stop()


def main(argv):
	# SOME PHASES ALONE, for a fault being looked at.
	only = os.environ.get("LIVE_PHASES", "abcd")
	if len(argv) not in (2, 4) or (len(argv) == 4 and argv[3] not in ("again", "laptop")):
		print("usage: live_restored_new.py FUZZNETD_WITH_FAULTS [OLDER_FUZZNETD again|laptop]", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	fuzznetd = os.path.abspath(argv[1])
	older, old = (os.path.abspath(argv[2]), argv[3]) if len(argv) == 4 else (None, None)
	inside = IN in os.environ
	apart = None
	if not inside and not old and "d" in only:
		if spaces_to_be_had():
			apart = subprocess.Popen(["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
			                          os.path.abspath(__file__), fuzznetd], env=dict(os.environ, **{IN: "1"}))
		else:
			print("livecheck: d: no network namespace can be made here by this user (skipped)")
	try:
		with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
		     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
			if inside:
				return 0 if phase(home("d", scratch, sock_dir, fuzznetd, 0, spaces=True), moved) else 1
			phases = ((two_alone, "a"),) if old else ((two_alone, "a"), (newcomer_stolen, "b"), (known_stolen, "c"))
			phases = [p for p in phases if p[1] in only]
			# ABOVE THE EPHEMERAL RANGE, where no client socket takes one.
			base = free_slot(61400, 12, 40, 12)
			with concurrent.futures.ThreadPoolExecutor(3) as pool:
				homes = [home(n, scratch, sock_dir, fuzznetd, base + 4 * i, older, old) for i, (_, n) in enumerate(phases)]
				ok = all(list(pool.map(phase, homes, [f for f, _ in phases])))
		if apart:
			ok &= apart.wait(timeout=600) == 0
			apart = None
	finally:
		if apart:
			apart.kill()
			apart.wait()
	if ok:
		print("livecheck: a phone put back, and a device that joined after its backup: passed")
	return 0 if ok else 1


if __name__ == "__main__":
	sys.exit(main(sys.argv))
