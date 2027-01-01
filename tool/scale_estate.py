#!/usr/bin/env python3
"""An estate of many hosts on one machine, measured: `make scale`, sec 2067.

The holder, 2026-12-25: estates of hundreds of machines and two to four times
as many hosts. This starts HOSTS fuzznetd daemons of one estate over loopback
-- a root and HOSTS-1 members, each joined by the existing join path (`--pair
--delegable` at the root, `--accept --join` at the member), each with a store,
a log directory, a socket and a UDP port of its own, pulling from the root
(`--root-at`) and saying its address -- lets their rounds run, and measures,
per daemon:

    cpu       per cent of one core over the measuring window, from /proc
    rss       resident memory, MiB, at the window's end
    private   what the daemon holds of its own, MiB: Private_Dirty and Pss
              from /proc/PID/smaps_rollup -- RSS counts the binary's file
              pages, shared by every copy on the machine (sec 2123)
    bytes     what crossed per round, up and down, from `get transfer`
    asked     how long until every host had asked every sibling once
              (its debug line "a sibling in this round's turn")
    spread    how long one setting, written on one member, took to read on
              every other host
    held      the loop-held warnings (secs 993/994), and the longest
    parts     where a round's time went, by step, its own work and its
              waits apart, over every round and the slowest tenth (sec 2108)
    phases    how long each of this script's own phases took, and its
              reading of the logs (sec 2108)

The daemons run at --nice (19), but for the first: in an estate it has a machine of its
own, and here hundreds ask it at once, while it had a tenth of one processor of 24
(sec 2280). 300 of them on 24 cores left this script one
claimant among 300, and it read their logs for most of an hour. What a round
counts is cut at the window's end by the lines' own stamps, however late the
reader comes to them.

Rounds are FZN_TUNE_PULL_EVERY seconds (--round, 10 by default), so the
daemon must be the fault build's (`make fuzznetd-faults`). What a round costs
is reported per round, so it reads the same at the default 60 s.

--gate fails the run where an estate's size costs a host more than it should:
a host asking its siblings slower than its turns allow, a setting slower than
the turns spread it, a loop held past its warning, a member refused as a
writer or a wrap-key exchange failed (sec 2074) -- and a round's end that
held a loop past --round-end-ms at any time, a start's included (sec 2085).
`make scale-gate` runs it
at 100 hosts.

RUN IT WHERE ITS PORTS ARE ITS OWN: a few hundred daemons hold thousands of
ephemeral ports between them (each sibling asked has a socket), and a live
script beside them that probed a block free can find a port of it taken
before its daemon binds -- live_siblings and live_estate_turns failed so
beside a run of 300 (sec 2067). `~/.claude/tool/test-run` gives a run a
loopback of its own; on a shared machine, use it.

BOUNDED FROM INSIDE: one deadline over the whole run (--deadline), the asked
phase ended early enough to leave the rest of the run inside it, every
daemon in its own process group and TERMinated with this script
(PR_SET_PDEATHSIG), stopped and reaped on every path out and checked gone;
scratch is one TemporaryDirectory, its logs cut at --log-segment each, two
segments kept. Exit 0 on a pass, 1 on a failure, 2 on a usage error.
"""

import argparse
import concurrent.futures
import json
import math
import os
import re
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_trim import failed, goes_with_us  # noqa: E402

CAPABILITY = ["--fuzznet-service=1", "--fuzznet-product=1"]
ASKED_RE = re.compile(r"a sibling in this round's turn: 127\.0\.0\.1 port (\d+)")
HELD_RE = re.compile(r"held (?:it|the loop) (\d+) ms")
ROUND_END_RE = re.compile(r"a round's end, (\d+) ms")
# A ROUND'S PARTS, sec 2108: each step's own time and its wait, OWN+WAITED.
ROUND_PARTS_RE = re.compile(r"a round's parts, (\d+) ms: ([^\n]*)")
ROUND_PART_RE = re.compile(r"([a-z-]+) (\d+)\+(\d+)")
# EACH PEER'S RECONCILIATION OVER, sec 2116: how far into its pass, and in how
# many asks -- the slowest names the peer a round's reconciliation waited on.
RECONCILE_OVER_RE = re.compile(r"reconciliation with \S+ port (\d+) over, (\d+) ms into the pass, (\d+) ask")
# THE ESTATE'S WRITERS REFUSED, sec 2074: members a pull could not take, and
# wrap keys a sibling would not exchange -- past a table of 80 writers, both.
UNPROVED_RE = re.compile(r"(\d+) member\(s\) from \S+ did not prove")
WRAP_FAILED_RE = re.compile(r"refused: unsupported|wrap keys with \S+: the peer's answer")
# WHAT A PASS OF RECONCILIATION MOVED, by message and class or kind (sec 2093).
RECONCILE_RE = re.compile(r"reconcile pass moved [^:]*:((?: \d+\.\d+:\d+/\d+/\d+)+)")
RECONCILE_TYPES = {1: "digest", 3: "ids", 5: "objects", 7: "base", 9: "buckets", 11: "bucket-ids",
                   13: "item", 15: "item-put", 17: "held", 19: "card", 21: "row-put",
                   22: "class-sums", 24: "class-bucket-ids", 27: "opening",
                   29: "items", 33: "lists"}
RECONCILE_CLASSES = ["grants", "roots", "votes", "confirms", "retention", "roster", "successions",
                     "settings", "notes"]
RECONCILE_KINDS = ["messages", "logs", "pieces", "records"]


def reconcile_name(type_, sub):
	name = RECONCILE_TYPES.get(type_, "type %d" % type_)
	if type_ in (3, 5, 22, 24) and sub < len(RECONCILE_CLASSES):
		return "%s %s" % (name, RECONCILE_CLASSES[sub])
	if 9 <= type_ <= 16 and sub < len(RECONCILE_KINDS):
		return "%s %s" % (name, RECONCILE_KINDS[sub])
	return name


# WHAT A HOST ASKED BETWEEN TWO ROUNDS' ENDS, every message by its CMD and
# SUBCMD (sec 2174): asks, answers, bytes asked, bytes answered.
ASKED_KINDS_RE = re.compile(r"asked since the round before [^:]*:((?: \d+\.\d+:\d+/\d+/\d+/\d+)+)")
CMDS = {1: "files", 3: "cause", 4: "gather", 6: "reconcile", 7: "journal", 8: "notes", 9: "members",
        10: "messages", 11: "contacts", 12: "reach", 13: "groups", 14: "streams", 15: "time", 16: "rrpc",
        17: "session", 18: "call", 19: "status", 25: "want", 26: "search", 27: "telemetry", 28: "rule", 33: "catalog", 34: "opening"}


def loopback():
	"""Bytes and datagrams the loopback carried, headers and all (sec 2174).
	Every host here speaks to every other over it and to nobody else, so
	twice it over the hosts is what one of them sends and hears."""
	try:
		with open("/proc/net/dev") as f:
			for line in f:
				name, _, rest = line.partition(":")
				if name.strip() == "lo":
					words = rest.split()
					return int(words[0]), int(words[1])
	except (OSError, ValueError, IndexError):
		pass
	return None


PORT_BASE = 40000


def ask(sock, line, timeout=10.0):
	"""One local request; its answer's line, or '' on silence."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(timeout)
	try:
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf and len(buf) < 262144:
			chunk = s.recv(65536)
			if not chunk:
				break
			buf += chunk
		return buf.decode(errors="replace").rstrip("\n")
	except OSError:
		return ""
	finally:
		s.close()


def ports_free(at, n):
	for p in range(at, at + n):
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		try:
			s.bind(("", p))
		except OSError:
			return False
		finally:
			s.close()
	return True


def port_block(n):
	"""N consecutive UDP ports that bind now, from PORT_BASE up, the pid choosing
	where to look first so two runs do not race for one block."""
	width = max(64, 1 << (n - 1).bit_length())
	slots = max(1, (60000 - PORT_BASE) // width)
	for t in range(slots):
		at = PORT_BASE + ((os.getpid() + t) % slots) * width
		if at + n < 61000 and ports_free(at, n):
			return at
	raise failed("no block of %d free UDP ports from %d" % (n, PORT_BASE))


class host:
	"""One daemon of the estate: its store, socket, port, log and process."""

	def __init__(self, tag, scratch, sock_dir, port):
		self.tag = tag
		self.store = os.path.join(scratch, tag)
		self.log_dir = os.path.join(scratch, "log-" + tag)
		self.sock = os.path.join(sock_dir, tag)
		self.err_path = os.path.join(scratch, tag + ".err")
		self.port = port
		self.proc = None
		self.key = None
		self.moved = 0
		# THE LOG READ ON FROM WHERE IT WAS LEFT, the file held open: a segment
		# the daemon packs and removes is read to its end through the descriptor
		# before the next one is opened, so no line is lost to a rotation.
		self.log_fh = None
		self.log_rest = b""
		self.log_bytes = 0
		self.asked = set()
		self.held = []
		self.rounds = []
		self.parts = []
		self.part_peers = []
		self.unproved = []
		self.wrap_failed = []
		self.reconcile = {}
		self.kinds = {}

	def start(self, fuzznetd, extra, env, segment, wrap=(), nice=0):
		os.makedirs(self.log_dir, exist_ok=True)
		argv = list(wrap) + [fuzznetd, "--socket=" + self.sock, "--fuzznet-dir=" + self.store,
		        "--log-dir=" + self.log_dir, "--log-level=debug",
		        "--log-segment=%d" % segment, "--log-rule=prune * count 2"] + CAPABILITY + list(extra)
		self.err = open(self.err_path, "wb")
		if wrap:
			# NOT EXECUTED AGAIN to drop a huge page (`fzn_daemon_refuse_huge_pages`):
			# under valgrind /proc/self/exe is valgrind's own tool.
			env = dict(env)
			env["FZN_HUGE_PAGES_REFUSED"] = "1"
		def prepared():
			goes_with_us()
			# BEHIND THIS SCRIPT, sec 2108: 300 daemons on 24 cores left the
			# reader one claimant in 300, and it read their logs for an hour.
			if nice:
				os.nice(nice)

		self.proc = subprocess.Popen(argv, stdout=self.err, stderr=subprocess.STDOUT, env=env,
		                             start_new_session=True, preexec_fn=prepared)

	def stop(self):
		if self.log_fh:
			self.log_fh.close()
			self.log_fh = None
		if not self.proc or self.proc.poll() is not None:
			return
		try:
			os.killpg(self.proc.pid, signal.SIGTERM)
		except OSError:
			pass

	def reap(self, until):
		if not self.proc:
			return
		try:
			self.proc.wait(timeout=max(0.1, until - time.monotonic()))
		except subprocess.TimeoutExpired:
			try:
				os.killpg(self.proc.pid, signal.SIGKILL)
			except OSError:
				pass
			self.proc.wait(timeout=10)

	def current_log(self):
		try:
			names = [n for n in os.listdir(self.log_dir) if n.endswith(".log")]
		except OSError:
			return None
		return os.path.join(self.log_dir, sorted(names)[-1]) if names else None

	def read_log(self, until=None):
		"""What the log said since the last read, read once -- up to the
		line stamped past `until` (wall seconds), where given, the rest kept
		for the next read."""
		began = time.monotonic()
		try:
			self.read_log_timed(until)
		finally:
			host.reading_s += time.monotonic() - began

	reading_s = 0.0

	def read_log_timed(self, until):
		data = b""
		for _ in range(4):
			if self.log_fh:
				data += self.log_fh.read()
			path = self.current_log()
			try:
				if not path or (self.log_fh and os.stat(path).st_ino
				                == os.fstat(self.log_fh.fileno()).st_ino):
					break
				fh = open(path, "rb")
			except OSError:
				break
			if self.log_fh:
				data += self.log_fh.read()
				self.log_fh.close()
			self.log_fh = fh
		self.log_bytes += len(data)
		data = self.log_rest + data
		# A LINE NOT YET ENDED is kept for the next read.
		cut = data.rfind(b"\n") + 1
		# AND WHAT WAS SAID PAST THE WINDOW'S END, sec 2108: a starved reader
		# came to the last of 300 logs minutes after the window closed, and
		# counted 145 rounds in a window of 76 s.
		if until is not None:
			cut = stamped_by(data, cut, until)
		self.log_rest = data[cut:]
		text = data[:cut].decode(errors="replace")
		# EACH PATTERN OVER THE WHOLE TEXT, not each line through every one:
		# at 300 hosts the debug logs outran a reader that split them into
		# lines, and the run passed its deadline reading (sec 2074).
		for p in ASKED_RE.findall(text):
			self.asked.add(int(p))
		for m in ROUND_END_RE.finditer(text):
			self.rounds.append(int(m.group(1)))
		at = 0
		for m in ROUND_PARTS_RE.finditer(text):
			self.parts.append((int(m.group(1)), {name: (int(own), int(waited)) for name, own, waited
			                                     in ROUND_PART_RE.findall(m.group(2))}))
			overs = [(int(o.group(2)), int(o.group(1)), int(o.group(3)))
			         for o in RECONCILE_OVER_RE.finditer(text, at, m.start())]
			self.part_peers.append(max(overs) if overs else None)
			at = m.end()
		for m in UNPROVED_RE.finditer(text):
			self.unproved.append(int(m.group(1)))
		for regex, into in ((HELD_RE, self.held), (WRAP_FAILED_RE, self.wrap_failed)):
			for m in regex.finditer(text):
				start = text.rfind("\n", 0, m.start()) + 1
				end = text.find("\n", m.end())
				line = text[start:end if end >= 0 else len(text)].split(" - - ", 1)[-1][:200]
				into.append((int(m.group(1)), line) if into is self.held else line)
		for m in ASKED_KINDS_RE.finditer(text):
			for item in m.group(1).split():
				what, counts = item.split(":")
				cmd, sub = (int(x) for x in what.split("."))
				name = "%s %d" % (CMDS.get(cmd, "verbs" if cmd == 96 else "cmd %d" % cmd), sub)
				have = self.kinds.get(name, (0, 0, 0, 0))
				self.kinds[name] = tuple(a + int(b) for a, b in zip(have, counts.split("/")))
		for m in RECONCILE_RE.finditer(text):
			for item in m.group(1).split():
				what, counts = item.split(":")
				type_, sub = (int(x) for x in what.split("."))
				times, asked, answered = (int(x) for x in counts.split("/"))
				name = reconcile_name(type_, sub)
				have = self.reconcile.get(name, (0, 0, 0))
				self.reconcile[name] = (have[0] + times, have[1] + asked, have[2] + answered)

	def ticks(self):
		try:
			with open("/proc/%d/stat" % self.proc.pid) as f:
				fields = f.read().rsplit(")", 1)[1].split()
			return int(fields[11]) + int(fields[12])
		except (OSError, IndexError, ValueError):
			return None

	def rss_mib(self):
		try:
			with open("/proc/%d/status" % self.proc.pid) as f:
				for line in f:
					if line.startswith("VmRSS:"):
						return int(line.split()[1]) / 1024.0
		except OSError:
			pass
		return None

	def memory_mib(self):
		"""Private_Dirty, Pss and Anonymous from smaps_rollup, MiB (sec 2123):
		what a daemon costs a machine of many, where RSS also counts the
		binary's file pages every copy shares."""
		want = {"Private_Dirty:": "private_dirty", "Pss:": "pss", "Anonymous:": "anon"}
		out = {}
		try:
			with open("/proc/%d/smaps_rollup" % self.proc.pid) as f:
				for line in f:
					words = line.split()
					if words and words[0] in want:
						out[want[words[0]]] = int(words[1]) / 1024.0
		except (OSError, ValueError, IndexError):
			return None
		return out if len(out) == len(want) else None

	def private_by_mapping(self):
		"""Private_Dirty by kind of mapping, KiB (sec 2123): the heap, the
		binary's data and bss (the anonymous mapping right after its file
		mappings), other anonymous mappings (malloc's large blocks, its
		arenas), stacks, and the rest."""
		out = {}
		self.anon_blocks = []
		kind, prev_path, size = None, None, 0
		try:
			with open("/proc/%d/smaps" % self.proc.pid) as f:
				for line in f:
					words = line.split()
					if not words:
						continue
					if "-" in words[0] and len(words) >= 5 and not words[0].endswith(":"):
						path = words[5] if len(words) > 5 else ""
						if path == "[heap]":
							kind = "heap"
						elif path.startswith("[stack"):
							kind = "stack"
						elif path and os.path.basename(path) == "fuzznetd":
							kind = "binary"
						elif not path and prev_path and os.path.basename(prev_path) == "fuzznetd":
							kind = "binary"
						elif not path:
							kind = "anon"
						else:
							kind = "other"
						prev_path = path
						lo, hi = (int(x, 16) for x in words[0].split("-"))
						size = (hi - lo) // 1024
					elif words[0] == "Private_Dirty:" and kind:
						out[kind] = out.get(kind, 0) + int(words[1])
						# EACH LARGE BLOCK apart, by its size: malloc maps one
						# for each block past its threshold.
						if kind == "anon" and int(words[1]) >= 64:
							self.anon_blocks.append((int(words[1]), size))
		except (OSError, ValueError, IndexError):
			return None
		return out

	def transfer(self):
		"""Bytes up and down over every family, from the traffic meter (sec 685)."""
		words = ask(self.sock, "get transfer").split()
		if not words or words[0] != "ok":
			return None
		up = down = 0
		family = {}
		for row in words[1:]:
			parts = row.split(",")
			if len(parts) == 3:
				up += int(parts[1])
				down += int(parts[2])
				family[parts[0]] = int(parts[1]) + int(parts[2])
		return up, down, family


def stamp_text(wall):
	"""A wall time as the log stamps a line, 2026-12-26T15:18:44.449947Z: such
	stamps compare as their strings do."""
	return (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(wall)) + ".%06dZ" % (int(wall * 1e6) % 1000000)).encode()


def stamped_by(data, end, until):
	"""Where in data[:end] the first line stamped past `until` begins, or end:
	lines are in time order, so a bisection over their starts finds it. A line
	with no stamp (a segment's header) reads as before it."""
	limit = stamp_text(until)
	lo, hi = 0, end
	while lo < hi:
		mid = (lo + hi) // 2
		start = data.rfind(b"\n", 0, mid) + 1
		if data[start:start + len(limit)] > limit:
			hi = start
		else:
			nl = data.find(b"\n", mid, end)
			if nl < 0:
				break
			lo = nl + 1
	return min(lo, end)


def quantiles(values):
	v = sorted(values)
	if not v:
		return {"min": None, "median": None, "p90": None, "max": None}
	return {"min": v[0], "median": v[len(v) // 2], "p90": v[min(len(v) - 1, int(len(v) * 0.9))],
	        "max": v[-1]}


def fmt(q, unit="", digits=1):
	if q["median"] is None:
		return "-"
	f = "%%.%df%s" % (digits, unit)
	return "median %s, p90 %s, max %s" % (f % q["median"], f % q["p90"], f % q["max"])


def run(args):
	live_trim.DEADLINE = time.monotonic() + args.deadline
	deadline = live_trim.DEADLINE
	phases = {}
	phase_at = [time.monotonic()]

	def phase(name):
		now = time.monotonic()
		phases[name] = round(now - phase_at[0], 1)
		phase_at[0] = now
	fuzznetd = os.path.abspath(args.fuzznetd)
	n = args.hosts
	members = n - 1
	result = {"hosts": n, "round_s": args.round}
	env = dict(os.environ)
	env["FZN_TUNE_PULL_EVERY"] = str(args.round)
	# THE PERSON'S OWN STORE IS NEVER A TEST'S: live_trim pointed the default away.
	# EACH DAEMON OPENS FILES AND SOCKETS: a few hundred of them want more than 1024
	# descriptors between them only in this process, which holds their logs.
	soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
	if soft < min(hard, 8192):
		resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 8192), hard))
	base = port_block(n)
	hosts = []
	profiled = None
	with tempfile.TemporaryDirectory(prefix="fzn-scale.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		try:
			hosts = [host("r" if i == 0 else "m%03d" % i, scratch, sock_dir, base + i)
			         for i in range(n)]
			root, mem = hosts[0], hosts[1:]
			for h in hosts:
				os.mkdir(h.store)

			def cmd(argv):
				r = subprocess.run([fuzznetd] + argv + CAPABILITY, capture_output=True, env=env,
				                   timeout=max(1.0, min(120.0, deadline - time.monotonic())))
				if r.returncode != 0:
					raise failed("%s answered %d: %s" % (argv[1], r.returncode,
					                                     r.stderr.decode(errors="replace")[-400:]))
				return r.stdout.decode().strip().splitlines()[-1]

			# JOINED BY THE JOIN PATH a person's devices take: a prekey at each
			# member, a card for it from the root, accepted with --join.
			began = time.monotonic()
			cmd(["--fuzznet-dir=" + root.store, "--new-root"])
			with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
				prekeys = list(pool.map(lambda h: cmd(["--fuzznet-dir=" + h.store, "--prekey"]), mem))
				cards = []
				for h, pk in zip(mem, prekeys):
					h.key = pk[4:68]
					# THE ROOT'S STORE, one writer: its pairings one after another.
					cards.append(cmd(["--fuzznet-dir=" + root.store, "--pair=" + pk, "--delegable"]))
				list(pool.map(lambda hc: cmd(["--fuzznet-dir=" + hc[0].store, "--accept=" + hc[1],
				                               "--join"]), zip(mem, cards)))
			result["join_s"] = round(time.monotonic() - began, 1)
			phase("join")
			print("scale: %d members joined to the root in %.0f s" % (members, result["join_s"]),
			      flush=True)

			began = time.monotonic()
			# ONE MEMBER UNDER CALLGRIND, where asked: perf is closed to users
			# here, and a daemon idle in poll most of the time samples as poll.
			profiled = mem[len(mem) // 3] if args.callgrind or args.massif else None

			def launch(h):
				extra = ["--udp-port=%d" % h.port]
				if h is not root:
					extra += ["--root-at", "127.0.0.1", str(root.port)]
				wrap = ()
				if h is profiled and args.callgrind:
					wrap = ["valgrind", "--tool=callgrind", "--instr-atstart=no",
					        "--callgrind-out-file=" + os.path.abspath(args.callgrind)]
				elif h is profiled:
					# ITS HEAP BY ALLOCATION SITE, sec 2123: a snapshot at the
					# window's end, by vgdb, printed below.
					wrap = ["valgrind", "--tool=massif", "--vgdb=yes", "--depth=8",
					        "--threshold=0.02",
					        "--massif-out-file=" + os.path.abspath(args.massif) + ".end"]
				h.start(fuzznetd, extra, env, args.log_segment, wrap, 0 if h is hosts[0] else args.nice)

			def answering(h):
				"""Waited for until it answers; started again on another port where
				its own was taken meanwhile -- the block is in the ephemeral range,
				where any client socket may hold a port (sec 743)."""
				while not os.path.exists(h.sock) or not ask(h.sock, "status").startswith("ok "):
					if h.proc.poll() is not None:
						with open(h.err_path, errors="replace") as f:
							said = f.read()
						if "could not bind udp port" not in said or h.moved > 3:
							raise failed("%s exited before answering: %s" % (h.tag, said[-600:]))
						s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
						s.bind(("", 0))
						print("scale: %s: port %d was taken, started again on %d"
						      % (h.tag, h.port, s.getsockname()[1]), flush=True)
						h.port = s.getsockname()[1]
						s.close()
						h.moved += 1
						h.err.close()
						launch(h)
					if time.monotonic() > deadline:
						raise failed("%s never answered" % h.tag)
					time.sleep(0.1)

			# THE ROOT FIRST, its port being every member's --root-at.
			launch(root)
			answering(root)
			for h in mem:
				launch(h)
				# WITH --stagger over one round, as hosts of a real estate are: started
				# together they ask at one moment, and all of them before any has heard.
				if args.stagger:
					time.sleep(float(args.round) / len(mem))
			for h in hosts:
				answering(h)
				a = ask(h.sock, "set setting host net/address 127.0.0.1 %d" % h.port)
				if not a.startswith("ok"):
					raise failed("%s: setting its address answered %r" % (h.tag, a))
			started = time.monotonic()
			result["start_s"] = round(started - began, 1)
			phase("start")
			print("scale: %d daemons answering in %.0f s, rounds every %d s"
			      % (n, result["start_s"], args.round), flush=True)

			# ASKED: every member coming to ask every one of its siblings. The
			# root asks none (it pulls from nobody); members each N-2 siblings
			# and the root, by its own --root-at.
			want = {h.tag: {o.port for o in mem if o is not h} for h in mem}
			turns = math.ceil(max(1, members - 1) / 8.0)
			# IN EACH HOST'S OWN ROUNDS, counted from its log: a round outlasting
			# its period on a loaded machine is still one round, and a turn a round.
			asked_limit = args.asked_rounds or (3 * turns + 6)
			asked_by = started + 4 * asked_limit * args.round
			# THE REST OF THE RUN KEPT OUT OF THE DEADLINE, sec 2108: the window,
			# the spread's rounds, and a minute and a second a host for the reads,
			# listings and stopping. An asked phase that ran to the deadline left
			# the rest to run past it, into make's `timeout`.
			# AT MOST TWENTY ROUNDS OF THE SPREAD'S, sec 2139: its limit grows with
			# the turns, 131 rounds at 1000 hosts, two hours of 60 s rounds kept for
			# what took a quarter of a minute.
			asked_deadline = deadline - (args.window + min(turns + 6, 20) * args.round + 60 + n)
			for h in hosts:
				h.read_log()
				h.rounds = []
				h.reconcile = {}
				h.kinds = {}
			asked_at, asked_rounds = {}, {}
			while True:
				now = time.monotonic()
				for h in mem:
					if h.tag in asked_at or h is profiled:
						continue
					# THE DEADLINE INSIDE THE PASS: one over 300 hosts' logs on a
					# loaded machine took longer than what was left of it.
					if time.monotonic() > asked_deadline:
						break
					h.read_log()
					if want[h.tag] <= h.asked:
						asked_at[h.tag] = time.monotonic() - started
						asked_rounds[h.tag] = len(h.rounds)
				waiting = [h for h in mem if h.tag not in asked_at and h is not profiled]
				if not waiting or all(len(h.rounds) > asked_limit for h in waiting) \
				   or now > asked_by or now > asked_deadline:
					break
				time.sleep(1.0)
			short = {h.tag: len(want[h.tag] - h.asked) for h in mem
			         if h.tag not in asked_at and h is not profiled}
			phase("asked")
			result["asked_s"] = quantiles(list(asked_at.values()))
			result["asked_rounds"] = quantiles(list(asked_rounds.values()))
			result["asked_short"] = short
			result["asked_rounds_allowed"] = asked_limit
			print("scale: asked: %d of %d members asked all %d siblings, %s, in %s of their rounds; "
			      "turns of 8 need %d, %d allowed%s"
			      % (len(asked_at), len(mem), members - 1, fmt(result["asked_s"], " s", 0),
			         fmt(result["asked_rounds"], "", 0), turns, asked_limit, "" if not short else
			         "; short: " + ", ".join("%s %d" % kv for kv in sorted(short.items())[:12])),
			      flush=True)

			# THE WINDOW: CPU, transfer and rounds over --window seconds -- the
			# rounds, their parts and reconciliation counted from the lines the
			# hosts stamped within it, however late the reader comes to them.
			w0_wall = time.time()
			t0 = {h.tag: h.ticks() for h in hosts}
			x0 = {h.tag: h.transfer() for h in hosts}
			w0 = time.monotonic()
			lo0 = loopback()
			for h in hosts:
				h.read_log(until=w0_wall)
				h.rounds = []
				h.parts = []
				h.part_peers = []
				h.reconcile = {}
				h.kinds = {}
			held_before = {h.tag: len(h.held) for h in hosts}
			# THE PROFILE OVER THE WINDOW ALONE: a start, which applies the whole
			# journal, is not what a round costs.
			if profiled and args.callgrind:
				subprocess.run(["callgrind_control", "-i", "on", str(profiled.proc.pid)],
				               capture_output=True, timeout=60)
			time.sleep(max(0.0, min(args.window - (time.monotonic() - w0), deadline - time.monotonic() - 60)))
			if profiled and args.callgrind:
				subprocess.run(["callgrind_control", "-d", str(profiled.proc.pid)],
				               capture_output=True, timeout=120)
				subprocess.run(["callgrind_control", "-i", "off", str(profiled.proc.pid)],
				               capture_output=True, timeout=60)
			if profiled and args.massif:
				r = subprocess.run(["vgdb", "--pid=%d" % profiled.proc.pid, "detailed_snapshot",
				                    os.path.abspath(args.massif)],
				                   capture_output=True, text=True, timeout=300)
				print("scale: massif snapshot of %s: vgdb rc %d%s" % (profiled.tag, r.returncode,
				      ("" if r.returncode == 0 else ": " + (r.stderr or r.stdout)[-300:])), flush=True)
				# THE TREE AS MASSIF WROTE IT, sites under 1 per cent folded: a
				# run under test-run copies nothing back.
				try:
					with open(os.path.abspath(args.massif), errors="replace") as f:
						tree = [l.rstrip() for l in f if l.lstrip().startswith("n")]
					for l in tree[:4000]:
						print("scale: massif %s" % l)
				except OSError as e:
					print("scale: massif snapshot not read: %s" % e)
			t1 = {h.tag: h.ticks() for h in hosts}
			lo1 = loopback()
			x1 = {h.tag: h.transfer() for h in hosts}
			w1 = time.monotonic()
			w1_wall = time.time()
			if profiled and args.callgrind:
				annotated(args.callgrind)
			phase("window")
			hz = os.sysconf("SC_CLK_TCK")
			span = w1 - w0
			cpu, rss, per_round, round_ms, cpu_round, rounds_seen = {}, {}, {}, [], {}, {}
			mem_of = {}
			for h in hosts:
				h.read_log(until=w1_wall)
				if h is profiled:
					continue
				round_ms += h.rounds
				# ROUNDS AS THE HOST RAN THEM: a round that outlasts its period
				# makes fewer than the window over the period.
				rounds_seen[h.tag] = len(h.rounds)
				if t0[h.tag] is not None and t1[h.tag] is not None:
					cpu[h.tag] = (t1[h.tag] - t0[h.tag]) / hz / span * 100.0
					if h.rounds:
						cpu_round[h.tag] = (t1[h.tag] - t0[h.tag]) / hz / len(h.rounds)
				r = h.rss_mib()
				if r is not None:
					rss[h.tag] = r
				m = h.memory_mib()
				if m is not None:
					mem_of[h.tag] = m
				if x0[h.tag] and x1[h.tag] and h.rounds:
					per_round[h.tag] = ((x1[h.tag][0] - x0[h.tag][0]) + (x1[h.tag][1] - x0[h.tag][1])) \
					                   / len(h.rounds) / 1024.0
			# BY FAMILY, summed over the members: what grows with the estate.
			families = {}
			for h in mem:
				if x0[h.tag] and x1[h.tag]:
					for f, b in x1[h.tag][2].items():
						families[f] = families.get(f, 0) + b - x0[h.tag][2].get(f, 0)
			member_rounds = max(1, sum(rounds_seen.get(h.tag, 0) for h in mem))
			result["kib_per_round_by_family"] = {f: round(b / member_rounds / 1024.0, 1)
			                                     for f, b in families.items()}
			result["window_s"] = round(span, 1)
			# HELD IN THE WINDOW, apart from a start's: pairing every sibling at once.
			in_window = [ms for h in hosts if h is not profiled for ms, _ in h.held[held_before[h.tag]:]]
			result["held_in_window"] = len(in_window)
			result["held_in_window_max"] = max(in_window) if in_window else 0
			# THE LONGEST IN THE WINDOW, said apart from a start's (sec 2108).
			held_window = sorted(((ms, h.tag, w) for h in hosts if h is not profiled
			                      for ms, w in h.held[held_before[h.tag]:]), reverse=True)
			if held_window:
				print("scale: loop held in the window: %d warning(s), the longest:%s"
				      % (len(held_window), "".join("\nscale:   %s %d ms: %s" % (t, ms, w)
				                                   for ms, t, w in held_window[:3])), flush=True)
			result["cpu_pct"] = quantiles([v for k, v in cpu.items() if k != "r"])
			result["cpu_pct_root"] = cpu.get("r")
			result["cpu_s_per_round"] = quantiles([v for k, v in cpu_round.items() if k != "r"])
			result["rounds_in_window"] = quantiles([v for k, v in rounds_seen.items() if k != "r"])
			result["log_mib_per_min"] = quantiles([h.log_bytes / 1048576.0 / max(1.0, (w1 - started) / 60.0)
			                                       for h in mem])
			result["rss_mib"] = quantiles([v for k, v in rss.items() if k != "r"])
			result["rss_mib_root"] = rss.get("r")
			for key in ("private_dirty", "pss", "anon"):
				result[key + "_mib"] = quantiles([m[key] for k, m in mem_of.items() if k != "r"])
				result[key + "_mib_root"] = mem_of.get("r", {}).get(key)
			resources(hosts, mem, scratch, result)
			result["kib_per_round"] = quantiles([v for k, v in per_round.items() if k != "r"])
			result["kib_per_round_root"] = per_round.get("r")
			result["round_ms"] = quantiles(round_ms)
			print("scale: window %.0f s: CPU per member, %% of a core: %s; root %.1f %%"
			      % (span, fmt(result["cpu_pct"], "", 2), cpu.get("r", -1)), flush=True)
			print("scale: CPU per member per round: %s; rounds in the window %s"
			      % (fmt(result["cpu_s_per_round"], " s", 3), fmt(result["rounds_in_window"], "", 0)))
			# WHAT A DAY COSTS A REAL MACHINE, at the daemon's own round of a
			# minute (sec 2139): the round's share by rounds. What is done by
			# the clock is in it too, so of CPU it is a floor where the rounds
			# here are shorter than a minute, and exact where they are one.
			result["mib_per_day"] = {k: v and v * 1440.0 / 1024.0 for k, v in result["kib_per_round"].items()}
			result["cpu_s_per_day"] = {k: v and v * 1440.0 for k, v in result["cpu_s_per_round"].items()}
			print("scale: a day of rounds a minute apart, per member: traffic %s; CPU %s"
			      % (fmt(result["mib_per_day"], " MiB", 0), fmt(result["cpu_s_per_day"], " s", 0)))
			print("scale: RSS per member: %s; root %.1f MiB"
			      % (fmt(result["rss_mib"], " MiB"), rss.get("r", -1)))
			# PRIVATE, WHAT 1000 A BOX PAYS (sec 2123): RSS counts the binary's
			# file pages, shared by every copy.
			root_mem = mem_of.get("r", {})
			# BY KIND OF MAPPING, the root and the member of median private
			# dirty: the heap apart from the touched statics.
			by_dirty = sorted((m["private_dirty"], t) for t, m in mem_of.items() if t != "r")
			# AND OF THE MOST, where two members in five stood at twice the
			# median (sec 2139).
			shown = [h for h in hosts if h.tag == "r"
			         or (by_dirty and h.tag in (by_dirty[len(by_dirty) // 2][1], by_dirty[-1][1]))]
			for h in shown:
				kinds = h.private_by_mapping()
				if kinds:
					result["private_by_mapping_" + ("root" if h.tag == "r" else "most"
					       if h.tag == by_dirty[-1][1] else "member")] = kinds
					print("scale: private dirty of %s by mapping, KiB: %s" % (h.tag, ", ".join(
					      "%s %d" % kv for kv in sorted(kinds.items(), key=lambda kv: -kv[1]))))
					print("scale:   its anonymous blocks, KiB dirty of KiB mapped: %s" % ", ".join(
					      "%d/%d" % b for b in sorted(h.anon_blocks, reverse=True)[:24]))
					touched_statics(h, fuzznetd, result)
					if args.trim:
						trim_probe(h, result)
			print("scale: private dirty per member: %s; root %.1f MiB"
			      % (fmt(result["private_dirty_mib"], " MiB", 2), root_mem.get("private_dirty", -1)))
			print("scale: PSS per member: %s; root %.1f MiB; anonymous per member: %s; root %.1f MiB"
			      % (fmt(result["pss_mib"], " MiB", 2), root_mem.get("pss", -1),
			         fmt(result["anon_mib"], " MiB", 2), root_mem.get("anon", -1)))
			print("scale: traffic per member per round, up+down: %s; root %.1f KiB"
			      % (fmt(result["kib_per_round"], " KiB"), per_round.get("r", -1)))
			print("scale: by family, KiB per member per round: %s"
			      % ", ".join("%s %.1f" % kv for kv in sorted(result["kib_per_round_by_family"].items(),
			                                                   key=lambda kv: -kv[1])))
			# EVERY MESSAGE A MEMBER ASKS IN A ROUND, and what the wire carried for
			# it all: the sealing and the datagrams' headers, and the acks, are
			# not in the meter's payload bytes (sec 2174).
			kinds = {}
			for h in mem:
				for name, counts in h.kinds.items():
					kinds[name] = tuple(a + b for a, b in zip(kinds.get(name, (0, 0, 0, 0)), counts))
			result["asked_by_message"] = {name: [round(v / member_rounds, 2) for v in counts]
			                              for name, counts in kinds.items()}
			if kinds:
				print("scale: asked by a member a round, by message, asks/B asked/B answered: %s; %.1f asks in all"
				      % (", ".join("%s %.2f/%.0f/%.0f" % (name, v[0], v[2], v[3]) for name, v in
				                   sorted(result["asked_by_message"].items(), key=lambda kv: -(kv[1][2] + kv[1][3]))),
				         sum(v[0] for v in result["asked_by_message"].values())))
			if lo0 and lo1:
				every = max(1, sum(rounds_seen.values()))
				result["wire_kib_per_round"] = 2.0 * (lo1[0] - lo0[0]) / every / 1024.0
				result["datagrams_per_round"] = 2.0 * (lo1[1] - lo0[1]) / every
				print("scale: on the wire a host a round, up+down, headers and all: %.1f KiB in %.0f datagrams"
				      % (result["wire_kib_per_round"], result["datagrams_per_round"]))
			print("scale: a round's own time, every host: %s" % fmt(result["round_ms"], " ms", 0),
			      flush=True)
			round_parts(hosts, profiled, result)
			# RECONCILIATION BY MESSAGE, counted once at the member that asked:
			# asks and KiB asked and answered per member a round (sec 2093).
			moved = {}
			for h in mem:
				for name, (times, asked, answered) in h.reconcile.items():
					have = moved.get(name, (0, 0, 0))
					moved[name] = (have[0] + times, have[1] + asked, have[2] + answered)
			result["reconcile_by_message"] = {
				name: [round(t / member_rounds, 2), round(a / member_rounds / 1024.0, 2),
				       round(b / member_rounds / 1024.0, 2)] for name, (t, a, b) in moved.items()}
			if moved:
				print("scale: reconciliation asked by a member a round, asks/KiB asked/KiB answered: %s"
				      % ", ".join("%s %.1f/%.1f/%.1f" % (name, v[0], v[1], v[2]) for name, v in
				                  sorted(result["reconcile_by_message"].items(), key=lambda kv: -kv[1][2])),
				      flush=True)

			# SPREAD: one setting, written at one member, read at every other host.
			# WITH --spreads MORE OF THEM, each at another moment of the round: every host
			# here began in one second and so begins its rounds in one, and how soon a
			# setting is everywhere follows how long after that it was written (sec 2174).
			writer = mem[len(mem) // 2]
			spread_limit = args.spread_rounds or (turns + 6)
			# A ROUND AS LONG AS THE HOSTS' OWN, where they outlast the period.
			round_s = max(float(args.round), (result["round_ms"]["median"] or 0) / 1000.0)
			line = "get setting host=%s x/scale" % writer.key
			everywhere = []
			for nth in range(args.spreads):
				if nth:
					time.sleep(nth * 0.37 * args.round % args.round)
				value = "s%d-%d" % (os.getpid(), nth)
				a = ask(writer.sock, "set setting host x/scale %s" % value)
				if not a.startswith("ok"):
					raise failed("the writer's setting answered %r" % a)
				wrote = time.monotonic()
				# THE LISTINGS AND THE LAST READS STILL FIT AFTER IT (sec 2139).
				spread_by = min(wrote + spread_limit * round_s, deadline - 60 - n)
				reached = {}
				while True:
					now = time.monotonic()
					for h in hosts:
						if h is writer or h is profiled or h.tag in reached:
							continue
						if ask(h.sock, line, timeout=5.0).strip() == "ok host " + value:
							reached[h.tag] = time.monotonic() - wrote
					if len(reached) == n - 1 - (profiled is not None) or now > spread_by or now > deadline:
						break
					time.sleep(0.5)
				everywhere.append(max(reached.values() or [0.0]))
			if args.spreads > 1:
				result["spreads_s"] = everywhere
				print("scale: spreads: %d settings, the last host after %s s" % (
					len(everywhere), ", ".join("%.0f" % v for v in everywhere)), flush=True)
			result["spread_s"] = quantiles(list(reached.values()))
			result["spread_reached"] = len(reached)
			result["spread_rounds_allowed"] = spread_limit
			print("scale: spread: one setting reached %d of %d hosts, %s; %d round(s) allowed"
			      % (len(reached), n - 1, fmt(result["spread_s"], " s", 0), spread_limit), flush=True)

			# THE LISTINGS THAT NAME EVERY HOST, each page asked until the last:
			# `list responsible` and `list setting-holders` (secs 820, 811), each of
			# which read every sibling again for each host it named (sec 2067).
			phase("spread")
			result["listing_ms"] = {}
			for verb in ("list responsible x/scale", "list setting-holders x/scale"):
				began_l, at, pages, named = time.monotonic(), 0, 0, 0
				while pages < 100:
					words = ask(writer.sock, "%s %d" % (verb, at), timeout=60.0).split()
					pages += 1
					if len(words) < 5 or words[0] != "ok":
						named = -1
						break
					shown, more = int(words[3]), words[4] == "1"
					named += shown
					at += shown
					if not more or not shown:
						break
				ms = (time.monotonic() - began_l) * 1000.0
				result["listing_ms"][verb.split()[1]] = round(ms)
				print("scale: `%s` named %d host(s) in %d page(s), %.0f ms" % (verb, named, pages, ms),
				      flush=True)

			phase("listings")
			for h in hosts:
				h.read_log()
			phase("the last read")
			held = sorted(((ms, h.tag, what) for h in hosts if h is not profiled for ms, what in h.held),
			              reverse=True)
			result["held_count"] = len(held)
			result["held_hosts"] = len({t for _, t, _ in held})
			result["held_max"] = [{"ms": ms, "host": t, "said": w} for ms, t, w in held[:5]]
			# AT THE ROUND'S END, at any time, a start's included (sec 2085): the
			# log's packing ran there in one call and held a host 3.4 to 4.9 s
			# each time it closed a segment, outside any measuring window.
			at_end = [(ms, t) for ms, t, w in held if w.startswith("a round's end held the loop")]
			result["held_round_end_max"] = at_end[0][0] if at_end else 0
			print("scale: held at the round's end: %d warning(s), the longest %d ms%s"
			      % (len(at_end), result["held_round_end_max"],
			         "".join("\nscale:   %s %s" % (t, w) for ms, t, w in held
			                 if w.startswith("a round's end held the loop"))[:1200]), flush=True)
			print("scale: loop held: %d warning(s) on %d host(s), %d in the window%s"
			      % (len(held), result["held_hosts"], result.get("held_in_window", 0),
			         "".join("\nscale:   %s %d ms: %s" % (t, ms, w) for ms, t, w in held[:5])),
			      flush=True)

			# THE WRITERS REFUSED, sec 2074, over the whole run: in an estate
			# that came together none is, at any size.
			unproved = sum(sum(h.unproved) for h in hosts)
			wrap_failed = [(h.tag, w) for h in hosts for w in h.wrap_failed]
			result["members_unproved"] = unproved
			result["members_unproved_hosts"] = sum(1 for h in hosts if h.unproved)
			result["wrap_failed"] = len(wrap_failed)
			print("scale: refused: %d member(s) did not prove, on %d host(s); %d wrap-key "
			      "exchange(s) failed%s"
			      % (unproved, result["members_unproved_hosts"], len(wrap_failed),
			         "".join("\nscale:   %s: %s" % tw for tw in wrap_failed[:3])), flush=True)

			if args.profile:
				profile(hosts, args)

			bad = []
			if short:
				bad.append("%d member(s) had not asked every sibling in %d rounds"
				           % (len(short), asked_limit))
			if len(reached) < n - 1 - (profiled is not None):
				bad.append("the setting reached %d of %d hosts in %d rounds"
				           % (len(reached), n - 1, spread_limit))
			if args.gate and (unproved or wrap_failed):
				bad.append("%d member(s) did not prove and %d wrap-key exchange(s) failed"
				           % (unproved, len(wrap_failed)))
			dead = [h.tag for h in hosts if h.proc.poll() is not None]
			if dead:
				bad.append("daemon(s) exited: %s" % ", ".join(dead[:10]))
			# HELD IN THE WINDOW: a start pairs every sibling at once, and is said
			# above but not judged here.
			if args.gate and result.get("held_in_window_max", 0) > args.held_ms:
				bad.append("a loop held %d ms in the window, past %d"
				           % (result["held_in_window_max"], args.held_ms))
			if args.gate and result["held_round_end_max"] > args.round_end_ms:
				bad.append("a round's end held a loop %d ms, past %d"
				           % (result["held_round_end_max"], args.round_end_ms))
			slow = {k: v for k, v in result["listing_ms"].items() if v > args.listing_ms}
			if args.gate and slow:
				bad.append("a listing of every host took %s, past %d ms"
				           % (", ".join("%s %d ms" % kv for kv in sorted(slow.items())), args.listing_ms))
			journal = result["kib_per_round_by_family"].get("journal", 0.0)
			# A DIGEST NAMES EVERY STREAM, so what the journal costs a round grows
			# with the estate: bounded a host of it, so any size checks it.
			if args.gate and args.journal_kib and journal > args.journal_kib * n:
				bad.append("the journal crossed %.0f KiB a member a round, past %.2f for each of "
				           "%d hosts" % (journal, args.journal_kib, n))
			# THE MEMBERS AND THE ROOT'S HOST, sec 2075: the members' answer named
			# every member with its chain, and every member asked the root's host
			# every round; by sums and in turns, each is bounded a host as well.
			members = result["kib_per_round_by_family"].get("members", 0.0)
			if args.gate and args.members_kib and members > args.members_kib * n:
				bad.append("the members crossed %.0f KiB a member a round, past %.2f for each of "
				           "%d hosts" % (members, args.members_kib, n))
			root_kib = result.get("kib_per_round_root") or 0.0
			if args.gate and args.root_kib and root_kib > args.root_kib * n:
				bad.append("the root's host moved %.0f KiB a round, past %.2f for each of %d hosts"
				           % (root_kib, args.root_kib, n))
			# A MEMBER'S WHOLE ROUND, sec 2174, NOT a host: where nothing changed it costs the same
			# at any size. And its memory, whose large tables were cleared whole in the heap.
			round_kib = (result.get("kib_per_round") or {}).get("median") or 0.0
			if args.gate and args.round_kib and round_kib > args.round_kib:
				bad.append("a member moved %.1f KiB a round, past %.1f whatever the hosts" % (round_kib, args.round_kib))
			held_mib = (result.get("private_dirty_mib") or {}).get("max") or 0.0
			if args.gate and args.memory_mib and held_mib > args.memory_mib:
				bad.append("a member held %.1f MiB of its own, past %.1f" % (held_mib, args.memory_mib))
			result["failed"] = bad
		except failed as e:
			result["failed"] = [str(e)]
		finally:
			for h in hosts:
				h.stop()
			# THE LOGS OF A FEW KEPT, where asked, for what the figures do not say.
			if args.keep_logs and hosts:
				import shutil
				os.makedirs(args.keep_logs, exist_ok=True)
				for h in hosts[:4]:
					if os.path.isdir(h.log_dir):
						shutil.copytree(h.log_dir, os.path.join(args.keep_logs, h.tag), dirs_exist_ok=True)
			until = time.monotonic() + 30.0
			for h in hosts:
				h.reap(until)
			alive = [h.tag for h in hosts if h.proc and h.proc.poll() is None]
			if alive:
				result.setdefault("failed", []).append("not gone: %s" % alive)
	phase("stopped")
	result["phases_s"] = phases
	result["log_reading_s"] = round(host.reading_s, 1)
	# WHERE THE RUN'S OWN TIME WENT, sec 2108: a run of 300 hosts outlasted
	# make's hour with nothing to say which phase held it.
	print("scale: the run's phases, s: %s; reading the logs %.0f s of them"
	      % (", ".join("%s %.0f" % kv for kv in phases.items()), host.reading_s), flush=True)
	if args.json:
		with open(args.json, "w") as f:
			json.dump(result, f, indent=1)
	if result.get("failed"):
		print("scale: FAILED -- %s" % "; ".join(result["failed"]))
		return 1 if (args.gate or "not gone" in str(result["failed"])) else 0
	print("scale: an estate of %d hosts measured" % n)
	return 0


def resources(hosts, mem, scratch, result):
	"""WHAT A RUN OF MANY TAKES OF ITS MACHINE, sec 2139: the UDP sockets open
	on it (every sibling asked has one, of the 28232 ephemeral ports), the most
	files a member holds and the root's, each member's store and log rate, and
	what the scratch holds in all -- what a larger run fails on first."""
	def fds(h):
		try:
			return len(os.listdir("/proc/%d/fd" % h.proc.pid))
		except OSError:
			return None

	def size(top):
		total = 0
		for where, _, names in os.walk(top):
			for name in names:
				try:
					total += os.lstat(os.path.join(where, name)).st_blocks * 512
				except OSError:
					pass
		return total / 1048576.0
	sockets = 0
	for table in ("/proc/net/udp", "/proc/net/udp6"):
		try:
			with open(table) as f:
				sockets += sum(1 for _ in f) - 1
		except OSError:
			pass
	result["udp_sockets"] = sockets
	result["fds"] = quantiles([v for v in map(fds, mem) if v is not None])
	result["fds_root"] = fds(hosts[0])
	result["store_mib"] = quantiles([size(h.store) for h in mem])
	result["store_mib_root"] = size(hosts[0].store)
	result["scratch_mib"] = size(scratch)
	print("scale: %d UDP sockets on the machine; files open at a member %s, root %s; a member's store %s, "
	      "root %.1f MiB; the scratch %.0f MiB; a member's log %s a minute"
	      % (sockets, fmt(result["fds"], "", 0), result["fds_root"], fmt(result["store_mib"], " MiB"),
	         result["store_mib_root"], result["scratch_mib"], fmt(result["log_mib_per_min"], " MiB", 2)),
	      flush=True)


def annotated(path):
	"""THE CALLGRIND PROFILE PRINTED, sec 2139: under test-run nothing is copied
	back. The functions of its last dump by their own instructions and by all
	they called, the first forty of each."""
	at = os.path.abspath(path)
	dumps = [os.path.join(os.path.dirname(at), n) for n in os.listdir(os.path.dirname(at))
	         if n.startswith(os.path.basename(at) + ".")]
	dump = max(dumps, key=os.path.getmtime) if dumps else at
	for how in ([], ["--inclusive=yes"]):
		try:
			r = subprocess.run(["callgrind_annotate", "--auto=no"] + how + [dump],
			                   capture_output=True, text=True, timeout=300)
		except (OSError, subprocess.TimeoutExpired) as e:
			print("scale: the profile was not read: %s" % e, flush=True)
			return
		lines = [l for l in r.stdout.splitlines() if "%)" in l][:41]
		for l in lines or [r.stderr[-300:]]:
			print("scale: callgrind%s %s" % (" with callees" if how else "", l[:170]))


def round_parts(hosts, profiled, result):
	"""WHERE A ROUND'S TIME WENT, sec 2108, from each host's "a round's parts"
	in the window: over every round, and over the slowest tenth -- each step's
	own time and the wait after it, as a share of those rounds' time -- and
	the slowest three rounds as their hosts said them."""
	every = [(total, parts, h.tag, peer) for h in hosts if h is not profiled
	         for (total, parts), peer in zip(h.parts, h.part_peers)]
	if not every:
		print("scale: a round's parts: none said in the window", flush=True)
		return
	every.sort(key=lambda r: -r[0])
	result["round_parts"] = {}
	for label, rounds in (("every round", every), ("the slowest tenth", every[:max(1, len(every) // 10)])):
		total = sum(r[0] for r in rounds) or 1
		own, waited = {}, {}
		for _, parts, _, _ in rounds:
			for name, (o, w) in parts.items():
				own[name] = own.get(name, 0) + o
				waited[name] = waited.get(name, 0) + w
		top = sorted(own, key=lambda k: -(own[k] + waited[k]))[:8]
		result["round_parts"][label] = {k: [round(own[k] / len(rounds)), round(waited[k] / len(rounds))]
		                                for k in top}
		print("scale: a round's parts, %s (%d, from %d ms), %% of their time own+waited: %s"
		      % (label, len(rounds), rounds[-1][0], ", ".join("%s %.0f+%.0f" % (k, 100.0 * own[k] / total,
		                                                                       100.0 * waited[k] / total)
		                                                      for k in top)), flush=True)
	result["round_parts_slowest"] = [{"host": t, "ms": total, "parts": parts} for total, parts, t, _ in every[:3]]
	for total, parts, t, peer in every[:3]:
		# THE PEER ITS RECONCILIATION WAITED LONGEST ON, sec 2116: its port, how
		# far into the pass it was over, and in how many asks.
		print("scale:   %s %d ms: %s%s" % (t, total, ", ".join("%s %d+%d" % (k, o, w) for k, (o, w) in
		                                                           sorted(parts.items(),
		                                                                  key=lambda kv: -sum(kv[1]))[:6]),
		                                   "; reconciled last with port %d, %d ms into the pass, %d asks" % (peer[1], peer[0], peer[2])
		                                   if peer else ""),
		      flush=True)


def touched_statics(h, fuzznetd, result):
	"""THE STATICS A DAEMON HAS WRITTEN, by symbol, sec 2123: each page of
	the binary's data and bss that /proc/PID/pagemap says is present and the
	process's alone, laid over `nm`'s symbols. The twelve largest, KiB."""
	try:
		nm = subprocess.run(["nm", "-S", "--defined-only", fuzznetd], capture_output=True,
		                    text=True, timeout=60).stdout
		base = None
		with open("/proc/%d/maps" % h.proc.pid) as f:
			for line in f:
				words = line.split()
				if len(words) > 5 and os.path.realpath(words[5]) == os.path.realpath(fuzznetd) \
				   and int(words[2], 16) == 0:
					base = int(words[0].split("-")[0], 16)
					break
		if base is None:
			return
		syms = []
		for line in nm.splitlines():
			words = line.split()
			if len(words) == 4 and words[2] in "bBdD":
				size = int(words[1], 16)
				if size >= 4096:
					syms.append((base + int(words[0], 16), size, words[3]))
		touched = []
		with open("/proc/%d/pagemap" % h.proc.pid, "rb") as pm:
			for addr, size, name in syms:
				first, last = addr // 4096, (addr + size - 1) // 4096
				pm.seek(first * 8)
				raw = pm.read((last - first + 1) * 8)
				# PRESENT (63) AND EXCLUSIVE (56): a page of its own, not
				# the zero page a read of untouched bss maps.
				n = sum(1 for i in range(0, len(raw), 8)
				        if (int.from_bytes(raw[i:i + 8], "little") >> 63) & 1
				        and (int.from_bytes(raw[i:i + 8], "little") >> 56) & 1)
				if n:
					touched.append((n * 4, size // 1024, name))
	except (OSError, ValueError, subprocess.SubprocessError) as e:
		print("scale: touched statics of %s not read: %s" % (h.tag, e))
		return
	touched.sort(reverse=True)
	result["touched_statics_" + h.tag] = sum(t[0] for t in touched)
	print("scale:   its touched statics of 4 KiB or more, %d KiB: %s" % (sum(t[0] for t in touched),
	      ", ".join("%s %d/%d" % (n, k, s) for k, s, n in touched[:12])))


def trim_probe(h, result):
	"""WHAT MALLOC HOLDS FREED, sec 2123: --trim asks one daemon, by gdb, for
	malloc_stats and malloc_trim(0), and says its private dirty before and
	after -- memory freed and kept by the allocator against memory in use."""
	before = h.memory_mib()
	try:
		r = subprocess.run(["gdb", "-p", str(h.proc.pid), "-batch", "-nx",
		                    "-ex", "call (void)malloc_stats()",
		                    "-ex", "call (int)malloc_trim(0)",
		                    "-ex", "call (void)malloc_stats()"],
		                   capture_output=True, text=True, timeout=60)
	except (OSError, subprocess.TimeoutExpired) as e:
		print("scale: trim of %s not asked: %s" % (h.tag, e))
		return
	after = h.memory_mib()
	try:
		with open(h.err_path, errors="replace") as f:
			stats = [l.strip() for l in f if "bytes" in l or l.startswith("Arena")][-16:]
	except OSError:
		stats = []
	if before and after:
		result["trim_" + h.tag] = [before["private_dirty"], after["private_dirty"]]
		print("scale: malloc_trim(0) at %s: private dirty %.2f -> %.2f MiB; gdb rc %d; malloc_stats: %s"
		      % (h.tag, before["private_dirty"], after["private_dirty"], r.returncode, "; ".join(stats)))


def profile(hosts, args):
	"""THE HOTTEST STEPS, by gdb sampling one member (perf is closed to users
	here): --profile SAMPLES stacks, a second apart, counted by function."""
	h = hosts[len(hosts) // 3]
	counts = {}
	for _ in range(args.profile):
		try:
			r = subprocess.run(["gdb", "-p", str(h.proc.pid), "-batch", "-nx", "-ex", "bt 25"],
			                   capture_output=True, text=True, timeout=20)
		except (OSError, subprocess.TimeoutExpired):
			continue
		frames = re.findall(r"^#\d+\s+(?:0x[0-9a-f]+ in )?(\S+) \(", r.stdout, re.M)
		for f in set(frames):
			counts[f] = counts.get(f, 0) + 1
		time.sleep(1.0)
	print("scale: profile of %s, %d samples, functions on the stack:" % (h.tag, args.profile))
	for f, c in sorted(counts.items(), key=lambda kv: -kv[1])[:30]:
		print("scale:   %4d  %s" % (c, f))


def main(argv):
	p = argparse.ArgumentParser(description="An estate of many hosts on one machine, measured.")
	p.add_argument("fuzznetd", help="the fault build's daemon, faults/fuzznetd")
	p.add_argument("--hosts", type=int, default=30)
	p.add_argument("--round", type=int, default=10, help="seconds a round (FZN_TUNE_PULL_EVERY)")
	p.add_argument("--window", type=float, default=60.0, help="seconds CPU and traffic are measured")
	p.add_argument("--asked-rounds", type=int, default=0)
	p.add_argument("--spread-rounds", type=int, default=0)
	p.add_argument("--stagger", action="store_true", help="the daemons started over one round, not at once")
	p.add_argument("--spreads", type=int, default=1, help="settings written one after another, each timed to every host")
	p.add_argument("--held-ms", type=int, default=3000)
	p.add_argument("--round-end-ms", type=int, default=1000,
	               help="with --gate, the longest a round's end may hold a loop, at any time")
	p.add_argument("--listing-ms", type=int, default=1000,
	               help="with --gate, the longest a listing of every host may take")
	p.add_argument("--journal-kib", type=float, default=0.0,
	               help="with --gate, the most the journal may cross a member a round, KiB a host")
	p.add_argument("--members-kib", type=float, default=0.0,
	               help="with --gate, KiB the members may cross a member a round, for each host")
	p.add_argument("--root-kib", type=float, default=0.0,
	               help="with --gate, KiB the root's host may move a round, for each host")
	p.add_argument("--round-kib", type=float, default=0.0,
	               help="with --gate, KiB a member may move a round, whatever the hosts")
	p.add_argument("--memory-mib", type=float, default=0.0,
	               help="with --gate, MiB of its own a member may hold")
	p.add_argument("--gate", action="store_true", help="fail on a figure past its bound")
	p.add_argument("--jobs", type=int, default=8)
	p.add_argument("--nice", type=int, default=19,
	               help="the daemons' niceness, so this script keeps a share of the machine to read them")
	p.add_argument("--log-segment", type=int, default=16 << 20)
	p.add_argument("--deadline", type=float, default=1800.0)
	p.add_argument("--profile", type=int, default=0, help="gdb samples of one member")
	p.add_argument("--callgrind", help="run one member under callgrind, its output here")
	p.add_argument("--trim", action="store_true",
	               help="ask the root and the median member to malloc_trim(0) at the window's end, by gdb")
	p.add_argument("--massif", help="run one member under massif, its heap at the window's end here")
	p.add_argument("--json", help="write the figures here")
	p.add_argument("--keep-logs", help="copy the root's and three members' logs here")
	args = p.parse_args(argv[1:])
	if args.hosts < 3:
		p.error("--hosts: three at least")
	return run(args)


if __name__ == "__main__":
	sys.exit(main(sys.argv))
