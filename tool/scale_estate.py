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
    bytes     what crossed per round, up and down, from `get transfer`
    asked     how long until every host had asked every sibling once
              (its debug line "a sibling in this round's turn")
    spread    how long one setting, written on one member, took to read on
              every other host
    held      the loop-held warnings (secs 993/994), and the longest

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

BOUNDED FROM INSIDE: one deadline over the whole run (--deadline), every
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
# THE ESTATE'S WRITERS REFUSED, sec 2074: members a pull could not take, and
# wrap keys a sibling would not exchange -- past a table of 80 writers, both.
UNPROVED_RE = re.compile(r"(\d+) member\(s\) from \S+ did not prove")
WRAP_FAILED_RE = re.compile(r"refused: unsupported|wrap keys with \S+: the peer's answer")
# WHAT A PASS OF RECONCILIATION MOVED, by message and class or kind (sec 2093).
RECONCILE_RE = re.compile(r"reconcile pass moved [^:]*:((?: \d+\.\d+:\d+/\d+/\d+)+)")
RECONCILE_TYPES = {1: "digest", 3: "ids", 5: "objects", 7: "base", 9: "buckets", 11: "bucket-ids",
                   13: "item", 15: "item-put", 17: "held", 19: "card", 21: "row-put",
                   22: "class-sums", 24: "class-bucket-ids"}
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
		self.unproved = []
		self.wrap_failed = []
		self.reconcile = {}

	def start(self, fuzznetd, extra, env, segment, wrap=()):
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
		self.proc = subprocess.Popen(argv, stdout=self.err, stderr=subprocess.STDOUT, env=env,
		                             start_new_session=True, preexec_fn=goes_with_us)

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

	def read_log(self):
		"""What the log said since the last read, read once."""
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
		self.log_rest = data[cut:]
		text = data[:cut].decode(errors="replace")
		# EACH PATTERN OVER THE WHOLE TEXT, not each line through every one:
		# at 300 hosts the debug logs outran a reader that split them into
		# lines, and the run passed its deadline reading (sec 2074).
		for p in ASKED_RE.findall(text):
			self.asked.add(int(p))
		for m in ROUND_END_RE.finditer(text):
			self.rounds.append(int(m.group(1)))
		for m in UNPROVED_RE.finditer(text):
			self.unproved.append(int(m.group(1)))
		for regex, into in ((HELD_RE, self.held), (WRAP_FAILED_RE, self.wrap_failed)):
			for m in regex.finditer(text):
				start = text.rfind("\n", 0, m.start()) + 1
				end = text.find("\n", m.end())
				line = text[start:end if end >= 0 else len(text)].split(" - - ", 1)[-1][:200]
				into.append((int(m.group(1)), line) if into is self.held else line)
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
			print("scale: %d members joined to the root in %.0f s" % (members, result["join_s"]),
			      flush=True)

			began = time.monotonic()
			# ONE MEMBER UNDER CALLGRIND, where asked: perf is closed to users
			# here, and a daemon idle in poll most of the time samples as poll.
			profiled = mem[len(mem) // 3] if args.callgrind else None

			def launch(h):
				extra = ["--udp-port=%d" % h.port]
				if h is not root:
					extra += ["--root-at", "127.0.0.1", str(root.port)]
				wrap = ["valgrind", "--tool=callgrind", "--instr-atstart=no",
				        "--callgrind-out-file=" + os.path.abspath(args.callgrind)] \
				       if h is profiled else ()
				h.start(fuzznetd, extra, env, args.log_segment, wrap)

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
			for h in hosts:
				answering(h)
				a = ask(h.sock, "set setting host net/address 127.0.0.1 %d" % h.port)
				if not a.startswith("ok"):
					raise failed("%s: setting its address answered %r" % (h.tag, a))
			started = time.monotonic()
			result["start_s"] = round(started - began, 1)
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
			for h in hosts:
				h.read_log()
				h.rounds = []
				h.reconcile = {}
			asked_at, asked_rounds = {}, {}
			while True:
				now = time.monotonic()
				for h in mem:
					if h.tag in asked_at or h is profiled:
						continue
					# THE DEADLINE INSIDE THE PASS: one over 300 hosts' logs on a
					# loaded machine took longer than what was left of it.
					if time.monotonic() > deadline:
						break
					h.read_log()
					if want[h.tag] <= h.asked:
						asked_at[h.tag] = now - started
						asked_rounds[h.tag] = len(h.rounds)
				waiting = [h for h in mem if h.tag not in asked_at and h is not profiled]
				if not waiting or all(len(h.rounds) > asked_limit for h in waiting) \
				   or now > asked_by or now > deadline:
					break
				time.sleep(1.0)
			short = {h.tag: len(want[h.tag] - h.asked) for h in mem
			         if h.tag not in asked_at and h is not profiled}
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

			# THE WINDOW: CPU, transfer and rounds over --window seconds.
			for h in hosts:
				h.read_log()
				h.rounds = []
			held_before = {h.tag: len(h.held) for h in hosts}
			t0 = {h.tag: h.ticks() for h in hosts}
			x0 = {h.tag: h.transfer() for h in hosts}
			w0 = time.monotonic()
			# THE PROFILE OVER THE WINDOW ALONE: a start, which applies the whole
			# journal, is not what a round costs.
			if profiled:
				subprocess.run(["callgrind_control", "-i", "on", str(profiled.proc.pid)],
				               capture_output=True, timeout=60)
			time.sleep(max(0.0, min(args.window, deadline - time.monotonic() - 60)))
			if profiled:
				subprocess.run(["callgrind_control", "-d", str(profiled.proc.pid)],
				               capture_output=True, timeout=120)
				subprocess.run(["callgrind_control", "-i", "off", str(profiled.proc.pid)],
				               capture_output=True, timeout=60)
			t1 = {h.tag: h.ticks() for h in hosts}
			x1 = {h.tag: h.transfer() for h in hosts}
			w1 = time.monotonic()
			hz = os.sysconf("SC_CLK_TCK")
			span = w1 - w0
			cpu, rss, per_round, round_ms, cpu_round, rounds_seen = {}, {}, {}, [], {}, {}
			for h in hosts:
				h.read_log()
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
			result["cpu_pct"] = quantiles([v for k, v in cpu.items() if k != "r"])
			result["cpu_pct_root"] = cpu.get("r")
			result["cpu_s_per_round"] = quantiles([v for k, v in cpu_round.items() if k != "r"])
			result["rounds_in_window"] = quantiles([v for k, v in rounds_seen.items() if k != "r"])
			result["log_mib_per_min"] = quantiles([h.log_bytes / 1048576.0 / max(1.0, (w1 - started) / 60.0)
			                                       for h in mem])
			result["rss_mib"] = quantiles([v for k, v in rss.items() if k != "r"])
			result["rss_mib_root"] = rss.get("r")
			result["kib_per_round"] = quantiles([v for k, v in per_round.items() if k != "r"])
			result["kib_per_round_root"] = per_round.get("r")
			result["round_ms"] = quantiles(round_ms)
			print("scale: window %.0f s: CPU per member, %% of a core: %s; root %.1f %%"
			      % (span, fmt(result["cpu_pct"], "", 2), cpu.get("r", -1)), flush=True)
			print("scale: CPU per member per round: %s; rounds in the window %s"
			      % (fmt(result["cpu_s_per_round"], " s", 3), fmt(result["rounds_in_window"], "", 0)))
			print("scale: RSS per member: %s; root %.1f MiB"
			      % (fmt(result["rss_mib"], " MiB"), rss.get("r", -1)))
			print("scale: traffic per member per round, up+down: %s; root %.1f KiB"
			      % (fmt(result["kib_per_round"], " KiB"), per_round.get("r", -1)))
			print("scale: by family, KiB per member per round: %s"
			      % ", ".join("%s %.1f" % kv for kv in sorted(result["kib_per_round_by_family"].items(),
			                                                   key=lambda kv: -kv[1])))
			print("scale: a round's own time, every host: %s" % fmt(result["round_ms"], " ms", 0),
			      flush=True)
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
			writer = mem[len(mem) // 2]
			value = "s%d" % os.getpid()
			a = ask(writer.sock, "set setting host x/scale %s" % value)
			if not a.startswith("ok"):
				raise failed("the writer's setting answered %r" % a)
			wrote = time.monotonic()
			spread_limit = args.spread_rounds or (turns + 6)
			# A ROUND AS LONG AS THE HOSTS' OWN, where they outlast the period.
			round_s = max(float(args.round), (result["round_ms"]["median"] or 0) / 1000.0)
			spread_by = wrote + spread_limit * round_s
			line = "get setting host=%s x/scale" % writer.key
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
			result["spread_s"] = quantiles(list(reached.values()))
			result["spread_reached"] = len(reached)
			result["spread_rounds_allowed"] = spread_limit
			print("scale: spread: one setting reached %d of %d hosts, %s; %d round(s) allowed"
			      % (len(reached), n - 1, fmt(result["spread_s"], " s", 0), spread_limit), flush=True)

			# THE LISTINGS THAT NAME EVERY HOST, each page asked until the last:
			# `list responsible` and `list setting-holders` (secs 820, 811), each of
			# which read every sibling again for each host it named (sec 2067).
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

			for h in hosts:
				h.read_log()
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
	if args.json:
		with open(args.json, "w") as f:
			json.dump(result, f, indent=1)
	if result.get("failed"):
		print("scale: FAILED -- %s" % "; ".join(result["failed"]))
		return 1 if (args.gate or "not gone" in str(result["failed"])) else 0
	print("scale: an estate of %d hosts measured" % n)
	return 0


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
	p.add_argument("--gate", action="store_true", help="fail on a figure past its bound")
	p.add_argument("--jobs", type=int, default=8)
	p.add_argument("--log-segment", type=int, default=16 << 20)
	p.add_argument("--deadline", type=float, default=1800.0)
	p.add_argument("--profile", type=int, default=0, help="gdb samples of one member")
	p.add_argument("--callgrind", help="run one member under callgrind, its output here")
	p.add_argument("--json", help="write the figures here")
	p.add_argument("--keep-logs", help="copy the root's and three members' logs here")
	args = p.parse_args(argv[1:])
	if args.hosts < 3:
		p.error("--hosts: three at least")
	return run(args)


if __name__ == "__main__":
	sys.exit(main(sys.argv))
