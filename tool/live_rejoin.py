#!/usr/bin/env python3
"""A member away past the journal's window, rejoining: `make livecheck`, sec 554.

Two stores over loopback. A makes a root and pairs B with a grant B can pass
on; B joins A's estate. Everything below phase b runs on the real clock, and
setup and phase a under `faketime` sixty-two days back, so what they write is
older than the 60-day window when A next cuts:

    a  A sets x/old; B, serving with --root-at A, takes it by the journal and
       is stopped; A then sets x/away, writes a note and a message line,
       none of which B pulls
    b  A, on the real clock, sets x/now and cuts what is older than the
       window -- x/old's, x/away's and the note's records among it. B
       starts: its pull finds both of A's streams cut below what it lacks,
       moves each up to A's base (sec 552), and reconciliation brings x/away
       and the note's claim (secs 551, 555), which no journal holds any
       more; the note lists, its wrap key given by the wraps exchange; and
       the line comes by its conversation's bucket (sec 564), its key
       asked of A, and reads
    c  B restarts: its journal follows from the new bases, the pull misses
       nothing, and the settings and the note read
    d  C, a device paired to A with a plain --accept and so of an estate of
       its own, pulls from A: its reconcile pass counts A as another
       estate's and fetches nothing (sec 556)
    e  E joins A's estate under `policy messages drop`: its rules would not
       hold the old month, so its reconcile pass passes it over rather than
       fetching it, and no line lists (sec 566). Without the policy it
       would file the line, as B did. `get message held-back` names the
       month and A's line in it (sec 792)
    f  B, with A down, writes a line under the old clock, then cuts it from
       its own journal on the real clock. A pulls from nobody, so only B's
       push can bring it (sec 569): B's pass pushes it, and it reads at A,
       its key given by B's own key round
    g  logs on the bucket exchange (sec 571), A and B with segments of 4 KiB
       in log directories kept across runs: short runs until each has closed
       a segment, one that packs them, and in the next B pushes its own to A,
       which keeps
       them as copies under B's key, while B, without the retention
       capability, takes none of A's. A then grants B the capability, read
       off that copy directory's name, and B takes A's
    h  B restarted with `archive * copy count 0` moves its copies of A's
       segments to its archive's copy/AKEY/, and holds none in its copies
       (sec 590); restarted with `prune * copy archived count 0` and `keep *
       copy archived count 1`, it keeps the newest there (sec 591)
    i  B archives its own segments, which A holds as copies; with the
       estate's `archive/replicas` at 3, `prune * archived count 0` holds
       every fossil back, two hosts holding each; at 2 it prunes them
       (sec 592); and the same of its archived copy of A's (sec 593). With
       both to prune the two there are, one of them stays (sec 2217)
    j  B archives segments again and, with the estate's `archive/erasure`
       at 1+1, cuts each fossil into two pieces placed over its two hosts:
       A keeps one piece of each, the one placed on it, and B both until
       they are counted (sec 597); then, under `prune * archived count 0`,
       B finds A holding its pieces, counts each fossil held by two hosts,
       prunes the wholes and lets go of its copies of A's pieces (sec 599)
    k  A loses the files of the pieces it keeps: asked, it answers it does
       not hold them, and B -- whose copies of them are gone -- rebuilds
       each fossil from its own piece, cuts it again and puts A's back
       (sec 600)

The waits are on the daemons' own lines -- A's cut pass, B's reconcile
pass, B's "moved up" -- and each is checked before the settings are.

BOUNDED FROM INSIDE: one deadline over the whole run, each daemon in its own
process group, stopped with TERM and then KILL, and checked gone. Scratch is
two TemporaryDirectory trees, the sockets under /tmp because
`fzn_socket_path_ok` wants a short absolute path.

Exit 0 on a pass, 1 on a failure, 0 with SKIPPED when faketime is absent --
said, not silent.
"""

import datetime
import fcntl
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_trim import FAKETIME_CLASH, FAKETIME_TRIES, ask, failed, left, start_daemon, \
                      stop_process  # noqa: E402

CAPABILITY = ["--fuzznet-service=1", "--fuzznet-product=1"]
CUT_RE = re.compile(r"cut pass: a window of (\d+) day\(s\), (\d+) record\(s\) cut")
RECONCILE_RE = re.compile(r"reconcile pass: (\d+) peer\(s\), (\d+) of another estate passed "
                          r"over, (\d+) lacked, (\d+) applied, (\d+) waiting, (\d+) refused")
MOVED_RE = re.compile(r"(\d+) stream\(s\) moved up to 127\.0\.0\.1's base")
WITNESS_RE = re.compile(r"an estate stream moved up to 127\.0\.0\.1's base, its bridge "
                        r"confirmed by (\d+) other peer\(s\) of (\d+) asked")
LINES_RE = re.compile(r"reconcile pass: .*; lines (\d+) lacked, (\d+) filed, (\d+) month\(s\) "
                      r"passed over")
PACKED_RE = re.compile(r"segment\(s\) of \S+ packed")
SEGMENTS_RE = re.compile(r"segments (\d+) taken, (\d+) refused, (\d+) pushed")
OWN_ARCHIVED_RE = re.compile(r"\d+ segment\(s\) of fuzznetd archived to ")
OWN_PRUNED_RE = re.compile(r"\d+ archived segment\(s\) of fuzznetd pruned")
REPLICAS_RE = re.compile(r"replicas: (\d+) fossil\(s\) the archive's rules would prune, (\d+) "
                         r"held by fewer than (\d+) host\(s\)")
COPY_PRUNED_RE = re.compile(r"(\d+) archived copied segment\(s\) of \S+ of [0-9a-f]{8} pruned")
COPY_ARCHIVED_RE = re.compile(r"\d+ copied segment\(s\) of \S+ of [0-9a-f]{8} archived")
PUSHED_RE = re.compile(r"passed over, (\d+) pushed")
COUNTED_RE = re.compile(r"pieces: (\d+) cut fossil\(s\), (\d+) held by too few hosts, (\d+) "
                        r"piece\(s\) let go to their keepers, (\d+) put back, (\d+) moved off "
                        r"gone hosts")
PIECES_RE = re.compile(r"pieces of archived segments: (\d+) taken, (\d+) pushed, (\d+) "
                       r"refused there")
# A ROUND'S END, said by the round itself (sec 637): `daemon.settled`.
ROUND_DONE_RE = re.compile(r"node/round - - a round's end, \d+ ms")
MISSING_RE = re.compile(r"claims no longer hold what this node lacks|would not move")


def port_free(port):
	"""Whether UDP `port` can be bound now, on every address as the daemon
	binds it (sec 743)."""
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	try:
		s.bind(("", port))
		return True
	except OSError:
		return False
	finally:
		s.close()


PORTS_KEPT = []


def port_keep(ports):
	"""Whether `ports` are this script's own until it ends, by a lock on a file
	named for each: two scripts started together found the same slot free
	and one's daemon could not bind, in some twelve of 237 under load; and
	a host a script had stopped found its port taken when it came back.
	A lock goes with its process, so nothing is left held."""
	where = "/tmp/fzn-live-ports-%d" % os.getuid()
	os.makedirs(where, mode=0o700, exist_ok=True)
	mine = []
	for p in ports:
		f = open(os.path.join(where, str(p)), "a")
		mine.append(f)
		try:
			fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
		except OSError:
			for g in mine:
				g.close()
			return False
	# LOOKED AT ONCE MORE, now that nobody else may begin there.
	if not all(port_free(p) for p in ports):
		for g in mine:
			g.close()
		return False
	PORTS_KEPT.extend(mine)
	return True


def free_slot(start, width, slots, n):
	"""The first port of a slot of `width` in `slots` from `start`, from the
	pid's on, whose first `n` ports all bind now: a block inside the
	ephemeral range (32768 up), where any client socket may hold a port, as
	live_logs.py, live_group_skew.py and live_faults.py keep theirs, below
	32768 having no block left (sec 743). Failed when none is free."""
	for t in range(slots):
		at = start + ((os.getpid() + t) % slots) * width
		if all(port_free(at + i) for i in range(n)) and port_keep(range(at, at + n)):
			return at
	raise failed("no slot of %d free port(s) in %d-%d" % (n, start, start + slots * width - 1))


def command(run, args, fake):
	"""One fuzznetd command that exits; its stdout's last line."""
	argv = [run.fuzznetd] + args + CAPABILITY
	if fake:
		argv = ["faketime", "-f", fake] + argv
	env = dict(os.environ)
	env["FAKETIME_DONT_FAKE_MONOTONIC"] = "1"
	for _ in range(FAKETIME_TRIES):
		r = subprocess.run(argv, capture_output=True, timeout=min(20.0, left()), env=env)
		if FAKETIME_CLASH.encode() not in r.stderr:
			break
	if r.returncode != 0:
		# THE END OF STDERR, where a failure says why: the head is the
		# identity line and its path, which hid an exit 3 (sec 1348).
		raise failed("%s answered %d: %s" % (args[1], r.returncode,
		                                     r.stderr.decode(errors="replace")[-600:]))
	return r.stdout.decode().strip().splitlines()[-1]


class daemon:
	"""One fuzznetd over a store, stopped and reaped on every path out."""

	def __init__(self, run, tag, store, sock, fake=None, extra=(), log_dir=None):
		self.tag = tag
		# A LOG DIRECTORY KEPT ACROSS RUNS when named, so segments one run
		# closed are packed by the next.
		self.log_dir = log_dir or os.path.join(run.scratch, "log-" + tag)
		# A KEPT DIRECTORY'S FILE HOLDS EARLIER RUNS' LINES: this run's are
		# told by its pid, which every line names. AND SO DOES ONE LEFT BY AN
		# EARLIER DAEMON OF THE SAME TAG, sec 759: live_relay's phases e and f
		# both named theirs `a-f0`, f's wait for a round's end matched e's
		# line in the same file, and each of f's daemons stopped before its
		# round had delivered -- a fault read for an hour as the daemon's.
		self.kept = bool(log_dir) or os.path.isdir(self.log_dir)
		# THIS RUN'S PACKED SEGMENTS, decompressed once each: see `log`.
		self.packed = {}
		self.read_so_far = {}
		if not os.path.isdir(self.log_dir):
			os.mkdir(self.log_dir)
		if os.path.exists(sock):
			os.unlink(sock)
		argv = [run.fuzznetd, "--socket=" + sock, "--fuzznet-dir=" + store,
		        "--log-dir=" + self.log_dir, "--log-level=debug"] + CAPABILITY + list(extra)
		env = dict(os.environ)
		self.wrapped = bool(fake)
		if fake:
			argv = ["faketime", "-f", fake] + argv
			env["FAKETIME_DONT_FAKE_MONOTONIC"] = "1"
		self.err_path = os.path.join(run.scratch, tag + ".err")
		self.err = open(self.err_path, "wb")
		start_daemon(self, run, argv, env, sock, tag)
		live_trim.DAEMONS[sock] = self

	def stderr(self):
		self.err.flush()
		with open(self.err_path, "rb") as f:
			return f.read(4096).decode(errors="replace")

	def log(self):
		"""This run's log: the current file's lines, which a kept directory's
		earlier runs have rotated away -- and this run's own packed segments,
		named by its pid. A round packs the segment it has just written, so
		a wait begun after it reading the current file alone missed what the
		round said and waited out the next round instead (sec 637). Each
		segment decompressed once; without `zstd`, the current file alone."""
		# READ AGAIN WHEN A FILE GOES, sec 745: a round packs the current
		# file between the listing and the open, and the open met nothing
		# there -- one erasure run in ten at 5% loss failed so. Listed
		# again, its lines are in the segment it was packed into.
		for _ in range(5):
			try:
				text = self._read_log()
				break
			except FileNotFoundError:
				continue
		else:
			text = self._read_log()
		if self.kept:
			mine = " %d@" % self.proc.pid
			text = "".join(l for l in text.splitlines(True) if mine in l)
		return text

	def _read_log(self):
		"""One pass of `log`: FileNotFoundError when a file goes under it."""
		text = ""
		own = ".%d." % self.proc.pid
		for name in sorted(os.listdir(self.log_dir)):
			path = os.path.join(self.log_dir, name)
			if not os.path.isfile(path):
				continue
			if name.endswith(".log.zst") and own in name:
				if name not in self.packed:
					try:
						self.packed[name] = subprocess.run(
							["zstd", "-dcq", path], capture_output=True,
							timeout=30).stdout.decode(errors="replace")
					except (OSError, subprocess.TimeoutExpired):
						self.packed[name] = ""
				text += self.packed[name]
				continue
			if not name.endswith(".log"):
				continue
			# ALL OF IT, what was read before kept: the first MiB alone was
			# read, so a wait in a long run at debug missed a line that was
			# there. By the inode, since a segment packed leaves its name.
			with open(path, "rb") as f:
				inode = os.fstat(f.fileno()).st_ino
				had = self.read_so_far.get(inode, b"")
				# A NUMBER USED AGAIN by another file begins otherwise.
				if f.read(min(len(had), 256)) != had[:256]:
					had = b""
				f.seek(len(had))
				had += f.read()
				self.read_so_far[inode] = had
			text += had.decode(errors="replace")
		return text

	def wait_for(self, pattern, what, within=30.0):
		"""The first match of `pattern` in this daemon's log, within `within`
		seconds, 30 unless a caller has measured that its wait is longer."""
		until = time.monotonic() + within
		while True:
			m = pattern.search(self.log())
			if m:
				return m
			if self.proc.poll() is not None:
				raise failed("%s: the daemon exited before %s:\n%s"
				             % (self.tag, what, self.stderr()))
			if left() < 0.1 or time.monotonic() > until:
				# ITS LAST WORDS ON LOGS AND PIECES, which is where a phase
				# that waits on them most often went wrong.
				said = [l for l in self.log().splitlines() if "log/copy" in l][-6:]
				raise failed("%s: no %s was logged within %d s%s%s" % (
					self.tag, what, within, "".join("\n  " + l for l in said),
					self.stuck()))
			time.sleep(0.2)

	def stuck(self):
		"""WHAT A DAEMON THAT SAID NOTHING WAS DOING, sec 740: its state
		and wait channel, and a backtrace written beside its log, so a run
		kept with `--keep` holds it. A daemon that logged nothing for two
		minutes while its peers passed it over could not be told hung from
		slow once it was stopped. gdb detaches at the end of its batch and
		is held to 30 s; without gdb, the state alone."""
		try:
			with open("/proc/%d/stat" % self.proc.pid) as f:
				state = f.read().rsplit(")", 1)[1].split()[0]
			with open("/proc/%d/wchan" % self.proc.pid) as f:
				wchan = f.read().strip() or "-"
		except (OSError, IndexError):
			return ""
		path = os.path.join(self.log_dir, "stuck-%d.txt" % self.proc.pid)
		try:
			with open(path, "wb") as out:
				subprocess.run(["gdb", "-nx", "--batch", "-p", str(self.proc.pid),
				                "-ex", "thread apply all bt"], stdout=out,
				               stderr=subprocess.STDOUT, timeout=30)
		except (OSError, subprocess.TimeoutExpired):
			path = None
		return "\n  state %s, waiting in %s%s" % (
			state, wchan, ", backtrace in " + path if path else "")

	def settled(self, after, within=60.0):
		"""THE END OF THE ROUND that logged `after`, a match `wait_for`
		returned: the first "a round's end" logged after it. A round answers
		between its steps (sec 637), so what it produces -- notes indexed,
		lines filed, a fetch made -- is asked for once its round has ended,
		not at a marker it logged on the way."""
		text = after.string
		eol = text.find("\n", after.start())
		line = text[text.rfind("\n", 0, after.start()) + 1:eol if eol >= 0 else len(text)]
		until = time.monotonic() + within
		while True:
			text = self.log()
			at = text.find(line)
			m = ROUND_DONE_RE.search(text, at) if at >= 0 else None
			if m:
				return m
			if self.proc.poll() is not None:
				raise failed("%s: the daemon exited before its round's end:\n%s"
				             % (self.tag, self.stderr()))
			if left() < 0.1 or time.monotonic() > until:
				raise failed("%s: the round that logged %r did not end within %d s"
				             % (self.tag, line[:80], within))
			time.sleep(0.2)

	def stop(self):
		stop_process(self.proc, self.wrapped)
		self.err.close()


def expect(sock, tag, line, want):
	reply = ask(sock, line)
	if reply != want:
		raise failed("%s: %s answered %r, expected %r" % (tag, line, reply, want))


def listed(sock, tag):
	"""The note A wrote while B was away, listed at B."""
	reply = ask(sock, "list note top")
	if not reply.startswith("ok ") or ",away-note," not in reply:
		raise failed("%s: list note top answered %r, without away-note" % (tag, reply))


CONTACT = "5a" * 32
LINE_ID = "02" + "00" * 15
PUSHED_CONTACT = "7c" * 32
PUSHED_ID = "03" + "00" * 15


def line_reads(sock, tag):
	"""The line A wrote while B was away, readable at B, within 30 s: its
	key is asked for in the round that filed it, or the next."""
	until = time.monotonic() + 30.0
	while True:
		reply = ask(sock, "list message " + CONTACT)
		fields = reply.split(" ", 4)
		if len(fields) == 5 and fields[0] == "ok" and fields[2] == "1":
			parts = fields[4].split(",")
			if len(parts) >= 9 and parts[7] == "1" and parts[8] == "away-line":
				return
		if time.monotonic() > until or left() < 0.1:
			raise failed("%s: list message answered %r, without away-line readable"
			             % (tag, reply))
		time.sleep(0.5)


def reads_at(sock, tag, contact, text):
	"""`contact`'s one line, `text`, readable at `sock` within 30 s."""
	until = time.monotonic() + 30.0
	while True:
		reply = ask(sock, "list message " + contact)
		fields = reply.split(" ", 4)
		if len(fields) == 5 and fields[0] == "ok" and fields[2] == "1":
			parts = fields[4].split(",")
			if len(parts) >= 9 and parts[7] == "1" and parts[8] == text:
				return
		if time.monotonic() > until or left() < 0.1:
			raise failed("%s: list message answered %r, without %s readable"
			             % (tag, reply, text))
		time.sleep(0.5)


def main(argv):
	if len(argv) != 2:
		print("usage: live_rejoin.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not shutil.which("faketime"):
		print("livecheck: no faketime on PATH, so the rejoin was SKIPPED")
		return 0

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port = str(free_slot(20000, 1, 2000, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		a_dir = os.path.join(scratch, "a")
		b_dir = os.path.join(scratch, "b")
		a_sock = os.path.join(sock_dir, "a")
		b_sock = os.path.join(sock_dir, "b")
		os.mkdir(a_dir)
		os.mkdir(b_dir)
		then = datetime.datetime.now() - datetime.timedelta(days=62)
		fake = "@" + then.strftime("%Y-%m-%d") + " 12:00:00"
		try:
			# SETUP, under the old clock, so the grants are not from the
			# future when phase a judges them.
			command(run, ["--fuzznet-dir=" + a_dir, "--new-root"], fake)
			prekey = command(run, ["--fuzznet-dir=" + b_dir, "--prekey"], fake)
			card = command(run, ["--fuzznet-dir=" + a_dir, "--pair=" + prekey, "--delegable"],
			               fake)
			command(run, ["--fuzznet-dir=" + b_dir, "--accept=" + card, "--join"], fake)

			# a: B takes x/old by the journal, then A sets x/away unseen.
			a = daemon(run, "a1", a_dir, a_sock, fake=fake, extra=["--udp-port=" + port])
			try:
				expect(a_sock, "a", "set setting estate x/old 1", "ok")
				b = daemon(run, "b1", b_dir, b_sock, fake=fake,
				           extra=["--root-at", "127.0.0.1", port])
				try:
					b.settled(b.wait_for(RECONCILE_RE, "reconcile pass"))
					expect(b_sock, "a", "get setting estate x/old", "ok root 1")
				finally:
					b.stop()
				expect(a_sock, "a", "set setting estate x/away 1", "ok")
				expect(a_sock, "a", "set setting estate x/after 1", "ok")
				reply = ask(a_sock, "add note top away-note")
				if not reply.startswith("ok"):
					raise failed("a: add note answered %r" % reply)
				reply = ask(a_sock, "add message %s out %s away-line" % (CONTACT, LINE_ID))
				if not reply.startswith("ok"):
					raise failed("a: add message answered %r" % reply)
				# ONE MORE OF EACH, sec 2203: a cut leaves a stream's last record.
				for what in ("add note top after-note", "add message %s out %s after-line" % ("5e" * 32, "5e" * 16)):
					reply = ask(a_sock, what)
					if not reply.startswith("ok"):
						raise failed("a: %s answered %r" % (what, reply))
			finally:
				a.stop()
			print("livecheck: a: B took x/old by the journal and left; A set x/away under %s"
			      % fake)

			# b: A cuts, B rejoins past the window.
			a = daemon(run, "a2", a_dir, a_sock, extra=["--udp-port=" + port])
			try:
				cut = a.wait_for(CUT_RE, "cut pass")
				if int(cut.group(2)) < 2:
					raise failed("b: A's cut pass cut %s record(s); x/old's and x/away's "
					             "were older than the window" % cut.group(2))
				expect(a_sock, "b", "set setting estate x/now 1", "ok")
				b = daemon(run, "b2", b_dir, b_sock, extra=["--root-at", "127.0.0.1", port])
				try:
					moved = b.wait_for(MOVED_RE, "move up to A's base")
					rec = b.wait_for(RECONCILE_RE, "reconcile pass")
					if int(rec.group(2)) != 0 or int(rec.group(4)) < 1 or int(rec.group(6)) != 0:
						raise failed("b: B's reconcile pass passed %s peer(s) over, applied %s "
						             "and refused %s; x/away is in no journal"
						             % (rec.group(2), rec.group(4), rec.group(6)))
					for key in ("x/old", "x/away", "x/now"):
						expect(b_sock, "b", "get setting estate " + key, "ok root 1")
					witnessed = b.wait_for(WITNESS_RE, "the estate bridge's witness count")
					if witnessed.groups() != ("0", "0"):
						raise failed("b: B's estate bridge was confirmed by %s of %s; it pulls "
						             "from A alone" % witnessed.groups())
					if moved.group(1) != "3":
						raise failed("b: B moved %s stream(s) up; A's estate, notes and "
						             "conversations streams were cut below it" % moved.group(1))
					b.settled(witnessed)
					listed(b_sock, "b")
					line_reads(b_sock, "b")
				finally:
					b.stop()
				print("livecheck: b: A cut %s record(s); B moved %s stream(s) up to A's base "
				      "and reconciled %s object(s); x/old, x/away and x/now read"
				      % (cut.group(2), moved.group(1), rec.group(4)))

				# c: B restarts, from the new base, missing nothing.
				b = daemon(run, "b3", b_dir, b_sock, extra=["--root-at", "127.0.0.1", port])
				try:
					rec = b.wait_for(RECONCILE_RE, "reconcile pass")
					b.settled(rec)
					if MISSING_RE.search(b.log()):
						raise failed("c: B's pull after the move still missed a stream")
					for key in ("x/old", "x/away", "x/now"):
						expect(b_sock, "c", "get setting estate " + key, "ok root 1")
					listed(b_sock, "c")
					line_reads(b_sock, "c")
				finally:
					b.stop()
			finally:
				a.stop()
			print("livecheck: c: B restarted from the new base, missing nothing, "
			      "the three settings read")

			# d: a device paired to A, not joined, is of an estate of its
			# own: it pulls from A and reconciles nothing with it. sec 556.
			c_dir = os.path.join(scratch, "c")
			c_sock = os.path.join(sock_dir, "c")
			os.mkdir(c_dir)
			prekey = command(run, ["--fuzznet-dir=" + c_dir, "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + a_dir, "--pair=" + prekey], None)
			a_node = command(run, ["--fuzznet-dir=" + c_dir, "--accept=" + card], None)
			a = daemon(run, "a3", a_dir, a_sock, extra=["--udp-port=" + port])
			try:
				c = daemon(run, "c1", c_dir, c_sock,
				           extra=["--pull-from", a_node, "127.0.0.1", port])
				try:
					rec = c.wait_for(RECONCILE_RE, "reconcile pass")
					if rec.group(1) != "1" or rec.group(2) != "1" or rec.group(3) != "0":
						raise failed("d: the paired device's reconcile pass said %s peer(s), "
						             "%s of another estate, %s lacked; A is of another estate"
						             % (rec.group(1), rec.group(2), rec.group(3)))
				finally:
					c.stop()
			finally:
				a.stop()
			print("livecheck: d: a device paired to A, not joined, passed A over and "
			      "fetched nothing of its estate")

			# e: a member whose rules would not hold the old month does not
			# fetch it. sec 566.
			e_dir = os.path.join(scratch, "e")
			e_sock = os.path.join(sock_dir, "e")
			os.mkdir(e_dir)
			prekey = command(run, ["--fuzznet-dir=" + e_dir, "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + a_dir, "--pair=" + prekey, "--delegable"],
			               None)
			command(run, ["--fuzznet-dir=" + e_dir, "--accept=" + card, "--join"], None)
			a = daemon(run, "a4", a_dir, a_sock, extra=["--udp-port=" + port])
			try:
				e = daemon(run, "e1", e_dir, e_sock,
				           extra=["--root-at", "127.0.0.1", port,
				                  "--log-rule=policy messages drop"])
				try:
					lines = e.wait_for(LINES_RE, "reconcile pass")
					if lines.group(2) != "0" or int(lines.group(3)) < 1:
						raise failed("e: E filed %s line(s) and passed %s month(s) over; under "
						             "its drop policy A's old month is not to be fetched"
						             % (lines.group(2), lines.group(3)))
					e.settled(lines)
					reply = ask(e_sock, "list message " + CONTACT)
					if not reply.startswith("ok 0 0"):
						raise failed("e: list message answered %r, a line E's rules would "
						             "not hold" % reply)
					# AND SAYS SO, sec 792: the month its rules held back, with the
					# line A holds of it, for a client to offer to change them. FOR
					# EVERYONE one more, the other conversation's, of a.
					held = ask(e_sock, "get message %s held-back" % CONTACT).split()
					total = ask(e_sock, "get message held-back").split()
					if (len(held) != 4 or held[0] != "ok" or int(held[1]) < 1
					        or int(held[2]) < 1 or int(held[3]) == 0
					        or total[:3] != ["ok", str(int(held[1]) + 1), str(int(held[2]) + 1)]):
						raise failed("e: held-back answered %r, and for everyone %r; the old "
						             "month was passed over" % (held, total))
				finally:
					e.stop()
			finally:
				a.stop()
			print("livecheck: e: a member under a drop policy passed %s month(s) over, "
			      "fetched no line, and says %s month(s) of %s line(s) are held back"
			      % (lines.group(3), held[1], held[2]))

			# f: a line only B's push can bring to A. sec 569.
			# A IS DOWN, so B runs with no pull peer: its round would only wait
			# on A, and neither the write nor its own cut needs it.
			b = daemon(run, "b4", b_dir, b_sock, fake=fake)
			try:
				# AND ONE AFTER IT, which the cut leaves, sec 2203.
				for contact, line_id, text in ((PUSHED_CONTACT, PUSHED_ID, "pushed-line"), ("5e" * 32, "5d" * 16, "later-line")):
					reply = ask(b_sock, "add message %s out %s %s" % (contact, line_id, text))
					if not reply.startswith("ok"):
						raise failed("f: add message answered %r" % reply)
			finally:
				b.stop()
			b = daemon(run, "b5", b_dir, b_sock)
			try:
				cut = b.wait_for(CUT_RE, "B's cut pass")
				if int(cut.group(2)) < 1:
					raise failed("f: B's cut pass cut nothing; its old line was older than "
					             "the window")
			finally:
				b.stop()
			a = daemon(run, "a5", a_dir, a_sock, extra=["--udp-port=" + port])
			try:
				# A SUBSCRIBER ON A, told when the pushed line lands, sec 609.
				from live_events import subscriber
				sub = subscriber(a_sock, "f-sub")
				try:
					if sub.first != "ok events":
						raise failed("f: A's `get events` answered %r" % sub.first)
					b = daemon(run, "b6", b_dir, b_sock,
					           extra=["--root-at", "127.0.0.1", port])
					try:
						pushed = b.wait_for(PUSHED_RE, "reconcile pass")
						if int(pushed.group(1)) < 1:
							raise failed("f: B's pass pushed %s line(s); A lacks the line B "
							             "wrote" % pushed.group(1))
						reads_at(a_sock, "f", PUSHED_CONTACT, "pushed-line")
					finally:
						b.stop()
					heard = []
					while "event message " + PUSHED_CONTACT not in heard and len(heard) < 32:
						heard.append(sub.line())
					if "event message " + PUSHED_CONTACT not in heard:
						raise failed("f: A's subscriber read %r, and not the pushed line's "
						             "conversation" % heard)
				finally:
					sub.close()
			finally:
				a.stop()
			print("livecheck: f: B pushed %s line(s) A could not have pulled, and it reads "
			      "at A" % pushed.group(1))

			# g: logs, both ways, gated by the retention capability. sec 571.
			a_logs = os.path.join(scratch, "log-a-g")
			b_logs = os.path.join(scratch, "log-b-g")
			small = ["--log-segment=4096"]
			g_runs = 0

			def both(pack=False):
				"""One run of A and B; B's segment counts from its first pass.
				With `pack`, each waited on until its log pass packed."""
				nonlocal g_runs
				g_runs += 1
				a = daemon(run, "ag%d" % g_runs, a_dir, a_sock,
				           extra=["--udp-port=" + port] + small, log_dir=a_logs)
				try:
					# A'S OWN PASS FIRST: its scan has taken its segments into
					# its buckets before B asks for them.
					a.wait_for(SEGMENTS_RE, "A's reconcile pass")
					b = daemon(run, "bg%d" % g_runs, b_dir, b_sock,
					           extra=["--root-at", "127.0.0.1", port] + small, log_dir=b_logs)
					try:
						seg = b.wait_for(SEGMENTS_RE, "reconcile pass")
						run.g_notes = [l for l in b.log().splitlines()
						               if "log/copy" in l or "segment" in l][-6:]
						if pack:
							b.wait_for(PACKED_RE, "B's log pass packing")
							a.wait_for(PACKED_RE, "A's log pass packing")
						return seg
					finally:
						b.stop()
				finally:
					a.stop()

			def closed(log_dir):
				if not os.path.isdir(log_dir):
					return []
				return [n for n in os.listdir(log_dir)
				        if n.endswith(".log") and n.count(".") >= 3]

			def packed(log_dir):
				if not os.path.isdir(log_dir):
					return []
				return [n for n in os.listdir(log_dir) if n.endswith(".log.zst")]

			# A RUN LOGS ABOUT 1.4 KiB, so a segment of 4 KiB closes in a few.
			while not (closed(a_logs) and closed(b_logs)):
				if g_runs >= 8:
					raise failed("g: eight runs closed %d of A's segments and %d of B's"
					             % (len(closed(a_logs)), len(closed(b_logs))))
				both()
			time.sleep(11)
			both(pack=True)
			if not packed(a_logs) or not packed(b_logs):
				raise failed("g: after two runs A packed %d segment(s) and B %d; each wrote past "
				             "4 KiB" % (len(packed(a_logs)), len(packed(b_logs))))
			seg = both()
			copies = os.path.join(a_logs, "copy")
			holders = os.listdir(copies) if os.path.isdir(copies) else []
			# WHAT A HOLDS, as below of B: the run that packed it may have
			# pushed it already, and then this pass has nothing to push.
			if len(holders) != 1 \
			   or not packed(os.path.join(copies, holders[0])):
				raise failed("g: B pushed %s segment(s) and A holds copies of %r (%d packed "
				             "there); B's own were to reach A. B said: %s"
				             % (seg.group(3), holders,
				                len(packed(os.path.join(copies, holders[0]))) if holders else 0,
				                " | ".join(run.g_notes)))
			# WHAT B HOLDS, not what one pass counted: B holds none of A's.
			b_copies = os.path.join(b_logs, "copy")
			b_held = [h for h in (os.listdir(b_copies) if os.path.isdir(b_copies) else [])
			          if packed(os.path.join(b_copies, h))]
			if b_held:
				raise failed("g: B holds copies of %r without the retention capability"
				             % b_held)
			b_key = holders[0]
			pushed_segments = seg.group(3)
			a = daemon(run, "ag-grant", a_dir, a_sock, extra=["--udp-port=" + port] + small,
			           log_dir=a_logs)
			try:
				reply = ask(a_sock, "grant retention " + b_key)
				if not reply.startswith("ok h"):
					raise failed("g: grant retention answered %r" % reply)
			finally:
				a.stop()
			seg = both()
			b_holders = os.listdir(b_copies) if os.path.isdir(b_copies) else []
			if int(seg.group(1)) < 1 or len(b_holders) != 1 \
			   or not packed(os.path.join(b_copies, b_holders[0])):
				raise failed("g: with the retention capability B took %s of A's segments and "
				             "holds copies of %r" % (seg.group(1), b_holders))
			print("livecheck: g: B pushed %s of its segments to A; granted retention, it took "
			      "%s of A's" % (pushed_segments, seg.group(1)))

			# h: B's copies of A archived, sec 590.
			b = daemon(run, "bh", b_dir, b_sock,
			           extra=["--root-at", "127.0.0.1", port] + small
			           + ["--log-rule=archive * copy count 0"], log_dir=b_logs)
			try:
				b.wait_for(COPY_ARCHIVED_RE, "B's copies archived")
			finally:
				b.stop()
			fossils = packed(os.path.join(b_logs, "archive", "copy", b_holders[0]))
			if not fossils or packed(os.path.join(b_copies, b_holders[0])):
				raise failed("h: B's archive holds %d of A's segments, and its copies %d"
				             % (len(fossils), len(packed(os.path.join(b_copies, b_holders[0])))))
			print("livecheck: h: B archived its %d copies of A's segments" % len(fossils))
			def b_run(tag, rules, wait):
				a = daemon(run, "a" + tag, a_dir, a_sock, extra=["--udp-port=" + port] + small,
				           log_dir=a_logs)
				try:
					a.wait_for(SEGMENTS_RE, "A's reconcile pass")
					b = daemon(run, "b" + tag, b_dir, b_sock,
					           extra=["--root-at", "127.0.0.1", port] + small
					           + ["--log-rule=" + r for r in rules], log_dir=b_logs)
					try:
						return b.wait_for(wait, tag)
					finally:
						b.stop()
				finally:
					a.stop()

			def set_replicas(n):
				a = daemon(run, "ai%d" % n, a_dir, a_sock, extra=["--udp-port=" + port] + small,
				           log_dir=a_logs)
				try:
					expect(a_sock, "i", "set setting estate archive/replicas %d" % n, "ok")
				finally:
					a.stop()

			# AND PRUNED THERE BY THE ARCHIVE'S RULES FOR COPIES, sec 591.
			if len(fossils) < 2:
				raise failed("h: %d archived cop(ies); pruning them needs two" % len(fossils))
			# A UP, so it counts as a holder of its own segments: at the
			# default of two replicas B would keep a copy no other host held
			# (sec 593), which phase i tests and this does not.
			got = b_run("h2", ["prune * copy archived count 0", "keep * copy archived count 1"],
			            COPY_PRUNED_RE)
			left_over = packed(os.path.join(b_logs, "archive", "copy", b_holders[0]))
			if int(got.group(1)) != len(fossils) - 1 or len(left_over) != 1:
				raise failed("h: %s archived copies pruned and %d left of %d"
				             % (got.group(1), len(left_over), len(fossils)))
			print("livecheck: h: the archive's rules for copies kept the newest of them")

			# i: the archive's replicas, sec 592. A holds B's own segments as
			# copies since phase g, so each of B's fossils has two holders.
			own_archive = os.path.join(b_logs, "archive")
			b_run("i1", ["archive * count 0"], OWN_ARCHIVED_RE)
			fossils = packed(own_archive)
			if not fossils:
				raise failed("i: B archived none of its own segments")
			set_replicas(3)
			got = b_run("i2", ["prune * archived count 0"], REPLICAS_RE)
			if got.group(1) != str(len(fossils)) or got.group(2) != got.group(1) \
			   or got.group(3) != "3" or len(packed(own_archive)) != len(fossils):
				raise failed("i: under three replicas B weighed %s, held back %s of %s, and "
				             "keeps %d of %d" % (got.group(1), got.group(2), got.group(3),
				                                 len(packed(own_archive)), len(fossils)))
			set_replicas(2)
			got = b_run("i3", ["prune * archived count 0"], OWN_PRUNED_RE)
			if packed(own_archive):
				raise failed("i: under two replicas, A holding each, B keeps %d fossil(s)"
				             % len(packed(own_archive)))
			print("livecheck: i: B's %d fossil(s) held back under three replicas, pruned under "
			      "two" % len(fossils))
			# AND ITS ARCHIVED COPY OF A'S, sec 593: A holds the segment itself.
			copy_archive = os.path.join(b_logs, "archive", "copy", b_holders[0])
			kept_copies = packed(copy_archive)
			if not kept_copies:
				raise failed("i: B holds no archived copy of A's from phase h")
			set_replicas(3)
			got = b_run("i4", ["prune * copy archived count 0"], REPLICAS_RE)
			if got.group(2) != got.group(1) or packed(copy_archive) != kept_copies:
				raise failed("i: under three replicas B held back %s of %s copies and keeps %r"
				             % (got.group(2), got.group(1), packed(copy_archive)))
			set_replicas(2)
			before = [(d, d + "-before-i5") for d in (b_dir, b_logs)]
			for d, saved in before:
				shutil.copytree(d, saved, symlinks=True)
			b_run("i5", ["prune * copy archived count 0"], COPY_PRUNED_RE)
			if packed(copy_archive):
				raise failed("i: under two replicas, A holding its own, B keeps %r"
				             % packed(copy_archive))
			print("livecheck: i: B's archived copy held back under three replicas, pruned "
			      "under two")
			# AND BOTH AT ONCE, sec 2217: B as it was before that, and A's rules
			# prune its own as B's do the copies. Each has the other to count.
			for d, saved in before:
				shutil.rmtree(d)
				os.rename(saved, d)
			own_rules = ["--log-rule=archive * count 0", "--log-rule=prune * archived count 0"]
			a = daemon(run, "ai6", a_dir, a_sock, extra=["--udp-port=" + port] + small + own_rules,
			           log_dir=a_logs)
			try:
				b = daemon(run, "bi6", b_dir, b_sock,
				           extra=["--root-at", "127.0.0.1", port] + small
				           + ["--log-rule=prune * copy archived count 0"], log_dir=b_logs)
				try:
					until = time.time() + 45
					while time.time() < until and not (COPY_PRUNED_RE.search(b.log())
					                                   or OWN_PRUNED_RE.search(a.log())):
						time.sleep(0.2)
					# THE OTHER'S NEXT ROUND AND PASS, where it would go too.
					time.sleep(12)
				finally:
					b.stop()
			finally:
				a.stop()
			at_a = packed(os.path.join(a_logs, "archive"))
			at_b = packed(copy_archive)
			lost = [n for n in kept_copies if n not in at_a and n not in at_b]
			both_have = [n for n in kept_copies if n in at_a and n in at_b]
			if lost or both_have:
				raise failed("i: of %d segment(s) two hosts were each to prune, %d are nowhere and %d "
				             "on both; one was to go and one to stay"
				             % (len(kept_copies), len(lost), len(both_have)))
			print("livecheck: i: both hosts to prune the last two copies of %d segment(s): one of "
			      "each stayed" % len(kept_copies))

			# j: fossils cut into pieces, sec 597. B's own were pruned in
			# phase i, so it logs until it has segments to archive again.
			j_runs = 0
			while not closed(b_logs) and not packed(b_logs):
				j_runs += 1
				if j_runs > 8:
					raise failed("j: eight runs and B closed no segment")
				b_run("j%d" % j_runs, [], SEGMENTS_RE)
			time.sleep(11)
			b_run("j-archive", ["archive * count 0"], OWN_ARCHIVED_RE)
			fossils = packed(own_archive)
			if not fossils:
				raise failed("j: B archived none of its segments")
			# AS MANY AS ONE PASS HANDS OVER: a receiver holds part of at most
			# FZN_RECONCILE_STAGED_MAX pushes, 8, and one past that goes again
			# a round on. B has nine in one run of three, and each phase from
			# here reads its first pass.
			for n in fossils[8:]:
				os.remove(os.path.join(own_archive, n))
			fossils = fossils[:8]
			a = daemon(run, "aj", a_dir, a_sock, extra=["--udp-port=" + port] + small,
			           log_dir=a_logs)
			try:
				expect(a_sock, "j", "set setting estate archive/erasure 1+1", "ok")
			finally:
				a.stop()
			got = b_run("j-cut", [], PIECES_RE)
			b_pieces = os.path.join(own_archive, "pieces")
			a_pieces = os.path.join(a_logs, "archive", "pieces")

			def pieces(d):
				return sorted(n for n in (os.listdir(d) if os.path.isdir(d) else [])
				              if n.endswith(".piece"))
			# EACH A PIECE OF ONE OF B'S FOSSILS: 1 + 1 makes a piece the
			# whole item -- the name's length, the name and the file --
			# after a 113-byte head.
			sizes = sorted(113 + 1 + len(n) + os.path.getsize(os.path.join(own_archive, n))
			               for n in fossils)
			a_sizes = sorted(os.path.getsize(os.path.join(a_pieces, n)) for n in pieces(a_pieces))
			# B HOLDS BOTH PIECES OF EACH until it counts them, which the same
			# round may already have done.
			if int(got.group(2)) != len(fossils) or a_sizes != sizes \
			   or not len(fossils) <= len(pieces(b_pieces)) <= 2 * len(fossils):
				raise failed("j: B pushed %s piece(s) of %d fossil(s), %s refused; A keeps %d of "
				             "sizes %r where %r, and B %d"
				             % (got.group(2), len(fossils), got.group(3), len(a_sizes), a_sizes,
				                sizes, len(pieces(b_pieces))))
			print("livecheck: j: B cut its %d fossil(s) 1 + 1, and A keeps the piece of each "
			      "placed on it" % len(fossils))
			# COUNTED, sec 599. At three replicas a whole needs three holders
			# and there are two hosts, so only the pieces can let a whole go:
			# 1 + 1 bears 1 + min(1, 3 - 1) = 2, a piece on each host.
			set_replicas(3)
			got = b_run("j-count", [], COUNTED_RE)
			if got.group(1) != str(len(fossils)) or got.group(2) != "0" \
			   or len(pieces(b_pieces)) != len(fossils) \
			   or len(pieces(a_pieces)) != len(fossils):
				raise failed("j: B counted %s cut fossil(s), %s short, let go of %s piece(s), and "
				             "keeps %d; A keeps %d; of %d fossil(s)"
				             % (got.group(1), got.group(2), got.group(3),
				                len(pieces(b_pieces)), len(pieces(a_pieces)), len(fossils)))
			b_run("j-prune", ["prune * archived count 0"], OWN_PRUNED_RE)
			if packed(own_archive):
				raise failed("j: held by their pieces, B keeps %d whole fossil(s)"
				             % len(packed(own_archive)))
			print("livecheck: j: under three replicas each fossil held by its pieces on two "
			      "hosts; B let go of A's pieces and pruned the wholes")

			# k: pieces lost and put back, sec 600. A's files go, its rows stay.
			for n in pieces(a_pieces):
				os.remove(os.path.join(a_pieces, n))
			got = b_run("k", [], COUNTED_RE)
			if got.group(4) != str(len(fossils)) or len(pieces(a_pieces)) != len(fossils):
				raise failed("k: A lost %d piece(s); B put back %s and A keeps %d"
				             % (len(fossils), got.group(4), len(pieces(a_pieces))))
			# AND COUNTED AGAIN: B's copies of A's, cut afresh, go.
			got = b_run("k2", [], COUNTED_RE)
			if got.group(2) != "0" or got.group(4) != "0" \
			   or len(pieces(b_pieces)) != len(fossils):
				raise failed("k: after the repair B counted %s short, put back %s, and keeps %d "
				             "piece(s)" % (got.group(2), got.group(4), len(pieces(b_pieces))))
			print("livecheck: k: A lost its %d piece(s); B rebuilt each from its own and put "
			      "them back" % len(fossils))
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						# STILL OUR CHILD, sec 741: a reaped daemon's pid, handed to
						# another run's daemon of the same binary, is not this run's.
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a member away past the window rejoined end to end")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
