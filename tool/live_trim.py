#!/usr/bin/env python3
"""The daemon's message trim, run end to end: `make livecheck`, sec 534.

A line's month is the writing clock's, so a line old enough to trim can
only be written by a daemon whose clock says so: phase a runs fuzznetd
under `faketime` some sixty days back and writes one line in each of two
conversations, x's and y's. The phases after it restart the same node on
the real clock:

    b  no rule                                -> both read
    c  a message rule for another host, and
       a log rule                             -> both read
    d  `prune messages contact=X age 1d`      -> x's month trimmed, y's reads
    e  the same rule, for every contact, SET AS THIS HOST'S SETTING by the
       admin verb (sec 540), after the pass   -> y's still reads
    f  no command-line rule                   -> the setting trims y's month
    g  again                                  -> both stay trimmed

and then, over a second store written as phase a wrote the first, the
default policy of sec 566:

    p  `policy messages drop` and `keep messages contact=Y age 1000d`
                                              -> x's month trimmed, y's reads
    q  `policy messages drop` and `policy messages keep`
                                              -> keep wins, y's reads
    r  `policy messages drop` alone           -> y's month trimmed too
and over a third, three files attached sixty days back, sec 795:
    s  `prune attachments age 1d`             -> the file nothing else holds
                                                 is removed; the one the
                                                 catalogue names stays, and
                                                 so does a saved sticker pack;
                                                 a received file, in the
                                                 catalogue by its line alone
                                                 (sec 1574), is removed and
                                                 its claims taken back; a
                                                 file sent and then filed
                                                 stays (sec 1576)
and over a fourth, three records of one station and one lease, sec 815:
    t  `prune records text=seen/ count 1`     -> the station's newest stays,
                                                 the lease is untouched
and over a fifth, three location fixes, two kept two hours back, sec 1609:
    u  `prune streams text=location age 30m`  -> the newest stays, the two
                                                 older go

b, c and e are the controls, and a control means nothing unless the trim
ran: every phase waits for the daemon's own debug line saying a trim pass
finished, and reads that pass's rule count, before it looks at the lines.

BOUNDED FROM INSIDE: one deadline over the whole run, each daemon in its
own process group, stopped with TERM and then KILL, and checked gone.
Scratch is two TemporaryDirectory trees, the socket's under /tmp because
`fzn_socket_path_ok` wants a short absolute path.

Exit 0 on a pass, 1 on a failure, 0 with SKIPPED when faketime is absent
-- said, not silent.
"""

import ctypes
import datetime
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

DEADLINE = time.monotonic() + 300.0

# THE PERSON'S OWN STORE IS NEVER A TEST'S. A daemon started without
# --fuzznet-dir keeps its store at $XDG_DATA_HOME/fuzznet -- where live_ext's
# bare daemon once ran beside the holder's live netcfgd node and left its
# offers there (2026-12-13). So every script importing this one points that
# default into a directory of this run's own, removed when the run ends; one
# that means the default (live_face, live_help) sets its own environment.
_OWN_DATA = tempfile.TemporaryDirectory(prefix="fzn-live-data.")
os.environ["XDG_DATA_HOME"] = _OWN_DATA.name
CONTACT = "5a" * 32
OTHER_CONTACT = "6b" * 32
OTHER_HOST = "77" * 32
LINE_ID = "01" + "00" * 15
CAPABILITY = ["--fuzznet-service=1", "--fuzznet-product=1"]
ATTACHMENT_RE = re.compile(r"attachment trim pass: (\d+) rule\(s\), (\d+) month\(s\) gone, "
                           r"(\d+) hold\(s\) released, (\d+) file\(s\) removed, (\d+) waiting")
PASS_RE = re.compile(r"trim pass: (\d+) of (\d+) rule\(s\) over conversations here, "
                     r"(\d+) month\(s\) trimmed")


class failed(Exception):
	pass


def leave_nothing():
	"""Before a script becomes another program by exec, as one in namespaces of its own does by
	unshare: nothing runs at its end then, and the directory above was left behind each time."""
	_OWN_DATA.cleanup()


def left():
	remaining = DEADLINE - time.monotonic()
	if remaining <= 0:
		# NOT A NUMBER HERE: scripts that import this set their own
		# deadline, and "240 s" in live_faults' failure read as this one's.
		raise failed("the run passed its deadline")
	return remaining


# THE DAEMON ON EACH SOCKET, sec 993, for `ask` to read when it is not
# answered: `live_rejoin.daemon` enters itself.
DAEMONS = {}


def said_when_silent(sock_path, line):
	"""What a daemon that did not answer had said: its loop-held warnings
	(sec 993) and its last lines, on stderr. A timeout here was raised bare
	and the daemon's log never read (sec 966); the exception is unchanged,
	since some scripts wait for one on purpose."""
	d = DAEMONS.get(sock_path)
	if d is None:
		return
	try:
		lines = d.log().splitlines()
	except Exception:
		return
	held = [l for l in lines if "held the loop" in l or "held it" in l]
	print("ask: %s did not answer %r in time; it said:" % (getattr(d, "tag", sock_path), line),
	      file=sys.stderr)
	for l in held[-5:] + lines[-8:]:
		print("  " + l[:240], file=sys.stderr)


# ANSWERED ONLY ONCE A PASSPHRASE IS STRETCHED, sec 1761, by design slow: 4 to 6 s at a load of 120.
# AND ONLY ONCE THE FILE IS STORED: 48 MB in more than 5 s at a load of 85.
STRETCHED = ("put backup-file ", "put restore ", "put file ")


def ask(sock_path, line):
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(min(60.0 if line.startswith(STRETCHED) else 5.0, left()))
	try:
		s.connect(sock_path)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf and len(buf) < 65536:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	except socket.timeout:
		said_when_silent(sock_path, line)
		raise
	finally:
		s.close()
	return buf.decode(errors="replace").rstrip("\n")


def port_holder(said):
	"""WHO HELD THE PORT a daemon could not bind, said with the failure
	(project.md sec 1581): live_faults phase u failed so twice in three
	whole runs, at a daemon started again on its own port after a crash,
	and by the time anyone looked the port was free. Bounded: one `ss`."""
	m = re.search(r"could not bind udp port (\d+)", said)
	if not m:
		return ""
	try:
		out = subprocess.run(["ss", "-uapn"], capture_output=True, text=True, timeout=5).stdout
	except (OSError, subprocess.TimeoutExpired):
		return "\n(ss could not be run to say who held the port)"
	held = [l for l in out.splitlines() if ":%s " % m.group(1) in l]
	return "\nheld then by:\n" + ("\n".join(held) if held else "(nothing ss could see)")


def goes_with_us():
	"""In a child about to be a daemon: TERMINATED WHEN THIS SCRIPT ENDS, however it
	ends (sec 1852). Each daemon has a process group of its own, so a script that a
	`timeout` killed left its daemons: ten were found, one set sixteen hours old,
	holding the ports of the span that the next script needed. One started under
	`faketime` is its wrapper's child, and outlives both still."""
	ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0)


def stop_process(proc, wrapped):
	"""Stop one daemon and reap it, its process group KILLed if it lingers.

	A DAEMON UNDER `faketime` IS SIGNALLED ITSELF, not its wrapper: the
	wrapper removes the named semaphore and shared memory it made in
	/dev/shm only when its child exits, so signalling the group killed it
	first and left them behind. They accumulated -- 55 pairs in a day --
	until a wrapper given a recycled pid met a stale name and refused to
	start ("sem_open: File exists"). project.md sec 555.

	AND ITS TWO NAMES GO HOWEVER IT ENDED, sec 917: a wrapper KILLed, or dead
	before this was called, removes nothing. By its own pid, so a concurrent
	run's are not touched."""
	try:
		stop_quietly(proc, wrapped)
	finally:
		if wrapped and proc.poll() is not None:
			for name in ("sem.faketime_sem_%d", "faketime_shm_%d"):
				try:
					os.unlink("/dev/shm/" + name % proc.pid)
				except OSError:
					pass


def stop_quietly(proc, wrapped):
	"""`stop_process`, its stopping."""
	if proc.poll() is not None:
		return
	kids = []
	if wrapped:
		try:
			with open("/proc/%d/task/%d/children" % (proc.pid, proc.pid)) as f:
				kids = [int(k) for k in f.read().split()]
		except OSError:
			kids = []
	if kids:
		for k in kids:
			try:
				os.kill(k, signal.SIGTERM)
			except ProcessLookupError:
				pass
	else:
		os.killpg(proc.pid, signal.SIGTERM)
	try:
		proc.wait(timeout=10)
	except subprocess.TimeoutExpired:
		os.killpg(proc.pid, signal.SIGKILL)
		proc.wait(timeout=10)


# FAKETIME NAMES ITS SEMAPHORE BY ITS PID, and a run killed leaves one behind: a pid come
# round again dies here before fuzznetd starts, so going again is safe. 22 such were
# in /dev/shm when it failed a gate, sec 939.
FAKETIME_CLASH = "faketime: sem_open"
FAKETIME_TRIES = 5


def start_daemon(d, run, argv, env, sock, tag):
	"""`argv` started as `d.proc`, and waited for until it listens on `sock`."""
	for attempt in range(FAKETIME_TRIES):
		d.proc = subprocess.Popen(argv, stdout=d.err, stderr=subprocess.STDOUT,
		                          env=env, start_new_session=True,
		                          preexec_fn=goes_with_us)
		run.started.append(d.proc.pid)
		while not os.path.exists(sock):
			if d.proc.poll() is not None:
				break
			if left() < 0.1:
				return
			time.sleep(0.1)
		else:
			return
		said = d.stderr()
		if FAKETIME_CLASH not in said or attempt == FAKETIME_TRIES - 1:
			raise failed("%s: the daemon exited before listening:\n%s%s" % (tag, said, port_holder(said)))
		d.err.seek(0)
		d.err.truncate()


class daemon:
	"""One fuzznetd over the node, stopped and reaped on every path out."""

	def __init__(self, run, tag, fake=None, extra=()):
		self.run = run
		self.tag = tag
		self.log_dir = os.path.join(run.scratch, "log-" + tag)
		os.mkdir(self.log_dir)
		if os.path.exists(run.sock):
			os.unlink(run.sock)
		argv = [run.fuzznetd, "--socket=" + run.sock, "--fuzznet-dir=" + run.node,
		        "--log-dir=" + self.log_dir, "--log-level=debug"] + CAPABILITY + list(extra)
		env = dict(os.environ)
		self.wrapped = bool(fake)
		if fake:
			argv = ["faketime", "-f", fake] + argv
			env["FAKETIME_DONT_FAKE_MONOTONIC"] = "1"
		self.err_path = os.path.join(run.scratch, tag + ".err")
		self.err = open(self.err_path, "wb")
		start_daemon(self, run, argv, env, run.sock, tag)

	def stderr(self):
		self.err.flush()
		with open(self.err_path, "rb") as f:
			return f.read(4096).decode(errors="replace")

	def trim_pass(self):
		"""Wait for the first trim pass's line; (selected, gathered, months).

		A pass runs in the round the daemon starts with, so 30 s is ample;
		a daemon that never trims fails here rather than at the deadline."""
		until = time.monotonic() + 30.0
		while True:
			for name in sorted(os.listdir(self.log_dir)):
				with open(os.path.join(self.log_dir, name), "rb") as f:
					m = PASS_RE.search(f.read(1 << 20).decode(errors="replace"))
				if m:
					return tuple(int(g) for g in m.groups())
			if self.proc.poll() is not None:
				raise failed("%s: the daemon exited before a trim pass:\n%s"
				             % (self.tag, self.stderr()))
			if left() < 0.1 or time.monotonic() > until:
				raise failed("%s: no trim pass was logged within 30 s" % self.tag)
			time.sleep(0.2)

	def stop(self):
		stop_process(self.proc, self.wrapped)
		self.err.close()


def row(run, tag, contact=CONTACT):
	"""A conversation's one line: (written_at_ms, readable, text)."""
	reply = ask(run.sock, "list message " + contact)
	fields = reply.split(" ", 4)
	if len(fields) < 5 or fields[0] != "ok" or fields[2] != "1":
		raise failed("%s: list message answered %r" % (tag, reply))
	parts = fields[4].split(",")
	return int(parts[6]), int(parts[7]), parts[8]


def phase(run, tag, want_pass, want_readable, extra=(), then=None):
	"""One daemon: its first trim pass's counts, then each conversation's
	line readable or not, as `want_readable` (x's, y's); `then`, given,
	is asked of the daemon after both are checked."""
	d = daemon(run, tag, extra=extra)
	try:
		got = d.trim_pass()
		if got != want_pass:
			raise failed("%s: the trim pass said %d of %d rule(s), %d month(s); "
			             "expected %d of %d, %d" % ((tag,) + got + want_pass))
		readable = (row(run, tag, CONTACT)[1], row(run, tag, OTHER_CONTACT)[1])
		if readable != want_readable:
			raise failed("%s: the lines read %d and %d after the pass, expected %d and %d"
			             % ((tag,) + readable + want_readable))
		if then:
			then(run, tag)
	finally:
		d.stop()
	print("livecheck: %s: %d of %d rule(s) applied, %d month(s) trimmed, lines readable %d %d"
	      % ((tag,) + want_pass + want_readable))


def set_the_rule(run, tag):
	"""This host's retention rule, as a setting, by the admin verb."""
	reply = ask(run.sock, "set setting host retention/1 prune messages age 1d")
	if reply != "ok":
		raise failed("%s: set setting answered %r" % (tag, reply))
	reply = ask(run.sock, "get setting host retention/1")
	if reply != "ok root prune%20messages%20age%201d":
		raise failed("%s: get setting answered %r" % (tag, reply))


def write_old(run, tag):
	"""A line in each of two conversations, written sixty-odd days back, so
	the line's month ended more than a day ago whatever today is, and is
	never the current month."""
	then = datetime.datetime.now() - datetime.timedelta(days=62)
	fake = "@" + then.strftime("%Y-%m-%d") + " 12:00:00"
	d = daemon(run, tag, fake=fake)
	try:
		for contact in (CONTACT, OTHER_CONTACT):
			reply = ask(run.sock, "add message %s out %s an%%20old%%20line" % (contact, LINE_ID))
			if reply != "ok":
				raise failed("%s: add message answered %r" % (tag, reply))
		written, readable, text = row(run, tag)
	finally:
		d.stop()
	# THE CLOCK HAS TO HAVE BEEN FAKED, or every phase after tests a line of
	# the current month: the capability, not faketime's name.
	if written > (time.time() - 31 * 86400) * 1000 or readable != 1:
		raise failed("%s: the line was written at %d ms, readable %d: faketime did not take, "
		             "so nothing after would be old enough" % (tag, written, readable))
	print("livecheck: %s: a line in each of two conversations written under %s" % (tag, fake))


def write_attachments(run, tag):
	"""Two files attached to x sixty-odd days back, the second named in the
	catalogue, and a sticker pack put -- so saved -- and attached too; their
	roots."""
	then = datetime.datetime.now() - datetime.timedelta(days=62)
	fake = "@" + then.strftime("%Y-%m-%d") + " 12:00:00"
	roots = []
	d = daemon(run, tag, fake=fake)
	try:
		for n in (1, 2):
			path = os.path.join(run.scratch, "file%d" % n)
			with open(path, "wb") as f:
				f.write(os.urandom(3000 + n))
			put = ask(run.sock, "put file " + path).split()
			if len(put) < 2 or put[0] != "ok":
				raise failed("%s: put file answered %r" % (tag, put))
			roots.append(put[1][:64])
			# THE SECOND IN THE LIBRARY BEFORE IT IS SENT (sec 1576): its
			# line must not turn it into an attachment the rules let go.
			if n == 2:
				reply = ask(run.sock, "add catalog %s name kept" % roots[1])
				if reply != "ok":
					raise failed("%s: add catalog answered %r" % (tag, reply))
			reply = ask(run.sock, "add message %s out %s attach %s file%d.bin"
			            % (CONTACT, "%02x" % (0x10 + n) + "00" * 15, roots[-1], n))
			if reply != "ok":
				raise failed("%s: add message ... attach answered %r" % (tag, reply))
		# SENT, IN THE LIBRARY by its line (sec 1576); one already there is
		# left as the person filed it.
		rows = ask(run.sock, "list catalog " + roots[0])
		if ",from," + CONTACT + "," not in rows or ",name,file1.bin," not in rows:
			raise failed("%s: a file sent is not in the catalogue by its line: %r" % (tag, rows))
		rows = ask(run.sock, "list catalog " + roots[1])
		if ",from," in rows or ",name,kept," not in rows:
			raise failed("%s: a file in the library was taken for its line's: %r" % (tag, rows))
		# A SAVED PACK, the other holder asked at removal (sec 795): put
		# from a spec, which saves it, and sent as a file like any other.
		packdir = os.path.join(run.scratch, "pack")
		os.makedirs(os.path.join(packdir, "art"))
		with open(os.path.join(packdir, "art", "wave.png"), "wb") as f:
			f.write(os.urandom(3000))
		spec = os.path.join(packdir, "cats.spec")
		with open(spec, "w") as f:
			f.write("name cats\nsticker 1 static\ndescription a cat waving\n"
			        "inline png 128 128 art/wave.png\n")
		put = ask(run.sock, "put sticker " + spec).split()
		if len(put) != 2 or put[0] != "ok":
			raise failed("%s: put sticker answered %r" % (tag, put))
		ref = ask(run.sock, "get sticker %s 1" % put[1])
		if not ref.startswith("ok fzn:sticker/"):
			raise failed("%s: get sticker answered %r" % (tag, ref))
		fields = ref[3:].split("/")
		roots.append(fields[1])
		# COME IN AS A FILE: a contact's line whose reference is the pack's
		# own root, key and length, as `messages/attachment.h` writes one.
		reply = ask(run.sock, "add message %s in %s fzn:file/%s/%s/%d%%20cats.pack"
		            % (CONTACT, "13" + "00" * 15, fields[1], fields[2], int(fields[3])))
		if reply != "ok":
			raise failed("%s: the line carrying the pack answered %r" % (tag, reply))
		# RECEIVED AND FETCHED, sec 1574: a contact's line sends a file,
		# asked for, so in the catalogue by the line's name with `from`
		# the conversation -- the attachment's own claims, which keep it
		# no longer than its rules.
		path = os.path.join(run.scratch, "file4")
		with open(path, "wb") as f:
			f.write(os.urandom(3004))
		put = ask(run.sock, "put file " + path).split()
		if len(put) < 2 or put[0] != "ok" or len(put[1]) != 144:
			raise failed("%s: put file answered %r" % (tag, put))
		ref = put[1]
		roots.append(ref[:64])
		reply = ask(run.sock, "add message %s in %s fzn:file/%s/%s/%d%%20photo.jpg"
		            % (CONTACT, "14" + "00" * 15, ref[:64], ref[64:128], int(ref[128:], 16)))
		if reply != "ok":
			raise failed("%s: the line carrying the photo answered %r" % (tag, reply))
		reply = ask(run.sock, "fetch file " + ref)
		if reply != "ok":
			raise failed("%s: fetching the received photo answered %r" % (tag, reply))
		rows = ask(run.sock, "list catalog " + roots[3])
		if ",from," + CONTACT + "," not in rows or ",name,photo.jpg," not in rows:
			raise failed("%s: the received photo is not in the catalogue by its line: %r"
			             % (tag, rows))
		# SENT, THEN FILED BY THE PERSON (sec 1576): `add catalog` takes the
		# line's `from` back, so the file is the library's and kept.
		path = os.path.join(run.scratch, "file5")
		with open(path, "wb") as f:
			f.write(os.urandom(3005))
		put = ask(run.sock, "put file " + path).split()
		if len(put) < 2 or put[0] != "ok":
			raise failed("%s: put file answered %r" % (tag, put))
		roots.append(put[1][:64])
		reply = ask(run.sock, "add message %s out %s attach %s file5.bin"
		            % (CONTACT, "15" + "00" * 15, roots[4]))
		if reply != "ok" or ",from," not in ask(run.sock, "list catalog " + roots[4]):
			raise failed("%s: the fifth file sent is not in the catalogue by its line: %r"
			             % (tag, reply))
		reply = ask(run.sock, "add catalog %s name filed" % roots[4])
		rows = ask(run.sock, "list catalog " + roots[4])
		if reply != "ok" or ",from," in rows or ",name,filed," not in rows:
			raise failed("%s: a sent file filed by the person kept its `from`: %r" % (tag, rows))
	finally:
		d.stop()
	print("livecheck: %s: five files attached under %s, the second in the catalogue before "
	      "it went, the third a saved sticker pack, the fourth received and in the "
	      "catalogue by its line, the fifth sent and then filed" % (tag, fake))
	return roots


def attachments_trimmed(run, tag, roots):
	"""Under `prune attachments age 1d`: the first file removed, the second
	and the pack kept, by the daemon's own count and by asking for each."""
	d = daemon(run, tag, extra=["--log-rule=prune attachments age 1d"])
	try:
		until = time.monotonic() + 30.0
		got = None
		while got is None:
			for name in sorted(os.listdir(d.log_dir)):
				with open(os.path.join(d.log_dir, name), "rb") as f:
					got = ATTACHMENT_RE.search(f.read(1 << 20).decode(errors="replace"))
				if got:
					break
			if got is None and (left() < 0.1 or time.monotonic() > until):
				raise failed("%s: no attachment trim pass was logged within 30 s" % tag)
			if got is None:
				time.sleep(0.2)
		counts = tuple(int(g) for g in got.groups())
		if counts != (1, 1, 5, 2, 0):
			raise failed("%s: the attachment trim said %r; expected one rule, one month, five "
			             "holds released, two files removed" % (tag, counts))
		if ask(run.sock, "get file %s check" % roots[4]).strip() != "ok intact":
			raise failed("%s: a sent file the person filed was removed" % tag)
		if ask(run.sock, "get file %s check" % roots[0]).strip() == "ok intact":
			raise failed("%s: the file nothing else held is still here" % tag)
		if ask(run.sock, "get file %s check" % roots[1]).strip() != "ok intact":
			raise failed("%s: the file the catalogue names was removed" % tag)
		if ask(run.sock, "get file %s check" % roots[2]).strip() != "ok intact":
			raise failed("%s: the saved sticker pack was removed" % tag)
		if ask(run.sock, "get file %s check" % roots[3]).strip() == "ok intact":
			raise failed("%s: the received file, catalogued by its line alone, was kept" % tag)
		rows = ask(run.sock, "list catalog " + roots[3])
		if ",from," in rows or ",name," in rows:
			raise failed("%s: the removed file's claims were not taken back: %r" % (tag, rows))
		if not ask(run.sock, "list sticker").startswith("ok 1 0 " + roots[2]):
			raise failed("%s: the saved pack is no longer listed: %r"
			             % (tag, ask(run.sock, "list sticker")))
	finally:
		d.stop()
	print("livecheck: %s: the month's attachments let go: the file nothing else held "
	      "and the received one removed, its claims taken back; the catalogue's and the "
	      "saved pack kept" % tag)


RECORDS_RE = re.compile(r"trim pass: (\d+) of \d+ rule\(s\) over records")


def records_trimmed(run, tag):
	"""Three records of one station and a lease written, then the daemon
	started again under a count of one for `seen/`: the station's newest
	stays, its two older go, the lease is untouched -- by the daemon's own
	pass line and by the listing."""
	d = daemon(run, tag + "0")
	try:
		for value in ("one", "two", "three"):
			if ask(run.sock, "add record seen/wlan0/aa-bb " + value) != "ok":
				raise failed("%s: a record was not added" % tag)
			time.sleep(0.01)
		if ask(run.sock, "add record lease/eth0/cc 1") != "ok":
			raise failed("%s: the lease was not added" % tag)
	finally:
		d.stop()
	d = daemon(run, tag, extra=["--log-rule=prune records text=seen/ count 1"])
	try:
		until = time.monotonic() + 30.0
		got = None
		while got is None:
			for name in sorted(os.listdir(d.log_dir)):
				with open(os.path.join(d.log_dir, name), "rb") as f:
					got = RECORDS_RE.search(f.read(1 << 20).decode(errors="replace"))
				if got:
					break
			if got is None and (left() < 0.1 or time.monotonic() > until):
				raise failed("%s: no records trim pass was logged within 30 s" % tag)
			if got is None:
				time.sleep(0.2)
		# THE RULE GIVEN, AND THE DEFAULTS every host weighs beside it (sec 963),
		# however many: each kind of record brings its own, and an exact count
		# here failed, unseen, from the day hostup brought some.
		if int(got.group(1)) < 2:
			raise failed("%s: the records pass weighed %s rule(s), not the one given and the "
			             "defaults" % (tag, got.group(1)))
		listed = ask(run.sock, "list record self").split()[4:]
		keys = [r.split(",")[1] for r in listed]
		values = [r.split(",")[3] for r in listed]
		if keys.count("seen/wlan0/aa-bb") != 1 or "three" not in values \
		   or keys.count("lease/eth0/cc") != 1:
			raise failed("%s: after the trim the records are %r" % (tag, listed))
	finally:
		d.stop()
	print("livecheck: %s: under a count of one, the station kept its newest record and the "
	      "lease was untouched" % tag)


STREAMS_RE = re.compile(r"trim pass: (\d+) of \d+ rule\(s\) over streams")


def streams_trimmed(run, tag):
	"""Two fixes kept under a clock two hours back and one under the real
	one, then the daemon started again under `prune streams text=location
	age 30m`: the newest stays and the two older go -- by the daemon's own
	pass line and by `list location` (sec 1609). A fix is stamped when the
	host keeps it, so the clock is faked, and checked to have been."""
	then = datetime.datetime.now() - datetime.timedelta(hours=2)
	d = daemon(run, tag + "0", fake="@" + then.strftime("%Y-%m-%d %H:%M:%S"))
	try:
		if ask(run.sock, "set setting host location/enabled on") != "ok":
			raise failed("%s: location/enabled was not set" % tag)
		for i in range(2):
			got = ask(run.sock, "add location 59.32932%d0 18.0685810 acc 5 5" % i)
			if not got.startswith("ok "):
				raise failed("%s: add location answered %r" % (tag, got))
	finally:
		d.stop()
	d = daemon(run, tag + "1")
	try:
		got = ask(run.sock, "add location 59.3293290 18.0685810 acc 5 5")
		if not got.startswith("ok "):
			raise failed("%s: add location answered %r" % (tag, got))
		before = ask(run.sock, "list location").split()[1:]
		ats = sorted(int(r.split(",")[2]) for r in before)
		if len(before) != 3 or ats[0] > time.time() - 3600:
			raise failed("%s: three fixes, two of them two hours old, were not held: %r"
			             % (tag, before))
	finally:
		d.stop()
	d = daemon(run, tag, extra=["--log-rule=prune streams text=location age 30m"])
	try:
		until = time.monotonic() + 30.0
		got = None
		while got is None:
			for name in sorted(os.listdir(d.log_dir)):
				with open(os.path.join(d.log_dir, name), "rb") as f:
					got = STREAMS_RE.search(f.read(1 << 20).decode(errors="replace"))
				if got:
					break
			if got is None and (left() < 0.1 or time.monotonic() > until):
				raise failed("%s: no streams trim pass was logged within 30 s" % tag)
			if got is None:
				time.sleep(0.2)
		if int(got.group(1)) != 1:
			raise failed("%s: the streams pass weighed %s rule(s), not the one given"
			             % (tag, got.group(1)))
		after = ask(run.sock, "list location").split()[1:]
		if len(after) != 1 or int(after[0].split(",")[2]) < time.time() - 1800:
			raise failed("%s: after the trim the fixes are %r" % (tag, after))
	finally:
		d.stop()
	print("livecheck: %s: under an age of 30m, this host's two old fixes went and the "
	      "newest stayed" % tag)


def main(argv):
	if len(argv) != 2:
		print("usage: live_trim.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not shutil.which("faketime"):
		print("livecheck: no faketime on PATH, so it was SKIPPED")
		return 0

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		run.node = os.path.join(scratch, "node")
		run.sock = os.path.join(sock_dir, "s")
		os.mkdir(run.node)
		try:
			write_old(run, "a")
			phase(run, "b", (0, 0, 0), (1, 1))
			phase(run, "c", (0, 2, 0), (1, 1),
			      ["--log-rule=prune messages host=%s age 1d" % OTHER_HOST,
			       "--log-rule=prune * age 1d"])
			phase(run, "d", (1, 1, 1), (0, 1),
			      ["--log-rule=prune messages contact=%s age 1d" % CONTACT])
			phase(run, "e", (0, 0, 0), (0, 1), then=set_the_rule)
			phase(run, "f", (1, 1, 1), (0, 0))
			phase(run, "g", (1, 1, 0), (0, 0))
			run.node = os.path.join(scratch, "node2")
			os.mkdir(run.node)
			write_old(run, "o")
			phase(run, "p", (2, 2, 1), (0, 1),
			      ["--log-rule=policy messages drop",
			       "--log-rule=keep messages contact=%s age 1000d" % OTHER_CONTACT])
			phase(run, "q", (2, 2, 0), (0, 1),
			      ["--log-rule=policy messages drop", "--log-rule=policy messages keep"])
			phase(run, "r", (1, 1, 1), (0, 0), ["--log-rule=policy messages drop"])
			run.node = os.path.join(scratch, "node3")
			os.mkdir(run.node)
			roots = write_attachments(run, "s0")
			attachments_trimmed(run, "s", roots)
			run.node = os.path.join(scratch, "node4")
			os.mkdir(run.node)
			records_trimmed(run, "t")
			run.node = os.path.join(scratch, "node5")
			os.mkdir(run.node)
			streams_trimmed(run, "u")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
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
	print("livecheck: the daemon's message trim ran end to end")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
