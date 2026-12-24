#!/usr/bin/env python3
"""A year's store, asked of one host at a time: `make livecheck`, secs 2006 and 2007.

    python3 tool/live_year.py PATH_TO_FUZZNETD PATH_TO_FUZZNET PATH_TO_YEAR_PROBE [--keep] [--store DIR]

LISTED AND SEARCHED AT ANY DEPTH, sec 2006. One store: 300 lines in a group,
club, kept first -- the first of them saying "group plum" -- then 300 with ann,
then 4400 with sam, whose first says "first cherry", so each of those two lies
past the newest 4096 of everyone's:

    a  everyone's listing past its 4096th line: `list message 4600` answers
       lines; and from a place (0a 97, a page of 200 asked after where the last
       ended), everyone's and sam's conversation read to the end, each line once,
       sam's newest written first
    b  a search finds the oldest lines: `list search cherry`, as sam (`with
       sam`), and within the group (`with @club plum`)

Before, `list message 4600` was refused ("deeper than a listing walks"), the
request was malformed, and a search looked at the newest 4096 lines of
everyone's together, each page of them walked again from the newest, and found
none of the three, the first not answered within 5 s (fuzzypickles' year,
2026-12-24).

WHAT IT COSTS THE CLIENT, sec 2007. A second host seeded as fuzzypickles' was
a year in (2026-12-24): 150 contacts, 18000 lines -- 9000 with one of them,
half of those come in and unread -- a group of 1500, 3000 mails, 300
address-book entries and 200 alarms. Then:

    c  `fuzznet inbox` pages one conversation however deep: --offset 80 says
       there are older lines, --offset 8000 shows them, where both ended at
       the newest 100 asked for
    d  `fuzznet group-lines` says there are more than the newest 100, and
       --offset 1400 shows the older ones
    e  each call a window makes, timed and its requests counted by
       tool/year_probe: a conversation and a group asked by name go in
       binary (lines_who, 0a 99), the mail and the address book in a few
       requests, and none of the calls takes as long as fuzzypickles measured

--keep leaves the second store in place and prints where, for measuring by
hand; it is removed with the scratch otherwise. --store DIR runs c to e over a
store kept so, seeding only what it lacks. tool/seed_lines.py fills a running
host with lines alone, for measuring by hand.

BOUNDED FROM INSIDE as live_owed.py is: a deadline for each store, the daemon
in its own process group and checked gone. Seeding is a request a line on one
connection each, about 30000 of them, so run it with TMPDIR=/dev/shm.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_trim  # noqa: E402
from live_rejoin import command, daemon, expect  # noqa: E402
from live_rpc import binary  # noqa: E402
from live_trim import ask, failed, left  # noqa: E402

# EACH STORE'S OWN DEADLINE, set as it starts: 280 s for the first, 1400 s
# for the year.
PAGES_S, YEAR_S = 280.0, 1400.0

MESSAGES, LINES_AFTER, LINE_ROW, PLACE_ROW = 0x0a, 151, 133, 152
STATUS_OK = bytes([0x13, 0, 0])
PAGE = 200
GROUP, ANN, SAM = 300, 300, 4400
PAGE_BASE = 1735000000000


CONTACTS = 150
WITH_ONE = 9000
EACH_OTHER = 50
IN_GROUP = 1500
MAILS = 3000
PEOPLE = 300
ALARMS = 200
# THIS USER'S OWN LINES STILL OWED, the newest few to the one contact.
OWED = 5
YEAR_BASE = 1791460800000

# WHAT A CALL MAY COST, a fraction of what fuzzypickles measured (sec 2007):
# its wall time in ms, and the requests it makes.
BOUNDS = {
	"inbox-name": (300, 1),
	"inbox-deep": (500, 1),
	"group-name": (300, 1),
	"group-deep": (300, 1),
	"unread": (250, 1),
	"mail": (900, 1),
	"people": (250, 1),
	"alarms": (250, 1),
	"status": (120, 1),
}


def page_line_id(n):
	return "%08x" % (n + 1) + "5e" * 12


def all_ok(sock, what, lines):
	for line in lines:
		reply = ask(sock, line)
		if reply != "ok" and not reply.startswith("ok "):
			raise failed("%s: %s answered %r" % (what, line[:80], reply))


def lines_after(sock, who, what):
	"""Every line of WHO's conversation -- everyone's for b"" -- a page after
	another from where each ended, in binary: the ids, newest first, the pages,
	and the slowest page's time."""
	place = bytes(49)
	ids, pages, slowest = [], 0, 0.0
	while True:
		began = time.monotonic()
		got = binary(sock, bytes([MESSAGES, LINES_AFTER, len(who)]) + who + PAGE.to_bytes(2, "big") + place)
		slowest = max(slowest, time.monotonic() - began)
		pages += 1
		if not got or got[-1] != STATUS_OK:
			raise failed("%s: a page after a place answered %r" % (what, got[-1:] if got else got))
		rows = [r for r in got[:-1] if r[:2] == bytes([MESSAGES, LINE_ROW])]
		ends = [r for r in got[:-1] if r[:2] == bytes([MESSAGES, PLACE_ROW])]
		if len(ends) != 1 or len(rows) + 1 != len(got) - 1 or got[-2] != ends[0]:
			raise failed("%s: a page was not its rows and then where it ended: %r" % (what, [r[:2] for r in got]))
		ids += [r[2 + 32:2 + 48].hex() for r in rows]
		place = ends[0][2:2 + 49]
		if not ends[0][2 + 49] or not rows:
			return ids, pages, slowest
		if pages > 200:
			raise failed("%s: more than 200 pages, the place not moving" % what)


def line_id(conversation, k):
	return "%08x%024x" % (conversation, k)


def slow_ask(sock, line, wait=120.0):
	"""One request a page of an import answers, which takes seconds: `ask`
	waits five."""
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(min(wait, left()))
	try:
		s.connect(sock)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	finally:
		s.close()
	return buf.decode(errors="replace").rstrip("\n")


def seed(sock, scratch):
	"""The year, written straight into the store by the verbs; each part
	passed over where a store kept by --keep holds it already."""
	began = time.monotonic()
	if ask(sock, "list message @team %d" % (IN_GROUP - 1)).split()[2:3] != ["1"]:
		seed_lines(sock)
	# SETTLED, as a year's own lines are but the last few: the contacts have
	# no address here, so nothing is ever delivered.
	owed = ask(sock, "get message owed").split()
	if len(owed) != 4 or int(owed[1]) > OWED:
		settle(sock)
	if ask(sock, "list mail").split()[:2] != ["ok", str(MAILS)]:
		seed_mail(sock, scratch)
	people = ask(sock, "list people").split()
	if people[:2] != ["ok", str(PEOPLE)]:
		seed_people(sock, scratch, int(people[1]) if len(people) > 1 and people[1].isdigit() else 0)
	# RAISED AGAIN AS IT STANDS, an alarm is the one it was.
	all_ok(sock, "seed", ["add alarm disk%d %s the%%20disk%%20%d%%20is%%20full" % (
		i, ("warning", "error", "critical", "note")[i % 4], i) for i in range(ALARMS)])
	print("livecheck: seeded %d mails, %d people and %d alarms, %.0f s in all" % (
		MAILS, PEOPLE, ALARMS, time.monotonic() - began))


def settle(sock):
	began = time.monotonic()
	all_ok(sock, "settle", ["set message pal out %s settled" % line_id(0, k)
	                        for k in range(0, WITH_ONE - 2 * OWED, 2)])
	for i in range(1, CONTACTS):
		all_ok(sock, "settle", ["set message c%d out %s settled" % (i, line_id(i, k))
		                        for k in range(0, EACH_OTHER, 2)])
	print("livecheck: settled all but %d lines in %.0f s" % (OWED, time.monotonic() - began))


def seed_lines(sock):
	began = time.monotonic()
	all_ok(sock, "seed", ["add contact pal " + "ab" * 32] +
	       ["add contact c%d %s" % (i, os.urandom(32).hex()) for i in range(1, CONTACTS)])
	# HALF COME IN, half go out, two seconds apart.
	all_ok(sock, "seed", ["add message pal %s %s at %d line%%20%d" % (
		"in" if k % 2 else "out", line_id(0, k), YEAR_BASE + 2000 * k, k) for k in range(WITH_ONE)])
	for i in range(1, CONTACTS):
		all_ok(sock, "seed", ["add message c%d %s %s at %d c%d%%20line%%20%d" % (
			i, "in" if k % 2 else "out", line_id(i, k), YEAR_BASE + 7000 * k + i, i, k) for k in range(EACH_OTHER)])
	reply = ask(sock, "add group team")
	if not reply.startswith("ok "):
		raise failed("seed: add group answered %r" % reply)
	all_ok(sock, "seed", ["add message @team out %s at %d team%%20%d" % (
		line_id(1000, k), YEAR_BASE + 3000 * k, k) for k in range(IN_GROUP)])
	print("livecheck: seeded %d lines in %.0f s" % (
		WITH_ONE + (CONTACTS - 1) * EACH_OTHER + IN_GROUP, time.monotonic() - began))


def seed_mail(sock, scratch):
	box = os.path.join(scratch, "year.mbox")
	with open(box, "wb") as f:
		for i in range(MAILS):
			f.write(b"From a@example.org Mon Jan  1 00:00:00 2024\r\n"
			        b"From: Sender %d <s%d@example.org>\r\nMessage-ID: <year%d@example.org>\r\n"
			        b"Date: Mon, 1 Jan 2024 %02d:%02d:00 +0000\r\n"
			        b"Subject: mail %d of the year\r\n\r\nline %d\r\n\r\n"
			        % (i % 40, i % 40, i, (i // 60) % 24, i % 60, i, i))
	folder = ask(sock, "add folder top mail").split()
	if len(folder) != 2 or folder[0] != "ok":
		raise failed("seed: add folder answered %r" % folder)
	at = None
	for _ in range(MAILS):
		reply = slow_ask(sock, "add import %s %s%s" % (folder[1], (at + " ") if at else "", box)).split()
		if len(reply) < 9 or reply[0] != "ok":
			raise failed("seed: the mail import answered %r" % reply[:9])
		at = reply[8]
		if at == "0":
			break


def seed_people(sock, scratch, have):
	"""The cards, a page of the import at a time, from the `have` already
	taken in: a store kept by --keep holds the first of them in their
	order."""
	cards = os.path.join(scratch, "year.vcf")
	with open(cards, "w") as f:
		for i in range(PEOPLE):
			f.write("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Person %d\r\nEMAIL:p%d@example.org\r\n"
			        "TEL:+4670000%04d\r\nEND:VCARD\r\n" % (i, i, i))
	at = str(have) if have else None
	for _ in range(PEOPLE):
		reply = slow_ask(sock, "add import %s %s%s" % ("0" * 64, (at + " ") if at else "", cards)).split()
		if len(reply) < 9 or reply[0] != "ok":
			raise failed("seed: the cards answered %r" % reply[:9])
		at = reply[8]
		if at == "0":
			break


def cli(fuzznet, sock, *args):
	r = subprocess.run([fuzznet] + list(args) + ["--node-socket", sock], capture_output=True,
	                   timeout=min(60.0, left()))
	if r.returncode != 0:
		raise failed("fuzznet %s answered %d: %s%s" % (" ".join(args), r.returncode,
		             r.stdout.decode(errors="replace")[-300:], r.stderr.decode(errors="replace")[-300:]))
	return r.stdout.decode(errors="replace").splitlines()


def paged(fuzznet, sock):
	# c: one conversation, however deep.
	said = cli(fuzznet, sock, "inbox", "--peer", "pal", "--offset", "80")
	if not said or said[-1] != "(older messages: --offset 100)":
		raise failed("c: inbox --offset 80 ended %r, saying no older messages" % said[-2:])
	said = cli(fuzznet, sock, "inbox", "--peer", "pal", "--offset", "8000")
	want = "line %d" % (WITH_ONE - 1 - 8000)
	if len(said) < 2 or not said[0].endswith(": " + want):
		raise failed("c: inbox --offset 8000 began %r, not %r" % (said[:2], want))
	said = cli(fuzznet, sock, "inbox", "--peer", "pal", "--offset", str(WITH_ONE - 5))
	if len(said) != 5 or not said[-1].endswith(": line 0"):
		raise failed("c: the last page said %r, not the five oldest" % said)
	print("livecheck: c: inbox pages one conversation to its oldest line")

	# d: a group's, the same.
	said = cli(fuzznet, sock, "group-lines", "--group", "team")
	if len(said) != 101 or "team %d" % (IN_GROUP - 1) not in said[0] \
	   or said[-1] != "(older lines: --offset 100)":
		raise failed("d: group-lines said %d lines, ending %r" % (len(said), said[-2:]))
	said = cli(fuzznet, sock, "group-lines", "--group", "team", "--offset", "1400")
	if len(said) != 100 or "team 99" not in said[0] or not said[-1].endswith(": team 0"):
		raise failed("d: group-lines --offset 1400 said %d lines: %r" % (len(said), said[:1] + said[-1:]))
	print("livecheck: d: group-lines says there are older lines, and pages to them")


def measured(probe, sock):
	r = subprocess.run([probe, sock, "pal", "team"], capture_output=True, timeout=min(120.0, left()))
	out = r.stdout.decode(errors="replace")
	print("".join("livecheck: e: " + l + "\n" for l in out.splitlines()), end="")
	if r.returncode != 0:
		raise failed("e: year_probe answered %d: %s" % (r.returncode, r.stderr.decode(errors="replace")[-300:]))
	got = {}
	for l in out.splitlines():
		m = re.match(r"(\S+) ms=([\d.]+) text=(\d+) binary=(\d+) rows=(\d+)", l)
		if m:
			got[m.group(1)] = (float(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
	return got


def bounded(got):
	for what, (ms, asked) in BOUNDS.items():
		if what not in got:
			raise failed("e: year_probe said nothing of %s" % what)
		took, text, binary, rows = got[what]
		if what in ("inbox-name", "inbox-deep", "group-name", "group-deep") and text:
			raise failed("e: %s asked %d time(s) by the verb, not in binary" % (what, text))
		if text + binary > asked:
			raise failed("e: %s made %d requests, more than %d" % (what, text + binary, asked))
		if took > ms:
			raise failed("e: %s took %.0f ms, more than %d" % (what, took, ms))
	want = {"inbox-name": 100, "inbox-deep": 100, "group-name": 100, "group-deep": 100,
	        "mail": MAILS, "people": PEOPLE, "alarms": ALARMS}
	for what, n in want.items():
		if got[what][3] != n:
			raise failed("e: %s read %d rows, not %d" % (what, got[what][3], n))
	print("livecheck: e: every call inside its bounds")


def pages_and_search(run, scratch, sock_dir):
	"""Phases a and b, on a store of their own, in SCRATCH: never one --keep
	keeps."""
	live_trim.DEADLINE = time.monotonic() + PAGES_S
	store = os.path.join(scratch, "pages")
	sock = os.path.join(sock_dir, "pages")
	os.mkdir(store)
	command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
	d = daemon(run, "a1", store, sock)
	try:
		expect(sock, "a", "add contact sam " + "5a" * 32, "ok")
		expect(sock, "a", "add contact ann " + "a7" * 32, "ok")
		all_ok(sock, "a", ["add group club"])
		began = time.monotonic()
		k = 0
		for n in range(GROUP):
			all_ok(sock, "a", ["add message @club out %s at %d %s" % (
				page_line_id(k), PAGE_BASE + k, "group%20plum" if n == 0 else "club%%20%d" % n)])
			k += 1
		for n in range(ANN):
			all_ok(sock, "a", ["add message ann %s %s at %d ann%%20%d" % (
				"in" if n % 2 else "out", page_line_id(k), PAGE_BASE + k, n)])
			k += 1
		sam_first = k
		for n in range(SAM):
			all_ok(sock, "a", ["add message sam %s %s at %d %s" % (
				"in" if n % 2 else "out", page_line_id(k), PAGE_BASE + k,
				"first%20cherry" if n == 0 else "sam%%20%d" % n)])
			k += 1
		print("livecheck: a: %d lines kept in %.1f s, %d with sam" % (k, time.monotonic() - began, SAM))

		# a: everyone's past its 4096th, by an offset and from a place.
		reply = ask(sock, "list message 4600")
		words = reply.split()
		if not reply.startswith("ok 4600 ") or int(words[2]) < 1:
			raise failed("a: list message 4600 answered %r" % reply[:120])
		print("livecheck: a: everyone's listing answered 4600 lines back")
		ids, pages, slowest = lines_after(sock, b"", "a")
		if len(ids) != k or len(set(ids)) != k:
			raise failed("a: everyone's from a place gave %d lines, %d of them apart, of %d"
			             % (len(ids), len(set(ids)), k))
		print("livecheck: a: everyone's %d lines from a place in %d pages, the slowest %.3f s"
		      % (k, pages, slowest))
		ids, pages, slowest = lines_after(sock, b"sam", "a")
		if ids != [page_line_id(n) for n in range(k - 1, sam_first - 1, -1)]:
			raise failed("a: sam's %d lines from a place were not each once, newest first: %r"
			             % (len(ids), ids[:3]))
		print("livecheck: a: sam's %d lines from a place in %d pages, the slowest %.3f s"
		      % (len(ids), pages, slowest))

		# b: the oldest lines found, everyone's, as sam, and within the group.
		for what, query, want in (("everyone's", "list search cherry", page_line_id(sam_first)),
		                          ("as sam", "list search with sam cherry", page_line_id(sam_first)),
		                          ("within club", "list search with @club plum", None)):
			began = time.monotonic()
			try:
				reply = ask(sock, query)
			except TimeoutError:
				raise failed("b: %s, %s was not answered within the ask's 5 s" % (what, query))
			took = time.monotonic() - began
			words = reply.split()
			if not reply.startswith("ok ") or int(words[1]) != 1 or (want and want not in words[3]):
				raise failed("b: %s, %s answered %r in %.2f s" % (what, query, reply[:200], took))
			if "plum" not in reply and "cherry" not in reply:
				raise failed("b: %s, %s found another line: %r" % (what, query, reply[:200]))
			print("livecheck: b: %s, the oldest line found in %.3f s" % (what, took))
	finally:
		d.stop()


def main(argv):
	keep = "--keep" in argv
	argv = [a for a in argv if a != "--keep"]
	reuse = None
	if "--store" in argv:
		at = argv.index("--store")
		reuse = argv[at + 1]
		del argv[at:at + 2]
	if len(argv) != 4:
		print("usage: live_year.py PATH_TO_FUZZNETD PATH_TO_FUZZNET PATH_TO_YEAR_PROBE [--keep] [--store DIR]",
		      file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	probe = os.path.abspath(argv[3])
	run.started = []
	scratch_dir = tempfile.mkdtemp(prefix="fzn-live.") if keep else None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as own_scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch_dir or own_scratch
		store = reuse or os.path.join(run.scratch, "a")
		sock = os.path.join(sock_dir, "a")
		try:
			if not reuse:
				os.mkdir(store)
				command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			pages_and_search(run, own_scratch, sock_dir)
			live_trim.DEADLINE = time.monotonic() + YEAR_S
			d = daemon(run, "a", store, sock)
			try:
				seed(sock, run.scratch)
				got = measured(probe, sock)
				paged(fuzznet, sock)
				bounded(got)
			finally:
				d.stop()
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			if keep:
				print("livecheck: the store kept at %s" % store)
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as f:
							alive = run.fuzznetd.encode() in f.read()
						with open("/proc/%d/stat" % pid) as f:
							alive = alive and int(f.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: a year's lines were listed and searched at any depth, and its store answered"
	      " every call inside its bounds")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
