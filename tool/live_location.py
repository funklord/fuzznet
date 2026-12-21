#!/usr/bin/env python3
"""A node sampling gpsd: `make livecheck`, sec 678.

One store, one daemon, and a stand-in gpsd: a TCP listener on loopback
that waits for the node's WATCH and then sends TPV reports, a good fix and
a poor one in turn.

    a  sampling is off until it is set: `get location` says `ok 0 off`
    a2 aimed at the stand-in with location off, by the stand-in's own count
       the node never connects, whatever `get location` would say of it
    b  `location/gpsd` aimed at the stand-in, `location/every` 1 and
       `location/enabled` on (sec 686's spelling): the node connects and sends WATCH, its link
       reads `watching`, the good fixes are kept and the 500 m ones
       dropped, and `list location` holds the good fix as gpsd gave it
    b2 the daemon killed by SIGKILL while sampling and started again: the
       fixes kept before are still listed, and it watches gpsd again and
       keeps the next (sec 766)
    c  `location/enabled` off: the link reads `off`, and no fix is kept after
    d  twenty fixes held, past what one reply holds: bare `list location`
       says so and names the page, and `list location FROM` pages the
       newest sixteen, each once, in order (sec 770)
    e  a fix supplied by `add location` under the sampler's rules (sec
       774): refused while location is off, dropped past the accuracy gate
       or of unknown accuracy, and said so -- never `ok` -- and a fix kept
       makes `get location`'s SOURCE `platform`
    f  a new contact granted this user's position (sec 1231): none while
       `location/share-new` is off; with it on, exact by default and at
       `location/share-new-precision` when set; a contact turned off,
       removed and added back is not granted again; and a grant nobody took
       back goes with the contact's removal (sec 1244)
    r  the retention rules in binary (sec 1258): this node's and the
       estate's listed as `list retention` says them, one added and
       removed, an estate rule added, and a rule that is none refused as an
       error in words, never as malformed
    t  the governance in binary (sec 1265): k and the roots, the votes, the
       staged changes and the re-keys, and the profile in force, as the
       words list them
    u  this host in one row (sec 1266): its keys, its name, the member
       capability, its owed lines and its port, as the five verbs say them
    s  a start in place (sec 1259): an admin chain this root grants itself
       starts it again; the request sent at once is answered by the new
       image, never refused nor answered by the old; a TERM sent at once
       stops it

Against a daemon that does not sample, phase b's link never reads
watching; against one with no accuracy gate, nothing is dropped.

BOUNDED FROM INSIDE: one deadline; the daemon in its own process group,
stopped by SIGTERM then SIGKILL; the stand-in's thread a daemon thread on
sockets with timeouts, told to stop.

Exit 0 on a pass, 1 on a failure.
"""

import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from live_rpc import binary  # noqa: E402
import live_trim  # noqa: E402

DEADLINE_S = 120.0

GOOD = ('{"class":"TPV","mode":3,"time":"2026-10-21T12:00:05.000Z","lat":59.329323456,'
        '"lon":18.068581549,"altHAE":31.6,"epx":4.2,"epy":8.6,"epv":19.4}\n')
POOR = '{"class":"TPV","mode":2,"lat":10.0,"lon":10.0,"eph":500}\n'


class failed(Exception):
	pass


def ask(sock, line, within=20.0):
	until = time.monotonic() + within
	while True:
		try:
			c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			c.settimeout(10.0)
			c.connect(sock)
			c.sendall(line.encode() + b"\n")
			reply = b""
			while not reply.endswith(b"\n"):
				got = c.recv(65536)
				if not got:
					break
				reply += got
			c.close()
			return reply.decode(errors="replace").strip()
		except OSError:
			if time.monotonic() > until:
				raise failed("%s never answered %r" % (sock, line))
			time.sleep(0.2)


class stand_in(threading.Thread):
	"""gpsd enough for the node: a WATCH heard, then reports."""

	def __init__(self):
		self.accepted = 0
		super().__init__(daemon=True)
		self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
		self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
		self.listener.bind(("127.0.0.1", 0))
		self.listener.listen(2)
		self.listener.settimeout(0.5)
		self.port = self.listener.getsockname()[1]
		self.stop = threading.Event()
		self.watched = False

	def run(self):
		while not self.stop.is_set():
			try:
				conn, _ = self.listener.accept()
				self.accepted += 1
			except socket.timeout:
				continue
			conn.settimeout(0.5)
			heard = b""
			try:
				while b"\n" not in heard and not self.stop.is_set():
					try:
						heard += conn.recv(1024)
					except socket.timeout:
						pass
				if heard.startswith(b"?WATCH="):
					self.watched = True
				n = 0
				while not self.stop.is_set():
					conn.sendall((GOOD if n % 2 == 0 else POOR).encode())
					n += 1
					time.sleep(0.3)
			except OSError:
				pass
			finally:
				conn.close()
		self.listener.close()


def status(sock):
	"""The status, its text and its binary agreeing: read again where the link to gpsd
	changed between the two, which it does once as it connects."""
	for _ in range(4):
		try:
			return status_once(sock)
		except changed:
			pass
	return status_once(sock)


class changed(failed):
	pass


def status_once(sock):
	reply = ask(sock, "get location").split()
	# TEN WORDS since sec 774: SOURCE and SUPPLIED appended to the eight.
	if len(reply) != 10 or reply[0] != "ok":
		raise failed("get location answered %r" % reply)
	# AND THE SAME IN BINARY, sec 1249, every time it is read: the status
	# row's fields are the text's words, and GPSD where it is aimed.
	got = binary(sock, bytes([0x0E, 0x82]))
	links = ["off", "down", "connecting", "watching"]
	sources = ["none", "gpsd", "platform"]
	r = got[0] if got else b""
	if len(got) != 2 or r[:2] != bytes([0x0E, 0x83]) or got[1][:2] != bytes([0x13, 0]):
		raise failed("the sampling in binary answered %r" % got)
	fields = [str(r[2]), links[r[3]], str(int.from_bytes(r[4:8], "big")), str(int.from_bytes(r[8:12], "big")),
	          str(int.from_bytes(r[12:20], "big")), str(int.from_bytes(r[20:28], "big")),
	          str(int.from_bytes(r[28:36], "big")), sources[r[36]], str(int.from_bytes(r[37:45], "big"))]
	# THE COUNTS MAY MOVE between the two reads while sampling; the rest may not.
	if fields[0:4] != reply[1:5] or fields[7] != reply[8] or fields[8] != reply[9]:
		raise changed("the sampling in binary said %r where get location said %r" % (fields, reply))
	if fields[1] in ("connecting", "watching") and (not r[45] or b":" not in r[46:46 + r[45]]):
		raise failed("the sampling in binary named no gpsd while aimed: %r" % r[45:])
	return reply


def main(argv):
	if len(argv) != 2:
		print("usage: live_location.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	deadline = time.monotonic() + DEADLINE_S
	proc = None
	gpsd = stand_in()
	gpsd.start()
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzg.", dir="/tmp") as sock_dir:
		store = os.path.join(scratch, "store")
		os.mkdir(store)
		sock = os.path.join(sock_dir, "s")
		log = open(os.path.join(scratch, "daemon.err"), "w")
		try:
			# A LOG DIRECTORY OF ITS OWN: told none, the daemon logs into the
			# user's own `~/.local/state/fuzznet/log`.
			argv_daemon = [fuzznetd, "--socket=" + sock, "--fuzznet-dir=" + store,
			               "--log-dir=" + os.path.join(scratch, "log"),
			               "--fuzznet-service=1", "--fuzznet-product=1"]
			proc = subprocess.Popen(argv_daemon, stdout=log, stderr=subprocess.STDOUT,
			                        start_new_session=True, preexec_fn=live_trim.goes_with_us)
			got = status(sock)
			if got[1:3] != ["0", "off"] or got[5] != "0":
				raise failed("a: before it was set, get location said %r" % got)
			print("livecheck: a: sampling was off until it was set")

			# a2: NOT REACHED OUT TO, by the stand-in's own count rather than the
			# node's word: aimed at gpsd with a second's sampling, and nothing
			# said of `location/enabled`, or said off, it never connects.
			for key, value in (("location/gpsd", "127.0.0.1 %d" % gpsd.port),
			                   ("location/every", "1")):
				if ask(sock, "set setting host %s %s" % (key, value)) != "ok":
					raise failed("a2: %s was refused" % key)
			time.sleep(4.0)
			if ask(sock, "set setting host location/enabled off") != "ok":
				raise failed("a2: location/enabled off was refused")
			time.sleep(3.0)
			if gpsd.accepted:
				raise failed("a2: gpsd was reached %d time(s) with location off" % gpsd.accepted)
			print("livecheck: a2: aimed at gpsd with location off, the node never connected")
			for key, value in (("location/gpsd", "127.0.0.1 %d" % gpsd.port),
			                   ("location/every", "1"), ("location/enabled", "on")):
				if ask(sock, "set setting host %s %s" % (key, value)) != "ok":
					raise failed("b: set setting host %s answered otherwise" % key)
			until = time.monotonic() + 40.0
			while True:
				got = status(sock)
				if got[2] == "watching" and int(got[5]) >= 2 and int(got[6]) >= 1 \
				   and got[8] == "gpsd":
					break
				if time.monotonic() > until:
					raise failed("b: the node did not come to sample gpsd: %r, watch %s"
					             % (got, gpsd.watched))
				time.sleep(0.5)
			if not gpsd.watched:
				raise failed("b: the node read reports without sending WATCH")
			rows = [r.split(",") for r in ask(sock, "list location").split()[1:]]
			if not rows or any(r[3:12] != ["59.3293235", "18.0685815", "1792584005", "32", "-",
			                               "4", "9", "19", "0"] for r in rows):
				raise failed("b: list location holds %r, not the good fix alone" % rows)
			print("livecheck: b: the node watched gpsd, kept %s good fixes and dropped %s "
			      "poor ones" % (got[5], got[6]))

			# b2: KILLED WHILE SAMPLING, started again (sec 766, sec 689's
			# journey 5): the fixes kept before are still listed, and the node
			# watches gpsd again and keeps the next.
			before = len(rows)
			os.killpg(proc.pid, signal.SIGKILL)
			proc.wait(timeout=10)
			proc = subprocess.Popen(argv_daemon, stdout=log, stderr=subprocess.STDOUT,
			                        start_new_session=True, preexec_fn=live_trim.goes_with_us)
			until = time.monotonic() + 40.0
			while True:
				got = status(sock)
				if got[2] == "watching" and int(got[5]) >= 1:
					break
				if time.monotonic() > until:
					raise failed("b2: started again, the node did not sample gpsd again: %r"
					             % got)
				time.sleep(0.5)
			rows = [r.split(",") for r in ask(sock, "list location").split()[1:]]
			if len(rows) < before or any(r[3:5] != ["59.3293235", "18.0685815"] for r in rows):
				raise failed("b2: started again, list location holds %r, not the %d fix(es) "
				             "kept before and the good fix alone" % (rows, before))
			print("livecheck: b2: killed while sampling and started again, the node kept its "
			      "%d fix(es) and watched gpsd again" % before)

			if ask(sock, "set setting host location/enabled off") != "ok":
				raise failed("c: turning sampling off was refused")
			time.sleep(2.0)
			got = status(sock)
			kept = got[5]
			time.sleep(3.0)
			later = status(sock)
			if later[1:3] != ["0", "off"] or later[5] != kept:
				raise failed("c: after it was turned off, get location said %r then %r"
				             % (got, later))
			print("livecheck: c: turned off, the node let gpsd go and kept nothing more")

			# d: PAST ONE REPLY (sec 770): the 13th fix of one host's no
			# longer fitted `list location`, and the list answered an error.
			# On again, gpsd aimed where nothing listens: a supplied fix is
			# kept only while location is on (sec 774).
			for key, value in (("location/gpsd", "127.0.0.1 1"), ("location/enabled", "on")):
				if ask(sock, "set setting host %s %s" % (key, value)) != "ok":
					raise failed("d: set setting host %s answered otherwise" % key)
			last = 0
			while last < 20:
				got = ask(sock, "add location 59.3293230 18.0685810 alt 31 bearing 90 acc 5 9 "
				                "vacc 20 at %d" % (1792600000 + last))
				if not got.startswith("ok "):
					raise failed("d: add location answered %r" % got)
				last = int(got.split()[1])
			bare = ask(sock, "list location")
			if bare != "error the list does not fit a reply: list location 0 pages it":
				raise failed("d: a list past one reply answered %r" % bare[:120])
			rows, pages = [], 0
			while True:
				page = ask(sock, "list location %d" % len(rows)).split()
				if page[:1] != ["ok"] or int(page[2]) != len(rows) or int(page[1]) != 16:
					raise failed("d: list location %d answered %r" % (len(rows), page[:3]))
				pages += 1
				rows += page[3:]
				if not page[3:] or len(rows) >= 16:
					break
			seqs = [int(r.split(",")[1]) for r in rows]
			if seqs != list(range(last - 15, last + 1)) or pages < 2:
				raise failed("d: the pages listed %r in %d page(s), not the newest sixteen of "
				             "%d" % (seqs, pages, last))
			if not ask(sock, "list location x").startswith("malformed "):
				raise failed("d: list location x was not refused")
			print("livecheck: d: %d fixes held: the bare list said it does not fit, and %d "
			      "pages listed the newest sixteen once each" % (last, pages))
			# d2: THE SAME IN BINARY, sec 1171: the newest sixteen, each once and
			# in order, then an ok.
			got = binary(sock, bytes([0x0E, 0x80]))
			bseqs = [int.from_bytes(m[34:42], "big") for m in got[:-1] if m[:2] == bytes([0x0E, 0x81])]
			if not got or got[-1][:2] != bytes([0x13, 0]) or bseqs != list(range(last - 15, last + 1)):
				raise failed("d2: the fixes in binary were %r, not the newest sixteen of %d"
				             % (bseqs, last))
			print("livecheck: d2: the newest sixteen in binary as well, in order")

			# e: A SUPPLIED FIX UNDER THE SAMPLER'S RULES (sec 774).
			def newest():
				return int(ask(sock, "list location 0").split()[1])

			if ask(sock, "set setting host location/enabled off") != "ok":
				raise failed("e: turning location off was refused")
			held = newest()
			got = ask(sock, "add location 59.3 18.0 acc 5 5")
			if got != "error location is off on this host (location/enabled)" or newest() != held:
				raise failed("e: a fix supplied while off answered %r" % got)
			if ask(sock, "set setting host location/enabled on") != "ok":
				raise failed("e: turning location on was refused")
			before = status(sock)
			wide = ask(sock, "add location 59.3 18.0 acc 500 500")
			unknown = ask(sock, "add location 59.3 18.0")
			after = status(sock)
			if not wide.startswith("error dropped: its accuracy, ") \
			   or not unknown.startswith("error dropped: its accuracy is unknown") \
			   or int(after[6]) != int(before[6]) + 2:
				raise failed("e: fixes past the gate answered %r and %r, dropped %s then %s"
				             % (wide, unknown, before[6], after[6]))
			kept = ask(sock, "add location 59.3 18.0 acc 5 5")
			got = status(sock)
			if not kept.startswith("ok ") or got[8:9] != ["platform"] \
			   or abs(int(got[9]) - time.time()) > 120:
				raise failed("e: a fix kept answered %r, and get location said %r" % (kept, got))
			print("livecheck: e: a supplied fix refused while off, dropped past the gate and "
			      "said so, and once kept its source read platform")

			# f: A NEW CONTACT GRANTED THIS USER'S POSITION, sec 1231,
			# fuzzypickles' 2000Z: once, by the host that made it a contact.
			def added(name, key):
				got = ask(sock, "add contact %s %s" % (name, key))
				if not got.startswith("ok"):
					raise failed("f: add contact %s answered %r" % (name, got))
				return ask(sock, "get stream location " + name)
			if added("cora", "c1" * 32) != "ok none":
				raise failed("f: a new contact was granted with location/share-new off")
			if ask(sock, "set setting estate location/share-new on") != "ok":
				raise failed("f: location/share-new was refused")
			if added("dana", "d1" * 32) != "ok 0":
				raise failed("f: a new contact was not granted exactly: %r"
				             % ask(sock, "get stream location dana"))
			if ask(sock, "set setting estate location/share-new-precision 2") != "ok":
				raise failed("f: location/share-new-precision was refused")
			if added("edda", "e1" * 32) != "ok 2":
				raise failed("f: a new contact was not granted at the precision set")
			if ask(sock, "get stream location cora") != "ok none":
				raise failed("f: a contact made before the setting was granted by it")
			if ask(sock, "revoke stream location dana") != "ok" \
			   or ask(sock, "remove contact dana") != "ok":
				raise failed("f: dana could not be turned off and removed")
			if added("dana", "d1" * 32) != "ok none":
				raise failed("f: a contact added back was granted again")
			# AND A GRANT NOBODY TOOK BACK goes with the contact, sec 1244:
			# edda, granted by the setting, removed with no revoke, and added
			# back holds none -- where it held the grant made before.
			if ask(sock, "remove contact edda") != "ok":
				raise failed("f: edda could not be removed")
			if added("edda", "e1" * 32) != "ok none":
				raise failed("f: a contact added back held the grant made before its removal")
			print("livecheck: f: a new contact granted this user's position, at the precision "
			      "set, once; none while off, and none for one added back")

			# r: THE RETENTION RULES IN BINARY, sec 1258 -- this node's and
			# the estate's, as the words list them; one added and removed;
			# a rule that is none refused in words, not as malformed.
			def rules(estate):
				got = binary(sock, bytes([0x18, 0x82, estate]))
				if not got or got[-1][:2] != bytes([0x13, 0]):
					raise failed("r: the rules in binary answered %r" % got)
				return [r[4:4 + int.from_bytes(r[2:4], "big")].decode() for r in got[:-1]]
			def change(op, estate, rule):
				b = rule.encode()
				return binary(sock, bytes([0x18, op, estate]) + len(b).to_bytes(2, "big") + b)
			rule = "prune * age 30d"
			before = rules(0)
			if change(0x84, 0, rule) != [bytes([0x13, 0, 0])]:
				raise failed("r: adding a rule in binary was refused")
			after = rules(0)
			words = ask(sock, "list retention").split()
			if len(after) != len(before) + 1 or words[1] != str(len(after)) \
			   or not any(r.startswith("prune") and "30d" in r for r in after):
				raise failed("r: the rule added in binary listed %r, in words %r" % (after, words))
			if change(0x85, 0, [r for r in after if "30d" in r][0]) != [bytes([0x13, 0, 0])] or rules(0) != before:
				raise failed("r: the rule did not go when removed in binary")
			if change(0x84, 1, rule) != [bytes([0x13, 0, 0])] or not any("30d" in r for r in rules(1)):
				raise failed("r: an estate rule added in binary was not the estate's")
			got = change(0x84, 0, "keep nothing whatever")
			if len(got) != 1 or got[0][:2] != bytes([0x13, 3]) or len(got[0]) < 6:
				raise failed("r: a rule that is none was answered %r, not refused in words" % got)
			print("livecheck: r: this node's rules and the estate's in binary, as the words list "
			      "them; one added and removed; a rule that is none refused in words")

			# t: THE GOVERNANCE IN BINARY, sec 1265, as the words say it: this
			# root's k and roots, its votes, staged changes and re-keys, and
			# the profile in force among those offered.
			def rows(op):
				got = binary(sock, bytes([0x09, op]))
				if not got or got[-1][:2] != bytes([0x13, 0]):
					raise failed("t: op %d in binary answered %r" % (op, got))
				return got[:-1]
			words = ask(sock, "list root").split()
			got = rows(0x8B)
			roots = [(r[2:34].hex(), r[34]) for r in got[1:]]
			if got[0][:2] != bytes([0x09, 0x8D]) or str(got[0][2]) != words[1] \
			   or [k for k, _ in roots] != [w.split(",")[0] for w in words[3:]] \
			   or [a for _, a in roots] != [1 if w.endswith(",acting") else 0 for w in words[3:]]:
				raise failed("t: the roots in binary %r against %r" % (got, words))
			for op, verb, skip in ((0x8E, "list vote", 3), (0x92, "list staged", 2), (0x90, "list succession 0", 3)):
				got = rows(op)
				listed = ask(sock, verb).split()[skip:]
				if len([r for r in got if r[1] != 0x8D]) != len(listed):
					raise failed("t: %s in binary %r against %r" % (verb, got, listed))
			current = ask(sock, "get preset").split()[1]
			got = rows(0x94)
			if not any(r[2] == 1 and r[4:4 + r[3]].decode() == current for r in got):
				raise failed("t: the profile in force in binary %r, in words %r" % (got, current))
			print("livecheck: t: the governance in binary as in words: k, %d root(s), the votes, staged "
			      "changes and re-keys, and %s in force" % (len(roots), current))

			# u: THIS HOST IN ONE ROW, sec 1266, as the five verbs say it: its
			# keys, its name, the member capability, its owed lines, its port.
			if not ask(sock, "set setting host host/name kitchen%20shelf").startswith("ok"):
				raise failed("u: host/name was refused")
			got = binary(sock, bytes([0x09, 0x96]))
			if len(got) != 2 or got[0][:2] != bytes([0x09, 0x97]) or got[1][:2] != bytes([0x13, 0]):
				raise failed("u: this host in binary answered %r" % got)
			r = got[0][2:]
			ident = ask(sock, "get identity").split()
			nl = r[64]
			name = r[65:65 + nl].decode()
			member, held, delivered, port = r[65 + nl], int.from_bytes(r[66 + nl:74 + nl], "big"), \
				int.from_bytes(r[74 + nl:82 + nl], "big"), int.from_bytes(r[82 + nl:84 + nl], "big")
			node = ask(sock, "get node").split()
			owed = ask(sock, "get message owed").split()
			caps = ask(sock, "list capability")
			if r[0:32].hex() != ident[1] or r[32:64].hex() != ident[2] or name != "kitchen shelf" \
			   or member != (1 if " member,1" in caps else 0) or [held, delivered] != [int(owed[1]), int(owed[2])] \
			   or str(port) != node[node.index("udp") + 1].replace("-", "0"):
				raise failed("u: this host in binary %r against identity %r, node %r, owed %r, caps %r"
				             % (r, ident, node, owed, caps))
			print("livecheck: u: this host in one row as five verbs say it: its keys, its name, member %d, "
			      "%d owed, port %d" % (member, held, port))

			# s: A START IN PLACE, sec 1259: this node, its estate's root, keeps
			# an admin chain it grants itself, which starts it again in place.
			# The request sent at once waits for the new image -- `get node`'s
			# STARTED later than before -- where it was refused, or answered by
			# the image leaving; and a TERM sent at once stops it, where one
			# caught then was lost with the image.
			def started():
				w = ask(sock, "get node").split()
				return int(w[w.index("started") + 1])
			granted = ask(sock, "grant admin " + ask(sock, "get identity").split()[1]).split()
			if len(granted) < 2 or granted[0] != "ok":
				raise failed("s: grant admin answered %r" % granted)
			chain = os.path.join(scratch, "chain")
			with open(chain, "w") as f:
				f.write(" ".join(granted[1:]) + "\n")
			for _ in range(3):
				before = started()
				time.sleep(1.1)
				# THE SOCKET'S PATH WATCHED THROUGH IT: kept by the image
				# leaving for the one it starts, it is never gone -- where
				# the race above is timing's, this is not.
				gone = []
				watching = [True]

				def watch():
					while watching[0]:
						if not os.path.exists(sock):
							gone.append(1)
						time.sleep(0.0005)
				watcher = threading.Thread(target=watch)
				watcher.start()
				try:
					if not ask(sock, "set admin " + chain).startswith("ok"):
						raise failed("s: set admin was refused")
					try:
						now = started()
					except OSError as e:
						raise failed("s: the request right after set admin was refused: %s" % e)
				finally:
					watching[0] = False
					watcher.join()
				if gone:
					raise failed("s: the socket's path was gone as the node started again in place")
				if now <= before:
					raise failed("s: the request right after set admin was answered by the image "
					             "leaving, started %d, not after %d" % (now, before))
			if not ask(sock, "set admin " + chain).startswith("ok"):
				raise failed("s: set admin was refused")
			os.killpg(proc.pid, signal.SIGTERM)
			try:
				proc.wait(timeout=15)
			except subprocess.TimeoutExpired:
				raise failed("s: TERMed as it started again in place, it still ran 15 s on")
			print("livecheck: s: started again in place, the next request waited for the new image, "
			      "and a TERM sent at once stopped it")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		finally:
			gpsd.stop.set()
			if proc is not None and proc.poll() is None:
				os.killpg(proc.pid, signal.SIGTERM)
				try:
					proc.wait(timeout=10)
				except subprocess.TimeoutExpired:
					os.killpg(proc.pid, signal.SIGKILL)
					proc.wait(timeout=10)
			log.close()
		if time.monotonic() > deadline:
			print("livecheck: FAILED -- past the deadline")
			return 1
	print("livecheck: a node sampled gpsd, gated by accuracy, under its settings")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
