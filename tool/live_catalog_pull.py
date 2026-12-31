#!/usr/bin/env python3
"""A file catalog pulled by another host of the estate, for a backup: sec 2056.

    python3 tool/live_catalog_pull.py FUZZNETD FUZZNET

S is the host backed up, P the host backing it up, X a third host of the same estate. S scans a
tree (`fuzznet catalog-scan`, sec 2049) -- every kind of path, and bulk files besides -- and:

    a  S grants P the catalog of the tree (`catalog-grant`), and `catalog-grants` lists it; a
       second local user could not, which a run without root cannot make (not tested here)
    b  X, granted nothing, asks for it and is refused in words; P asks for a directory above
       the tree and is refused
    c  P pulls (`catalog-pull`) and is cut off part way -- its node killed -- and pulls again
       once started: the pieces it held are counted held, not fetched, and S sends the bytes
       once, give or take what was in flight when it was cut off
    d  the version P pulled restores a tree that Python's own os.lstat, os.listxattr and lsattr
       read as the first (sec 2049's witness), and a second pull fetches nothing
    e  S adds a large file and scans again; while P pulls it, P asks S a call across the same
       link every fifth of a second, and both nodes' own sockets are asked: nine in ten
       answered within ASK_S, none lost
    f  a part of the tree, `sub`, pulled alone into a store of its own, restores that
       directory and nothing beside it -- a name in it hard-linked to one outside a file of
       its own, the other names not the part's
    h  S adds SMALL files of 16 KiB and scans again; P pulls them, many in flight, and fetches a
       file of its own from S meanwhile: pieces of the pull land while the node's own fetch runs,
       neither waiting for the other's end
    i  two trees of one host, a store each: while P pulls one, the other's pull is refused in
       words and never answered with the first's end; the same pull asked again follows it; the
       other then pulls on its own
    j  a pull stopped (`catalog-pull --stop`, sec 2135) part way: a stop naming another pull is
       refused and ends nothing; the one named stands as stopped, its asker told, no version in
       the store; asked again it goes on from what came
    k  S adds NAMES empty files and scans again; P, quiet, pulls that directory: its list is read
       a step a pass of the loop with no wait between, not one a second
    l  S's store is lost and its catalog begun again at version 1 (sec 2222): P's pull fails in
       words that say so and what to do, its store as it was, and into another directory it pulls
    g  S takes the grant back, and P's next ask is refused at once

At master it fails at once: `fuzznet: no command catalog-grant`.

BOUNDED FROM INSIDE: one deadline over the whole run, each daemon gone with this script, each
command under a timeout; the scratch tree is removed whole. TMPDIR=/dev/shm keeps the stores in
memory, as `make livecheck` runs it. Exit 0 on a pass, 1 on a failure.
"""

import glob
import os
import re
import shutil
import signal
import socket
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
import live_file_catalog  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 640.0
WHO = ("s", "p", "x")
BULK = int(os.environ.get("FZN_LIVE_CATALOG_BULK", "48"))  # files of a MiB each
LARGE_MIB = int(os.environ.get("FZN_LIVE_CATALOG_LARGE", "64"))
ASK_S = float(os.environ.get("FZN_LIVE_CATALOG_ASK", "1.0"))
NAMES = int(os.environ.get("FZN_LIVE_CATALOG_NAMES", "40000"))
NAMES_WITHIN = 30  # seconds: 78 steps of the list, half of which a wait of a second each would pass
SMALL = int(os.environ.get("FZN_LIVE_CATALOG_SMALL", "400"))  # pieces of 16 KiB
OWN_MIB = int(os.environ.get("FZN_LIVE_CATALOG_OWN", "32"))


def timed(sock_path, line, within=10.0):
	"""`line` asked at `sock_path`: its answer, and the seconds it took."""
	began = time.monotonic()
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(within)
	try:
		s.connect(sock_path)
		s.sendall(line.encode() + b"\n")
		buf = b""
		while b"\n" not in buf and len(buf) < 65536:
			chunk = s.recv(4096)
			if not chunk:
				break
			buf += chunk
	except (socket.timeout, OSError):
		return "timeout", time.monotonic() - began
	finally:
		s.close()
	return buf.decode(errors="replace").strip(), time.monotonic() - began


def whole_blobs(store):
	"""The blobs whole in a store: those with their tree beside them (node/files)."""
	try:
		return sum(1 for n in os.listdir(os.path.join(store, "blobs")) if n.endswith(".tree"))
	except OSError:
		return 0


def files_sent(sock):
	"""The bytes of files a node has sent, by its meter."""
	for w in ask(sock, "get transfer").split()[1:]:
		name, up, _ = w.split(",")
		if name == "files":
			return int(up)
	return 0


def same_trees(a, b, what, apart=()):
	"""Two trees read apart by Python: every path, every attribute but those `apart`."""
	pa, pb = live_file_catalog.walk(a), live_file_catalog.walk(b)
	if pa != pb:
		raise failed("%s: the restored tree has other paths: %r" % (what, sorted(set(pa) ^ set(pb))[:8]))
	ia, ib = {}, {}
	for rel in pa:
		da, db = live_file_catalog.described(a, rel, ia), live_file_catalog.described(b, rel, ib)
		for k in apart:
			da.pop(k, None)
			db.pop(k, None)
		if da != db:
			diff = {k: (da.get(k), db.get(k)) for k in set(da) | set(db) if da.get(k) != db.get(k) and k != "bytes"}
			raise failed("%s: %r is not as it was: %r%s" % (what, rel, diff,
			                                                  " (its bytes differ)" if da.get("bytes") != db.get("bytes") else ""))


def main(argv):
	if len(argv) != 3:
		print("usage: live_catalog_pull.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	fuzznet = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(48600, 3, 200, 3)
	port = {k: str(base + i) for i, k in enumerate(WHO)}
	old_umask = os.umask(0o022)
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		started, key = {}, {}
		src = os.path.join(scratch, "src")
		s_store, p_store = os.path.join(scratch, "s-catalog"), os.path.join(scratch, "p-backup")

		def said(who, line):
			return ask(socks[who], line).strip()

		def until(what, test, within=120.0, every=0.25):
			end = time.monotonic() + within
			while True:
				try:
					if test():
						return
				except (OSError, IndexError):
					pass
				if time.monotonic() > end:
					raise failed(what)
				time.sleep(every)

		def does(who, line):
			got = said(who, line)
			if not got.startswith("ok"):
				raise failed("%s answered %r to %r" % (who, got[:200], line[:60]))
			return got

		def cli(who, *args, within=120.0):
			env = dict(os.environ)
			env["FUZZNET_NODE_SOCKET"] = socks[who]
			return subprocess.run([fuzznet] + list(args), capture_output=True, text=True, timeout=within, env=env)

		def start(who):
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])

		def joins(who):
			code = does("s", "add invite delegable").split()[1]
			until("%s's asking to join was not taken" % who, lambda: said(who, "add join " + code).startswith("ok"), 20.0)
			until("%s never joined" % who, lambda: said(who, "get identity").split()[2] == root)
			until("%s took no address" % who,
			      lambda: said(who, "set setting host net/address 127.0.0.1 " + port[who]) == "ok")
			key[who] = said(who, "get identity").split()[1]

		def reaches(one, other):
			got, _ = timed(socks[one], "rrpc status at " + key[other])
			return got.startswith("error no procedure")

		def pull(who, root, into, within=240.0):
			return cli(who, "catalog-pull", "--from", key["s"], "--root", root, "--into", into, within=within)

		try:
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "catalog-" + who
				os.mkdir(dirs[who])
				if who == "s":
					command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				start(who)
			does("s", "set setting host net/address 127.0.0.1 " + port["s"])
			root = said("s", "get identity").split()[2]
			key["s"] = said("s", "get identity").split()[1]
			joins("p")
			joins("x")
			for who in ("p", "x"):
				until("%s and S never reached each other" % who, lambda: reaches(who, "s") and reaches("s", who), 90.0, 1.0)

			# THE TREE: every kind of path, and bulk to pull.
			have = live_file_catalog.make_tree(src)
			os.mkdir(os.path.join(src, "bulk"))
			for i in range(BULK):
				with open(os.path.join(src, "bulk", "b%03d" % i), "wb") as f:
					f.write(os.urandom(1 << 20))
			scan = cli("s", "catalog-scan", "--store", s_store, src)
			if scan.returncode or "version 1 of" not in scan.stdout:
				raise failed("S's scan did not make version 1: %r %r" % (scan.stdout[-300:], scan.stderr[-300:]))

			# a  THE GRANT.
			g = cli("s", "catalog-grant", "--to", key["p"], "--root", src, "--store", s_store)
			if g.returncode:
				raise failed("a: S did not grant P: %r" % g.stderr[-300:])
			listed = cli("s", "catalog-grants")
			if listed.returncode or key["p"] not in listed.stdout or src not in listed.stdout:
				raise failed("a: catalog-grants did not list P's grant: %r" % listed.stdout[-300:])
			bad = cli("s", "catalog-grant", "--to", key["s"], "--root", src, "--store", s_store)
			if bad.returncode == 0 or "host of this estate" not in bad.stderr:
				raise failed("a: S granted its own catalog to itself: %r" % bad.stderr[-300:])
			print("livecheck: a: S granted P the catalog of its tree, and catalog-grants says so", flush=True)

			# b  REFUSED: a host granted nothing, and a path above the grant.
			xr = pull("x", src, os.path.join(scratch, "x-store"))
			if xr.returncode != 1 or "no catalog of that path is granted" not in xr.stderr:
				raise failed("b: X, granted nothing, was not refused in words: %r %r" % (xr.stdout[-200:], xr.stderr[-300:]))
			above = pull("p", os.path.dirname(src), os.path.join(scratch, "p-above"))
			if above.returncode != 1 or "no catalog of that path is granted" not in above.stderr:
				raise failed("b: P was not refused a path above its grant: %r" % above.stderr[-300:])
			print("livecheck: b: X, granted nothing, and P above its grant, refused in words", flush=True)

			# c  CUT OFF AND RESUMED.
			sent_before = files_sent(socks["s"])
			env = dict(os.environ)
			env["FUZZNET_NODE_SOCKET"] = socks["p"]
			first = subprocess.Popen([fuzznet, "catalog-pull", "--from", key["s"], "--root", src, "--into", p_store],
			                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
			try:
				until("c: P's pull never had a quarter of the bulk", lambda: whole_blobs(p_store) >= BULK // 4, 120.0, 0.02)
				started["p"].proc.send_signal(signal.SIGKILL)
				started["p"].proc.wait(timeout=20)
				held_at_cut = whole_blobs(p_store)
				out, err = first.communicate(timeout=60)
			finally:
				if first.poll() is None:
					first.kill()
					first.wait()
			if first.returncode == 0:
				raise failed("c: the pull cut off said it was done: %r" % out[-300:])
			if os.path.exists(os.path.join(p_store, "versions", "%012d" % 1)):
				raise failed("c: the version was put in the store before its pieces were all here")
			start("p")
			until("c: P and S never reached each other again", lambda: reaches("p", "s"), 90.0, 1.0)
			second = pull("p", src, p_store)
			m = re.search(r"version 1 of .*: (\d+) pieces, (\d+) held here already, (\d+) fetched, (\d+) of (\d+) bytes",
			              second.stdout)
			if second.returncode or not m:
				raise failed("c: the pull begun again did not end: %r %r" % (second.stdout[-300:], second.stderr[-300:]))
			pieces, held, fetched, got, total = (int(v) for v in m.groups())
			sent = files_sent(socks["s"]) - sent_before
			# THE VERSION'S OWN BLOB was among those whole at the cut.
			if held < held_at_cut - 1 or held + fetched != pieces:
				raise failed("c: of %d pieces %d whole at the cut, the pull again held %d and fetched %d"
				             % (pieces, held_at_cut, held, fetched))
			# THE WITNESS WITNESSED: a meter counting nothing would pass the bound below.
			if sent < got * 0.9:
				raise failed("c: S's meter counted %d bytes of files sent for %d fetched: it does not count a "
				             "catalog's" % (sent, got))
			if sent > total * 1.10 + (4 << 20):
				raise failed("c: S sent %d bytes of files for %d bytes of pieces: held pieces were fetched again"
				             % (sent, total))
			print("livecheck: c: cut off with %d of %d pieces whole; pulled again, %d held and %d fetched, "
			      "S sending %.1f MiB for %.1f MiB" % (held_at_cut, pieces, held, fetched, sent / 1048576.0,
			                                           total / 1048576.0), flush=True)

			# d  RESTORED, read by another hand; and pulled again, nothing.
			dst = os.path.join(scratch, "dst")
			r = cli("p", "catalog-restore", "--store", p_store, dst)
			if r.returncode or "every attribute set" not in r.stdout:
				raise failed("d: the pulled version did not restore every attribute: %r %r" % (r.stdout[-300:], r.stderr[-600:]))
			same_trees(src, dst, "d")
			again = pull("p", src, p_store)
			if again.returncode or "held here already" not in again.stdout:
				raise failed("d: a version held already was pulled again: %r %r" % (again.stdout[-300:], again.stderr[-300:]))
			print("livecheck: d: the version pulled restored the tree as Python reads it%s; pulled again, "
			      "nothing" % ("" if have.get("acl") else " (no ACLs on this filesystem)"), flush=True)

			# e  THE ESTATE ANSWERED WHILE A LARGE PULL RUNS.
			with open(os.path.join(src, "large"), "wb") as f:
				for _ in range(LARGE_MIB):
					f.write(os.urandom(1 << 20))
			scan = cli("s", "catalog-scan", "--store", s_store, src)
			if scan.returncode or "version 2 of" not in scan.stdout:
				raise failed("e: S's second scan did not make version 2: %r" % scan.stdout[-300:])
			times, stop = [], threading.Event()

			def asking():
				while not stop.is_set():
					for who, sock, line in (("p>s", socks["p"], "rrpc status at " + key["s"]),
					                        ("s", socks["s"], "get identity"), ("p", socks["p"], "get identity")):
						got, took = timed(sock, line)
						times.append((who, took if got != "timeout" else 99.0))
					stop.wait(0.2)

			watcher = threading.Thread(target=asking)
			began = time.monotonic()
			watcher.start()
			try:
				big = pull("p", src, p_store)
			finally:
				stop.set()
				watcher.join()
			took = time.monotonic() - began
			if big.returncode or "version 2 of" not in big.stdout:
				raise failed("e: the large pull did not end: %r %r" % (big.stdout[-300:], big.stderr[-300:]))
			n = len(times)
			within = sum(1 for _, t in times if t <= ASK_S)
			slowest = max((t for _, t in times), default=0.0)
			print("livecheck: e: %d MiB pulled in %.1f s (%.0f MiB/s); %d asks meanwhile, %d within %.1f s, "
			      "the slowest %.2f s" % (LARGE_MIB, took, LARGE_MIB / took, n, within, ASK_S, slowest), flush=True)
			if n < 9:
				raise failed("e: only %d asks while the pull ran, so this looked at too little" % n)
			if within * 10 < n * 9 or slowest >= 99.0:
				raise failed("e: of %d asks while the pull ran %d were answered within %.1f s: %s"
				             % (n, within, ASK_S, " ".join("%s:%.2f" % w for w in times)))

			# f  A PART OF THE TREE alone.
			part_store, part_dst = os.path.join(scratch, "p-part"), os.path.join(scratch, "part-dst")
			part = pull("p", os.path.join(src, "sub"), part_store)
			if part.returncode or "version 2 of" not in part.stdout:
				raise failed("f: the part was not pulled: %r %r" % (part.stdout[-300:], part.stderr[-300:]))
			r = cli("p", "catalog-restore", "--store", part_store, part_dst)
			if r.returncode or "every attribute set" not in r.stdout:
				raise failed("f: the part did not restore: %r %r" % (r.stdout[-300:], r.stderr[-600:]))
			# A HARD LINK TO A NAME OUTSIDE THE PART is a file of its own in it: the
			# other names are not the part's to restore.
			same_trees(os.path.join(src, "sub"), part_dst, "f", apart=("link",))
			print("livecheck: f: the directory sub pulled alone restored as it is, nothing beside it", flush=True)

			# h  MANY SMALL PIECES IN FLIGHT, and the node's own fetch beside the pull.
			own_path = os.path.join(scratch, "own")
			with open(own_path, "wb") as f:
				for _ in range(OWN_MIB):
					f.write(os.urandom(1 << 20))
			# A PUT OF SOME MiB seals them before it answers: longer than an ask's
			# five seconds on a loaded machine.
			put, _ = timed(socks["s"], "put file " + own_path, 120.0)
			if not put.startswith("ok "):
				raise failed("h: S's put file answered %r" % put[:200])
			own_ref = put.split()[1]
			os.mkdir(os.path.join(src, "small"))
			for i in range(SMALL):
				with open(os.path.join(src, "small", "s%04d" % i), "wb") as f:
					f.write(os.urandom(16 << 10))
			scan = cli("s", "catalog-scan", "--store", s_store, src)
			if scan.returncode or "version 3 of" not in scan.stdout:
				raise failed("h: S's third scan did not make version 3: %r" % scan.stdout[-300:])
			whole_before = whole_blobs(p_store)
			began = time.monotonic()
			small = subprocess.Popen([fuzznet, "catalog-pull", "--from", key["s"], "--root", src, "--into", p_store],
			                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
			try:
				until("h: P's pull of the small pieces never began to land",
				      lambda: whole_blobs(p_store) >= whole_before + SMALL // 10, 120.0, 0.02)
				at_own = whole_blobs(p_store) - whole_before
				own_began = time.monotonic()
				does("p", "fetch file " + own_ref)
				# WHAT P HELD OF ITS OWN FILE when the pull ended, if it ended first.
				at_pull_end = []

				def own_whole():
					got = ask(socks["p"], "get file " + own_ref[:64]).split()
					if not at_pull_end and small.poll() is not None:
						at_pull_end.append(int(got[1]) if len(got) > 1 and got[1].isdigit() else 0)
					return got[4:5] == ["whole"]

				until("h: P's own fetch of a file never ended while the pull ran", own_whole, 120.0, 0.05)
				own_took = time.monotonic() - own_began
				at_whole = whole_blobs(p_store) - whole_before
				pull_over = small.poll() is not None
				out, err = small.communicate(timeout=240)
			finally:
				if small.poll() is None:
					small.kill()
					small.wait()
			took = time.monotonic() - began
			m = re.search(r"version 3 of .*: (\d+) pieces, (\d+) held here already, (\d+) fetched", out)
			if small.returncode or not m:
				raise failed("h: the pull of the small pieces did not end: %r %r" % (out[-300:], err[-300:]))
			fetched = int(m.group(3))
			if fetched < SMALL:
				raise failed("h: %d small pieces were fetched of %d" % (fetched, SMALL))
			flights = [int(f) for f in re.findall(r"(\d+) in flight", err)]
			print("livecheck: h: %d pieces of 16 KiB pulled in %.1f s (%.1f ms a piece), %d in flight at the most "
			      "said; P's own fetch of %d MiB took %.1f s, %d piece(s) landing meanwhile%s"
			      % (fetched, took, took * 1000.0 / fetched, max(flights or [0]), OWN_MIB, own_took, at_whole - at_own,
			         ", the pull over first" if pull_over else ""), flush=True)
			# SEVERAL IN FLIGHT, as the node says where the pull stands.
			if not flights or max(flights) < 2:
				raise failed("h: the pull never said more than one piece in flight: %r" % err[-400:])
			# THE PULL AND THE NODE'S FETCH SIDE BY SIDE: neither waits for the other's end.
			if at_pull_end and at_pull_end[0] == 0:
				raise failed("h: P's own fetch had nothing when the pull ended: it waited for the pull")
			if not pull_over and at_whole - at_own < SMALL // 10:
				raise failed("h: only %d piece(s) landed in the %.1f s P's own fetch ran: the pull waited for it"
				             % (at_whole - at_own, own_took))

			# i  TWO TREES OF ONE HOST, a store each (diskcfgd-backup's case, inbox
			# 20261225T1240Z): while P pulls `small` the pull of `sub` is refused in
			# words -- never answered with the other's end -- and the same pull asked
			# again is followed; once it is done, `sub` pulls on its own.
			two_a, two_b = os.path.join(scratch, "p-two-a"), os.path.join(scratch, "p-two-b")
			small_root, sub_root = os.path.join(src, "small"), os.path.join(src, "sub")

			def pulling(root, into):
				return subprocess.Popen([fuzznet, "catalog-pull", "--from", key["s"], "--root", root, "--into", into],
				                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

			first, again = pulling(small_root, two_a), None
			try:
				until("i: the pull of small never began to land", lambda: whole_blobs(two_a) >= 20, 120.0, 0.02)
				again = pulling(small_root, two_a)
				other = pull("p", sub_root, two_b)
				a_out, a_err = first.communicate(timeout=240)
				g_out, g_err = again.communicate(timeout=240)
			finally:
				for proc in (first, again):
					if proc and proc.poll() is None:
						proc.kill()
						proc.wait()
			if other.returncode != 1 or "another pull is running" not in other.stderr or other.stdout.strip():
				raise failed("i: a pull of another root while one ran was not refused in words: %r %r"
				             % (other.stdout[-300:], other.stderr[-300:]))
			if os.path.isdir(os.path.join(two_b, "versions")) and os.listdir(os.path.join(two_b, "versions")):
				raise failed("i: the refused pull's store holds a version")
			for what, rc, out, err in (("the pull", first.returncode, a_out, a_err),
			                           ("the same pull asked again", again.returncode, g_out, g_err)):
				if rc or ("version 3 of %s pulled" % small_root) not in out:
					raise failed("i: %s of small did not end as its own: %r %r" % (what, out[-300:], err[-300:]))
			later = pull("p", sub_root, two_b)
			if later.returncode or ("version 3 of %s pulled" % sub_root) not in later.stdout \
			   or not os.listdir(os.path.join(two_b, "versions")):
				raise failed("i: sub did not pull on its own once small was done: %r %r"
				             % (later.stdout[-300:], later.stderr[-300:]))
			print("livecheck: i: while small was pulled, sub was refused in words and the same pull asked again "
			      "followed it; sub then pulled on its own", flush=True)

			# j  STOPPED AS ASKED, by the one who names it alone; what came kept.
			j_store = os.path.join(scratch, "p-stopped")

			def stops(root, into):
				return cli("p", "catalog-pull", "--stop", "--root", root, "--into", into)

			first = pulling(src, j_store)
			try:
				until("j: the pull to stop never had a quarter of the bulk", lambda: whole_blobs(j_store) >= BULK // 4,
				      120.0, 0.02)
				wrong = stops(src, two_a)
				right = stops(src, j_store)
				at_stop = whole_blobs(j_store)
				out, err = first.communicate(timeout=60)
			finally:
				if first.poll() is None:
					first.kill()
					first.wait()
			if wrong.returncode != 1 or "another pull is running" not in wrong.stderr:
				raise failed("j: a stop naming another pull was not refused: %r %r" % (wrong.stdout[-300:], wrong.stderr[-300:]))
			if right.returncode or "is stopped" not in right.stdout:
				raise failed("j: the pull was not stopped: %r %r" % (right.stdout[-300:], right.stderr[-300:]))
			if first.returncode != 1 or "stopped as asked" not in err:
				raise failed("j: the pull's asker was not told it was stopped: %r %r" % (out[-300:], err[-300:]))
			if os.path.isdir(os.path.join(j_store, "versions")) and os.listdir(os.path.join(j_store, "versions")):
				raise failed("j: a pull stopped left a version in the store")
			late = stops(src, j_store)
			if late.returncode != 1 or "no pull is running" not in late.stderr:
				raise failed("j: a stop with nothing running was not refused: %r" % late.stderr[-300:])
			rest = pull("p", src, j_store)
			m = re.search(r"version 3 of .*: (\d+) pieces, (\d+) held here already, (\d+) fetched", rest.stdout)
			if rest.returncode or not m or int(m.group(2)) < at_stop - 1 or int(m.group(2)) + int(m.group(3)) != int(m.group(1)):
				raise failed("j: the pull asked again did not go on from the %d pieces here at the stop: %r %r"
				             % (at_stop, rest.stdout[-300:], rest.stderr[-300:]))
			print("livecheck: j: stopped as asked with %d of %s pieces here, another's stop refused; asked again, %s "
			      "held and %s fetched" % (at_stop, m.group(1), m.group(2), m.group(3)), flush=True)

			# k  A LIST OF MANY NAMES AND NO BYTES, read on a quiet node.
			names = os.path.join(src, "names")
			os.mkdir(names)
			for i in range(NAMES):
				with open(os.path.join(names, "n%05d" % i), "wb"):
					pass
			scan = cli("s", "catalog-scan", "--store", s_store, src)
			if scan.returncode or "version 4 of" not in scan.stdout:
				raise failed("k: S's scan of the names did not make version 4: %r %r" % (scan.stdout[-300:], scan.stderr[-300:]))
			# ITS ASKER GONE once the pull runs: each look at how far it is wakes P,
			# and four a second hid three quarters of the waiting.
			p_names = os.path.join(scratch, "p-names")
			asker = subprocess.Popen([fuzznet, "catalog-pull", "--from", key["s"], "--root", names, "--into", p_names],
			                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
			try:
				if not asker.stderr.readline():
					raise failed("k: the pull of the names never said it began")
			finally:
				asker.kill()
				asker.wait()
				asker.stderr.close()
			began = time.monotonic()
			until("k: %d names were not pulled within %d s: their list waits between its steps" % (NAMES, NAMES_WITHIN),
			      lambda: glob.glob(os.path.join(p_names, "versions", "*4")), float(NAMES_WITHIN), 0.1)
			took = time.monotonic() - began
			print("livecheck: k: %d names with no bytes pulled in %.1f s" % (NAMES, took), flush=True)

			# l  S's STORE LOST, sec 2222, and its catalog begun again at 1: P holds
			# another version 1, and in the part's store only a newer one.
			shutil.rmtree(s_store)
			scan = cli("s", "catalog-scan", "--store", s_store, src)
			if scan.returncode or "version 1 of" not in scan.stdout:
				raise failed("l: S's scan into a new store did not make version 1: %r %r"
				             % (scan.stdout[-300:], scan.stderr[-300:]))
			kept = sorted(os.listdir(os.path.join(p_store, "versions")))
			for root, into, words in ((src, p_store, "version 1 is not the version 1 held here"),
			                          (sub_root, two_b, "newest version is 1, and here is 3")):
				gone = pull("p", root, into)
				if gone.returncode != 1 or words not in gone.stderr or "pull into another directory" not in gone.stderr \
				   or "goes on from it" in gone.stderr:
					raise failed("l: a catalog begun again was not told from the one held in %s: %r %r"
					             % (into, gone.stdout[-300:], gone.stderr[-600:]))
			if sorted(os.listdir(os.path.join(p_store, "versions"))) != kept:
				raise failed("l: the store pulled into before lost or gained a version")
			anew = pull("p", sub_root, os.path.join(scratch, "p-anew"))
			if anew.returncode or ("version 1 of %s pulled" % sub_root) not in anew.stdout:
				raise failed("l: the new catalog did not pull into another directory: %r %r"
				             % (anew.stdout[-300:], anew.stderr[-300:]))
			print("livecheck: l: S's catalog begun again, said so to P by its version's head and by its number; "
			      "pulled anew into another directory", flush=True)

			# g  TAKEN BACK, at once.
			rv = cli("s", "catalog-grant", "--to", key["p"], "--root", src, "--store", s_store, "--revoke")
			if rv.returncode:
				raise failed("g: S did not take the grant back: %r" % rv.stderr[-300:])
			after = pull("p", src, os.path.join(scratch, "p-after"))
			if after.returncode != 1 or "no catalog of that path is granted" not in after.stderr:
				raise failed("g: P was served after its grant was taken back: %r" % after.stderr[-300:])
			print("livecheck: g: the grant taken back, P's next ask refused", flush=True)
			print("livecheck: a file catalog granted, pulled, resumed, restored and refused: passed")
			return 0
		finally:
			os.umask(old_umask)
			for d in started.values():
				d.stop()
			for here, dirs_, files in os.walk(scratch):
				for n in dirs_:
					os.chmod(os.path.join(here, n), 0o700)
			subprocess.run(["chattr", "-R", "-i", "-a", scratch], capture_output=True, timeout=60)


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
