#!/usr/bin/env python3
"""Who may log in, on a running fuzznetd: sec 1737.

One store, a root's, stopped once and started again.

    a  a login kept for `login:alice`, a user with nothing in fuzznet, with
       a password and attributes: admitted with them, refused for a wrong
       password and for another audience, each decision in the log and the
       password nowhere in it nor in the settings; a misspelt `auth/seal`,
       `auth/offline` or `auth/decide` refused as it is written; her
       phone's certificate, by its SHA-256, admitting her until taken away
    a1 a login changed four times, removed and given again, back to back,
       and 150 added and removed: each is so when `ok` says it (sec 1747)
    a3 a wrong password takes as long for a real name, one with no
       password and a made-up one; and 8 s of made-up logins without a pause
       are mostly told `busy`, other verbs answered between (sec 1750)
    a2 the same by `fuzznet login-*`, where its path is given (sec 1745)
    b  this host's own key, the root's, holds every capability, so it is
       admitted to `network` by the chain as `fuzznet:ROOT`; a kept row for
       that principal adds its attributes
    c  started again, the logins are still kept; removed, alice is refused
    d  two hosts, A the root and B joined: B is told to decide nothing
       itself (`auth/decide` naming A), and erin, a login A keeps, is
       admitted at B by A's verdict through the relay. A told to relay to B
       hears nothing from B until A grants B `auth network`; then B answers
       for A. With B stopped, A decides from its own copy, B having answered
       within the offline bound, and only the first such login waits for it
    d1 B made an admin: the login it sets is removed at A, the root, and
       goes everywhere, and B is told whose word stands
    e  B started again and named, by A, the estate's deciding group, which
       A's `auth/decide` now names instead of B's key;
       `auth/seal` names it, and erin's new password is sealed to B: A
       holds only a box and no verifier, B admits erin for A with the new
       password, and A asked to decide itself cannot

    f  a third host, C, joined and then switched off, so A's rounds wait on
       it: for 50 s every login asked at A is still B's to decide, and none
       is refused for want of asking; a call of B's procedure is answered
       too, where it was told to ask again (sec 1746)

Against a daemon that does not serve the verbs, a fails; against one that
keeps the password itself, a fails; against one with no `auth` procedure,
d fails.

BOUNDED: one deadline; the daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask as ask_once, failed  # noqa: E402
from live_lean import joined  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 1040.0

PASSWORD = "correct%20horse"


def ask(sock, line):
	"""ASKED AGAIN WHERE THE NODE IS BUSY, sec 1750, as a consumer does."""
	for _ in range(40):
		got = ask_once(sock, line)
		if not got.startswith("ok busy "):
			return got
		time.sleep(min(int(got.split()[2]), 3) * 0.5)
	raise failed("%r was told busy forty times" % line[:60])


def flooded(sock):
	"""Phase a3, sec 1750: no name told by the clock, and a flood bounded."""
	expect(sock, "a3", "set login network login:real", "ok")
	expect(sock, "a3", "set login-password login:real pw", "ok")
	expect(sock, "a3", "set login network login:bare", "ok")
	took = {"real": [], "bare": [], "made-up": []}
	# IN TURN, so a busy machine is busy for all three alike.
	for _ in range(7):
		for who, times in took.items():
			time.sleep(0.35)
			t = time.monotonic()
			got = ask(sock, "ask login network password login:%s no" % who)
			if not got.startswith("ok refuse"):
				raise failed("a3: %s's wrong password was answered %r" % (who, got))
			times.append(time.monotonic() - t)
	took = {who: sorted(times)[3] for who, times in took.items()}
	if min(took.values()) < 0.6 * max(took.values()):
		raise failed("a3: the clock tells a real name from a made-up one: %r" % took)
	asked, busy, other, end = 0, 0, 0.0, time.monotonic() + 8.0
	while time.monotonic() < end:
		asked += 1
		busy += ask_once(sock, "ask login network password login:x%d no" % asked).startswith("ok busy ")
		t = time.monotonic()
		ask_once(sock, "get prekey")
		other = max(other, time.monotonic() - t)
	checked = asked - busy
	if not busy or checked * took["real"] > 0.65 * 8.0 + 1.0:
		raise failed("a3: %d of %d made-up logins in 8 s were checked, at %.3f s each"
		             % (checked, asked, took["real"]))
	got = ask(sock, "ask login network password login:real pw")
	if not got.startswith("ok admit"):
		raise failed("a3: after the flood, a right password was answered %r" % got)
	for who in ("real", "bare"):
		expect(sock, "a3", "remove login network login:" + who, "ok")
	print("livecheck: a3: a wrong password took %s ms, and of %d logins in 8 s %d were checked, "
	      "another verb answered within %.0f ms"
	      % (", ".join("%.0f (%s)" % (1000 * v, k) for k, v in took.items()), asked, checked, 1000 * other))


def all_settings(sock):
	"""Every page of `list setting`."""
	said, frm = "", 0
	while True:
		got = ask(sock, "list setting %d" % frm)
		w = got.split()
		if w[:1] != ["ok"]:
			raise failed("list setting %d answered %r" % (frm, got[:200]))
		said += got + "\n"
		frm += int(w[2])
		if w[3] == "0" or w[2] == "0":
			return said


def said_is_so(sock):
	"""Phase a1, sec 1747: ok is said once it is so, however fast it is asked."""
	for v in range(1, 5):
		expect(sock, "a1", "set login network login:kim vlan=%d" % v, "ok")
	expect(sock, "a1", "set login-password login:kim pw", "ok")
	got = ask(sock, "ask login network password login:kim pw")
	if not got.startswith("ok admit") or not got.endswith(" vlan=4"):
		raise failed("a1: changed four times and asked at once, kim was answered %r" % got)
	expect(sock, "a1", "remove login network login:kim", "ok")
	got = ask(sock, "ask login network password login:kim pw")
	if not got.startswith("ok refuse no%20login"):
		raise failed("a1: removed, and still answered %r" % got)
	expect(sock, "a1", "set login network login:kim", "ok")
	got = ask(sock, "ask login network password login:kim pw")
	if not got.startswith("ok refuse no%20password"):
		raise failed("a1: the next kim had the last one's password: %r" % got)
	expect(sock, "a1", "remove login network login:kim", "ok")
	# PAST THE GATE'S BURST, 64 writes in a second.
	many = ["login:p%03d" % i for i in range(150)]
	for who in many:
		expect(sock, "a1", "set login burst " + who, "ok")
	listed, after = [], ""
	while True:
		w = ask(sock, "list login burst" + after).split()
		listed += [x.split(",")[0] for x in w[4:]]
		if w[3] == "0":
			break
		after = " after " + listed[-1]
	if listed != many:
		raise failed("a1: 150 logins added, %d listed" % len(listed))
	for who in many:
		expect(sock, "a1", "remove login burst " + who, "ok")
	if ask(sock, "list login burst") != "ok 0 0 0":
		raise failed("a1: 150 logins removed, and some listed")
	print("livecheck: a1: a login changed, removed and given again at once, and 150 at once, each "
	      "so as it was said")


def two_ranks(scratch, socks, b_host):
	"""Phase d1, sec 1747: a root's removal of what an admin's device set."""
	granted = ask(socks["a"], "grant admin " + b_host).split()
	path = os.path.join(scratch, "admin-chain")
	with open(path, "w") as f:
		f.write(" ".join(granted[1:]) + "\n")
	if granted[:1] != ["ok"] or not ask(socks["b"], "set admin " + path).startswith("ok"):
		raise failed("d1: B was made no admin: %r" % granted[:1])
	joined(socks["b"])
	until("d1: B never held admin", lambda: " admin,1," in ask(socks["b"], "list capability"), 30.0)
	until("d1: B, an admin, could set no login",
	      lambda: ask(socks["b"], "set login network login:lee") == "ok", 60.0)
	until("d1: B's login never reached A", lambda: "login:lee" in ask(socks["a"], "list login network"), 200.0)
	expect(socks["a"], "d1", "remove login network login:lee", "ok")
	if "login:lee" in ask(socks["a"], "list login network"):
		raise failed("d1: removed at the root, an admin's login still stood")
	until("d1: the root's removal never reached B",
	      lambda: "login:lee" not in ask(socks["b"], "list login network"), 200.0)
	got = ask(socks["b"], "set login network login:lee")
	if not got.startswith("error a device of a higher rank"):
		raise failed("d1: an admin setting over the root's removal was told %r" % got)
	expect(socks["a"], "d1", "set login network login:lee", "ok")
	print("livecheck: d1: an admin's login removed at the root went everywhere, and the admin was "
	      "told whose word stands")


def command_line(fuzznet, sock):
	"""Phase a2, sec 1745: logins by the command line, a password by a pipe."""
	def run(args, said=None):
		return subprocess.run([fuzznet] + args + ["--node-socket", sock], input=said,
		                      capture_output=True, text=True, timeout=20)

	printed = "5a" * 32
	for args, said, code, want in (
	        (["login-add", "--name", "hank", "--carries", "vlan=9"], None, 0,
	         "login:hank may log in to network\n"),
	        (["login-password", "--name", "hank"], "pass word\n", 0, "login:hank has a new password\n"),
	        (["login-try", "--name", "hank"], "pass word\n", 0, "login:hank would be let in\n"),
	        (["login-try", "--name", "hank"], "other\n", 2, "login:hank would be refused: wrong password\n"),
	        (["login-try", "--name", "hank", "--for", "printers"], "pass word\n", 2,
	         "login:hank would be refused: no login for that principal\n"),
	        (["login-password", "--name", "hank"], "", 1, ""),
	        (["login-password", "--name", "hank"], "x" * 200 + "\n", 1, "")):
		r = run(args, said)
		if r.returncode != code or r.stdout != want:
			raise failed("a2: %s said %d %r %r" % (args, r.returncode, r.stdout, r.stderr))
	expect(sock, "a2", "set login-certificate login:hank %s hank's phone" % printed, "ok")
	r = run(["login-list"])
	if "login:hank" not in r.stdout or "vlan=9" not in r.stdout \
	   or "  %s  hank's phone\n" % printed not in r.stdout:
		raise failed("a2: login-list said %r" % r.stdout)
	r = run(["login-device-remove", "--id", printed])
	if r.returncode or printed in run(["login-list"]).stdout:
		raise failed("a2: the device was not taken away: %r" % (r,))
	r = run(["login-remove", "--name", "hank"])
	if r.returncode or "hank" in run(["login-list"]).stdout:
		raise failed("a2: hank was not removed: %r" % (r,))
	print("livecheck: a2: the same by the command line, the password by a pipe, never an argument")


def certificate_print(scratch):
	"""A certificate's SHA-256 as openssl gives it, or a made-up one without."""
	try:
		subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
		                "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=alice", "-days", "1",
		                "-keyout", os.path.join(scratch, "k.pem"), "-out",
		                os.path.join(scratch, "c.pem")],
		               check=True, capture_output=True, timeout=20)
		said = subprocess.run(["openssl", "x509", "-in", os.path.join(scratch, "c.pem"), "-noout",
		                       "-fingerprint", "-sha256"],
		                      check=True, capture_output=True, text=True, timeout=20).stdout
		return said.strip().split("=")[1].replace(":", "")
	except (OSError, subprocess.SubprocessError, IndexError):
		return "5e" * 32


def until(what, test, within):
	end = time.monotonic() + within
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() > end:
			raise failed(what)
		time.sleep(1.0)


def gone_host(run, scratch, dirs, socks, started, port, b_host):
	"""Phase f, sec 1740: logins at A while its rounds wait on a host gone."""
	started["c"] = daemon(run, "hc", dirs["c"], socks["c"], extra=["--udp-port=%d" % (port + 2)])
	got = ask(socks["c"], "get prekey").split()
	card = ask(socks["a"], "add peer %s delegable" % got[1]).split()
	path = os.path.join(scratch, "card-c")
	with open(path, "w") as f:
		f.write(card[1] + "\n")
	if not ask(socks["c"], "add join %s 127.0.0.1 %d" % (path, port)).startswith("ok"):
		raise failed("f: C did not join")
	joined(socks["c"])
	c_host = ask(socks["c"], "get identity").split()[1]
	until("f: A never reached C", lambda: ask(socks["a"], "rrpc jobs at " + c_host).startswith("ok"),
	      200.0)
	started["c"].stop()
	del started["c"]
	asked, longest, end = 0, 0.0, time.monotonic() + 50.0
	while time.monotonic() < end:
		asked += 1
		if asked % 8 == 0:
			ask(socks["a"], "add group r%d" % asked)  # a round soon (sec 1004)
		t = time.monotonic()
		w = ask(socks["a"], "ask login network password login:erin n3w%20pw").split()
		longest = max(longest, time.monotonic() - t)
		if w[:2] != ["ok", "admit"] or w[4] != b_host:
			raise failed("f: login %d, as a round waited on C, was not B's to decide: %r" % (asked, w))
		got = ask(socks["a"], "rrpc jobs at " + b_host)
		if not got.startswith("ok"):
			raise failed("f: a call of B's procedure, as a round waited on C, said %r" % got)
		time.sleep(0.05)
	if longest < 1.0:
		print("livecheck: f: no round waited on C while a login was asked: nothing measured",
		      file=sys.stderr)
	print("livecheck: f: %d logins as A's rounds met a host gone, each B's to decide, the longest "
	      "%.1f s" % (asked, longest))


def two_hosts(run, scratch, sock_dir):
	port = free_slot(41500, 3, 200, 3)
	dirs = {k: os.path.join(scratch, "h" + k) for k in "abc"}
	socks = {k: os.path.join(sock_dir, "h" + k) for k in "abc"}
	started = {}
	try:
		for v in dirs.values():
			os.mkdir(v)
		command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
		started["a"] = daemon(run, "ha", dirs["a"], socks["a"], extra=["--udp-port=%d" % port])
		started["b"] = daemon(run, "hb", dirs["b"], socks["b"], extra=["--udp-port=%d" % (port + 1)])
		got = ask(socks["b"], "get prekey").split()
		card = ask(socks["a"], "add peer %s delegable" % got[1]).split()
		if len(card) != 2 or card[0] != "ok":
			raise failed("d: A's add peer answered %r" % (card,))
		path = os.path.join(scratch, "card-b")
		with open(path, "w") as f:
			f.write(card[1] + "\n")
		got = ask(socks["b"], "add join %s 127.0.0.1 %d" % (path, port)).split()
		if got[:1] != ["ok"]:
			raise failed("d: B's add join answered %r" % (got,))
		joined(socks["b"])
		a_host = ask(socks["a"], "get identity").split()[1]
		b_host = ask(socks["b"], "get identity").split()[1]
		expect(socks["a"], "ha", "set login network login:erin vlan=7", "ok")
		expect(socks["a"], "ha", "set login-password login:erin " + PASSWORD, "ok")
		until("d: B never held erin's login",
		      lambda: "login:erin" in ask(socks["b"], "list login network"), 200.0)
		expect(socks["b"], "hb", "set setting host auth/decide " + a_host, "ok")

		def b_asks():
			w = ask(socks["b"], "ask login network password login:erin " + PASSWORD).split()
			return w if w[:2] == ["ok", "admit"] else None
		got = until("d: B's relay to A never admitted erin", b_asks, 60.0)
		if got[2:6] != ["login:erin", "kept", a_host, "vlan=7"]:
			raise failed("d: erin was not admitted at B by A's verdict: %r" % (got,))
		for who in "ab":
			if "admitted login:erin to network, by kept, decided by " + a_host[:16] \
			   not in started[who].log():
				raise failed("d: %s's log does not say A decided erin" % who.upper())
		expect(socks["a"], "ha", "set setting host auth/decide " + b_host, "ok")
		# A ASKS ONLY A HOST IT REACHES: a member is one once the rounds
		# have found it.
		until("d: A never reached B", lambda: ask(socks["a"], "rrpc jobs at " + b_host).startswith("ok"),
		      200.0)
		got = ask(socks["a"], "ask login network password login:erin " + PASSWORD).split()
		if got[:2] != ["ok", "refuse"] or got[3] != b_host \
		   or "may%20not%20answer" not in got[2]:
			raise failed("d: B was heard before it may answer: %r" % (got,))
		granted = ask(socks["a"], "grant auth network " + b_host)
		if not granted.startswith("ok h"):
			raise failed("d: A's grant auth answered %r" % granted)
		# THE GRANT IS LOGGED, and indexed as the journal is applied.
		got = until("d: B, granted, never answered for A",
		            lambda: (lambda w: w if w[:2] == ["ok", "admit"] else None)(
		                ask(socks["a"], "ask login network password login:erin " + PASSWORD).split()),
		            130.0)
		if got[2] != "login:erin" or got[4] != b_host:
			raise failed("d: B, granted, did not answer for A: %r" % (got,))
		two_ranks(scratch, socks, b_host)
		started["b"].stop()
		del started["b"]

		def a_alone():
			# THE FIRST WAITS out B's 3 s, and a round's beside it on a
			# loaded machine: past ask's own 5 s.
			try:
				w = ask(socks["a"], "ask login network password login:erin " + PASSWORD).split()
			except TimeoutError:
				return None
			return w if w[:2] == ["ok", "admit"] and w[4] == a_host else None
		until("d: A did not decide itself once B stopped", a_alone, 60.0)
		t = time.monotonic()
		if not a_alone() or time.monotonic() - t > 2.5:
			raise failed("d: a second login waited on B again, %.1f s" % (time.monotonic() - t))
		print("livecheck: d: a relay admitted by its decider's verdict, a host heard only once "
		      "granted `auth`, and its own copy deciding while the decider is away")

		started["b"] = daemon(run, "hb", dirs["b"], socks["b"], extra=["--udp-port=%d" % (port + 1)])
		until("e: A never reached B again", lambda: ask(socks["a"], "rrpc jobs at " + b_host).startswith("ok"),
		      200.0)
		expect(socks["a"], "ha", "set setting host=%s group/member deciders" % b_host, "ok")
		expect(socks["a"], "ha", "set setting host auth/decide group=deciders", "ok")
		expect(socks["a"], "ha", "set setting estate auth/seal deciders", "ok")
		until("e: erin's password was never sealed to B",
		      lambda: ask(socks["a"], "set login-password login:erin n3w%20pw") == "ok", 120.0)
		settings = all_settings(socks["a"])
		if "a2$" in settings or "argon2id$" in settings or "box:" not in settings:
			raise failed("e: A holds a verifier, or no box: %r" % settings[:400])

		def b_admits():
			w = ask(socks["a"], "ask login network password login:erin n3w%20pw").split()
			return w if w[:2] == ["ok", "admit"] and w[4] == b_host else None
		until("e: B never admitted erin by the password sealed to it", b_admits, 200.0)
		# B IS AN ADMIN, d1, and the root's box stands over what it seals.
		got = ask(socks["b"], "set login-password login:erin other")
		if not got.startswith("error a device of a higher rank"):
			raise failed("e: an admin sealing over the root's password was told %r" % got)
		gone_host(run, scratch, dirs, socks, started, port, b_host)
		expect(socks["a"], "ha", "set setting host auth/decide local", "ok")
		got = ask(socks["a"], "ask login network password login:erin n3w%20pw").split()
		if got[:3] != ["ok", "refuse", "no%20password%20is%20set%20for%20that%20principal"]:
			raise failed("e: A decided by a password it holds only boxed: %r" % (got,))
		print("livecheck: e: a password sealed to the deciding group: A holds a box, B admits "
		      "by it, and A cannot")
	finally:
		for v in started.values():
			v.stop()


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_auth.py PATH_TO_FUZZNETD [PATH_TO_FUZZNET]", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	d = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "s")
		sock = os.path.join(sock_dir, "s")
		try:
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			d = daemon(run, "s", store, sock)
			ident = ask(sock, "get identity").split()
			if len(ident) != 3 or ident[0] != "ok":
				raise failed("fixture: get identity said %r" % (ident,))
			host, root = ident[1], ident[2]

			expect(sock, "s", "set login network login:alice zone=guest", "ok")
			expect(sock, "s", "set login-password login:alice " + PASSWORD, "ok")
			got = ask(sock, "ask login network password login:alice " + PASSWORD).split()
			if got[:4] != ["ok", "admit", "login:alice", "kept"] or got[4] != host \
			   or got[5] != "zone=guest":
				raise failed("a: alice was not admitted, by this host, with her zone: %r" % (got,))
			got = ask(sock, "ask login network password login:alice wrong").split()
			if got[:3] != ["ok", "refuse", "wrong%20password"]:
				raise failed("a: a wrong password was not refused as one: %r" % (got,))
			got = ask(sock, "ask login printers password login:alice " + PASSWORD).split()
			if got[:2] != ["ok", "refuse"]:
				raise failed("a: alice was admitted to an audience she has no login for: %r"
				             % (got,))
			log = d.log()
			if "admitted login:alice to network, by kept" not in log \
			   or "refused login:alice to network: wrong password" not in log:
				raise failed("a: the decisions were not in the log")
			settings = all_settings(sock)
			if "horse" in log or "horse" in settings:
				raise failed("a: the password was written down")
			if "a2$" not in settings:
				raise failed("a: no verifier is kept among the settings")
			printed = certificate_print(scratch)
			expect(sock, "s", "set login-certificate login:alice %s alice's phone" % printed, "ok")
			got = ask(sock, "ask login network certificate " + printed).split()
			if got[:4] != ["ok", "admit", "login:alice", "kept"] or got[5] != "zone=guest":
				raise failed("a: alice's certificate did not admit her: %r" % (got,))
			expect(sock, "s", "remove login-certificate " + printed, "ok")
			got = ask(sock, "ask login network certificate " + printed).split()
			if got[:2] != ["ok", "refuse"]:
				raise failed("a: a certificate taken away still admitted: %r" % (got,))
			for bad in ("estate auth/seal two words", "estate auth/offline 1week",
			            "host auth/decide nonsense", "host auth/decide %s %s" % (host, host)):
				got = ask(sock, "set setting " + bad)
				if not got.startswith("malformed"):
					raise failed("a: `set setting %s` was answered %r" % (bad, got))
			print("livecheck: a: a kept login admitted with its attributes, refused for a "
			      "wrong password and another audience, each in the log, no password kept")

			said_is_so(sock)
			flooded(sock)
			if len(argv) == 3:
				command_line(os.path.abspath(argv[2]), sock)

			got = ask(sock, "ask login network key " + host).split()
			if got[:4] != ["ok", "admit", "fuzznet:" + root, "chain"] or got[5] != "-":
				raise failed("b: the root's own key was not admitted by the chain: %r" % (got,))
			expect(sock, "s", "set login network fuzznet:%s zone=office" % root, "ok")
			got = ask(sock, "ask login network key " + host).split()
			if got[:4] != ["ok", "admit", "fuzznet:" + root, "chain"] or got[5] != "zone=office":
				raise failed("b: a kept row did not add its attributes to the chain's: %r" % (got,))
			print("livecheck: b: this host's key admitted by the capability graph as its root, "
			      "with a kept row's attributes")

			d.stop()
			d = daemon(run, "s", store, sock)
			got = ask(sock, "list login network").split()
			if got[:4] != ["ok", "0", "2", "0"] or "login:alice,zone=guest" not in got:
				raise failed("c: the logins were not kept over a restart: %r" % (got,))
			got = ask(sock, "ask login network password login:alice " + PASSWORD).split()
			if got[:2] != ["ok", "admit"]:
				raise failed("c: alice was refused after a restart: %r" % (got,))
			expect(sock, "s", "remove login network login:alice", "ok")
			got = ask(sock, "ask login network password login:alice " + PASSWORD).split()
			if got[:3] != ["ok", "refuse", "no%20login%20for%20that%20principal"]:
				raise failed("c: a removed login still admitted: %r" % (got,))
			print("livecheck: c: logins kept over a restart, and a removed one refused")
			d.stop()
			d = None
			two_hosts(run, scratch, sock_dir)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			if d:
				d.stop()
	print("livecheck: who may log in, kept, decided and accounted for")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
