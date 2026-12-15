#!/usr/bin/env python3
"""What another local user of a machine reaches, live: `make livecheck`, sec 1846.

Every other test runs as one user, so nothing showed that a second is refused.
This one runs its daemons as root of a USER NAMESPACE and asks as uid 7 of it,
which the kernel tells the daemon as it tells any other uid. Needs `unshare`,
`setpriv` and a range in /etc/subuid, and says SKIPPED without them; nothing
outside the namespace is touched, and no real root is used.

    a  a user granted nothing is refused: the settings, the visits, a note's list
    b  granted `note` alone, they read it, and neither name a path for the daemon
       to open nor put a file, nor reach a subject beside it
    c  the node's user logged in at another machine: the other user, granted
       `visit` and calls there, sees no login and reaches nothing by it; they do
       not go in by the node's key; logged in themselves they have their own,
       and the node's user neither sees nor uses that
    d  where somebody was let in before is theirs alone too
    e  granted `login`, they change a login's password, and no login that opens the
       machine's door

BOUNDED FROM INSIDE: one deadline, each daemon in its own process group, each ask
its own short child. Exit 0 on a pass or a skip, 1 on a failure.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 200.0

OTHER = 7
OWN = "a-long-horse-battery"
THEIRS = "quite-another-battery"
ASK = """import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(15)
s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\\n")
got = b""
while not got.endswith(b"\\n"):
	more = s.recv(65536)
	if not more:
		break
	got += more
sys.stdout.write(got.decode())
"""


def in_namespace(argv):
	"""This script again as root of a namespace with more than one uid, or why not."""
	for tool in ("unshare", "setpriv", "newuidmap"):
		if not shutil.which(tool):
			return "no " + tool
	enter = ["unshare", "-U", "--map-root-user", "--map-auto"]
	try:
		r = subprocess.run(enter + ["setpriv", "--reuid", str(OTHER), "--regid", str(OTHER), "--clear-groups", "true"],
		                   capture_output=True, text=True, timeout=10)
	except subprocess.TimeoutExpired:
		return "unshare does not answer"
	if r.returncode != 0:
		return "no second uid to be had: " + r.stderr.strip()[:200]
	os.environ["FZN_OTHER_USER_INSIDE"] = "1"
	os.execvp(enter[0], enter + [sys.executable] + argv)
	return None


def main(argv):
	if len(argv) != 2:
		print("usage: live_other_user.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	if not os.environ.pop("FZN_OTHER_USER_INSIDE", None):
		print("livecheck: SKIPPED another local user -- %s" % in_namespace(argv))
		return 0

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(47900, 2, 200, 2)
	port = {"h": str(base), "v": str(base + 1)}
	import pwd
	lp = pwd.getpwuid(OTHER).pw_name
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		os.chmod(sock_dir, 0o755)
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		started = {}

		def up(who):
			os.environ["FZN_MACHINE_ID"] = "other-user-" + who
			started[who] = daemon(run, who, dirs[who], socks[who], extra=["--udp-port=" + port[who]])
			end = time.monotonic() + 30.0
			while True:
				try:
					if ask(socks[who], "status").startswith("ok "):
						return
				except OSError:
					pass
				if time.monotonic() > end:
					raise failed("%s never answered" % who)
				time.sleep(0.1)

		def own(who, line, want="ok"):
			got = ask(socks[who], line).strip()
			if not got.startswith(want):
				raise failed("%s answered its own user %r to %r, not %r" % (who, got[:200], line[:70], want))
			return got

		def other(who, line):
			r = subprocess.run(["setpriv", "--reuid", str(OTHER), "--regid", str(OTHER), "--clear-groups",
			                    sys.executable, "-c", ASK, socks[who], line],
			                   capture_output=True, text=True, timeout=20)
			if r.returncode != 0:
				raise failed("uid %d could not ask: %s" % (OTHER, r.stderr.strip()[-300:]))
			return r.stdout.strip()

		def wants(what, who, line, want):
			got = other(who, line)
			if not got.startswith(want):
				raise failed("%s: another user's %r was answered %r, not %r" % (what, line[:70], got[:200], want))
			return got

		def login(asks, line):
			"""Let in, tried again where the door is busy."""
			end = time.monotonic() + 40.0
			while True:
				got = asks(line)
				if not got.startswith("ok "):
					raise failed("a login was not begun: %r" % got)
				row = ""
				while not row or ",asking," in row:
					time.sleep(0.1)
					if time.monotonic() > end:
						raise failed("nobody was let in: %r" % row)
					row = asks("list visit")
				if ",in," in row:
					return
				time.sleep(1.0)

		try:
			for who in "hv":
				os.mkdir(dirs[who])
				up(who)
			key = own("h", "get identity").split()[1]

			for line in ("get setting host net/address", "set setting host net/address 127.0.0.1 1", "list note " + "0" * 64, "list visit",
			             "list visited", "get identity", "list login", "add visit x y z"):
				wants("a", "v", line, "denied")
			print("livecheck: a: a local user granted nothing is refused")

			own("v", "set setting host local/permit/note user:%s=rw" % lp)
			wants("b", "v", "list note " + "0" * 64, "ok")
			secret = os.path.join(scratch, "secret")
			with open(secret, "w") as f:
				f.write("the node's user's alone\n")
			wants("b: a path", "v", "get note %s file %s" % ("0" * 64, secret), "denied a path")
			wants("b: a put", "v", "put note " + secret, "denied a path")
			for line in ("get setting host net/address", "list visit", "list login", "list visited"):
				wants("b: beside it", "v", line, "denied")
			own("v", "set setting host local/permit/setting user:%s=rw" % lp, "")
			wants("b: settings granted", "v", "set setting host net/address 127.0.0.1 1", "denied")
			print("livecheck: b: granted one subject they reach that one, and name no path")

			own("h", "set setting host net/address 127.0.0.1 " + port["h"])
			own("h", "set setting host visit/audience config")
			own("h", "set setting host visit/admin login:al")
			own("h", "set setting host visit/permit/version login:bo=r")
			for who, password in (("al", OWN), ("bo", THEIRS)):
				own("h", "set login config login:" + who)
				own("h", "set login-password login:%s %s" % (who, password))
			code = own("h", "get visit-code").split()[1]
			for subject in ("visit", "visited"):
				own("v", "set setting host local/permit/%s user:%s=rw" % (subject, lp))
			own("v", "set setting host local/permit-at/line user:%s=x" % lp)
			login(lambda line: own("v", line), "add visit %s login:al %s" % (code, OWN))
			own("v", "rrpc line at %s get setting host visit/audience" % key, "ok ok")
			if wants("c", "v", "list visit", "ok") != "ok 0 0 0":
				raise failed("c: another user sees the node's user's login: %r" % other("v", "list visit"))
			got = other("v", "rrpc line at %s get setting host visit/audience" % key)
			if got.startswith("ok ok"):
				raise failed("c: another user went by the node's user's login: %r" % got)
			wants("c: leaving for them", "v", "remove visit " + key, "error no such visit")
			wants("c: by the node's key", "v", "add visit %s key" % code, "denied")
			login(lambda line: other("v", line), "add visit %s login:bo %s" % (code, THEIRS))
			wants("c: their own", "v", "rrpc line at %s get visit" % key, "ok ok%20login:bo")
			wants("c: what bo was not granted", "v", "rrpc line at %s get setting host visit/audience" % key, "ok denied")
			if own("v", "rrpc line at %s get visit" % key).split("%20")[1] != "login:al":
				raise failed("c: the node's user goes by another's login")
			if "login:bo" in own("v", "list visit"):
				raise failed("c: the node's user is shown another's login")
			print("livecheck: c: each local user's login at another machine is theirs alone")

			if "login:al" in wants("d", "v", "list visited", "ok 0 1 0 ") or "login:bo" in own("v", "list visited"):
				raise failed("d: one user's machines are listed to another")
			wants("d", "v", "remove visited all", "ok 1")
			own("v", "list visited", "ok 0 1 0 " + key)
			print("livecheck: d: so is where each was let in before")

			own("h", "set setting host local/permit/login user:%s=rw" % lp)
			own("h", "set login wifi login:cy")
			wants("e", "h", "set login-password login:cy " + THEIRS, "ok")
			wants("e: the door's", "h", "set login-password login:al " + THEIRS, "denied")
			wants("e: the door's", "h", "set login config login:dee", "denied")
			wants("e: the code", "h", "set visit-code new", "denied")
			print("livecheck: e: granted the logins, they open no door with them")
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: another local user reaches what they were granted, and no more: passed")
	return 0


if __name__ == "__main__":
	try:
		sys.exit(main(sys.argv))
	except failed as why:
		print("livecheck: FAILED -- %s" % why, file=sys.stderr)
		sys.exit(1)
