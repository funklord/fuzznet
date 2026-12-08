#!/usr/bin/env python3
"""Who may log in, on a running fuzznetd: sec 1737.

One store, a root's, stopped once and started again.

    a  a login kept for `login:alice`, a user with nothing in fuzznet, with
       a password and attributes: admitted with them, refused for a wrong
       password and for another audience, each decision in the log and the
       password nowhere in it nor in the settings
    b  this host's own key, the root's, holds every capability, so it is
       admitted to `network` by the chain as `fuzznet:ROOT`; a kept row for
       that principal adds its attributes
    c  started again, the logins are still kept; removed, alice is refused

Against a daemon that does not serve the verbs, a fails; against one that
keeps the password itself, a fails.

BOUNDED: one deadline; the daemon in its own process group, stopped on every
path out.

Exit 0 on a pass, 1 on a failure.
"""

import os
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 120.0

PASSWORD = "correct%20horse"


def main(argv):
	if len(argv) != 2:
		print("usage: live_auth.py PATH_TO_FUZZNETD", file=sys.stderr)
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
			settings = ask(sock, "list setting")
			if "horse" in log or "horse" in settings:
				raise failed("a: the password was written down")
			if "argon2id$" not in settings:
				raise failed("a: no verifier is kept among the settings")
			print("livecheck: a: a kept login admitted with its attributes, refused for a "
			      "wrong password and another audience, each in the log, no password kept")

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
