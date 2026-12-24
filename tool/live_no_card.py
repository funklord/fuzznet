#!/usr/bin/env python3
"""A contact asked by a host that has no card of its own is refused whole (fuzzypickles, 2026-12-24).

    python3 tool/live_no_card.py PATH_TO_FUZZNETD

A has an address and gives its card; B has none, so no card of its own to send with a request.
`add contact alice CARD` at B is refused in the words `get card` uses, and nothing is added.
Before, B added the contact and then said "no request sent: this host has no card".

Bounded: each host is stopped in the end, and scratch removed. Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_trim import ask  # noqa: E402

NO_CARD = "error no card: this host has no address and its estate no manifest entry"


def main(argv):
	if len(argv) != 2:
		print("usage: live_no_card.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	fuzznetd = os.path.abspath(argv[1])
	procs = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch:
		try:
			for k in "ab":
				subprocess.run([fuzznetd, "--fuzznet-dir=%s/%s" % (scratch, k), "--new-root"],
				               capture_output=True, timeout=30, check=True)
				procs.append(subprocess.Popen([fuzznetd, "--fuzznet-dir=%s/%s" % (scratch, k),
				                               "--socket=%s/%s.sock" % (scratch, k),
				                               "--log-dir=%s/log-%s" % (scratch, k), "--fuzznet-service=1",
				                               "--fuzznet-product=1", "--udp-port=0"],
				                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
			for k in "ab":
				until = time.monotonic() + 30.0
				while not os.path.exists("%s/%s.sock" % (scratch, k)):
					if time.monotonic() > until:
						print("livecheck: FAILED -- %s never listened" % k)
						return 1
					time.sleep(0.1)
			a, b = "%s/a.sock" % scratch, "%s/b.sock" % scratch
			ask(a, "set setting host net/address 127.0.0.1 4999")
			card = ask(a, "get card alice").split()
			if len(card) != 2 or card[0] != "ok":
				print("livecheck: FAILED -- A gave no card: %r" % card)
				return 1
			got = ask(b, "add contact alice " + card[1])
			if not got.startswith(NO_CARD) or "nothing was added" not in got:
				print("livecheck: FAILED -- B with no card of its own answered %r" % got)
				return 1
			listed = ask(b, "list contact")
			if listed.split()[:2] != ["ok", "0"]:
				print("livecheck: FAILED -- B added the contact all the same: %r" % listed)
				return 1
		finally:
			for p in procs:
				p.terminate()
				try:
					p.wait(timeout=10)
				except subprocess.TimeoutExpired:
					p.kill()
					p.wait(timeout=10)
	print("livecheck: a host with no card of its own was refused a contact whole: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
