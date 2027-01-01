#!/usr/bin/env python3
"""A device that had no network finds its own by TCP as soon as it has one, sec 2287.

    python3 tool/live_tcp_moved.py FUZZNETD_WITH_FAULTS

A network namespace each, in a user namespace of this script's own, so nothing of the machine's
is touched; without one the test says so and passes nothing.

    a  a NAS that listens for TCP (`net/tcp`) and a laptop of one estate; the laptop is without
       any network until it has found the NAS silent over TCP as well, which is then rested for
       two minutes
    b  on a network that lets no UDP out, what is set at the NAS comes to the laptop at once

Every wait ends: 380 s for the whole. Everything started dies with the namespace.
"""

import os
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

WHO = ("nas", "laptop")
INSIDE = "FZN_LIVE_TCP_MOVED"


def ip(*lines):
	for line in lines:
		done = subprocess.run(["ip"] + line.split(), capture_output=True, text=True, timeout=20)
		if done.returncode:
			raise failed("ip %s: %s" % (line, done.stderr))


def main(argv):
	if len(argv) != 2:
		print("usage: live_tcp_moved.py PATH_TO_FUZZNETD_WITH_FAULTS", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	if INSIDE not in os.environ:
		unshare = ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc"]
		if subprocess.run(unshare + ["true"], capture_output=True, timeout=20).returncode:
			print("livecheck: a device that moved, over TCP: SKIPPED, no namespaces here")
			return 0
		os.environ[INSIDE] = "1"
		os.execvp("unshare", unshare + [sys.executable, os.path.abspath(__file__), argv[1]])
	live_trim.DEADLINE = time.monotonic() + 380.0
	fuzznetd = os.path.abspath(argv[1])
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		mute = os.path.join(scratch, "mute")
		up = {}

		def until(what, test, within=60.0):
			began = time.monotonic()
			while time.monotonic() - began < within:
				try:
					if test():
						return time.monotonic() - began
				except (OSError, IndexError):
					pass
				time.sleep(0.25)
			raise failed(what)

		def does(host, line):
			said = ask(socks[host], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (host, line, said))
			return said.strip()

		def came(word, within):
			return until("what was set at the NAS was not with the laptop in %.0f s" % within,
			             lambda: word in ask(socks["laptop"], "get setting estate app/word"), within)

		try:
			subprocess.run(["mount", "-t", "tmpfs", "none", "/run"], check=True, timeout=20)
			os.mkdir("/run/netns")
			ip("link add pub type bridge", "addr add 192.0.2.1/24 dev pub", "addr add 198.51.100.1/24 dev pub",
			   "link set pub up", "link set lo up")
			with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
				f.write("1")
			for i, host in enumerate(WHO):
				ip("netns add " + host, "link add p%s type veth peer name eth0 netns %s" % (host, host),
				   "link set p%s master pub up" % host, "-n %s link set lo up" % host,
				   "-n %s addr add 192.0.2.%d/24 dev eth0" % (host, 10 * (i + 1)), "-n %s link set eth0 up" % host,
				   "-n %s route add default via 192.0.2.1" % host)
				os.environ["FZN_MACHINE_ID"] = "moved-" + host
				os.environ["FZN_FAULT_MUTE_FILE"] = mute if host == "laptop" else os.path.join(scratch, "never")
				wrap = "/run/run-" + host
				with open(wrap, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s '%s' \"$@\"\n" % (host, fuzznetd))
				os.chmod(wrap, 0o755)

				class run:
					pass

				run.fuzznetd, run.scratch, run.started = wrap, scratch, []
				held = os.path.join(scratch, host)
				os.mkdir(held)
				if host == "nas":
					subprocess.run([wrap, "--fuzznet-dir=" + held, "--new-root"], check=True, capture_output=True, timeout=30)
				up[host] = daemon(run, host, held, socks[host], extra=["--udp-port=39870"])
				until("%s never answered" % host, lambda: ask(socks[host], "get identity").startswith("ok"), 30.0)
			does("nas", "set setting host net/address 192.0.2.10 39870")
			does("nas", "set setting host net/tcp 39871")
			does("laptop", "add join " + does("nas", "add invite delegable open").split()[1])
			root = does("nas", "get identity").split()
			until("the laptop never joined", lambda: ask(socks["laptop"], "get identity").split()[2] == root[2], 90.0)
			until("the laptop never read the NAS's port",
			      lambda: ask(socks["laptop"], "get setting host=%s net/tcp" % root[1]).strip().endswith("39871"), 120.0)
			does("nas", "set setting estate app/word one")
			came("one", 120.0)
			ip("-n laptop addr flush dev eth0")
			until("a: without a network, TCP was not tried or never given up on",
			      lambda: "answers nothing over TCP either" in up["laptop"].log(), 150.0)
			with open(mute, "w") as f:
				f.write("39870")
			does("nas", "set setting estate app/word two")
			ip("-n laptop addr add 198.51.100.20/24 dev eth0", "-n laptop route add default via 198.51.100.1")
			print("livecheck: a device that had no network reached its own by TCP %.1f s after: passed" % came("two", 40.0))
		except (failed, TimeoutError) as e:
			print("FAILED: %s" % e)
			return 1
		finally:
			for d in up.values():
				d.stop()
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
