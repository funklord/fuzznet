#!/usr/bin/env python3
"""A file fetched over a slow link while the estate goes on asking across it: sec 1996.

    python3 tool/live_yield.py FUZZNETD

H1, the root, and H2, joined to it, on one network whose every leg is slowed as a poor uplink
is: a rate of RATE each way, 20 ms of delay, and a queue as deep as a home router's. H1 puts a
file; H2 fetches it. While it comes, H2 asks H1 a remote procedure (`rrpc status at KEY`)
every half second, and the time each takes is the estate's control traffic's: its answer
crosses the queue the file's spans fill, as a round's asks, a call's words and an ack do.

    0  before the fetch: H2's asks of H1, the link's own round trip
    a  during it: nine asks in ten answered within ASK_S, and the file whole at KBIT a second
       or more, so a fetch that yields is not one that stopped
    b  the same at 2 per cent loss each way, the file at half that

At b2a90b8b, before sec 1996, a's asks were answered within a second two times in three and
some never, the link's queue two seconds deep, and the file came at 200 kbit/s: two spans of 64
leaves were kept out whatever the link, each sent at once. FZN_LIVE_YIELD_MEASURE=1 measures and
fails nothing, with `ping`'s round trips beside where it is installed.

In network namespaces of its own, made by an ordinary user (`unshare -Urnm`); where that or
`tc` cannot be had it says so and passes nothing: exit 0, "skipped". TMPDIR=/dev/shm keeps the
stores in memory, which is what `make livecheck` runs it with.

Every wait ends: 600 s for the whole, less for each. Daemons are ended by the script and die
with it.
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 600.0
WHO = ("h1", "h2")
PORT = 48190
RATE = os.environ.get("FZN_LIVE_YIELD_RATE", "1mbit")
SIZE = int(os.environ.get("FZN_LIVE_YIELD_MIB", "2")) << 20
# AN ASK ANSWERED WITHIN THIS is one the estate did not notice waiting: a round's ask waits 3 s.
ASK_S = float(os.environ.get("FZN_LIVE_YIELD_ASK", "1.0"))
FETCH_S = float(os.environ.get("FZN_LIVE_YIELD_FETCH", "150"))
# THE FILE'S RATE AT THE LEAST, kbit/s, of the link's 1000: it came at 550 to 570 after sec 1996.
KBIT = float(os.environ.get("FZN_LIVE_YIELD_KBIT", "350"))
MEASURE_ONLY = bool(os.environ.get("FZN_LIVE_YIELD_MEASURE"))


def sh(*lines):
	for line in lines:
		r = subprocess.run(line.split(), capture_output=True, text=True, timeout=20)
		if r.returncode:
			raise failed("%s: %s" % (line, r.stderr.strip()))


def timed(sock_path, line, within=20.0):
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
	except socket.timeout:
		return "timeout", time.monotonic() - began
	finally:
		s.close()
	return buf.decode(errors="replace").strip(), time.monotonic() - began


def world(tc):
	sh("mount -t tmpfs none /run")
	os.mkdir("/run/netns")
	sh("ip link add pub type bridge", "ip link set pub up", "ip link set lo up")
	for i, n in enumerate(WHO):
		sh("ip netns add " + n, "ip link add p%s type veth peer name eth0 netns %s" % (n, n),
		   "ip link set p%s master pub up" % n, "ip -n %s link set lo up" % n,
		   "ip -n %s addr add 10.7.0.%d/24 dev eth0" % (n, i + 1), "ip -n %s link set eth0 up" % n,
		   "ip -n %s route add default dev eth0" % n)


def slow(tc, loss):
	"""Each host's way out at RATE, 20 ms late, a home router's deep queue; `loss` per cent lost."""
	for n in WHO:
		subprocess.run([tc, "-n", n, "qdisc", "del", "dev", "eth0", "root"], capture_output=True, timeout=20)
		sh("%s -n %s qdisc add dev eth0 root netem rate %s delay 20ms limit 1000%s"
		   % (tc, n, RATE, " loss %d%%" % loss if loss else ""))


def main(argv):
	if len(argv) != 2:
		print("usage: live_yield.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	tc = shutil.which("tc")
	if not tc:
		print("livecheck: live_yield: no tc here to slow a link (skipped)")
		return 0
	if "FZN_LIVE_YIELD_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made:
			print("livecheck: live_yield: no network namespace can be made here by this user (skipped)")
			return 0
		os.environ["FZN_LIVE_YIELD_IN"] = "1"
		live_trim.leave_nothing()
		os.execvp("unshare", ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
		                      os.path.abspath(__file__), os.path.abspath(argv[1])])

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}
		keys = {}

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def until(what, test, within, every=0.5):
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

		def asked(one, other):
			"""One ask of `other` by `one`: its seconds, or None where it was not answered."""
			said, took = timed(socks[one], "rrpc status at " + keys[other])
			return took if said.startswith("error no procedure") else None

		def asking(stop, out):
			"""H2's asks of H1 every half second, until `stop`."""
			while not stop.is_set():
				out.append(("h2", asked("h2", "h1")))
				stop.wait(0.5)

		def summary(got):
			times = sorted(t if t is not None else 99.0 for _, t in got)
			within = sum(1 for t in times if t <= ASK_S)
			return times, within

		def phase(tag, loss):
			slow(tc, loss)
			base = []
			for _ in range(6):
				base.append(("h2", asked("h2", "h1")))
			btimes, _ = summary(base)
			print("livecheck: %s0: before the fetch, asks took %s s" % (tag, " ".join("%.2f" % t for t in btimes)),
			      flush=True)
			path = os.path.join(scratch, "payload-" + tag)
			with open(path, "wb") as f:
				f.write(os.urandom(SIZE))
			ref = does("h1", "put file " + path).split()[1]
			os.remove(path)
			got, stop = [], threading.Event()
			watcher = threading.Thread(target=asking, args=(stop, got))
			began = time.monotonic()
			pings = []
			if MEASURE_ONLY and shutil.which("ping"):
				pings = [subprocess.Popen(["ip", "netns", "exec", a, "ping", "-q", "-i", "0.5", "-w", "100", b],
				                          stdout=subprocess.PIPE, text=True)
				         for a, b in (("h2", "10.7.0.1"), ("h1", "10.7.0.2"))]
			does("h2", "fetch file " + ref)
			watcher.start()
			done = None
			try:
				while time.monotonic() - began < FETCH_S:
					said, _ = timed(socks["h2"], "get file %s check" % ref[:64])
					if said == "ok intact":
						done = time.monotonic() - began
						break
					time.sleep(0.5)
			finally:
				stop.set()
				watcher.join()
			times, within = summary(got)
			n = len(times)
			med = times[n // 2] if n else 0.0
			print("livecheck: %s: %d KiB at %s%s: %s; %d asks, median %.2f s, slowest %.2f s, %d of them within %.1f s"
			      % (tag, SIZE >> 10, RATE, ", %d%% lost" % loss if loss else "",
			         "whole in %.1f s (%.0f kbit/s)" % (done, SIZE * 8 / 1000.0 / done) if done else
			         "not whole in %.0f s" % FETCH_S, n, med, times[-1] if n else 0.0, within, ASK_S), flush=True)
			if MEASURE_ONLY:
				print("  times: " + " ".join("%.2f" % t for _, t in [(o, t if t is not None else 99.0) for o, t in got]))
				for p in pings:
					p.send_signal(2)
					print("  ping: " + p.communicate(timeout=10)[0].strip().replace("\n", " / "))
				for who in WHO:
					print("  %s transfer: %s" % (who, ask(socks[who], "get transfer")))
				return
			if done is None:
				raise failed("%s: the file was not whole in %.0f s" % (tag, FETCH_S))
			if n < 6:
				raise failed("%s: only %d asks while the file came, so this looked at too little" % (tag, n))
			# NINE IN TEN ANSWERED WITHIN ASK_S, and none lost: before sec 1996 the fetch's spans
			# filled the link's queue and every ask waited behind it.
			if within * 10 < n * 9:
				raise failed("%s: of %d asks while the file came only %d were answered within %.1f s; "
				             "times %s" % (tag, n, within, ASK_S, " ".join("%.2f" % t for t in times)))
			least = KBIT / 2.0 if loss else KBIT
			if SIZE * 8 / 1000.0 / done < least:
				raise failed("%s: the file came at %.0f kbit/s, under %.0f" % (tag, SIZE * 8 / 1000.0 / done, least))

		try:
			world(tc)
			for who in WHO:
				os.environ["FZN_MACHINE_ID"] = "yield-" + who
				os.mkdir(dirs[who])
				if who == "h1":
					subprocess.run([run.fuzznetd, "--fuzznet-dir=" + dirs[who], "--new-root"], check=True,
					               capture_output=True, timeout=60)
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s %s \"$@\"\n" % (who, run.fuzznetd))
				os.chmod(path, 0o755)

				class inside:
					fuzznetd, scratch, started = path, run.scratch, run.started

				started[who] = daemon(inside, who, dirs[who], socks[who], extra=["--udp-port=%d" % PORT])
				if who == "h1":
					does(who, "set setting host net/address 10.7.0.1 %d" % PORT)
			does("h2", "add join " + does("h1", "add invite delegable").split()[1])
			until("h2 never joined", lambda: does("h2", "get identity").split()[2] == does("h1", "get identity").split()[2],
			      60.0)
			for who in WHO:
				keys[who] = does(who, "get identity").split()[1]
			does("h2", "set setting host net/address 10.7.0.2 %d" % PORT)
			until("the two never reached each other",
			      lambda: asked("h1", "h2") is not None and asked("h2", "h1") is not None, 60.0, 1.0)
			phase("a", 0)
			phase("b", 2)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: a file fetched over a slow link left the estate's asks answered")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
