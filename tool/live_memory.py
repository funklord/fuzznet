#!/usr/bin/env python3
"""What an idle daemon of an estate holds in memory: `make livecheck`, sec 2066.

The holder's goal (2026-12-25): estates of hundreds of machines and two to
four times as many hosts, and a thousand daemons on a few test boxes to see
them. So a daemon's memory of its own -- what each process pays again, the
libraries' shared pages aside -- has to be a few MiB, and grow with the
estate by little.

Twelve stores over loopback, as live_estate_turns.py has them: R a root and
eleven members joined to it, each pulling from R (`--root-at`) and setting its
address, so each comes to ask all ten of its siblings. Run against
`make fuzznetd-faults`' daemon, whose rounds FZN_TUNE_PULL_EVERY makes a few
seconds.

    a  every member has asked each of its siblings, so it has heard every
       host's hello, kept each sibling's digest and verified what each
       signed -- the tables that grow with the estate have grown
    b  every daemon's memory read from /proc/PID/smaps: its private dirty
       pages, of its own and of the libraries it maps. Each holds at most
       MEMORY_KIB, and none maps FFmpeg, which a host loads only once it
       holds a file to listen to

Before sec 2066 a member held 9.7 MiB here: 4.3 MiB of FFmpeg's libraries'
relocations, 864 KiB of a table of ways made whole at the first hello, and a
signature memo of 8 MiB touched a page a digest.

FZN_LIVE_MEMBERS for a larger estate, measured by hand.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses:
one deadline, each daemon in its own process group, and every daemon
checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

MEMBERS = int(os.environ.get("FZN_LIVE_MEMBERS", "11"))
live_trim.DEADLINE = time.monotonic() + 420.0 + 20.0 * max(0, MEMBERS - 11)
ROUND_S = "3"
ASKED_RE = re.compile(r"a sibling in this round's turn: 127\.0\.0\.1 port (\d+)")
# A DAEMON'S PRIVATE DIRTY MEMORY at most, KiB: measured at 3.8 to 4.0 MiB
# after sec 2066 and 9.7 before. Close above, so that a table made whole
# again -- the ways' 864 KiB -- is over it; and 64 KiB more a member past
# eleven, where 31 hosts measured 39 KiB a host more than 12. Sec 2126: a
# round's reconciliation talks, nine at once since sec 2116, hold some
# 30 KiB each between rounds; measured 4184 to 4256 KiB a member and the
# root 4396 to 4524, so 4736 -- the root's most and some 200 KiB, and the
# least daemon with the ways made whole (5048) still over it. By sec 2194 a
# member held 4384 and the root 4708 to 4788, master's of 2026-12-28 as much, of
# tables many sections brought: 4992. By sec 2264 a daemon held 4764 to 5056, no table
# of it over 264 KiB, in master's of 2026-12-31 as well: 5248, the ways' table still over it.
# AND 128 KiB for what sec 2280 holds so as not to read it again: where each nonce of the last
# minutes is, and a row or so to each host.
MEMORY_KIB = 5376 + 64 * max(0, MEMBERS - 11)
FFMPEG_RE = re.compile(r"/lib(avcodec|avformat|avutil|swresample)\.so")


def memory(pid):
	"""(private dirty KiB of the daemon's own pages, of libraries', FFmpeg mapped)."""
	own = libraries = 0
	path = ""
	ffmpeg = False
	with open("/proc/%d/smaps" % pid) as f:
		for line in f:
			words = line.split()
			if not words:
				continue
			if re.match(r"^[0-9a-f]+-[0-9a-f]+$", words[0]):
				path = words[5] if len(words) > 5 else ""
				ffmpeg = ffmpeg or bool(FFMPEG_RE.search(path))
			elif words[0] == "Private_Dirty:":
				if ".so" in os.path.basename(path):
					libraries += int(words[1])
				else:
					own += int(words[1])
	return own, libraries, ffmpeg


def main(argv):
	if len(argv) != 2:
		print("usage: live_memory.py PATH_TO_FAULTS_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	os.environ["FZN_TUNE_PULL_EVERY"] = ROUND_S
	who = ["r"] + ["m%02d" % i for i in range(MEMBERS)]
	members = who[1:]
	base = free_slot(38000, 64, 30, len(who))
	port = {k: base + i for i, k in enumerate(who)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		started = {}

		def up(k):
			extra = ["--udp-port=%d" % port[k]]
			if k != "r":
				extra += ["--root-at", "127.0.0.1", str(port["r"])]
			started[k] = daemon(run, k, dirs[k], socks[k], extra=extra)

		def asked(k):
			return {int(p) for p in ASKED_RE.findall(started[k].log())}

		try:
			for d in dirs.values():
				os.mkdir(d)
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			for k in members:
				prekey = command(run, ["--fuzznet-dir=" + dirs[k], "--prekey"], None)
				card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey,
				                     "--delegable"], None)
				command(run, ["--fuzznet-dir=" + dirs[k], "--accept=" + card, "--join"], None)
			for k in who:
				up(k)
			for k in who:
				until = time.monotonic() + 30.0
				while not ask(socks[k], "status").startswith("ok "):
					if time.monotonic() > until:
						raise failed("%s: not answering" % k)
					time.sleep(0.2)
				expect(socks[k], k, "set setting host net/address 127.0.0.1 %d" % port[k], "ok")

			# a: each member has asked every sibling.
			began = time.monotonic()
			until = began + 300.0
			while True:
				short = {k: sorted({port[m] for m in members if m != k} - asked(k))
				         for k in members}
				short = {k: v for k, v in short.items() if v}
				if not short:
					break
				if time.monotonic() > until:
					raise failed("a: after %.0f s, members not yet asking all siblings: %s"
					             % (time.monotonic() - began,
					                ", ".join("%s never %s" % (k, v) for k, v in sorted(short.items()))))
				time.sleep(1.0)
			# A ROUND MORE, so what the last asks brought is kept.
			time.sleep(2.0 * float(ROUND_S))
			print("livecheck: a: each of %d members asked all %d siblings, in %.0f s"
			      % (MEMBERS, MEMBERS - 1, time.monotonic() - began))

			# b: each daemon's memory.
			read = {k: memory(started[k].proc.pid) for k in who}
			totals = sorted(own + libraries for own, libraries, _ in read.values())
			mid = len(totals) // 2
			print("livecheck: b: private dirty KiB a daemon, min %d, median %d, max %d; of the "
			      "median's, %d its own and %d of libraries"
			      % (totals[0], totals[mid], totals[-1],
			         sorted(read.values(), key=lambda r: r[0] + r[1])[mid][0],
			         sorted(read.values(), key=lambda r: r[0] + r[1])[mid][1]))
			mapped = sorted(k for k, (_, _, ffmpeg) in read.items() if ffmpeg)
			if mapped:
				raise failed("b: FFmpeg's libraries are mapped by daemons holding no file: %s"
				             % ", ".join(mapped))
			over = {k: own + libraries for k, (own, libraries, _) in read.items()
			        if own + libraries > MEMORY_KIB}
			if over:
				raise failed("b: daemons holding more than %d KiB of private memory: %s"
				             % (MEMORY_KIB, ", ".join("%s %d (own %d, libraries %d)"
				                                      % (k, v, read[k][0], read[k][1])
				                                      for k, v in sorted(over.items()))))
			print("livecheck: b: every daemon holds at most %d KiB, and none maps FFmpeg"
			      % MEMORY_KIB)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			for name in sorted(os.listdir(scratch)):
				if name.endswith(".err"):
					with open(os.path.join(scratch, name), errors="replace") as f:
						tail = f.read().splitlines()[-8:]
					print("livecheck: --- %s" % name)
					for line in tail:
						print("livecheck:     %s" % line)
			return 1
		finally:
			for d in started.values():
				d.stop()
	print("livecheck: an idle estate of %d hosts holds a few MiB a daemon" % len(who))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
