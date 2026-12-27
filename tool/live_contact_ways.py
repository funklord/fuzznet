#!/usr/bin/env python3
"""A contact's host held at two ways, the unused one measured, sec 2146.

    python3 tool/live_contact_ways.py FUZZNETD

ADA and BEA are two people, each an estate of one host, contacts of each other, on two networks:
as two phones at one table are, met on the LAN and by an address outside it. ADA is started again,
so that it has measured nothing, and asks BEA by one way; that way is then slowed on ADA's side
alone.

    a  each found by the second network while the first is cut, both started again so that neither
       holds the first; the first back and each saying it is there, each holds the other at both
    b  ADA takes the other way, which nothing was ever sent on, measured faster by asks of the
       time alone, keeps to it, and a line said to BEA arrives

b was failed before sec 2146: only the estate's own hosts were measured so, and the slowed way
was kept for as long as it answered.

In network namespaces of its own, as live_together.py's, whose world this is: skipped, exit 0,
where an ordinary user can have none. Every wait ends: 760 s for the whole. Daemons are ended by
the script and die with it.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_together  # noqa: E402
from live_rejoin import command, daemon  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 760.0
WHO = ("ada", "bea")
live_together.WHO = WHO
sh = live_together.sh
PORT = 48094
# TWO ROUNDS AND SOME for a contact to be asked at a way it was just heard at.
FOUND_S = 150.0
# THE WAY MEASURED in a minute of asks 2 s apart, taken at the round after, and some.
PROBED_S = 260.0
KEEPS_S = 75.0
LINE = "4c" * 16
BESIDE = b"at a way held besides"


def main(argv):
	if len(argv) != 2:
		print("usage: live_contact_ways.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2
	os.environ["PATH"] += ":/usr/sbin:/sbin"
	tc = shutil.which("tc")
	if "FZN_LIVE_CONTACT_WAYS_IN" not in os.environ:
		try:
			made = subprocess.run(["unshare", "-Urnm", "sh", "-c", "ip link add q type bridge && mount -t tmpfs none /run"],
			                      capture_output=True, timeout=20).returncode == 0
		except (OSError, subprocess.TimeoutExpired):
			made = False
		if not made or not tc:
			print("livecheck: live_contact_ways: no network namespace, or no tc, for this user here (skipped)")
			return 0
		os.environ["FZN_LIVE_CONTACT_WAYS_IN"] = "1"
		live_trim.leave_nothing()
		os.execvp("unshare", ["unshare", "-Urnm", "--kill-child", "--fork", "--pid", "--mount-proc", sys.executable,
		                      os.path.abspath(__file__), os.path.abspath(argv[1])])
	started = {}

	class run:
		pass

	run.started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		run.fuzznetd = os.path.abspath(argv[1])
		dirs = {k: os.path.join(scratch, k) for k in WHO}
		socks = {k: os.path.join(sock_dir, k) for k in WHO}

		def until(what, test, within):
			end = time.monotonic() + within
			while not test():
				if time.monotonic() > end:
					raise failed(what() if callable(what) else what)
				time.sleep(1.0)

		def does(who, line):
			said = ask(socks[who], line)
			if not said.startswith("ok"):
				raise failed("%s: %s: %s" % (who, line, said))
			return said.strip()

		def up(who):
			class inside:
				fuzznetd, scratch, started = os.path.join(sock_dir, "in-" + who), run.scratch, run.started

			started[who] = daemon(inside, who, dirs[who], socks[who], extra=["--udp-port=%d" % PORT])

		def asked_at(who, end):
			"""Where `who` asks the host whose addresses end so: its legs in use."""
			out = []
			for row in ask(socks[who], "list leg 0").split()[4:]:
				f = row.split(",")
				if len(f) > 13 and f[0].endswith(".%d:%d" % (end, PORT)) and f[13] == "1":
					out.append(f[0].split(":")[0])
			return out

		def log_count(who, what):
			n = 0
			for name in os.listdir(os.path.join(scratch, "log-" + who)):
				with open(os.path.join(scratch, "log-" + who, name), "rb") as f:
					n += f.read().count(what)
			return n

		def probes_answered(at):
			return log_count("ada", b"answered at %s port %d, a way nothing is sent on, in" % (at.encode(), PORT))

		try:
			live_together.world()
			for i, who in enumerate(WHO):
				# BOTH NETWORKS UP, but no way yet known: each says where it is on the first.
				sh("ip -n %s link set eth1 up" % who)
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				path = os.path.join(sock_dir, "in-" + who)
				with open(path, "w") as f:
					f.write("#!/bin/sh\nexec ip netns exec %s env FZN_MACHINE_ID=ways-%s %s \"$@\"\n" % (who, who, run.fuzznetd))
				os.chmod(path, 0o755)
				up(who)
				does(who, "set setting host net/address 10.9.0.%d %d" % (i + 1, PORT))
			key = {who: does(who, "get identity").split()[1] for who in WHO}
			does("ada", "add contact bea " + does("bea", "get card bea").split(" ", 1)[1])
			until("bea was never asked by ada", lambda: ask(socks["bea"], "grant request %s ada" % key["ada"]).startswith("ok"),
			      FOUND_S)
			until(lambda: "ada does not ask bea on the first network: %s" % asked_at("ada", 2),
			      lambda: asked_at("ada", 2) == ["10.9.0.2"], FOUND_S)
			until(lambda: "bea does not ask ada on the first network: %s" % asked_at("bea", 1),
			      lambda: asked_at("bea", 1) == ["10.9.0.1"], FOUND_S)

			# a: THE SECOND FOUND while the first is cut, and the first back: both are live.
			for who in WHO:
				sh("ip -n %s link set eth0 down" % who, "ip -n %s route replace default dev eth1" % who)
			for i, who in enumerate(WHO):
				does(who, "set setting host net/address 10.8.0.%d %d" % (i + 1, PORT))
			# EACH TOLD WHERE THE OTHER IS NOW by hand, as a card shown again tells it: with one way
			# cut nothing carries it, and how a contact is found again is live_restore_way's.
			does("ada", "add contact bea " + does("bea", "get card bea").split(" ", 1)[1])
			does("bea", "add contact ada " + does("ada", "get card ada").split(" ", 1)[1])
			for who, end in (("ada", 2), ("bea", 1)):
				until(lambda: "a: %s does not ask the other on the second network: %s" % (who, asked_at(who, end)),
				      lambda: asked_at(who, end) == ["10.8.0.%d" % end], FOUND_S)
			# AND STARTED AGAIN with the first still cut, so that neither holds it: what brings it
			# back is a hello to where the other then says it is, and nothing else.
			for who in WHO:
				started.pop(who).stop()
			for who in WHO:
				up(who)
			for who, end in (("ada", 2), ("bea", 1)):
				until(lambda: "a: %s, started again, does not ask the other on the second network: %s" % (who, asked_at(who, end)),
				      lambda: asked_at(who, end) == ["10.8.0.%d" % end], FOUND_S)
			held = {who: log_count(who, BESIDE) for who in WHO}
			for who in WHO:
				sh("ip -n %s link set eth0 up" % who)
			for i, who in enumerate(WHO):
				does(who, "set setting host net/address 10.9.0.%d %d" % (i + 1, PORT))
			for who in WHO:
				until(lambda: "a: %s never held the other at a way beside the one in use" % who,
				      lambda: log_count(who, BESIDE) > held[who], FOUND_S)
			print("livecheck: a: ada and bea, contacts, hold each other at two ways", flush=True)

			# b: STARTED AGAIN, which measures nothing; the way it then uses slowed on its side.
			started.pop("ada").stop()
			up("ada")
			until(lambda: "b: ada does not ask bea by one way: %s" % asked_at("ada", 2),
			      lambda: len(asked_at("ada", 2)) == 1, FOUND_S)
			slowed = asked_at("ada", 2)[0]
			other = "10.8.0.2" if slowed.startswith("10.9.") else "10.9.0.2"
			was = probes_answered(other)
			sh("%s -n ada qdisc add dev %s root netem delay 150ms" % (tc, "eth0" if slowed.startswith("10.9.") else "eth1"))
			began = time.monotonic()
			until(lambda: "b: after %.0f s ada still asks bea at %s, slowed, with %s beside it: %s, %d probes answered"
			      % (PROBED_S, slowed, other, asked_at("ada", 2), probes_answered(other) - was),
			      lambda: asked_at("ada", 2) == [other], PROBED_S)
			took = time.monotonic() - began
			probed = probes_answered(other) - was
			if not probed:
				raise failed("b: bea was taken at %s with no probe answered there, so this looked at nothing" % other)
			# KEPT PAST A ROUND, which looks at the ways again.
			time.sleep(KEEPS_S)
			if asked_at("ada", 2) != [other]:
				raise failed("b: the faster way was not kept: %s" % asked_at("ada", 2))
			does("ada", "add message bea out %s by%%20the%%20faster%%20way" % LINE)
			until("b: the line said to bea never arrived", lambda: LINE in ask(socks["bea"], "list message ada"), FOUND_S)
			print("livecheck: b: ada, started again, asked bea at %s; slowed there, it took %s in %.1f s, %d probes "
			      "answered there, kept to it, and a line arrived" % (slowed, other, took, probed), flush=True)
			print("livecheck: a contact's host held at two ways: passed")
			return 0
		except (failed, TimeoutError) as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			keep = os.environ.get("FZN_LIVE_KEEP")
			if keep:
				shutil.copytree(scratch, keep, dirs_exist_ok=True, ignore_dangling_symlinks=True)
			for d in started.values():
				d.stop()


if __name__ == "__main__":
	sys.exit(main(sys.argv))
