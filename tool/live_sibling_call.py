#!/usr/bin/env python3
"""A call on a sibling's session: another host of the user's -- a paired phone --
rings, answers, carries and places calls through this host: sec 1025.

Three stores over loopback, A, B and C, B and C contacts of A's, as in
live_group_call.py; and D, a phone paired to B's estate -- a sibling of B's host -- reaching it straight over
UDP (`device_sim ... live`, which says words in hex and prints in hex
each word it hears).

    a  A rings B: D, listening, hears the RING
    b  D answers: A holds the call up, and D hears A's frame
    c  D sends a frame: A reads it as from its one participant, 1
    d  D hangs up: neither host holds the call
    e  D places a call to A: A holds it ringing in, answers, and D hears the
       answer; A hangs up and D hears that too
    f  A rings B and C at once: D, listening, hears the RING and then who else
       is rung, an OTHERS word naming C (sec 2063), so a phone answering for its
       host can say the call is not A's and B's alone; A hangs up
    g  D answers, says once that it is there, and is gone: the call is over within 45 s
       though A speaks on (sec 2304)
    h  D speaks of a call that B knows nothing of, and is told that it is over
    i  D places a call to A, B has C rung into it, and D hangs up: A and C go on (sec 2391)

Against a daemon that rings no sibling, a never hears the RING; against one that
takes no sibling's word, b never holds the call up; against one that passes
no OTHERS to a sibling, f never hears who else is rung.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one
deadline, each daemon in its own process group, and every device run bounded by
its own listening time and a timeout here.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import secrets
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 560.0

WAIT = 20.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")

# A CALL'S WORDS, node/live.h: version 2, type 61, kind, call 8.
RING, ANSWER, DECLINE, HANGUP, FRAME = 1, 2, 3, 4, 5
OTHERS = 13
RINGING = 8


def word(kind, call, rest=b""):
	return bytes([18, kind]) + call + rest  # FZN_CMD_CALL, sec 1087


def frame(call, seq, media):
	# STREAM 1 | FROM 2 | SEQ 4 | AT 4 | PIECE 2 | PIECES 2 | MEDIA
	return word(FRAME, call, bytes([1, 0, 0]) + seq.to_bytes(4, "big") + (500).to_bytes(4, "big")
	            + (0).to_bytes(2, "big") + (1).to_bytes(2, "big") + media)


def until(what, test, wait=WAIT):
	began = time.monotonic()
	while True:
		got = test()
		if got:
			return got
		if time.monotonic() - began > wait:
			raise failed("%s within %.0f s" % (what, wait))
		time.sleep(0.2)


def calls(sock):
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",")[1] for r in got[2:]} if got[:1] == ["ok"] else {}


def frames(sock, call):
	got = ask(sock, "list frame %s" % call).split()
	return got[3:] if got[:1] == ["ok"] else []


class device:
	"""One run of device_sim in live mode: WORDS said, then SECONDS listened."""

	def __init__(self, run, words, seconds):
		self.out = open(os.path.join(run.scratch, "device-%d.log" % time.monotonic_ns()), "w+")
		self.proc = subprocess.Popen(
		        [run.sim, run.image, "udp:127.0.0.1:%s" % run.port_b, "live",
		         ",".join(w.hex() for w in words), str(seconds)],
		        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self.out,
		        start_new_session=True, preexec_fn=live_trim.goes_with_us)
		self.seconds = seconds

	def heard(self):
		self.out.flush()
		self.out.seek(0)
		# WHOLE LINES ONLY: the last, unended, may still be being written.
		lines = self.out.read().split("\n")[:-1]
		return [bytes.fromhex(line[len("device: heard hex "):]) for line in lines
		        if line.startswith("device: heard hex ")]

	def finish(self):
		try:
			code = self.proc.wait(timeout=self.seconds + 30)
		except subprocess.TimeoutExpired:
			os.killpg(self.proc.pid, 9)
			self.proc.wait()
			raise failed("device_sim outlived its listening")
		if code != 0:
			self.out.seek(0)
			raise failed("device_sim exited %d: %s" % (code, self.out.read()[-300:]))
		return self.heard()


def main(argv):
	if len(argv) != 3:
		print("usage: live_sibling_call.py PATH_TO_FUZZNETD PATH_TO_DEVICE_SIM", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.sim = os.path.abspath(argv[2])
	run.started = []
	base = free_slot(49600, 4, 200, 3)
	port = {"a": str(base), "b": str(base + 1), "c": str(base + 2)}
	run.port_b = port["b"]
	started = {}
	running = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ("a", "b", "c", "d")}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for d in dirs.values():
				os.mkdir(d)
			for who in port:
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			# D, B'S DEVICE: its prekey to B, B's card back, and its image.
			prekey = command(run, ["--fuzznet-dir=" + dirs["d"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["b"], "--pair=" + prekey], None)
			gateway = command(run, ["--fuzznet-dir=" + dirs["d"], "--accept=" + card], None)
			run.image = command(run, ["--fuzznet-dir=" + dirs["d"], "--device-image=" + gateway],
			                    None)
			if not run.image.startswith("FZD1:"):
				raise failed("--device-image wrote %r" % run.image[:40])
			for who in port:
				started[who] = daemon(run, who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			for who, name in (("b", "bea"), ("c", "cy")):
				got = ask(socks[who], "get card " + name)
				if not got.startswith("ok FZC1:"):
					raise failed("%s: get card answered %r" % (who, got))
				got = ask(socks["a"], "add contact %s %s" % (name, got.split(" ", 1)[1].strip()))
				if got.strip() != "ok " + keys[who]:
					raise failed("a: add contact %s answered %r" % (name, got))
				until("%s never kept A's request" % who,
				      lambda: ask(socks[who], "grant request %s ada" % keys["a"]) == "ok", 30.0)
			two = re.compile(HOSTS_RE.pattern.replace("([1-9]\\d*)", "([2-9]|[1-9]\\d+)"))
			started["a"].wait_for(two, "A holding both hosts", within=HOSTS_S)
			for who in ("b", "c"):
				started[who].wait_for(HOSTS_RE, "%s holding A's host" % who.upper(),
				                      within=HOSTS_S)

			# a: A RINGS B; D, LISTENING, HEARS IT.
			listening = device(run, [], 12)
			running.append(listening)
			time.sleep(2.0)
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("a: add call answered %r" % rung)
			call = bytes.fromhex(rung[1])
			until("a: D never heard the RING",
			      lambda: any(h[:len(word(RING, call))] == word(RING, call) for h in listening.heard()))
			listening.finish()
			running.remove(listening)
			print("livecheck: a: A rang B, and D, B's device, heard the ring")

			# b: D ANSWERS; A's FRAME REACHES IT.
			answering = device(run, [word(ANSWER, call)], 10)
			running.append(answering)
			until("b: A never held the call up", lambda: calls(socks["a"]).get(rung[1]) == "up")
			if calls(socks["b"]).get(rung[1]) != "up":
				raise failed("b: B does not hold the call up")
			said = ask(socks["a"], "add frame %s 1 7 500 0 1 c0ffee" % rung[1])
			if said not in ("ok sent", "ok lost"):
				raise failed("b: add frame answered %r" % said)
			until("b: D never heard A's frame",
			      lambda: any(h[:len(word(FRAME, call))] == word(FRAME, call) and h.endswith(b"\xc0\xff\xee")
			                  for h in answering.heard()))
			answering.finish()
			running.remove(answering)
			print("livecheck: b: D answered, A holds the call up, and D heard A's frame")

			# c: D SENDS A FRAME; A READS IT AS FROM ITS ONE MEMBER.
			sending = device(run, [frame(call, 9, b"\x0b\x0e")], 3)
			running.append(sending)
			until("c: A never read D's frame",
			      lambda: "1,9,500,0,1,0b0e,1" in frames(socks["a"], rung[1]))
			sending.finish()
			running.remove(sending)
			print("livecheck: c: D sent a frame, and A read it, from its one participant")

			# d: D HANGS UP.
			hanging = device(run, [word(HANGUP, call)], 2)
			running.append(hanging)
			until("d: A still held the call", lambda: rung[1] not in calls(socks["a"]))
			until("d: B still held the call", lambda: rung[1] not in calls(socks["b"]))
			hanging.finish()
			running.remove(hanging)
			print("livecheck: d: D hung up, and neither host holds the call")

			# e: D PLACES A CALL TO A.
			mine = secrets.token_bytes(8)
			# KINDS, WHOM, and no group: HAS_GROUP 0 and its 32 bytes (sec 1984).
			placing = device(run, [word(RING, mine, bytes([1]) + bytes.fromhex(keys["a"]) + bytes(33))], 14)
			running.append(placing)
			until("e: A never held D's call ringing in",
			      lambda: calls(socks["a"]).get(mine.hex()) == "ringing-in")
			expect(socks["a"], "a", "set call %s answer" % mine.hex(), "ok")
			until("e: D never heard A answer",
			      lambda: any(h == word(ANSWER, mine) for h in placing.heard()))
			expect(socks["a"], "a", "set call %s hangup" % mine.hex(), "ok")
			until("e: D never heard A hang up",
			      lambda: any(h == word(HANGUP, mine) for h in placing.heard()))
			placing.finish()
			running.remove(placing)
			print("livecheck: e: D placed a call to A, heard it answered, and heard it hung up")

			# f: A RINGS B AND C AT ONCE; D HEARS WHO ELSE IS RUNG, sec 2063.
			listening = device(run, [], 12)
			running.append(listening)
			time.sleep(2.0)
			rung = ask(socks["a"], "add call bea,cy audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("f: add call bea,cy answered %r" % rung)
			call = bytes.fromhex(rung[1])
			until("f: D never heard the RING",
			      lambda: any(h[:len(word(RING, call))] == word(RING, call) for h in listening.heard()))
			# TOTAL 1 and C's user: B's user, whose device D is, not among them.
			told = word(OTHERS, call, (1).to_bytes(2, "big") + bytes.fromhex(keys["c"]))
			until("f: D never heard C named as rung too, hearing %r"
			      % [h.hex() for h in listening.heard() if h[1:2] == bytes([OTHERS])],
			      lambda: any(h == told for h in listening.heard()))
			expect(socks["a"], "a", "set call %s hangup" % rung[1], "ok")
			until("f: B still held the call", lambda: rung[1] not in calls(socks["b"]))
			listening.finish()
			running.remove(listening)
			print("livecheck: f: A rang B and C, and D, B's device, heard the ring and C "
			      "named as rung too")

			# g: D ANSWERS, SAYS IT IS THERE, AND IS HEARD NO MORE, sec 2304, A speaking on.
			listening = device(run, [], 12)
			running.append(listening)
			time.sleep(2.0)
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("g: add call answered %r" % rung)
			call = bytes.fromhex(rung[1])
			until("g: D never heard the RING",
			      lambda: any(h[:len(word(RING, call))] == word(RING, call) for h in listening.heard()))
			listening.finish()
			running.remove(listening)
			going = device(run, [word(ANSWER, call), word(RINGING, call)], 6)
			running.append(going)
			until("g: A never held the call up", lambda: calls(socks["a"]).get(rung[1]) == "up")
			until("g: B never said to D that the call stands",
			      lambda: any(h == word(RINGING, call) for h in going.heard()))
			going.finish()
			running.remove(going)
			began = time.monotonic()
			n = 0
			while rung[1] in calls(socks["a"]) or rung[1] in calls(socks["b"]):
				if time.monotonic() - began > 45.0:
					raise failed("g: D gone for 45 s, and A speaks on to nobody")
				n += 1
				ask(socks["a"], "add frame %s 1 %d %d 0 1 ab" % (rung[1], n, n * 20))
				time.sleep(0.25)
			print("livecheck: g: D, which the call was on, was gone, and the call was over after %.1f s"
			      % (time.monotonic() - began))

			# h: D SPEAKS OF A CALL B KNOWS NOTHING OF: told that it is over.
			mine = secrets.token_bytes(8)
			asking = device(run, [word(RINGING, mine)], 6)
			running.append(asking)
			until("h: D was never told that its call is over",
			      lambda: any(h == word(HANGUP, mine) for h in asking.heard()))
			asking.finish()
			running.remove(asking)
			print("livecheck: h: D spoke of a call B knows nothing of, and was told it is over")

			# i: D IN A CALL OF SEVERAL THAT B CARRIES HANGS UP: out of it, and it goes on.
			got = ask(socks["b"], "add contact cy " + ask(socks["c"], "get card cy").split(" ", 1)[1].strip())
			if not got.startswith("ok"):
				raise failed("i: add contact answered %r" % got)
			until("i: C never kept B's request", lambda: ask(socks["c"], "grant request %s bea" % keys["b"]) == "ok", 60.0)
			until("i: B never learned C's device", lambda: keys["c"] in ask(socks["b"], "list device cy"), 60.0)
			mine = secrets.token_bytes(8)
			placing = device(run, [word(RING, mine, bytes([1]) + bytes.fromhex(keys["a"]) + bytes(33))], 20)
			running.append(placing)
			until("i: A never held D's call ringing in", lambda: calls(socks["a"]).get(mine.hex()) == "ringing-in")
			expect(socks["a"], "a", "set call %s answer" % mine.hex(), "ok")
			until("i: B does not hold D's call up", lambda: calls(socks["b"]).get(mine.hex()) == "up")
			expect(socks["b"], "b", "set call %s ring %s" % (mine.hex(), keys["c"]), "ok")
			until("i: C never rang", lambda: calls(socks["c"]).get(mine.hex()) == "ringing-in")
			expect(socks["c"], "c", "set call %s answer" % mine.hex(), "ok")
			until("i: C is not in the call", lambda: calls(socks["c"]).get(mine.hex()) == "up")
			time.sleep(1.0)
			placing.finish()
			running.remove(placing)
			hanging = device(run, [word(HANGUP, mine)], 2)
			running.append(hanging)
			until("i: D hung up, and B has it in the call still", lambda: calls(socks["b"]).get(mine.hex()) != "up")
			hanging.finish()
			running.remove(hanging)
			time.sleep(3.0)
			if [calls(socks[w]).get(mine.hex()) for w in ("a", "c")] != ["up", "up"]:
				raise failed("i: D hung up, and the call was over for A and C too: %r" % [calls(socks[w]) for w in ("a", "c")])
			# AND ONCE ONE OF THE TWO HANGS UP, the other, alone in it, is let go by B.
			expect(socks["a"], "a", "set call %s hangup" % mine.hex(), "ok")
			until("i: C is alone in a call that goes on", lambda: calls(socks["c"]).get(mine.hex()) != "up")
			print("livecheck: i: D hung up a call of several that B carries, and A and C went on in it")
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for dev in running:
				if dev.proc.poll() is None:
					os.killpg(dev.proc.pid, 9)
					dev.proc.wait()
			for who in ("a", "b", "c"):
				if who in started:
					started[who].stop()
	print("livecheck: a call was carried on a sibling's session, both ways")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
