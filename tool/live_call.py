#!/usr/bin/env python3
"""A call between two contacts' hosts, rung, answered, framed and hung up: sec 1020.

Two stores over loopback, two users who are contacts, each host running throughout.
Each waits until it holds the other's host -- A to ring B, B to take A's words as a
contact's. Each host's own client is a caller on its socket.

    a  A rings B (`add call bea audio`, `ok ID`), and B lists the call ringing in,
       and a client subscribed to B's events was told so (`event call ID`)
    a2 the same in binary (sec 1251): B's calls a row each, this one ringing
       here, audio, its caller said
    b  B answers, in binary; A lists the call up, in words and in binary -- B
       losing its answer's first saying (FZN_TUNE_LOSE_ANSWER, sec 1498), so
       A goes up from the answer said again
    c  A sends a frame; B reads it back, the same bytes, stream, number and time
    d  B sends one back; A reads it
    e  A sends video frames 1, 2, 4 and 5: B measures four received and one lost,
       and reports it, and A reads it (`get call ID quality`, sec 1021)
    e2 a frame stamped with A's client's clock comes back in B's report, its AT and
       how long B held it, and the client reads the round trip (sec 1026)
    k2 each end's call history (`list call history NAME`, sec 1255) holds f's
       call answered and k's unanswered -- out and no-answer at A, in and
       missed at B -- newest first, in words and in binary alike, the seventh
       field `-`, DIRECTION saying who rang a call of two (sec 2054) -- and
       every call held still listed, twenty rows within one reply
    f  A hangs up, in binary; B holds the call no more, and B's subscriber was
       told so; why it ended said in binary as in words, and a call nobody
       holds refused in words
    g  B rings A at once, then A B, three times each way: each rung end holds the
       call ringing in, and names the other end's user as the fourth field of
       `list call` (sec 1040), as the ringing end names the user it rang, and
       nobody else rung (the seventh field `-`, sec 2054); the
       caller hangs up and the callee holds it no more. A ring said once and lost
       was a call never rung (sec 1039): fuzzypickles saw one in three missed
    y  the call over, whichever end asked the session it ran in asks another, made
       with keys of its own, and lets the call's go (sec 2243); the next call
       rings in it
    x  A and B ring each other at once; A answers B's, every word of the answer lost
       but what B's ring said again brings (sec 2236): A's own ring ends at both
       ends as `crossed`, and neither keeps it in its history (sec 1997)
    i  B rings A and is stopped while ringing: A drops the call within seconds, not
       45; A rings B, gone, listed `unreached` while it rings (sec 1997), and
       drops it as unreachable (sec 1062)
    i2 A rings B, B answers and is stopped: A ends the call up as `gone`, not
       `ended` (sec 1997)
    u  a call up whose window at B dies, B's host still there: ended by B after
       its time (6 s here, 30 otherwise) as `unattended`, and at A as hung up, where
       it stood for ever and A's microphone with it; the same call stood while B's
       client read it, and before any client carried it at all (sec 2151)
    j  B started again and rung, so A holds a session with it; B restarted, and A
       rings it at once: B holds the ring within 12 s. A restarted host keeps none
       of its sessions, and rings said on one it forgot were lost (sec 1072)
    k  B sets its ring time to 5 s; A rings it and nobody answers: B ends the call
       no-answer at 5 s and tells A, which ends it no-answer -- not 45 s, nor
       gone for RINGING stopping (sec 1073); `get call ID` then answers `ok ended
       no-answer` at both ends, and phase l's `ok ended busy` (sec 1082)
    l  B lets a user ring twice, one more a day; A rings twice, held, then a third
       time: A's call ends busy within 4 s, before B's ring time, and B never holds
       it (sec 1074)
    w  `fuzznet call-watch` on B's socket, a phone's daemon service's watcher:
       with no host there at the start it ends with status 1; started before a,
       it says `ring ID audio ada` for a's call and `quiet` once nothing rings,
       outlives B stopped in i and restarted in j, and says each ring of j and l -- a
       host that goes away is waited for, as fuzzypickles' `fzp-gui --watch`
       relies on (sec 1703)
    w2 A rings B twice: A hangs up the first, and call-watch says `missed ID
       hung-up ada`, then `over ID`, and no `quiet` with the second ringing on; B
       answers the second, and it says `over ID` then `quiet` (sec 2096)

Against a daemon that takes no call's word from a session, a never rings; against
one whose asked session is dropped when the other host's frame comes, b is never
heard at A.

BOUNDED FROM INSIDE as live_rejoin.py is, whose daemon handling this reuses: one
deadline, each daemon in its own process group, and every daemon checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_groups import PREKEY_HOST  # noqa: E402
from live_rejoin import command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402
from live_events import subscriber  # noqa: E402
from live_rpc import binary  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 720.0

WAIT = 20.0
HOSTS_S = 200.0
HOSTS_RE = re.compile(r"contact pass: \d+ contact\(s\) asked, \d+ kept from members, \d+ "
                      r"paired, ([1-9]\d*) host\(s\) to deliver to")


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


def rows(sock):
	"""`list call` as ID -> its fields."""
	got = ask(sock, "list call").split()
	return {r.split(",")[0]: r.split(",") for r in got[2:]} if got[:1] == ["ok"] else {}


def frames(sock, call):
	got = ask(sock, "list frame %s" % call).split()
	return got[3:] if got[:1] == ["ok"] else []



# A CALL'S MEDIA CHANNEL, sec 1113: two bytes of length, then the call message;
# MEDIA_OPEN is kind 128, a whole frame MEDIA 129.
def media_open(path, call):
	s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
	s.settimeout(10.0)
	s.connect(path)
	msg = bytes([18, 128]) + bytes.fromhex(call)
	s.sendall(len(msg).to_bytes(2, "big") + msg)
	head = recv_exact(s, 2)
	answer = recv_exact(s, int.from_bytes(head, "big"))
	if answer[:2] != bytes([19, 0]):
		raise failed("e3: a channel's asking answered %r" % answer)
	return s


def media_send(s, call, stream, seq, at, media):
	msg = (bytes([18, 129]) + bytes.fromhex(call) + bytes([stream]) + (0).to_bytes(2, "big")
	       + seq.to_bytes(4, "big") + at.to_bytes(4, "big") + media)
	s.sendall(len(msg).to_bytes(2, "big") + msg)


def media_recv(s, within):
	"""The next whole frame on the channel: (stream, seq, at, from, media), or None."""
	s.settimeout(within)
	try:
		head = recv_exact(s, 2)
		msg = recv_exact(s, int.from_bytes(head, "big"))
	except (socket.timeout, OSError):
		return None
	if msg[:2] != bytes([18, 129]):
		return None
	body = msg[10:]
	return (body[0], int.from_bytes(body[3:7], "big"), int.from_bytes(body[7:11], "big"),
	        int.from_bytes(body[1:3], "big"), body[11:])


def recv_exact(s, n):
	out = b""
	while len(out) < n:
		more = s.recv(n - len(out))
		if not more:
			raise OSError("the channel closed")
		out += more
	return out

class watcher:
	"""`fuzznet call-watch` on SOCK, its lines read as they come."""

	def __init__(self, cli, sock):
		self.lines = []
		self.lock = threading.Lock()
		self.proc = subprocess.Popen([cli, "call-watch", "--node-socket", sock],
		                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, preexec_fn=live_trim.goes_with_us)
		threading.Thread(target=self.read, daemon=True).start()

	def read(self):
		for line in self.proc.stdout:
			with self.lock:
				self.lines.append(line.rstrip("\n"))

	def said(self):
		with self.lock:
			return list(self.lines)

	def stop(self):
		if self.proc.poll() is None:
			self.proc.kill()
		self.proc.wait(timeout=10)


def main(argv):
	if len(argv) != 3:
		print("usage: live_call.py PATH_TO_FUZZNETD PATH_TO_FUZZNET", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2])
	watch = None

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(48600, 4, 300, 2)
	port = {"a": str(base), "b": str(base + 1)}
	started = {}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		try:
			keys = {}
			for who in port:
				os.mkdir(dirs[who])
				command(run, ["--fuzznet-dir=" + dirs[who], "--new-root"], None)
				keys[who] = command(run, ["--fuzznet-dir=" + dirs[who], "--prekey"],
				                    None)[PREKEY_HOST]
			# w: NO HOST AT THE START, and call-watch ends with status 1 at once:
			# fzp-gui --watch tells that from a host that went away.
			try:
				r = subprocess.run([cli, "call-watch", "--node-socket", socks["b"]],
				                   capture_output=True, text=True, timeout=10)
			except subprocess.TimeoutExpired:
				raise failed("w: call-watch with no host there still ran 10 s on")
			if r.returncode != 1:
				raise failed("w: call-watch with no host there ended %d: %r"
				             % (r.returncode, r.stdout + r.stderr))
			print("livecheck: w: call-watch with no host there ended with status 1")
			for who in port:
				# A LOSES EACH SAYING OF ITS ANSWERS but what a ring brings, sec 2236
				# (phase x). B LOSES ITS ANSWER'S FIRST SAYING, sec 1498, in the fault
				# build: phase b's call goes up from the repeat alone.
				os.environ["FZN_TUNE_SESSION_OLD_MS"] = "4000"
				os.environ["FZN_TUNE_LOSE_ANSWER"] = "2" if who == "a" else "1"
				if who == "b":
					# AND CLOSES A CHANNEL nobody reads sooner than 15 s (e7).
					os.environ["FZN_TUNE_MEDIA_FULL_MS"] = "6000"
				started[who] = daemon(run, who, dirs[who], socks[who],
				                      extra=["--udp-port=" + port[who]])
				os.environ.pop("FZN_TUNE_SESSION_OLD_MS", None)
				os.environ.pop("FZN_TUNE_LOSE_ANSWER", None)
				os.environ.pop("FZN_TUNE_MEDIA_FULL_MS", None)
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")
			card = ask(socks["b"], "get card bea")
			if not card.startswith("ok FZC1:"):
				raise failed("b: get card answered %r" % card)
			got = ask(socks["a"], "add contact bea " + card.split(" ", 1)[1].strip())
			if got.strip() != "ok " + keys["b"]:
				raise failed("a: add contact answered %r" % got)
			until("b never kept A's request",
			      lambda: ask(socks["b"], "grant request %s ada" % keys["a"]) == "ok", 30.0)
			for who in ("a", "b"):
				started[who].wait_for(HOSTS_RE, "%s holding the other's host" % who.upper(),
				                      within=HOSTS_S)

			# a: A RINGS B, and a client of B's subscribed to its events hears it.
			heard_b = subscriber(socks["b"], "b's events")
			watch = watcher(cli, socks["b"])
			until("w: call-watch never asked B", lambda: watch.proc.poll() is not None
			      or ask(socks["b"], "list call").startswith("ok"))
			if watch.proc.poll() is not None:
				raise failed("w: call-watch ended %d against B: %r" % (watch.proc.returncode, watch.said()))
			if heard_b.first != "ok events":
				raise failed("a: B's `get events` answered %r" % heard_b.first)
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("a: add call answered %r" % rung)
			call = rung[1]
			began = time.monotonic()
			until("a: B never held the call ringing in",
			      lambda: calls(socks["b"]).get(call) == "ringing-in")
			print("livecheck: a: A rang B, and B holds the call ringing in after %.1f s"
			      % (time.monotonic() - began))
			# `event call ID`, sec 1043: the id alone -- once with a word after it,
			# which an event's name may not carry, and refused unsent.
			if "event call %s" % call not in heard_b.lines_within(3.0):
				raise failed("a: B's subscriber never heard `event call %s`" % call)
			print("livecheck: a: and B's subscriber heard `event call ID`")
			until("w: call-watch never said a's ring",
			      lambda: "ring %s audio ada" % call in watch.said(), 10.0)
			print("livecheck: w: call-watch said `ring ID audio ada`")
			# a2: THE SAME IN BINARY, sec 1251: B's calls a row each, this one
			# ringing here, audio, its caller's user said.
			got = binary(socks["b"], bytes([0x12, 0x82]) + bytes(8))
			held = [r for r in got if r[:2] == bytes([0x12, 0x83]) and r[2:10].hex() == call]
			if len(held) != 1 or held[0][10:13] != bytes([1, 1, 1]) or got[-1][:2] != bytes([0x13, 0]):
				raise failed("a2: B's calls in binary answered %r" % got)
			print("livecheck: a2: B's calls in binary: this one ringing here, audio, its caller said")

			# b: B ANSWERS.
			# IN BINARY, sec 1251: answered by its id.
			got = binary(socks["b"], bytes([0x12, 0x86]) + bytes.fromhex(call) + bytes([2]))
			if got != [bytes([0x13, 0, 0])]:
				raise failed("b: B's answer in binary answered %r" % got)
			until("b: A never held the call up", lambda: calls(socks["a"]).get(call) == "up")
			got = binary(socks["a"], bytes([0x12, 0x82]) + bytes(8))
			if not any(r[:2] == bytes([0x12, 0x83]) and r[2:10].hex() == call and r[10] == 3 for r in got):
				raise failed("b: A's calls in binary did not hold the call up: %r" % got)
			print("livecheck: b: B answered in binary, and A holds the call up, said so in binary too")

			# c: A SENDS A FRAME, d: B ONE BACK.
			# FROM, sec 1024: the caller 0, the callee its one participant, 1.
			for frm, to, media, seq, number in (("a", "b", "c0ffee", 7, 0),
			                                   ("b", "a", "0b0e", 9, 1)):
				said = ask(socks[frm], "add frame %s 1 %d 1234 0 1 %s" % (call, seq, media))
				if said not in ("ok sent", "ok lost"):
					raise failed("%s: add frame answered %r" % (frm, said))
				want = "1,%d,1234,0,1,%s,%d" % (seq, media, number)
				until("%s: never read %s's frame" % (to.upper(), frm.upper()),
				      lambda: want in frames(socks[to], call))
				print("livecheck: %s: %s sent a frame, and %s read it back the same"
				      % ("c" if frm == "a" else "d", frm.upper(), to.upper()))

			# d2: A FRAME BY ASKING, IN BINARY, sec 1990: A sends one as FRAME_ADD
			# (137), answered FRAME_SAID (138) and ok; B reads the frames kept in
			# binary (FRAMES 139), FRAMES_ROW then a FRAME_ROW each, and finds it
			# as its `list frame` does.
			msg = (bytes([0x12, 0x89]) + bytes.fromhex(call) + bytes([1]) + (11).to_bytes(4, "big")
			       + (1300).to_bytes(4, "big") + (0).to_bytes(2, "big") + (1).to_bytes(2, "big")
			       + bytes.fromhex("f00d"))
			got = binary(socks["a"], msg)
			if len(got) != 2 or got[0][:2] != bytes([0x12, 0x8a]) or got[0][10] not in (0, 1) \
			   or got[1] != bytes([0x13, 0, 0]):
				raise failed("d2: A's frame in binary answered %r" % got)
			until("d2: B never read A's binary frame by its verb",
			      lambda: "1,11,1300,0,1,f00d,0" in frames(socks["b"], call))

			def binary_frames(sock):
				got = binary(sock, bytes([0x12, 0x8b]) + bytes.fromhex(call) + bytes(8))
				if not got or got[0][:2] != bytes([0x12, 0x8c]) or got[-1] != bytes([0x13, 0, 0]):
					raise failed("d2: the frames in binary answered %r" % got)
				out = []
				for r in got[1:-1]:
					if r[:2] != bytes([0x12, 0x8d]):
						raise failed("d2: a frame row in binary was %r" % r)
					b = r[10:]
					out.append("%d,%d,%d,%d,%d,%s,%d" % (b[0], int.from_bytes(b[3:7], "big"),
					                                      int.from_bytes(b[7:11], "big"),
					                                      int.from_bytes(b[11:13], "big"),
					                                      int.from_bytes(b[13:15], "big"), b[15:].hex(),
					                                      int.from_bytes(b[1:3], "big")))
				return out
			said, got = frames(socks["b"], call), binary_frames(socks["b"])
			if "1,11,1300,0,1,f00d,0" not in got or got != said:
				raise failed("d2: B's frames in binary %r against its verb's %r" % (got, said))
			print("livecheck: d2: A sent a frame in binary, and B read the frames in binary as its verb does")

			# d1: NUMBERS PAST THEIR FIELDS REFUSED, sec 1444: a stream of 257 was
			# stream 1 on the wire, a piece of 65536 piece 0, "7x" was 7.
			for bad in ("257 1 1234 0 1", "1 1 1234 65536 65537", "1 7x 1234 0 1",
			            "1 4294967296 1234 0 1", "1 -1 1234 0 1"):
				said = ask(socks["a"], "add frame %s %s ab" % (call, bad))
				if not said.startswith("malformed add frame"):
					raise failed("d1: add frame %s answered %r" % (bad, said))
			print("livecheck: d1: A refused five frames whose numbers overrun their fields")

			# e: QUALITY, sec 1021: A sends video frames 1, 2, 4 and 5; B measures four
			# received and one lost, and reports it, which A reads as what it sent.
			for seq in (1, 2, 4, 5):
				said = ask(socks["a"], "add frame %s 2 %d %d 0 1 ab" % (call, seq, 2000 + 40 * seq))
				if said not in ("ok sent", "ok lost"):
					raise failed("e: add frame answered %r" % said)
			until("e: B never measured four received and one lost",
			      lambda: any(r.startswith("2,received,4,1,")
			                  for r in ask(socks["b"], "get call %s quality" % call).split()[1:]))
			until("e: A never read B's report of its video",
			      lambda: any(r.startswith("2,sent,4,1,")
			                  for r in ask(socks["a"], "get call %s quality" % call).split()[1:]))
			print("livecheck: e: B measured A's video, 4 received and 1 lost, and A reads it")
			# e4: THE MEASURES IN BINARY, sec 1990: QUALITY (142), a QUALITY_ROW
			# (143) a stream and way, as `get call ID quality` says them.
			got = binary(socks["b"], bytes([0x12, 0x8e]) + bytes.fromhex(call) + bytes(2))
			if not got or got[-1] != bytes([0x13, 0, 0]) \
			   or not any(r[:2] == bytes([0x12, 0x8f]) and r[10] == 2 and r[11] == 2
			              and int.from_bytes(r[12:16], "big") == 4 and int.from_bytes(r[16:20], "big") == 1
			              for r in got[:-1]):
				raise failed("e4: B's measures in binary answered %r" % got)
			print("livecheck: e4: B's measures of A's video read in binary, 4 received and 1 lost")

			# e1: THE MARKS ARRIVED, secs 1111-1112: B received A's audio frame (c)
			# marked EF and its video frames (e) marked AF41, as B's own socket
			# reports them -- the mark checked at the far end, not at the sender.
			marks = ask(socks["b"], "get marks").split()
			if marks[:1] != ["ok"] or len(marks) != 5 or int(marks[1]) < 1 or int(marks[2]) < 4:
				raise failed("e1: B's get marks answered %r: not 1 EF and 4 AF41" % marks)
			print("livecheck: e1: B received %s datagrams marked EF and %s AF41" % (marks[1], marks[2]))

			# e3: A WHOLE FRAME ON A HELD CHANNEL, sec 1113: each end opens one for
			# the call; A writes a 5000-byte video frame whole -- six pieces on the
			# wire -- and B's channel gives it back whole, as A sent it.
			chan = {who: media_open(socks[who], call) for who in ("a", "b")}
			try:
				big = bytes((i * 7 + 1) & 0xff for i in range(5000))
				media_send(chan["a"], call, 2, 31, 4321, big)
				got = media_recv(chan["b"], 15.0)
				if not got or got[:3] != (2, 31, 4321) or got[4] != big:
					raise failed("e3: B's channel gave %r, not A's 5000-byte frame whole"
					             % (got[:4] if got else got,))
			finally:
				for c in chan.values():
					c.close()
			print("livecheck: e3: A wrote a 5000-byte frame on its channel, and B's gave it whole")

			# e5: A SCREEN'S FRAMES, sec 2182, stream 3: whole on B's channel as
			# any, and none among the last words `list frame` keeps, which are the
			# sound's: a word sent before a hundred of them is still there after.
			chan = {who: media_open(socks[who], call) for who in ("a", "b")}
			try:
				if not ask(socks["a"], "add frame %s 0 77 0 0 1 5b5b" % call).startswith("ok"):
					raise failed("e5: A's word of sound was not sent")
				kept = lambda: ask(socks["b"], "list frame %s" % call).split()
				last_kept = lambda: ask(socks["b"], "list frame %s %d" % (call, int(kept()[1]) - 1))
				until("e5: B never had A's word of sound", lambda: "5b5b" in last_kept())
				total = kept()[1]
				tile = bytes((i * 11 + 3) & 0xff for i in range(5000))
				got = 0
				for n in range(100):
					media_send(chan["a"], call, 3, n, n, tile)
					if n % 20 != 19:
						time.sleep(0.02)
						continue
					# READ AS IT GOES, as a window does: the channel holds some
					# forty of them.
					one = media_recv(chan["b"], 5.0)
					while one is not None:
						got += one[0] == 3 and one[4] == tile
						one = None if one[1] == n else media_recv(chan["b"], 2.0)
				if got < 80:
					raise failed("e5: B's channel gave %d of A's 100 screen frames whole" % got)
				if kept()[1] != total or "5b5b" not in last_kept():
					raise failed("e5: a screen's frames are kept among the sound's words: %s, then %s"
					             % (total, kept()[1]))
				# e6: A CHANNEL NOT READ while more of a screen comes than it holds
				# stands, what was too much let go: read on, a frame sent after is
				# there. So is a channel that the sound and the camera found full.
				full_at = time.monotonic()
				for n in range(100, 700):
					media_send(chan["a"], call, 3, n, n, tile)
					time.sleep(0.004)
				for n in range(5):
					media_send(chan["a"], call, 1, n, n, bytes(160))
					media_send(chan["a"], call, 2, n, n, bytes(4000))
				time.sleep(1.0)
				held = 0
				while True:
					one = media_recv(chan["b"], 1.0)
					if one is None:
						break
					held += 1
				if held >= 595:
					raise failed("e6: B's channel held all of %d frames: nothing was proved" % held)
				media_send(chan["a"], call, 3, 9999, 1, tile)
				one = media_recv(chan["b"], 5.0)
				if not one or one[1] != 9999:
					raise failed("e6: B's channel, not read for a while, was closed: %r" % (one and one[:4],))
				# e7: FULL AGAIN, long after it was first: how long is counted from
				# when it was last read, so it stands. And one full for as long as a
				# window that hangs is closed (FZN_TUNE_MEDIA_FULL_MS), not kept for
				# good: read then, it ends after what it held.
				time.sleep(max(0.0, full_at + 7.5 - time.monotonic()))
				for n in range(120):
					media_send(chan["a"], call, 3, 20000 + n, 1, tile)
					time.sleep(0.004)
				media_send(chan["a"], call, 1, 20500, 1, bytes(160))
				time.sleep(0.5)
				held_again = 0
				while media_recv(chan["b"], 1.0) is not None:
					held_again += 1
				media_send(chan["a"], call, 1, 20999, 1, bytes(160))
				one = media_recv(chan["b"], 5.0)
				if held_again >= 121 or not one or one[1] != 20999:
					raise failed("e7: a channel full twice, and read between, was closed: %d held, then %r"
					             % (held_again, one and one[:4]))
				for n in range(120):
					media_send(chan["a"], call, 3, 21000 + n, 1, tile)
					time.sleep(0.004)
				for n in range(40):
					media_send(chan["a"], call, 1, 22000 + n, 1, bytes(160))
					time.sleep(0.2)
				chan["b"].settimeout(5.0)
				left = 0
				try:
					while True:
						left += len(recv_exact(chan["b"], int.from_bytes(recv_exact(chan["b"], 2), "big"))) > 0
				except socket.timeout:
					raise failed("e7: a channel nobody read for 8 s, of 6 allowed, is still open: %d held" % left)
				except OSError:
					pass
			finally:
				for c in chan.values():
					c.close()
			print("livecheck: e5: a screen's frames came whole, %d of 100, and left the sound's words" % got)
			print("livecheck: e6: a channel not read stood, %d of 600 held, the rest let go" % held)
			print("livecheck: e7: full again it stood; full for 6 s it was closed, %d held" % left)

			# e2: THE ROUND TRIP, sec 1026: a frame stamped with this client's own
			# clock; B's report of it carries its AT back and how long B held it, and
			# this clock's now less both is the round trip -- no clock of B's in it.
			def ms():
				return int(time.monotonic() * 1000) & 0xffffffff
			stamp = ms()
			said = ask(socks["a"], "add frame %s 2 6 %d 0 1 ab" % (call, stamp))
			if said not in ("ok sent", "ok lost"):
				raise failed("e2: add frame answered %r" % said)
			row = until("e2: A never read B's report of the stamped frame",
			            lambda: next((r for r in ask(socks["a"], "get call %s quality" % call)
			                          .split()[1:]
			                          if r.startswith("2,sent,") and r.split(",")[5] == str(stamp)),
			                         None))
			# ASKED AGAIN 1.5 s on: HELD has grown by the wait, so the trip is the same,
			# where a HELD not carried, or not grown here, would read 1.5 s and more.
			time.sleep(1.5)
			row = next(r for r in ask(socks["a"], "get call %s quality" % call).split()[1:]
			           if r.startswith("2,sent,"))
			trip = ms() - int(row.split(",")[5]) - int(row.split(",")[6])
			# -1 IS ROUNDING: the client's clock and the daemon's HELD are each
			# whole ms, truncated apart, so a trip under one reads -1 now and then
			# (sec 1064: one gate run in several).
			if row.split(",")[5] != str(stamp) or not -1 <= trip < 1000:
				raise failed("e2: a round trip of %d ms, from %r" % (trip, row))
			print("livecheck: e2: A's client reads the round trip off B's report: %d ms" % trip)

			# f: A HANGS UP. What B's subscriber heard before -- B's own answer among
			# it -- read and set aside first, so only the end can pass.
			heard_b.lines_within(1.0)
			got = binary(socks["a"], bytes([0x12, 0x86]) + bytes.fromhex(call) + bytes([4]))
			if got != [bytes([0x13, 0, 0])]:
				raise failed("f: A's hang-up in binary answered %r" % got)
			until("f: B still held the call", lambda: call not in calls(socks["b"]))
			until("w: call-watch never said `quiet` once nothing rang",
			      lambda: "quiet" in watch.said(), 10.0)
			# WHY IT ENDED, in binary as in words; and a call nobody holds
			# refused in words, never as malformed.
			said = ask(socks["b"], "get call %s" % call)
			got = binary(socks["b"], bytes([0x12, 0x84]) + bytes.fromhex(call))
			if not said.startswith("ok ended ") or len(got) != 2 or got[0][:2] != bytes([0x12, 0x85]) \
			   or got[0][11:11 + got[0][10]].decode() != said[9:] or got[1][:2] != bytes([0x13, 0]):
				raise failed("f: why B's call ended, in binary %r against %r" % (got, said))
			got = binary(socks["b"], bytes([0x12, 0x86]) + bytes(8) + bytes([2]))
			if len(got) != 1 or got[0][:2] != bytes([0x13, 3]) or len(got[0]) < 4:
				raise failed("f: answering a call nobody holds, in binary, answered %r" % got)
			if "event call %s" % call not in heard_b.lines_within(3.0):
				raise failed("f: B's subscriber never heard the call end")
			heard_b.close()
			if call in calls(socks["a"]):
				raise failed("f: A still holds the call it hung up")
			print("livecheck: f: A hung up, and neither holds the call")

			# h: A'S LEGS LOGGED, sec 1053 and 1075: `metric/log/leg` set, each leg A
			# measured is said under metric/leg -- B's among them, from the call.
			expect(socks["a"], "a", "set setting host metric/log/leg 10", "ok")
			started["a"].wait_for(re.compile(r"metric/leg .*127\.0\.0\.1:%s," % port["b"]),
			                      "A logging its leg to B under metric/leg", within=30.0)
			print("livecheck: h: A logs its leg to B under metric/leg")
			# AND ITS METER, sec 1054: the families that carried anything, each
			# FAMILY,UP,DOWN,RATE_UP,RATE_DOWN,PEERS.
			expect(socks["a"], "a", "set setting host metric/log/meter 10", "ok")
			started["a"].wait_for(re.compile(r"metric/meter .*[a-z-]+,\d+,\d+,\d+,\d+,\d+"),
			                      "A logging its meter under metric/meter", within=30.0)
			print("livecheck: h: and its meter under metric/meter")

			# g: RUNG BOTH WAYS, each right after the last is gone.
			for frm, to, name in (("b", "a", "ada"), ("a", "b", "bea")) * 3:
				rung = ask(socks[frm], "add call %s audio" % name).split()
				if len(rung) != 2 or rung[0] != "ok":
					raise failed("g: %s's add call answered %r" % (frm.upper(), rung))
				began = time.monotonic()
				row = until("g: %s never held %s's ring" % (to.upper(), frm.upper()),
				            lambda: rows(socks[to]).get(rung[1], [None, None])[1] == "ringing-in"
				            and rows(socks[to])[rung[1]])
				# A FIFTH FIELD, the group whose call it is, `-` for one of its
				# own (sec 1984); a sixth, whether the other end said it rings
				# there (sec 1997), `reached` at the callee always.
				# A SEVENTH, who else is rung (sec 2054): nobody, in a call of two.
				if len(row) != 7 or row[3] != keys[frm] or row[4] != "-" or row[5] != "reached" \
				   or row[6] != "-":
					raise failed("g: %s's row for %s's ring names %r, not %s" % (
					             to.upper(), frm.upper(), row, keys[frm]))
				mine = until("g: %s's ring never said reached" % frm.upper(),
				             lambda: (rows(socks[frm]).get(rung[1]) or [""] * 6)[5] == "reached"
				             and rows(socks[frm])[rung[1]], 5.0)
				if len(mine) != 7 or mine[3] != keys[to] or mine[4] != "-" or mine[6] != "-":
					raise failed("g: %s's row for its ring names %r, not %s" % (
					             frm.upper(), mine, keys[to]))
				expect(socks[frm], frm, "set call %s hangup" % rung[1], "ok")
				until("g: %s still held the call %s hung up" % (to.upper(), frm.upper()),
				      lambda: rung[1] not in calls(socks[to]))
				print("livecheck: g: %s rang %s, heard after %.1f s, named either end, hung up"
				      % (frm.upper(), to.upper(), time.monotonic() - began))

			# x: RUNG EACH OTHER AT ONCE, sec 1997 (fuzzypickles' media walk): A
			# and B ring each other; A answers B's ring, and A's own ring to B
			# ends at both ends as crossed -- not ringing on inside the call they
			# have -- and neither keeps it in its history, as missed or as
			# unanswered.
			ours = ask(socks["a"], "add call bea audio").split()
			theirs = ask(socks["b"], "add call ada audio").split()
			if len(ours) != 2 or ours[0] != "ok" or len(theirs) != 2 or theirs[0] != "ok":
				raise failed("x: the two rings answered %r and %r" % (ours, theirs))
			until("x: A never held B's ring", lambda: calls(socks["a"]).get(theirs[1]) == "ringing-in")
			until("x: B never held A's ring", lambda: calls(socks["b"]).get(ours[1]) == "ringing-in")
			expect(socks["a"], "a", "set call %s answer" % theirs[1], "ok")
			for who in ("a", "b"):
				until("x: %s still held more than the call up: %r" % (who.upper(), calls(socks[who])),
				      lambda: calls(socks[who]) == {theirs[1]: "up"}, 10.0)
				got = ask(socks[who], "get call %s" % ours[1]).strip()
				if got != "ok ended crossed":
					raise failed("x: %s's get call of the crossed ring answered %r" % (who.upper(), got))
			expect(socks["a"], "a", "set call %s hangup" % theirs[1], "ok")
			until("x: B still held the call A hung up", lambda: theirs[1] not in calls(socks["b"]))
			for who, name in (("a", "bea"), ("b", "ada")):
				got = ask(socks[who], "list call history %s" % name).split()
				if got[:1] != ["ok"] or any(r.startswith(ours[1] + ",") for r in got[2:]) \
				   or not any(r.startswith(theirs[1] + ",") and r.split(",")[3] == "answered" for r in got[2:]):
					raise failed("x: %s's history kept the crossed ring, or not the call: %r" % (who.upper(), got))
			print("livecheck: x: A and B rang each other; A answered, and its own ring ended crossed at both, in no history")

			# y: THE CALL'S KEYS LET GO, sec 2243. The asker is whichever end the session was
			# asked by, so either log may have it.
			def since(what):
				return {who: len(re.findall(what, started[who].log())) for who in ("a", "b")}

			anew = r"asked anew, so that the keys of the call it carried are let go"
			alone = r"asked and granted, its keys made for it alone"
			gone = r"(says nothing in either session|speaks in the session after it): the keys of the one left are let go"
			until("y: no end asked a session anew after a call", lambda: any(since(anew).values()), 15.0)
			asker = [who for who, n in since(anew).items() if n][0]
			until("y: %s was never granted another" % asker.upper(),
			      lambda: re.search(anew + r".*?" + alone, started[asker].log(), re.S), 15.0)
			until("y: %s kept the keys of the session it replaced" % asker.upper(), lambda: since(gone)[asker], 20.0)
			rung = ask(socks[asker], "add call %s audio" % ("bea" if asker == "a" else "ada")).split()
			to = "b" if asker == "a" else "a"
			until("y: no ring reached %s in the new session" % to.upper(),
			      lambda: calls(socks[to]).get(rung[1]) == "ringing-in", 10.0)
			expect(socks[asker], asker, "set call %s hangup" % rung[1], "ok")
			until("y: %s still held the call hung up" % to.upper(), lambda: rung[1] not in calls(socks[to]))
			print("livecheck: y: the calls over, %s asked a session with keys of its own, let the old ones go, and rang in it"
			      % asker.upper())

			# i: RINGING IS A STATE BOTH ENDS CHECK, sec 1062. B rings A and is stopped
			# while it rings: A, ringing in, drops the call within a few seconds of
			# B's rings stopping, where it rang on for 45. Then A rings B, gone: no
			# RINGING ever comes, and A drops it as unreachable.
			rung = ask(socks["b"], "add call ada audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("i: B's add call answered %r" % rung)
			until("i: A never held B's ring", lambda: calls(socks["a"]).get(rung[1]) == "ringing-in")
			started.pop("b").stop()
			began = time.monotonic()
			until("i: A still rang 8 s after B was stopped",
			      lambda: rung[1] not in calls(socks["a"]), 8.0)
			print("livecheck: i: B stopped while ringing, A dropped the call after %.1f s"
			      % (time.monotonic() - began))
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("i: A's add call answered %r" % rung)
			began = time.monotonic()
			# NOT REACHED, said while it rings (sec 1997): no RINGING has come.
			time.sleep(3.0)
			row = rows(socks["a"]).get(rung[1])
			if not row or len(row) != 7 or row[5] != "unreached" or row[6] != "-":
				raise failed("i: A's ring to B, gone, listed %r, not unreached" % row)
			until("i: A still rang B, gone, after 50 s",
			      lambda: rung[1] not in calls(socks["a"]), 50.0)
			print("livecheck: i: A rang B, gone, and dropped it as unreachable after %.1f s"
			      % (time.monotonic() - began))

			# j: A RING TO A HOST RESTARTED, sec 1072. B back, rung once so A holds a
			# session with it; B restarted, and A's next ring said at once.
			def ring_reaches(phase, within):
				rung = ask(socks["a"], "add call bea audio").split()
				if len(rung) != 2 or rung[0] != "ok":
					raise failed("%s: A's add call answered %r" % (phase, rung))
				began = time.monotonic()
				until("%s: B never held A's ring" % phase,
				      lambda: calls(socks["b"]).get(rung[1]) == "ringing-in", within)
				took = time.monotonic() - began
				# w: call-watch says each such ring, B restarted or not.
				until("w: call-watch never said %s's ring" % phase,
				      lambda: any(line.startswith("ring %s " % rung[1]) for line in watch.said()), 10.0)
				expect(socks["a"], "a", "set call %s hangup" % rung[1], "ok")
				until("%s: B still held the call A hung up" % phase,
				      lambda: rung[1] not in calls(socks["b"]))
				return took

			started["b"] = daemon(run, "b", dirs["b"], socks["b"],
			                      extra=["--udp-port=" + port["b"]])
			took = ring_reaches("j", 40.0)
			print("livecheck: j: B started again, A's ring held after %.1f s" % took)
			started.pop("b").stop()
			started["b"] = daemon(run, "b", dirs["b"], socks["b"],
			                      extra=["--udp-port=" + port["b"]])
			took = ring_reaches("j", 12.0)
			print("livecheck: j: B restarted, A's next ring held after %.1f s" % took)
			# w: B STOPPED IN i AND STARTED TWICE IN j, and call-watch waited
			# for it each time, and says the ring the last B held.
			if watch.proc.poll() is not None:
				raise failed("w: call-watch ended %d when B went away: %r"
				             % (watch.proc.returncode, watch.said()[-5:]))
			print("livecheck: w: call-watch outlived B stopped and restarted, and said its next ring")

			# w2: EACH RING THAT STOPS SAID, sec 2096 (fuzzypickles 20261226T0536Z):
			# A rings B twice, both ringing in. A hangs up the first: call-watch
			# says `missed ID hung-up ada` and then `over ID`, and no `quiet`, the
			# second ringing on. B answers the second here: `over ID`, then
			# `quiet`. Until then a ring that stopped while another rang was never
			# said, and a phone's service showed a call answered on the desktop
			# as ringing still.
			two = []
			for _ in range(2):
				rung = ask(socks["a"], "add call bea audio").split()
				if len(rung) != 2 or rung[0] != "ok":
					raise failed("w2: A's add call answered %r" % rung)
				two.append(rung[1])
			for one in two:
				until("w2: B never held both of A's rings",
				      lambda: calls(socks["b"]).get(one) == "ringing-in", 20.0)
				until("w2: call-watch never said both rings",
				      lambda: any(line.startswith("ring %s " % one) for line in watch.said()), 10.0)
			before = len(watch.said())
			expect(socks["a"], "a", "set call %s hangup" % two[0], "ok")
			until("w2: call-watch never said `over` for the ring A hung up",
			      lambda: "over %s" % two[0] in watch.said()[before:], 15.0)
			time.sleep(3.0)
			after = watch.said()[before:]
			if "missed %s hung-up ada" % two[0] not in after \
			   or after.index("missed %s hung-up ada" % two[0]) > after.index("over %s" % two[0]):
				raise failed("w2: call-watch said %r: not `missed` before `over`" % after)
			if "quiet" in after or "over %s" % two[1] in after:
				raise failed("w2: call-watch said %r with the second call ringing on" % after)
			before = len(watch.said())
			got = binary(socks["b"], bytes([0x12, 0x86]) + bytes.fromhex(two[1]) + bytes([2]))
			if got != [bytes([0x13, 0, 0])]:
				raise failed("w2: B's answer in binary answered %r" % got)
			until("w2: call-watch never said `over` and `quiet` for the ring B answered",
			      lambda: watch.said()[before:][-2:] == ["over %s" % two[1], "quiet"], 15.0)
			if any(line.startswith("missed ") for line in watch.said()[before:]):
				raise failed("w2: call-watch said the call B answered missed: %r" % watch.said()[before:])
			expect(socks["a"], "a", "set call %s hangup" % two[1], "ok")
			until("w2: B still held the call A hung up", lambda: two[1] not in calls(socks["b"]))
			print("livecheck: w2: of two rings, call-watch said `missed` and `over` for the one hung up, "
			      "the other ringing on, and `over` then `quiet` for the one answered")

			# k: THE RECEIVER'S RING TIME, sec 1073.
			expect(socks["b"], "b", "set setting host call/ring 5s", "ok")
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("k: A's add call answered %r" % rung)
			until("k: B never held A's ring",
			      lambda: calls(socks["b"]).get(rung[1]) == "ringing-in")
			began = time.monotonic()
			until("k: A still rang B 12 s on, B ringing for 5",
			      lambda: rung[1] not in calls(socks["a"]), 12.0)
			took = time.monotonic() - began
			if took < 3.0:
				raise failed("k: A's call ended after %.1f s, before B's 5 s" % took)
			for who in ("a", "b"):
				started[who].wait_for(re.compile(r"call %s: no-answer" % rung[1]),
				                      "%s ending the call no-answer" % who.upper(), within=5.0)
			# AND A CLIENT ASKING WHY, sec 1082: both ends say it.
			for who in ("a", "b"):
				got = ask(socks[who], "get call %s" % rung[1]).strip()
				if got != "ok ended no-answer":
					raise failed("k: %s's get call answered %r, not why it ended" % (who.upper(), got))
			print("livecheck: k: B rang 5 s; both ended the call no-answer, A after %.1f s" % took)

			# k2: THE CALL HISTORY, sec 1255: each end keeps both calls in the
			# conversation's history, newest first -- k's unanswered, f's
			# answered -- from its own side.
			def history(who, name):
				got = ask(socks[who], "list call history %s" % name).split()
				if len(got) < 2 or got[0] != "ok":
					raise failed("k2: %s's call history answered %r" % (who.upper(), got))
				return [r.split(",") for r in got[2:]]
			for who, name, mine, theirs in (("a", "bea", "out", "no-answer"), ("b", "ada", "in", "missed")):
				h = history(who, name)
				byid = {r[0]: r for r in h}
				if not h or h[0][0] != rung[1] or h[0][1] != mine or h[0][3] != theirs \
				   or call not in byid or byid[call][1] != mine or byid[call][3] != "answered" \
				   or int(byid[call][5]) > 600 or [int(r[4]) for r in h] != sorted((int(r[4]) for r in h), reverse=True) \
				   or any(len(r) != 7 or r[6] != "-" for r in h):
					raise failed("k2: %s's history of %s is %r" % (who.upper(), name, h))
				# AND THE SAME IN BINARY: a past_row each, as the words say.
				got = binary(socks[who], bytes([0x12, 0x87]) + bytes(8) + bytes([len(name)]) + name.encode())
				words = {"answered": 1, "missed": 2, "declined": 3, "busy": 4, "no-answer": 5, "elsewhere": 6, "failed": 7}
				listed = [[r[2:10].hex(), "out" if r[10] == 1 else "in", str(r[11]),
				         next(k for k, v in words.items() if v == r[12]), str(int.from_bytes(r[13:21], "big")),
				         str(int.from_bytes(r[21:25], "big")),
				         r[26:58].hex() if len(r) == 58 and r[25] == 1 else "-"] for r in got[:-1]]
				if listed != h or got[-1][:2] != bytes([0x13, 0]):
					raise failed("k2: %s's history in binary %r against %r" % (who.upper(), listed, h))
			print("livecheck: k2: each end's history holds f's call answered and k's %s, "
			      "newest first, each from its own side" % "unanswered")
			# AND EVERY CONVERSATION'S IN ONE LIST, sec 2155: in words, each with
			# whose it is; past the newest; and in binary the same.
			for who, name in (("a", "bea"), ("b", "ada")):
				# AN ANSWER HOLDS WHAT IT HAS ROOM FOR: `ok TOTAL FROM SHOWN`, and on.
				all_calls, total = [], 1
				while len(all_calls) < total:
					got = ask(socks[who], "list call history from %d" % len(all_calls) if all_calls else "list call history").split()
					if len(got) < 5 or got[0] != "ok" or got[2] != str(len(all_calls)) or int(got[3]) != len(got) - 4:
						raise failed("k2: %s's calls with everybody past %d are %r" % (who.upper(), len(all_calls), got))
					total = int(got[1])
					all_calls += [r.split(",") for r in got[4:]]
				if len(all_calls) != total or any(len(r) != 8 for r in all_calls) \
				   or any(r not in [c[:7] for c in all_calls] for r in history(who, name)) \
				   or [int(r[4]) for r in all_calls] != sorted((int(r[4]) for r in all_calls), reverse=True):
					raise failed("k2: %s's calls with everybody are %r" % (who.upper(), all_calls))
				bins = binary(socks[who], bytes([0x12, 144]) + bytes(8) + (1).to_bytes(4, "big") + (2).to_bytes(2, "big"))
				if [r[2:10].hex() for r in bins[:-1]] != [r[0] for r in all_calls[1:3]] \
				   or [r[11:43].hex() for r in bins[:-1]] != [r[7].lstrip("@") for r in all_calls[1:3]] \
				   or bins[-1][:2] != bytes([0x13, 0]):
					raise failed("k2: %s's calls with everybody in binary are %r of %r" % (who.upper(), bins, all_calls))
			print("livecheck: k2: everybody's calls in one list, in words and in binary, and past the newest")

			def ring_b(rung):
				"""A rings B once more: 1 once B holds it, its id then in `rung`."""
				got = ask(socks["a"], "add call bea audio").split()
				if len(got) != 2 or got[0] != "ok":
					return 0
				rung[:] = got
				held_by = time.monotonic() + 8.0
				while time.monotonic() < held_by:
					if calls(socks["b"]).get(got[1]) == "ringing-in":
						return 1
					time.sleep(0.2)
				ask(socks["a"], "set call %s hangup" % got[1])
				return 0

			# i2: A CALL UP WHOSE OTHER END WENT, sec 1997 (fuzzypickles' media
			# walk: "ended -- ended"): A rings B, B answers, B is stopped; A
			# ends the call within 45 s, and says it ended as gone.
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("i2: A's add call answered %r" % rung)
			until("i2: B never held A's ring", lambda: calls(socks["b"]).get(rung[1]) == "ringing-in")
			expect(socks["b"], "b", "set call %s answer" % rung[1], "ok")
			until("i2: A never held the call up", lambda: calls(socks["a"]).get(rung[1]) == "up")
			started.pop("b").stop()
			began = time.monotonic()
			until("i2: A still held the call 45 s after B was stopped",
			      lambda: rung[1] not in calls(socks["a"]), 45.0)
			got = ask(socks["a"], "get call %s" % rung[1]).strip()
			if got != "ok ended gone":
				raise failed("i2: A's get call answered %r, not gone" % got)
			print("livecheck: i2: B stopped in a call, A ended it as gone after %.1f s"
			      % (time.monotonic() - began))
			os.environ["FZN_TUNE_CLIENT_GONE_MS"] = "6000"
			os.environ["FZN_TUNE_CLIENT_STAMP_LATE_MS"] = "3"
			try:
				started["b"] = daemon(run, "b", dirs["b"], socks["b"],
				                      extra=["--udp-port=" + port["b"]])
			finally:
				del os.environ["FZN_TUNE_CLIENT_GONE_MS"]
				del os.environ["FZN_TUNE_CLIENT_STAMP_LATE_MS"]

			# u: A WINDOW GONE FROM A CALL ITS HOST STILL ANSWERS FOR, sec 2151.
			def up_at_both(why):
				for who in ("a", "b"):
					if calls(socks[who]).get(rung[1]) != "up":
						raise failed("u: %s, and %s holds it no more: %r" % (why, who.upper(), ask(socks[who], "get call %s" % rung[1])))

			until("u: B, started again, was never rung", lambda: ring_b(rung), 60.0)
			expect(socks["b"], "b", "set call %s answer" % rung[1], "ok")
			until("u: A never held the call up", lambda: calls(socks["a"]).get(rung[1]) == "up")
			time.sleep(9.0)
			up_at_both("no client carried the call yet")
			for k in range(9):
				ask(socks["b"], "list frame %s" % rung[1])
				time.sleep(1.0)
			up_at_both("B's client read it each second for 9 s")
			# HELD AND NOTHING SENT: each pass stamps it, the clock moving on in between.
			held = media_open(socks["b"], rung[1])
			try:
				time.sleep(9.0)
				up_at_both("B's window held its media channel for 9 s")
			finally:
				held.close()
			began = time.monotonic()
			until("u: B's window gone, the call still stood after 20 s",
			      lambda: rung[1] not in calls(socks["b"]) and rung[1] not in calls(socks["a"]), 20.0)
			took = time.monotonic() - began
			said = [ask(socks[who], "get call %s" % rung[1]).strip() for who in ("b", "a")]
			if said != ["ok ended unattended", "ok ended hung-up"] or took < 3.0:
				raise failed("u: ended after %.1f s, B and A saying %r" % (took, said))
			print("livecheck: u: B's window gone from a call, its host there: ended after %.1f s, at A as hung up" % took)

			# l: RINGS GUARDED, sec 1074.
			expect(socks["b"], "b", "set setting host call/ring-burst 2", "ok")
			expect(socks["b"], "b", "set setting host call/ring-refill 1d", "ok")
			for _ in range(2):
				ring_reaches("l", 20.0)
			rung = ask(socks["a"], "add call bea audio").split()
			if len(rung) != 2 or rung[0] != "ok":
				raise failed("l: A's add call answered %r" % rung)
			began = time.monotonic()
			# BUSY IS SAID AT ONCE: within 4 s, before B's 5 s ring time (phase k) could
			# end the call as no-answer instead.
			until("l: A still rang B 4 s on, past B's two rings",
			      lambda: rung[1] not in calls(socks["a"]), 4.0)
			took = time.monotonic() - began
			if rung[1] in calls(socks["b"]):
				raise failed("l: B held a ring past its two")
			started["a"].wait_for(re.compile(r"call %s: busy" % rung[1]),
			                      "A ending the call busy", within=5.0)
			started["b"].wait_for(re.compile(r"refused busy: past its rings"),
			                      "B saying it refused A's rings", within=5.0)
			got = ask(socks["a"], "get call %s" % rung[1]).strip()
			if got != "ok ended busy":
				raise failed("l: A's get call answered %r, not busy" % got)
			print("livecheck: l: B let A ring twice; the third ended busy after %.1f s" % took)
		except failed as e:
			print("livecheck: FAILED -- %s" % e, file=sys.stderr)
			return 1
		finally:
			for who in ("a", "b"):
				if who in started:
					started[who].stop()
			if watch:
				watch.stop()
	print("livecheck: a call was rung, answered, carried both ways and hung up")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
