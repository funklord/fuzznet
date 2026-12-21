#!/usr/bin/env python3
"""A device with no IP asks a real host over a simulated radio: `make livecheck`,
sec 912.

R is an estate's root. D is a store the device's keys are made in, paired by
hand: its prekey carried to R, R's card carried back, and its image read off.
Nothing but that text reaches the device, which is `device_sim`.

Between the device and `fuzznet-bridge` runs this script as the radio. Each unit
that passes is held to the link's size, and may be lost.

    a  over 51-byte units, the longest-range LoRa figure sec 48 records: the
       device, which has no clock, learns R's and is answered by `events`
    a2 five calls in one session: an ask and a grant of four units each, and then
       one unit each way a call (sec 932)
    a3 each of those calls played back on the air: nothing more comes down
    a4 a call already expired: its sealed expiry is judged, and it goes unanswered
    b  over 51-byte units with 10 per cent of units lost, each way, so that a
       frame of several pieces is often lost whole: asked again and again, it
       still is, every time, and units were seen to be lost
    b2 the bridge on a terminal rather than a pipe, as it would hold a UART
    c  a device of another estate holds a session R never made, and is answered
       nothing
    c2 a rule at R says who may call `events` (sec 921): none, root and a rule for
       every procedure keep D out, and `host:D` and `member` let it in
    c3 R is restarted between two calls of one session, as another product (sec
       1437): R says nothing to a frame it cannot read, the device asks for a
       session again and is answered
    e  an app let in as a client (sec 1928): answered what its list names, at the level
       named, refused the rest, no device of the person's, and answered nothing once let go
    d  R revokes D while a session stands: the very next call is refused, and the
       same image is answered no more

Against a bridge that passes a frame in pieces past the unit, every phase fails
on the radio's own check. Against a daemon that takes an image's capability
after its revocation, d is answered.

BOUNDED FROM INSIDE as live_rejoin.py is: one deadline, each daemon in its own
process group, each radio pass bounded by the device's own tries, and every
process checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import pty
import random
import select
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_rejoin  # noqa: E402
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_groups import PREKEY_HOST  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 200.0

LOSSY_ASKS = 6
# AN ASK AND A GRANT ARE EACH FOUR PIECES AT 51 BYTES (phase a2).
UNITS_A_FRAME = 4

END = 0xC0
ESC = 0xDB


class wire:
	"""One direction of the radio: SLIP packets read off one stream, each held to
	the link's unit and passed on, or lost."""

	def __init__(self, source, sink, unit, loss, rng):
		self.source, self.sink, self.unit, self.loss, self.rng = source, sink, unit, loss, rng
		self.packet = bytearray()
		self.passed = self.lost = 0
		self.largest = 0
		self.echo_after = None

	def feed(self, data):
		for byte in data:
			if byte != END:
				self.packet.append(byte)
				continue
			if self.packet:
				self.one(bytes(self.packet))
				self.packet = bytearray()

	def one(self, coded):
		length = len(coded) - coded.count(ESC)
		if length > self.unit:
			raise failed("a unit of %d bytes on a link of %d" % (length, self.unit))
		self.largest = max(self.largest, length)
		if self.rng.random() < self.loss:
			self.lost += 1
			return
		self.passed += 1
		os.write(self.sink, bytes([END]) + coded + bytes([END]))
		# HEARD TWICE, as one who records a unit and plays it back is.
		if self.echo_after is not None and self.passed > self.echo_after:
			os.write(self.sink, bytes([END]) + coded + bytes([END]))


def on_the_air(run, image, unit, loss, name, args, port, tty=False, presses=1, during=None,
               life=60, echo_after=None):
	"""The device asks `name` through a bridge at `port`, `presses` times in one
	session: its exit and what it said, and the units that went each way. With `tty`
	the bridge reads a terminal, as it would a UART, and this script holds the far
	end of it. `during` is called once, after the first answer came down. `life` is
	how long a call lives, and past `echo_after` units up each is heard twice."""
	rng = random.Random()
	argv = [run.bridge, "--unit=%d" % unit, "--udp=127.0.0.1:%s" % port]
	master = slave = -1
	if tty:
		master, slave = pty.openpty()
		bridge = subprocess.Popen(argv + ["--serial=" + os.ttyname(slave)],
		                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, preexec_fn=live_trim.goes_with_us)
	else:
		bridge = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, preexec_fn=live_trim.goes_with_us)
	sim = subprocess.Popen([run.sim, image, str(unit), name, args or "", str(presses), str(life)],
	                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
	                       stderr=subprocess.PIPE, preexec_fn=live_trim.goes_with_us)
	up = wire(sim.stdout.fileno(), master if tty else bridge.stdin.fileno(), unit, loss, rng)
	down = wire(master if tty else bridge.stdout.fileno(), sim.stdin.fileno(), unit, loss, rng)
	up.echo_after = echo_after
	try:
		until = time.monotonic() + 40.0
		while sim.poll() is None and time.monotonic() < until:
			ready, _, _ = select.select([up.source, down.source], [], [], 0.2)
			for w in (up, down):
				if w.source in ready:
					data = os.read(w.source, 4096)
					if data:
						w.feed(data)
			# PAST THE ASK AND ITS GRANT, and an answer after them.
			if during and down.passed > UNITS_A_FRAME:
				during()
				during = None
		if sim.poll() is None:
			raise failed("the device was still asking at the radio's bound")
		said = sim.stderr.read().decode(errors="replace").strip()
		return sim.returncode, said, up, down
	finally:
		for p in (sim, bridge):
			if p.poll() is None:
				p.terminate()
			try:
				p.wait(timeout=5.0)
			except subprocess.TimeoutExpired:
				p.kill()
				p.wait()
		for fd in (master, slave):
			if fd >= 0:
				os.close(fd)


def main(argv):
	if len(argv) not in (4, 5):
		print("usage: live_device.py PATH_TO_FUZZNETD PATH_TO_BRIDGE PATH_TO_DEVICE_SIM [PATH_TO_FUZZNET]",
		      file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.bridge = os.path.abspath(argv[2])
	run.sim = os.path.abspath(argv[3])
	# THE COMMAND A PERSON TYPES, where given: phase e lets the app in again by it.
	run.cli = os.path.abspath(argv[4]) if len(argv) == 5 else None
	run.started = []
	port = str(free_slot(27900, 1, 300, 1))
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in ("r", "d", "o", "p", "q", "e")}
		sock = os.path.join(sock_dir, "r")
		# P IS NOT MADE HERE: its --prekey makes it, and its --accept then
		# finds the same identity -- beerssh's of 2026-11-18, where a missing
		# directory took a key into memory only and the accept made a second.
		for k, d in dirs.items():
			if k != "p":
				os.mkdir(d)
		r = None
		try:
			# THE MANUAL KEY EXCHANGE: two pieces of text, carried by hand.
			command(run, ["--fuzznet-dir=" + dirs["r"], "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + dirs["d"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + prekey], None)
			gateway = command(run, ["--fuzznet-dir=" + dirs["d"], "--accept=" + card], None)
			image = command(run, ["--fuzznet-dir=" + dirs["d"], "--device-image=" + gateway], None)
			if not image.startswith("FZD1:"):
				raise failed("--device-image wrote %r" % image[:40])
			print("livecheck: the image is %d characters of text" % len(image))

			# ANOTHER ESTATE'S DEVICE, paired to its own root O.
			command(run, ["--fuzznet-dir=" + dirs["o"], "--new-root"], None)
			prekey_p = command(run, ["--fuzznet-dir=" + dirs["p"], "--prekey"], None)
			card_p = command(run, ["--fuzznet-dir=" + dirs["o"], "--pair=" + prekey_p], None)
			other = command(run, ["--fuzznet-dir=" + dirs["p"], "--accept=" + card_p], None)
			image_p = command(run, ["--fuzznet-dir=" + dirs["p"], "--device-image=" + other], None)

			r = daemon(run, "r0", dirs["r"], sock, extra=["--udp-port=" + port])

			# --PAIR INTO A STORE R SERVES, refused and pointed at the invite
			# (beerssh 2026-11-18): R would not see it until it started again.
			pq = command(run, ["--fuzznet-dir=" + dirs["q"], "--prekey"], None)
			try:
				command(run, ["--fuzznet-dir=" + dirs["r"], "--pair=" + pq], None)
			except failed as e:
				if "add invite" not in str(e):
					raise failed("--pair into a served store was refused without naming the invite: %s" % e)
			else:
				raise failed("--pair into a store a running fuzznetd serves was taken")
			print("livecheck: --pair into a served store refused, pointing at the invite")

			# a: the longest-range unit.
			code, said, up, down = on_the_air(run, image, 51, 0.0, "events", "0", port)
			if code != 0:
				raise failed("a: over 51-byte units the device said %r (%d)" % (said, code))
			print("livecheck: a: answered over 51-byte units, %d up and %d down: %s"
			      % (up.passed, down.passed, said[:60]))

			# a2: what the session frame is for. An ask and a grant in full, four
			# units each, then every call one unit each way.
			times = 5
			code, said, up, down = on_the_air(run, image, 51, 0.0, "events", "0", port,
			                                  presses=times)
			if code != 0:
				raise failed("a2: %d calls in a session said %r (%d)" % (times, said, code))
			if up.passed != UNITS_A_FRAME + times:
				raise failed("a2: %d calls took %d units up, not %d"
				             % (times, up.passed, UNITS_A_FRAME + times))
			print("livecheck: a2: %d calls in %d units up and %d down, the largest %d bytes"
			      % (times, up.passed, down.passed, up.largest))

			# a3: each call played back. A counter heard is no frame: what a full
			# frame answers from its kept reply, a session frame never reaches.
			code, said, up, echoed = on_the_air(run, image, 51, 0.0, "events", "0", port,
			                                    presses=times, echo_after=UNITS_A_FRAME)
			if code != 0:
				raise failed("a3: played back, the device said %r (%d)" % (said, code))
			if echoed.passed != down.passed:
				raise failed("a3: %d units down where %d were asked for, so a replay was "
				             "answered" % (echoed.passed, down.passed))
			print("livecheck: a3: %d calls played back, and %d units down as before"
			      % (times, echoed.passed))

			# a4: a frame expired. Its sealed expiry is read as a full frame's is.
			code, said, _, _ = on_the_air(run, image, 222, 0.0, "events", "0", port, life=0)
			if code == 0:
				raise failed("a4: a frame already expired was answered: %r" % said)
			print("livecheck: a4: a frame already expired was answered nothing: %s" % said[:60])

			# b: a lossy link. A POSITIVE CONTROL: units must be seen lost.
			lost = heard = sent = 0
			for _ in range(LOSSY_ASKS):
				code, said, up, down = on_the_air(run, image, 51, 0.10, "events", "0", port)
				if code != 0:
					raise failed("b: at 10 per cent loss the device said %r (%d)" % (said, code))
				lost += up.lost + down.lost
				sent += (up.lost + up.passed) // UNITS_A_FRAME
				heard += up.lost + down.lost + up.passed + down.passed
			if not lost:
				raise failed("b: no unit was lost in %d, so nothing was tested" % heard)
			print("livecheck: b: answered %d times of %d over 51-byte units, %d of %d units "
			      "lost, %d frames sent for %d exchanges"
			      % (LOSSY_ASKS, LOSSY_ASKS, lost, heard, sent, 2 * LOSSY_ASKS))

			# b2: through a terminal, where a line discipline would eat bytes.
			code, said, _, _ = on_the_air(run, image, 51, 0.0, "events", "0", port, tty=True)
			if code != 0:
				raise failed("b2: over a terminal the device said %r (%d)" % (said, code))
			print("livecheck: b2: answered through a terminal, as a UART would carry it")

			# c: another estate's.
			code, said, _, _ = on_the_air(run, image_p, 222, 0.0, "events", "0", port)
			if code == 0:
				raise failed("c: a device of another estate was answered: %r" % said)
			print("livecheck: c: a device of another estate was answered nothing: %s" % said[:60])

			# c2: each call by a rule. A device is a member, and holds no more than a
			# rule leaves it.
			device_host = prekey[PREKEY_HOST]
			for key, rule, answered in (("remote/permit/events", "none", False),
			                            ("remote/permit/events", "root", False),
			                            ("remote/permit/events", "host:" + device_host, True),
			                            ("remote/permit", "none", True),
			                            ("remote/permit/events", "member", True)):
				reply = ask(sock, "set setting host %s %s" % (key, rule))
				if not reply.startswith("ok"):
					raise failed("c2: %s %s answered %r" % (key, rule[:12], reply))
				code, said, _, _ = on_the_air(run, image, 222, 0.0, "events", "0", port)
				if (code == 0) != answered:
					raise failed("c2: under %s %s the device said %r (%d)"
					             % (key, rule[:12], said, code))
			print("livecheck: c2: each rule let the device in or kept it out: %s" % said[:60])

			# c2b: a named object, sec 948: a button sets it and a light reads it, by
			# a call, under the same rules; R signs and says the device set it.
			reply = ask(sock, "add object lamp on off")
			if not reply.startswith("ok"):
				raise failed("c2b: add object answered %r" % reply)
			code, said, _, _ = on_the_air(run, image, 51, 0.0, "object", "set lamp on", port)
			if code == 0:
				raise failed("c2b: under `remote/permit none` a device set an object: %r" % said)
			reply = ask(sock, "set setting host remote/permit/object host:" + device_host)
			if not reply.startswith("ok"):
				raise failed("c2b: the rule answered %r" % reply)
			code, said, _, _ = on_the_air(run, image, 51, 0.0, "object", "set lamp on", port)
			if code != 0 or "on" not in said:
				raise failed("c2b: the button said %r (%d)" % (said, code))
			reply = ask(sock, "get object lamp")
			if not reply.startswith("ok on ") or device_host not in reply:
				raise failed("c2b: R reads %r, not on and set by the device" % reply)
			code, said, _, _ = on_the_air(run, image, 51, 0.0, "object", "get lamp", port)
			if code != 0 or "on" not in said:
				raise failed("c2b: the light said %r (%d)" % (said, code))
			code, said, _, _ = on_the_air(run, image, 51, 0.0, "object", "set lamp dim", port)
			if code == 0:
				raise failed("c2b: a value the lamp may not have was answered: %r" % said)
			print("livecheck: c2b: a button set an object, R says who, a light read it")

			# c3: R started again in the middle: the session is gone with it, R says
			# nothing to a frame it cannot read, and the device asks for another.
			# AND AS ANOTHER PRODUCT, sec 1437: pairing does not differ by
			# product, so the device paired while R ran as product 1 is still
			# R's when R comes back as product 5.
			def restart():
				nonlocal r
				r.stop()
				was = live_rejoin.CAPABILITY
				live_rejoin.CAPABILITY = ["--fuzznet-service=1", "--fuzznet-product=5"]
				try:
					r = daemon(run, "r1", dirs["r"], sock, extra=["--udp-port=" + port])
				finally:
					live_rejoin.CAPABILITY = was

			code, said, up, _ = on_the_air(run, image, 51, 0.0, "events", "0", port, presses=6,
			                               during=restart)
			if code != 0:
				raise failed("c3: across a restart the device said %r (%d)" % (said, code))
			if up.passed < 2 * UNITS_A_FRAME + 6:
				raise failed("c3: no second session in %d units up" % up.passed)
			print("livecheck: c3: asked again after R restarted as another product, %d units up"
			      % up.passed)

			# e: AN APP LET IN AS A CLIENT, sec 1928: paired to R alone and nobody's member,
			# it is answered what its list names, at the level named, and nothing else,
			# whatever a rule for members says; let go, nothing at all.
			prekey_e = command(run, ["--fuzznet-dir=" + dirs["e"], "--prekey"], None)
			reply = ask(sock, "add client %s button events:look object:look" % prekey_e)
			if not reply.startswith("ok FZ"):
				raise failed("e: add client answered %r" % reply[:80])
			gateway_e = command(run, ["--fuzznet-dir=" + dirs["e"], "--accept=" + reply.split()[1]], None)
			image_e = command(run, ["--fuzznet-dir=" + dirs["e"], "--device-image=" + gateway_e], None)
			client_host = prekey_e[PREKEY_HOST]
			listed = ask(sock, "list client")
			if not listed.startswith("ok 1 ") or client_host not in listed or "button,events:look,object:look" not in listed:
				raise failed("e: list client answered %r" % listed[:160])
			siblings = ask(sock, "list sibling")
			if client_host in siblings:
				raise failed("e: the app is listed as one of this person's devices: %r" % siblings[:160])
			reply = ask(sock, "add client %s button events" % prekey_e)
			if reply.startswith("ok"):
				raise failed("e: an app let in twice was paired again: %r" % reply[:80])
			code, said, _, _ = on_the_air(run, image_e, 222, 0.0, "events", "0", port)
			if code != 0:
				raise failed("e: the app was not answered what its list names: %r (%d)" % (said, code))
			# `object` ASKS USE, so named to look at it is refused it, set or got.
			for args in ("get lamp", "set lamp off"):
				code, said, _, _ = on_the_air(run, image_e, 222, 0.0, "object", args, port)
				if code == 0:
					raise failed("e: an app let look was answered `object %s`: %r" % (args, said))
			if not ask(sock, "get object lamp").startswith("ok on "):
				raise failed("e: an app let look changed an object")
			code, said, _, _ = on_the_air(run, image_e, 222, 0.0, "jobs", "", port)
			if code == 0:
				raise failed("e: the app was answered what its list does not name: %r" % said)
			print("livecheck: e: an app let in as a client was answered its list and refused the rest")
			# A POSITIVE CONTROL: let in again, named to use it, the same app gets the lamp.
			reply = ask(sock, "remove client " + client_host)
			if not reply.startswith("ok") or not ask(sock, "list client").startswith("ok 0"):
				raise failed("e: remove client answered %r" % reply)
			if run.cli:
				# BY `fuzznet`, with the list as the file beside the program.
				listed = os.path.join(scratch, "button.list")
				with open(listed, "w") as f:
					f.write("# what the button asks of its host\nbutton\n\tobject:use\n")
				cli = subprocess.run([run.cli, "client-add", "--node-socket", sock, "--code", prekey_e, "--file", listed],
				                     capture_output=True, text=True, timeout=20)
				if cli.returncode != 0 or not cli.stdout.startswith("FZ"):
					raise failed("e: fuzznet client-add said %r %r" % (cli.stdout[:80], cli.stderr[:120]))
				card_e = cli.stdout.strip()
				cli = subprocess.run([run.cli, "client-list", "--node-socket", sock], capture_output=True, text=True, timeout=20)
				if cli.returncode != 0 or cli.stdout.strip() != client_host + " button object:use":
					raise failed("e: fuzznet client-list said %r" % cli.stdout[:160])
			else:
				reply = ask(sock, "add client %s button object:use" % prekey_e)
				if not reply.startswith("ok FZ"):
					raise failed("e: let in again, add client answered %r" % reply[:80])
				card_e = reply.split()[1]
			command(run, ["--fuzznet-dir=" + dirs["e"], "--accept=" + card_e], None)
			image_e = command(run, ["--fuzznet-dir=" + dirs["e"], "--device-image=" + gateway_e], None)
			code, said, _, _ = on_the_air(run, image_e, 222, 0.0, "object", "get lamp", port)
			if code != 0 or "on" not in said:
				raise failed("e: named to use it, the app was refused `object`: %r (%d)" % (said, code))
			if run.cli:
				cli = subprocess.run([run.cli, "client-remove", "--node-socket", sock, "--host", client_host],
				                     capture_output=True, text=True, timeout=20)
				if cli.returncode != 0:
					raise failed("e: fuzznet client-remove said %r" % cli.stderr[:120])
			else:
				reply = ask(sock, "remove client " + client_host)
				if not reply.startswith("ok"):
					raise failed("e: remove client answered %r" % reply)
			code, said, _, _ = on_the_air(run, image_e, 222, 0.0, "events", "0", port)
			if code == 0:
				raise failed("e: an app let go was answered: %r" % said)
			print("livecheck: e: let go, the app is answered nothing: %s" % said[:60])

			# d: revoked in the middle of a session. Its next frame is refused, with
			# no new ask needed for that to be so.
			def revoke():
				reply = ask(sock, "revoke peer " + prekey[PREKEY_HOST])
				if not reply.startswith("ok"):
					raise failed("d: revoke peer answered %r" % reply)

			code, said, _, _ = on_the_air(run, image, 222, 0.0, "events", "0", port, presses=40,
			                              during=revoke)
			answered = said.count("status 0")
			if code == 0 or answered >= 40:
				raise failed("d: revoked mid-session, %d calls of 40 were answered" % answered)
			print("livecheck: d: revoked mid-session, answered %d calls of 40: %s"
			      % (answered, said.splitlines()[-1][:60]))
			code, said, _, _ = on_the_air(run, image, 222, 0.0, "events", "0", port)
			if code == 0:
				raise failed("d: a revoked device was answered: %r" % said)
			print("livecheck: d: revoked, the same image is answered no more: %s" % said[:60])
		except failed as e:
			print("livecheck: FAILED: %s" % e, file=sys.stderr)
			return 1
		finally:
			if r:
				r.stop()
	print("livecheck: a device with no IP reached a host through a keyless bridge")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
