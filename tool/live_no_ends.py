#!/usr/bin/env python3
"""A no that is remembered is let go of when what caused it is over, sec 2306.

    python3 tool/live_no_ends.py FUZZNETD_WITH_FAULTS [PHASE...]

Every wait is the shipped one but where a phase says. Each phase has hosts of its own, and
they run side by side.

    file     B wants a file that only A has, a contact, and A is off: A back as a round of B's
             has just gone by, the file comes at once and not at the next round
    picture  A chooses a picture for the group and is off before B has its bytes; C has them
             not either, and both ask in vain: A back, it is there at once, where each asking
             in vain had doubled the wait, to eight minutes
    name     A, who knows both, is off; B has read so much of C, who is no contact, that C asks
             B to ask again later: what B calls themselves comes to C all the same once there is
             room, and not within the hour
    key      a tune heard with no AcoustID key set is named once one is set, and one refused
             for a wrong key once that is put right, each without being asked for

Every wait ends: 700 s for each phase. Daemons are ended by the script and die with it.
"""

import http.server
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import command, daemon, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
from live_group_picture import give, jpeg, picture_of  # noqa: E402
from live_member_name import names  # noqa: E402
from live_sound import write_tune  # noqa: E402
import live_trim  # noqa: E402

PHASES = {"file": "ab", "picture": "abc", "name": "abc", "key": "a"}
# AT MOST THIS LONG from being back, or from the cause being gone.
WITHIN = {"file": 25.0, "picture": 45.0, "name": 150.0, "key": 100.0}


class acoustid(http.server.BaseHTTPRequestHandler):
	"""One recording for the right key, and an error for any other."""
	asked = []

	def do_POST(self):
		body = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
		acoustid.asked.append(body.get("client", [""])[0])
		out = (b'{"status": "ok", "results": [{"id": "0b1cf1a2-2222-4b4b-8c8c-000000000002", "score": 0.93, "recordings": '
		       b'[{"id": "bbbbbbbb-0000-4000-8000-000000000002", "title": "Night Drive", "artists": [{"name": "Mira"}]}]}]}'
		       if acoustid.asked[-1] == "right-key" else
		       b'{"status": "error", "error": {"code": 4, "message": "invalid API key"}}')
		self.send_response(200)
		self.send_header("Content-Type", "application/json")
		self.send_header("Content-Length", str(len(out)))
		self.end_headers()
		self.wfile.write(out)

	def log_message(self, *args):
		pass


def phase(fuzznetd, which):
	live_trim.DEADLINE = time.monotonic() + 700.0

	class run:
		pass

	run.fuzznetd = fuzznetd
	run.started = []
	who = PHASES[which]
	within = WITHIN[which]
	base = free_slot(52000 + 1000 * list(PHASES).index(which), 3, 300, 3)
	port = {k: str(base + i) for i, k in enumerate(who)}
	server = None
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		os.environ["XDG_RUNTIME_DIR"] = os.path.join(scratch, "run")
		os.mkdir(os.environ["XDG_RUNTIME_DIR"], 0o700)
		dirs = {k: os.path.join(scratch, k) for k in who}
		socks = {k: os.path.join(sock_dir, k) for k in who}
		up = {}
		mute = os.path.join(scratch, "mute")
		starts = [0]

		def said(host, line):
			try:
				return ask(socks[host], line).strip()
			except OSError:
				return ""

		def until(what, test, most=60.0):
			began = time.monotonic()
			while time.monotonic() - began < most:
				if test():
					return time.monotonic() - began
				time.sleep(0.25)
			raise failed("%s: %s in %.0f s" % (which, what() if callable(what) else what, most))

		def does(host, line):
			got = said(host, line)
			if not got.startswith("ok"):
				raise failed("%s: %s: %s: %s" % (which, host, line[:80], got[:200]))
			return got

		def key(host):
			return does(host, "get identity").split()[1]

		def start(host, *more):
			os.environ["FZN_MACHINE_ID"] = "let-go-" + which + host
			os.environ["FZN_FAULT_MUTE_FILE"] = mute if host == "b" else ""
			starts[0] += 1
			up[host] = daemon(run, "%s-%d" % (host, starts[0]), dirs[host], socks[host],
			                  extra=["--udp-port=" + port[host]] + list(more))
			until("%s never answered" % host, lambda: said(host, "get identity").startswith("ok"), 30.0)

		def made(host, name, size):
			path = os.path.join(scratch, name)
			with open(path, "wb") as f:
				f.write(os.urandom(size))
			return does(host, "put file " + path).split()[1]

		def whole(host, ref):
			return said(host, "get file %s check" % ref[:64]).startswith("ok") and ref[:64] in said(host, "list file")

		def befriend(one, other):
			card = os.path.join(scratch, "card-" + other)
			with open(card, "w") as f:
				f.write(does(other, "get card " + other).split(" ", 1)[1])
			does(one, "add contact %s %s" % (other, card))
			mine = key(one)
			until("no request came", lambda: mine in said(other, "list request"))
			does(other, "grant request %s %s" % (mine, one))
			until("no device known", lambda: key(other) in said(one, "list device " + other), 90.0)
			until("no device known there", lambda: mine in said(other, "list device " + one), 90.0)

		def a_round(host, rounds=1):
			ended = up[host].log().count("a round's end")
			until("%s began no round" % host, lambda: up[host].log().count("a round's end") >= ended + rounds, 75.0 * rounds)

		def tell(words, took):
			print("livecheck: a no ends, %s: %s after %.1f s" % (which, words, took), flush=True)

		try:
			for host in who:
				os.mkdir(dirs[host])
				command(run, ["--fuzznet-dir=" + dirs[host], "--new-root"], None)
			if which == "key":
				server = http.server.HTTPServer(("127.0.0.1", 0), acoustid)
				threading.Thread(target=server.serve_forever, daemon=True).start()
				os.environ["FZN_TEST_ACOUSTID_URL"] = "http://127.0.0.1:%d/v2/lookup" % server.server_port
			if which == "name":
				os.environ["FZN_TUNE_ASKER_ROOM_KB"], os.environ["FZN_TUNE_ASKER_ROOM_A_SECOND"] = "4", "200"
			for host in who:
				start(host)
				does(host, "set setting host net/address 127.0.0.1 " + port[host])

			if which == "file":
				befriend("b", "a")
				ref = made("a", "a-file", 300000)
				does("a", "grant file %s b" % ref[:64])
				up["a"].stop()
				does("b", "fetch file " + ref)
				a_round("b", 2)
				start("a")
				tell("the file came", until("the file was not with B", lambda: whole("b", ref), within))

			elif which == "picture":
				befriend("b", "a")
				befriend("c", "a")
				befriend("c", "b")
				# THE WORD AND NOT THE BYTES, as where A is off between the two: a host that keeps
				# no lines asks for no picture.
				for host in "bc":
					up[host].stop()
					start(host, "--log-rule=policy messages drop")
				group = bytes.fromhex(does("a", "add group kin").split()[1])
				for host in "bc":
					does("a", "add member kin " + host)
				for host in "bc":
					until("no group at " + host, lambda: said(host, "get epoch kin").endswith(" held"), 100.0)
				def acts(host):
					return sum(int(n) for n in re.findall(r"group pass: (\d+) act", up[host].log()))

				time.sleep(8.0)
				had = {host: acts(host) for host in "bc"}
				code, why = give(socks["a"], group, jpeg(1, 49152))
				if code:
					raise failed("picture: refused: " + why)
				for host in "bc":
					until("the picture's word never came to " + host, lambda: acts(host) > had[host], 100.0)
				up["a"].stop()
				for host in "bc":
					up[host].stop()
				for host in "bc":
					start(host)
				until("B never asked C in vain twice", lambda: up["b"].log().count("has not the picture of group") >= 2, 200.0)
				if picture_of(socks["b"], group) or picture_of(socks["c"], group):
					raise failed("picture: it came before A was off")
				a_round("b")
				start("a")
				tell("the picture came", until("the picture was not with B", lambda: picture_of(socks["b"], group), within))

			elif which == "name":
				befriend("b", "a")
				befriend("c", "a")
				does("a", "add group kin")
				for host in "bc":
					does("a", "add member kin " + host)
				for host in "bc":
					until("no group at " + host, lambda: said(host, "get epoch kin").endswith(" held"), 100.0)
				for one, other in ("bc", "cb"):
					does(one, "add message @kin out %s from-%s" % (os.urandom(16).hex(), one))
				for one, other in ("bc", "cb"):
					until("no line of %s" % one, lambda: "from-" + one in said(other, "list message @kin"), 120.0)
				up["a"].stop()
				a_round("c", 2)
				# B SAYS IT AND C WRITES while B's datagrams reach nobody there: so B's next asking
				# has both, the lines first, and their answer is more than C has room for.
				with open(mute, "w") as f:
					f.write(port["c"])
				does("b", "set setting host person/name called Robert")
				for i in range(30):
					does("c", "add message @kin out %s %s" % (os.urandom(16).hex(), "long" * 90))
				time.sleep(8.0)
				os.unlink(mute)
				until("C never put B off", lambda: "asked to ask again" in up["c"].log(), 90.0)
				tell("the name came", until(lambda: "C has %r" % names(socks["c"]),
				                            lambda: names(socks["c"]).get(key("b")) == "Robert", within))

			else:
				def says(ref, what):
					rows, n = [], 0
					while True:
						reply = said("a", "list catalog %s %d" % (ref[:64], n)).split()
						rows += reply[3:]
						n += len(reply[3:])
						if len(reply) <= 3 or n >= int(reply[1]):
							return any(row.split(",")[1] == what for row in rows)

				def tune(name, more):
					path = os.path.join(scratch, name + ".wav")
					write_tune(path)
					with open(path, "ab") as f:
						f.write(b"\0" * more)
					ref = does("a", "put file " + path).split()[1]
					does("a", "add catalog %s kind audio/wav" % ref[:64])
					return ref

				first = tune("first", 16)
				if said("a", "add sound " + first[:64]).startswith("error this host was built with no decoder"):
					print("livecheck: key: SKIP -- this fuzznetd was built with no decoder")
					return
				until("the tune was not heard", lambda: says(first, "heard"), 120.0)
				time.sleep(65.0) # A SWEEP that finds nothing to do, and rests
				if acoustid.asked:
					raise failed("key: AcoustID was asked with no key")
				does("a", "set setting estate media/acoustid wrong-key")
				tell("asked with the key set", until("AcoustID was not asked", lambda: "wrong-key" in acoustid.asked, within))
				time.sleep(5.0)
				does("a", "set setting estate media/acoustid right-key")
				tell("named with the key put right", until("the tune was not named", lambda: says(first, "identified"), within))
		finally:
			for d in up.values():
				d.stop()
			if server:
				server.shutdown()


def main(argv):
	if len(argv) < 2 or any(w not in PHASES for w in argv[2:]):
		print("usage: live_no_ends.py PATH_TO_FUZZNETD_WITH_FAULTS [%s]" % "|".join(PHASES), file=sys.stderr)
		return 2
	if len(argv) == 3:
		try:
			phase(os.path.abspath(argv[1]), argv[2])
		except (failed, TimeoutError) as e:
			print("FAILED: %s" % e)
			return 1
		return 0
	each = [subprocess.Popen([sys.executable, os.path.abspath(__file__), argv[1], w]) for w in argv[2:] or PHASES]
	try:
		bad = [p for p in each if p.wait(timeout=720.0)]
	finally:
		for p in each:
			if p.poll() is None:
				p.terminate()
	if bad:
		return 1
	print("livecheck: a no is let go of when its cause is over: passed")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
