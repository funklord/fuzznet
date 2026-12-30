#!/usr/bin/env python3
"""What a host keeps a copy of: `make livecheck`, sec 1473.

Two stores over loopback, one user's two machines: A its root, holding a
tune, its lyrics beside it, its music video and a photograph; B joined,
pulling from A.

    a  B set to keep music fetches the tune and its lyrics by itself, and
       neither the video nor the photograph -- a video does not follow the
       music unless the host says so
    b  set to keep music and video, B fetches the video too, and still not
       the photograph
    c  a setting naming no class, or one twice, is refused
    d  the photograph, which B does not keep, streamed from its playhead
       (sec 1474): fetched whole for the player, then, nothing reading it,
       let go -- and A's copy untouched
    e  streamed again and then asked for plainly, it is kept: a plain fetch
       is a host asking to keep a copy
    e1 A's copy taken off, B's streamed one is the last and stays, idle or not
       (sec 2216); once A has fetched it again, B's goes
    e2 three hundred copies streamed, the photograph last (sec 2163): B, started
       again, still lets it go once idle, where 256 were remembered
    f  the tune, of a class B keeps, removed by hand is not fetched back
       (sec 1476), across rounds and restarts; asked for plainly, it is
    g  a second tune and its lyrics A never linked (sec 1478): B keeping
       music fetches both -- the lyrics by their name -- and links them on
       their arrival
    g2 a third pair, put apart, whose copies stand still at B with A switched
       off: both set aside, B started again, and A back, they land and are
       linked all the same (sec 2184)
    h  duplicates removed where the estate says (sec 1704): A holds a
       picture as PNG and as a JPEG a quarter the size, both printed; with
       `library/duplicates remove` set and B keeping photos too, A removes
       its JPEG, B ends holding the PNG and not the JPEG, and A keeps the
       PNG. Skipped without an ffmpeg program to make the pictures
    i  the estate's progress view's question (sec 1705): B asks A's `jobs`
       by A's host key and is answered, a line a job or "none", each line
       KIND DONE TOTAL UNIT SINCE WHAT; and B's own
    j  files taken in a step at a time (sec 1707), queued (sec 1709): A
       begins adding 48 MiB by an id, a second begun meanwhile waits first
       in line, `get put ID` says the first running and A's jobs list it as
       "adding" with one waiting, it ends done and held whole under its
       root and is still answered after being read; the second, cancelled
       by its id, is then known no more; its check at rest, asked a slice
       a request, is among A's jobs as "checking" between them (sec 1721)
    k  a sibling switched off is said so at once (sec 1710): with A stopped
       and B's rounds finding it silent, B's `rrpc jobs at A` answers in
       well under the 3 s a call waits, refused

Needs the faults build, `make fuzznetd-faults`: phase d shortens the idle
time a streamed copy is kept to two seconds (FZN_TEST_STREAM_IDLE_S).

BOUNDED FROM INSIDE as live_catalog.py is, whose daemon handling this
reuses: one deadline, the daemons in their own process groups, checked
gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_rejoin import ROUND_DONE_RE, command, daemon, expect, free_slot  # noqa: E402
from live_trim import ask, failed  # noqa: E402
import live_trim  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 700.0
os.environ["FZN_TEST_STREAM_IDLE_S"] = "2"
# EACH COPY LANDS AND ITS HOST STOPS before the pass that finds it whole (sec 2169).
os.environ["FZN_TUNE_KEEP_STOPS_FIRST"] = "1"
# AND THE CATALOGUE'S ROWS MOVE under each one begun, as they do as it grows (sec 2184).
os.environ["FZN_TUNE_KEEP_CATALOG_MOVES"] = "1"
PREKEY_HOST = slice(4, 68)
ROUNDS = 8


def main(argv):
	if len(argv) != 2:
		print("usage: live_keep.py PATH_TO_FUZZNETD", file=sys.stderr)
		return 2

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	base = free_slot(41000, 2, 400, 2)
	port = {"a": str(base), "b": str(base + 1)}
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		dirs = {k: os.path.join(scratch, k) for k in port}
		socks = {k: os.path.join(sock_dir, k) for k in port}
		args = {"a": ["--udp-port=" + port["a"]],
		        "b": ["--udp-port=" + port["b"], "--root-at", "127.0.0.1", port["a"]]}
		started = {}

		def turn(who, tag):
			if who in started:
				started.pop(who).stop()
			started[who] = daemon(run, tag, dirs[who], socks[who], extra=args[who])
			started[who].wait_for(ROUND_DONE_RE, "%s's round" % who.upper())

		def until(check, what):
			for rnd in range(ROUNDS):
				if check():
					return
				for who in ("a", "b"):
					turn(who, "%s-%s%d" % (who, what, rnd))
				# WHAT A HOST DOES A SECOND AFTER IT IS UP, sec 2205: duplicates are looked
				# for once a second at most, and a round here is a third of one.
				up = time.monotonic()
				while time.monotonic() - up < 3.0 and not check():
					time.sleep(0.3)
			if not check():
				raise failed("%s: not after %d rounds" % (what, ROUNDS))

		def put(name, kind, data):
			path = os.path.join(scratch, name)
			with open(path, "wb") as fh:
				fh.write(data)
			reply = ask(socks["a"], "put file " + path)
			if not reply.startswith("ok "):
				raise failed("put file %s answered %r" % (name, reply))
			root = reply.split()[1][:64]
			expect(socks["a"], "put", "add catalog %s name %s" % (root, name), "ok")
			if kind:
				expect(socks["a"], "put", "add catalog %s kind %s" % (root, kind), "ok")
			return root

		def whole(who, root):
			# A SLICE A REQUEST past 16 MiB (sec 1708): asked again until it ends.
			for _ in range(10000):
				said = ask(socks[who], "get file %s check" % root).strip()
				if not said.startswith("ok checking "):
					return said == "ok intact"
			return False

		try:
			for who in port:
				os.mkdir(dirs[who])
			command(run, ["--fuzznet-dir=" + dirs["a"], "--new-root"], None)
			prekey = command(run, ["--fuzznet-dir=" + dirs["b"], "--prekey"], None)
			card = command(run, ["--fuzznet-dir=" + dirs["a"], "--pair=" + prekey, "--delegable"],
			               None)
			command(run, ["--fuzznet-dir=" + dirs["b"], "--accept=" + card, "--join"], None)
			for who in ("a", "b"):
				turn(who, who + "0")
				expect(socks[who], who, "set setting host net/address 127.0.0.1 " + port[who],
				       "ok")

			tune = put("tune.mp3", "audio/mpeg", os.urandom(6000))
			# g's: put and never read at A, so A never links them.
			song2 = put("other.ogg", "audio/ogg", os.urandom(5000))
			words2 = put("other.lrc", None, b"[00:02.00]another line\n")
			lyrics = put("tune.lrc", None, b"[00:01.00]a line to sing\n")
			film = put("tune.webm", "video/webm", os.urandom(9000))
			photo = put("photo.jpg", "image/jpeg", os.urandom(3000))
			reply = ask(socks["a"], "add tags " + tune)
			if not reply.startswith("ok "):
				raise failed("add tags answered %r" % reply)
			got = ask(socks["a"], "list catalog " + tune)
			if lyrics not in got or film not in got:
				raise failed("A did not link the tune's lyrics and video: %r" % got)

			# A TRACKLIST BY NO NAME THAT TELLS, said to be the tune's: its lyrics' own name would do.
			listed = put("side-a.txt", "text/plain", b"1 a tune\n")
			expect(socks["a"], "a", "add catalog %s tracklist %s" % (tune, listed), "ok")

			# a: music kept, and only music.
			expect(socks["b"], "a", "set setting host library/keep music", "ok")
			until(lambda: whole("b", tune) and whole("b", lyrics) and whole("b", listed), "a")
			if whole("b", film) or whole("b", photo):
				raise failed("a: B, keeping music, fetched the video or the photograph")
			print("livecheck: a: B keeping music fetched the tune and its lyrics, "
			      "and not the video nor the photograph")

			# b: video kept too.
			expect(socks["b"], "b", "set setting host library/keep music video", "ok")
			until(lambda: whole("b", film), "b")
			if whole("b", photo):
				raise failed("b: B, keeping music and video, fetched the photograph")
			print("livecheck: b: B keeping music and video fetched the video, and not the photograph")

			# c: what is no class refused.
			for bad in ("music bogus", "music music", "music  video", "music "):
				reply = ask(socks["b"], "set setting host library/keep " + bad)
				if reply.startswith("ok"):
					raise failed("c: library/keep %r was taken" % bad)
			print("livecheck: c: a setting naming no class, or one twice, refused")

			# d: streamed, not kept.
			expect(socks["b"], "d", "fetch file %s at 1000" % photo, "ok")
			until(lambda: whole("b", photo), "d-whole")
			time.sleep(3)
			until(lambda: not ask(socks["b"], "get file " + photo).startswith("ok "), "d-gone")
			if not whole("a", photo):
				raise failed("d: A's copy went with B's streamed one")
			print("livecheck: d: the photograph streamed to B, which does not keep it, "
			      "and let go once idle")

			# e: streamed, then asked for: kept.
			expect(socks["b"], "e", "fetch file %s at 0" % photo, "ok")
			expect(socks["b"], "e", "fetch file " + photo, "ok")
			until(lambda: whole("b", photo), "e-whole")
			time.sleep(3)
			for who in ("a", "b"):
				turn(who, who + "-e-idle")
			time.sleep(3)
			turn("b", "b-e-idle2")
			if not whole("b", photo):
				raise failed("e: a copy asked for after its stream was let go")
			print("livecheck: e: streamed and then asked for plainly, the photograph is kept")

			# e1: THE LAST COPY IS NOT LET GO, sec 2216, though it was made by playing: A's is taken off.
			expect(socks["a"], "e1", "remove file " + photo, "ok")
			until(lambda: ask(socks["b"], "get catalog " + photo).startswith("ok 1 "), "e1-told")
			started.pop("b").stop()
			with open(os.path.join(dirs["b"], "streamed"), "w") as fh:
				fh.write(photo + " 1000\n")
			turn("b", "b-e1")
			time.sleep(6)
			if not whole("b", photo):
				raise failed("e1: the only copy there was, made by playing it, was let go")
			expect(socks["a"], "e1", "fetch file " + photo, "ok")
			until(lambda: whole("a", photo), "e1-back")
			until(lambda: not ask(socks["b"], "get file " + photo).startswith("ok "), "e1-gone")
			print("livecheck: e1: a streamed copy stays while no other device has the file, and goes once one does")

			# e2: AS MANY AS WERE STREAMED, sec 2163.
			expect(socks["b"], "e2", "fetch file " + photo, "ok")
			until(lambda: whole("b", photo), "e2-whole")
			started.pop("b").stop()
			with open(os.path.join(dirs["b"], "streamed"), "w") as fh:
				for i in range(299):
					fh.write("%064x 1000\n" % (0xe2 << 240 | i))
				fh.write(photo + " 1000\n")
			turn("b", "b-e2")
			until(lambda: not ask(socks["b"], "get file " + photo).startswith("ok "), "e2")
			print("livecheck: e2: the last of 300 streamed copies was let go once idle")

			# f: let go by hand, not fetched back until asked for.
			expect(socks["b"], "f", "remove file " + tune, "ok")
			# AND THE LAST OF 5000 LET GO, sec 2163, where 4096 were remembered.
			started.pop("b").stop()
			unkept = os.path.join(dirs["b"], "unkept")
			with open(unkept) as fh:
				last = fh.read()
			if tune not in last:
				raise failed("f: a tune let go by hand was not written down")
			with open(unkept, "w") as fh:
				for i in range(5000):
					fh.write("%064x\n" % (0xf1 << 240 | i))
				fh.write(last)
			for rnd in range(2):
				for who in ("a", "b"):
					turn(who, "%s-f%d" % (who, rnd))
				time.sleep(6)
			if ask(socks["b"], "get file " + tune).startswith("ok "):
				raise failed("f: a tune let go by hand was fetched back")
			expect(socks["b"], "f", "fetch file " + tune, "ok")
			until(lambda: whole("b", tune), "f-again")
			print("livecheck: f: a kept tune let go by hand stayed gone, and came back when asked for")

			# g: linked where both arrived.
			until(lambda: whole("b", song2) and whole("b", words2)
			      and words2 in ask(socks["b"], "list catalog " + song2), "g")
			print("livecheck: g: a tune and its lyrics put apart were fetched by B and linked on arrival")

			# g2: SET ASIDE AND LANDED LATER, sec 2184: B slow, so the tune
			# is under way as A goes.
			os.environ.update({"FZN_TUNE_FETCH_WINDOW": "1", "FZN_TUNE_LEAVES_A_ROUND": "1024",
			                   "FZN_TUNE_KEEP_STALL_S": "2", "FZN_TUNE_KEEP_STOPS_FIRST": "0",
			                   "FZN_TUNE_KEEP_AT_ONCE": "1"})
			started.pop("b").stop()
			song3 = put("third.ogg", "audio/ogg", os.urandom(48 << 20))
			words3 = put("third.lrc", None, b"[00:03.00]a third line\n")
			turn("b", "b-g2-slow")
			until_at = time.monotonic() + 90.0
			while True:
				jobs = urllib.parse.unquote(ask(socks["b"], "rrpc jobs").strip()[3:]).splitlines()
				if any("third.ogg" in l and int(l.split(" ", 5)[1]) > 0 for l in jobs):
					break
				if whole("b", song3) or time.monotonic() > until_at:
					raise failed("g2: B's fetch of the third tune was never seen under way: %r" % jobs)
				time.sleep(0.02)
			if whole("b", words3):
				raise failed("g2: B had the third tune's lyrics before its tune")
			started.pop("a").stop()
			until_at = time.monotonic() + 90.0
			while True:
				stalled = started["b"].log().count("a kept copy stalled")
				if stalled >= 2:
					break
				if time.monotonic() > until_at:
					raise failed("g2: with A off, %d of B's two copies stood still" % stalled)
				time.sleep(0.5)
			for k in ("FETCH_WINDOW", "LEAVES_A_ROUND", "KEEP_STALL_S", "KEEP_AT_ONCE"):
				del os.environ["FZN_TUNE_" + k]
			os.environ["FZN_TUNE_KEEP_STOPS_FIRST"] = "1"
			turn("b", "b-g2-again")
			turn("a", "a-g2-again")
			# NOT STARTED AGAIN as it waits: what lands is this start's to link.
			until_at = time.monotonic() + 150.0
			while words3 not in ask(socks["b"], "list catalog " + song3):
				if time.monotonic() > until_at:
					raise failed("g2: after a start the tune is %shere, its lyrics %shere, and neither names the other"
					             % ("" if whole("b", song3) else "not ", "" if whole("b", words3) else "not "))
				time.sleep(1.0)
			if not whole("b", song3) or not whole("b", words3):
				raise failed("g2: linked before both were here")
			print("livecheck: g2: a tune and its lyrics that stood still, set aside, landed later and were linked")

			# h: duplicates removed, sec 1704.
			png_path, jpg_path = os.path.join(scratch, "a.png"), os.path.join(scratch, "a_small.jpg")
			try:
				made = subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "mandelbrot=s=640x480",
				                       "-frames:v", "1", png_path], timeout=60).returncode == 0 \
				    and subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", png_path, "-vf", "scale=320:240",
				                        "-q:v", "20", jpg_path], timeout=60).returncode == 0
			except (OSError, subprocess.TimeoutExpired):
				made = False
			if not made:
				print("livecheck: h: SKIP -- no ffmpeg program to make the pictures")
			else:
				with open(png_path, "rb") as fh:
					png = put("a.png", "image/png", fh.read())
				with open(jpg_path, "rb") as fh:
					jpg = put("a_small.jpg", "image/jpeg", fh.read())
				for r in (png, jpg):
					reply = ask(socks["a"], "add sound " + r)
					if not reply.startswith("ok"):
						raise failed("h: add sound answered %r" % reply)
				for _ in range(100):
					if all("printed" in ask(socks["a"], "list catalog " + r) for r in (png, jpg)):
						break
					time.sleep(0.2)
				expect(socks["a"], "h", "set setting estate library/duplicates remove", "ok")
				expect(socks["b"], "h", "set setting host library/keep music video photos", "ok")
				until(lambda: whole("b", png) and not ask(socks["b"], "get file " + jpg).startswith("ok ")
				      and not ask(socks["a"], "get file " + jpg).startswith("ok ") and whole("a", png), "h")
				print("livecheck: h: with library/duplicates remove, A removed its JPEG; B holds the PNG "
				      "and not its trumped copy")

			# i: ONE HOST ASKING ANOTHER FOR ITS LONG WORK, sec 1705.
			a_key = ask(socks["a"], "get identity").split()[2]
			for who, line in (("b", "rrpc jobs at " + a_key), ("b", "rrpc jobs")):
				reply = ask(socks[who], line).strip()
				if not reply.startswith("ok "):
					raise failed("i: %s answered %r" % (line, reply))
				text = urllib.parse.unquote(reply[3:])
				for job in text.splitlines():
					f = job.split(" ", 5)
					if job != "none" and (len(f) < 6 or not (f[1] + f[2] + f[4]).isdigit()
					                      or f[3] not in ("files", "bytes", "leaves")):
						raise failed("i: %s answered a line %r that is no job" % (line, job))
			print("livecheck: i: B asked A's jobs by A's key, and its own, each answered a job a line")

			# j: FILES TAKEN IN A STEP AT A TIME, sec 1707, QUEUED, sec 1709.
			big = os.path.join(scratch, "big.bin")
			with open(big, "wb") as fh:
				for _ in range(48):
					fh.write(os.urandom(1 << 20))
			first = ask(socks["a"], "add put " + big).strip()
			second = ask(socks["a"], "add put " + big).strip()
			if not (first.startswith("ok ") and second.startswith("ok ")
			        and int(second.split()[1]) > int(first.split()[1])):
				raise failed("j: two adds answered %r and %r, not rising ids" % (first, second))
			first, second = first.split()[1], second.split()[1]
			# THE FIRST BEGUN at the loop's next turn, and then this one is first in line.
			until = time.monotonic() + 5.0
			while ask(socks["a"], "get put " + second).strip() == "ok queued 2" and time.monotonic() < until:
				time.sleep(0.01)
			expect(socks["a"], "j", "get put " + second, "ok queued 1")
			seen_running = seen_job = seen_waiting = False
			until_at = time.monotonic() + 120.0
			while True:
				reply = ask(socks["a"], "get put " + first).strip()
				if reply.startswith("ok done "):
					break
				if not reply.startswith("ok running "):
					raise failed("j: get put answered %r" % reply)
				seen_running = True
				jobs = urllib.parse.unquote(ask(socks["a"], "rrpc jobs").strip()[3:]).splitlines()
				seen_job = seen_job or any(l.startswith("adding ") and l.endswith(" big.bin") for l in jobs)
				seen_waiting = seen_waiting or any(l.startswith("adding 0 1 files ") for l in jobs)
				if time.monotonic() > until_at:
					raise failed("j: the put was still running after 120 s")
				time.sleep(0.05)
			root = reply.split()[2][:64]
			big_ref = reply.split()[2]
			if not (seen_running and seen_job and seen_waiting and whole("a", root)):
				raise failed("j: running %s, listed %s, one waiting %s, whole %s"
				             % (seen_running, seen_job, seen_waiting, whole("a", root)))
			if ask(socks["a"], "get put " + first).strip() != reply:
				raise failed("j: an add read once was not answered again")
			expect(socks["a"], "j", "remove put " + second, "ok")
			expect(socks["a"], "j", "get put " + second, "ok none")
			# THE ONE RUNNING, BY `now` (sec 1802): what a progress view knows
			# is the work, not its id. Nothing running, refused; one running,
			# named and cancelled.
			reply = ask(socks["a"], "remove put now").strip()
			if reply != "error nothing is being added":
				raise failed("j: remove put now with nothing running answered %r" % reply)
			third = ask(socks["a"], "add put " + big).strip().split()[1]
			until_at = time.monotonic() + 30.0
			while not ask(socks["a"], "get put now").strip().startswith("ok running "):
				if time.monotonic() > until_at:
					raise failed("j: get put now never said the add running")
				time.sleep(0.02)
			expect(socks["a"], "j", "remove put now", "ok")
			expect(socks["a"], "j", "get put " + third, "ok none")
			print("livecheck: j: the add running cancelled by `now`, and refused with none running")
			# ITS CHECK AT REST LISTED AS WORK, sec 1721: asked a slice a
			# request, A's jobs say it is checking between them.
			seen_checking = False
			until_at = time.monotonic() + 120.0
			while True:
				reply = ask(socks["a"], "get file " + root + " check").strip()
				if reply == "ok intact":
					break
				if not reply.startswith("ok checking "):
					raise failed("j: the check answered %r" % reply)
				jobs = urllib.parse.unquote(ask(socks["a"], "rrpc jobs").strip()[3:]).splitlines()
				seen_checking = seen_checking or any(
				        l.startswith("checking ") and len(l.split(" ", 5)) == 6 and l.split(" ", 5)[3] == "leaves"
				        for l in jobs)
				if time.monotonic() > until_at:
					raise failed("j: the check was still running after 120 s")
			if not seen_checking:
				raise failed("j: a check running was never among A's jobs")
			os.remove(big)
			print("livecheck: j: A took 48 MiB in a step at a time by its id, a second waited first in line, "
			      "listed as adding with one waiting; it ended whole, answered again; the second cancelled; "
			      "its check at rest listed as checking")

			# j2: A FETCH STOPPED BY HAND, sec 1810: B's jobs name the fetch's
			# root ahead of its name, and `remove file ROOT` ends the fetch
			# running -- refused before as "a transfer of it is running" --
			# takes what arrived, and the want: it does not come back.
			# B started again with one span out at once, as live_stream does:
			# over loopback a wide window takes 48 MiB before a poll sees it.
			os.environ["FZN_TUNE_FETCH_WINDOW"] = "1"
			os.environ["FZN_TUNE_LEAVES_A_ROUND"] = "1024"
			turn("b", "b-j2-slow")
			del os.environ["FZN_TUNE_FETCH_WINDOW"], os.environ["FZN_TUNE_LEAVES_A_ROUND"]
			if whole("b", root):
				raise failed("j2: B held the file before it asked for it")
			expect(socks["b"], "j2", "fetch file " + big_ref, "ok")
			seen = None
			until_at = time.monotonic() + 60.0
			while seen is None:
				jobs = urllib.parse.unquote(ask(socks["b"], "rrpc jobs").strip()[3:]).splitlines()
				# RUNNING, some leaves in: the fetch then holds the file busy.
				seen = next((l for l in jobs if l.startswith("fetching ") and (" root=%s " % root) in l
				             and int(l.split(" ", 5)[1]) > 0), None)
				if seen is None and whole("b", root):
					raise failed("j2: B had the whole file before its fetch was seen running")
				if time.monotonic() > until_at:
					raise failed("j2: B's fetch was never among its jobs with its root: %r" % jobs)
				time.sleep(0.02)
			reply = ask(socks["b"], "remove file " + root).strip()
			if reply != "ok":
				raise failed("j2: removing the file being fetched answered %r" % reply)
			for rnd in range(2):
				for who in ("a", "b"):
					turn(who, "%s-j2-%d" % (who, rnd))
				time.sleep(3)
			jobs = urllib.parse.unquote(ask(socks["b"], "rrpc jobs").strip()[3:]).splitlines()
			if any((" root=%s " % root) in l for l in jobs) or ask(socks["b"], "get file " + root).startswith("ok "):
				raise failed("j2: the fetch stopped came back: %r, %r"
				             % (jobs, ask(socks["b"], "get file " + root).strip()))
			print("livecheck: j2: B's fetch listed with its root, stopped running (%s of %s leaves) by "
			      "removing the file, and not fetched again" % tuple(seen.split(" ", 5)[1:3]))

			# k: A SIBLING SWITCHED OFF, SAID SO AT ONCE, sec 1710.
			started.pop("a").stop()
			for rnd in range(4):
				turn("b", "b-k%d" % rnd)
			took = time.monotonic()
			reply = ask(socks["b"], "rrpc jobs at " + a_key).strip()
			took = time.monotonic() - took
			if not reply.startswith("error ") or took > 1.0:
				raise failed("k: asked of A switched off, B answered %r after %.2f s" % (reply, took))
			print("livecheck: k: A switched off, B said so in %.2f s rather than waiting the call's 3 s" % took)
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started.values():
				d.stop()
			for pid in run.started:
				if os.path.exists("/proc/%d" % pid):
					try:
						with open("/proc/%d/cmdline" % pid, "rb") as fh:
							alive = run.fuzznetd.encode() in fh.read()
						with open("/proc/%d/stat" % pid) as fh:
							alive = alive and int(fh.read().rsplit(")", 1)[1].split()[1]) == os.getpid()
					except OSError:
						alive = False
					if alive:
						print("livecheck: FAILED -- daemon %d outlived its phase" % pid)
						return 1
	print("livecheck: each host kept what library/keep says, and nothing else")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
