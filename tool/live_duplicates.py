#!/usr/bin/env python3
"""The library's duplicates, found where the prints are: `make livecheck`, sec 1704.

One store, a root serving, built with a decoder, and an `ffmpeg` program to
make copies with (without either the run says SKIP). Put into its files as a
library does:

    0  with nothing printed -- a store new, or its files not yet looked at --
       `list duplicates`, `list duplicates copies` and `get duplicates`
       answer none, and the host lives on: a sanitized host once ended
       there, qsort handed NULL with nothing to sort (fuzzypickles'
       20261205T1854Z), so `make livecheck-san` runs this script too
    a  a picture as PNG, the same picture saved again a quarter the size as
       a poor JPEG, and another picture; a tune as WAV, the same tune as FLAC
       and as MP3, and another tune -- each printed (`add sound from 0`); and
       while they are, the host's `jobs` (sec 1705) says it is looking at
       the library, so many of the seven done
    b  `list duplicates` answers two groups: `looks`, the PNG trumping its
       JPEG (lossless, and more pixels); `sound`, a lossless copy trumping,
       the MP3 last -- and neither other picture nor other tune in any
    c  `list duplicates 1` answers the second group alone, and a FROM past
       the last group is refused; and the tunes, given no length by any tag,
       carry the one their hearing measured; between two lossless formats
       the one holding the audio in fewer bytes trumps (sec 1797), so the
       FLAC trumps the WAV
    d  a file put after, a copy of the other picture, joins it in a third
       group once printed: the groups are found again when the catalogue
       changes
    e  `fuzznet library-duplicates` says the same three groups, a line
       each, how then the roots, and "3 groups of duplicates" -- given the
       command line as a second argument; the sanitized run gives none
    f  the estate's settings: `library/trump smaller` turns the pictures'
       group round, the JPEG trumping; `library/duplicates-by looks` finds
       no tunes; `library/duplicates off` finds nothing; a contradiction
       (`larger smaller`), a method or a mode there is not, refused
    f2 a person's word (sec 1705), duplicates listed: the JPEG kept by its
       word trumps its PNG; the word taken back, the PNG again; the PNG kept
       only, and within a pass the host removes the JPEG though the estate
       only lists duplicates
    g  `library/duplicates remove`: within a pass the host removes every
       trumped copy it holds -- the JPEG, the FLAC, the MP3, the copy of the
       other picture -- and keeps every trump and every file in no group;
       `list duplicates` then finds none, and the host says why it removed
    g2 a mirrored copy and a true one put while the estate still removes
       (sec 2300): both are listed with the PNG, the true copy goes and the
       mirrored one stays, until a person says to keep the PNG only

And, a run of its own of a faults build with FZN_TUNE_DUPLICATES_GAP_MS=5000:

    h  after a and b, what has changed read only each 5 s: the JPEG is kept
       by a person's word and duplicates set to be removed, and the PNG
       goes, not the JPEG, though the groups in hand still say the PNG
       trumps (sec 2184, 2206)

BOUNDED FROM INSIDE as live_sound.py is, whose daemon handling and tune this
reuses: one deadline, the daemon in its own process group, checked gone.

Exit 0 on a pass, 1 on a failure.
"""

import os
import re
import socket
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
from live_sound import write_tune  # noqa: E402
from live_rpc import binary  # noqa: E402

live_trim.DEADLINE = time.monotonic() + 260.0
REMOVED_RE = re.compile(r"removed [0-9a-f]{16}\.\.\., a duplicate [0-9a-f]{16}\.\.\. trumps")


def ffmpeg(*args):
	"""ffmpeg, quietly: True where it made what it was asked."""
	try:
		return subprocess.run(["ffmpeg", "-v", "error", "-y"] + list(args), stdout=subprocess.DEVNULL,
		                      stderr=subprocess.DEVNULL, timeout=60).returncode == 0
	except (OSError, subprocess.TimeoutExpired):
		return False


def main(argv):
	if len(argv) not in (2, 3):
		print("usage: live_duplicates.py PATH_TO_FUZZNETD [PATH_TO_FUZZNET]", file=sys.stderr)
		return 2
	cli = os.path.abspath(argv[2]) if len(argv) == 3 else None

	class run:
		pass

	run.fuzznetd = os.path.abspath(argv[1])
	run.started = []
	port = str(free_slot(40000, 2, 500, 2))
	started = []
	with tempfile.TemporaryDirectory(prefix="fzn-live.") as scratch, \
	     tempfile.TemporaryDirectory(prefix="fzs.", dir="/tmp") as sock_dir:
		run.scratch = scratch
		store = os.path.join(scratch, "a")
		sock = os.path.join(sock_dir, "a")

		def made(name):
			return os.path.join(scratch, name)

		def put(path, kind):
			reply = ask(sock, "put file " + path)
			if not reply.startswith("ok "):
				raise failed("put file %s answered %r" % (path, reply))
			root = reply.split()[1][:64]
			expect(sock, "put", "add catalog %s kind %s" % (root, kind), "ok")
			return root

		def listed(root):
			out, rows = {}, 0
			while True:
				reply = ask(sock, "list catalog %s %d" % (root, rows)).split()
				if len(reply) < 3 or reply[0] != "ok":
					raise failed("list catalog answered %r" % reply)
				for row in reply[3:]:
					_, name, value, _ = row.split(",")
					out[name] = urllib.parse.unquote(value)
				rows += len(reply) - 3
				if rows >= int(reply[1]) or len(reply) == 3:
					return out

		def printed(roots, what, none_gone=True):
			while time.monotonic() < live_trim.DEADLINE:
				if all(listed(r).get("printed") in ("1", "2") for r in roots):
					return
				# A COPY REMOVED HAS NO PRINT TO WAIT FOR, and the deadline said nothing of why.
				gone = REMOVED_RE.search(started[0].log())
				if gone and none_gone:
					raise failed("%s: a copy was removed though the estate only lists duplicates: %s"
					             % (what, gone.group(0)))
				time.sleep(0.3)
			raise failed("%s: not every file was printed: %r" % (what, [listed(r) for r in roots]))

		def groups(frm=None):
			reply = ask(sock, "list duplicates" + ("" if frm is None else " %d" % frm)).split()
			if len(reply) < 3 or reply[0] != "ok":
				raise failed("list duplicates answered %r" % reply)
			return int(reply[1]), [g.split(",") for g in reply[3:]]

		try:
			# THE FILES, made before the host starts, so a host with no
			# decoder or a machine with no ffmpeg is told before anything runs.
			pictures = ffmpeg("-f", "lavfi", "-i", "mandelbrot=s=640x480", "-frames:v", "1", made("a.png")) \
			    and ffmpeg("-i", made("a.png"), "-vf", "scale=320:240", "-q:v", "20", made("a_small.jpg")) \
			    and ffmpeg("-f", "lavfi", "-i", "testsrc2=s=640x480", "-frames:v", "1", made("b.png")) \
			    and ffmpeg("-f", "lavfi", "-i", "testsrc2=s=640x480", "-frames:v", "1", "-vf", "scale=480:360",
			               "-q:v", "6", made("b_copy.jpg")) \
			    and ffmpeg("-i", made("a.png"), "-vf", "hflip,scale=400:300", "-q:v", "4", made("a_mirror.jpg")) \
			    and ffmpeg("-i", made("a.png"), "-vf", "scale=360:270", "-q:v", "4", made("a_later.jpg"))
			write_tune(made("tune.wav"))
			write_tune(made("other.wav"), up=5)
			tunes = ffmpeg("-i", made("tune.wav"), "-c:a", "flac", made("tune.flac")) \
			    and ffmpeg("-i", made("tune.wav"), "-c:a", "libmp3lame", "-b:a", "128k", made("tune.mp3"))
			if not pictures or not tunes:
				print("livecheck: SKIP -- no ffmpeg program to make copies with (or no libmp3lame)")
				return 0
			os.mkdir(store)
			command(run, ["--fuzznet-dir=" + store, "--new-root"], None)
			started.append(daemon(run, "a", store, sock, extra=["--udp-port=" + port]))
			started[0].wait_for(ROUND_DONE_RE, "A's round")

			# 0: NOTHING PRINTED: none, and the host lives on. A file
			# catalogued and not printed, as fuzzypickles' Library met it.
			unprinted = made("unprinted.txt")
			with open(unprinted, "w") as fh:
				fh.write("words, no picture\n")
			put(unprinted, "text/plain")
			for line, want in (("list duplicates", "ok 0 0"), ("list duplicates copies", "ok 0 0"),
			                   ("get duplicates", "ok 0 0 0 0 0 0")):
				got = ask(sock, line).strip()
				if got != want:
					raise failed("0: %s with nothing printed answered %r, not %r" % (line, got, want))
			# AND IN BINARY, sec 1957: the six figures a row, then ok.
			got = binary(sock, bytes([0x01, 0x98]))
			if got != [bytes([0x01, 0x99]) + bytes(48), bytes([0x13, 0, 0])]:
				raise failed("0: the duplicates' figures asked in binary answered %r" % got)
			if started[0].proc.poll() is not None:
				raise failed("0: the host ended answering for duplicates with nothing printed")
			print("livecheck: 0: nothing printed, none found, and the host lives on")

			# a: put and printed.
			png = put(made("a.png"), "image/png")
			jpg = put(made("a_small.jpg"), "image/jpeg")
			other_picture = put(made("b.png"), "image/png")
			wav = put(made("tune.wav"), "audio/wav")
			flac = put(made("tune.flac"), "audio/flac")
			mp3 = put(made("tune.mp3"), "audio/mpeg")
			other_tune = put(made("other.wav"), "audio/wav")
			every = [png, jpg, other_picture, wav, flac, mp3, other_tune]
			reply = ask(sock, "add sound from 0")
			if reply.startswith("error this host was built with no decoder"):
				print("livecheck: SKIP -- this fuzznetd was built with no decoder (FZN_MEDIA_DECODE=0)")
				return 0
			if not reply.startswith("ok "):
				raise failed("a: add sound from 0 answered %r" % reply)
			# THE LOOKING SEEN WHILE IT RUNS: seven files take seconds.
			jobs = urllib.parse.unquote(ask(sock, "rrpc jobs").strip()[3:])
			looking = [j.split(" ", 5) for j in jobs.splitlines() if j.startswith("looking ")]
			if len(looking) != 1 or looking[0][3] != "files" or int(looking[0][2]) < 2 \
			   or int(looking[0][1]) > int(looking[0][2]):
				raise failed("a: while seven files were looked at, jobs said %r" % jobs)
			printed(every, "a")
			print("livecheck: a: seven files put and printed, the looking seen as a job meanwhile (%s of %s)"
			      % (looking[0][1], looking[0][2]))

			# b: two groups.
			total, got = groups()
			by_how = {g[0]: g[1:] for g in got}
			if total != 2 or len(got) != 2 or set(by_how) != {"looks", "sound"}:
				raise failed("b: list duplicates found %d: %r" % (total, got))
			if by_how["looks"] != [png, jpg]:
				raise failed("b: the pictures' group is %r, not the PNG trumping its JPEG" % by_how["looks"])
			if sorted(by_how["sound"]) != sorted([wav, flac, mp3]) or by_how["sound"][-1] != mp3:
				raise failed("b: the tunes' group is %r, not a lossless copy trumping, the MP3 last"
				             % by_how["sound"])
			if any(r in g for g in got for r in (other_picture, other_tune)):
				raise failed("b: another picture or tune was grouped: %r" % got)
			print("livecheck: b: the PNG trumps its JPEG, and a lossless copy the MP3")

			# h: GROUPS OF BEFORE A WORD, alone.
			if os.environ.get("FZN_TUNE_DUPLICATES_GAP_MS"):
				def whole(root):
					try:
						os.unlink(made("out-h"))
					except OSError:
						pass
					return ask(sock, "get file %s %s" % (root, made("out-h"))).startswith("ok")

				expect(sock, "h", "set duplicates kept %s this" % jpg, "ok")
				expect(sock, "h", "set setting estate library/duplicates remove", "ok")
				began = time.monotonic()
				while whole(png) and whole(jpg):
					if time.monotonic() - began > 40:
						raise failed("h: 40 s on, neither the PNG nor the JPEG has gone")
					time.sleep(0.3)
				if not whole(jpg):
					raise failed("h: the JPEG a person said to keep was removed, by groups found before the word")
				print("livecheck: h: the copy kept by a word said after the groups were found stayed, and "
				      "the other went in %.1f s" % (time.monotonic() - began))
				return 0

			# c: paged.
			_, first = groups()
			total, got = groups(1)
			if total != 2 or got != first[1:]:
				raise failed("c: from 1 answered %d %r, not the second of %r" % (total, got, first))
			# TWO LOSSLESS FORMATS, sec 1797: their bytes a second say how each
			# compresses, so the FLAC, the same audio in fewer, trumps the WAV.
			if by_how["sound"] != [flac, wav, mp3] or abs(int(listed(flac).get("duration", "0")) - 30000) > 100:
				raise failed("c: the tunes' group is %r, FLAC's duration %r: the FLAC should trump "
				             "the WAV; FLAC says %r, WAV %r" % (by_how["sound"], listed(flac).get("duration"),
				                                               sorted(listed(flac)), sorted(listed(wav))))
			reply = ask(sock, "list duplicates 3")
			if not reply.startswith("malformed"):
				raise failed("c: a FROM past the last group answered %r" % reply)
			print("livecheck: c: a page from the second group, one past the last refused; the FLAC, "
			      "its length heard, trumps the WAV")

			# d: found again.
			copy = put(made("b_copy.jpg"), "image/jpeg")
			expect(sock, "d", "add sound " + copy, "ok 1 1")
			printed([copy], "d")
			total, got = groups()
			if total != 3 or ["looks", other_picture, copy] not in got:
				raise failed("d: after a copy of the other picture, list duplicates found %d: %r" % (total, got))
			print("livecheck: d: a copy put later joined its picture in a third group")

			# e: the command line, where it was given.
			if not cli:
				print("livecheck: e: SKIP -- no command line given")
			else:
				r = subprocess.run([cli, "library-duplicates", "--node-socket", sock], capture_output=True,
				                   text=True, timeout=30)
				lines = r.stdout.splitlines()
				if r.returncode != 0 or lines[-1:] != ["3 groups of duplicates"] \
				   or sorted(l.split() for l in lines[:-1]) != sorted(got):
					raise failed("e: library-duplicates said %r (rc %d), not %r"
					             % (r.stdout + r.stderr, r.returncode, got))
				print("livecheck: e: the command line says the same three groups")

			# f: the settings.
			expect(sock, "f", "set setting estate library/trump smaller", "ok")
			_, got = groups()
			if ["looks", jpg, png] not in got:
				raise failed("f: with library/trump smaller, the groups are %r: the JPEG should trump" % got)
			expect(sock, "f", "set setting estate library/trump lossless pixels rate longer said", "ok")
			expect(sock, "f", "set setting estate library/duplicates-by looks", "ok")
			total, got = groups()
			if total != 2 or any(g[0] != "looks" for g in got):
				raise failed("f: found by looks alone, the groups are %d %r" % (total, got))
			expect(sock, "f", "set setting estate library/duplicates off", "ok")
			if groups() != (0, []):
				raise failed("f: with library/duplicates off, the groups are %r" % (groups(),))
			for key, bad in (("library/trump", "larger smaller"), ("library/duplicates-by", "hash"),
			                 ("library/duplicates", "delete")):
				reply = ask(sock, "set setting estate %s %s" % (key, bad))
				if reply.startswith("ok"):
					raise failed("f: %s %s answered %r" % (key, bad, reply))
			expect(sock, "f", "remove setting estate library/duplicates-by", "ok")
			print("livecheck: f: the trump order turned a group round, a method chose, off found nothing, "
			      "and three bad values were refused")

			# f2: A PERSON'S WORD, duplicates listed.
			expect(sock, "f2", "remove setting estate library/duplicates", "ok")
			expect(sock, "f2", "set duplicates kept %s this" % jpg, "ok")
			_, got = groups()
			if ["looks", jpg, png] not in got:
				raise failed("f2: the JPEG kept by a person's word did not trump: %r" % got)
			expect(sock, "f2", "remove duplicates kept %s" % jpg, "ok")
			_, got = groups()
			if ["looks", png, jpg] not in got:
				raise failed("f2: the word taken back, the PNG did not trump again: %r" % got)
			reply = ask(sock, "set duplicates kept %s this" % ("ab" * 32))
			if not reply.startswith("error"):
				raise failed("f2: a file in no group kept answered %r" % reply)
			# THE WORD IN BINARY, sec 1957: as the verb, kept and taken back,
			# and a file in no group refused in the verb's words.
			for kept, first in ((1, jpg), (0, png)):
				got = binary(sock, bytes([0x01, 0x97]) + bytes.fromhex(jpg) + bytes([kept]))
				if got != [bytes([0x13, 0, 0])]:
					raise failed("f2: the JPEG's word %d in binary answered %r" % (kept, got))
				_, now = groups()
				if ["looks", first, png if first == jpg else jpg] not in now:
					raise failed("f2: the word %d said in binary did not turn the group: %r" % (kept, now))
			got = binary(sock, bytes([0x01, 0x97]) + bytes.fromhex("ab" * 32) + bytes([1]))
			if len(got) != 1 or got[0][:2] != bytes([0x13, 3]):
				raise failed("f2: a file in no group kept in binary answered %r" % got)
			# HELD UP TO THE WORD, so its going is the word's doing.
			if not ask(sock, "get file %s %s" % (jpg, made("out-f2j"))).startswith("ok"):
				raise failed("f2: the JPEG was not held before the PNG was kept only")
			expect(sock, "f2", "set duplicates kept %s only" % png, "ok")
			began = time.monotonic()
			while ask(sock, "get file %s %s" % (jpg, made("out-f2"))).startswith("ok"):
				try:
					os.unlink(made("out-f2"))
				except OSError:
					pass
				if time.monotonic() - began > 40:
					raise failed("f2: 40 s on, the JPEG of a group kept only by its PNG is still held")
				time.sleep(0.5)
			if not ask(sock, "get file %s %s" % (png, made("out-f2p"))).startswith("ok"):
				raise failed("f2: the PNG kept only went too")
			started[0].wait_for(re.compile(r"as its owner kept that copy only"), "the host saying why", within=5.0)
			print("livecheck: f2: a person's word trumped the order and was taken back; kept only, the "
			      "JPEG went in %.1f s with duplicates only listed" % (time.monotonic() - began))

			# g: remove.
			trumped = [wav, mp3, copy]
			kept = [png, flac, other_picture, other_tune]
			# A SUBSCRIBER ACROSS THE REMOVALS, sec 1744: nobody asks for them,
			# so no verb's answer tells it, and fuzzypickles' Library went on
			# listing a copy that was gone.
			sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
			sub.connect(sock)
			sub.sendall(b"get events\n")
			sub.settimeout(10.0)
			heard = b""
			while b"ok events\n" not in heard:
				heard += sub.recv(4096)
			expect(sock, "g", "set setting estate library/duplicates remove", "ok")
			began = time.monotonic()

			def held(root):
				return ask(sock, "get file " + root + " " + made("out-" + root[:8])).startswith("ok")

			while any(held(r) for r in trumped):
				for r in trumped:
					try:
						os.unlink(made("out-" + r[:8]))
					except OSError:
						pass
				if time.monotonic() - began > 40:
					raise failed("g: 40 s on, the host still holds a trumped copy: %r"
					             % [r for r in trumped if held(r)])
				time.sleep(0.5)
			took = time.monotonic() - began
			heard = heard.split(b"ok events\n", 1)[1]
			try:
				while b"event catalog" not in heard:
					heard += sub.recv(4096)
			except socket.timeout:
				raise failed("g: the removals were told to no subscriber: it heard %r" % heard)
			finally:
				sub.close()
			if not all(held(r) for r in kept):
				raise failed("g: a trump or a file in no group went: %r" % [r for r in kept if not held(r)])
			if groups() != (0, []):
				raise failed("g: after the removals, list duplicates found %r" % (groups(),))
			started[0].wait_for(REMOVED_RE, "the host saying why it removed a copy", within=5.0)
			print("livecheck: g: library/duplicates remove: four trumped copies removed in %.1f s, every trump "
			      "and every other file kept, none found after" % took)

			# g2: MIRRORED, listed and let stay. The true copy's going says a
			# pass has been.
			expect(sock, "g2", "set setting estate library/duplicates list", "ok")
			expect(sock, "g2", "remove duplicates kept %s" % png, "ok")
			mirror = put(made("a_mirror.jpg"), "image/jpeg")
			later = put(made("a_later.jpg"), "image/jpeg")
			for r in (mirror, later):
				if not ask(sock, "add sound " + r).startswith("ok 1 "):
					raise failed("g2: a copy's print was not asked for")
			printed([mirror, later], "g2", none_gone=False)
			# AS A HOST OF BEFORE PRINTED IT: made again, by every pixel.
			if listed(mirror).get("printed") != "2":
				raise failed("g2: a picture's printing is %r" % listed(mirror))
			expect(sock, "g2", "add catalog %s printed 1" % mirror, "ok")
			ask(sock, "add sound " + mirror)
			while listed(mirror).get("printed") != "2":
				time.sleep(0.3)
			total, got = groups()
			if total != 1 or got[0][:2] != ["looks", png] or sorted(got[0][2:]) != sorted([mirror, later]):
				raise failed("g2: a mirrored copy and another were not grouped with their PNG: %d %r" % (total, got))

			def went(root, what):
				began = time.monotonic()
				while held(root):
					try:
						os.unlink(made("out-" + root[:8]))
					except OSError:
						pass
					if time.monotonic() - began > 40:
						raise failed("g2: 40 s on, %s is still held" % what)
					time.sleep(0.5)

			expect(sock, "g2", "set setting estate library/duplicates remove", "ok")
			went(later, "the true copy")
			time.sleep(3.0)
			if not held(mirror) or groups() != (1, [["looks", png, mirror]]):
				raise failed("g2: the mirrored copy went, or is listed no more: %r" % (groups(),))
			expect(sock, "g2", "set duplicates kept %s only" % png, "ok")
			went(mirror, "the mirrored copy of a picture kept only")
			print("livecheck: g2: a mirrored copy is listed and stays where a true one goes, until a person "
			      "keeps the PNG only")
		except failed as e:
			print("livecheck: FAILED -- %s" % e)
			return 1
		except subprocess.TimeoutExpired as e:
			print("livecheck: FAILED -- a command passed its deadline: %s" % e)
			return 1
		finally:
			for d in started:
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
	print("livecheck: the library's duplicates were found, each group trumped as the order says")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
