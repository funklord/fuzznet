#!/usr/bin/env python3
"""Duplicates over plain folders, removing nothing: `make livecheck`, sec 1788.

`fuzznet-duplicates` over a tree made here with an `ffmpeg` program (without
one, or with a build that has no decoder, the run says SKIP):

    a  a picture as PNG and saved again smaller as JPEG: the PNG trumps, the
       JPEG is proposed; a 64 by 48 copy -- an icon -- is in no group
    b  a tune as FLAC, as MP3 and as an MP3 under a --keep-root: the FLAC
       trumps, the kept copy stays and says a copy outside trumps it; another
       tune is in no group
    c  a copy named by a playlist stays; an album's cover, the picture again,
       stays as a member
    d  two tunes of one folder sharing an album tag stay as an album's, though
       the same tune loose in another folder, at a higher rate, trumps them
    e  a video and its copies in another container and as an episode
       (S01E02): a copy proposed, its subtitle said with it; the episode never
    f  under --ignore-root, a copy is not looked at at all
    g  every file made is still there: nothing was removed
    i  a second run takes every print from its --cache and says the same; the
       cache is its user's alone; a file changed since is read again
    h  from the first real run: a copy in an attic, though it trumps by
       pixels, keeps nothing -- the best outside it does; a picture in a
       folder beside a Makefile stays, a project's; two screenshots of one
       size and no camera date, alike within sec 1704's 15 bits, stay, while
       a re-save of one of them goes
    j  from ~/claude's run on a laptop's media (sec 1797): a film's twin under
       a kept root keeps the group and the laptop's copy goes; a 720p MP4
       with its index at the end trumps a 240p one that says more of itself;
       two neighbours of a numbered photo set stay, and a photograph with
       another camera date is not proposed; the same one re-saved with its
       date goes; a tune
       of a folder numbered as tracks stays though a better copy is loose;
       a FLAC trumps an AIFF of the same audio; a series folder whose every
       episode has its twin in one kept folder is proposed whole
    k  with --parts (sec 2300): a crop, a crop turned a quarter and the picture
       in a border are said, and where, the larger the whole; a mirrored copy
       stays, and no part is proposed; without --parts none is said

Exit 0 on a pass, 1 on a failure, 0 with SKIP said where it cannot run.
"""

import os
import shutil
import struct
import subprocess
import sys
import tempfile

DEADLINE_S = 240


def ffmpeg(*args):
	try:
		return subprocess.run(["ffmpeg", "-v", "error", "-y"] + list(args), stdout=subprocess.DEVNULL,
		                      stderr=subprocess.DEVNULL, timeout=60).returncode == 0
	except (OSError, subprocess.TimeoutExpired):
		return False


def dated(src, dst, when):
	"""`src`, a JPEG, written to `dst` with an EXIF DateTimeOriginal of `when`."""
	text = when.encode() + b"\0"
	# TIFF big-endian: IFD0 at 8 holding the Exif IFD's pointer; the Exif IFD
	# at 26 holding DateTimeOriginal, its 20 bytes at 44.
	tiff = b"MM\0*" + struct.pack(">I", 8)
	tiff += struct.pack(">H", 1) + struct.pack(">HHII", 0x8769, 4, 1, 26) + struct.pack(">I", 0)
	tiff += struct.pack(">H", 1) + struct.pack(">HHII", 0x9003, 2, len(text), 44) + struct.pack(">I", 0)
	tiff += text
	app1 = b"Exif\0\0" + tiff
	with open(src, "rb") as f:
		data = f.read()
	with open(dst, "wb") as f:
		f.write(data[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + data[2:])


def main(argv):
	if len(argv) != 2:
		print("usage: live_duplicates_in.py PATH_TO_FUZZNET_DUPLICATES", file=sys.stderr)
		return 2
	prog = os.path.abspath(argv[1])
	with tempfile.TemporaryDirectory(prefix="fzn-dupin.") as d:
		def p(*parts):
			path = os.path.join(d, *parts)
			os.makedirs(os.path.dirname(path), exist_ok=True)
			return path

		made = ffmpeg("-f", "lavfi", "-i", "mandelbrot=s=800x600", "-frames:v", "1", p("scan", "pics", "a.png")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=400:300", p("scan", "pics", "a_small.jpg")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=64:48", p("scan", "pics", "icon.png")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=500:375", p("scan", "album", "cover.jpg")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=600:450", p("scan", "old", "a_old.jpg"))
		for name, seed in (("song", 7), ("other", 9), ("one", 11), ("two", 13)):
			made = made and ffmpeg("-f", "lavfi", "-i", "anoisesrc=d=70:c=pink:seed=%d" % seed, "-ac", "2",
			                       p("src", name + ".flac"))
		made = made and ffmpeg("-i", p("src", "song.flac"), p("scan", "loose", "song.flac")) \
		    and ffmpeg("-i", p("src", "song.flac"), "-b:a", "128k", p("scan", "loose", "song.mp3")) \
		    and ffmpeg("-i", p("src", "song.flac"), "-b:a", "96k", p("kept", "music", "song.mp3")) \
		    and ffmpeg("-i", p("src", "song.flac"), "-b:a", "96k", p("scan", "listed", "song.mp3")) \
		    and ffmpeg("-i", p("src", "other.flac"), "-b:a", "128k", p("scan", "loose", "other.mp3"))
		for name in ("one", "two"):
			made = made and ffmpeg("-i", p("src", name + ".flac"), "-b:a", "96k", "-metadata", "album=Harbour",
			                       p("scan", "album", name + ".mp3")) \
			    and ffmpeg("-i", p("src", name + ".flac"), "-b:a", "192k", p("scan", "loose2", name + ".mp3"))
		made = made and ffmpeg("-f", "lavfi", "-i", "testsrc2=s=640x360:d=12", "-pix_fmt", "yuv420p",
		                       p("scan", "vid", "film.mp4")) \
		    and ffmpeg("-i", p("scan", "vid", "film.mp4"), "-c:v", "mpeg4", "-q:v", "4", p("scan", "vid", "film.avi")) \
		    and ffmpeg("-i", p("scan", "vid", "film.mp4"), p("scan", "series", "Show.S01E02.mkv"))
		# FROM THE FIRST REAL RUN (2026-12-12): a program's screenshots, a
		# board's render in a project, an attic's copy, two dialogs alike.
		box = "drawbox=x=0:y=0:w=400:h=30:c=0x3050a0:t=fill,drawbox=x=150:y=250:w=100:h=30:c=0x808080:t=fill"
		made = made and ffmpeg("-f", "lavfi", "-i", "color=c=0xd0d0d0:s=400x300", "-vf",
		                       box + ",drawbox=x=40:y=100:w=120:h=12:c=black:t=fill", "-frames:v", "1",
		                       p("scan", "shots", "failed.png")) \
		    and ffmpeg("-f", "lavfi", "-i", "color=c=0xd0d0d0:s=400x300", "-vf",
		               box + ",drawbox=x=40:y=100:w=200:h=12:c=black:t=fill,drawbox=x=40:y=140:w=90:h=12:c=black:t=fill",
		               "-frames:v", "1", p("scan", "shots", "success.png")) \
		    and ffmpeg("-i", p("scan", "shots", "failed.png"), "-compression_level", "0",
		               p("scan", "shots2", "failed_again.png")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=700:525", p("scan", "prog", "doc", "shot.png")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "scale=1000:750", p("scan", "board", "attic", "render.png"))
		# j: FROM ~/claude's RUN ON A LAPTOP'S MEDIA, sec 1797.
		# A SOFT PICTURE AND A FIXED COUNT OF THREADS, sec 2129: x264's output follows how many it
		# runs, one a processor unless told, and testsrc2's flat fields stood 8 to 22 bits from
		# their own small copy where 15 is the most a copy may, so this passed by the machine.
		made = made and ffmpeg("-f", "lavfi", "-i", "gradients=s=1280x720:d=8:n=4:speed=0.05:seed=7",
		                       "-pix_fmt", "yuv420p", "-threads", "4", p("scan", "clips", "720P_big.mp4")) \
		    and ffmpeg("-i", p("scan", "clips", "720P_big.mp4"), "-vf", "scale=426:240", "-movflags", "+faststart",
		               "-threads", "4",
		               "-metadata", "title=small", "-metadata", "artist=somebody", "-metadata", "comment=x",
		               p("scan", "clips", "240P_small.mp4")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-q:v", "3", p("scan", "shoot", "shoot-0305.jpg")) \
		    and ffmpeg("-i", p("scan", "pics", "a.png"), "-q:v", "5", p("scan", "shoot", "shoot-0307.jpg")) \
		    and ffmpeg("-f", "lavfi", "-i", "mandelbrot=s=640x480:start_scale=2", "-frames:v", "1", "-q:v", "3",
		               p("src", "beach.jpg")) \
		    and ffmpeg("-i", p("src", "beach.jpg"), "-q:v", "6", p("src", "beach_again.jpg")) \
		    and ffmpeg("-f", "lavfi", "-i", "anoisesrc=d=70:c=pink:seed=17", "-ac", "2", p("src", "three.flac")) \
		    and ffmpeg("-i", p("src", "three.flac"), p("scan", "aiff", "three.aiff")) \
		    and ffmpeg("-i", p("src", "three.flac"), "-metadata", "title=Three", "-metadata", "artist=Someone",
		               p("scan", "flac", "three.flac"))
		made = made and ffmpeg("-f", "lavfi", "-i", "testsrc=s=480x270:d=6", "-pix_fmt", "yuv420p",
		                       p("scan", "copied", "Show", "Show.S01E01.mp4")) \
		    and ffmpeg("-f", "lavfi", "-i", "smptebars=s=480x270:d=6", "-pix_fmt", "yuv420p",
		               p("scan", "copied", "Show", "Show.S01E02.mp4"))
		for n, name in ((1, "one"), (2, "two"), (3, "song")):
			made = made and ffmpeg("-i", p("src", name + ".flac"), "-b:a", "96k",
			                       p("scan", "mine", "%02d - %s.mp3" % (n, name)))
		if made:
			with open(p("scan", "prog", "Makefile"), "w") as f:
				f.write("all:\n")
			# UNDER A KEPT ROOT WHOSE PATH SORTS AFTER the scanned tree's, as
			# ~/nas/video after ~/nas/backup: the tie went to the path.
			shutil.copyfile(p("scan", "vid", "film.avi"), p("zkept", "video", "film.avi"))
			# A SERIES COPIED BEFORE IT WAS SORTED: each episode's twin in one
			# kept folder, so the folder could go whole.
			for ep in ("Show.S01E01.mp4", "Show.S01E02.mp4"):
				shutil.copyfile(p("scan", "copied", "Show", ep), p("zkept", "series", "Show", ep))
			# TWO SHOTS: the same scene, other moments; and a re-save of one,
			# its date kept, which is a copy.
			dated(p("src", "beach.jpg"), p("scan", "trip", "beach.jpg"), "2025:07:01 10:00:00")
			dated(p("src", "beach.jpg"), p("scan", "trip2", "beach_later.jpg"), "2025:07:01 10:00:09")
			dated(p("src", "beach_again.jpg"), p("scan", "resaved", "beach_copy.jpg"), "2025:07:01 10:00:00")
		if not made:
			print("livecheck: duplicates-in SKIPPED -- no ffmpeg program to make copies with")
			return 0
		with open(p("scan", "vid", "film.srt"), "w") as f:
			f.write("1\n00:00:01,000 --> 00:00:02,000\nhello\n")
		with open(p("scan", "listed", "list.m3u"), "w") as f:
			f.write("#EXTM3U\nsong.mp3\n")
		everything = sorted(os.path.join(r, n) for r, _, ns in os.walk(d) for n in ns)
		try:
			argv = [prog, "--cache", os.path.join(d, "prints"), "--keep-root", p("kept"), "--keep-root",
			        os.path.join(d, "zkept"), "--ignore-root",
			        p("scan", "old"), p("scan")]
			r = subprocess.run(argv, capture_output=True, text=True, timeout=DEADLINE_S)
			again = subprocess.run(argv, capture_output=True, text=True, timeout=DEADLINE_S)
		except subprocess.TimeoutExpired:
			print("livecheck: FAILED -- fuzznet-duplicates ran past %d s" % DEADLINE_S, file=sys.stderr)
			return 1
		if "no FFmpeg" in r.stderr:
			print("livecheck: duplicates-in SKIPPED -- this build has no decoder")
			return 0
		rows = [ln.split("\t") for ln in r.stdout.splitlines()]
		said = {}
		for row in rows:
			if row[0] in ("keep", "remove", "stays", "with"):
				said[os.path.relpath(row[1], d)] = row[0] + ("\t" + row[2] if len(row) > 2 else "")

		def fail(why):
			print("livecheck: FAILED -- %s\n%s%s" % (why, r.stdout, r.stderr), file=sys.stderr)
			return 1

		if r.returncode != 0:
			return fail("it ended %d" % r.returncode)
		want = {
			"scan/pics/a.png": "keep\ttrumps outside an attic",
			"scan/board/attic/render.png": "remove",
			"scan/prog/doc/shot.png": "stays\tmember: a software or project tree's",
			"scan/pics/a_small.jpg": "remove",
			"scan/album/cover.jpg": "stays\tmember: an album's cover",
			"scan/loose/song.flac": "keep",
			"scan/loose/song.mp3": "remove",
			"kept/music/song.mp3": "stays\tunder a kept root; the copy that trumps it is outside one",
			"scan/listed/song.mp3": "stays\tnamed by a playlist",
			"scan/album/one.mp3": "stays\tmember: a tune of an album",
			"scan/loose2/one.mp3": "keep",
			"scan/vid/film.srt": "with",
		}
		for path, how in sorted(want.items()):
			if not said.get(path, "").startswith(how):
				return fail("%s said %r, not %r" % (path, said.get(path), how))
		pair = sorted(said.get(k, "").split("\t")[0] for k in ("scan/shots/failed.png", "scan/shots2/failed_again.png"))
		if said.get("scan/shots/success.png", "") != "stays\talike, not shown to be a copy: one size, no camera date" \
		   or pair != ["keep", "remove"]:
			return fail("two screenshots alike were not kept apart, or a re-save of one was not proposed: %r %r"
			            % (said.get("scan/shots/success.png"), pair))
		print("livecheck: a-d: the lossless copy trumps; kept roots, a playlist's and an album's stay")
		print("livecheck: h: an attic's copy trumps nothing; a project's picture stays; two screenshots "
		      "alike stay, a re-save of one goes")
		for path in ("scan/pics/icon.png", "scan/loose/other.mp3", "scan/old/a_old.jpg"):
			if path in said:
				return fail("%s was in a group: %r" % (path, said[path]))
		films = [k for k in ("scan/vid/film.mp4", "scan/vid/film.avi") if said.get(k, "").startswith("remove")]
		if not films or said.get("scan/series/Show.S01E02.mkv", "stays").startswith("remove"):
			return fail("no video's copy was proposed, or an episode was")
		print("livecheck: e-f: a film copy proposed with its subtitle; the episode, the icon, the "
		      "other tune and the ignored root in none")
		want = {
			"zkept/video/film.avi": "keep\tunder a kept root, as good as any",
			"scan/vid/film.avi": "remove",
			"scan/clips/720P_big.mp4": "keep",
			"scan/clips/240P_small.mp4": "remove",
			"scan/mine/01 - one.mp3": "stays\tmember: a tune of a folder put in order",
			"scan/flac/three.flac": "keep",
			"scan/aiff/three.aiff": "remove",
		}
		for path, how in sorted(want.items()):
			if not said.get(path, "").startswith(how):
				return fail("j: %s said %r, not %r" % (path, said.get(path), how))
		shoot = sorted(said.get(k, "") for k in ("scan/shoot/shoot-0305.jpg", "scan/shoot/shoot-0307.jpg"))
		neighbour = "stays\talike, another shot: a numbered set's neighbour"
		if any(x != neighbour and not x.startswith("keep") for x in shoot) or neighbour not in shoot:
			return fail("j: a numbered set's neighbours were not both kept: %r" % shoot)
		if said.get("scan/trip2/beach_later.jpg", "").startswith("remove"):
			return fail("j: a photograph taken at another moment was proposed")
		folders = [row for row in rows if row[0] == "folder"]
		if [os.path.relpath(row[1], d) for row in folders] != ["scan/copied/Show"] \
		   or not folders[0][3].endswith(os.path.join("zkept", "series", "Show")):
			return fail("j: the copied series was not proposed whole beside its kept twin: %r" % folders)
		beach = sorted(said.get(k, "").split("\t")[0] for k in ("scan/trip/beach.jpg", "scan/resaved/beach_copy.jpg"))
		if beach != ["keep", "remove"]:
			return fail("j: a photograph re-saved with its date kept was not proposed: %r" % beach)
		print("livecheck: j: a kept root's twin keeps; a 720p MP4 indexed at its end trumps 240p; a numbered "
		      "set's neighbours and other moments stay, a re-save goes; a track-numbered folder's tune "
		      "stays; FLAC over AIFF")
		after = sorted(x for x in (os.path.join(r_, n) for r_, _, ns in os.walk(d) for n in ns)
		               if x != os.path.join(d, "prints"))
		if after != everything:
			return fail("files changed: %r" % sorted(set(everything) ^ set(after)))
		# i: THE PRINTS KEPT: a second run reads none of the files again, and
		# says the same; the cache is its user's alone.
		held = [ln for ln in again.stderr.splitlines() if "as the cache" in ln]
		if again.stdout != r.stdout or not held or not held[0].split()[1] == r.stderr.split()[1]:
			return fail("a second run did not take every print from the cache, or said otherwise: %r" % held)
		if os.stat(os.path.join(d, "prints")).st_mode & 0o077:
			return fail("the cache is readable by others")
		# A FILE CHANGED SINCE is read again, the rest taken.
		st = os.stat(p("scan", "loose", "other.mp3"))
		os.utime(p("scan", "loose", "other.mp3"), ns=(st.st_atime_ns, st.st_mtime_ns + 1000))
		third = subprocess.run(argv, capture_output=True, text=True, timeout=DEADLINE_S)
		held3 = [ln for ln in third.stderr.splitlines() if "as the cache" in ln]
		if not held3 or int(held3[0].split()[1]) != int(r.stderr.split()[1]) - 1:
			return fail("a file changed since was taken from the cache, or the rest were not: %r" % held3)
		print("livecheck: i: a second run took all %s prints from the cache and said the same; a file "
		      "changed since was read again" % held[0].split()[1])
		# k: CROPS, sec 2300, in a tree of their own.
		if not (ffmpeg("-i", p("scan", "pics", "a.png"), p("cut", "one", "whole.png"))
		        and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "crop=560:420:60:90", "-q:v", "3",
		                   p("cut", "two", "crop.jpg"))
		        and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "crop=560:420:60:90,transpose=1,scale=300:400", "-q:v",
		                   "3", p("cut", "three", "turned.jpg"))
		        and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "pad=900:700:50:50:white", p("cut", "four", "border.png"))
		        and ffmpeg("-i", p("scan", "pics", "a.png"), "-vf", "hflip,scale=640:480", "-q:v", "3",
		                   p("cut", "five", "mirror.jpg"))):
			return fail("k: ffmpeg made no crops")
		said_by = []
		for more in ([], ["--parts"]):
			cut = subprocess.run([prog, "--no-cache"] + more + [p("cut", "one", "whole.png")[:-len("/one/whole.png")]],
			                     capture_output=True, text=True, timeout=DEADLINE_S)
			if cut.returncode:
				return fail("k: %r ended %d: %s" % (more, cut.returncode, cut.stderr))
			said_by.append([row.split("\t") for row in cut.stdout.splitlines()])
		if [row for row in said_by[0] if row[0] == "part"] \
		   or [row for row in said_by[1] if row[0] != "part"] != said_by[0]:
			return fail("k: parts said unasked, or the rest said otherwise with them: %r" % said_by)
		if any(row[0] == "remove" for row in said_by[1]):
			return fail("k: a crop or a mirrored copy was proposed: %r" % said_by[1])
		if not any(row[0] == "stays" and row[1].endswith("mirror.jpg") and "mirrored" in row[2] for row in said_by[1]):
			return fail("k: the mirrored copy is not said to stay: %r" % said_by[1])
		where = {(os.path.basename(row[1]), os.path.basename(row[2])): [int(x) for x in row[3].split()]
		         for row in said_by[1] if row[0] == "part"}
		for pair, want in ((("crop.jpg", "whole.png"), [8, 15, 70, 70, 1]),
		                   (("turned.jpg", "whole.png"), [8, 15, 70, 70, 8]),
		                   (("whole.png", "border.png"), [6, 7, 89, 86, 1])):
			got = where.get(pair)
			if not got or got[4] != want[4] or any(abs(a - b) > 2 for a, b in zip(got[:4], want[:4])):
				return fail("k: %s in %s was said %r, not %r, of %r" % (pair[0], pair[1], got, want, where))
		print("livecheck: k: a crop, one turned and a border found where they were cut, none proposed")
		total = [row for row in rows if row[0] == "total"]
		print("livecheck: g: nothing removed; %s" % "\t".join(total[0][1:] if total else ["no total"]))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
