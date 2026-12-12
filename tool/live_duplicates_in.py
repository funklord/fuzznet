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

Exit 0 on a pass, 1 on a failure, 0 with SKIP said where it cannot run.
"""

import os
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
		if not made:
			print("livecheck: duplicates-in SKIPPED -- no ffmpeg program to make copies with")
			return 0
		with open(p("scan", "vid", "film.srt"), "w") as f:
			f.write("1\n00:00:01,000 --> 00:00:02,000\nhello\n")
		with open(p("scan", "listed", "list.m3u"), "w") as f:
			f.write("#EXTM3U\nsong.mp3\n")
		everything = sorted(os.path.join(r, n) for r, _, ns in os.walk(d) for n in ns)
		try:
			r = subprocess.run([prog, "--keep-root", p("kept"), "--ignore-root", p("scan", "old"), p("scan")],
			                   capture_output=True, text=True, timeout=DEADLINE_S)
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
			"scan/pics/a.png": "keep",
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
		print("livecheck: a-d: the lossless copy trumps; kept roots, a playlist's and an album's stay")
		for path in ("scan/pics/icon.png", "scan/loose/other.mp3", "scan/old/a_old.jpg"):
			if path in said:
				return fail("%s was in a group: %r" % (path, said[path]))
		films = [k for k in ("scan/vid/film.mp4", "scan/vid/film.avi") if said.get(k, "").startswith("remove")]
		if not films or said.get("scan/series/Show.S01E02.mkv", "stays").startswith("remove"):
			return fail("no video's copy was proposed, or an episode was")
		print("livecheck: e-f: a film copy proposed with its subtitle; the episode, the icon, the "
		      "other tune and the ignored root in none")
		after = sorted(os.path.join(r_, n) for r_, _, ns in os.walk(d) for n in ns)
		if after != everything:
			return fail("files changed: %r" % sorted(set(everything) ^ set(after)))
		total = [row for row in rows if row[0] == "total"]
		print("livecheck: g: nothing removed; %s" % "\t".join(total[0][1:] if total else ["no total"]))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
