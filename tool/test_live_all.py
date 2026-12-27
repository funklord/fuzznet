#!/usr/bin/env python3
"""tool/live_all.py held to what it is for: each live script a recipe runs is
run as the recipe runs it -- its variables before it, its bound, its
arguments -- and once, sec 2128."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live_all  # noqa: E402
import live_sanitized  # noqa: E402

FAILED = 0

# A dry run's text, in the shapes the recipes have.
DRY = """\
timeout 420 python3 tool/live_trim.py ./fuzznetd
TMPDIR=/dev/shm FZN_TUNE_TWIN_APART_MS=20000 FZN_TUNE_ALARM_GRACE_MS=1 timeout 540 python3 tool/live_twin.py ./faults/fuzznetd
FZN_TUNE_SCRATCH_IDLE_MS=1 timeout 700 python3 tool/live_groups.py ./faults/fuzznetd
timeout 600 python3 tool/live_groups.py ./fuzznetd
timeout 600 python3 tool/live_groups.py ./fuzznetd
echo "live_none is SKIPPED"
"""

WANT = {
	"timeout 420 python3 tool/live_trim.py ./fuzznetd": (420, "live_trim"),
	"TMPDIR=/dev/shm FZN_TUNE_TWIN_APART_MS=20000 FZN_TUNE_ALARM_GRACE_MS=1 "
	"timeout 540 python3 tool/live_twin.py ./faults/fuzznetd": (540, "live_twin"),
	"FZN_TUNE_SCRATCH_IDLE_MS=1 timeout 700 python3 tool/live_groups.py ./faults/fuzznetd": (700, "live_groups"),
	"timeout 600 python3 tool/live_groups.py ./fuzznetd": (600, "live_groups"),
}

got = {line: (bound, name) for line, bound, name in live_all.commands_in(DRY)}
for line in sorted(set(WANT) | set(got)):
	if WANT.get(line) != got.get(line):
		FAILED += 1
		print("FAIL %s: read as %s, wanted %s" % (line, got.get(line), WANT.get(line)))

for status, said, want in (
	(0, "livecheck: a: done\nlivecheck: all of it\n", "passed"),
	(0, "livecheck: SKIPPED -- no faketime here\n", "SKIPPED"),
	(0, "livecheck: e: the daemon's own part SKIPPED, no store\n", "SKIPPED"),
	(0, "fuzznetd: 3 SKIPPED\n", "passed"),
	(1, "livecheck: SKIPPED -- half of it\nlivecheck: FAILED -- b\n", "FAILED"),
):
	if live_all.word(status, said) != want:
		FAILED += 1
		print("FAIL %r, exit %d: called %s, wanted %s" % (said, status, live_all.word(status, said), want))

LONG = "livecheck: FAILED -- c: no answer\n" + "livecheck:     fuzznetd: a line\n" * 100
if live_all.why_failed(LONG) != "livecheck: FAILED -- c: no answer":
	FAILED += 1
	print("FAIL the reason was not found above the daemons' lines: %r" % live_all.why_failed(LONG)[:200])

# WHO TAKES THE COMMAND LINE, read from the recipe, sec 2129.
RECIPE = ("livecheck:\n\t@timeout 9 python3 tool/live_votes.py $(FUZZNETD) $(BUILD_DIR)/fuzznet\n"
          "\t@timeout 9 python3 tool/live_rot.py $(FUZZNETD)\n"
          "\t@timeout 9 python3 tool/live_via.py $(FUZZNETD) $(BUILD_DIR)/fuzznet-bridge\n")
for name, want in (("live_votes", True), ("live_rot", False), ("live_via", False), ("live_nowhere", None)):
	if live_sanitized.takes_cli(name, RECIPE) is not want:
		FAILED += 1
		print("FAIL %s takes the command line: %r, wanted %r" % (name, live_sanitized.takes_cli(name, RECIPE), want))

print("test_live_all: %s" % ("FAILED %d" % FAILED if FAILED else "all passed"))
sys.exit(1 if FAILED else 0)
