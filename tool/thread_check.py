#!/usr/bin/env python3
"""Every static the typed client writes is its thread's own: `make threadcheck`, sec 2090.

    python3 tool/thread_check.py OBJECT...

Reads each object's symbol table (objdump -t) and refuses any writable
static -- a symbol in .bss or .data, or common -- that is not thread-local,
save the few below, each written once by the program or shared by design.
Given the client's objects (RPC_LINK_OBJS, what a view links), it holds what
local/per_thread.h says: two threads calling on handles of their own never
write the same bytes. A writable static found by reading the source misses
one a macro or a generated file declares; the object cannot.

Before, the binary answer was read into one static buffer and some ninety
other statics in the client were shared, and two threads were given each
other's answers (fuzzypickles, 2026-12-26).

Says what it read: the objects, and the thread-local symbols among them, so
that a run over nothing cannot pass. Exit 0 on a pass, 1 on a failure, 2 on
a usage error.
"""

import os
import re
import subprocess
import sys

# WRITABLE AND SHARED ON PURPOSE, each by object and name.
SHARED = {
	# THE PROGRAM'S LOG, set by fzn_rpc_log_to as it starts, before a thread
	# asks: each handle made after copies it.
	("local/rpc.o", "program_log"): "the program's log, set as it starts",
	("local/rpc.o", "program_log_ctx"): "the program's log, set as it starts",
	# THE KEY BY WHICH A THREAD'S HEAP IS FREED AS IT ENDS, one a program.
	("local/rpc.o", "kept_key"): "the key that frees a thread's heap",
	("local/rpc.o", "kept_once"): "the key that frees a thread's heap",
	("local/rpc.o", "kept_key_made"): "the key that frees a thread's heap",
	# WHETHER A CONTACT STANDS, a hook the program sets once.
	("contact/contact.o", "contact_stands"): "a hook the program sets once",
	("contact/contact.o", "contact_stands_ctx"): "a hook the program sets once",
}

LINE = re.compile(r"^[0-9a-f]+ (.{7}) (\S+)\t([0-9a-f]+) (.*)$")
WRITABLE = re.compile(r"^(\.bss|\.data)(\.|$)|^\*COM\*$")
LOCAL = re.compile(r"^(\.tbss|\.tdata)(\.|$)")


def symbols(path):
	r = subprocess.run(["objdump", "-t", path], capture_output=True, text=True, timeout=60)
	if r.returncode != 0:
		raise RuntimeError("objdump -t %s: %s" % (path, r.stderr.strip()[:200]))
	for line in r.stdout.splitlines():
		m = LINE.match(line)
		# THE FLAGS' SIXTH IS d FOR A SECTION'S OWN SYMBOL, THE SEVENTH F OR f
		# FOR A FUNCTION OR FILE: neither is a variable.
		if m and m.group(1)[5] not in "dD" and m.group(1)[6] not in "fF":
			yield m.group(2), int(m.group(3), 16), m.group(4)


def main(argv):
	if len(argv) < 2:
		print("usage: thread_check.py OBJECT...", file=sys.stderr)
		return 2
	shared, local, seen, used = [], 0, 0, set()
	for path in argv[1:]:
		name = os.path.normpath(path)
		seen += 1
		for section, size, symbol in symbols(path):
			if LOCAL.match(section):
				local += 1
				continue
			if not WRITABLE.match(section) or section.startswith(".data.rel.ro"):
				continue
			base = re.sub(r"\.\d+$", "", symbol)
			key = next((k for k in SHARED if name.endswith(k[0]) and k[1] == base), None)
			if key:
				used.add(key)
			else:
				shared.append("%s: %s, %d bytes in %s" % (name, symbol, size, section))
	failed = list(shared)
	if not seen or not local:
		failed.append("read %d object(s) holding %d thread-local symbol(s): not the client's objects"
		              % (seen, local))
	for k in sorted(set(SHARED) - used):
		failed.append("%s: %s is listed as shared and was not found; take it off the list" % k)
	for f in failed:
		print("threadcheck: FAILED -- " + f)
	if failed:
		print("threadcheck: a static a call writes is shared between threads; declare it "
		      "`static FZN_PER_THREAD` (local/per_thread.h), sec 2090")
		return 1
	print("threadcheck: passed -- %d object(s), %d thread-local static(s), %d shared on purpose"
	      % (seen, local, len(used)))
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
