# fuzznet

When one person's computers -- a laptop, a phone, a home server, a router --
have to talk to each other and to other people's, every program tends to
bring its own answers to the same hard questions. How does a message prove
who sent it? How does it survive a network that drops and reorders packets?
How does a stolen device stop being trusted, everywhere, at once? How is a
machine behind a home router reached at all? Each of those is easy to get
subtly wrong, and every mistake is a security hole.

fuzznet is meant to answer them once, for every program that needs them: the
whole network and trust layer of one person's devices and the people they
talk to. At its base is a C library that carries signed, encrypted messages
between devices over UDP, splits and reassembles large ones, resends what is
lost, and decides on every single request whether its sender may ask it, by
a chain of grants that can be revoked -- so a lost device is something you
cut off rather than a password you change on every machine. Above that sits
a daemon, built from the same library, holding what such programs otherwise
rebuild: an **estate** of one person's devices, joined by scanning a card,
governed by roots and admins whose agreement can revoke or re-key a device,
with settings carried to every device; **contacts** in other estates, with
conversations encrypted end to end and read state shared across your own
devices; **logs** kept by retention rules, signed into hash chains and held
on more than one device; **reachability** for hosts behind NAT; and the
application data built on those -- location, notes, files, groups, an
address book, calendar and mail; and **logins** for people who have nothing
else here, a guest on your wifi, decided by whichever of your devices you
say. The
programs that use it keep their own vocabulary: they link fuzznet, or talk
to its daemon over a local socket, and run **unprivileged**. `fuzzypickles`, `netcfgd` and `raidcfgd` are the first.

What a person sees of it comes with it too: Qt Widgets views of each part
-- conversations, contacts, devices, the library with its music and photo
catalogues, settings, governance, logs -- that a program embeds, so that
every program built on fuzznet shows the same estate the same way. Here is
the music catalogue, sorted by album, with the tempo and key each host
heard and the companions a tune carries:

![fuzznet's music view: two albums and a track of none listed with each track's length, tempo, key, where it is held, and a video and lyrics beside one track](doc/screenshot/music.png)

The parts exist separately elsewhere. Signal and Matrix encrypt
conversations, but route them through servers somebody has to run --
Signal's own, or a homeserver. WireGuard and Tailscale connect devices at
the level of addresses and ports, and leave every service behind the tunnel
to decide for itself who may ask it what. Syncthing and SSH trust devices by
a list of keys kept on each machine, so removing a stolen one means editing
every other. Logs usually go to one collector, with rsyslog or journald's
remote upload, and live in one place. fuzznet differs:

- **No server of anyone's.** Devices talk directly; where a NAT is in the
  way, through an introduction that opens a path between them, or a relay on
  one of your own or a contact's hosts, which charges each requester against
  a quota and says so when it refuses.
- **Revocation that reaches everywhere.** A revocation is a signed record
  carried to every device in the estate. k of n of its admins can cut off a
  device even while it is still writing, and what it signs after the cut
  stands nowhere.
- **Authorization per request, not per tunnel.** Every message names the
  capability it exercises, checked at the receiving end against a chain of
  grants back to the estate's root. Grants do not expire; commands do.
- **Built for real networks.** Messages are framed, reassembled under a
  quota per sender, and resent within the wait. Each user journey -- the
  estate, conversations, logs, reachability, location -- is held to the same
  bar before the next: whole scenarios under packet loss, clock skew and
  restarts; a crash at every write and a full disk at every depth; every
  request tried by every wrong caller; every wire input fuzzed; every limit
  tested at its edge.
- **Logs as signed, replicated data.** Each host's log is hash-chained and
  signed by that host, kept or pruned by rules -- age, size, count, by
  program, host, level or text -- gathered from any member on request, and
  copied or cut into erasure-coded pieces held by other devices, which
  rebuild a lost segment from any k of them.
- **Files that play as they arrive, and folders you can browse.** A file is
  fetched in 1 KiB leaves, each proved against the file's root as it lands
  and usable at once, from several of your devices or a friend's together --
  where BitTorrent buffers a 256 KiB piece it cannot check until the whole
  piece is in. A player gives its position and the leaves there come first;
  seeking moves it. A folder of files shared with a contact or a group is
  browsed by them like a directory, and stops being served the moment it is
  unshared -- where a Syncthing folder is shared by keeping a list of device
  keys on each machine.
- **Down to a button.** The smallest host is a device with no IP stack and no
  clock -- a button, a light, a small display, on a serial line or a radio of
  51-byte frames -- set up by a key exchange typed or flashed as text, revoked
  like any other device, and switching an object, a lamp on or off, that
  every other device of the estate sees.
- **A library first.** Signing, hashing, encryption and entropy are each a
  seam the consumer fills, and nothing in the library calls a primitive
  itself. It is silent unless handed a logger. The daemon is one call,
  `fzn_daemon_main`, which a project can run as its own.
- **Tested by breaking it.** Fuzz harnesses run with every `make test`; a
  sabotage harness removes each guard in turn and requires some test to
  fail; `make check` runs the suite again under AddressSanitizer and UBSan;
  and a fault build crashes the daemon and fills its disk on purpose.

**Not there yet:** the estate, one-to-one conversations, logs,
reachability and location have been taken through that bar. Groups, shared
notes, files and a host's records are built, and what their peers send is
fuzzed; the rest of the bar waits its turn.

`project.md` is the design and the source of truth: §11 lists the modules,
§8 is the scope decision that placed the first seven, and where things stand
is there and in the git log, not here.

**The module list is in `project.md` §11**, where `make style` holds every
path in that table against the tree. It is not repeated here: a second copy
would be an inventory nothing checks, and this file carried exactly that until
2026-09-04. §63 records what that cost.

`make test` builds and runs every test binary and prints each one's count;
`make style` prints how many sources, headers, fuzz harnesses and test
binaries it held against the Makefile. Neither total is repeated here either,
for the same reason.

**`fmake` builds the daemon and its library with no Makefile, and `fmake
test` builds and runs every test program**, from `fmake.toml`, whose every
line says why it is there. `make` stays the build of record: its gates --
`make style`, `make schema`, `make check`, `make livecheck` -- are not
fmake's. Measured 2026-10-21, with fmake at 28503fc.

**`make check` runs the suite twice: once plain and once under AddressSanitizer
and UBSan.** The second pass is `make sancheck`, which builds into a separate
directory because sanitized and plain objects are not interchangeable. It runs
`runtests` rather than `test` on purpose -- `make codegencheck` reads the
emitted shape of two security-critical functions and declines a sanitized
build, so putting it under one would report a pass over a check that inspected
nothing. `make test SANITIZE=1` still runs that pass on its own.

It earns the time it costs. §86 has the measurement: one real defect in one
run, a view into a stack buffer whose scope had ended, in a test that had
passed everything else a dozen times because the bytes were still there.

`make schema` checks the committed schema artifacts against the installed
`situc` (the situc package, 1.21 or later; `SITU_DIR=../situ` checks against a
source tree's commit instead), and `make codegencheck` checks that two security-critical
functions still compile to the shape they must.

The crypto is a seam rather than a dependency: signing, hashing, AEAD and
entropy are each a vtable a consumer fills, and the library itself calls no
primitive. Monocypher is vendored at `monocypher/` as a submodule so that
`make test` exercises those seams against a real implementation out of a
clean clone -- `git submodule update --init` and nothing else. It is for this
tree's tests and its optional bindings only: `make install` ships headers,
never Monocypher, so a consumer that already carries its own copy does not
inherit a second one. That promise is a gate rather than a sentence --
`make installcheck` builds a consumer against `CORE_SRCS` with Monocypher
nowhere on the command line, and refuses if any core object so much as
defines a primitive's name. Compile `CORE_SRCS` rather than `SRCS`: the
latter gains the three binding sources whenever the bindings are built, and
those do need Monocypher. `MONOCYPHER_DIR=<path>` still points the bindings
at another checkout, and `MONOCYPHER_DIR=` builds without them.

**Diagnostics are a seam too, and the library is silent by default.** A module
with something to say has a `_set_log` function taking a `struct flog_t *`;
hand it one and that module says what happened, hand it NULL or nothing and it
says nothing at all. Which modules those are is `project.md`'s to state and not
this file's -- the ones that were examined and DECLINED are as much a decision
as the ones that talk, and both need their reasons beside them. There is no
other channel: no `fprintf`, no callback registry, no global. `flog/` is
vendored as a submodule for it and `FLOG_DIR=` builds without it, in which case
every one of those setters still exists and every call site compiles to nothing
-- the API shape does not depend on whether a build has diagnostics, so a
consumer cannot be made to care.

What a consumer gets for one pointer is the reason this is a seam rather than a
printf: flog carries eight severities as a BITMASK, so filtering is a bitwise
AND and a mask can ask for the ends without the middle, which a threshold
cannot. And it prefixes each log's own name to the subsystem as a message
passes up a sublog tree -- measured in `flog.c`, not recalled -- so this
library emits plain `chain/store` and a consumer that names a sublog `fuzznet`
reads `theirs/fuzznet/chain/store` without either side arranging it.

Which modules talk, on which subsystems, and why each severity is what it is
lives in `project.md` §209 and §211 to §223. It is not repeated here for the
same reason the module list is not: a second copy is an inventory nothing
checks. `make style` runs `tool/log_gate.py`, which holds every subsystem an
emit site names against a test that asserts it, and refuses a wrapper macro it
could not have scanned for.

Three more are vendored as submodules. `flog/` is the one above, and it is the
only one linked into anything this library ships. The other two are tools for
the gates rather than dependencies: `quirc/` is an independent QR decoder, and
it is what `make qrcheck` uses to decode what `qr/` encodes -- the encoder's
tables are only trustworthy against a decoder nobody here wrote. `qtty/`
renders unmodified Qt Widgets on a character-cell grid, and `make qtty` uses it
to check that the widgets in `gui/` survive a terminal. All are pinned so that
a measurement recorded against one can be taken again: `QUIRC_DIR=<path>`,
`QTTY_DIR=<path>` and `FLOG_DIR=<path>` point any of them at a working checkout
instead.

**A consuming build asks for the list rather than copying it.**
`make manifest` prints one `key value` per line. `version` is the library's;
`source` and `generated` are what to compile and `include` where to look;
`header` is what it installs; and `binding`, `backend` and `subsystem` are
the things a consumer takes deliberately rather than by following a list. A
binding needs the consumer's own Monocypher, and `monocypher-source` and
`monocypher-include` say what of it, relative to that checkout's root; a
backend and a subsystem each carry the define that switches them on.
The file catalog's backends, `file_catalog/` and `cli/catalog_cli.c`, call
`statx()`, which Android has from API 30: a build for an older one leaves them
out, and keeps `node/files.c` and `node/shelf.c`, which do not.
The QR recogniser's backend needs quirc, and `quirc-source`,
`quirc-include` and `quirc-define` say what of it and how it is compiled,
relative to that checkout's root, as the Monocypher lines do. A
`link` line names a backend's source and what that backend needs on the
consumer's link line -- `log/pack.c` needs libzstd. A `maths` line is a
source outside the core because it, or what it stands on, needs the maths
library: distance and bearing, and a tune or a picture heard and compared. A
`daemon` line is
fuzznetd's node as a call, `fzn_daemon_main` in `node/daemon.h`, for a
consumer running its own daemon of the node: it takes every backend, every
`maths` line, the `cli/` subsystem and the binding beside it.

Nothing is checked in, because a generated list that gets committed is
the stale copy it exists to prevent, and `make installcheck` compiles a
consumer from nothing but that output so an omission fails here rather than
in the consuming tree.

The format is deliberately dull so that no build system is privileged --
`make manifest | awk '$1 == "source" { print $2 }'` is the whole of reading
it, and CMake's `file(STRINGS)` or a `$(shell ...)` in another Makefile do
the same job. A consumer whose build is make may of course skip it and ask
this Makefile for `CORE_SRCS` directly; the manifest exists for the ones
that cannot.

Three things to know before reading further, because each contradicts what a
shared protocol library usually looks like:

- **The local hop is fuzznet's, as of the 2026-09-06 supersession** -- the
  socket module and line framer were written here on 2026-08-18, moved to
  raidcfgd the same day, and returned on 2026-09-16. Two consumers share its
  `SOCK_STREAM`+line shape; fuzzypickles' `SOCK_SEQPACKET`+binary hop is a
  bypass fuzznet may grow to offer as a second shape (§2, sec 298). What
  fuzznet carries for every consumer either way: who the peer is, whether they
  may ask for a given verb, the framing, and the listener.

  This bullet used to end "and this library does not", unqualified, and that
  sentence is false on its face -- `wire/bytes.h` is nothing but chosen
  encodings, and every signed object in the tree is a fixed byte layout
  somebody chose. Everything generic to a crypto protocol belongs here; what
  does not is a hop between one consumer's own processes. §71 has what the
  unqualified reading cost.
- **The privileged daemon terminates no remote protocol.** Whatever speaks
  UDP is a separate unprivileged process, so a remote-protocol defect is not a
  root defect -- though a privileged daemon may link this library's local
  credential reader (§3, updated 2026-09-17).
- **Grants do not expire; commands do.** The two consumers' rules look like
  they conflict and do not. §4.3.

## Work that any of your machines could do

A backup, a photograph library sorted, a report made each night: work that has
to be done once, and no matter where. State it on any one of your devices, and
the best machine you have does it. If that one fails, falls silent or is
switched off, the next best has it. No machine is in charge of the others, so
none has to be on for this to work.

**On each machine that could do it**, offer it, naming the command:

    fuzznet task-run --name backup -- /usr/local/bin/backup-home

The command runs once for each turn that machine gets. `task-run` stays there
until it is stopped, so start it as a service.

**On any device**, ask first, then state:

    fuzznet task-plan --name nightly -- do=backup needs="free>=100,power=mains" \
            best=most:free,least:memory wake=10m until=4h next=1m \
            alive=5m longest=4h twice=harmful from=02:00 every=1d with=/home
    fuzznet task-add  --name nightly -- ...the same words...

`task-plan` does nothing but answer: who would do it, in which order, and of
every other machine what it lacks. **Read that before you state it**; a need
written wrongly shows there and nowhere else. `fact-list` shows what is known
of each machine, which is all that `needs=` and `best=` can ask for. fuzznet
says `system`, `arch`, `cores`, `memory` (MiB), `power` (`mains` or `battery`)
and `free`: the GiB free, to about an eighth, on the disk of the home folder of
whoever runs it there. Say the rest yourself, on the machine it is true of:

    fuzznet fact-set --name store -- photos=yes scanner=a4

**All nine words are needed, and fuzznet fills in none of them.** It cannot
know how large your backup is or whether two at once would spoil it, and a
guess would be wrong without telling you. How to choose each:

- **`do=`** is the name that `task-run` was given.
- **`needs=`** is what the work *cannot be done without*. Anything short of
  that belongs in `best=`: each need is a machine that may not help when the
  others are off. `nothing`, if any machine will do. It is looked at as the
  work begins and not after: a laptop unplugged at it goes on.
- **`best=`** is what you would rather have, the most important first. Machines
  alike in all of it take turns, and `any` leaves it at that. A machine
  already doing as many as it can at once is passed over, not waited for.
- **`wake=`** is how long the work may wait for a better machine that is off,
  which is woken for it. `no`, if one that is on now is good enough.
- **`until=`** is when it is too late to begin: a nightly backup not begun by
  morning had better wait for the next night. `never`, if late is better than
  not at all. Work that nobody began in time is an alarm.
- **`next=`** is how long each machine waits for the one before it to begin.
  A minute suits most; longer only costs time when a machine is unwell.
- **`alive=`** is how long a machine may be silent before the work goes to the
  next. Short finds a dead machine soon; long forgives a poor connection, and
  has fewer words sent to all your devices, one each quarter of it. 3 minutes
  is the least.
- **`longest=`** is a time the work never honestly takes, two or three times
  its usual. A command that hangs is stopped then, and the next machine tries.
- **`twice=`** is the one to think about. If your network is cut in two, each
  half sees the other as dead. With `harmless`, both may do the work: right
  for anything that ends the same when done again. With `harmful`, a machine
  begins only when most of up to five named machines agree, so it is never
  done by two at once, and *not at all* in a half that has too few of them.

Besides those, `every=1d` does it again each day, `from=` not before a time,
and each `with=` is an argument given to the command. `from=` is `02:00`, the
next one there is by the clock of the machine you state it on,
`2027-01-05T02:00`, or ms since 1970. A day is 24 hours to `every=`, so what is
done at two is done at three once summer time begins.

`after=copy`, in place of `from=` and `every=`, does it once each time the work
named `copy` has been done, by whichever machine is best for this. It is not
begun while `copy` is being done again, nor where that failed. Its `until=` is
counted from when `copy` was done. Where work has to be done on the machine
that did the other, let one command do both.

What people often need, and how to say it:

| only | say |
|---|---|
| at night | `from=02:00 every=1d until=4h`: begun between two and six, or not that night |
| not on battery | `needs=power=mains`; a desktop says that too |
| where there is room | `needs="free>=100"`, quoted, since a shell reads `>` as its own |
| where a folder is | on the machines that have it, `fact-set --name photos -- photos=yes`, and `needs=photos`; or offer the work there alone |
| on a machine nobody sits at | no such fact is known: let a script there say `fact-set --name desk -- idle=yes` or `idle=no` as that changes, and ask `needs=idle=yes` |
| three pieces of work, one at a time | on one machine, one `task-run` for all three (one operation, told apart by `with=`), which does one at a time. On all your machines together: `after=` in each but the first, naming the one before |
| after another piece of work | `after=copy`: once each time `copy` has been done |
| after several others | let them come after each other, and this one after the last |

**What the command says by how it ends** decides what happens next, so let it
end with the right one:

| exit | means | then |
|---|---|---|
| 0 | done | nobody does it again until its next time |
| 75 | not now, on any machine: the disk to be read is off | tried again after `next=` |
| 64, 65 | never, on any machine: there is no such folder | an alarm, and not tried again; with `every=`, not until its next time |
| other | not on this machine | the next one has it at once |

A command that starts something in the background and ends is done as it ends,
whatever is still running; let it wait for what it started.

Its last line of output is kept and shown by `task-list` on every device. It is
stopped, by SIGTERM, when the work has gone to another machine or was dropped.
`FZN_TASK` and `FZN_TASK_TURN` say which work and which turn it is: a command
that writes where another turn may have written can put the turn in the name.

When every machine that may do it has failed, that is an alarm as well. It is
done next at its next `every=`, or when you say `task-again`, once what stood in
the way is mended. The same command serves where the machines that were to agree
on a `harmful` one are gone for good: it asks those you have now.

**From a script**, `task-state --name copy` prints one line that starts with
`done`, `waiting`, `open`, `claimed`, `working`, `wrong` or `late`, and then which
machine (`host=`) and since when. It exits 0 for done, 3 for not yet, and 4 where
nobody will do it until you say so again. `task-again --name copy --
unless=under-way` is the one for cron: said while the work is still being done,
it leaves it alone, where `task-again` by itself ends it and begins anew.
`fact-list --name free` gives one fact of each machine, `KEY VALUE` to a line.

A machine runs only what is offered *on it*; stating work never sends it a
command. A program can do all this itself through `local/rpc.h`
(`fzn_rpc_task_add`, `fzn_rpc_task_take`). `project.md`, section 2212, has the
reasons.

## Copyright

    Copyright (C) 2026 Nabeel Sowan <nabeel@vibes.se>

Available in code as `fzn_copyright()` in `version/version.h`.
