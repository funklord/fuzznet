# fuzznet -- the shared authenticated datagram protocol.
#
# project.md sec 10 step 3 makes chain/ the first real code: sec 7a gave most
# of sec 4 to situ once the layer ladder arrived, and the capability model is
# what stayed ours, being semantics rather than layout or transport.
#
# There is deliberately NO archive rule. project.md sec 7 has consumers
# compiling these sources into their own objects, with their own flags --
# fuzzypickles cross-compiles for Android and builds sanitized, netcfgd's
# agent is an ordinary host binary, and a prebuilt .a serves neither.
# build-and-commit.md says not to add an archive step without a specific
# need, and the need this would answer is one nobody has.

# THE DEFAULT GOAL IS NAMED, not left to whichever rule comes first.
#
# It was `monocypher.o` -- measured with `make -p`, not guessed. The vendored
# Monocypher rule sits at line 594 and `all: $(OBJS)` at 715, and make takes
# the first target of the first rule it reads. So a plain `make` on a clean
# tree built Monocypher, printed nothing, exited 0, and produced NO LIBRARY
# OBJECT AT ALL. Verified by removing chain/chain.o and running it: rc 0 and
# the object still absent.
#
# It stayed silent because nothing depends on the default goal. `make test`,
# `installcheck`, `coverage` and the sanitized build all name what they need,
# so every gate was building the library the long way round while the command
# a reader types first did nothing and said so cheerfully.
#
# build-and-commit.md has this exact failure from bbq-predictor, where an
# include above `all` made a preflight the default goal and "a plain `make`
# runs the preflight, fails for want of a kit, and builds nothing" for four
# sessions. Naming the goal is stronger than ordering the rules, because it
# cannot be undone by adding a rule above.
.DEFAULT_GOAL := all

BUILD_DIR ?= .

# AN EMPTY BUILD_DIR IS REFUSED HERE, WHERE make READS THE FILE, and not in a
# recipe -- because a recipe is too late and two targets proved it.
#
# `coverage` and `installcheck` each open with
# `test -n "$(BUILD_DIR)" || ... exit 1`, written against exactly the hazard
# build-and-commit.md names: an unset variable turning `rm -rf $(VAR)/x` into
# something else. Both checks are correct and `coverage`'s fires. **The one
# in `installcheck` cannot.** Its prerequisites are `$(HDRS) $(SRCS) $(OBJS)`,
# make builds prerequisites before it runs the recipe, and `$(OBJS)` with an
# empty BUILD_DIR is `/constant_time/constant_time.o`. Measured with
# `make -n installcheck BUILD_DIR=`, which prints `mkdir -p /constant_time/`
# and a compile into it before the guard's line appears anywhere. A guard
# that cannot be the thing doing the refusing is a guard nobody is measuring.
#
# Two more targets had no guard at all, and `make -n` says what each would
# have run:
#
#     make schema BUILD_DIR=    rm -rf /.situ-head && mkdir -p /.situ-head
#     make analyze BUILD_DIR=   rm -rf -analyze
#
# The first is six sites operating at the filesystem root, `mkdir` included.
# The second is worse than it looks for being harmless: `-analyze` is a
# leading-dash argument, so rm parses it as options rather than as a path,
# and the failure says nothing about BUILD_DIR.
#
# `$(error)` at parse time closes all four and every target added later,
# because nothing -- no recipe, no prerequisite, no sub-make re-reading this
# file with `BUILD_DIR=$(BUILD_DIR)-coverage` -- runs before the file is
# read. The recipe checks are left where they are: they are correct, they
# cost nothing, and removing a guard to tidy up is how the next one goes
# missing.
#
# ONLY THE EMPTY CASE IS GLOBAL. `coverage` and `installcheck` also refuse an
# ABSOLUTE BUILD_DIR and keep doing so for their own reasons -- installcheck's
# staging tree has to be inside the tree it is staging. Hoisting that one
# would newly forbid `make BUILD_DIR=/tmp/x` for an ordinary build, which
# works today and which nobody has asked to remove. Withdrawing a capability
# is a decision; refusing a value that can only be a mistake is not.
ifeq ($(strip $(BUILD_DIR)),)
$(error BUILD_DIR is empty. Every path this build writes would be rooted at / -- objects at /constant_time/, scratch at /.situ-head. Leave it unset for an in-place build, or name a directory)
endif

CC        ?= cc
DESTDIR   ?=
PREFIX    ?= /usr/local

# -Os because that is the workspace default and this library is aimed at
# routers and phones: it is the instruction cache that is scarce here, not
# the arithmetic. -Og when debugging, deliberately and temporarily.
CFLAGS  ?= -Os -g

# SANITIZE=1 builds everything under AddressSanitizer and UBSan.
#
# It exists because the canaries in the fuzz harnesses are a substitute for
# this, and say so: on a plain -Os build a two-byte overrun into a
# neighbouring slot corrupts somebody else's message and returns success.
# A canary catches a WRITE past the end of a buffer it brackets. It cannot
# see a read of bytes nothing wrote, an off-by-one inside the buffer, or
# signed overflow -- and those are the defects this library's arithmetic
# could plausibly have, since it computes offsets from values a stranger
# chose.
#
# NOT the default, deliberately. project.md sec 7 has each consumer
# compiling these sources with its own flags, and a library that forced a
# sanitizer on them would be choosing for fuzzypickles' Android build. It
# is a knob for this tree's own testing:
#
#   make test SANITIZE=1
#   make fuzz SANITIZE=1 CASES=200000
#
# -Og rather than -Os under it, because a sanitizer report through fully
# optimised code names the wrong line, and BUILD_DIR should be set to keep
# the objects apart from a plain build's -- they are not interchangeable
# and mixing them produces a link nobody can explain.
SANITIZE ?=
ifeq ($(SANITIZE),1)
# Replaces the optimisation and adds the instrumentation. The warning flags
# are NOT repeated here -- they are appended below for both builds, and
# listing them twice put every one of them on the command line twice.
CFLAGS  := -Og -g -fsanitize=address,undefined -fno-omit-frame-pointer \
           -fno-sanitize-recover=all
# UBSan's REPORTS TO THE FILE `make livecheck-san` READS, sec 2128: gcc's shared
# libubsan beside libasan reads no log_path, so a daemon it stopped said why on
# its standard error alone, and a script that passed all the same hid it. Linked
# in, it reads UBSAN_OPTIONS whole. gcc's own flag; clang has one runtime.
ifneq ($(shell $(CC) -static-libubsan -print-file-name=libubsan.a 2>/dev/null | grep /),)
CFLAGS  += -static-libubsan
endif
# THE SYSTEM'S OWN LEAKS passed over, by module, sec 1712: a GPU driver
# probed by Qt Multimedia, libdrm and libdbus, none of them ours. Set only
# where the caller has not, so a run asking for more keeps its own.
LSAN_OPTIONS ?= suppressions=$(CURDIR)/tool/lsan.supp:print_suppressions=0
export LSAN_OPTIONS
endif
# SANITIZE=thread, ThreadSanitizer, for the client called from threads, sec
# 2090: `tsancheck` builds local/test/rpc_threads_test so, apart, and runs it.
# Not for the suite, whose programs are one thread each.
ifeq ($(SANITIZE),thread)
CFLAGS  := -Og -g -fsanitize=thread -fno-omit-frame-pointer
TSAN_OPTIONS ?= halt_on_error=1:exitcode=66
export TSAN_OPTIONS
endif
# Split, because generated and vendored sources need one half and not the
# other. CFLAGS_WARN is about OUR source; everything else in CFLAGS is about
# the BUILD -- architecture, optimisation level, sanitizers, a sysroot.
CFLAGS_WARN := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion \
               -Wstrict-prototypes -Wvla
CFLAGS  += $(CFLAGS_WARN)
# 64-BIT SIZES AND DATES ON A 32-BIT SYSTEM, sec 2327, where glibc gives them for the asking: without,
# every file over 2 GB or dated past January 2038 was refused. They change nothing elsewhere.
# On CFLAGS and so on the vendored code too: flog.h has a time_t in a struct, and half of them made the two
# sides of it differ.
WIDE_FILES := -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64
CFLAGS  += $(WIDE_FILES)

# EACH FUNCTION AND OBJECT IN A SECTION OF ITS OWN, and the daemons linked
# with what nothing reaches left out, sec 860: 63 kB of fuzznetd's 938 kB
# of text was code no path called, measured 2026-11-03. It is also what
# makes a service left out of a build (sec 856) leave its code behind: a
# flag cuts the entry points, and the linker drops what they alone reached.
# A build direction, not a warning, so it is on CFLAGS for every source.
CFLAGS  += -ffunction-sections -fdata-sections
LDFLAGS_GC := -Wl,--gc-sections

# WHAT GENERATED AND VENDORED SOURCES GET, and why this is derived rather than
# written out.
#
# Their rules used to hard-code `-Os -g`, on the reasoning that -Wconversion
# against a code generator's output is noise nobody reads. That reasoning is
# right and the implementation dropped far more than warnings: no
# architecture flag, no optimisation change, and no sanitizer reached them.
#
# Measured 2026-08-20. In every SANITIZE=1 run this project has cited,
# wire/generated/frame.o and situ.o carried zero __asan symbols while
# wire/seal.o carried 21 -- so situ's bounds arithmetic, which is the code an
# out-of-bounds access would live in, was the one part never instrumented. And
# `make test CFLAGS="-Os -g -m32"` failed at link with "i386:x86-64 ...
# incompatible with i386 output", because the generated objects had ignored
# the -m32.
#
# GEN_EXTRA existed to thread --coverage through the same hole, which is the
# tell: each time something needed to reach these objects, another variable
# was added instead of the rule being fixed.
GEN_CFLAGS = $(filter-out $(CFLAGS_WARN),$(CFLAGS)) $(GEN_EXTRA)
CPPFLAGS += -MMD -MP

# FAULTS ON PURPOSE, sec 689 step 0b: `fault/fault.h`'s hooks compiled in,
# for `fuzznetd-faults` alone -- every other build has none of them.
ifeq ($(FAULTS),1)
CPPFLAGS += -DFZN_TEST_FAULTS
endif

# THE EMBEDDED PROFILE, sec 922, the holder's: "a profile that deactivates just
# about everything at build time so we have to reactivate only what we need".
# Every switch below defaults off under it, and `FZN_NOTES=1` on the command
# line brings one back. Above their own defaults, which `?=` then leaves alone.
ifeq ($(PRESET),embedded-device)
FZN_STICKERS ?= 0
FZN_CATALOG ?= 0
FZN_NOTES ?= 0
FZN_GROUPS ?= 0
FZN_MESSAGES ?= 0
FZN_FILES ?= 0
FZN_LOG_PACK ?= 0
FZN_LOG_FILE ?= 0
FZN_MEDIA_DECODE ?= 0
FZN_JPEG ?= 0
FZN_SEARCH ?= 0
endif

# THE CONSUMER SERVICES, sec 856, on the holder's of 2026-11-03: each one
# can be left out of a build -- the service, its verbs and its own use of
# its data -- "kept separate from the ability to relay and store those
# subsystems": the node still carries and keeps that data for the estate in
# every build. 1, the default, or 0. `make lean` builds with all of them
# out, and `livecheck-lean` holds that build to its word.
FZN_STICKERS ?= 1
ifeq ($(FZN_STICKERS),1)
CPPFLAGS += -DFZN_STICKERS_ON
STICKERS_ON := 1
else ifneq ($(FZN_STICKERS),0)
$(error FZN_STICKERS must be 1 or 0 -- got "$(FZN_STICKERS)")
endif
FZN_FILES ?= 1
ifeq ($(FZN_FILES),1)
CPPFLAGS += -DFZN_FILES_ON
else ifneq ($(FZN_FILES),0)
$(error FZN_FILES must be 1 or 0 -- got "$(FZN_FILES)")
endif
# THE CATALOGUE IS OF FILES, sec 2239: off with them, and not asked for without them.
ifeq ($(FZN_FILES)$(FZN_CATALOG),01)
$(error FZN_CATALOG=1 needs FZN_FILES=1: it lists the files kept here)
endif
FZN_CATALOG ?= $(FZN_FILES)
ifeq ($(FZN_CATALOG),1)
CPPFLAGS += -DFZN_CATALOG_ON
CATALOG_ON := 1
else ifneq ($(FZN_CATALOG),0)
$(error FZN_CATALOG must be 1 or 0 -- got "$(FZN_CATALOG)")
endif
FZN_NOTES ?= 1
ifeq ($(FZN_NOTES),1)
CPPFLAGS += -DFZN_NOTES_ON
NOTES_ON := 1
else ifneq ($(FZN_NOTES),0)
$(error FZN_NOTES must be 1 or 0 -- got "$(FZN_NOTES)")
endif
# THE ONE SEARCH, sec 1346: a consumer service like the above -- the
# user's own reading of their stores, here and from their other hosts.
FZN_SEARCH ?= 1
ifeq ($(FZN_SEARCH),1)
CPPFLAGS += -DFZN_SEARCH_ON
else ifneq ($(FZN_SEARCH),0)
$(error FZN_SEARCH must be 1 or 0 -- got "$(FZN_SEARCH)")
endif
FZN_GROUPS ?= 1
ifeq ($(FZN_GROUPS),1)
CPPFLAGS += -DFZN_GROUPS_ON
GROUPS_ON := 1
else ifneq ($(FZN_GROUPS),0)
$(error FZN_GROUPS must be 1 or 0 -- got "$(FZN_GROUPS)")
endif
# NOT SERVICES IN SEC 856'S SENSE, sec 934: a host built without one neither
# offers it nor carries it, as `node/daemon.c` leaves the whole of it unwired. So
# they are the minimal configuration's, and `make lean` keeps both.
FZN_MESSAGES ?= 1
ifeq ($(FZN_MESSAGES),1)
CPPFLAGS += -DFZN_MESSAGES_ON
else ifneq ($(FZN_MESSAGES),0)
$(error FZN_MESSAGES must be 1 or 0 -- got "$(FZN_MESSAGES)")
endif
LEAN_SERVICES := FZN_STICKERS=0 FZN_CATALOG=0 FZN_NOTES=0 FZN_GROUPS=0 FZN_SEARCH=0

# Generated by situ and vendored from it. Compiled with their own terms
# rather than ours -- code-style.md exempts generated and vendored sources,
# and -Wconversion against a code generator's output is noise nobody reads,
# which is how a warning that matters gets missed. They happen to be clean
# under our full set today; that is luck to enjoy, not a rule to enforce on
# somebody else's emitter.
GEN_SRCS  := wire/generated/frame.c wire/generated/frame_relate.c \
             wire/generated/call.c wire/generated/status.c \
             wire/generated/address.c wire/generated/objects.c wire/generated/rrpc_local.c \
             wire/generated/messages_local.c wire/generated/contacts_local.c \
             wire/generated/groups_local.c wire/generated/streams_local.c \
             wire/generated/stickers_local.c wire/generated/files_local.c \
             wire/generated/members_local.c wire/generated/meter_local.c wire/generated/reach_local.c \
             wire/generated/machines_local.c \
             wire/generated/logins_local.c \
             wire/generated/identity_local.c \
             wire/generated/time_local.c wire/generated/tasks_local.c wire/generated/settings_local.c wire/generated/want.c wire/generated/login_wire.c wire/generated/visit_wire.c wire/generated/age_wire.c wire/generated/load_wire.c wire/generated/metered_wire.c wire/generated/draft_row.c wire/generated/visited_row.c wire/generated/ring_refusal_row.c wire/generated/login1_reply.c wire/generated/lost_row.c wire/generated/rule_load_row.c wire/generated/opening_wire.c wire/generated/backup_file.c wire/generated/file_catalog_row.c wire/generated/catalog_sync.c wire/generated/catalog_journal.c \
             wire/generated/notes_local.c wire/generated/search_wire.c wire/generated/search_local.c \
             wire/generated/heard_row.c wire/generated/last_way_row.c wire/generated/person_picture_row.c wire/generated/person_name_record.c wire/generated/group_code_record.c wire/generated/session_frame_wire.c \
             wire/generated/group_act_record.c wire/generated/group_line_wire.c \
             wire/generated/settings_registry.c wire/generated/permit.c wire/generated/verify_memo_record.c wire/generated/journal_place_record.c wire/generated/journal_lost_record.c wire/generated/file_names_record.c wire/generated/start_rows_record.c wire/generated/message_keys_record.c \
             wire/generated/exif.c wire/generated/id3.c wire/generated/flac.c wire/generated/ogg.c wire/generated/mp4.c wire/generated/mpeg.c \
             wire/generated/json.c wire/generated/tzif.c wire/generated/item.c \
             wire/generated/contact_card_record.c wire/generated/routing_record.c \
             wire/generated/fix_row.c wire/generated/opjournal_row.c \
             wire/generated/contact_request_record.c wire/generated/prekey_record.c \
             wire/generated/setting_record.c wire/generated/record_row.c wire/generated/hop_record.c \
             wire/generated/succession_record.c wire/generated/trusted_set_record.c wire/generated/trusted_row.c wire/generated/contact_pair.c wire/generated/power_row.c wire/generated/entry_record.c wire/generated/cause_wire.c \
             wire/generated/tree_row.c wire/generated/revocation_record.c wire/generated/manifest_record.c \
             wire/generated/chain_wire.c wire/generated/roster_record.c wire/generated/root_act_record.c \
             wire/generated/attribute_row.c wire/generated/piece_wire.c wire/generated/gather_wire.c \
             wire/generated/note_row.c wire/generated/deliver_wire.c wire/generated/keys_wire.c wire/generated/names_record.c wire/generated/screen_wire.c \
             wire/generated/line_record.c wire/generated/buckets_row.c wire/generated/provision_record.c \
             wire/generated/exchange_wire.c wire/generated/message_wire.c wire/generated/contact_devices_wire.c \
             wire/generated/reconcile_wire.c wire/generated/sync_wire.c wire/generated/members_wire.c \
             wire/generated/persist_wire.c \
             wire/generated/situ.c
GEN_OBJS  := $(GEN_SRCS:%.c=$(BUILD_DIR)/%.o)
# JSON THROUGH SITU'S VIEWS, secs 1469-1471: AcoustID's answer, gpsd's
# TPV and a Keep note. Named once, and before any rule names it -- make
# expands a prerequisite list as it reads it -- so a binary linking more
# than one (fuzznetd) links each object once.
JSON_WALK_OBJS := $(BUILD_DIR)/wire/json_walk.o $(BUILD_DIR)/wire/generated/json.o
# TESTS SITUC GENERATES, sec 1068: built by their own rule, not TEST_SRCS, whose
# checks hold hand-written tests to this tree's conventions.
GEN_TEST_SRCS := wire/generated/call_vectors.c wire/generated/status_vectors.c \
                 wire/generated/address_vectors.c wire/generated/objects_vectors.c wire/generated/rrpc_local_vectors.c \
                 wire/generated/messages_local_vectors.c wire/generated/contacts_local_vectors.c \
                 wire/generated/groups_local_vectors.c wire/generated/streams_local_vectors.c \
                 wire/generated/stickers_local_vectors.c wire/generated/files_local_vectors.c \
                 wire/generated/members_local_vectors.c wire/generated/meter_local_vectors.c \
                 wire/generated/machines_local_vectors.c \
                 wire/generated/logins_local_vectors.c \
                 wire/generated/identity_local_vectors.c \
                 wire/generated/reach_local_vectors.c wire/generated/time_local_vectors.c wire/generated/tasks_local_vectors.c wire/generated/want_vectors.c wire/generated/age_wire_vectors.c wire/generated/load_wire_vectors.c wire/generated/metered_wire_vectors.c wire/generated/draft_row_vectors.c wire/generated/visited_row_vectors.c wire/generated/ring_refusal_row_vectors.c wire/generated/login1_reply_vectors.c wire/generated/lost_row_vectors.c wire/generated/rule_load_row_vectors.c wire/generated/opening_wire_vectors.c wire/generated/backup_file_vectors.c wire/generated/file_catalog_row_vectors.c wire/generated/catalog_sync_vectors.c wire/generated/catalog_journal_vectors.c wire/generated/visit_wire_vectors.c wire/generated/login_wire_vectors.c \
                 wire/generated/settings_local_vectors.c wire/generated/notes_local_vectors.c \
                 wire/generated/search_wire_vectors.c wire/generated/search_local_vectors.c \
                 wire/generated/heard_row_vectors.c wire/generated/last_way_row_vectors.c wire/generated/person_picture_row_vectors.c wire/generated/person_name_record_vectors.c wire/generated/group_code_record_vectors.c wire/generated/session_frame_wire_vectors.c \
                 wire/generated/group_act_record_vectors.c wire/generated/group_line_wire_vectors.c \
                 wire/generated/verify_memo_record_vectors.c wire/generated/journal_place_record_vectors.c wire/generated/journal_lost_record_vectors.c wire/generated/message_keys_record_vectors.c wire/generated/file_names_record_vectors.c wire/generated/start_rows_record_vectors.c wire/generated/contact_card_record_vectors.c \
                 wire/generated/routing_record_vectors.c wire/generated/fix_row_vectors.c \
                 wire/generated/opjournal_row_vectors.c wire/generated/contact_request_record_vectors.c \
                 wire/generated/prekey_record_vectors.c wire/generated/setting_record_vectors.c \
                 wire/generated/record_row_vectors.c wire/generated/hop_record_vectors.c \
                 wire/generated/succession_record_vectors.c wire/generated/trusted_set_record_vectors.c wire/generated/trusted_row_vectors.c wire/generated/contact_pair_vectors.c wire/generated/power_row_vectors.c wire/generated/entry_record_vectors.c \
                 wire/generated/cause_wire_vectors.c wire/generated/tree_row_vectors.c \
                 wire/generated/revocation_record_vectors.c wire/generated/manifest_record_vectors.c \
                 wire/generated/chain_wire_vectors.c wire/generated/roster_record_vectors.c \
                 wire/generated/root_act_record_vectors.c wire/generated/attribute_row_vectors.c \
                 wire/generated/piece_wire_vectors.c wire/generated/gather_wire_vectors.c \
                 wire/generated/note_row_vectors.c wire/generated/deliver_wire_vectors.c \
                 wire/generated/keys_wire_vectors.c wire/generated/names_record_vectors.c wire/generated/screen_wire_vectors.c wire/generated/line_record_vectors.c \
                 wire/generated/buckets_row_vectors.c wire/generated/provision_record_vectors.c \
                 wire/generated/exchange_wire_vectors.c wire/generated/message_wire_vectors.c \
                 wire/generated/contact_devices_wire_vectors.c wire/generated/reconcile_wire_vectors.c \
                 wire/generated/sync_wire_vectors.c wire/generated/members_wire_vectors.c \
                 wire/generated/persist_wire_vectors.c

SRCS      := constant_time/constant_time.c session/commitment.c \
             local/peer.c local/peer_linux.c local/vocabulary.c \
             local/line.c local/socket.c local/client.c local/escape.c \
             local/rpc.c local/rpc_err.c local/rpc_describe.c local/call_sound.c local/deploy.c local/notes_out.c \
             local/rpc_encoding.c local/rpc_sticker_read.c local/rpc_media.c local/rpc_binary.c local/estate.c \
             cli/node_cli.c cli/deploy.c cli/task_cli.c term/term_gfx.c term/sticker_draw.c term/sent_smaller.c \
             hex/hex.c net/own_address.c media/ulaw.c media/jitter.c media/conceal.c media/screen.c media/tags.c media/placeless.c \
             node/peer_persist.c \
             node/caller.c node/meter.c node/meter_binary.c node/rule_load.c node/opening.c node/rule_budget.c node/sync_load.c node/schema.c node/schema_files.c node/auth.c node/auth_wire.c node/challenge_mschap.c node/permit.c node/stage.c node/log_list.c node/clocks.c node/ages.c node/drafts.c node/visited.c node/backup_file.c node/clocks_binary.c \
             net/udp.c net/ports.c net/bearer.c net/stream.c device/device.c persist/delta.c persist/cache.c node/verify_memo.c node/pressure.c record/store_held.c fault/fault.c \
             node/node.c node/local.c node/remote.c node/serve.c node/sessions.c node/fresh.c node/live.c node/reach.c node/rate.c node/metric.c node/guard.c node/unheard.c node/newcomer.c node/replies.c \
             node/provision.c node/identity.c node/pair.c node/admin.c \
             node/revoke.c node/roots.c node/trusted.c node/spare.c node/secret.c node/client.c node/rule.c node/contact_check.c node/power.c node/way.c node/call_link.c node/tcp_way.c node/roster.c node/succession.c node/notes.c \
             node/journal.c node/journal_place.c node/journal_lost.c node/message_keys.c node/opjournal.c node/apply.c node/settings.c node/siblings.c node/heard.c node/last_way.c node/person_picture.c node/person_name.c node/asker_room.c node/group_code.c node/contact_meet.c node/events.c node/routing.c node/contact_devices.c node/contact_card.c node/contact_request.c node/group_act.c node/group_log.c node/scratch.c node/group_line.c node/group_lines.c node/groups.c node/streams.c node/catalog.c node/catalog_search.c node/library_binary.c node/space.c node/library_log.c node/file_refs.c node/asks.c node/talk.c node/state_dir.c node/apart.c node/relay.c node/holdings.c node/buckets.c node/reconcile.c node/handover.c \
             messages/line.c messages/attachment.c messages/reply.c messages/names.c messages/messages.c node/messages.c node/search.c node/search_binary.c node/messages_binary.c node/contacts_binary.c node/groups_binary.c \
             node/file_holds.c node/attachments.c node/records.c node/objects.c node/objects_binary.c node/task.c node/tasks.c node/tasks_binary.c node/hostup.c node/hostup_user.c node/machine_load.c node/nvidia_load.c node/load_watch.c node/ring.c node/wake.c node/login1.c node/netman.c node/metered.c node/root_index.c node/alarms.c node/named.c node/rrpc_binary.c node/decisions.c node/decisions_binary.c node/invite.c node/visit.c node/offer.c node/presets.c node/votes.c local/client_config.c node/responsible.c \
             contact/contact.c \
             log/rules.c \
             node/received.c node/members.c \
             chain/chain.c chain/revocation.c chain/manifest.c chain/authz.c \
             chain/root_log.c chain/succession.c chain/trusted_set.c \
             chain/chain_store.c chain/service.c claim/claim.c \
             record/store.c qr/qr.c \
             frame/freshness.c \
             blob/blob.c blob/levels.c ratchet/ratchet.c prekey/prekey.c \
             provision/provision.c \
             roster/roster.c \
             disclose/disclose.c \
             facet/facet.c facet/codec.c \
             admit/admit.c chain/memo.c \
             catalog/catalog.c catalog/retention.c catalog/sweep.c \
             catalog/copy.c catalog/filing.c catalog/purge.c \
             catalog/shard.c catalog/materialise.c catalog/source.c \
             catalog/index.c \
             location/location.c location/tpv.c location/gpsd.c \
             sticker/pack.c search/words.c search/search.c search/remote.c search/filter.c \
             persist/persist.c \
             spool/spool.c \
             spool/plan.c \
             spool/message.c \
             spool/transfer.c \
             spool/scrub.c \
             chunk/reassembly.c \
             chunk/split.c chunk/erasure.c \
             tree/tree.c \
             wire/seal.c wire/session_frame.c wire/relay.c wire/status_message.c wire/json_walk.c \
             session/random.c session/random_linux.c session/agree.c \
             session/session.c session/box.c \
             version/version.c \
             record/record.c record/journal.c record/sync.c record/exchange.c \
             record/ledger.c \
             state/state.c state/scope.c state/setting.c state/schema.c notes/note.c notes/text.c \
             notes/store.c notes/view.c notes/author.c notes/purge.c notes/import.c pim/content_line.c pim/recur.c pim/tz.c pim/item.c pim/item_lines.c pim/person.c pim/person_vcard.c pim/event.c pim/event_ical.c pim/ical.c pim/task.c pim/task_ical.c pim/alarm.c pim/mail.c \
             notes/sync.c notes/share.c notes/received.c \
             trust/trust.c \
             log/log.c log/capture.c log/entry.c log/ring.c log/retain.c log/thin.c log/cause.c log/view.c \
             sched/sched.c \
             link/link.c
# RECURSIVE, NOT SNAPSHOT, and that is a fix rather than a style choice.
# This was `:=`, evaluated here -- ABOVE the conditional blocks that append
# the two file backends to SRCS. So OBJS named neither of them, and neither
# did TEST_OBJS or the DEPS derived from both. `make clean` then left
# persist_file and spool_file objects behind and its own self-check caught
# it: "something the build produces is in no list clean reads".
#
# THE BUG WAS IN THIS TREE AND WAS FOUND IN SOMEBODY ELSE'S -- while moving
# fuzzypickles' submodule pin, because a consumer runs `clean` and this tree
# has it in neither `check` nor CI. The Monocypher objects escaped only
# because they are appended with `+=` further down, which is the same
# accident pointing the other way.
OBJS       = $(SRCS:%.c=$(BUILD_DIR)/%.o) $(GEN_OBJS)

# Program sources: a main(), so neither a library object nor a test.
# fuzznetd is the first executable this project builds (sec 300); the
# C-source census names PROG_SRCS so a program is accounted for too.
PROG_SRCS := node/fuzznetd.c node/test/ext_daemon.c net/bridge.c device/test/device_sim.c tool/fuzznet_main.c tool/duplicates_in.c
PROG_OBJS := $(PROG_SRCS:%.c=$(BUILD_DIR)/%.o)

# The objects fuzznetd and its runtime test both link: the node, the
# two transports, the seal and chain stack, and the nonce source the
# seal reaches for. No Monocypher: the crypto ops are passed in, so a
# node with no provisioned peers links none.
NODE_SERVE_OBJS := $(BUILD_DIR)/node/serve.o $(BUILD_DIR)/node/ages.o $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/want.o $(BUILD_DIR)/node/sessions.o $(BUILD_DIR)/node/fresh.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/node/replies.o $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/node/asks.o $(BUILD_DIR)/node/talk.o $(BUILD_DIR)/node/events.o $(BUILD_DIR)/node/local.o \
                   $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/node.o \
                   $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
                   $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/peer.o \
                   $(BUILD_DIR)/local/peer_linux.o $(BUILD_DIR)/local/line.o \
                   $(BUILD_DIR)/local/vocabulary.o \
                   $(BUILD_DIR)/chunk/split.o \
                   $(BUILD_DIR)/node/peer_persist.o \
                   $(BUILD_DIR)/node/caller.o \
                   $(BUILD_DIR)/chunk/reassembly.o \
                   $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                   $(BUILD_DIR)/persist/persist_file.o \
                   $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                   $(BUILD_DIR)/ratchet/ratchet.o $(BUILD_DIR)/session/agree.o \
                   $(BUILD_DIR)/net/udp.o $(BUILD_DIR)/net/ports.o $(BUILD_DIR)/version/version.o \
                   $(BUILD_DIR)/frame/freshness.o \
                   $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/chain/authz.o \
                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                   $(BUILD_DIR)/session/commitment.o \
                   $(BUILD_DIR)/session/random.o \
                   $(BUILD_DIR)/session/random_linux.o \
                   $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
HDRS      := constant_time/constant_time.h session/commitment.h \
             local/peer.h local/vocabulary.h local/line.h local/socket.h \
             local/client.h local/escape.h local/estate.h hex/hex.h hex/base32.h location/geo.h net/own_address.h media/ulaw.h media/jitter.h media/conceal.h media/screen.h media/tags.h media/analysis.h media/decode.h media/fingerprint.h media/voice.h media/voice_decode.h media/voice_speed.h media/placeless.h media/picture_print.h media/picture_part.h media/av.h \
             local/rpc.h local/rpc_types.h local/rpc_err.h local/rpc_capability.h \
             local/rpc_limits.h local/rpc_encoding.h \
             local/rpc_compat.h local/rpc_sticker_read.h local/rpc_media.h local/rpc_binary.h local/call_sound.h local/deploy.h local/notes_out.h \
             local/per_thread.h \
             cli/node_cli.h cli/deploy.h cli/task_cli.h term/term_gfx.h term/sticker_draw.h term/png_decode.h term/jpeg_decode.h term/sent_smaller.h term/miniz_export.h \
             node/peer_persist.h node/types.h \
             node/caller.h node/meter.h node/meter_binary.h node/rule_load.h node/opening.h node/rule_budget.h node/sync_load.h node/schema.h node/auth.h node/challenge_mschap.h node/stage.h node/permit.h node/log_list.h node/clocks.h node/ages.h node/drafts.h node/visited.h node/backup_file.h node/clocks_binary.h \
             net/udp.h net/ports.h net/bearer.h net/stream.h node/tcp_way.h node/schema_files.h device/device.h persist/delta.h persist/cache.h node/verify_memo.h node/pressure.h record/store_held.h fault/fault.h \
             node/node.h node/local.h node/remote.h node/serve.h node/sessions.h node/fresh.h node/live.h node/reach.h node/rate.h node/metric.h node/guard.h node/unheard.h node/newcomer.h node/replies.h \
             node/provision.h node/identity.h node/pair.h node/admin.h \
             node/revoke.h node/roots.h node/trusted.h node/spare.h node/secret.h node/client.h node/rule.h node/contact_check.h node/power.h node/way.h node/call_link.h node/roster.h node/succession.h node/notes.h \
             node/journal.h node/journal_place.h node/journal_lost.h node/message_keys.h node/opjournal.h node/apply.h node/settings.h node/siblings.h node/heard.h node/last_way.h node/person_picture.h node/person_name.h node/asker_room.h node/group_code.h node/contact_meet.h node/events.h node/routing.h node/contact_devices.h node/contact_card.h node/contact_request.h node/group_act.h node/group_log.h node/scratch.h node/group_line.h node/group_lines.h node/groups.h node/streams.h node/catalog.h node/catalog_search.h node/library_binary.h node/space.h node/library_log.h node/file_refs.h node/asks.h node/talk.h node/state_dir.h node/apart.h node/relay.h node/holdings.h node/buckets.h node/reconcile.h node/handover.h \
             messages/line.h messages/attachment.h messages/reply.h messages/names.h messages/messages.h node/messages.h node/search.h node/search_binary.h node/messages_binary.h node/contacts_binary.h node/groups_binary.h node/asked.h node/round_parts.h \
             node/file_holds.h node/attachments.h node/records.h node/duplicates.h node/objects.h node/objects_binary.h node/task.h node/tasks.h node/tasks_binary.h node/hostup.h node/hostup_user.h node/machine_load.h node/nvidia_load.h node/load_watch.h node/ring.h node/ring_held.h node/wake.h node/wake_words.h node/login1.h node/netman.h node/metered.h node/root_index.h node/alarms.h node/named.h node/rrpc_binary.h node/decisions.h node/decisions_binary.h node/invite.h node/visit.h node/offer.h node/presets.h node/votes.h local/client_config.h node/responsible.h node/sibling_turn.h node/word.h \
             contact/contact.h \
             log/rules.h \
             node/received.h node/members.h \
             chain/chain.h chain/revocation.h chain/manifest.h chain/authz.h \
             chain/root_log.h chain/succession.h chain/trusted_set.h \
             chain/chain_store.h chain/service.h claim/claim.h \
             record/store.h qr/qr.h \
             frame/freshness.h \
             blob/blob.h blob/levels.h ratchet/ratchet.h prekey/prekey.h \
             provision/provision.h \
             roster/roster.h \
             disclose/disclose.h \
             facet/facet.h facet/codec.h \
             admit/admit.h chain/memo.h \
             catalog/catalog.h catalog/retention.h catalog/sweep.h \
             catalog/copy.h catalog/filing.h catalog/purge.h \
             catalog/shard.h catalog/materialise.h catalog/source.h \
             catalog/index.h \
             location/location.h location/tpv.h location/gpsd.h \
             sticker/pack.h search/words.h search/search.h search/remote.h search/filter.h \
             persist/persist.h persist/file_time.h \
             spool/spool.h spool/message.h spool/transfer.h \
             spool/scrub.h \
             spool/plan.h \
             chunk/reassembly.h \
             chunk/split.h chunk/erasure.h \
             tree/tree.h \
             wire/seal.h wire/level.h wire/session_frame.h wire/relay.h wire/status.h wire/cmd.h wire/bytes.h wire/json_walk.h wire/drawable.h session/aead.h \
             session/random.h session/random_system.h session/agree.h \
             session/session.h session/box.h \
             version/version.h \
             record/record.h record/journal.h record/sync.h record/bucket_sum.h record/exchange.h \
             record/ledger.h \
             state/state.h state/scope.h state/setting.h state/schema.h notes/note.h notes/text.h \
             notes/store.h notes/view.h notes/author.h notes/purge.h notes/import.h pim/content_line.h pim/recur.h pim/tz.h pim/item.h pim/item_lines.h pim/person.h pim/event.h pim/ical.h pim/task.h pim/alarm.h pim/mail.h \
             notes/sync.h notes/share.h notes/received.h \
             trust/trust.h \
             log/log.h log/capture.h log/entry.h log/ring.h log/retain.h log/thin.h log/cause.h log/view.h \
             sched/sched.h \
             link/link.h

# THE LIBRARY WITHOUT ITS OPTIONAL BINDINGS, frozen here because the
# Monocypher conditional below appends to SRCS and HDRS and this is the last
# line at which they mean "the core".
#
# WHAT THEY EXIST FOR IS A GATE, not a second build path. `installcheck`
# compiles a consumer against these with no Monocypher anywhere -- no define,
# no include path, no vendored tree -- because that is the arrangement the
# README promises and sec 15c decided: the library calls no primitive, so a
# consumer that already carries its own Monocypher, as fuzzypickles does,
# inherits nothing from us.
#
# IT USED TO BE PROVED BY THE DEFAULT and now has to be proved on purpose.
# While the binding was off unless MONOCYPHER_DIR was set, a plain
# `make installcheck` WAS the core-only arrangement and demonstrated the
# property without meaning to. Vendoring turned the binding on by default, so
# that same command began proving the opposite -- that a consumer builds WITH
# Monocypher -- and the promise stopped being checked by anything while the
# gate went on passing. A check whose subject changes under it is worse than
# one that was never written, because it is quoted afterwards.
CORE_SRCS := $(SRCS)

# DISTANCE AND BEARING, location/geo.c (sec 1093), is trigonometry, and the core
# needs no maths library -- installcheck's core arm links a consumer without one.
# So it joins SRCS after CORE_SRCS is frozen: built into the library, and a
# program that calls it links -lm. `make manifest` names each as `maths`, sec 2172.
MATHS_SRCS := location/geo.c
# AND A TUNE HEARD, sec 1457, for the same reason: the detector is
# arithmetic, and its decoder links FFmpeg where the build has one.
MATHS_SRCS += media/analysis.c media/decode.c media/fingerprint.c media/picture_print.c media/picture_part.c media/av.c media/voice.c media/voice_decode.c
# AND THE LIBRARY'S DUPLICATES, sec 1704, which read those prints.
MATHS_SRCS += node/duplicates.c
SRCS       += $(MATHS_SRCS)

# The primitive names installcheck looks for, spelled once because the probe
# and the control that proves the probe works must not be able to drift
# apart. Two patterns would be two claims.
CRYPTO_SYMS := crypto_|blake2|chacha|poly1305|argon2|x25519|ed25519
CORE_HDRS := $(HDRS)

TEST_SRCS := chain/test/chain_test.c chain/test/revocation_test.c \
             chain/test/root_log_test.c chain/test/succession_test.c \
             chain/test/manifest_test.c chain/test/authz_test.c \
             chain/test/chain_store_test.c chain/test/service_test.c \
             claim/test/claim_test.c claim/test/claim_walk_test.c \
             record/test/store_test.c \
             qr/test/qr_test.c hex/test/hex_test.c location/test/geo_test.c net/test/own_address_test.c media/test/media_test.c media/test/tags_test.c media/test/analysis_test.c media/test/decode_test.c media/test/fingerprint_test.c media/test/picture_print_test.c media/test/picture_part_test.c media/test/voice_test.c media/test/voice_decode_test.c media/test/voice_speed_test.c media/test/placeless_test.c \
             local/test/rpc_test.c local/test/rpc_threads_test.c local/test/call_sound_test.c \
             blob/test/blob_test.c blob/test/levels_test.c ratchet/test/ratchet_test.c \
             ratchet/test/ratchet_fuzz.c session/test/session_fuzz.c \
             prekey/test/prekey_test.c prekey/test/prekey_fuzz.c \
             provision/test/provision_fuzz.c \
             record/test/sync_fuzz.c record/test/exchange_fuzz.c \
             node/test/members_fuzz.c node/test/reconcile_fuzz.c \
             node/test/reconcile_talk_fuzz.c node/test/ask_wide_fuzz.c \
             node/test/delivery_fuzz.c messages/test/line_fuzz.c \
             messages/test/attachment_fuzz.c \
             node/test/stranger_fuzz.c \
             node/test/contact_said_fuzz.c \
             node/test/group_said_fuzz.c \
             node/test/call_fuzz.c \
             node/test/value_fuzz.c \
             messages/test/device_said_fuzz.c \
             media/test/media_fuzz.c \
             search/test/remote_fuzz.c \
             node/test/keys_fuzz.c node/test/card_fuzz.c \
             node/test/votes_fuzz.c \
             node/test/pieces_fuzz.c \
             node/test/reachability_fuzz.c node/test/location_fuzz.c \
             node/test/estate_fuzz.c \
             provision/test/provision_test.c \
             roster/test/roster_test.c \
             disclose/test/disclose_test.c \
             disclose/test/disclose_fuzz.c \
             facet/test/facet_test.c \
             facet/test/codec_test.c \
             admit/test/sequence_test.c \
             chain/test/memo_test.c \
             catalog/test/catalog_test.c \
             catalog/test/dimension_test.c \
             catalog/test/attribute_fuzz.c \
             catalog/test/retention_test.c \
             catalog/test/sweep_plan_test.c \
             catalog/test/copy_plan_test.c \
             catalog/test/filing_test.c \
             catalog/test/purge_test.c \
             catalog/test/shard_test.c \
             catalog/test/materialise_test.c \
             catalog/test/source_test.c \
             catalog/test/index_test.c \
             catalog/test/plan_fuzz.c \
             persist/test/persist_test.c \
             persist/test/persist_fuzz.c \
             wire/test/relay_fuzz.c \
             wire/test/json_fuzz.c \
             pim/test/content_line_test.c pim/test/recur_test.c pim/test/tz_test.c pim/test/person_test.c pim/test/event_test.c pim/test/alarm_test.c pim/test/mail_test.c pim/test/mail_fuzz.c pim/test/ical_fuzz.c pim/test/vcal_fuzz.c \
             log/test/log_fuzz.c \
             persist/test/persist_kat_test.c \
             spool/test/spool_test.c \
             spool/test/plan_test.c \
             spool/test/message_test.c \
             spool/test/transfer_test.c \
             spool/test/scrub_test.c \
             spool/test/transfer_fuzz.c \
             spool/test/scrub_fuzz.c \
             session/test/agree_test.c \
             session/test/session_test.c session/test/box_test.c \
             blob/test/blob_fuzz.c \
             frame/test/freshness_test.c \
             chunk/test/reassembly_test.c chunk/test/split_test.c chunk/test/erasure_test.c \
             session/test/commitment_test.c local/test/peer_test.c \
             wire/test/generated_test.c chunk/test/agreement_test.c \
             wire/test/constants_test.c wire/test/seal_test.c wire/test/status_test.c \
             wire/test/tamper_test.c \
             session/test/random_test.c local/test/vocabulary_test.c \
             local/test/client_test.c local/test/escape_test.c \
             node/test/types_test.c node/test/meter_test.c node/test/rule_load_test.c node/test/opening_test.c node/test/rule_budget_test.c node/test/sync_load_test.c node/test/round_parts_test.c node/test/schema_test.c node/test/settings_registry_test.c location/test/location_test.c \
             node/test/log_list_test.c node/test/clocks_test.c node/test/ages_test.c node/test/drafts_test.c node/test/visited_test.c node/test/login1_test.c node/test/netman_test.c node/test/metered_test.c node/test/root_index_test.c node/test/hostup_user_test.c node/test/backup_file_test.c \
             location/test/tpv_test.c location/test/gpsd_test.c \
             sticker/test/sticker_test.c messages/test/attachment_test.c messages/test/reply_test.c messages/test/names_test.c media/test/screen_test.c search/test/search_test.c search/test/remote_test.c \
             term/test/term_gfx_test.c \
             sticker/test/sticker_fuzz.c node/test/records_test.c node/test/tasks_test.c cli/test/task_cli_test.c node/test/duplicates_test.c node/test/decisions_test.c node/test/invite_test.c node/test/offer_test.c net/test/ports_test.c node/test/presets_test.c node/test/votes_test.c local/test/client_config_test.c node/test/responsible_test.c \
             node/test/group_fuzz.c \
             node/test/attachments_test.c node/test/space_test.c \
             node/test/peer_persist_test.c \
             node/test/identity_test.c node/test/heard_test.c node/test/last_way_test.c node/test/person_picture_test.c node/test/person_name_test.c node/test/asker_room_test.c node/test/group_code_test.c node/test/contact_meet_test.c node/test/scratch_test.c node/test/events_test.c \
             node/test/routing_test.c node/test/contact_devices_test.c \
             node/test/contact_card_test.c node/test/contact_request_test.c \
             node/test/group_log_test.c node/test/groups_test.c node/test/streams_test.c \
             node/test/node_catalog_test.c node/test/library_binary_test.c node/test/file_refs_test.c \
             node/test/state_dir_test.c node/test/apart_test.c node/test/handover_test.c node/test/relay_test.c \
             local/test/vocabulary_fuzz.c local/test/admit_test.c \
             local/test/line_test.c local/test/socket_test.c \
             net/test/udp_test.c net/test/bearer_test.c net/test/stream_test.c node/test/tcp_way_test.c node/test/schema_files_test.c persist/test/delta_test.c persist/test/cache_test.c node/test/verify_memo_test.c wire/test/session_frame_test.c node/test/sessions_test.c node/test/fresh_test.c node/test/live_test.c node/test/reach_test.c node/test/rate_test.c node/test/challenge_mschap_test.c node/test/metric_test.c node/test/guard_test.c node/test/unheard_test.c node/test/newcomer_test.c \
             node/test/pressure_test.c record/test/held_test.c \
             node/test/node_test.c node/test/local_test.c node/test/machine_load_test.c node/test/load_watch_test.c node/test/ring_test.c node/test/permit_test.c node/test/stage_test.c node/test/stage_fuzz.c \
             node/test/serve_test.c node/test/replies_test.c \
             local/test/peer_fuzz.c local/test/peer_linux_test.c \
             spool/test/message_fuzz.c \
             chunk/test/reassembly_fuzz.c chunk/test/reasm_agree_fuzz.c chain/test/chain_fuzz.c \
             chain/test/chain_store_fuzz.c \
             chain/test/authz_fuzz.c \
             chain/test/service_fuzz.c \
             frame/test/freshness_fuzz.c chain/test/revocation_fuzz.c \
             chain/test/manifest_fuzz.c \
             frame/test/receive_fuzz.c \
             chunk/test/roundtrip_fuzz.c \
             constant_time/test/secret_flow_test.c \
             wire/test/err_str_test.c \
             version/test/version_test.c \
             chunk/test/reassembly_guided.c \
             chain/test/chain_guided.c \
             frame/test/freshness_guided.c \
             sim/test/network_test.c \
             record/test/journal_test.c \
             record/test/record_test.c \
             tree/test/tree_test.c \
             record/test/sync_test.c record/test/exchange_test.c \
             record/test/ledger_test.c \
             state/test/state_test.c state/test/scope_test.c state/test/setting_test.c \
             state/test/setting_fuzz.c state/test/schema_agree_fuzz.c node/test/permit_agree_fuzz.c \
             notes/test/note_test.c notes/test/note_fuzz.c notes/test/notes_sync_fuzz.c \
             notes/test/text_test.c \
             notes/test/notes_store_test.c node/test/notes_test.c \
             notes/test/notes_sync_test.c contact/test/contact_test.c \
             trust/test/trust_test.c \
             trust/test/trust_walk_test.c \
             log/test/log_test.c log/test/capture_test.c log/test/entry_test.c \
             log/test/ring_test.c log/test/retain_test.c log/test/rules_test.c log/test/cause_test.c \
             log/test/view_test.c \
             wire/test/relay_test.c \
             sched/test/sched_test.c \
             sched/test/sched_fuzz.c \
             link/test/link_test.c \
             link/test/link_fuzz.c \
             log/test/fix_stream_test.c \
             record/test/record_guided.c \
             record/test/record_fuzz.c \
             record/test/store_fuzz.c \
             record/test/ledger_fuzz.c \
             tree/test/tree_fuzz.c \
             tree/test/tree_kat_test.c \
             wire/test/seal_fuzz.c wire/test/session_frame_fuzz.c \
             record/test/record_kat_test.c
# Recursive for OBJS's reason: the file backends append to TEST_SRCS below.
TEST_OBJS  = $(TEST_SRCS:%.c=$(BUILD_DIR)/%.o)
TEST_BINS := $(BUILD_DIR)/chain/test/chain_test \
             $(BUILD_DIR)/chain/test/revocation_test \
             $(BUILD_DIR)/chain/test/root_log_test \
             $(BUILD_DIR)/chain/test/succession_test \
             $(BUILD_DIR)/chain/test/manifest_test \
             $(BUILD_DIR)/chain/test/authz_test \
             $(BUILD_DIR)/chain/test/chain_store_test \
             $(BUILD_DIR)/chain/test/service_test \
             $(BUILD_DIR)/claim/test/claim_test \
             $(BUILD_DIR)/claim/test/claim_walk_test \
             $(BUILD_DIR)/record/test/store_test \
             $(BUILD_DIR)/qr/test/qr_test \
             $(BUILD_DIR)/hex/test/hex_test \
             $(BUILD_DIR)/media/test/media_test \
             $(BUILD_DIR)/media/test/tags_test \
             $(BUILD_DIR)/media/test/analysis_test \
             $(BUILD_DIR)/media/test/decode_test \
             $(BUILD_DIR)/media/test/fingerprint_test \
             $(BUILD_DIR)/media/test/picture_print_test \
             $(BUILD_DIR)/media/test/picture_part_test \
             $(BUILD_DIR)/media/test/voice_test $(BUILD_DIR)/media/test/voice_decode_test $(BUILD_DIR)/media/test/voice_speed_test $(BUILD_DIR)/media/test/placeless_test \
             $(BUILD_DIR)/local/test/rpc_test \
             $(BUILD_DIR)/local/test/rpc_threads_test \
             $(BUILD_DIR)/local/test/call_sound_test \
             $(BUILD_DIR)/location/test/geo_test \
             $(BUILD_DIR)/net/test/own_address_test \
             $(BUILD_DIR)/blob/test/blob_test \
             $(BUILD_DIR)/blob/test/levels_test \
             $(BUILD_DIR)/ratchet/test/ratchet_test \
             $(BUILD_DIR)/ratchet/test/ratchet_fuzz \
             $(BUILD_DIR)/session/test/session_fuzz \
             $(BUILD_DIR)/prekey/test/prekey_test \
             $(BUILD_DIR)/provision/test/provision_test \
             $(BUILD_DIR)/roster/test/roster_test \
             $(BUILD_DIR)/disclose/test/disclose_test \
             $(BUILD_DIR)/facet/test/facet_test \
             $(BUILD_DIR)/facet/test/codec_test \
             $(BUILD_DIR)/admit/test/sequence_test \
             $(BUILD_DIR)/chain/test/memo_test \
             $(BUILD_DIR)/catalog/test/catalog_test \
             $(BUILD_DIR)/catalog/test/dimension_test \
             $(BUILD_DIR)/catalog/test/attribute_fuzz \
             $(BUILD_DIR)/catalog/test/plan_fuzz \
             $(BUILD_DIR)/catalog/test/retention_test \
             $(BUILD_DIR)/catalog/test/sweep_plan_test \
             $(BUILD_DIR)/catalog/test/copy_plan_test \
             $(BUILD_DIR)/catalog/test/filing_test \
             $(BUILD_DIR)/catalog/test/purge_test \
             $(BUILD_DIR)/catalog/test/shard_test \
             $(BUILD_DIR)/catalog/test/materialise_test \
             $(BUILD_DIR)/catalog/test/source_test \
             $(BUILD_DIR)/catalog/test/index_test \
             $(BUILD_DIR)/catalog/test/plan_fuzz \
             $(BUILD_DIR)/persist/test/persist_test \
             $(BUILD_DIR)/persist/test/persist_kat_test \
             $(BUILD_DIR)/spool/test/spool_test \
             $(BUILD_DIR)/spool/test/plan_test \
             $(BUILD_DIR)/spool/test/message_test \
             $(BUILD_DIR)/spool/test/transfer_test \
             $(BUILD_DIR)/spool/test/scrub_test \
             $(BUILD_DIR)/spool/test/transfer_fuzz \
             $(BUILD_DIR)/spool/test/scrub_fuzz \
             $(BUILD_DIR)/session/test/agree_test \
             $(BUILD_DIR)/session/test/session_test \
             $(BUILD_DIR)/session/test/box_test \
             $(BUILD_DIR)/frame/test/freshness_test \
             $(BUILD_DIR)/session/test/commitment_test \
             $(BUILD_DIR)/local/test/peer_test \
             $(BUILD_DIR)/wire/test/generated_test \
             $(BUILD_DIR)/wire/test/constants_test \
             $(BUILD_DIR)/wire/test/seal_test \
             $(BUILD_DIR)/wire/test/status_test \
             $(BUILD_DIR)/wire/test/tamper_test \
             $(BUILD_DIR)/session/test/random_test \
             $(BUILD_DIR)/local/test/vocabulary_test \
             $(BUILD_DIR)/local/test/client_test \
             $(BUILD_DIR)/local/test/escape_test \
             $(BUILD_DIR)/node/test/types_test \
             $(BUILD_DIR)/node/test/meter_test \
             $(BUILD_DIR)/node/test/rule_load_test \
             $(BUILD_DIR)/node/test/opening_test \
             $(BUILD_DIR)/node/test/rule_budget_test \
             $(BUILD_DIR)/node/test/sync_load_test \
             $(BUILD_DIR)/node/test/round_parts_test \
             $(BUILD_DIR)/node/test/log_list_test \
             $(BUILD_DIR)/node/test/clocks_test \
             $(BUILD_DIR)/node/test/ages_test \
             $(BUILD_DIR)/node/test/drafts_test \
             $(BUILD_DIR)/node/test/visited_test \
             $(BUILD_DIR)/node/test/login1_test \
             $(BUILD_DIR)/node/test/netman_test \
             $(BUILD_DIR)/node/test/metered_test \
             $(BUILD_DIR)/node/test/root_index_test \
             $(BUILD_DIR)/node/test/hostup_user_test \
             $(BUILD_DIR)/node/test/backup_file_test \
             $(BUILD_DIR)/node/test/schema_test \
             $(BUILD_DIR)/location/test/location_test \
             $(BUILD_DIR)/location/test/tpv_test \
             $(BUILD_DIR)/location/test/gpsd_test \
             $(BUILD_DIR)/sticker/test/sticker_test \
             $(BUILD_DIR)/node/test/records_test \
             $(BUILD_DIR)/node/test/tasks_test \
             $(BUILD_DIR)/cli/test/task_cli_test \
             $(BUILD_DIR)/node/test/duplicates_test \
             $(BUILD_DIR)/node/test/decisions_test \
             $(BUILD_DIR)/node/test/invite_test \
             $(BUILD_DIR)/node/test/offer_test \
             $(BUILD_DIR)/net/test/ports_test \
             $(BUILD_DIR)/node/test/presets_test \
             $(BUILD_DIR)/node/test/votes_test \
             $(BUILD_DIR)/local/test/client_config_test \
             $(BUILD_DIR)/node/test/responsible_test \
             $(BUILD_DIR)/messages/test/attachment_test \
             $(BUILD_DIR)/messages/test/reply_test \
             $(BUILD_DIR)/messages/test/names_test \
             $(BUILD_DIR)/media/test/screen_test \
             $(BUILD_DIR)/search/test/search_test \
             $(BUILD_DIR)/term/test/term_gfx_test \
             $(BUILD_DIR)/search/test/remote_test \
             $(BUILD_DIR)/node/test/attachments_test \
             $(BUILD_DIR)/node/test/space_test \
             $(BUILD_DIR)/node/test/peer_persist_test \
             $(BUILD_DIR)/node/test/identity_test \
             $(BUILD_DIR)/node/test/heard_test \
             $(BUILD_DIR)/node/test/last_way_test \
             $(BUILD_DIR)/node/test/person_picture_test \
             $(BUILD_DIR)/node/test/person_name_test \
             $(BUILD_DIR)/node/test/asker_room_test \
             $(BUILD_DIR)/node/test/group_code_test \
             $(BUILD_DIR)/node/test/contact_meet_test \
             $(BUILD_DIR)/node/test/scratch_test \
             $(BUILD_DIR)/node/test/events_test \
             $(BUILD_DIR)/node/test/routing_test \
             $(BUILD_DIR)/node/test/contact_devices_test \
             $(BUILD_DIR)/node/test/contact_card_test \
             $(BUILD_DIR)/node/test/contact_request_test \
             $(BUILD_DIR)/node/test/group_log_test \
             $(BUILD_DIR)/node/test/groups_test \
             $(BUILD_DIR)/node/test/streams_test \
             $(BUILD_DIR)/node/test/node_catalog_test \
             $(BUILD_DIR)/node/test/library_binary_test \
             $(BUILD_DIR)/node/test/file_refs_test \
             $(BUILD_DIR)/node/test/state_dir_test \
             $(BUILD_DIR)/node/test/apart_test \
             $(BUILD_DIR)/node/test/handover_test \
             $(BUILD_DIR)/node/test/relay_test \
             $(BUILD_DIR)/local/test/vocabulary_fuzz \
             $(BUILD_DIR)/local/test/admit_test \
             $(BUILD_DIR)/local/test/line_test \
             $(BUILD_DIR)/local/test/socket_test \
             $(BUILD_DIR)/net/test/udp_test \
             $(BUILD_DIR)/net/test/bearer_test \
             $(BUILD_DIR)/net/test/stream_test \
             $(BUILD_DIR)/node/test/tcp_way_test \
             $(BUILD_DIR)/node/test/schema_files_test \
             $(BUILD_DIR)/persist/test/delta_test \
             $(BUILD_DIR)/persist/test/cache_test \
             $(BUILD_DIR)/node/test/verify_memo_test \
             $(BUILD_DIR)/wire/test/session_frame_test \
             $(BUILD_DIR)/node/test/sessions_test \
             $(BUILD_DIR)/node/test/fresh_test \
             $(BUILD_DIR)/node/test/live_test \
             $(BUILD_DIR)/wire/test/call_vectors \
             $(BUILD_DIR)/wire/test/status_vectors \
             $(BUILD_DIR)/wire/test/address_vectors \
             $(BUILD_DIR)/wire/test/objects_vectors \
             $(BUILD_DIR)/wire/test/rrpc_local_vectors \
             $(BUILD_DIR)/wire/test/messages_local_vectors \
             $(BUILD_DIR)/wire/test/contacts_local_vectors \
             $(BUILD_DIR)/wire/test/groups_local_vectors \
             $(BUILD_DIR)/wire/test/streams_local_vectors \
             $(BUILD_DIR)/wire/test/stickers_local_vectors \
             $(BUILD_DIR)/wire/test/files_local_vectors \
             $(BUILD_DIR)/wire/test/members_local_vectors \
             $(BUILD_DIR)/wire/test/machines_local_vectors \
             $(BUILD_DIR)/wire/test/logins_local_vectors \
             $(BUILD_DIR)/wire/test/identity_local_vectors \
             $(BUILD_DIR)/wire/test/meter_local_vectors \
             $(BUILD_DIR)/wire/test/reach_local_vectors \
             $(BUILD_DIR)/wire/test/time_local_vectors \
             $(BUILD_DIR)/wire/test/tasks_local_vectors \
             $(BUILD_DIR)/wire/test/want_vectors \
             $(BUILD_DIR)/wire/test/login_wire_vectors \
             $(BUILD_DIR)/wire/test/visit_wire_vectors \
             $(BUILD_DIR)/wire/test/age_wire_vectors \
             $(BUILD_DIR)/wire/test/load_wire_vectors \
             $(BUILD_DIR)/wire/test/metered_wire_vectors \
             $(BUILD_DIR)/wire/test/draft_row_vectors \
             $(BUILD_DIR)/wire/test/visited_row_vectors \
             $(BUILD_DIR)/wire/test/ring_refusal_row_vectors \
             $(BUILD_DIR)/wire/test/login1_reply_vectors \
             $(BUILD_DIR)/wire/test/lost_row_vectors \
             $(BUILD_DIR)/wire/test/rule_load_row_vectors \
             $(BUILD_DIR)/wire/test/opening_wire_vectors \
             $(BUILD_DIR)/wire/test/backup_file_vectors \
             $(BUILD_DIR)/wire/test/file_catalog_row_vectors \
             $(BUILD_DIR)/wire/test/catalog_sync_vectors \
             $(BUILD_DIR)/wire/test/catalog_journal_vectors \
             $(BUILD_DIR)/wire/test/search_wire_vectors \
             $(BUILD_DIR)/wire/test/search_local_vectors \
             $(BUILD_DIR)/wire/test/heard_row_vectors \
             $(BUILD_DIR)/wire/test/last_way_row_vectors \
             $(BUILD_DIR)/wire/test/person_picture_row_vectors \
             $(BUILD_DIR)/wire/test/person_name_record_vectors \
             $(BUILD_DIR)/wire/test/group_code_record_vectors \
             $(BUILD_DIR)/wire/test/session_frame_wire_vectors \
             $(BUILD_DIR)/wire/test/group_act_record_vectors \
             $(BUILD_DIR)/wire/test/group_line_wire_vectors \
             $(BUILD_DIR)/wire/test/verify_memo_record_vectors \
             $(BUILD_DIR)/wire/test/journal_place_record_vectors \
             $(BUILD_DIR)/wire/test/journal_lost_record_vectors \
             $(BUILD_DIR)/wire/test/message_keys_record_vectors \
             $(BUILD_DIR)/wire/test/file_names_record_vectors $(BUILD_DIR)/wire/test/start_rows_record_vectors \
             $(BUILD_DIR)/wire/test/contact_card_record_vectors \
             $(BUILD_DIR)/wire/test/routing_record_vectors \
             $(BUILD_DIR)/wire/test/fix_row_vectors \
             $(BUILD_DIR)/wire/test/opjournal_row_vectors \
             $(BUILD_DIR)/wire/test/contact_request_record_vectors \
             $(BUILD_DIR)/wire/test/prekey_record_vectors \
             $(BUILD_DIR)/wire/test/setting_record_vectors \
             $(BUILD_DIR)/wire/test/record_row_vectors \
             $(BUILD_DIR)/wire/test/hop_record_vectors \
             $(BUILD_DIR)/wire/test/succession_record_vectors \
             $(BUILD_DIR)/wire/test/trusted_set_record_vectors \
             $(BUILD_DIR)/wire/test/trusted_row_vectors \
             $(BUILD_DIR)/wire/test/contact_pair_vectors \
             $(BUILD_DIR)/wire/test/power_row_vectors \
             $(BUILD_DIR)/wire/test/entry_record_vectors \
             $(BUILD_DIR)/wire/test/cause_wire_vectors \
             $(BUILD_DIR)/wire/test/tree_row_vectors \
             $(BUILD_DIR)/wire/test/revocation_record_vectors \
             $(BUILD_DIR)/wire/test/manifest_record_vectors \
             $(BUILD_DIR)/wire/test/chain_wire_vectors \
             $(BUILD_DIR)/wire/test/roster_record_vectors \
             $(BUILD_DIR)/wire/test/root_act_record_vectors \
             $(BUILD_DIR)/wire/test/attribute_row_vectors \
             $(BUILD_DIR)/wire/test/piece_wire_vectors \
             $(BUILD_DIR)/wire/test/gather_wire_vectors \
             $(BUILD_DIR)/wire/test/note_row_vectors \
             $(BUILD_DIR)/wire/test/deliver_wire_vectors \
             $(BUILD_DIR)/wire/test/keys_wire_vectors \
             $(BUILD_DIR)/wire/test/names_record_vectors \
             $(BUILD_DIR)/wire/test/screen_wire_vectors \
             $(BUILD_DIR)/wire/test/line_record_vectors \
             $(BUILD_DIR)/wire/test/buckets_row_vectors \
             $(BUILD_DIR)/wire/test/provision_record_vectors \
             $(BUILD_DIR)/wire/test/exchange_wire_vectors \
             $(BUILD_DIR)/wire/test/message_wire_vectors \
             $(BUILD_DIR)/wire/test/contact_devices_wire_vectors \
             $(BUILD_DIR)/wire/test/reconcile_wire_vectors \
             $(BUILD_DIR)/wire/test/sync_wire_vectors \
             $(BUILD_DIR)/wire/test/members_wire_vectors \
             $(BUILD_DIR)/wire/test/persist_wire_vectors \
             $(BUILD_DIR)/node/test/settings_registry_test \
             $(BUILD_DIR)/wire/test/settings_local_vectors \
             $(BUILD_DIR)/wire/test/notes_local_vectors \
             $(BUILD_DIR)/node/test/reach_test \
             $(BUILD_DIR)/node/test/rate_test \
             $(BUILD_DIR)/node/test/challenge_mschap_test \
             $(BUILD_DIR)/node/test/metric_test \
             $(BUILD_DIR)/node/test/guard_test \
             $(BUILD_DIR)/node/test/unheard_test \
             $(BUILD_DIR)/node/test/newcomer_test \
             $(BUILD_DIR)/node/test/pressure_test \
             $(BUILD_DIR)/record/test/held_test \
             $(BUILD_DIR)/node/test/node_test \
             $(BUILD_DIR)/node/test/local_test \
             $(BUILD_DIR)/node/test/machine_load_test \
             $(BUILD_DIR)/node/test/load_watch_test \
             $(BUILD_DIR)/node/test/ring_test \
             $(BUILD_DIR)/node/test/permit_test \
             $(BUILD_DIR)/node/test/stage_test \
             $(BUILD_DIR)/node/test/serve_test \
             $(BUILD_DIR)/node/test/replies_test \
             $(BUILD_DIR)/chunk/test/agreement_test \
             $(BUILD_DIR)/local/test/peer_fuzz \
             $(BUILD_DIR)/local/test/peer_linux_test \
             $(BUILD_DIR)/chunk/test/reassembly_test \
             $(BUILD_DIR)/chunk/test/split_test \
             $(BUILD_DIR)/chunk/test/erasure_test \
             $(BUILD_DIR)/spool/test/message_fuzz \
             $(BUILD_DIR)/chunk/test/reassembly_fuzz \
             $(BUILD_DIR)/chunk/test/reasm_agree_fuzz \
             $(BUILD_DIR)/chain/test/chain_fuzz \
             $(BUILD_DIR)/chain/test/chain_store_fuzz \
             $(BUILD_DIR)/chain/test/authz_fuzz \
             $(BUILD_DIR)/chain/test/service_fuzz \
             $(BUILD_DIR)/frame/test/freshness_fuzz \
             $(BUILD_DIR)/frame/test/receive_fuzz \
             $(BUILD_DIR)/chain/test/revocation_fuzz \
             $(BUILD_DIR)/chain/test/manifest_fuzz \
             $(BUILD_DIR)/chunk/test/roundtrip_fuzz \
             $(BUILD_DIR)/constant_time/test/secret_flow_test \
             $(BUILD_DIR)/wire/test/err_str_test \
             $(BUILD_DIR)/version/test/version_test \
             $(BUILD_DIR)/chunk/test/reassembly_guided \
             $(BUILD_DIR)/chain/test/chain_guided \
             $(BUILD_DIR)/frame/test/freshness_guided \
             $(BUILD_DIR)/record/test/journal_test \
             $(BUILD_DIR)/record/test/record_test \
             $(BUILD_DIR)/record/test/record_kat_test \
             $(BUILD_DIR)/tree/test/tree_test \
             $(BUILD_DIR)/tree/test/tree_kat_test \
             $(BUILD_DIR)/record/test/sync_test \
             $(BUILD_DIR)/record/test/exchange_test \
             $(BUILD_DIR)/record/test/ledger_test \
             $(BUILD_DIR)/state/test/state_test \
             $(BUILD_DIR)/state/test/scope_test \
             $(BUILD_DIR)/state/test/setting_test \
             $(BUILD_DIR)/notes/test/note_test \
             $(BUILD_DIR)/notes/test/text_test \
             $(BUILD_DIR)/notes/test/notes_store_test \
             $(BUILD_DIR)/node/test/notes_test \
             $(BUILD_DIR)/notes/test/notes_sync_test \
             $(BUILD_DIR)/contact/test/contact_test \
             $(BUILD_DIR)/trust/test/trust_test \
             $(BUILD_DIR)/trust/test/trust_walk_test \
             $(BUILD_DIR)/log/test/log_test \
             $(BUILD_DIR)/log/test/capture_test \
             $(BUILD_DIR)/log/test/entry_test \
             $(BUILD_DIR)/log/test/ring_test \
             $(BUILD_DIR)/log/test/retain_test \
             $(BUILD_DIR)/log/test/rules_test \
             $(BUILD_DIR)/log/test/cause_test \
             $(BUILD_DIR)/log/test/view_test \
             $(BUILD_DIR)/wire/test/relay_test \
             $(BUILD_DIR)/sched/test/sched_test \
             $(BUILD_DIR)/sched/test/sched_fuzz \
             $(BUILD_DIR)/link/test/link_test \
             $(BUILD_DIR)/link/test/link_fuzz \
             $(BUILD_DIR)/log/test/fix_stream_test \
             $(BUILD_DIR)/record/test/record_guided \
             $(BUILD_DIR)/record/test/record_fuzz \
             $(BUILD_DIR)/record/test/store_fuzz \
             $(BUILD_DIR)/record/test/ledger_fuzz \
             $(BUILD_DIR)/tree/test/tree_fuzz \
             $(BUILD_DIR)/wire/test/seal_fuzz \
             $(BUILD_DIR)/wire/test/session_frame_fuzz \
             $(BUILD_DIR)/blob/test/blob_fuzz \
             $(BUILD_DIR)/prekey/test/prekey_fuzz \
             $(BUILD_DIR)/provision/test/provision_fuzz \
             $(BUILD_DIR)/record/test/sync_fuzz \
             $(BUILD_DIR)/record/test/exchange_fuzz \
             $(BUILD_DIR)/node/test/members_fuzz \
             $(BUILD_DIR)/node/test/delivery_fuzz \
             $(BUILD_DIR)/node/test/keys_fuzz \
             $(BUILD_DIR)/node/test/card_fuzz \
             $(BUILD_DIR)/messages/test/line_fuzz \
             $(BUILD_DIR)/messages/test/attachment_fuzz \
             $(BUILD_DIR)/node/test/stranger_fuzz \
             $(BUILD_DIR)/node/test/contact_said_fuzz \
             $(BUILD_DIR)/node/test/group_said_fuzz \
             $(BUILD_DIR)/node/test/call_fuzz \
             $(BUILD_DIR)/node/test/value_fuzz \
             $(BUILD_DIR)/messages/test/device_said_fuzz \
             $(BUILD_DIR)/media/test/media_fuzz \
             $(BUILD_DIR)/search/test/remote_fuzz \
             $(BUILD_DIR)/state/test/setting_fuzz \
             $(BUILD_DIR)/state/test/schema_agree_fuzz \
             $(BUILD_DIR)/node/test/permit_agree_fuzz \
             $(BUILD_DIR)/node/test/stage_fuzz \
             $(BUILD_DIR)/sticker/test/sticker_fuzz \
             $(BUILD_DIR)/node/test/group_fuzz \
             $(BUILD_DIR)/notes/test/note_fuzz \
             $(BUILD_DIR)/notes/test/notes_sync_fuzz \
             $(BUILD_DIR)/node/test/reconcile_fuzz \
             $(BUILD_DIR)/node/test/reconcile_talk_fuzz \
             $(BUILD_DIR)/node/test/ask_wide_fuzz \
             $(BUILD_DIR)/node/test/votes_fuzz \
             $(BUILD_DIR)/node/test/pieces_fuzz \
             $(BUILD_DIR)/node/test/reachability_fuzz \
             $(BUILD_DIR)/node/test/location_fuzz \
             $(BUILD_DIR)/node/test/estate_fuzz \
             $(BUILD_DIR)/disclose/test/disclose_fuzz \
             $(BUILD_DIR)/persist/test/persist_fuzz \
             $(BUILD_DIR)/wire/test/relay_fuzz \
             $(BUILD_DIR)/wire/test/json_fuzz \
             $(BUILD_DIR)/pim/test/content_line_test \
             $(BUILD_DIR)/pim/test/recur_test \
             $(BUILD_DIR)/pim/test/tz_test \
             $(BUILD_DIR)/pim/test/person_test \
             $(BUILD_DIR)/pim/test/event_test \
             $(BUILD_DIR)/pim/test/alarm_test \
             $(BUILD_DIR)/pim/test/mail_test \
             $(BUILD_DIR)/pim/test/mail_fuzz \
             $(BUILD_DIR)/pim/test/ical_fuzz \
             $(BUILD_DIR)/pim/test/vcal_fuzz \
             $(BUILD_DIR)/log/test/log_fuzz

# ---------------------------------------------------------------------------
# SUBSYSTEMS: detected, overridable, and loud about which.
#
# The holder's shape, 2026-08-29: like a kernel or an embedded build --
# detect where detection is possible, and always leave a manual setting,
# "as it cannot always be known". So each subsystem below is TRI-STATE:
#
#     auto   probe, and build it if the probe passes
#     1      build it, and FAIL THE BUILD if it cannot be built
#     0      do not build it
#
# FORCED-ON-BUT-UNAVAILABLE IS AN ERROR RATHER THAN A SKIP, which is the
# half worth stating. Somebody who wrote FZN_PERSIST_FILE=1 asked for a
# subsystem by name; quietly not building it is the vacuous pass wearing a
# build flag, and on an embedded target it is the difference between "no
# filesystem backend, as configured" and "no filesystem backend, and nobody
# noticed". `analyze`, `ctcheck` and the Monocypher bindings already skip
# loudly for the same reason; this makes the third state explicit.
#
# WHAT IS NEVER OPTIONAL. `persist/persist.c` is the format and the contract
# -- it allocates nothing and does no I/O, so there is no target that cannot
# have it, and a consumer needs the pack functions whether or not it uses
# our backend. Only the backend is a subsystem.
FZN_PERSIST_FILE ?= auto

# THE PROBES ARE BUILT THE WAY THE LIBRARY IS, AND THERE IS A CONTROL
# BESIDE THEM. Both halves were missing and both were reported from outside
# this tree on 2026-09-03.
#
# They ran `$(CC)` bare -- no CPPFLAGS, no CFLAGS -- while every real rule
# below passes both. A toolchain needing a flag the user keeps in CFLAGS
# therefore BUILDS THE LIBRARY and FAILS THE PROBE, and the notice blames
# the platform's POSIX for a flag mismatch. Demonstrated, not supposed.
#
# FZN_PROBE_CC IS THE POSITIVE CONTROL, and it is the rule the rest of this
# tree runs on: an answer of "no" from a check with no control has not
# discriminated anything. A CC that cannot link a trivial program fails both
# probes below for a reason that has nothing to do with POSIX -- so when the
# control fails, the notices say THAT rather than naming a cause nothing
# tested. The comment beside those notices already argued that "off" and
# "you have no POSIX" are different problems with different fixes; a
# toolchain the probe was configured differently from is a third, and it was
# being reported as the second.
#
# DEPENDENCY FLAGS ARE FILTERED OUT AND NOTHING ELSE IS. `-MMD` against
# `-o /dev/null` tries to open `/dev/null.d` and the probe fails with
# "Permission denied" -- measured here the moment CPPFLAGS was first passed
# through, and caught by the control above rather than by noticing two
# backends had quietly switched off. A probe wants the build's SEARCH and
# LANGUAGE flags, which is where a `-I`, a `-D` or a `--target` lives; it
# does not want its dependency bookkeeping.
FZN_PROBE_CPPFLAGS := $(filter-out -MMD -MP -MD,$(CPPFLAGS))

# AND COVERAGE INSTRUMENTATION IS FILTERED OUT OF CFLAGS, for the same reason
# and found the same way. `make coverage` builds with CFLAGS="-Og -g
# --coverage", the probes below compile stdin against `-o /dev/null`, and gcc
# derives the note file's name from the input -- so each probe wrote `a--.gcno`
# INTO THE SOURCE TREE. Harmless to the verdict and not harmless at all as a
# habit: `clean` then reported a file it had no list for, which is the target
# working. A probe wants the build's search and language flags; instrumenting
# a compile whose output is /dev/null instruments nothing. project.md sec 219.
FZN_PROBE_CFLAGS := $(filter-out --coverage -fprofile-arcs -ftest-coverage \
                                 -fprofile-abs-path,$(CFLAGS))

# IT CALLS THE C LIBRARY, and that is the whole of what makes it a control.
# `int main(void){return 0;}` was the first version and it is useless here:
# it links under `-nostdlib` -- no libc, no POSIX, nothing -- because it
# references nothing, so the control passed and the notice went on blaming
# POSIX for a toolchain with no C library at all. `strtol` is ISO C rather
# than POSIX, so this separates "cannot link against libc" from "libc is
# here and lacks the POSIX file API", which are the two the notices must
# not confuse.
FZN_PROBE_CC := $(shell printf '%s\n' '#include <stdlib.h>' \
                 'int main(void){return (int)strtol("0", 0, 10);}' \
                 | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null \
                 && echo yes || echo no)
ifeq ($(FZN_PROBE_CC),yes)
FZN_BLAME_POSIX := no POSIX file API was detected.
FZN_BLAME_PWRITE := no positional read/write was detected.
FZN_BLAME_FIX := Set FZN_PERSIST_FILE=1 to insist.
FZN_BLAME_FIX_SP := Set FZN_SPOOL_FILE=1 to insist.
else
# THE ADVICE CHANGES WITH THE CAUSE, and that is the other half of the
# report: insisting is the right next step when a platform genuinely lacks
# the API and is useless when the toolchain could not be asked. The old
# notice offered it either way, so following it turned a skip into a hard
# error naming the same wrong cause.
FZN_BLAME_POSIX := $(CC) could not link against the C library with this build's \
own CPPFLAGS and CFLAGS, so the feature probe says nothing about POSIX.
FZN_BLAME_PWRITE := $(FZN_BLAME_POSIX)
FZN_BLAME_FIX := Fix the toolchain or the flags it is given -- insisting will not help.
FZN_BLAME_FIX_SP := $(FZN_BLAME_FIX)
endif

# The probe: does this toolchain have the POSIX the backend uses? Compiled
# rather than guessed from a platform name, because a name is a claim about
# a toolchain and this is a question about one.
FZN_PROBE_POSIX := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                    '#include <fcntl.h>' '#include <unistd.h>' \
                    'int main(void){int f=open("/dev/null",O_RDONLY);fsync(f);return close(f);}' \
                    | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null && echo yes || echo no)

ifeq ($(FZN_PERSIST_FILE),auto)
ifeq ($(FZN_PROBE_POSIX),yes)
PERSIST_FILE_ON := 1
else
PERSIST_FILE_SKIP := $(FZN_BLAME_POSIX) $(FZN_BLAME_FIX)
endif
else ifeq ($(FZN_PERSIST_FILE),1)
ifeq ($(FZN_PROBE_POSIX),yes)
PERSIST_FILE_ON := 1
else
$(error FZN_PERSIST_FILE=1 was asked for and $(FZN_BLAME_POSIX) \
        Set FZN_PERSIST_FILE=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_PERSIST_FILE),0)
PERSIST_FILE_SKIP := FZN_PERSIST_FILE=0.
else
$(error FZN_PERSIST_FILE must be auto, 1 or 0 -- got "$(FZN_PERSIST_FILE)")
endif

# Named OUTSIDE the conditional, for the reason MONO_SRCS is: `make style`
# compares the source lists against what is in the tree, and a list that
# empties itself when a subsystem is off makes the gate report two real
# files as unlisted. A false finding in a gate is worse than no finding.
PERSIST_FILE_SRCS := persist/persist_file.c persist/file_names.c persist/start_rows.c
PERSIST_FILE_HDRS := persist/persist_file.h persist/file_names.h persist/start_rows.h
PERSIST_FILE_TSRC := persist/test/persist_file_test.c persist/test/file_names_test.c persist/test/start_rows_test.c

ifdef PERSIST_FILE_ON
CPPFLAGS  += -DFZN_PERSIST_FILE_ON
SRCS      += $(PERSIST_FILE_SRCS)
HDRS      += $(PERSIST_FILE_HDRS)
TEST_SRCS += $(PERSIST_FILE_TSRC)
TEST_BINS += $(BUILD_DIR)/persist/test/persist_file_test
TEST_BINS += $(BUILD_DIR)/persist/test/file_names_test
TEST_BINS += $(BUILD_DIR)/persist/test/start_rows_test
endif

# The spool's sparse-file backend, gated the same way and SEPARATELY.
#
# Separately because they are different capabilities and a target can have
# one without the other: a device with a small config partition can persist
# four keys and have nowhere to assemble a 4 GiB blob, and that host wants
# FZN_PERSIST_FILE=1 FZN_SPOOL_FILE=0 rather than a single switch that makes
# it choose between both and neither. The cost of the separation is one more
# probe; the cost of merging them is a knob nobody can express their machine
# with.
FZN_SPOOL_FILE ?= auto

# ITS OWN PROBE, asking about pread and pwrite rather than reusing the one
# above. The two overlap almost entirely and reusing it would be shorter --
# and would mean persist refusing to build on a toolchain that has `open`
# and lacks `pwrite`, which is a subsystem failing for a function it never
# calls. A probe belongs to the thing it gates.
FZN_PROBE_PWRITE := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                     '#include <fcntl.h>' '#include <unistd.h>' \
                     'int main(void){char b=0;int f=open("/dev/null",O_RDWR);' \
                     'if(pwrite(f,&b,1,0)<0){}if(pread(f,&b,1,0)<0){}fsync(f);return close(f);}' \
                     | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null && echo yes || echo no)

ifeq ($(FZN_SPOOL_FILE),auto)
ifeq ($(FZN_PROBE_PWRITE),yes)
SPOOL_FILE_ON := 1
else
SPOOL_FILE_SKIP := $(FZN_BLAME_PWRITE) $(FZN_BLAME_FIX_SP)
endif
else ifeq ($(FZN_SPOOL_FILE),1)
ifeq ($(FZN_PROBE_PWRITE),yes)
SPOOL_FILE_ON := 1
else
$(error FZN_SPOOL_FILE=1 was asked for and $(FZN_BLAME_PWRITE) \
        Set FZN_SPOOL_FILE=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_SPOOL_FILE),0)
SPOOL_FILE_SKIP := FZN_SPOOL_FILE=0.
else
$(error FZN_SPOOL_FILE must be auto, 1 or 0 -- got "$(FZN_SPOOL_FILE)")
endif

# The claim backend's own probe, asking about `flock` rather than reusing
# either of the two above. project.md sec 132 explains why this and not
# `fcntl` record locks: a record lock is dropped when the process closes ANY
# descriptor for the file, which would silently give up the exclusivity a
# ratchet chain depends on. A probe belongs to the thing it gates, so this
# one asks for the call the backend actually makes.
FZN_PROBE_FLOCK := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                    '#include <fcntl.h>' '#include <sys/file.h>' '#include <unistd.h>' \
                    'int main(void){int f=open("/dev/null",O_RDWR);' \
                    'if(flock(f,LOCK_EX|LOCK_NB)<0){}if(flock(f,LOCK_UN)<0){}return close(f);}' \
                    | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null && echo yes || echo no)

FZN_BLAME_FLOCK := this toolchain has no usable flock.
FZN_BLAME_FIX_CL := Set FZN_CLAIM_FILE=0 to build without it.

ifeq ($(FZN_CLAIM_FILE),)
FZN_CLAIM_FILE := auto
endif

ifeq ($(FZN_CLAIM_FILE),auto)
ifeq ($(FZN_PROBE_FLOCK),yes)
CLAIM_FILE_ON := 1
else
CLAIM_FILE_SKIP := $(FZN_BLAME_FLOCK) $(FZN_BLAME_FIX_CL)
endif
else ifeq ($(FZN_CLAIM_FILE),1)
ifeq ($(FZN_PROBE_FLOCK),yes)
CLAIM_FILE_ON := 1
else
$(error FZN_CLAIM_FILE=1 was asked for and $(FZN_BLAME_FLOCK) \
        Set FZN_CLAIM_FILE=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_CLAIM_FILE),0)
CLAIM_FILE_SKIP := FZN_CLAIM_FILE=0.
else
$(error FZN_CLAIM_FILE must be auto, 1 or 0 -- got "$(FZN_CLAIM_FILE)")
endif

# RUNNING AN EXTERNAL TOOL, sec 441: its own probe, asking for the calls
# log/capture_run.c makes -- fork, execvp, pipe, poll, waitpid, kill on a
# group and a monotonic clock -- since none of the probes above asks about a
# process.
FZN_PROBE_SPAWN := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                    '#include <poll.h>' '#include <signal.h>' '#include <sys/wait.h>' \
                    '#include <time.h>' '#include <unistd.h>' \
                    'int main(void){int p[2];struct pollfd f;struct timespec t;pid_t c;' \
                    'if(pipe(p))return 1;f.fd=p[0];f.events=POLLIN;(void)poll(&f,1,0);' \
                    '(void)clock_gettime(CLOCK_MONOTONIC,&t);c=fork();' \
                    'if(c==0){char*a[]={(char*)"true",0};execvp(a[0],a);_exit(1);}' \
                    '(void)kill(-c,0);return waitpid(c,0,0)<0;}' \
                    | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null && echo yes || echo no)

FZN_BLAME_SPAWN := this toolchain has no usable fork, exec, pipe and poll.

ifeq ($(FZN_CAPTURE_RUN),)
FZN_CAPTURE_RUN := auto
endif

ifeq ($(FZN_CAPTURE_RUN),auto)
ifeq ($(FZN_PROBE_SPAWN),yes)
CAPTURE_RUN_ON := 1
else
CAPTURE_RUN_SKIP := $(FZN_BLAME_SPAWN) Set FZN_CAPTURE_RUN=0 to build without it.
endif
else ifeq ($(FZN_CAPTURE_RUN),1)
ifeq ($(FZN_PROBE_SPAWN),yes)
CAPTURE_RUN_ON := 1
else
$(error FZN_CAPTURE_RUN=1 was asked for and $(FZN_BLAME_SPAWN) \
        Set FZN_CAPTURE_RUN=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_CAPTURE_RUN),0)
CAPTURE_RUN_SKIP := FZN_CAPTURE_RUN=0.
else
$(error FZN_CAPTURE_RUN must be auto, 1 or 0 -- got "$(FZN_CAPTURE_RUN)")
endif

# A PROCESS'S LOG FILES, sec 458: its own probe, asking for the calls
# log/logger.c makes -- open with O_APPEND and O_CLOEXEC, stat and fstat,
# rename, mkdir, the host name, the account and the wall clock.
FZN_PROBE_LOGFILE := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                      '#include <fcntl.h>' '#include <pwd.h>' '#include <stdio.h>' \
                      '#include <sys/stat.h>' '#include <time.h>' '#include <unistd.h>' \
                      'int main(void){char h[64];struct stat s;struct timespec t;' \
                      'int fd=open("x",O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_CLOEXEC,0600);' \
                      '(void)fstat(fd,&s);(void)stat("x",&s);(void)rename("x","y");' \
                      '(void)mkdir("d",0700);(void)gethostname(h,sizeof h);' \
                      '(void)getpwuid(geteuid());(void)getpid();' \
                      'return clock_gettime(CLOCK_REALTIME,&t);}' \
                      | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null 2>/dev/null && echo yes || echo no)

FZN_BLAME_LOGFILE := this toolchain has no usable open, stat, rename, gethostname and getpwuid.

ifeq ($(FZN_LOG_FILE),)
FZN_LOG_FILE := auto
endif

ifeq ($(FZN_LOG_FILE),auto)
ifeq ($(FZN_PROBE_LOGFILE),yes)
LOG_FILE_ON := 1
else
LOG_FILE_SKIP := $(FZN_BLAME_LOGFILE) Set FZN_LOG_FILE=0 to build without it.
endif
else ifeq ($(FZN_LOG_FILE),1)
ifeq ($(FZN_PROBE_LOGFILE),yes)
LOG_FILE_ON := 1
else
$(error FZN_LOG_FILE=1 was asked for and $(FZN_BLAME_LOGFILE) \
        Set FZN_LOG_FILE=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_LOG_FILE),0)
LOG_FILE_SKIP := FZN_LOG_FILE=0.
else
$(error FZN_LOG_FILE must be auto, 1 or 0 -- got "$(FZN_LOG_FILE)")
endif

# PACKING CLOSED LOG SEGMENTS, sec 459: libzstd, the holder's choice over
# running the zstd tool, and the first library this tree links. The probe
# links, since a header with no library is the case it exists to catch.
ZSTD_LIBS ?= -lzstd
FZN_PROBE_ZSTD := $(shell printf '%s\n' '#define _POSIX_C_SOURCE 200809L' \
                   '#include <fcntl.h>' '#include <zstd.h>' \
                   'int main(void){ZSTD_CCtx*c=ZSTD_createCCtx();struct flock l;' \
                   'l.l_type=F_WRLCK;(void)l;' \
                   'size_t r=ZSTD_CCtx_setParameter(c,ZSTD_c_checksumFlag,1);' \
                   'ZSTD_freeCCtx(c);return ZSTD_isError(r);}' \
                   | $(CC) $(FZN_PROBE_CPPFLAGS) $(FZN_PROBE_CFLAGS) -x c - -o /dev/null \
                     $(ZSTD_LIBS) 2>/dev/null && echo yes || echo no)

FZN_BLAME_ZSTD := no libzstd was found to compile and link against (zstd.h and $(ZSTD_LIBS)).

# A PRESET'S BUILD, sec 908: `make PRESET=NAME BUILD_DIR=DIR`, DIR its own, as these
# change what every object holds. Presets of the `full` build need none of it.
ifeq ($(PRESET),embedded-device)
CPPFLAGS += -DFZN_PRESET_BUILD=\"small\"
# THE TABLES A DESKTOP SIZES FOR THOUSANDS, sec 922: 171 MB of bss otherwise.
CPPFLAGS += -DFZN_NOTES_MAX=64u -DFZN_NODE_RECEIVED_MAX=2u -DFZN_NOTES_SHARES_MAX=16u \
            -DFZN_NODE_FILES_SHARES_MAX=16u -DFZN_NODE_FILES_WANTED_MOST=64u -DFZND_GROUP_SHARES_MAX=2u \
            -DFZND_PULL_TARGETS_MAX=2u -DFZND_SIBLING_TARGETS_MAX=2u \
            -DFZN_GROUP_MEMBERS_MAX=64u -DFZN_GROUP_HOSTS_MAX=128u \
            -DFZN_SYNC_MAX_POSITIONS=256u -DFZN_QR_VERSION_MAX=15u
endif
ifneq ($(filter ui-client one-shot-client insecure-client,$(PRESET)),)
CPPFLAGS += -DFZN_PRESET_BUILD=\"client\"
endif

ifeq ($(FZN_LOG_PACK),)
FZN_LOG_PACK := auto
endif

# PACKING PACKS LOG FILES, so it needs them as well as zstd: log/pack.c
# opens, renames and lists the segments the logger writes, the same calls
# the log-file probe asks about. A build without log files therefore has no
# packing -- `auto` says so and `1` refuses -- rather than compiling the
# daemon's packing paths against a logger that is not there.
FZN_BLAME_PACK_LOGFILE := packing packs log files, and this build has none: $(LOG_FILE_SKIP)

ifeq ($(FZN_LOG_PACK),auto)
ifndef LOG_FILE_ON
LOG_PACK_SKIP := $(FZN_BLAME_PACK_LOGFILE)
else ifeq ($(FZN_PROBE_ZSTD),yes)
LOG_PACK_ON := 1
else
LOG_PACK_SKIP := $(FZN_BLAME_ZSTD) Set FZN_LOG_PACK=0 to build without it.
endif
else ifeq ($(FZN_LOG_PACK),1)
ifndef LOG_FILE_ON
$(error FZN_LOG_PACK=1 was asked for and $(FZN_BLAME_PACK_LOGFILE) \
        Set FZN_LOG_PACK=0, or build with log files)
else ifeq ($(FZN_PROBE_ZSTD),yes)
LOG_PACK_ON := 1
else
$(error FZN_LOG_PACK=1 was asked for and $(FZN_BLAME_ZSTD) \
        Set FZN_LOG_PACK=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_LOG_PACK),0)
LOG_PACK_SKIP := FZN_LOG_PACK=0.
else
$(error FZN_LOG_PACK must be auto, 1 or 0 -- got "$(FZN_LOG_PACK)")
endif

# A TUNE'S SOUND DECODED, sec 1457: libavformat, libavcodec, libavutil and
# libswresample, for the tempo, key and loudness a host finds of the music it
# holds (media/decode.c). auto, 1 or 0, as packing is; the probe links, and a
# build without it still links media/decode.o, which then says it has no
# decoder. A consumer linking libfuzznetd.a reads the libraries from
# `make daemon-flags`.
ifeq ($(FZN_MEDIA_DECODE),)
FZN_MEDIA_DECODE := auto
endif
MEDIA_DECODE_PKGS := libavformat libavcodec libavutil libswresample
FZN_PROBE_DECODE := $(shell pkg-config --exists $(MEDIA_DECODE_PKGS) 2>/dev/null \
                     && printf '%s\n' '#include <libavformat/avformat.h>' '#include <libswresample/swresample.h>' \
                        'int main(void){SwrContext*s=swr_alloc();swr_free(&s);return avformat_version()==0;}' \
                     | $(CC) $$(pkg-config --cflags $(MEDIA_DECODE_PKGS)) -x c - -o /dev/null \
                       $$(pkg-config --libs $(MEDIA_DECODE_PKGS)) 2>/dev/null && echo yes || echo no)
FZN_BLAME_DECODE := no FFmpeg was found to compile and link against ($(MEDIA_DECODE_PKGS) by pkg-config).
ifeq ($(FZN_MEDIA_DECODE),auto)
ifeq ($(FZN_PROBE_DECODE),yes)
MEDIA_DECODE_ON := 1
endif
else ifeq ($(FZN_MEDIA_DECODE),1)
ifeq ($(FZN_PROBE_DECODE),yes)
MEDIA_DECODE_ON := 1
else
$(error FZN_MEDIA_DECODE=1 was asked for and $(FZN_BLAME_DECODE) \
        Set FZN_MEDIA_DECODE=0 to build without it)
endif
else ifneq ($(FZN_MEDIA_DECODE),0)
$(error FZN_MEDIA_DECODE must be auto, 1 or 0 -- got "$(FZN_MEDIA_DECODE)")
endif
MEDIA_DECODE_CFLAGS := $(if $(MEDIA_DECODE_ON),-DFZN_MEDIA_DECODE_ON $(shell pkg-config --cflags $(MEDIA_DECODE_PKGS)))
MEDIA_DECODE_LIBS := $(if $(MEDIA_DECODE_ON),$(shell pkg-config --libs $(MEDIA_DECODE_PKGS)))

# A PHOTOGRAPH DRAWN IN A TERMINAL, sec 1786: the system's libjpeg-turbo, the
# holder's choice of 2026-12-12, for term/jpeg_decode.c. auto, 1 or 0, as
# FFmpeg is; the probe links and asks for libjpeg-turbo's RGBA output, which
# plain libjpeg lacks. Without it term/jpeg_decode.o still links, and says it
# has no decoder. A consumer reads the library from `make client-flags`.
ifeq ($(FZN_JPEG),)
FZN_JPEG := auto
endif
FZN_PROBE_JPEG := $(shell pkg-config --exists libjpeg 2>/dev/null \
                   && printf '%s\n' '#include <stdio.h>' '#include <jpeglib.h>' \
                      'int main(void){struct jpeg_decompress_struct c;jpeg_create_decompress(&c);c.out_color_space=JCS_EXT_RGBA;jpeg_destroy_decompress(&c);return 0;}' \
                   | $(CC) $$(pkg-config --cflags libjpeg) -x c - -o /dev/null $$(pkg-config --libs libjpeg) 2>/dev/null \
                   && echo yes || echo no)
ifeq ($(FZN_JPEG),auto)
ifeq ($(FZN_PROBE_JPEG),yes)
JPEG_ON := 1
endif
else ifeq ($(FZN_JPEG),1)
ifeq ($(FZN_PROBE_JPEG),yes)
JPEG_ON := 1
else
$(error FZN_JPEG=1 was asked for and no libjpeg-turbo was found to compile and link against \
        (libjpeg by pkg-config). Set FZN_JPEG=0 to build without it)
endif
else ifneq ($(FZN_JPEG),0)
$(error FZN_JPEG must be auto, 1 or 0 -- got "$(FZN_JPEG)")
endif
JPEG_CFLAGS := $(if $(JPEG_ON),-DFZN_JPEG_ON $(shell pkg-config --cflags libjpeg))
JPEG_LIBS := $(if $(JPEG_ON),$(shell pkg-config --libs libjpeg))

# THE RECORD STORE'S FILE BACKEND REUSES FZN_PROBE_PWRITE rather than adding
# a probe of its own, and that is consistent with the rule the spool states
# rather than an exception to it. A probe belongs to the thing it gates
# because it must ask about the calls that thing MAKES -- spool declined to
# reuse persist's because the two ask different questions. This backend calls
# `open`, `pread`, `pwrite` and `close`, which is exactly what FZN_PROBE_PWRITE
# asks, so reusing it asks the right question. The probe is named for the
# capability rather than for the subsystem, which is what makes that true.
ifeq ($(FZN_RECORD_STORE_FILE),)
FZN_RECORD_STORE_FILE := auto
endif

ifeq ($(FZN_RECORD_STORE_FILE),auto)
ifeq ($(FZN_PROBE_PWRITE),yes)
RECORD_STORE_FILE_ON := 1
else
RECORD_STORE_FILE_SKIP := $(FZN_BLAME_PWRITE)
endif
else ifeq ($(FZN_RECORD_STORE_FILE),1)
ifeq ($(FZN_PROBE_PWRITE),yes)
RECORD_STORE_FILE_ON := 1
else
$(error FZN_RECORD_STORE_FILE=1 was asked for and $(FZN_BLAME_PWRITE) \
        Set FZN_RECORD_STORE_FILE=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_RECORD_STORE_FILE),0)
RECORD_STORE_FILE_SKIP := FZN_RECORD_STORE_FILE=0.
else
$(error FZN_RECORD_STORE_FILE must be auto, 1 or 0 -- got "$(FZN_RECORD_STORE_FILE)")
endif

# The node's journal, sec 501: its streams in the file store, and the sync.
# Defined here, beside the option it reads, because a rule's prerequisites
# are expanded as the rule is read: every rule naming it must come after.
# Wherever node/roots.o links this follows it: the roots judge a cut by the
# journal since sec 506; and node/notes' suite links it since sec 517, its
# notes chained into a journal's stream 0.
FUZZNETD_JOURNAL_OBJS := $(BUILD_DIR)/node/journal.o $(BUILD_DIR)/node/journal_place.o $(BUILD_DIR)/node/journal_lost.o $(BUILD_DIR)/wire/generated/journal_place_record.o $(BUILD_DIR)/wire/generated/journal_lost_record.o $(BUILD_DIR)/node/message_keys.o $(BUILD_DIR)/wire/generated/message_keys_record.o $(BUILD_DIR)/record/store_held.o $(BUILD_DIR)/node/opjournal.o $(BUILD_DIR)/wire/generated/opjournal_row.o \
                         $(BUILD_DIR)/record/exchange.o $(BUILD_DIR)/wire/generated/exchange_wire.o \
                         $(BUILD_DIR)/record/sync.o $(BUILD_DIR)/record/journal.o \
                         $(BUILD_DIR)/record/store.o \
                         $(if $(RECORD_STORE_FILE_ON),$(BUILD_DIR)/record/store_file.o)

# THE CLI VOCABULARY, WHICH HAS NO PROBE AND DOES NOT WANT ONE. Every other
# option here gates a POSIX call and asks the compiler whether it exists;
# `cli/` is plain C11 with no platform surface, so there is nothing to ask and
# an `auto` setting would be a probe that always says yes. It is on or off,
# and it exists as an option at all because a consumer with no command line --
# a library, a plugin, a GUI launched by a desktop file -- should not carry a
# parser for one. project.md sec 137, and the copyright holder's rule that
# what a build omits is a build-time question rather than a repository one.
ifeq ($(FZN_CLI),)
FZN_CLI := 1
endif

ifeq ($(FZN_CLI),1)
CLI_ON := 1
else ifeq ($(FZN_CLI),0)
CLI_SKIP := FZN_CLI=0.
else
$(error FZN_CLI must be 1 or 0 -- got "$(FZN_CLI)")
endif

# THE GUI, AND THE FIRST C++ IN THIS TREE.
#
# project.md sec 137 and sec 140. The copyright holder's rule is that what a
# build omits is a build-time question rather than a repository one -- the
# same answer the kernel gives, and the one this Makefile already gives five
# times for POSIX backends. So the widgets live here and a build without Qt
# simply does not compile them; netcfgd on a router carries nothing.
#
# THE PROBE ASKS pkg-config RATHER THAN THE COMPILER, which is the difference
# between this and every other probe here. The others ask "does this call
# exist", which only a compile can answer; this asks "is there a Qt to build
# against", which is exactly what pkg-config is for, and asking the compiler
# would mean guessing include paths in order to test whether they were right.
#
# Qt 6 IS PREFERRED AND Qt 5 ACCEPTED, in that order, because a machine with
# both should build against the newer -- and because qtty, which is the reason
# these are Widgets rather than QML, targets Qt 6.
FZN_PROBE_QT := $(shell pkg-config --exists Qt6Widgets 2>/dev/null && echo Qt6Widgets \
                  || (pkg-config --exists Qt5Widgets 2>/dev/null && echo Qt5Widgets) \
                  || echo no)

FZN_BLAME_QT := no Qt Widgets development files were found by pkg-config.

# A C++ COMPILER, ASKED ABOUT SEPARATELY FROM Qt. The headers must parse as
# C++ whether or not anybody is building a widget: a consumer may be C++ and
# have no Qt at all, and until 2026-09-06 three of them did not parse at all
# -- caught by the first widget rather than by any gate. sec 140.
FZN_PROBE_CXX := $(shell printf '%s\n' 'int main(){return 0;}' \
                   | $(if $(CXX),$(CXX),c++) -x c++ - -o /dev/null 2>/dev/null \
                   && echo yes || echo no)

ifeq ($(FZN_GUI),)
FZN_GUI := auto
endif

ifeq ($(FZN_GUI),auto)
ifneq ($(FZN_PROBE_QT),no)
GUI_ON := 1
else
GUI_SKIP := $(FZN_BLAME_QT)
endif
else ifeq ($(FZN_GUI),1)
ifneq ($(FZN_PROBE_QT),no)
GUI_ON := 1
else
$(error FZN_GUI=1 was asked for and $(FZN_BLAME_QT) \
        Set FZN_GUI=0 to build without it, or auto to let the probe decide)
endif
else ifeq ($(FZN_GUI),0)
GUI_SKIP := FZN_GUI=0.
else
$(error FZN_GUI must be auto, 1 or 0 -- got "$(FZN_GUI)")
endif

# QTKIT, THE Qt WIDGETS PIECES THE WORKSPACE'S GUIS SHARE, sec 1814: the views
# build against it (the notebook's wrapping rows are its flow layout). Taken
# from outside where a leaf vendors it already -- the leaf vendors every
# dependency once, so fuzzypickles' .pro includes its own qtkit.pri and never
# reads this -- and from fuzznet's own submodule for its tests. An empty one is
# an unfinished clone: the views are not built, and the reason is said.
QTKIT_DIR ?= qtkit
ifdef GUI_ON
ifeq ($(wildcard $(QTKIT_DIR)/include/qtkit/qtkit_flow_layout.h),)
ifeq ($(FZN_GUI),1)
$(error FZN_GUI=1 was asked for and $(QTKIT_DIR)/ is empty. Run 'git submodule update --init qtkit', or set QTKIT_DIR to a copy)
endif
GUI_ON :=
GUI_SKIP := the vendored $(QTKIT_DIR)/ is empty. Run 'git submodule update --init qtkit', or set QTKIT_DIR to a copy.
endif
endif

# THE LISTS ARE WRITTEN WHOLE, NEVER PATCHED. sec 199: deleting one entry
# from a backslash-continued list by string replacement has broken this file
# four times -- a dangling continuation swallows the next line, and make
# reports it against somewhere else entirely.
GUI_SRCS := gui/trust_view.cpp gui/qr_view.cpp gui/notebook_view.cpp \
            gui/retention_view.cpp gui/governance_view.cpp gui/objects_view.cpp \
            gui/settings_view.cpp gui/contacts_view.cpp gui/check_view.cpp gui/location_view.cpp gui/devices_view.cpp gui/pair_view.cpp gui/hosts_view.cpp gui/power_view.cpp gui/conversation_view.cpp \
            gui/forks_view.cpp gui/logins_view.cpp gui/library_view.cpp gui/duplicates_page.cpp gui/work_view.cpp gui/music_view.cpp gui/photo_view.cpp gui/reach_view.cpp gui/load_view.cpp gui/alarms_view.cpp gui/connect_view.cpp gui/visitors_view.cpp gui/rules_view.cpp gui/apart_view.cpp gui/catalog_view.cpp gui/clients_view.cpp gui/estate_tree.cpp gui/agenda_view.cpp gui/tasks_view.cpp gui/delegated_view.cpp gui/people_view.cpp gui/mail_view.cpp gui/calendar_view.cpp gui/conversations_view.cpp \
            gui/traffic_view.cpp gui/search_view.cpp gui/kept_view.cpp \
            gui/sticker_picker_view.cpp gui/sticker_editor_view.cpp gui/text_box_canvas.cpp \
            gui/call_view.cpp gui/call_bar.cpp gui/ring_here.cpp gui/place_notice.cpp gui/screen_view.cpp gui/call_screen.cpp gui/screen_feed.cpp gui/group_view.cpp \
            gui/share_view.cpp \
            gui/sticker_render.cpp gui/camera_feed.cpp gui/compass_rose.cpp gui/heading_feed.cpp \
            gui/call_audio.cpp gui/voice_message.cpp gui/call_opus.cpp gui/call_video.cpp gui/clock_notice.cpp gui/new_group_view.cpp gui/group_code_view.cpp gui/group_join_view.cpp \
            $(if $(LOG_FILE_ON),gui/entries_view.cpp)
# SPECIFICATION HEADERS: real headers, deliberately NOT installed.
#
# The same asymmetry as GUI_HDRS below and for a third reason. These carry a
# subsystem's rules as numbered statements and declare NOTHING -- no type, no
# function, only an include guard round the prose. `make install` shipping them
# would put documentation in an include path and tell a consumer an API exists
# where none does.
#
# They are listed rather than pattern-matched so that adding one is a decision
# somebody makes, and the union below is what keeps `make style` honest about
# their existence instead of silent.
#
# WHEN ONE GRADUATES: the day a module gains a .c, its header stops being
# specification-only and moves into HDRS, where installcheck will then parse it
# as part of the C API. A header that declares anything does not belong here.
#
# Added 2026-09-11 by the fuzzypickles session, whose catalogue and facet specs
# (sec 101) left `make style` red for 22 commits: that session verified with
# `python3 tool/style_gate.py` rather than `make style`, which is a narrower
# instrument that does not run this check at all. Both moved to HDRS on
# 2026-09-18 when their settled cores were implemented -- facet.h (sec 310)
# and catalogue.h (sec 311) -- so SPEC_HDRS is now empty; a future spec-only
# header goes here and graduates the same way.
SPEC_HDRS :=

# A HEADER OF A UNIT BUILT ONLY BY AN OPTIONAL CHECK, not installed because
# what it declares is not in this build: `qr/decode.h`, the recogniser over
# the vendored quirc, in HDRS since sec 1213 where quirc is and named here
# only where it is not, so the header census still finds it.
CHECK_HDRS = $(if $(QR_DECODE_ON),,qr/decode.h)
# AND THE HEADER THAT STANDS IN FOR A VENDORED TREE'S GENERATED ONE, sec 1151:
# thorvg's config.h, which its meson configure step would write and this build
# does not run. It declares nothing, is read only by thorvg's own sources, and
# is never installed.
VENDOR_SHIM_HDRS := gui/thorvg/config.h

GUI_HDRS := gui/trust_view.h gui/qr_view.h gui/notebook_view.h \
            gui/retention_view.h gui/governance_view.h gui/objects_view.h gui/rpc_ask.h gui/ask_aside.h gui/face.h gui/asked.h \
            gui/settings_view.h gui/space_view.h gui/contacts_view.h gui/check_view.h gui/location_view.h gui/devices_view.h gui/pair_view.h gui/hosts_view.h gui/power_view.h gui/conversation_view.h gui/send_on.h gui/staged_bar.h gui/staged_kept.h gui/picture_edit.h gui/forks_view.h gui/logins_view.h gui/library_view.h gui/duplicates_page.h gui/work_view.h gui/metered_notice.h gui/metered_feed.h gui/music_view.h gui/photo_view.h gui/traffic_view.h gui/reach_view.h gui/load_view.h gui/load_feed.h gui/alarms_view.h gui/connect_view.h gui/visitors_view.h gui/rules_view.h gui/apart_view.h gui/catalog_facts.h gui/catalog_rows.h gui/catalog_view.h gui/clients_view.h gui/estate_tree.h gui/agenda_view.h gui/tasks_view.h gui/delegated_view.h gui/people_view.h gui/mail_view.h gui/calendar_view.h gui/conversations_view.h gui/sticker_picker_view.h gui/sticker_editor_view.h gui/text_box_canvas.h gui/call_view.h gui/call_bar.h gui/ring_here.h gui/call_screen.h gui/screen_feed.h gui/screen_view.h gui/group_view.h gui/group_code_view.h gui/group_join_view.h gui/share_view.h gui/sticker_render.h gui/camera_feed.h gui/compass_rose.h gui/heading_feed.h gui/keep_place.h gui/fill_table.h gui/size_words.h gui/count_words.h gui/clock_words.h gui/span_words.h gui/answer_near.h gui/plain_label.h gui/own_way.h gui/words_button.h gui/clock_notice.h gui/new_group_view.h gui/menu_exec.h gui/press_again.h gui/qr_frame.h gui/staged_file.h gui/notice_line.h gui/phone_layout.h gui/compact.h gui/host_names.h gui/fetch_watch.h gui/contrast.h gui/draft_keeper.h gui/find_lines.h gui/found_words.h gui/day_words.h gui/name_list.h gui/line_people.h gui/pin_bar.h gui/quiet_page.h gui/blocked_people.h gui/meet_view.h gui/poll_view.h gui/poll_words.h gui/call_audio.h gui/call_opus.h gui/call_video.h gui/search_view.h gui/combo.h gui/let_press.h gui/tab_as_read.h gui/open_on_tap.h gui/long_work.h gui/picture_load.h gui/line_pieces.h gui/sent_copy.h gui/voice_message.h gui/voice_strip.h gui/hush.h gui/voice_words.h gui/fade_words.h gui/conversation_name.h gui/allow_way.h gui/open_way.h gui/conversation_export.h gui/audio_device.h gui/file_steps.h gui/hidden_file_words.h gui/picture_plain.h gui/ring_words.h gui/map_link.h gui/kept_view.h gui/line_words.h gui/line_styles.h gui/several_lines.h gui/later_when.h gui/later_lines.h gui/type_here.h gui/place_notice.h gui/own_address_row.h gui/media_ready.h gui/call_people.h gui/call_going.h \
            gui/share_reach.h \
            $(if $(LOG_FILE_ON),gui/entries_view.h)
GUI_TSRC := gui/test/trust_view_test.cpp gui/test/qr_view_test.cpp \
            gui/test/notebook_view_test.cpp gui/test/retention_view_test.cpp \
            gui/test/governance_view_test.cpp gui/test/objects_view_test.cpp \
            gui/test/settings_view_test.cpp gui/test/contacts_view_test.cpp gui/test/check_view_test.cpp gui/test/devices_view_test.cpp gui/test/pair_view_test.cpp gui/test/hosts_view_test.cpp gui/test/power_view_test.cpp \
            gui/test/conversation_view_test.cpp gui/test/forks_view_test.cpp gui/test/logins_view_test.cpp \
            gui/test/library_view_test.cpp gui/test/work_view_test.cpp gui/test/music_view_test.cpp gui/test/photo_view_test.cpp gui/test/reach_view_test.cpp gui/test/load_view_test.cpp gui/test/alarms_view_test.cpp gui/test/connect_view_test.cpp gui/test/visitors_view_test.cpp gui/test/rules_view_test.cpp gui/test/apart_view_test.cpp gui/test/catalog_view_test.cpp gui/test/clients_view_test.cpp gui/test/estate_tree_test.cpp gui/test/agenda_view_test.cpp gui/test/tasks_view_test.cpp gui/test/delegated_view_test.cpp gui/test/people_view_test.cpp gui/test/mail_view_test.cpp gui/test/calendar_view_test.cpp gui/test/rpc_ask_test.cpp \
            gui/test/traffic_view_test.cpp gui/test/search_view_test.cpp gui/test/kept_view_test.cpp gui/test/space_view_test.cpp \
            gui/test/conversations_view_test.cpp gui/test/sticker_picker_view_test.cpp \
            gui/test/sticker_editor_view_test.cpp \
            gui/test/call_view_test.cpp gui/test/call_audio_test.cpp gui/test/call_video_test.cpp gui/test/screen_feed_test.cpp gui/test/call_screen_test.cpp gui/test/picture_load_test.cpp gui/test/picture_edit_test.cpp gui/test/face_test.cpp \
            gui/test/share_view_test.cpp \
            gui/test/call_bar_test.cpp gui/test/ring_here_test.cpp gui/test/place_notice_test.cpp gui/test/clock_notice_test.cpp gui/test/new_group_view_test.cpp gui/test/group_code_view_test.cpp \
            gui/test/group_view_test.cpp \
            gui/test/location_view_test.cpp \
            $(if $(LOG_FILE_ON),gui/test/entries_view_test.cpp)
# THE CONFIGURATION FORM NEEDS BOTH OPTIONS, and that is the design rather
# than an accident of the build. sec 164: it does not validate, the CLI parser
# does -- so a GUI build without FZN_CLI has no validator for it to be a front
# door to. Listed here rather than guarded inside the file, so a consumer that
# asks for one and not the other simply does not get the form instead of
# getting one that compiles and cannot check anything.
#
# THE LOG VIEW IS THE SAME SHAPE, settled by the copyright holder 2026-09-07.
# sec 168: it does not compose a log's screen, `cli/log_print` does -- so the
# summary wording has one implementation instead of two matched by hand.
#
# THE ANCHOR VIEW IS HERE FOR A DIFFERENT REASON, and it is the only one.
# sec 201: it takes the printer's CLASSIFICATION and none of its wording,
# because sec 158 breaks a fingerprint into lines at fixed positions and a
# status line is one line by definition. What it declines to duplicate is
# which of the four sources this anchor has, which is the half that drifts.
ifdef CLI_ON
GUI_SRCS  += gui/config_view.cpp gui/log_view.cpp gui/sync_view.cpp \
             gui/journal_view.cpp gui/sweep_view.cpp gui/transfer_view.cpp \
             gui/capability_view.cpp gui/state_view.cpp \
             gui/revocation_view.cpp gui/authz_view.cpp \
             gui/provision_view.cpp gui/link_view.cpp gui/leg_view.cpp gui/peer_view.cpp \
             gui/manifest_view.cpp gui/ledger_view.cpp \
             gui/sched_view.cpp gui/persist_view.cpp
GUI_HDRS  += gui/config_view.h gui/log_view.h gui/sync_view.h \
             gui/journal_view.h gui/sweep_view.h gui/transfer_view.h \
             gui/capability_view.h gui/state_view.h \
             gui/revocation_view.h gui/authz_view.h \
             gui/provision_view.h gui/link_view.h gui/leg_view.h gui/peer_view.h \
             gui/manifest_view.h gui/ledger_view.h \
             gui/sched_view.h gui/persist_view.h
GUI_TSRC  += gui/test/config_view_test.cpp gui/test/log_view_test.cpp \
             gui/test/sync_view_test.cpp gui/test/journal_view_test.cpp \
             gui/test/sweep_view_test.cpp gui/test/transfer_view_test.cpp \
             gui/test/capability_view_test.cpp gui/test/state_view_test.cpp \
             gui/test/revocation_view_test.cpp gui/test/authz_view_test.cpp \
             gui/test/provision_view_test.cpp gui/test/link_view_test.cpp gui/test/leg_view_test.cpp \
             gui/test/peer_view_test.cpp gui/test/manifest_view_test.cpp \
             gui/test/ledger_view_test.cpp \
             gui/test/sched_view_test.cpp \
             gui/test/persist_view_test.cpp
endif

# SOFTKEYS, THE KEYBOARD ON THE SCREEN. No view needs it: whoever makes the
# window adds one widget to it, fuzzypickles from its own copy. Here it is
# vendored for the one test that types into the views with it. Qt 6 only, so a
# Qt 5 build, or an unfinished clone, goes without that test, and says so
# (project.md sec 1976).
SOFTKEYS_DIR ?= softkeys
ifdef GUI_ON
ifeq ($(FZN_PROBE_QT),Qt6Widgets)
ifneq ($(wildcard $(SOFTKEYS_DIR)/softkeys.mk),)
include $(SOFTKEYS_DIR)/softkeys.mk
SOFTKEYS_OBJS := $(SOFTKEYS_SRCS:$(SOFTKEYS_DIR)/src/%.cpp=$(BUILD_DIR)/softkeys-build/%.o) \
                 $(SOFTKEYS_MOC_HDRS:$(SOFTKEYS_INCLUDE)/softkeys/%.h=$(BUILD_DIR)/softkeys-build/moc_%.o)
else
SOFTKEYS_SKIP := the vendored $(SOFTKEYS_DIR)/ is empty, so no test types into the views with the keyboard on the screen. Run 'git submodule update --init $(SOFTKEYS_DIR)'.
endif
endif
endif
GUI_TSRC += $(if $(CLI_ON),$(if $(SOFTKEYS_OBJS),gui/test/keyboard_test.cpp))

# NAMED OUTSIDE THE CONDITIONAL, and for the third time in this file: the
# build that made these and the one running `clean` need not agree about
# whether the GUI was on. GUI_SRCS and GUI_TSRC are already unconditional for
# the style check, so the names are here to be had. project.md sec 219.
GUI_CLEAN := $(GUI_SRCS:%.cpp=$(BUILD_DIR)/%.o) $(GUI_SRCS:%.cpp=$(BUILD_DIR)/%.d) \
             $(GUI_TSRC:%.cpp=$(BUILD_DIR)/%.o) $(GUI_TSRC:%.cpp=$(BUILD_DIR)/%.d) \
             $(GUI_TSRC:%.cpp=$(BUILD_DIR)/%)

ifdef GUI_ON
CXX       ?= c++
QT_CFLAGS := $(shell pkg-config --cflags $(FZN_PROBE_QT))
QT_LIBS   := $(shell pkg-config --libs $(FZN_PROBE_QT))
# qtkit's headers for every widget, and its sources by name: the layout, the
# lists' keys a finder sends into its list (qtkit_list, which needs the sheet,
# the style, the wrapping label and the finger), and a file dialog's filter
# (qtkit_activity) -- sec 1975; and what took the place of our own copies,
# sec 2045: a screen reader's announcement, a line showing its beginning,
# Tab out of a table, a picked file, a plain caption, a list refilled once
# let go, a secret copied, and colours that can be read (qtkit_contrast, which
# the style and the lists need since sec 2176). Its Q_OBJECTs are moc'd here; ours have none
# (below), qtkit's are its own (sec 1814).
QT_CFLAGS += -I$(QTKIT_DIR)/include
# softkeys' headers likewise, for every Qt object while it is vendored: given
# to the one test that includes them as a target-specific flag, the flag
# reached the compile-flags stamp through that object's prerequisites, so a
# bare `make` after a test build compiled every object again, and so did the
# test build after it.
QT_CFLAGS += $(if $(SOFTKEYS_OBJS),-I$(SOFTKEYS_INCLUDE))
QT_MOC    := $(shell pkg-config --variable=libexecdir $(subst Widgets,Core,$(FZN_PROBE_QT)))/moc
QTKIT_SRCS := qtkit_flow_layout qtkit_list qtkit_sheet qtkit_style qtkit_wrapping_label qtkit_wrapping_check qtkit_finger qtkit_upgrade qtkit_activity \
              qtkit_announce qtkit_contrast qtkit_field qtkit_focus qtkit_picked qtkit_plain qtkit_refill qtkit_secret qtkit_value_guard
QTKIT_MOCS := qtkit_flow_layout qtkit_sheet qtkit_wrapping_label qtkit_field
QTKIT_OBJS := $(QTKIT_SRCS:%=$(BUILD_DIR)/qtkit-build/%.o) $(QTKIT_MOCS:%=$(BUILD_DIR)/qtkit-build/moc_%.o)
# SPLIT THE SAME WAY CFLAGS IS, AND FOR THE REASON THE SANITIZER BUILD
# TAUGHT. `SANITIZE=1` replaces CFLAGS and left CXXFLAGS alone, so the C
# objects carried the instrumentation and the C++ link did not carry the
# runtime -- an undefined `__asan_init` at link time, and the tree's only C++
# would have been the one thing the sanitizer never saw. Assigned rather than
# `?=` for the same reason: an inherited CXXFLAGS must not be able to drop the
# instrumentation quietly. A command line still wins, as make intends.
#
# NO `-fPIC`. The C objects are built without it, so forcing it here made the
# linker add text relocations to a PIE and say so. An executable linking Qt
# needs neither.
ifeq ($(SANITIZE),1)
CXXFLAGS_BUILD := $(WIDE_FILES) -Og -g -fsanitize=address,undefined -fno-omit-frame-pointer \
                  -fno-sanitize-recover=all
else
CXXFLAGS_BUILD := -Os -g $(WIDE_FILES)
endif
# QT_NO_KEYWORDS, AND IT STANDS ON sec 140 ALONE NOW. sec 179 added it while a
# public field was still called `slots`, which collides with Qt's macro of that
# name; sec 180 renamed the field, so this is no longer holding anything up.
#
# It stays because sec 140 already forbids what those keywords are for: none of
# these widgets has a Q_OBJECT, declares a slot, or emits anything, and the
# gate below proves it. The flag turns that convention into something the
# compiler keeps, so a widget that later wants a signal gets a clear error
# rather than a silent moc dependency.
#
# THE COLLISION IS FIXED FOR CONSUMERS, WHICH IS THE PART THIS FLAG NEVER DID.
# `gui/transfer_view.cpp` now compiles with the Qt keywords ON, which is the
# check that proves it -- see sec 180.
CXXFLAGS_WARN := -std=c++17 -Wall -Wextra -Wpedantic -DQT_NO_KEYWORDS
CXXFLAGS   = $(CXXFLAGS_BUILD) $(CXXFLAGS_WARN)
GUI_OBJS   := $(GUI_SRCS:%.cpp=$(BUILD_DIR)/%.o)
# NAMED SO THEIR DEPENDENCIES CAN BE READ BACK. sec 210: `TEST_OBJS`
# substitutes `%.c`, so no C++ object has ever reached it -- and `DEPS` is
# derived from `OBJS` and `TEST_OBJS`, so 30 `.d` files under gui/ were
# written on every build and `-include`d by nothing.
GUI_TOBJ   := $(GUI_TSRC:%.cpp=$(BUILD_DIR)/%.o)
TEST_BINS  += $(BUILD_DIR)/gui/test/trust_view_test \
              $(BUILD_DIR)/gui/test/qr_view_test \
              $(BUILD_DIR)/gui/test/notebook_view_test \
              $(BUILD_DIR)/gui/test/retention_view_test \
              $(BUILD_DIR)/gui/test/governance_view_test \
              $(BUILD_DIR)/gui/test/objects_view_test \
              $(BUILD_DIR)/gui/test/settings_view_test \
              $(BUILD_DIR)/gui/test/contacts_view_test \
              $(BUILD_DIR)/gui/test/power_view_test \
              $(BUILD_DIR)/gui/test/check_view_test \
              $(BUILD_DIR)/gui/test/devices_view_test \
              $(BUILD_DIR)/gui/test/pair_view_test \
              $(BUILD_DIR)/gui/test/hosts_view_test \
              $(BUILD_DIR)/gui/test/conversation_view_test \
              $(BUILD_DIR)/gui/test/forks_view_test \
              $(BUILD_DIR)/gui/test/logins_view_test \
              $(BUILD_DIR)/gui/test/library_view_test \
              $(BUILD_DIR)/gui/test/work_view_test \
              $(BUILD_DIR)/gui/test/music_view_test \
              $(BUILD_DIR)/gui/test/photo_view_test \
              $(BUILD_DIR)/gui/test/search_view_test \
              $(BUILD_DIR)/gui/test/kept_view_test \
              $(BUILD_DIR)/gui/test/space_view_test \
              $(BUILD_DIR)/gui/test/rpc_ask_test \
              $(BUILD_DIR)/gui/test/traffic_view_test \
              $(BUILD_DIR)/gui/test/reach_view_test \
              $(BUILD_DIR)/gui/test/alarms_view_test \
              $(BUILD_DIR)/gui/test/connect_view_test \
              $(BUILD_DIR)/gui/test/visitors_view_test \
              $(BUILD_DIR)/gui/test/rules_view_test \
              $(BUILD_DIR)/gui/test/apart_view_test \
              $(BUILD_DIR)/gui/test/clients_view_test \
              $(BUILD_DIR)/gui/test/estate_tree_test \
              $(BUILD_DIR)/gui/test/load_view_test \
              $(BUILD_DIR)/gui/test/agenda_view_test \
              $(BUILD_DIR)/gui/test/tasks_view_test \
              $(BUILD_DIR)/gui/test/delegated_view_test \
              $(BUILD_DIR)/gui/test/people_view_test \
              $(BUILD_DIR)/gui/test/mail_view_test \
              $(BUILD_DIR)/gui/test/calendar_view_test \
              $(BUILD_DIR)/gui/test/conversations_view_test \
              $(BUILD_DIR)/gui/test/sticker_picker_view_test \
              $(BUILD_DIR)/gui/test/sticker_editor_view_test \
              $(BUILD_DIR)/gui/test/call_view_test \
              $(BUILD_DIR)/gui/test/share_view_test \
              $(BUILD_DIR)/gui/test/call_audio_test \
              $(BUILD_DIR)/gui/test/call_video_test \
              $(BUILD_DIR)/gui/test/screen_feed_test \
              $(BUILD_DIR)/gui/test/call_screen_test \
              $(BUILD_DIR)/gui/test/picture_load_test \
              $(BUILD_DIR)/gui/test/picture_edit_test \
              $(BUILD_DIR)/gui/test/face_test \
              $(BUILD_DIR)/gui/test/call_bar_test \
              $(BUILD_DIR)/gui/test/ring_here_test \
              $(BUILD_DIR)/gui/test/place_notice_test \
              $(BUILD_DIR)/gui/test/clock_notice_test \
              $(BUILD_DIR)/gui/test/new_group_view_test \
              $(BUILD_DIR)/gui/test/group_view_test \
              $(BUILD_DIR)/gui/test/group_code_view_test \
              $(BUILD_DIR)/gui/test/location_view_test \
              $(if $(LOG_FILE_ON),$(BUILD_DIR)/gui/test/entries_view_test)
ifdef CLI_ON
TEST_BINS += $(if $(SOFTKEYS_OBJS),$(BUILD_DIR)/gui/test/keyboard_test)
TEST_BINS += $(BUILD_DIR)/gui/test/config_view_test \
             $(BUILD_DIR)/gui/test/log_view_test \
             $(BUILD_DIR)/gui/test/sync_view_test \
             $(BUILD_DIR)/gui/test/journal_view_test \
             $(BUILD_DIR)/gui/test/sweep_view_test \
             $(BUILD_DIR)/gui/test/transfer_view_test \
             $(BUILD_DIR)/gui/test/capability_view_test \
             $(BUILD_DIR)/gui/test/state_view_test \
             $(BUILD_DIR)/gui/test/revocation_view_test \
             $(BUILD_DIR)/gui/test/authz_view_test \
             $(BUILD_DIR)/gui/test/provision_view_test \
             $(BUILD_DIR)/gui/test/link_view_test \
             $(BUILD_DIR)/gui/test/leg_view_test \
             $(BUILD_DIR)/gui/test/peer_view_test \
             $(BUILD_DIR)/gui/test/manifest_view_test \
             $(BUILD_DIR)/gui/test/ledger_view_test \
             $(BUILD_DIR)/gui/test/sched_view_test \
             $(BUILD_DIR)/gui/test/persist_view_test
endif
endif

CLI_SRCS := cli/cli.c cli/qr_print.c cli/log_print.c cli/sync_print.c \
            cli/journal_print.c cli/sweep_print.c \
            cli/transfer_print.c cli/capability_print.c \
            cli/state_print.c cli/revocation_print.c \
            cli/authz_print.c cli/provision_print.c \
            cli/trust_print.c cli/link_print.c cli/peer_print.c \
            cli/manifest_print.c cli/ledger_print.c cli/replay_print.c \
            cli/reasm_print.c cli/sched_print.c cli/claim_print.c \
            cli/prekey_print.c cli/persist_print.c cli/relay_print.c \
            cli/store_print.c
CLI_HDRS := cli/cli.h cli/qr_print.h cli/log_print.h cli/sync_print.h \
            cli/journal_print.h cli/sweep_print.h \
            cli/transfer_print.h cli/capability_print.h \
            cli/state_print.h cli/revocation_print.h \
            cli/authz_print.h cli/provision_print.h \
            cli/trust_print.h cli/link_print.h cli/peer_print.h \
            cli/manifest_print.h cli/ledger_print.h cli/replay_print.h \
            cli/reasm_print.h cli/sched_print.h cli/claim_print.h \
            cli/prekey_print.h cli/persist_print.h cli/relay_print.h \
            cli/store_print.h
CLI_TSRC := cli/test/cli_test.c cli/test/qr_print_test.c \
            cli/test/log_print_test.c cli/test/sync_print_test.c \
            cli/test/journal_print_test.c cli/test/sweep_print_test.c \
            cli/test/transfer_print_test.c cli/test/capability_print_test.c \
            cli/test/state_print_test.c cli/test/revocation_print_test.c \
            cli/test/authz_print_test.c cli/test/provision_print_test.c \
            cli/test/trust_print_test.c cli/test/link_print_test.c \
            cli/test/peer_print_test.c cli/test/manifest_print_test.c \
            cli/test/ledger_print_test.c cli/test/replay_print_test.c \
            cli/test/reasm_print_test.c \
            cli/test/sched_print_test.c \
            cli/test/claim_print_test.c \
            cli/test/prekey_print_test.c \
            cli/test/persist_print_test.c \
            cli/test/relay_print_test.c \
            cli/test/store_print_test.c

ifdef CLI_ON
CPPFLAGS  += -DFZN_CLI_ON
SRCS      += $(CLI_SRCS)
HDRS      += $(CLI_HDRS)
TEST_SRCS += $(CLI_TSRC)
TEST_BINS += $(BUILD_DIR)/cli/test/cli_test \
               $(BUILD_DIR)/cli/test/qr_print_test \
               $(BUILD_DIR)/cli/test/log_print_test \
               $(BUILD_DIR)/cli/test/sync_print_test \
               $(BUILD_DIR)/cli/test/journal_print_test \
               $(BUILD_DIR)/cli/test/sweep_print_test \
               $(BUILD_DIR)/cli/test/transfer_print_test \
               $(BUILD_DIR)/cli/test/capability_print_test \
               $(BUILD_DIR)/cli/test/state_print_test \
               $(BUILD_DIR)/cli/test/revocation_print_test \
               $(BUILD_DIR)/cli/test/authz_print_test \
               $(BUILD_DIR)/cli/test/provision_print_test \
               $(BUILD_DIR)/cli/test/trust_print_test \
               $(BUILD_DIR)/cli/test/link_print_test \
               $(BUILD_DIR)/cli/test/peer_print_test \
               $(BUILD_DIR)/cli/test/manifest_print_test \
               $(BUILD_DIR)/cli/test/ledger_print_test \
               $(BUILD_DIR)/cli/test/replay_print_test \
               $(BUILD_DIR)/cli/test/reasm_print_test \
               $(BUILD_DIR)/cli/test/sched_print_test \
               $(BUILD_DIR)/cli/test/claim_print_test \
               $(BUILD_DIR)/cli/test/prekey_print_test \
               $(BUILD_DIR)/cli/test/persist_print_test \
               $(BUILD_DIR)/cli/test/relay_print_test \
               $(BUILD_DIR)/cli/test/store_print_test
endif

# node/journal's suites keep their streams on disk; the journal itself sits
# on any record store since sec 504.
RECORD_STORE_FILE_SRCS := record/store_file.c node/mend.c node/fork_follow.c node/twin.c
RECORD_STORE_FILE_HDRS := record/store_file.h node/mend.h node/fork_follow.h node/twin.h
RECORD_STORE_FILE_TSRC := record/test/store_file_test.c node/test/node_journal_test.c node/test/journal_place_test.c node/test/journal_stop_test.c node/test/mend_test.c \
                          node/test/fork_follow_test.c node/test/twin_test.c \
                          node/test/opjournal_test.c node/test/apply_test.c node/test/trusted_test.c node/test/spare_test.c node/test/secret_test.c node/test/client_test.c node/test/rule_test.c node/test/contact_check_test.c node/test/power_test.c node/test/way_test.c node/test/call_link_test.c \
                          node/test/reconcile_test.c node/test/buckets_test.c \
                          messages/test/messages_test.c node/test/messages_test.c

ifdef RECORD_STORE_FILE_ON
CPPFLAGS  += -DFZN_RECORD_STORE_FILE_ON
SRCS      += $(RECORD_STORE_FILE_SRCS)
HDRS      += $(RECORD_STORE_FILE_HDRS)
TEST_SRCS += $(RECORD_STORE_FILE_TSRC)
TEST_BINS += $(BUILD_DIR)/record/test/store_file_test
TEST_BINS += $(BUILD_DIR)/node/test/node_journal_test
TEST_BINS += $(BUILD_DIR)/node/test/journal_place_test
TEST_BINS += $(BUILD_DIR)/node/test/journal_stop_test
TEST_BINS += $(BUILD_DIR)/node/test/mend_test
TEST_BINS += $(BUILD_DIR)/node/test/fork_follow_test
TEST_BINS += $(BUILD_DIR)/node/test/twin_test
TEST_BINS += $(BUILD_DIR)/node/test/opjournal_test
TEST_BINS += $(BUILD_DIR)/node/test/apply_test
TEST_BINS += $(BUILD_DIR)/node/test/trusted_test
TEST_BINS += $(BUILD_DIR)/node/test/spare_test
TEST_BINS += $(BUILD_DIR)/node/test/secret_test
TEST_BINS += $(BUILD_DIR)/node/test/client_test
TEST_BINS += $(BUILD_DIR)/node/test/rule_test
TEST_BINS += $(BUILD_DIR)/node/test/contact_check_test
TEST_BINS += $(BUILD_DIR)/node/test/power_test
TEST_BINS += $(BUILD_DIR)/node/test/way_test
TEST_BINS += $(BUILD_DIR)/node/test/call_link_test
TEST_BINS += $(BUILD_DIR)/node/test/reconcile_test
TEST_BINS += $(BUILD_DIR)/node/test/buckets_test
TEST_BINS += $(BUILD_DIR)/messages/test/messages_test
TEST_BINS += $(BUILD_DIR)/node/test/messages_test
# The same store and suite again with the hole punch compiled out, as on a
# system without it: the cut is the zeroing, and only this build sees the
# zeroing alone (sec 563).
TEST_OBJS += $(BUILD_DIR)/record/store_file_nopunch.o \
             $(BUILD_DIR)/record/test/store_file_nopunch_test.o
TEST_BINS += $(BUILD_DIR)/record/test/store_file_nopunch_test
endif

CAPTURE_RUN_SRCS := log/capture_run.c
CAPTURE_RUN_HDRS := log/capture_run.h
CAPTURE_RUN_TSRC := log/test/capture_run_test.c

ifdef CAPTURE_RUN_ON
CPPFLAGS  += -DFZN_CAPTURE_RUN_ON
SRCS      += $(CAPTURE_RUN_SRCS)
HDRS      += $(CAPTURE_RUN_HDRS)
TEST_SRCS += $(CAPTURE_RUN_TSRC)
TEST_BINS += $(BUILD_DIR)/log/test/capture_run_test
endif

LOG_FILE_SRCS := log/logger.c log/gather.c
LOG_FILE_HDRS := log/logger.h log/gather.h
LOG_FILE_TSRC := log/test/logger_test.c log/test/gather_test.c

ifdef LOG_FILE_ON
CPPFLAGS  += -DFZN_LOG_FILE_ON
SRCS      += $(LOG_FILE_SRCS)
HDRS      += $(LOG_FILE_HDRS)
TEST_SRCS += $(LOG_FILE_TSRC)
TEST_BINS += $(BUILD_DIR)/log/test/logger_test
TEST_BINS += $(BUILD_DIR)/log/test/gather_test
endif

LOG_PACK_SRCS := log/pack.c log/copy.c node/log_buckets.c node/pieces.c \
                 node/piece_buckets.c
LOG_PACK_HDRS := log/pack.h log/copy.h node/log_buckets.h node/pieces.h \
                 node/piece_buckets.h
LOG_PACK_TSRC := log/test/pack_test.c node/test/log_buckets_test.c node/test/pieces_test.c \
                 node/test/piece_buckets_test.c

ifdef LOG_PACK_ON
CPPFLAGS  += -DFZN_LOG_PACK_ON
SRCS      += $(LOG_PACK_SRCS)
HDRS      += $(LOG_PACK_HDRS)
TEST_SRCS += $(LOG_PACK_TSRC)
TEST_BINS += $(BUILD_DIR)/log/test/pack_test
TEST_BINS += $(BUILD_DIR)/node/test/log_buckets_test
TEST_BINS += $(BUILD_DIR)/node/test/pieces_test
TEST_BINS += $(BUILD_DIR)/node/test/piece_buckets_test
endif

CLAIM_FILE_SRCS := claim/claim_file.c
CLAIM_FILE_HDRS := claim/claim_file.h
CLAIM_FILE_TSRC := claim/test/claim_file_test.c

ifdef CLAIM_FILE_ON
CPPFLAGS  += -DFZN_CLAIM_FILE_ON
SRCS      += $(CLAIM_FILE_SRCS)
HDRS      += $(CLAIM_FILE_HDRS)
TEST_SRCS += $(CLAIM_FILE_TSRC)
TEST_BINS += $(BUILD_DIR)/claim/test/claim_file_test
endif

# Outside the conditional, for the reason PERSIST_FILE_SRCS is.
# node/shelf keeps a node's note texts in spool files, so it is built only
# with them. sec 424.
# The file catalog keeps its bytes in node/files, so it is built only with
# them too, and its commands with it. sec 2049; its pull between hosts, sec 2056;
# its change journal, sec 2072.
# OVER_SPOOL_SRCS are the backends the manifest names over it, sec 2150.
OVER_SPOOL_SRCS := node/shelf.c node/files.c \
                   file_catalog/version.c file_catalog/scan.c file_catalog/restore.c file_catalog/sync.c \
                   file_catalog/journal.c
STICKER_SHELF_SRCS := node/stickers.c node/stickers_binary.c
SPOOL_FILE_SRCS := spool/spool_file.c $(OVER_SPOOL_SRCS) \
                   cli/catalog_cli.c \
                   $(if $(STICKERS_ON),$(STICKER_SHELF_SRCS))
SPOOL_FILE_HDRS := spool/spool_file.h node/shelf.h node/files.h \
                   file_catalog/file_catalog.h file_catalog/version.h file_catalog/sync.h file_catalog/journal.h \
                   cli/catalog_cli.h cli/tr.h \
                   $(if $(STICKERS_ON),node/stickers.h node/stickers_binary.h)
SPOOL_FILE_TSRC := spool/test/spool_file_test.c node/test/shelf_test.c node/test/files_test.c \
                   file_catalog/test/file_catalog_test.c file_catalog/test/catalog_sync_test.c \
                   file_catalog/test/catalog_journal_test.c file_catalog/test/version_fuzz.c \
                   file_catalog/test/pull_fuzz.c

ifdef SPOOL_FILE_ON
CPPFLAGS  += -DFZN_SPOOL_FILE_ON
SRCS      += $(SPOOL_FILE_SRCS)
HDRS      += $(SPOOL_FILE_HDRS)
TEST_SRCS += $(SPOOL_FILE_TSRC)
TEST_BINS += $(BUILD_DIR)/spool/test/spool_file_test $(BUILD_DIR)/node/test/shelf_test \
             $(BUILD_DIR)/node/test/files_test $(BUILD_DIR)/file_catalog/test/file_catalog_test \
             $(BUILD_DIR)/file_catalog/test/catalog_sync_test $(BUILD_DIR)/file_catalog/test/catalog_journal_test \
             $(BUILD_DIR)/file_catalog/test/version_fuzz $(BUILD_DIR)/file_catalog/test/pull_fuzz
endif

# The Monocypher binding, built against the VENDORED submodule by default.
#
# project.md sec 15c took the step sec 7 named and sec 11 called temporary.
# The variable used to default to empty and be pointed at a live sibling --
# `../fuzzypickles/monocypher` in practice -- which harmonization.md names as
# the antipattern: a live sibling "is whatever its session left it as,
# mid-work included", where a vendored copy "is a version you chose, it
# clones with your tree, and it fails loudly at update time instead of
# quietly at build time". A crypto test that says "the AEAD round-trips" is
# not a claim unless the reader can say which bytes it round-tripped against.
#
# WHAT IS VENDORED IS FOR THIS TREE'S TESTS AND ITS OPTIONAL BINDINGS ONLY.
# The library calls no primitive -- crypto is four vtables, and only
# chain/sign_monocypher.c, session/hash_monocypher.c and
# session/aead_monocypher.c reach past them. So `make install` ships no
# Monocypher, and CORE_SRCS pulls none in: a consumer that already vendors
# it, as fuzzypickles does, cannot end up linking two copies of
# crypto_blake2b. That is code-style.md's landmine under prefixes and
# visibility, and it detonates at a link that changed nothing.
#
# CORE_SRCS, NOT SRCS, AND THE DISTINCTION IS WHAT THE DEFAULT FLIP COST.
# SRCS gains the three binding sources whenever the binding is built, which
# is now every build -- so a consumer handed $(SRCS) is handed three files
# that `#include <monocypher.h>` and does not compile without it. The first
# draft of this comment said SRCS and was measured false the same hour.
# CORE_SRCS is the list that means what this paragraph promises, and
# `installcheck` now compiles a consumer from it with Monocypher nowhere,
# so the promise is a gate rather than a sentence.
#
# The override survives, because sec 15c removes the default and not the
# knob. A consumer or developer with its own checkout points this elsewhere:
#
#   make test MONOCYPHER_DIR=../fuzzypickles/monocypher
#   make test MONOCYPHER_DIR=            # off, and the notice below says so
MONO_VENDORED  := monocypher
MONOCYPHER_DIR ?= $(MONO_VENDORED)

# WHETHER THE BINDING IS BUILT IS DECIDED BY THE SOURCE BEING THERE, not by
# the variable being non-empty, and the three cases are deliberately not one.
# A clone without `--recurse-submodules` leaves monocypher/ an empty
# directory, so a default that only checked for a non-empty variable would
# turn the binding on and fail in the linker talking about a missing
# `monocypher/src/monocypher.c` -- an error about the build for what is
# really an unfinished clone. It skips instead, and names the command.
#
# An OVERRIDE that points at nothing is the other way round and is an error,
# not a skip. Somebody asked for those tests by naming a path; quietly not
# running them is exactly the vacuous pass evidence.md warns about, wearing
# the costume of a build that succeeded.
MONO_SRC := $(wildcard $(MONOCYPHER_DIR)/src/monocypher.c)

# FLOG, THE DIAGNOSTIC LOGGER, VENDORED AND GATED THE WAY MONOCYPHER IS.
# sec 209. The copyright holder's requirement: the first line of
# troubleshooting is always a log.
#
# It is the holder's own repository, pinned at the commit fuzzypickles is on,
# so the two trees log through one library rather than two -- which is the
# whole of the uniformity this was asked for. A consumer names a sublog
# `fuzznet`, hangs it under its own root, and this library's subsystems
# compose into its path automatically: flog prefixes each log's name as a
# message passes up the tree, so `chain/verify` here arrives as
# `theirs/fuzznet/chain/verify` there.
#
# WITH ITS DEFAULT CONFIG IT ALLOCATES NOTHING, which is what makes it usable
# from a library whose whole shape is caller-owned tables. Verified rather
# than read: `nm -u` over flog.o, flog_string.o and flog_msg_id.o built with
# stock config.h names no malloc, calloc, realloc, free, strdup, asprintf or
# vasprintf. It wants snprintf, vsnprintf, gettimeofday, localtime and
# strerror, which is why it is gated rather than required -- the same POSIX
# question `persist/` and `spool/` already answer.
#
# THE OUTPUT BACKENDS ARE NOT BUILT HERE. `flog_output_file.c` and
# `flog_output_stdio.c` are separate translation units and are the consumer's
# to link: a target with no file API links neither and still has the logger,
# which is flog's own structure doing the gating rather than anything this
# file has to arrange.
# Named for the rules that link it. flog is a prerequisite of every test
# binary at once, further down, so it is NOT named here -- see sec 211.
LINK_OBJ = $(BUILD_DIR)/link/link.o

FLOG_VENDORED := flog
FLOG_DIR      ?= $(FLOG_VENDORED)
FLOG_SRC      := $(wildcard $(FLOG_DIR)/flog.c)

ifeq ($(FLOG_DIR),)
FLOG_SKIP := FLOG_DIR is empty, so this library emits no diagnostics.
else ifneq ($(FLOG_SRC),)
FLOG_ON   := 1
else ifeq ($(FLOG_DIR),$(FLOG_VENDORED))
FLOG_SKIP := the vendored $(FLOG_VENDORED)/ is empty. Run 'git submodule update --init'.
else
$(error FLOG_DIR=$(FLOG_DIR) has no flog.c. Leave it unset to use the \
        vendored $(FLOG_VENDORED)/, or set it to empty to build without \
        diagnostics)
endif

# NAMED OUTSIDE THE CONDITIONAL, for the reason MONO_SRCS and MONO_TSRC are
# sixty lines below: this file exists in the tree whether or not this build
# compiles it, `make style` compares the source lists against what is actually
# there, and `clean` has to remove what some other build made. Inside the
# `ifdef FLOG_ON` they are empty in a build that skipped flog -- so a CI job
# that deliberately checks out WITHOUT submodules reported a real source as
# unlisted, which is a false finding and worse in a gate than none. The
# precedent was already written down here and it was not followed; see
# project.md sec 219.
FLOG_TSRC  := link/test/link_log_test.c
FLOG_CLEAN := $(BUILD_DIR)/flog.o $(BUILD_DIR)/flog.d \
              $(BUILD_DIR)/flog_string.o $(BUILD_DIR)/flog_string.d \
              $(BUILD_DIR)/flog_msg_id.o $(BUILD_DIR)/flog_msg_id.d \
              $(FLOG_TSRC:%.c=$(BUILD_DIR)/%.o) \
              $(FLOG_TSRC:%.c=$(BUILD_DIR)/%.d) \
              $(FLOG_TSRC:%.c=$(BUILD_DIR)/%)

# A BUILD WITHOUT FLOG CARRIES NO ENTRY AT ALL, the client's own included, so one
# switch is what a build is profiled against.
ifndef FLOG_ON
CPPFLAGS  += -DFZN_RPC_LOG_OFF
endif
ifdef FLOG_ON
CPPFLAGS  += -DFZN_FLOG_ON -I$(FLOG_DIR)
# VENDORED CODE IS EXEMPT FROM OUR WARNING SET, and per-target rather than by
# policy, which is how quirc and qtty are already handled here.
# THE OBJECTS LAND AT THE TOP OF $(BUILD_DIR), NOT UNDER flog/, which is
# monocypher's arrangement here and is not a matter of taste: BUILD_DIR
# defaults to `.`, so `$(BUILD_DIR)/flog/flog.o` writes INSIDE the submodule
# and leaves it dirty. Measured by doing it once.
FLOG_OBJS := $(BUILD_DIR)/flog.o $(BUILD_DIR)/flog_string.o \
             $(BUILD_DIR)/flog_msg_id.o

# GATED LIKE THE MONOCYPHER SUITES, and for the same reason: without flog the
# library compiles and behaves identically, and there is nothing to assert
# about a logger that is not there. Kept in TEST_SRCS as well, because that is
# the list that reads as "every test source" and a quietly incomplete one is a
# trap for whatever asks it next. The name itself is defined above, outside
# this conditional, where the reason is.
TEST_SRCS += $(FLOG_TSRC)
TEST_BINS += $(BUILD_DIR)/link/test/link_log_test

$(BUILD_DIR)/link/test/link_log_test: $(BUILD_DIR)/link/test/link_log_test.o \
                                      $(LINK_OBJ) $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(FLOG_OBJS): $(BUILD_DIR)/%.o: $(FLOG_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -w -I$(FLOG_DIR) -c $< -o $@
endif

ifeq ($(MONOCYPHER_DIR),)
MONO_SKIP := MONOCYPHER_DIR is empty, which switches them off.
else ifneq ($(MONO_SRC),)
MONO_ON   := 1
else ifeq ($(MONOCYPHER_DIR),$(MONO_VENDORED))
MONO_SKIP := the vendored $(MONO_VENDORED)/ is empty. Run 'git submodule update --init'.
else
$(error MONOCYPHER_DIR=$(MONOCYPHER_DIR) has no src/monocypher.c. \
        Leave it unset to use the vendored $(MONO_VENDORED)/, or set it to \
        empty to build without the bindings)
endif

# EVERY TREE WALK IN THIS FILE PRUNES THE VENDORED SUBMODULE, and it is one
# variable rather than four spellings so that the next walk cannot be added
# without it and the reason cannot drift between copies.
#
# The walks exist to hold OUR hand-maintained lists against the filesystem --
# every .c in a list, every .h in HDRS, every *_fuzz.c in FUZZ_BINS, every
# object gone after `clean`. A vendored tree answers none of those questions:
# its 56 C sources and 46 headers are in no list of ours by design, `make
# install` ships none of them, and `clean` must not remove a file this build
# did not create. Measured unpruned: the C-source walk fails first, naming
# all 56 as "in no list", and the header walk behind it would have named 46
# more. A gate reporting 102 files nobody can act on is a gate that has
# stopped saying anything, which is why the prune is not a nicety.
# EVERY VENDORED TREE, READ FROM .gitmodules RATHER THAN LISTED HERE.
#
# It was `-not -path './$(MONO_VENDORED)/*'` -- one tree, named literally --
# and vendoring quirc and qtty in sec 169 made three source-enumeration gates
# report fourteen of somebody else's C files as unlisted. A list that has to
# be edited every time a submodule is added, with nothing announcing that it
# exists, is the shape this tree keeps removing; .gitmodules already holds
# the answer, so it is read instead. tool/enum_gate.py and tool/status_gate.py
# were the same defect and take the same fix.
VENDOR_DIRS  := $(shell sed -n 's/^[ \t]*path *= *//p' .gitmodules 2>/dev/null)
# AND THE STAGING COPY THE RENDER TARGET MAKES OF ONE OF THEM. `qtty` unpacks
# `git archive HEAD` into `$(BUILD_DIR)/.qtty` and removes it from a trap --
# which does not run when the target is KILLED rather than signalled, and a
# `timeout` around a slow render is exactly how that happens. The comment on
# that target already said .gitignore is "the backstop rather than the fix" and
# does nothing about the gate that reads the working tree; this is the fix.
# Left behind once, it made `make style` walk 26 of somebody else's headers and
# refuse -- a gate reporting files nobody can act on, from a run that was
# interrupted rather than wrong. sec 205.
#
# THE NAME CARRIES THE PID SINCE sec 208, so the prune is a PREFIX match. A
# fixed scratch name is what let two concurrent runs delete each other's tree.
VENDOR_DIRS  += .qtty
VENDOR_PRUNE := $(foreach d,$(VENDOR_DIRS),-not -path './$(d)/*') \
                -not -path './.qtty-*/*'

# Named OUTSIDE the conditional, because these files exist in the tree whether
# or not this build compiles them, and `make style` compares the source lists
# against what is actually there. Inside the `ifdef MONO_ON` they would be
# empty in a build that skipped the binding, and the check would report two
# real sources as unlisted -- a false finding, which is worse in a gate than
# no finding at all.
# What the bindings take from a Monocypher checkout, relative to its root:
# `make manifest` states them and installcheck's binding arm builds from them.
MONO_NEEDS_SRC := src/monocypher.c src/optional/monocypher-ed25519.c
MONO_NEEDS_INC := src src/optional
MONO_SRCS  := chain/sign_monocypher.c session/hash_monocypher.c \
              session/aead_monocypher.c session/agree_monocypher.c \
              node/password_monocypher.c
MONO_HDRS  := chain/sign_monocypher.h session/hash_monocypher.h \
              session/aead_monocypher.h session/agree_monocypher.h \
              node/password_monocypher.h
# AND THE HEADERS SHIP OUTSIDE THE CONDITIONAL TOO, which the sources
# deliberately do not. `HDRS += $(MONO_HDRS)` lived inside `ifdef MONO_ON`
# until `make installcheck MONOCYPHER_DIR=` was first run and could not
# compile at all: tool/consumer_check.c includes the four binding headers
# unconditionally and argues why, so the two arms that use installed headers
# looked for files `install` had not shipped.
#
# THE ASYMMETRY IS THE POINT. A source is compiled or it is not, and
# MONO_SRCS stays conditional because without the submodule there is nothing
# to compile it against. A header is a declaration: these four declare
# vtables over this library's own types, include no <monocypher.h>, and
# compile standalone -- which is exactly what the consumer check exists to
# prove, in the arrangement that has no Monocypher at all.
#
# What decides it is that the gate is a property of the CHECKOUT rather than
# of the platform. MONO_ON is off when nobody ran `git submodule update`;
# persist/ and spool/ are off when the target has no POSIX. An installed
# header set that varies with the first is describing somebody's working
# copy rather than the library, and this project installs headers and
# nothing else -- a consumer compiles the sources itself, so whether OUR
# tree had the submodule is not a fact about what THEY can build.
HDRS       += $(MONO_HDRS)
MONO_TSRC  := chain/test/sign_monocypher_test.c \
              chain/test/division_test.c \
              chain/test/trusted_set_test.c \
              session/test/hash_monocypher_test.c \
              session/test/aead_monocypher_test.c \
              session/test/agree_monocypher_test.c \
              sim/test/real_crypto_test.c \
              sim/test/provision_test.c \
              sim/test/disclosure_test.c \
              wire/test/golden_frame_test.c \
              session/test/session_kat_test.c \
              ratchet/test/ratchet_kat_test.c \
              blob/test/blob_kat_test.c \
              chain/test/hop_kat_test.c \
              node/test/remote_test.c \
              node/test/provision_test.c \
              node/test/pair_test.c \
              node/test/admin_test.c \
              node/test/auth_test.c \
              node/test/visit_test.c \
              device/test/device_test.c

ifdef MONO_ON
MONO_OBJS  := $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/monocypher.o
MONO_TOBJ  := $(MONO_TSRC:%.c=$(BUILD_DIR)/%.o)
# Kept in TEST_SRCS as well as TEST_OBJS. Nothing was broken by its absence
# -- the objects, deps and binaries were all reached through MONO_TOBJ --
# but TEST_SRCS is the list that reads as "every test source", and one that
# is quietly incomplete is a trap for whatever asks it next. Found by asking
# it exactly that question.
TEST_SRCS  += $(MONO_TSRC)
# SRCS too, and for the same reason TEST_SRCS was fixed: it is the list that
# reads as "every library source", and `make coverage` iterates it. Without
# this the two bindings were built, linked and run by their own tests while
# the guard written to refuse an unexercised source could not see them --
# which is `GEN_SRCS` against `SRCS` a third time.
#
# It must come after OBJS is computed, which it does: OBJS took its value from
# SRCS above, and MONO_OBJS is added to it separately below, so the objects are
# named once rather than twice.
SRCS       += $(MONO_SRCS)
# What `tool/consumer_check.c` needs to exercise the bindings: the define that
# switches its optional block on, the include path, and Monocypher itself,
# since installcheck compiles sources rather than linking objects.
# Absolute, because installcheck's second arm compiles from inside
# $(BUILD_DIR)/installcheck -- which is why the SRCS beside it are put through
# $(CURDIR) as well. A relative path here builds in one arrangement and not the
# other, which is the difference the whole target exists to find.
MONO_ABS      := $(abspath $(MONOCYPHER_DIR))
MONO_CONSUMER := -DFZN_CONSUMER_MONOCYPHER -I$(MONO_ABS)/src -I$(MONO_ABS)/src/optional \
                 $(MONO_ABS)/src/monocypher.c $(MONO_ABS)/src/optional/monocypher-ed25519.c
MONO_BIN   := $(BUILD_DIR)/chain/test/sign_monocypher_test
# The division of sec 1819 as a skeleton, sec 1854: nothing running uses it.
MONO_DIVN  := $(BUILD_DIR)/chain/test/division_test
# Who a person or an estate is, sec 1863: nothing running uses it yet.
MONO_TRUST := $(BUILD_DIR)/chain/test/trusted_set_test
MONO_HASH  := $(BUILD_DIR)/session/test/hash_monocypher_test
MONO_AEAD  := $(BUILD_DIR)/session/test/aead_monocypher_test
MONO_AGREE := $(BUILD_DIR)/session/test/agree_monocypher_test
MONO_GOLD  := $(BUILD_DIR)/wire/test/golden_frame_test
MONO_KAT   := $(BUILD_DIR)/session/test/session_kat_test
MONO_RKAT  := $(BUILD_DIR)/ratchet/test/ratchet_kat_test
MONO_BKAT  := $(BUILD_DIR)/blob/test/blob_kat_test
MONO_HKAT  := $(BUILD_DIR)/chain/test/hop_kat_test
MONO_REAL  := $(BUILD_DIR)/sim/test/real_crypto_test
MONO_PROV  := $(BUILD_DIR)/sim/test/provision_test
MONO_DISC  := $(BUILD_DIR)/sim/test/disclosure_test
# The node's remote hop under real primitives. Both link the binding and sat
# in the unconditional list from 8f116fe and f37f8ca on, so `core` in CI --
# the one arrangement that builds without the submodule -- failed on
# `chain/sign_monocypher.o` for every push after. project.md sec 373.
MONO_NREM  := $(BUILD_DIR)/node/test/remote_test
MONO_NPROV := $(BUILD_DIR)/node/test/provision_test
# Who may log in, sec 1737: the logins, the capability graph's admission
# and the verdicts, under a real Argon2id and BLAKE2b.
MONO_NAUTH := $(BUILD_DIR)/node/test/auth_test
MONO_NVIS  := $(BUILD_DIR)/node/test/visit_test
MONO_NPAIR := $(BUILD_DIR)/node/test/pair_test
MONO_NADM  := $(BUILD_DIR)/node/test/admin_test
# fuzznetd serves the remote hop, and serving it needs the hash, AEAD and
# signature ops (sec 368), so the daemon is built only with the binding.
# And it takes fuzznet's options through cli/, the one parser the config
# dialog also types at (sec 140), so it is built only when cli/ is. sec 376.
# AND ONLY WITH SPOOL FILES (sec 822): the daemon's meter, schema, clocks
# and files are built there, and a daemon without them had not compiled for
# a long while, so `make FZN_SPOOL_FILE=0` failed outright where it was
# offered as a switch. Now that arrangement builds the library and no
# daemon, and says nothing it cannot do.
FUZZNETD   := $(if $(and $(CLI_ON),$(SPOOL_FILE_ON)),$(BUILD_DIR)/fuzznetd)
# AND THE NODE IT RUNS IS A CALL, fzn_daemon_main (sec 670), so a consumer
# running its own daemon takes it beside the rest: under the same
# conditions as fuzznetd, the binding this block is, cli/ and spool files.
DAEMON_SRCS := $(if $(and $(CLI_ON),$(SPOOL_FILE_ON)),node/daemon.c)
SRCS       += $(DAEMON_SRCS)
HDRS       += $(if $(and $(CLI_ON),$(SPOOL_FILE_ON)),node/daemon.h)
OBJS       += $(MONO_OBJS)
TEST_OBJS  += $(MONO_TOBJ)
TEST_BINS  += $(MONO_BIN) $(MONO_DIVN) $(MONO_TRUST) $(MONO_HASH) $(MONO_AEAD) $(MONO_AGREE) $(MONO_GOLD) \
              $(MONO_KAT) $(MONO_RKAT) $(MONO_BKAT) $(MONO_HKAT) \
              $(MONO_NREM) $(MONO_NPROV) $(MONO_NPAIR) $(MONO_NADM) $(MONO_NAUTH) $(MONO_NVIS) \
              $(BUILD_DIR)/device/test/device_test
CPPFLAGS   += -I$(MONOCYPHER_DIR)/src -I$(MONOCYPHER_DIR)/src/optional
# AN OLD STICKER PACK BUILT AGAIN AS THE CURRENT ONE, sec 1278: a program of
# its own, `make sticker-convert`, so that it goes -- this, its rules below
# and its two files -- without touching the library, once nobody holds a
# pack from before version 5. It hashes a pack id with the binding, so it
# is built only where the binding is.
STICKER_CONVERT := $(BUILD_DIR)/tool/sticker_convert
TEST_SRCS  += tool/sticker_convert_test.c
TEST_BINS  += $(BUILD_DIR)/tool/sticker_convert_test

# Vendored, so it is compiled with its own terms rather than ours.
# code-style.md exempts vendored sources from our rules, and -Wconversion
# against somebody else's crypto is noise nobody will read, which is how a
# warning that matters gets missed.
#
# WHICH Monocypher is printed, for the reason `make schema` prints which situ:
# these tests are the only ones here whose result depends on a tree outside
# this repository, and "the AEAD round-trips" is not a claim while "it
# round-trips against Monocypher 4.0.3 at ab2b16d" is. Crypto especially --
# a patched copy at the same path is exactly the thing worth naming.
#
# Reported rather than refused, unlike situ's. Nothing is vendored FROM here,
# so a dirty tree cannot get a false provenance stamped on it; the worst case
# is a result somebody cannot reproduce, which the line below fixes.
$(BUILD_DIR)/monocypher.o: $(MONOCYPHER_DIR)/src/monocypher.c
	@mkdir -p $(dir $@)
	@if git -C "$(MONOCYPHER_DIR)" rev-parse --git-dir >/dev/null 2>&1; then \
		echo "monocypher: `git -C $(MONOCYPHER_DIR) describe --tags --always --dirty 2>/dev/null`"; \
	else \
		echo "monocypher: $(MONOCYPHER_DIR) is not a git checkout, so its version is unknown"; \
	fi
	$(CC) $(GEN_CFLAGS) -c $< -o $@

# Ed25519 as RFC 8032 has it, from Monocypher's optional file: SHA-512 and the
# signature over it. Built under the same vendored terms as monocypher.o, and
# linked wherever the signer binding is, since it is the only caller. sec 390.
$(BUILD_DIR)/monocypher-ed25519.o: $(MONOCYPHER_DIR)/src/optional/monocypher-ed25519.c
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -I$(MONOCYPHER_DIR)/src -c $< -o $@

# Each names its own objects rather than linking $(MONO_OBJS) wholesale.
# Linking both bindings into both binaries would work and would hide which
# one each test actually exercises, which is the thing these tests are for.
$(MONO_TRUST): $(BUILD_DIR)/chain/test/trusted_set_test.o $(BUILD_DIR)/chain/trusted_set.o \
              $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/situ.o \
              $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/chain/sign_monocypher.o \
              $(BUILD_DIR)/monocypher-ed25519.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(MONO_DIVN): $(BUILD_DIR)/chain/test/division_test.o $(BUILD_DIR)/session/hash_monocypher.o \
             $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o $(BUILD_DIR)/monocypher.o \
             $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
             $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
             $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
             $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
             $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(MONO_BIN): $(BUILD_DIR)/chain/test/sign_monocypher_test.o \
             $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o $(BUILD_DIR)/monocypher.o \
             $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
             $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
             $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
             $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The AEAD test reaches the frame path, so it links wire/seal.o and situ's
# generated objects as well -- it is the only Monocypher test that does,
# because it is the only one testing something that reads the wire.
$(BUILD_DIR)/session/test/aead_monocypher_test.o: session/test/aead_monocypher_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

# session/commitment.o for the same reason seal_test links it: wire/seal.o
# derives the commitment now instead of being handed one.
#
# AND session/hash_monocypher.o, WHICH IS THE ONE PLACE THIS FILE'S "each
# names its own objects" RULE ABOVE IS DELIBERATELY NOT FOLLOWED. That rule
# exists so a binary cannot pass on a binding it does not exercise; here the
# AEAD test genuinely exercises both, because the derivation `fzn_seal_open`
# performs is part of the frame path it is testing. A stub hash would leave
# the real AEAD running behind a fake derivation, which is the arrangement
# wire/test/seal_test.c already covers.
$(MONO_AEAD): $(BUILD_DIR)/session/test/aead_monocypher_test.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/session/commitment.o \
              $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The agreement binding names its own objects, per the rule the AEAD test
# above is the one exception to: agree.o, its binding, and Monocypher. It
# reads no wire and derives nothing, so there is nothing else it could be
# passing on.
$(MONO_AGREE): $(BUILD_DIR)/session/test/agree_monocypher_test.o \
               $(BUILD_DIR)/session/agree_monocypher.o \
               $(BUILD_DIR)/session/agree.o $(BUILD_DIR)/monocypher.o \
               $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The golden frame vector, which reads the wire and so needs the generated
# layout on its include path exactly as the AEAD test does.
$(BUILD_DIR)/wire/test/golden_frame_test.o: wire/test/golden_frame_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

# The same object list as $(MONO_AEAD), for the same reasons, and
# session/hash_monocypher.o is here under the same deliberate exception to the
# "each names its own objects" rule stated above it: the frame this file
# freezes carries a commitment that the real BLAKE2b derived, so a stub hash
# would produce different bytes and there would be nothing to compare.
# session/random.o comes in because this one calls `fzn_seal_build`, which
# draws its nonce through `fzn_nonce_next` -- the seam that makes a fixed
# frame reproducible without letting a caller name a nonce.
$(MONO_GOLD): $(BUILD_DIR)/wire/test/golden_frame_test.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/session/commitment.o \
              $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The session root vector. It recomputes the derivation from the DOCUMENTED
# specification using Monocypher directly, so it needs the real X25519 and the
# real BLAKE2b -- and it needs session/, agree/ and commitment/ to have the
# answer to compare against. `monocypher.o` is linked once and serves both
# sides of that comparison, which is exactly what the file's header comment
# says is NOT a second implementation: the primitives are shared and only the
# construction over them is written twice.
$(MONO_KAT): $(BUILD_DIR)/session/test/session_kat_test.o \
             $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
             $(BUILD_DIR)/session/agree_monocypher.o \
             $(BUILD_DIR)/session/hash_monocypher.o \
             $(BUILD_DIR)/session/commitment.o \
             $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The two other key schedules, pinned for the reasons project.md sec 45 gives.
# Each links only its own module plus the real BLAKE2b: a green result has to
# say WHICH schedule was exercised, which is the same rule the four binding
# tests follow and the reason real_crypto_test is the only one linking
# everything at once.
$(MONO_RKAT): $(BUILD_DIR)/ratchet/test/ratchet_kat_test.o \
              $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(MONO_BKAT): $(BUILD_DIR)/blob/test/blob_kat_test.o \
              $(BUILD_DIR)/blob/blob.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The hop layout vector. Ed25519 signing is deterministic, so a hop minted
# from a fixed seed is reproducible with no seam for randomness. The object
# list is $(MONO_BIN)'s: `fzn_chain_verify` consults both the revocation
# store and the manifest, and each was discovered by the linker asking
# rather than by guessing at the dependency.
$(MONO_HKAT): $(BUILD_DIR)/chain/test/hop_kat_test.o \
              $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
              $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE ONLY BINARY THAT LINKS ALL FOUR BINDINGS AT ONCE, which is the whole
# reason it exists -- every other Monocypher test names one binding on purpose,
# so that a green result says which primitive was exercised. This one is the
# opposite claim and needs the opposite link line: a host has all four.
$(MONO_REAL): $(BUILD_DIR)/sim/test/real_crypto_test.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/wire/seal.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# PROVISIONING FROM NOTHING, then traffic across the subsystems. Links more
# than its sibling because the point is the joins: blob and spool for the
# content-key hand-off, record/journal/state/log for what travels as records,
# link and sched for the send-path decision, relay for the hop budget.
$(MONO_PROV): $(BUILD_DIR)/sim/test/provision_test.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/chain/authz.o \
              $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
              $(BUILD_DIR)/frame/freshness.o \
              $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/record/journal.o \
              $(BUILD_DIR)/record/sync.o $(BUILD_DIR)/state/state.o \
              $(BUILD_DIR)/log/log.o $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
              $(BUILD_DIR)/blob/blob.o $(BUILD_DIR)/spool/spool.o \
              $(BUILD_DIR)/spool/plan.o $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
              $(BUILD_DIR)/spool/scrub.o \
              $(BUILD_DIR)/spool/transfer.o \
              $(LINK_OBJ) $(BUILD_DIR)/sched/sched.o \
              $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/wire/relay.o \
              $(BUILD_DIR)/version/version.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The disclosure demonstration links far less than the provisioning one,
# and deliberately: it is a claim about four calls, so linking the whole
# library would let something else account for the result. chain.o comes in
# only because record/ reaches it for FZN_PUBKEY_LEN's neighbours, and it
# drags revocation and manifest with it as everywhere else.
$(MONO_DISC): $(BUILD_DIR)/sim/test/disclosure_test.o \
                       $(BUILD_DIR)/disclose/disclose.o \
              $(BUILD_DIR)/blob/blob.o $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
              $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
              $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/version/version.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A person logged in at a machine not of their estate, sec 1835.
$(MONO_NVIS): $(BUILD_DIR)/node/test/visit_test.o $(BUILD_DIR)/node/visit.o \
              $(BUILD_DIR)/wire/generated/visit_wire.o $(BUILD_DIR)/wire/generated/situ.o \
              $(BUILD_DIR)/node/auth.o $(BUILD_DIR)/node/auth_wire.o $(BUILD_DIR)/wire/generated/login_wire.o \
              $(BUILD_DIR)/chain/service.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o \
              $(BUILD_DIR)/session/box.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/session/random_linux.o \
              $(MONO_OBJS) $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(MONO_NAUTH): $(BUILD_DIR)/node/test/auth_test.o $(BUILD_DIR)/node/auth.o \
               $(BUILD_DIR)/node/auth_wire.o $(BUILD_DIR)/node/challenge_mschap.o \
               $(BUILD_DIR)/wire/generated/login_wire.o \
               $(BUILD_DIR)/node/password_monocypher.o $(BUILD_DIR)/chain/service.o \
               $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
               $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/wire/generated/situ.o \
               $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/session/commitment.o \
               $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(MONO_HASH): $(BUILD_DIR)/session/test/hash_monocypher_test.o \
              $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/commitment.o \
              $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
endif

# Every -MMD file is read back, TEST OBJECTS INCLUDED. build-and-commit.md
# names that omission specifically: a test object whose .d is never included
# does not rebuild when a header it includes changes, so a struct that gains
# a field ends up with one layout in the library and another in the binary
# linked against it -- which surfaces as a pile of nonsense assertion
# failures rather than as a build error.
# THE GUI HALVES ARE NAMED SEPARATELY BECAUSE `%.c` CANNOT REACH THEM.
# sec 210, and it is build-and-commit.md's first dependency rule: a test
# object whose `.d` is never read back does not rebuild when a header it
# includes changes, so a struct that gains a field ends up with one layout in
# the library and another in the binary linked against it.
#
# That is not a hypothetical here. `fzn_link_table_t` gained a `log` pointer
# in sec 209 and `gui/test/link_view_test.cpp` kept the old layout, so
# `fzn_link_table_init` wrote eight bytes past the end of the caller's struct
# -- caught by AddressSanitizer as a stack-buffer-overflow in a suite that had
# nothing to do with the change. Both gui variables expand to nothing when the
# GUI is off, so this costs a build without it nothing.
# EVERY OBJECT A RULE HERE COMPILES, its `.d` read back: the picture
# decoders, the QR decoder's test and the README's screenshot were in no
# list, so a header they include changed and they were linked as they were
# -- the screenshot program, built 2026-11-26, crashed against the views of
# 2026-12-12 until removed by hand (sec 1800).
DEPS = $(OBJS:.o=.d) $(TEST_OBJS:.o=.d) $(GUI_OBJS:.o=.d) $(GUI_TOBJ:.o=.d) $(QTKIT_OBJS:.o=.d) $(SOFTKEYS_OBJS:.o=.d) \
       $(THORVG_OBJS:.o=.d) $(QR_DECODE_OBJS:.o=.d) \
       $(PROG_OBJS:.o=.d) $(BUILD_DIR)/tool/rpc_probe.d $(BUILD_DIR)/tool/sticker_convert.d $(BUILD_DIR)/tool/year_probe.d \
       $(PNG_OBJS:.o=.d) $(JPEG_OBJS:.o=.d) $(BUILD_DIR)/qr/test/decode_test.d \
       $(BUILD_DIR)/gui/test/screenshot.d $(QTTY_VIEW_OBJS:.o=.d)

.PHONY: scale scale-gate herecheck cites model reasm-agree sticker-convert embedded livecheck-embedded livecheck-san livecheck-damage livecheck-all livecheck-mixed check runtests all test fuzz guided guided-each guided-said guided-one installcheck coverage sancheck arrangements schema qtty qrcheck livecheck livecheck-repeat livecheck-hull catalog-root-check fuzznetd-faults livecheck-faults lean livecheck-lean livecheck-versions livecheck-upgrade livecheck-out-upgrade livecheck-fzp style codegencheck ctcheck analyze sabotage reach hooks clean install install-programs

# The default build does NOT build tests -- build-and-commit.md, and the
# discipline it buys is paid for by the dependency rules above being right.
all: $(OBJS) $(FUZZNETD)

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

# GEN_EXTRA exists so `make coverage` can instrument these without their
# warning flags becoming ours. Without it the coverage target reported all
# three as exercised by nothing, which was false -- generated_test drives
# them -- and a false positive from a guard is worth no more than the false
# negative it replaced.
GEN_EXTRA ?=

$(BUILD_DIR)/wire/generated/%.o: wire/generated/%.c
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated -MMD -MP -c $< -o $@

# revocation.o IS NOT OPTIONAL HERE, and it became so on 2026-08-27.
# `fzn_chain_verify` asks the module that owns the store rather than keeping a
# second copy of the same predicate -- which is what let the two disagree about
# a corrupt store, and cost a heap overflow on the authorization path. One
# predicate means one definition, and chain.o now carries an undefined
# reference to it. The symbol is `fzn_revocation_covers_chain` since
# 2026-08-28, when the query started asking about a whole chain rather than
# about one issuer; the argument is unchanged and is why the walk did not move
# into chain.c with it.
$(BUILD_DIR)/chain/test/chain_test: $(BUILD_DIR)/chain/test/chain_test.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# record.o is here because a record is now a VIEW over its own encoding: the
# harness builds every record through fzn_record_sign and reads it back with
# fzn_record_open, so the module is linked rather than merely included.
$(BUILD_DIR)/record/test/record_guided: $(BUILD_DIR)/record/test/record_guided.o \
                                        $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                        $(BUILD_DIR)/record/journal.o \
                                        $(BUILD_DIR)/state/state.o \
                                        $(BUILD_DIR)/log/log.o \
                                        $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/log/test/fix_stream_test: $(BUILD_DIR)/log/test/fix_stream_test.o \
                                       $(BUILD_DIR)/log/log.o \
                                       $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/record/journal.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/link/test/link_test: $(BUILD_DIR)/link/test/link_test.o \
                                  $(LINK_OBJ) \
                                  $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The starvation link.h describes, pinned as the design. sec 259.
$(BUILD_DIR)/link/test/link_fuzz: $(BUILD_DIR)/link/test/link_fuzz.o \
                                  $(LINK_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/sched/test/sched_test: $(BUILD_DIR)/sched/test/sched_test.o \
                                    $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/sched/test/sched_fuzz: $(BUILD_DIR)/sched/test/sched_fuzz.o \
                                    $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/wire/test/relay_test: $(BUILD_DIR)/wire/test/relay_test.o \
                                   $(BUILD_DIR)/wire/relay.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# `log/` LINKS THE JOURNAL NOW, and every binary that uses `fzn_log_get` must.
# The GONE answer is read out of `fzn_journal_next` rather than out of what the
# log still holds -- see log.h -- so a link line that lists log.o without
# journal.o does not fail to answer, it fails to link, which is the direction
# this build wants a missed dependency to fail in.
$(BUILD_DIR)/log/test/log_test: $(BUILD_DIR)/log/test/log_test.o \
                                $(BUILD_DIR)/log/log.o \
                                $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                $(BUILD_DIR)/record/journal.o \
                                $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A tool's output made into entries: no I/O, so nothing else. sec 441.
$(BUILD_DIR)/log/test/capture_test: $(BUILD_DIR)/log/test/capture_test.o \
                                    $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One entry, its name and the classic line; the text escaped as a tool's
# line is. sec 456.
$(BUILD_DIR)/log/test/entry_test: $(BUILD_DIR)/log/test/entry_test.o \
                                  $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The flight recorder: eviction, the crash dump and its reading back. sec 457.
$(BUILD_DIR)/log/test/ring_test: $(BUILD_DIR)/log/test/ring_test.o \
                                 $(BUILD_DIR)/log/ring.o \
                                 $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                 $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Packing closed segments with libzstd, in a scratch directory. sec 459.
$(BUILD_DIR)/log/test/pack_test: $(BUILD_DIR)/log/test/pack_test.o \
                                 $(BUILD_DIR)/log/pack.o $(BUILD_DIR)/log/thin.o \
                                 $(BUILD_DIR)/log/retain.o \
                                 $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                 $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(ZSTD_LIBS)

# Causes on the wire: the envelope round a request. sec 462.
$(BUILD_DIR)/log/test/cause_test: $(BUILD_DIR)/log/test/cause_test.o \
                                  $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                                  $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host's log asked a page at a time, packed segments included when built.
# sec 463.
$(BUILD_DIR)/log/test/gather_test: $(BUILD_DIR)/log/test/gather_test.o \
                                   $(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o \
                                   $(BUILD_DIR)/log/ring.o \
                                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/log/capture.o \
                                   $(if $(LOG_PACK_ON),$(BUILD_DIR)/log/pack.o $(BUILD_DIR)/log/thin.o \
                                     $(BUILD_DIR)/log/retain.o)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(if $(LOG_PACK_ON),$(ZSTD_LIBS))

# The shortened view of a run of entries. sec 467.
$(BUILD_DIR)/log/test/view_test: $(BUILD_DIR)/log/test/view_test.o \
                                 $(BUILD_DIR)/log/view.o \
                                 $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                 $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The prune and keep rules: pure. sec 460.
$(BUILD_DIR)/log/test/retain_test: $(BUILD_DIR)/log/test/retain_test.o \
                                   $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/thin.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The retention rules a node keeps, over the store in memory. sec 475.
$(BUILD_DIR)/log/test/rules_test: $(BUILD_DIR)/log/test/rules_test.o \
                                  $(BUILD_DIR)/log/rules.o \
                                  $(BUILD_DIR)/log/retain.o \
                                  $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                  $(BUILD_DIR)/trust/trust.o \
                                  $(BUILD_DIR)/session/agree.o \
                                  $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/ratchet/ratchet.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A process's logger in a scratch directory of its own. sec 458.
$(BUILD_DIR)/log/test/logger_test: $(BUILD_DIR)/log/test/logger_test.o \
                                   $(BUILD_DIR)/log/logger.o \
                                   $(BUILD_DIR)/log/retain.o \
                                   $(BUILD_DIR)/log/ring.o \
                                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Running a tool against /bin/sh, every run under a deadline. sec 441.
$(BUILD_DIR)/log/test/capture_run_test: $(BUILD_DIR)/log/test/capture_run_test.o \
                                        $(BUILD_DIR)/log/capture_run.o \
                                        $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/trust/test/trust_test: $(BUILD_DIR)/trust/test/trust_test.o \
                                    $(BUILD_DIR)/trust/trust.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Every sequence of anchoring operations, not a sample of them. sec 250.
$(BUILD_DIR)/trust/test/trust_walk_test: $(BUILD_DIR)/trust/test/trust_walk_test.o \
                                    $(BUILD_DIR)/trust/trust.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# notes/ parses and builds a note body and its blob reference, and calls
# nothing: blob/ and tree/ give it constants only. sec 422.
$(BUILD_DIR)/notes/test/note_test: $(BUILD_DIR)/notes/test/note_test.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A stage and its confirm as a host's stream brings them, fuzzed, sec 881.
$(BUILD_DIR)/node/test/stage_fuzz: $(BUILD_DIR)/node/test/stage_fuzz.o \
                                   $(BUILD_DIR)/node/stage.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A note as another host wrote it, fuzzed: its meta and payload, sec 818.
$(BUILD_DIR)/notes/test/note_fuzz: $(BUILD_DIR)/notes/test/note_fuzz.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# node/files keeps files of any size in spool files, their trees in
# blob/levels. sec 490.
$(BUILD_DIR)/node/test/files_test: $(BUILD_DIR)/node/test/files_test.o \
                                   $(BUILD_DIR)/node/files.o \
                                   $(if $(STICKERS_ON),$(BUILD_DIR)/node/stickers.o $(BUILD_DIR)/search/search.o $(BUILD_DIR)/node/stickers_binary.o \
                                     $(BUILD_DIR)/wire/generated/stickers_local.o $(BUILD_DIR)/wire/status_message.o \
                                     $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o) \
                                   $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                   $(BUILD_DIR)/local/escape.o \
                                   $(BUILD_DIR)/blob/levels.o \
                                   $(BUILD_DIR)/spool/spool_file.o \
                                   $(BUILD_DIR)/spool/spool.o \
                                   $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                                   $(BUILD_DIR)/spool/plan.o \
                                   $(BUILD_DIR)/spool/transfer.o \
                                   $(BUILD_DIR)/contact/contact.o \
                                   $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                   $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                   $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                   $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                   $(BUILD_DIR)/session/box.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                   $(BUILD_DIR)/trust/trust.o \
                                   $(BUILD_DIR)/session/agree.o \
                                   $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                   $(BUILD_DIR)/ratchet/ratchet.o \
                                   $(BUILD_DIR)/local/vocabulary.o \
                                   $(BUILD_DIR)/local/peer.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# node/shelf holds note texts in spool files and carries them between
# shelves in spool/message's four messages. sec 424.
$(BUILD_DIR)/node/test/shelf_test: $(BUILD_DIR)/node/test/shelf_test.o \
                                   $(BUILD_DIR)/node/shelf.o \
                                   $(BUILD_DIR)/notes/text.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/spool/spool_file.o \
                                   $(BUILD_DIR)/spool/spool.o \
                                   $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                                   $(BUILD_DIR)/spool/plan.o \
                                   $(BUILD_DIR)/local/vocabulary.o \
                                   $(BUILD_DIR)/local/peer.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# notes/store keeps note claims in persist/ and notes/view reads them as a
# tree. sec 425.
$(BUILD_DIR)/notes/test/notes_store_test: $(BUILD_DIR)/notes/test/notes_store_test.o \
                                          $(BUILD_DIR)/notes/store.o $(BUILD_DIR)/node/scratch.o \
                                          $(BUILD_DIR)/notes/view.o \
                                          $(BUILD_DIR)/notes/author.o \
                                          $(BUILD_DIR)/notes/purge.o \
                                          $(BUILD_DIR)/notes/import.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(JSON_WALK_OBJS) \
                                          $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                          $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                          $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                          $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                          $(BUILD_DIR)/trust/trust.o \
                                          $(BUILD_DIR)/session/agree.o \
                                          $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                          $(BUILD_DIR)/ratchet/ratchet.o \
                                          $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# contact/: the contact list. sec 435.
$(BUILD_DIR)/contact/test/contact_test: $(BUILD_DIR)/contact/test/contact_test.o \
                                        $(BUILD_DIR)/contact/contact.o \
                                        $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                        $(BUILD_DIR)/trust/trust.o \
                                        $(BUILD_DIR)/session/agree.o \
                                        $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                        $(BUILD_DIR)/ratchet/ratchet.o \
                                        $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# notes/sync: two nodes' notes converging. sec 432.
$(BUILD_DIR)/notes/test/notes_sync_test: $(BUILD_DIR)/notes/test/notes_sync_test.o \
                                         $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                                         $(BUILD_DIR)/notes/share.o \
                                         $(BUILD_DIR)/notes/received.o \
                                         $(BUILD_DIR)/chain/service.o \
                                         $(BUILD_DIR)/notes/store.o $(BUILD_DIR)/node/scratch.o \
                                         $(BUILD_DIR)/notes/view.o \
                                         $(BUILD_DIR)/notes/author.o \
                                         $(BUILD_DIR)/notes/purge.o \
                                         $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                         $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                         $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                         $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                         $(BUILD_DIR)/trust/trust.o \
                                         $(BUILD_DIR)/session/agree.o \
                                         $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                         $(BUILD_DIR)/ratchet/ratchet.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A notes pull through a peer that lies, fuzzed, sec 819.
$(BUILD_DIR)/notes/test/notes_sync_fuzz: $(BUILD_DIR)/notes/test/notes_sync_fuzz.o \
                                   $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                                   $(BUILD_DIR)/notes/share.o \
                                   $(BUILD_DIR)/notes/received.o \
                                   $(BUILD_DIR)/chain/service.o \
                                   $(BUILD_DIR)/notes/store.o $(BUILD_DIR)/node/scratch.o \
                                   $(BUILD_DIR)/notes/view.o \
                                   $(BUILD_DIR)/notes/author.o \
                                   $(BUILD_DIR)/notes/purge.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                   $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                   $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                   $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                   $(BUILD_DIR)/trust/trust.o \
                                   $(BUILD_DIR)/session/agree.o \
                                   $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/ratchet/ratchet.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# node/notes: the note verbs a node answers on its local socket. sec 431.
# WHICH MAIL IS READ, sec 1693: the notes keep it as a list of the records.
NOTES_READ_OBJS := $(BUILD_DIR)/node/records.o $(BUILD_DIR)/node/buckets.o \
                   $(BUILD_DIR)/wire/generated/buckets_row.o $(BUILD_DIR)/node/rate.o \
                   $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                   $(BUILD_DIR)/log/capture.o $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o

$(BUILD_DIR)/node/test/notes_test: $(BUILD_DIR)/node/test/notes_test.o \
                                   $(BUILD_DIR)/node/notes.o $(BUILD_DIR)/local/escape.o \
                                   $(NOTES_READ_OBJS) \
                                   $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                                   $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
                                   $(BUILD_DIR)/wire/generated/notes_local.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(FUZZNETD_JOURNAL_OBJS) \
                                   $(BUILD_DIR)/notes/store.o \
                                   $(BUILD_DIR)/notes/view.o \
                                   $(BUILD_DIR)/notes/author.o \
                                   $(BUILD_DIR)/notes/purge.o \
                                   $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                                   $(BUILD_DIR)/notes/share.o \
                                   $(BUILD_DIR)/notes/received.o \
                                   $(BUILD_DIR)/notes/import.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/alarm.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o $(BUILD_DIR)/wire/generated/tzif.o $(JSON_WALK_OBJS) \
                                   $(BUILD_DIR)/contact/contact.o \
                                   $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                   $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                   $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                   $(BUILD_DIR)/session/box.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/chain/service.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                   $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                   $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                   $(BUILD_DIR)/local/vocabulary.o \
                                   $(BUILD_DIR)/local/peer.o \
                                   $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                   $(BUILD_DIR)/trust/trust.o \
                                   $(BUILD_DIR)/session/agree.o \
                                   $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                   $(BUILD_DIR)/ratchet/ratchet.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# notes/text seals a long note's text into a spool and opens it back. sec 423.
$(BUILD_DIR)/notes/test/text_test: $(BUILD_DIR)/notes/test/text_test.o \
                                   $(BUILD_DIR)/notes/text.o \
                                   $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/spool/spool.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# state/scope names scopes and derives a subject through the caller's hash
# seam, and calls nothing else. sec 420.
$(BUILD_DIR)/state/test/scope_test: $(BUILD_DIR)/state/test/scope_test.o \
                                    $(BUILD_DIR)/state/scope.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A setting as another host of the estate signs it, both shapes, sec 808's
# fuzzing bar for journey 1.
# THE LOCAL PERMIT READ THROUGH SITU'S CODE AGAINST THE PARSER IT REPLACED,
# sec 1415: node/permit.c and node/test/permit_ref.h, the hand parser kept
# header-only as the oracle, every verdict compared.
$(BUILD_DIR)/node/test/permit_agree_fuzz: $(BUILD_DIR)/node/test/permit_agree_fuzz.o \
                                          $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o \
                                          $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE SETTINGS PARSERS ON SITU'S CODE AGAINST THE ONES THEY REPLACED, sec
# 1408: state/schema.c and state/test/schema_ref.h, the hand parsers kept
# header-only as the oracle, every verdict compared.
$(BUILD_DIR)/state/test/schema_agree_fuzz: $(BUILD_DIR)/state/test/schema_agree_fuzz.o \
                                           $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o \
                                           $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/state/test/setting_fuzz: $(BUILD_DIR)/state/test/setting_fuzz.o \
                                      $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/state/scope.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A setting as a signed object, sec 540, under a stub hash and signature.
$(BUILD_DIR)/state/test/setting_test: $(BUILD_DIR)/state/test/setting_test.o \
                                      $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/state/scope.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/state/test/state_test: $(BUILD_DIR)/state/test/state_test.o \
                                    $(BUILD_DIR)/state/state.o \
                                    $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/sync_test: $(BUILD_DIR)/record/test/sync_test.o \
                                    $(BUILD_DIR)/record/sync.o \
                                    $(BUILD_DIR)/record/journal.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The journal between two hosts, sec 501: both ends in one process, the
# client asking the server through a function call, over real records and an
# in-memory store.
$(BUILD_DIR)/record/test/exchange_test: $(BUILD_DIR)/record/test/exchange_test.o \
                                        $(BUILD_DIR)/record/exchange.o $(BUILD_DIR)/wire/generated/exchange_wire.o \
                                        $(BUILD_DIR)/record/sync.o \
                                        $(BUILD_DIR)/record/journal.o \
                                        $(BUILD_DIR)/record/store.o \
                                        $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                        $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links constant_time only: the ledger compares a peer and a subject in
# constant time and calls nothing else in this library.
$(BUILD_DIR)/record/test/ledger_test: $(BUILD_DIR)/record/test/ledger_test.o \
                                    $(BUILD_DIR)/record/ledger.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/record_test: $(BUILD_DIR)/record/test/record_test.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/tree/test/tree_test: $(BUILD_DIR)/tree/test/tree_test.o \
                                  $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The byte-level fuzz harness for the same module record_test.c covers with
# named cases. It links record.o alone: nothing above `record/` is on trial
# here, which is what separates it from record_guided.c next door.
# The layout table in record.h, as literals. Its offsets are already
# pinned by _Static_assert in record.c; what this adds is the byte ORDER,
# which nothing else checks -- a little-endian encoder agrees perfectly
# with a little-endian decoder.
$(BUILD_DIR)/record/test/record_kat_test: \
                                      $(BUILD_DIR)/record/test/record_kat_test.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/ledger_fuzz: $(BUILD_DIR)/record/test/ledger_fuzz.o \
                                     $(BUILD_DIR)/record/ledger.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/store_fuzz: $(BUILD_DIR)/record/test/store_fuzz.o \
                                    $(BUILD_DIR)/record/store.o \
                                    $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/record_fuzz: $(BUILD_DIR)/record/test/record_fuzz.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The newest decoder of stranger bytes. Links tree.o and record.o and
# nothing else: a node is parsed out of a record body, so record/ is the
# only thing beneath it, and nothing above tree/ is on trial here.
# The layout table in tree.h, as literals. Links the same two objects as
# the fuzz harness for the same reason: a node body is parsed out of a
# record, so record/ is the only thing beneath it.
$(BUILD_DIR)/tree/test/tree_kat_test: $(BUILD_DIR)/tree/test/tree_kat_test.o \
                                      $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/tree/test/tree_fuzz: $(BUILD_DIR)/tree/test/tree_fuzz.o \
                                  $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/journal_test: $(BUILD_DIR)/record/test/journal_test.o \
                                       $(BUILD_DIR)/record/journal.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The whole library at once. Its own rule rather than a pattern, because it
# links nearly everything and the list is the point: a module absent here is a
# module the integration test cannot exercise.
$(BUILD_DIR)/sim/test/network_test: $(BUILD_DIR)/sim/test/network_test.o \
                                    $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                                    $(BUILD_DIR)/local/peer.o \
                                    $(BUILD_DIR)/local/vocabulary.o \
                                    $(BUILD_DIR)/record/ledger.o \
                                    $(BUILD_DIR)/chain/chain_store.o \
                                    $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                                    $(BUILD_DIR)/spool/transfer.o \
                                    $(BUILD_DIR)/spool/scrub.o \
                                    $(BUILD_DIR)/spool/spool.o \
                                    $(BUILD_DIR)/spool/plan.o \
                                    $(BUILD_DIR)/blob/blob.o \
                                    $(BUILD_DIR)/trust/trust.o \
                                    $(BUILD_DIR)/state/state.o \
                                    $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                    $(BUILD_DIR)/record/journal.o \
                                    $(BUILD_DIR)/record/sync.o \
                                    $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                    $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                    $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                    $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                    $(BUILD_DIR)/chain/authz.o \
                                    $(BUILD_DIR)/chunk/reassembly.o \
                                    $(BUILD_DIR)/chunk/split.o \
                                    $(BUILD_DIR)/frame/freshness.o \
                                    $(BUILD_DIR)/session/commitment.o \
                                    $(BUILD_DIR)/session/random.o \
                                    $(BUILD_DIR)/session/agree.o \
                                    $(BUILD_DIR)/session/session.o \
                                    $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                    $(BUILD_DIR)/ratchet/ratchet.o \
                                    $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                    $(BUILD_DIR)/version/version.o \
                                    $(BUILD_DIR)/wire/seal.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/frame/test/freshness_guided: \
                     $(BUILD_DIR)/frame/test/freshness_guided.o \
                     $(BUILD_DIR)/frame/freshness.o \
                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/chain_guided: $(BUILD_DIR)/chain/test/chain_guided.o \
                                      $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                      $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chunk/test/reassembly_guided: \
                     $(BUILD_DIR)/chunk/test/reassembly_guided.o \
                     $(BUILD_DIR)/chunk/reassembly.o \
                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/version/test/version_test: $(BUILD_DIR)/version/test/version_test.o \
                                        $(BUILD_DIR)/version/version.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/constant_time/test/secret_flow_test: \
                     $(BUILD_DIR)/constant_time/test/secret_flow_test.o \
                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/frame/test/freshness_test: $(BUILD_DIR)/frame/test/freshness_test.o \
                                         $(BUILD_DIR)/frame/freshness.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chunk/test/reassembly_test: $(BUILD_DIR)/chunk/test/reassembly_test.o \
                                          $(BUILD_DIR)/chunk/reassembly.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links BOTH halves on purpose: this binary is what holds the splitter and
# the reassembler to the same contract.
# The erasure codec alone, sec 594.
$(BUILD_DIR)/chunk/test/erasure_test: $(BUILD_DIR)/chunk/test/erasure_test.o \
                                       $(BUILD_DIR)/chunk/erasure.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chunk/test/split_test: $(BUILD_DIR)/chunk/test/split_test.o \
                                     $(BUILD_DIR)/chunk/split.o \
                                     $(BUILD_DIR)/chunk/reassembly.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/revocation_test: $(BUILD_DIR)/chain/test/revocation_test.o \
                                          $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                          $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                          $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                          $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# chain/root_log links nothing but constant_time: the signer and the hash
# arrive through vtables and the test brings its own. sec 404.
$(BUILD_DIR)/chain/test/root_log_test: $(BUILD_DIR)/chain/test/root_log_test.o \
                                       $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# chain/succession is judged by the revocation store's confirmation rule, so
# it links the store and the chain verifier the store's admin admission
# calls. sec 498.
$(BUILD_DIR)/chain/test/succession_test: $(BUILD_DIR)/chain/test/succession_test.o \
                                         $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
                                         $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                         $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                         $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                         $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# revocation.o is here for the same reason chain.o is in revocation_test's
# rule: the suite drives the manifest through the calls a consumer makes, and
# one of them is `fzn_revocation_admit` settling a deficit. chain.o comes with
# it because `fzn_revocation_covers` is what the completeness test asks, and
# that is the whole of sec 13d's reason for naming the pair.
$(BUILD_DIR)/chain/test/manifest_test: $(BUILD_DIR)/chain/test/manifest_test.o \
                                        $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                        $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                        $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# session/session.c is the transcript layout and the establish path, so it
# links agree.o for the secret's discipline and commitment.o for the KDF it
# hands the transcript to. It reaches chain/ only in the test, for the tether
# that checks the two agree about an identity's length.
$(BUILD_DIR)/session/test/session_test: $(BUILD_DIR)/session/test/session_test.o \
                                         $(BUILD_DIR)/session/session.o \
                                         $(BUILD_DIR)/session/agree.o \
                                         $(BUILD_DIR)/session/commitment.o \
                                         $(BUILD_DIR)/ratchet/ratchet.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A sealed box to a prekey, sec 618: real X25519, BLAKE2b and the AEAD.
$(BUILD_DIR)/session/test/box_test: $(BUILD_DIR)/session/test/box_test.o \
                                     $(BUILD_DIR)/session/box.o $(BUILD_DIR)/session/agree.o \
                                     $(BUILD_DIR)/session/agree_monocypher.o \
                                     $(BUILD_DIR)/session/hash_monocypher.o \
                                     $(BUILD_DIR)/session/aead_monocypher.o \
                                     $(BUILD_DIR)/session/random.o \
                                     $(BUILD_DIR)/session/random_linux.o \
                                     $(BUILD_DIR)/monocypher.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# session/agree.c links only constant_time: the rotation discipline is
# bookkeeping over a wiped buffer, and the arithmetic arrives through a vtable.
$(BUILD_DIR)/session/test/agree_test: $(BUILD_DIR)/session/test/agree_test.o \
                                       $(BUILD_DIR)/session/agree.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# sync_fuzz links journal.o because the harness builds its journal through
# fzn_journal_anchor and fzn_journal_admit rather than poking entries: a
# fixture assembled by hand can hold a state the module would never produce,
# and then the planner is being asked about a world that cannot happen.
$(BUILD_DIR)/record/test/sync_fuzz: $(BUILD_DIR)/record/test/sync_fuzz.o \
                                     $(BUILD_DIR)/record/sync.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The journal exchange through a lying peer, sec 689's estate journey:
# exchange_test's own modules, linked as the daemon links them.
$(BUILD_DIR)/record/test/exchange_fuzz: $(BUILD_DIR)/record/test/exchange_fuzz.o \
                                         $(BUILD_DIR)/record/exchange.o $(BUILD_DIR)/wire/generated/exchange_wire.o \
                                         $(BUILD_DIR)/record/sync.o \
                                         $(BUILD_DIR)/record/journal.o \
                                         $(BUILD_DIR)/record/store.o \
                                         $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/disclose/test/disclose_fuzz: $(BUILD_DIR)/disclose/test/disclose_fuzz.o \
                                           $(BUILD_DIR)/disclose/disclose.o \
                                           $(BUILD_DIR)/blob/blob.o \
                                           $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# disclose/ links blob because the convention is a leaf preimage and the tree
# over those leaves is blob's -- sec 72 measured that the tree and the proofs
# carry over to small fields and that blob's SEALING does not, which is why
# this module exists at all rather than being a note in blob.h.
# facet/ links nothing but its own object -- the settled core is pure in-memory
# structure over borrowed views, with no crypto and no other module (sec 310).
$(BUILD_DIR)/facet/test/facet_test: $(BUILD_DIR)/facet/test/facet_test.o \
                                     $(BUILD_DIR)/facet/facet.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The codec links facet.o as well, because encoding an expression validates it
# first (F27) -- the refusals are the spec's, not the format's (sec 342).
$(BUILD_DIR)/facet/test/codec_test: $(BUILD_DIR)/facet/test/codec_test.o \
                                     $(BUILD_DIR)/facet/codec.o \
                                     $(BUILD_DIR)/facet/facet.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# catalog/ links only its own object, for the same reason as facet/: the
# settled merge core is pure in-memory resolution over borrowed views (sec 311).
$(BUILD_DIR)/catalog/test/catalog_test: $(BUILD_DIR)/catalog/test/catalog_test.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The one test that links BOTH catalogue and facet: it validates that a
# dimension link is an attribute and a facet PREFIX over its value is
# hierarchical membership, so no membership record is needed (sec 315).
$(BUILD_DIR)/catalog/test/dimension_test: $(BUILD_DIR)/catalog/test/dimension_test.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                             $(BUILD_DIR)/facet/facet.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# attribute_fuzz links only catalogue.o: the codec is record-free (it takes the
# issuer/entity as raw pointers), so no record.o is pulled in (sec 314).
$(BUILD_DIR)/catalog/test/attribute_fuzz: $(BUILD_DIR)/catalog/test/attribute_fuzz.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# retention links only retention.o: it is per-host local state with no wire
# form, so it reaches neither the codec nor a record (sec 320).
$(BUILD_DIR)/catalog/test/retention_test: $(BUILD_DIR)/catalog/test/retention_test.o \
                                             $(BUILD_DIR)/catalog/retention.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The sweep planner reads the assertion set and the retention table, so it
# links both -- and nothing else: it plans removals and removes nothing, so it
# reaches no filestore, no record and no blob (sec 321).
$(BUILD_DIR)/catalog/test/sweep_plan_test: $(BUILD_DIR)/catalog/test/sweep_plan_test.o \
                                             $(BUILD_DIR)/catalog/sweep.o \
                                             $(BUILD_DIR)/catalog/retention.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# copy decides which bytes and never moves one, so it links no transport: the
# transfer is spool/'s, and a test that needed one would be testing that
# instead (sec 322).
$(BUILD_DIR)/catalog/test/copy_plan_test: $(BUILD_DIR)/catalog/test/copy_plan_test.o \
                                             $(BUILD_DIR)/catalog/copy.o \
                                             $(BUILD_DIR)/catalog/retention.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# filing computes where files should be and moves none, so it links no
# filesystem: the move is the consumer's, which is what keeps a catalogue
# usable on a host whose storage is not a filesystem (sec 323).
$(BUILD_DIR)/catalog/test/filing_test: $(BUILD_DIR)/catalog/test/filing_test.o \
                                             $(BUILD_DIR)/catalog/filing.o \
                                             $(BUILD_DIR)/catalog/retention.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# purge derives its consensus set from the records and carries agreement; it
# removes no bytes, so it links no filestore and no transport (sec 335).
$(BUILD_DIR)/catalog/test/purge_test: $(BUILD_DIR)/catalog/test/purge_test.o \
                                             $(BUILD_DIR)/catalog/purge.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# shard plans key-range boundaries and nothing else: it builds no shard, signs
# no index and encodes neither, so it links only itself (sec 337).
$(BUILD_DIR)/catalog/test/shard_test: $(BUILD_DIR)/catalog/test/shard_test.o \
                                             $(BUILD_DIR)/catalog/shard.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# materialise turns a pattern and an entity's attributes into a relative path.
# It writes no file and reaches no filesystem, so it links only itself (sec 338).
$(BUILD_DIR)/catalog/test/materialise_test: $(BUILD_DIR)/catalog/test/materialise_test.o \
                                             $(BUILD_DIR)/catalog/materialise.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# sources and C15's promotion. It links materialise.o because the relative-path
# rule IS C22's component rule, asked per component rather than restated
# (sec 340).
$(BUILD_DIR)/catalog/test/source_test: $(BUILD_DIR)/catalog/test/source_test.o \
                                             $(BUILD_DIR)/catalog/source.o \
                                             $(BUILD_DIR)/catalog/materialise.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The signed shard index and the blob it names. It links nothing but itself:
# the index blob is bytes, and this module neither builds nor fetches one
# (sec 341).
$(BUILD_DIR)/catalog/test/index_test: $(BUILD_DIR)/catalog/test/index_test.o \
                                             $(BUILD_DIR)/catalog/index.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# plan_fuzz drives all three planners at once, because the invariants worth
# checking are the ones that span them -- nothing wanted is also announced
# (sec 324).
$(BUILD_DIR)/catalog/test/plan_fuzz: $(BUILD_DIR)/catalog/test/plan_fuzz.o \
                                             $(BUILD_DIR)/catalog/sweep.o \
                                             $(BUILD_DIR)/catalog/copy.o \
                                             $(BUILD_DIR)/catalog/filing.o \
                                             $(BUILD_DIR)/catalog/retention.o \
                                             $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/disclose/test/disclose_test: $(BUILD_DIR)/disclose/test/disclose_test.o \
                                           $(BUILD_DIR)/disclose/disclose.o \
                                           $(BUILD_DIR)/blob/blob.o \
                                           $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# provision/ links chain and prekey because the harness MINTS its fixtures
# rather than carrying literals -- revocation_fuzz was once found with every
# record pointing at one shared literal, so the field a case set had nothing
# to do with the bytes the module read.
$(BUILD_DIR)/provision/test/provision_fuzz: \
                                       $(BUILD_DIR)/provision/test/provision_fuzz.o \
                                       $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                       $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                       $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                       $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                       $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/trust/trust.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/prekey/test/prekey_fuzz: $(BUILD_DIR)/prekey/test/prekey_fuzz.o \
                                       $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/trust/trust.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# spool/ is CORE despite being about storage: the bitmap is the caller's and
# the backend is a vtable, so it allocates nothing and writes nothing itself.
# Only a backend needs a subsystem, which is the same split persist/ has.
$(BUILD_DIR)/spool/test/spool_test: $(BUILD_DIR)/spool/test/spool_test.o \
                                     $(BUILD_DIR)/spool/spool.o \
                                     $(BUILD_DIR)/blob/blob.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The backend's own test, built only when the backend is. It drives a REAL
# blob through a real file rather than testing the three ops in isolation,
# because the property it exists for -- a reopened file still holding what it
# held -- is only expressible with a store on top asking for leaves back.
$(BUILD_DIR)/spool/test/plan_test: $(BUILD_DIR)/spool/test/plan_test.o \
                                   $(BUILD_DIR)/spool/plan.o \
                                   $(BUILD_DIR)/spool/spool.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/message_test: $(BUILD_DIR)/spool/test/message_test.o \
                                      $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/spool/plan.o \
                                      $(BUILD_DIR)/spool/spool.o \
                                      $(BUILD_DIR)/blob/blob.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/transfer_test: $(BUILD_DIR)/spool/test/transfer_test.o \
                                       $(BUILD_DIR)/spool/transfer.o \
                                       $(BUILD_DIR)/spool/plan.o \
                                       $(BUILD_DIR)/spool/spool.o \
                                       $(BUILD_DIR)/blob/blob.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/scrub_test: $(BUILD_DIR)/spool/test/scrub_test.o \
                                    $(BUILD_DIR)/spool/scrub.o \
                                    $(BUILD_DIR)/spool/plan.o \
                                    $(BUILD_DIR)/spool/spool.o \
                                    $(BUILD_DIR)/blob/blob.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/transfer_fuzz: $(BUILD_DIR)/spool/test/transfer_fuzz.o \
                                       $(BUILD_DIR)/spool/transfer.o \
                                       $(BUILD_DIR)/spool/spool.o \
                                       $(BUILD_DIR)/spool/plan.o \
                                       $(BUILD_DIR)/blob/blob.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/scrub_fuzz: $(BUILD_DIR)/spool/test/scrub_fuzz.o \
                                    $(BUILD_DIR)/spool/scrub.o \
                                    $(BUILD_DIR)/spool/plan.o \
                                    $(BUILD_DIR)/spool/spool.o \
                                    $(BUILD_DIR)/blob/blob.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/spool/test/spool_file_test: $(BUILD_DIR)/spool/test/spool_file_test.o \
                                          $(BUILD_DIR)/spool/spool_file.o \
                                          $(BUILD_DIR)/spool/spool.o \
                                          $(BUILD_DIR)/blob/blob.o \
                                          $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# persist/ links the four types whose loss a restart must not cause, which is
# what its contract is about. No I/O here -- persist.c is the format.
PERSIST_OBJS := $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o $(BUILD_DIR)/trust/trust.o \
                $(BUILD_DIR)/session/agree.o $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                $(BUILD_DIR)/wire/generated/situ.o \
                $(BUILD_DIR)/ratchet/ratchet.o \
                $(BUILD_DIR)/constant_time/constant_time.o

$(BUILD_DIR)/persist/test/persist_test: $(BUILD_DIR)/persist/test/persist_test.o \
                                         $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The on-disk vector. Same objects as persist_test: the blobs are byte
# assembly with no primitive in them, so this needs no binding and runs in
# every build rather than only where Monocypher is.
$(BUILD_DIR)/persist/test/persist_kat_test: \
                $(BUILD_DIR)/persist/test/persist_kat_test.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The backend's own test, built only when the backend is. It runs in a
# directory it makes and removes, and asserts it left nothing -- a cleanup
# nobody counts is one that silently stops working.
$(BUILD_DIR)/persist/test/persist_file_test: \
        $(BUILD_DIR)/persist/test/persist_file_test.o \
        $(BUILD_DIR)/persist/persist_file.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# ITS NAMES KEPT ACROSS A START, sec 2178.
$(BUILD_DIR)/persist/test/file_names_test: \
        $(BUILD_DIR)/persist/test/file_names_test.o \
        $(BUILD_DIR)/persist/persist_file.o $(BUILD_DIR)/persist/file_names.o \
        $(BUILD_DIR)/wire/generated/file_names_record.o $(BUILD_DIR)/wire/generated/situ.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE ROWS A START READS IN ONE FILE, sec 2281.
$(BUILD_DIR)/persist/test/start_rows_test: \
        $(BUILD_DIR)/persist/test/start_rows_test.o \
        $(BUILD_DIR)/persist/persist_file.o $(BUILD_DIR)/persist/start_rows.o \
        $(BUILD_DIR)/wire/generated/start_rows_record.o $(BUILD_DIR)/wire/generated/situ.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# prekey/ reaches trust/, which is the point rather than an accident: the
# record and the act of pinning it are one feature, and a record with no
# pinning act is a blob nobody adopts.
$(BUILD_DIR)/prekey/test/prekey_test: $(BUILD_DIR)/prekey/test/prekey_test.o \
                                       $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/trust/trust.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# provision/ links chain/ and prekey/ rather than stubbing them, because the
# card's offsets are worth checking against parsers that refuse a wrong length
# rather than against the header's own arithmetic. chain.c drags revocation and
# manifest in with it -- fzn_chain_verify calls both -- which is the tree's
# shape rather than this suite's need.
$(BUILD_DIR)/provision/test/provision_test: \
                                       $(BUILD_DIR)/provision/test/provision_test.o \
                                       $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                       $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                       $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                       $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                       $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/trust/trust.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# roster/ links chain/ for standing, and revocation/manifest because
# fzn_chain_verify calls both; the signer is the test's own stub. sec 388.
$(BUILD_DIR)/roster/test/roster_test: $(BUILD_DIR)/roster/test/roster_test.o \
                                      $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
                                      $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                      $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                      $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# ratchet/ links only constant_time as well, for the same reason: it is a KDF
# step and a bounded loop over it, with the hash arriving through a vtable.
$(BUILD_DIR)/ratchet/test/ratchet_test: $(BUILD_DIR)/ratchet/test/ratchet_test.o \
                                         $(BUILD_DIR)/ratchet/ratchet.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/session/test/session_fuzz: $(BUILD_DIR)/session/test/session_fuzz.o \
                                       $(BUILD_DIR)/session/session.o \
                                       $(BUILD_DIR)/session/agree.o \
                                       $(BUILD_DIR)/session/commitment.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/ratchet/test/ratchet_fuzz: $(BUILD_DIR)/ratchet/test/ratchet_fuzz.o \
                                         $(BUILD_DIR)/ratchet/ratchet.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# authz links the chain layer it collapses to a verdict, and manifest because
# revocation.o reaches it.
$(BUILD_DIR)/chain/test/authz_test: $(BUILD_DIR)/chain/test/authz_test.o \
                                     $(BUILD_DIR)/chain/authz.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links record/journal.o, which no other chain test does. The test asserts
# that admitting a chain does NOT make the journal follow anybody, and there
# is no follow predicate to read -- so it reads the door instead, and the
# door is in record/. An inter-module claim links both modules.
$(BUILD_DIR)/chain/test/chain_store_test: $(BUILD_DIR)/chain/test/chain_store_test.o \
                                     $(BUILD_DIR)/chain/chain_store.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# service/ derives a capability id and calls nothing but the hash seam the
# caller hands it, so this links one object. sec 129.
$(BUILD_DIR)/chain/test/service_test: $(BUILD_DIR)/chain/test/service_test.o \
                                     $(BUILD_DIR)/chain/service.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# claim/ arbitrates ownership and calls nothing else. sec 132.
$(BUILD_DIR)/claim/test/claim_test: $(BUILD_DIR)/claim/test/claim_test.o \
                                     $(BUILD_DIR)/claim/claim.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Every sequence of operations and backend answers. sec 260.
$(BUILD_DIR)/claim/test/claim_walk_test: $(BUILD_DIR)/claim/test/claim_walk_test.o \
                                     $(BUILD_DIR)/claim/claim.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# record/store.o LINKS THE JOURNAL, which it does not call: the suite's last
# case replays an owner's records through a reader's journal, and without
# that the seam would be a correct function nothing uses. sec 134.
$(BUILD_DIR)/record/test/store_test: $(BUILD_DIR)/record/test/store_test.o \
                                     $(BUILD_DIR)/record/store.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/store_file_test: $(BUILD_DIR)/record/test/store_file_test.o \
                                     $(BUILD_DIR)/record/store_file.o \
                                     $(BUILD_DIR)/record/store.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/store_file_nopunch.o: record/store_file.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DFZN_RECORD_STORE_FILE_NO_PUNCH -c $< -o $@

$(BUILD_DIR)/record/test/store_file_nopunch_test.o: record/test/store_file_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -DFZN_RECORD_STORE_FILE_NO_PUNCH -c $< -o $@

$(BUILD_DIR)/record/test/store_file_nopunch_test: $(BUILD_DIR)/record/test/store_file_nopunch_test.o \
                                     $(BUILD_DIR)/record/store_file_nopunch.o \
                                     $(BUILD_DIR)/record/store.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# cli/ reads argument strings and calls nothing. sec 137.
$(BUILD_DIR)/cli/test/cli_test: $(BUILD_DIR)/cli/test/cli_test.o \
                                     $(BUILD_DIR)/cli/cli.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The printer turns qr/'s modules into terminal characters and calls nothing
# else. sec 163.
$(BUILD_DIR)/cli/test/qr_print_test: $(BUILD_DIR)/cli/test/qr_print_test.o \
                                     $(BUILD_DIR)/cli/qr_print.o \
                                     $(BUILD_DIR)/qr/qr.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Who is asking over a local socket, and which kind of no this is. sec 204.
$(BUILD_DIR)/cli/test/peer_print_test: $(BUILD_DIR)/cli/test/peer_print_test.o \
                                     $(BUILD_DIR)/cli/peer_print.o \
                                     $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/local/vocabulary.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/manifest_print_test: \
	$(BUILD_DIR)/cli/test/manifest_print_test.o \
	$(BUILD_DIR)/cli/manifest_print.o \
	$(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
	$(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
	$(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
	$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/ledger_print_test: \
	$(BUILD_DIR)/cli/test/ledger_print_test.o \
	$(BUILD_DIR)/cli/ledger_print.o \
	$(BUILD_DIR)/record/ledger.o \
	$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/replay_print_test: \
	$(BUILD_DIR)/cli/test/replay_print_test.o \
	$(BUILD_DIR)/cli/replay_print.o \
	$(BUILD_DIR)/frame/freshness.o \
	$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/reasm_print_test: \
	$(BUILD_DIR)/cli/test/reasm_print_test.o \
	$(BUILD_DIR)/cli/reasm_print.o \
	$(BUILD_DIR)/chunk/reassembly.o \
	$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/sched_print_test: \
	$(BUILD_DIR)/cli/test/sched_print_test.o \
	$(BUILD_DIR)/cli/sched_print.o \
	$(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/claim_print_test: \
	$(BUILD_DIR)/cli/test/claim_print_test.o \
	$(BUILD_DIR)/cli/claim_print.o \
	$(BUILD_DIR)/claim/claim.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/prekey_print_test: \
	$(BUILD_DIR)/cli/test/prekey_print_test.o \
	$(BUILD_DIR)/cli/prekey_print.o \
	$(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
	$(BUILD_DIR)/trust/trust.o \
	$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/persist_print_test: \
	$(BUILD_DIR)/cli/test/persist_print_test.o \
	$(BUILD_DIR)/cli/persist_print.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/relay_print_test: \
	$(BUILD_DIR)/cli/test/relay_print_test.o \
	$(BUILD_DIR)/cli/relay_print.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/cli/test/store_print_test: \
	$(BUILD_DIR)/cli/test/store_print_test.o \
	$(BUILD_DIR)/cli/store_print.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What paths this host has, and which numbers are measurements. sec 202.
$(BUILD_DIR)/cli/test/link_print_test: $(BUILD_DIR)/cli/test/link_print_test.o \
                                     $(BUILD_DIR)/cli/link_print.o \
                                     $(LINK_OBJ) \
                                     $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# This host's anchor, and how it came to be trusted. sec 201.
$(BUILD_DIR)/cli/test/trust_print_test: $(BUILD_DIR)/cli/test/trust_print_test.o \
                                     $(BUILD_DIR)/cli/trust_print.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One provisioning card, and the root it may not name. sec 200.
$(BUILD_DIR)/cli/test/provision_print_test: \
                                     $(BUILD_DIR)/cli/test/provision_print_test.o \
                                     $(BUILD_DIR)/cli/provision_print.o \
                                     $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                     $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What a kind requires and which origins reach it. sec 199.
$(BUILD_DIR)/cli/test/authz_print_test: $(BUILD_DIR)/cli/test/authz_print_test.o \
                                     $(BUILD_DIR)/cli/authz_print.o \
                                     $(BUILD_DIR)/chain/authz.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What a revocation store holds, in force and withdrawn apart. sec 198.
$(BUILD_DIR)/cli/test/revocation_print_test: \
                                     $(BUILD_DIR)/cli/test/revocation_print_test.o \
                                     $(BUILD_DIR)/cli/revocation_print.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One state cell, including what fzn_state_get deliberately hides. sec 197.
$(BUILD_DIR)/cli/test/state_print_test: $(BUILD_DIR)/cli/test/state_print_test.o \
                                     $(BUILD_DIR)/cli/state_print.o \
                                     $(BUILD_DIR)/state/state.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One capability's usability, and which of two reasons it is not. sec 196.
$(BUILD_DIR)/cli/test/capability_print_test: \
                                     $(BUILD_DIR)/cli/test/capability_print_test.o \
                                     $(BUILD_DIR)/cli/capability_print.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One blob's assembly, and which of three stopped states it is in. sec 195.
$(BUILD_DIR)/cli/test/transfer_print_test: \
                                     $(BUILD_DIR)/cli/test/transfer_print_test.o \
                                     $(BUILD_DIR)/cli/transfer_print.o \
                                     $(BUILD_DIR)/spool/spool.o \
                                     $(BUILD_DIR)/spool/plan.o \
                                     $(BUILD_DIR)/spool/transfer.o \
                                     $(BUILD_DIR)/blob/blob.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A planned deletion, and why one is not happening. sec 194.
$(BUILD_DIR)/cli/test/sweep_print_test: $(BUILD_DIR)/cli/test/sweep_print_test.o \
                                     $(BUILD_DIR)/cli/sweep_print.o \
                                     $(BUILD_DIR)/catalog/sweep.o \
                                     $(BUILD_DIR)/catalog/retention.o \
                                     $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One stream's position and the table's own condition. sec 192.
$(BUILD_DIR)/cli/test/journal_print_test: \
                                     $(BUILD_DIR)/cli/test/journal_print_test.o \
                                     $(BUILD_DIR)/cli/journal_print.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One peer's sync position, on two channels. sec 191.
$(BUILD_DIR)/cli/test/sync_print_test: $(BUILD_DIR)/cli/test/sync_print_test.o \
                                     $(BUILD_DIR)/cli/sync_print.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# It renders a log against a journal, and signs its own fixtures. sec 167.
$(BUILD_DIR)/cli/test/log_print_test: $(BUILD_DIR)/cli/test/log_print_test.o \
                                     $(BUILD_DIR)/cli/log_print.o \
                                     $(BUILD_DIR)/log/log.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The QR encoder calls nothing and is called by the widget and the CLI. sec 160.
$(BUILD_DIR)/qr/test/qr_test: $(BUILD_DIR)/qr/test/qr_test.o $(BUILD_DIR)/qr/qr.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The typed client, fzn_rpc_, over a scripted node (sec 1098): its own objects
# and what they call -- the local socket's client and reply words, the
# attachment and sticker formats its structs carry, and location's fix.
RPC_OBJS := $(BUILD_DIR)/local/rpc.o $(BUILD_DIR)/local/rpc_err.o $(BUILD_DIR)/local/estate.o $(BUILD_DIR)/node/client.o \
            $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
            $(BUILD_DIR)/local/call_sound.o $(BUILD_DIR)/local/deploy.o $(BUILD_DIR)/local/notes_out.o $(BUILD_DIR)/media/ulaw.o $(BUILD_DIR)/media/jitter.o \
            $(BUILD_DIR)/media/conceal.o $(BUILD_DIR)/media/screen.o $(BUILD_DIR)/wire/generated/screen_wire.o $(BUILD_DIR)/local/rpc_describe.o \
            $(BUILD_DIR)/local/rpc_encoding.o \
            $(BUILD_DIR)/local/rpc_sticker_read.o $(BUILD_DIR)/local/rpc_media.o \
            $(BUILD_DIR)/node/live.o $(BUILD_DIR)/wire/generated/call.o \
            $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/wire/status_message.o \
            $(BUILD_DIR)/wire/generated/status.o \
            $(BUILD_DIR)/local/rpc_binary.o $(BUILD_DIR)/wire/generated/objects.o $(BUILD_DIR)/wire/generated/rrpc_local.o \
            $(BUILD_DIR)/wire/generated/messages_local.o $(BUILD_DIR)/wire/generated/contacts_local.o \
            $(BUILD_DIR)/wire/generated/groups_local.o $(BUILD_DIR)/wire/generated/streams_local.o \
            $(BUILD_DIR)/wire/generated/stickers_local.o $(BUILD_DIR)/wire/generated/files_local.o \
            $(BUILD_DIR)/wire/generated/members_local.o $(BUILD_DIR)/wire/generated/meter_local.o \
            $(BUILD_DIR)/wire/generated/machines_local.o \
            $(BUILD_DIR)/wire/generated/logins_local.o \
            $(BUILD_DIR)/wire/generated/identity_local.o \
            $(BUILD_DIR)/wire/generated/reach_local.o $(BUILD_DIR)/wire/generated/time_local.o $(BUILD_DIR)/wire/generated/tasks_local.o \
            $(BUILD_DIR)/wire/generated/load_wire.o $(BUILD_DIR)/wire/generated/metered_wire.o $(BUILD_DIR)/wire/generated/settings_local.o $(BUILD_DIR)/wire/generated/notes_local.o \
            $(BUILD_DIR)/wire/generated/search_local.o $(BUILD_DIR)/wire/generated/catalog_sync.o
# A call's sound through a scripted node, sec 1235: the client and the codec.
$(BUILD_DIR)/local/test/call_sound_test: $(BUILD_DIR)/local/test/call_sound_test.o $(RPC_OBJS) \
                                  $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/local/client.o $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/escape.o \
                                  $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/local/peer_linux.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o \
                                  $(BUILD_DIR)/node/contact_card.o $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                                  $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o $(BUILD_DIR)/location/location.o \
                                  $(BUILD_DIR)/hex/hex.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -o $@

$(BUILD_DIR)/local/test/rpc_test: $(BUILD_DIR)/local/test/rpc_test.o $(RPC_OBJS) \
                                  $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/local/client.o $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/escape.o \
                                  $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/local/peer_linux.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o \
                                  $(BUILD_DIR)/node/contact_card.o $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                                  $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o $(BUILD_DIR)/location/location.o \
                                  $(BUILD_DIR)/hex/hex.o $(BUILD_DIR)/node/rrpc_binary.o \
                                  $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/hop_record.o \
                                  $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/contact/contact.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                  $(BUILD_DIR)/wire/generated/contact_card_record.o \
                                  $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/prekey/prekey.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -o $@

# TWO THREADS, EACH CALLING ITS OWN NODE AT ONCE, sec 2090: the whole client
# archive, as a program calling from threads links it, and the node's
# procedure answerer as its scripted nodes' own. `tool/live_threads.py` runs it
# at two running nodes as well. The objects before the archive: flog's, which
# every test names (below) and the archive holds too, are then the ones linked,
# where the archive's first had them defined twice on the NAS.
$(BUILD_DIR)/local/test/rpc_threads_test: $(BUILD_DIR)/local/test/rpc_threads_test.o $(BUILD_DIR)/node/rrpc_binary.o \
                                          $(BUILD_DIR)/libfuzznet-client.a
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(filter-out %.a,$^) $(filter %.a,$^) $(LDFLAGS_GC) -pthread -o $@ $(if $(PNG_ON),$(JPEG_LIBS)) -lm

# AND AGAINST A RUNNING NODE: the same client linked into a probe that
# `livecheck` runs at a fresh host's fuzznetd (tool/live_rpc.py), so the
# grammar the client reads is the one the daemon speaks.
$(BUILD_DIR)/tool/sticker_convert: $(BUILD_DIR)/tool/sticker_convert.o $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                    $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -o $@

# ITS TEST RUNS THE PROGRAM, found beside the test binary.
$(BUILD_DIR)/tool/sticker_convert_test: $(BUILD_DIR)/tool/sticker_convert_test.o \
                                         $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                         $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o \
                                         | $(BUILD_DIR)/tool/sticker_convert
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(filter %.o,$^) -o $@

sticker-convert: $(STICKER_CONVERT)

RPC_PROBE := $(BUILD_DIR)/tool/rpc_probe
$(RPC_PROBE): $(BUILD_DIR)/tool/rpc_probe.o $(RPC_OBJS) \
                                  $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/local/client.o $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/escape.o \
                                  $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/local/peer_linux.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o \
                                  $(BUILD_DIR)/node/contact_card.o $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                                  $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o $(BUILD_DIR)/location/location.o \
                                  $(BUILD_DIR)/hex/hex.o \
                                  $(BUILD_DIR)/contact/contact.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                  $(BUILD_DIR)/wire/generated/contact_card_record.o \
                                  $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/prekey/prekey.o \
                                  $(BUILD_DIR)/wire/generated/prekey_record.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -o $@

# Hex, the public codec, from fuzzypickles' common/encoding: calls nothing.
# A call's codec and jitter buffer, sec 1234: integer arithmetic, alone.
$(BUILD_DIR)/media/test/media_test: $(BUILD_DIR)/media/test/media_test.o $(BUILD_DIR)/media/ulaw.o \
                                    $(BUILD_DIR)/media/jitter.o $(BUILD_DIR)/media/conceal.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -lm -o $@

# WHAT A FILE SAYS OF ITSELF, sec 1447: EXIF, ID3v2 and FLAC read through
# situ's code from the fixtures tool/media_fixtures.py writes with ffmpeg,
# mutagen, metaflac and Pillow, then cut and mangled.
MEDIA_TAGS_OBJS := $(BUILD_DIR)/media/tags.o $(BUILD_DIR)/wire/generated/exif.o \
                   $(BUILD_DIR)/wire/generated/id3.o $(BUILD_DIR)/wire/generated/flac.o \
                   $(BUILD_DIR)/wire/generated/ogg.o $(BUILD_DIR)/wire/generated/mp4.o $(BUILD_DIR)/wire/generated/mpeg.o \
                   $(BUILD_DIR)/wire/generated/situ.o
# A FILE SENT WITHOUT WHERE IT WAS TAKEN, as one call, sec 1782.
$(BUILD_DIR)/media/test/placeless_test: $(BUILD_DIR)/media/test/placeless_test.o $(BUILD_DIR)/media/placeless.o \
                                       $(MEDIA_TAGS_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
$(BUILD_DIR)/media/test/tags_test: $(BUILD_DIR)/media/test/tags_test.o $(MEDIA_TAGS_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# WHAT A TUNE SOUNDS LIKE, sec 1457: its tempo, key and loudness, held to
# snurra's measurements of the detector it carries here; and the sound
# decoded through FFmpeg where the build has it (FZN_MEDIA_DECODE).
#
# FFMPEG LOADED AT ITS FIRST USE, sec 2066 (media/av.h): media/av.o opens
# the libraries when a file is first read, so what links these objects links
# no FFmpeg -- MEDIA_LOAD_LIBS, not MEDIA_DECODE_LIBS -- and an idle daemon
# maps none of it. media/voice_decode.o still links them, for its consumers.
MEDIA_SOUND_OBJS := $(BUILD_DIR)/media/analysis.o $(BUILD_DIR)/media/decode.o $(BUILD_DIR)/media/fingerprint.o \
                    $(BUILD_DIR)/media/picture_print.o $(BUILD_DIR)/media/av.o
MEDIA_LOAD_LIBS = $(if $(MEDIA_DECODE_ON),-ldl)
MEDIA_SOUND_LIBS = $(MEDIA_LOAD_LIBS) -lm
$(BUILD_DIR)/media/av.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
$(BUILD_DIR)/media/decode.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
$(BUILD_DIR)/media/fingerprint.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
$(BUILD_DIR)/media/picture_print.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
# A VOICE MESSAGE'S SOUND, sec 1778: its packets through FFmpeg's Opus
# decoder, for a host without Qt; without FFmpeg it says it has no decoder.
$(BUILD_DIR)/media/voice_decode.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
$(BUILD_DIR)/media/test/voice_decode_test.o: CFLAGS += $(MEDIA_DECODE_CFLAGS)
$(BUILD_DIR)/media/test/voice_decode_test: $(BUILD_DIR)/media/test/voice_decode_test.o \
                                           $(BUILD_DIR)/media/voice_decode.o $(BUILD_DIR)/media/voice.o \
                                           $(BUILD_DIR)/media/decode.o $(BUILD_DIR)/media/analysis.o \
                                           $(BUILD_DIR)/media/av.o \
                                           $(BUILD_DIR)/wire/generated/ogg.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_DECODE_LIBS) $(MEDIA_LOAD_LIBS) -lm -o $@
# A VOICE PLAYED FASTER AT ITS PITCH, sec 2321: a header, and tones.
$(BUILD_DIR)/media/test/voice_speed_test: $(BUILD_DIR)/media/test/voice_speed_test.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -lm -o $@
# WHAT A PICTURE LOOKS LIKE, sec 1704: grids printed and turned upright, and
# with FFmpeg and its program, pictures and videos made and printed.
# A VOICE MESSAGE'S FILE, sec 1768.
$(BUILD_DIR)/media/test/voice_test: $(BUILD_DIR)/media/test/voice_test.o $(BUILD_DIR)/media/voice.o \
                                    $(BUILD_DIR)/wire/generated/ogg.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/media/test/picture_print_test: $(BUILD_DIR)/media/test/picture_print_test.o \
                                           $(BUILD_DIR)/media/picture_print.o $(BUILD_DIR)/media/decode.o \
                                           $(BUILD_DIR)/media/av.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_LOAD_LIBS) -lm -o $@
# A PICTURE THAT IS A PIECE OF ANOTHER, sec 2300: made here, no decoder.
$(BUILD_DIR)/media/test/picture_part_test: $(BUILD_DIR)/media/test/picture_part_test.o \
                                          $(BUILD_DIR)/media/picture_part.o $(BUILD_DIR)/media/picture_print.o \
                                          $(BUILD_DIR)/media/av.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_LOAD_LIBS) -lm -o $@
# WHICH RECORDING A TUNE IS, sec 1459: AcoustID's answer read, and with
# FFmpeg's Chromaprint a tune printed near itself and far from another.
$(BUILD_DIR)/media/test/fingerprint_test: $(BUILD_DIR)/media/test/fingerprint_test.o $(BUILD_DIR)/media/fingerprint.o \
                                         $(BUILD_DIR)/media/av.o $(JSON_WALK_OBJS) $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_LOAD_LIBS) -lm -o $@
$(BUILD_DIR)/media/test/analysis_test: $(BUILD_DIR)/media/test/analysis_test.o $(BUILD_DIR)/media/analysis.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -lm -o $@
$(BUILD_DIR)/media/test/decode_test: $(BUILD_DIR)/media/test/decode_test.o $(MEDIA_SOUND_OBJS) $(JSON_WALK_OBJS) \
                                    $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_LOAD_LIBS) -lm -o $@

$(BUILD_DIR)/hex/test/hex_test: $(BUILD_DIR)/hex/test/hex_test.o $(BUILD_DIR)/hex/hex.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Distance, bearing and a fix's age, from fuzzypickles' client/geo.c: pure
# arithmetic over two fixes, so it links alone, with the maths library.
$(BUILD_DIR)/location/test/geo_test: $(BUILD_DIR)/location/test/geo_test.o $(BUILD_DIR)/location/geo.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -lm -o $@

# This host's own addresses ranked for a card, from fuzzypickles'
# client/own_address.c: the ranking is pure and tested with given
# interfaces; the listing reads getifaddrs.
$(BUILD_DIR)/net/test/own_address_test: $(BUILD_DIR)/net/test/own_address_test.o $(BUILD_DIR)/net/own_address.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE C++ RULE, AND IT IS SEPARATE FROM THE C ONE ON PURPOSE. Qt's flags reach
# only the widgets: a C source that picked them up would gain include paths it
# has no use for, and the library's own build would start depending on
# pkg-config having run. sec 140.
ifdef GUI_ON
$(BUILD_DIR)/gui/%.o: gui/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(QT_CFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR)/gui/test/%.o: gui/test/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(QT_CFLAGS) -MMD -MP -c $< -o $@

# qtkit's, built with its own words: no QT_NO_KEYWORDS, which is our convention
# and not its. Objects under qtkit-build, never inside the submodule.
# A static pattern, so the moc'd sources are named targets and never
# intermediates make removes after the build.
$(QTKIT_MOCS:%=$(BUILD_DIR)/qtkit-build/moc_%.cpp): $(BUILD_DIR)/qtkit-build/moc_%.cpp: $(QTKIT_DIR)/include/qtkit/%.h
	@mkdir -p $(dir $@)
	$(QT_MOC) $< -o $@
$(BUILD_DIR)/qtkit-build/%.o: $(QTKIT_DIR)/src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_BUILD) -std=c++17 $(QT_CFLAGS) -MMD -MP -c $< -o $@
$(BUILD_DIR)/qtkit-build/moc_%.o: $(BUILD_DIR)/qtkit-build/moc_%.cpp
	$(CXX) $(CXXFLAGS_BUILD) -std=c++17 $(QT_CFLAGS) -MMD -MP -c $< -o $@

# softkeys, the same way -- but its moc sources come by a pattern, so make
# held them intermediate and deleted them, and the next run, reading their
# names in the objects' .d files, made and compiled all eight again. Named
# secondary, so a second `make` writes nothing.
.SECONDARY: $(SOFTKEYS_MOC_HDRS:$(SOFTKEYS_INCLUDE)/softkeys/%.h=$(BUILD_DIR)/softkeys-build/moc_%.cpp)
$(BUILD_DIR)/softkeys-build/moc_%.cpp: $(SOFTKEYS_DIR)/include/softkeys/%.h
	@mkdir -p $(dir $@)
	$(QT_MOC) -p softkeys $< -o $@
$(BUILD_DIR)/softkeys-build/moc_%.o: $(BUILD_DIR)/softkeys-build/moc_%.cpp
	$(CXX) $(CXXFLAGS_BUILD) -std=c++17 $(QT_CFLAGS) -I$(SOFTKEYS_INCLUDE) -MMD -MP -c $< -o $@
$(BUILD_DIR)/softkeys-build/%.o: $(SOFTKEYS_DIR)/src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_BUILD) -std=c++17 $(QT_CFLAGS) -I$(SOFTKEYS_INCLUDE) -MMD -MP -c $< -o $@

# A STICKER'S ART, sec 1151: PNG, APNG and WebP through Qt, Lottie through the
# vendored thorvg -- the holder's word that stickers are fuzznet's and thorvg
# comes with them (2026-11-14), at the version fuzzypickles pins. ONLY THE
# SOFTWARE ENGINE AND THE LOTTIE LOADER are built: thorvg can also do GL,
# WebGPU, SVG, fonts and raster decoders of its own, and each one left out is
# code a hostile pack cannot reach. Its config.h is gui/thorvg's empty one,
# first on the path, the settings passed as defines, so meson's configure step
# is not run. Objects land under $(BUILD_DIR)/thorvg-build, never inside the
# submodule, compiled quietly as quirc is: vendored code is held to no warning
# set of ours. An empty thorvg/ is an unfinished clone, said by `test`, and
# the renderer still builds: a Lottie sticker then says why it is not drawn.
THORVG_DIR      ?= thorvg
OBJCOPY         ?= objcopy
THORVG_ON       := $(if $(wildcard $(THORVG_DIR)/inc/thorvg.h),1)
THORVG_SKIP     := $(if $(THORVG_ON),,the vendored $(THORVG_DIR)/ is empty, so Lottie stickers are not drawn. Run 'git submodule update --init $(THORVG_DIR)'.)
THORVG_SRCS     := $(wildcard $(addprefix $(THORVG_DIR)/src/,common/*.cpp renderer/*.cpp \
                     renderer/sw_engine/*.cpp loaders/raw/*.cpp loaders/lottie/*.cpp))
THORVG_OBJS     := $(THORVG_SRCS:$(THORVG_DIR)/%.cpp=$(BUILD_DIR)/thorvg-build/%.o)
THORVG_CPPFLAGS := -Igui/thorvg -I$(THORVG_DIR)/inc \
                   $(addprefix -I$(THORVG_DIR)/src/,common renderer renderer/sw_engine \
                     loaders/raw loaders/lottie) \
                   -DTHORVG_SW_RASTER_SUPPORT -DTHORVG_LOTTIE_LOADER_SUPPORT -DTVG_STATIC \
                   -DTHORVG_VERSION_STRING='"1.0.0"'
# THORVG'S operator new IS KEPT TO ITSELF, sec 1160. tvgInitializer.cpp
# defines the global operator new and delete (malloc and free, for bindings
# that bring an allocator), and a static link makes them the WHOLE program's:
# Qt's every `new` went through it, returning null on failure where the
# language throws, and freed by a sized delete it does not define -- which
# the sanitized build reports as malloc against operator delete inside
# QLocale before any test ran. Localized, the two definitions bind nothing,
# and thorvg allocates through the standard ones like everybody else. Both
# spellings of new: size_t is unsigned long here and unsigned int on a
# 32-bit ABI.
THORVG_LOCAL_NEW := --localize-symbol=_Znwm --localize-symbol=_Znwj --localize-symbol=_ZdlPv
$(THORVG_OBJS): $(BUILD_DIR)/thorvg-build/%.o: $(THORVG_DIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_BUILD) -std=c++17 -w $(THORVG_CPPFLAGS) -MMD -MP -c $< -o $@
	$(if $(filter %/tvgInitializer.o,$@),$(OBJCOPY) $(THORVG_LOCAL_NEW) $@)
# THE ONES THAT DRAW, and the tests that ask a Lottie sticker drawn: the
# picker's, and the log's, which plays one (sec 1300).
$(BUILD_DIR)/gui/sticker_render.o $(BUILD_DIR)/gui/test/sticker_picker_view_test.o \
$(BUILD_DIR)/gui/test/conversation_view_test.o: \
	CXXFLAGS += $(if $(THORVG_ON),-DFZN_THORVG_ON -I$(THORVG_DIR)/inc)
STICKER_RENDER_OBJS := $(BUILD_DIR)/gui/sticker_render.o $(if $(THORVG_ON),$(THORVG_OBJS))

# A PICTURE DECODED FOR A TERMINAL, sec 1587: fuzzypickles' PNG reader,
# moved with the tiers it feeds (sec 1584) once the holder chose miniz, whose
# `tinfl` alone it inflates with -- deflate, stdio, time and the zlib-named
# shims compiled out (the shims warn as unused under this tree's flags), each
# switch removing code. MINIZ_DIR is the consumer's to point at its own copy
# (the leaf decides, as for Monocypher); an empty miniz/ builds no decoder,
# said by `test`. miniz.h includes a "miniz_export.h" its CMake would write:
# term/miniz_export.h, empty, stands in, the submodule kept pristine.
MINIZ_VENDORED := miniz
MINIZ_DIR      ?= $(MINIZ_VENDORED)
PNG_ON         := $(if $(wildcard $(MINIZ_DIR)/miniz_tinfl.h),1)
PNG_SKIP       := $(if $(PNG_ON),,the vendored $(MINIZ_DIR)/ is empty, so a terminal client decodes no picture here. Run 'git submodule update --init $(MINIZ_DIR)'.)
MINIZ_CFLAGS   := -DMINIZ_NO_STDIO -DMINIZ_NO_TIME -DMINIZ_NO_DEFLATE_APIS -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES \
                  -I$(MINIZ_DIR) -Iterm
MINIZ_OBJS     := $(if $(PNG_ON),$(addprefix $(BUILD_DIR)/miniz-build/,miniz.o miniz_tinfl.o))
PNG_OBJS       := $(if $(PNG_ON),$(BUILD_DIR)/term/png_decode.o $(MINIZ_OBJS))
# AND A JPEG, sec 1786, into the PNG's picture type -- so beside it, with
# libjpeg-turbo where FZN_JPEG found it and saying it has no decoder where not.
JPEG_SKIP      := $(if $(PNG_ON),$(if $(JPEG_ON),,no libjpeg-turbo was found (libjpeg by pkg-config), so a terminal client draws no photograph here.))
JPEG_OBJS      := $(if $(PNG_ON),$(BUILD_DIR)/term/jpeg_decode.o)
$(BUILD_DIR)/term/jpeg_decode.o: CPPFLAGS += $(JPEG_CFLAGS)
$(BUILD_DIR)/term/test/jpeg_decode_test.o: CPPFLAGS += $(JPEG_CFLAGS)
$(MINIZ_OBJS): $(BUILD_DIR)/miniz-build/%.o: $(MINIZ_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -w $(MINIZ_CFLAGS) -MMD -MP -c $< -o $@
$(BUILD_DIR)/term/png_decode.o: CPPFLAGS += $(MINIZ_CFLAGS)
# NOT IN SRCS, as qr/decode.c is not: it needs miniz's headers, which an
# installed tree does not carry, so installcheck could not compile it. Built
# by its rule into the client archive and its test; the census names it.
TEST_SRCS += $(if $(PNG_ON),term/test/png_decode_test.c)
TEST_BINS += $(if $(PNG_ON),$(BUILD_DIR)/term/test/png_decode_test)
# ITS TEST ENCODES ITS PICTURES with libjpeg, so it is built only with it.
TEST_SRCS += $(if $(PNG_ON),$(if $(JPEG_ON),term/test/jpeg_decode_test.c))
TEST_BINS += $(if $(PNG_ON),$(if $(JPEG_ON),$(BUILD_DIR)/term/test/jpeg_decode_test))
$(BUILD_DIR)/term/test/jpeg_decode_test: $(BUILD_DIR)/term/test/jpeg_decode_test.o $(PNG_OBJS) $(JPEG_OBJS) \
                                         $(BUILD_DIR)/term/sent_smaller.o $(BUILD_DIR)/media/placeless.o \
                                         $(MEDIA_TAGS_OBJS) $(BUILD_DIR)/local/rpc_err.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(JPEG_LIBS) -o $@
$(BUILD_DIR)/term/test/png_decode_test: $(BUILD_DIR)/term/test/png_decode_test.o $(PNG_OBJS) \
                                        $(BUILD_DIR)/term/sticker_draw.o $(BUILD_DIR)/term/term_gfx.o \
                                        $(BUILD_DIR)/local/rpc_err.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

endif # GUI_ON, and back below: the recogniser is C, for a build with no Qt as well

# A CODE READ FROM A PICTURE, sec 1158: the devices view joins with a code it
# scans, through qr/decode.c over the vendored quirc -- the recogniser
# `qrcheck` has proved since sec 1095, now linked where a person uses it.
# quirc's four units are compiled quietly into $(BUILD_DIR)/quirc-build, as
# thorvg's are, with regions past 254 (sec 977). An empty quirc/ builds the
# view without scanning, said by `test`, and the view says it cannot scan.
QUIRC_VENDORED := quirc
QUIRC_DIR      ?= $(QUIRC_VENDORED)
QR_DECODE_ON   := $(if $(wildcard $(QUIRC_DIR)/lib/quirc.h),1)
QR_DECODE_SKIP := $(if $(QR_DECODE_ON),,the vendored $(QUIRC_DIR)/ is empty, so the devices view cannot scan a code. Run 'git submodule update --init $(QUIRC_DIR)'.)
QUIRC_OBJS     := $(if $(QR_DECODE_ON),$(addprefix $(BUILD_DIR)/quirc-build/,quirc.o decode.o identify.o version_db.o))
#
# UNDER `sancheck` quirc's units go without UBSan's nonnull check, and only
# that one: `quirc_resize` copies the old image into the new with `memcpy(image,
# q->image, min)`, and on the first resize the old image is NULL and MIN 0 --
# a copy of nothing, undefined by the letter of C and harmless in every libc,
# which stopped `devices_view_test` and the whole run behind it from 085ed20 on
# (sec 1178). The submodule is not edited, as thorvg's was not (sec 1160).
QUIRC_SAN_EXCEPT := $(if $(SANITIZE),-fno-sanitize=nonnull-attribute)
$(QUIRC_OBJS): $(BUILD_DIR)/quirc-build/%.o: $(QUIRC_DIR)/lib/%.c
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) $(QUIRC_SAN_EXCEPT) -w -DQUIRC_MAX_REGIONS=65534 -I$(QUIRC_DIR)/lib -MMD -MP -c $< -o $@
$(BUILD_DIR)/qr/decode.o: CFLAGS += -DQUIRC_MAX_REGIONS=65534 -I$(QUIRC_DIR)/lib
$(BUILD_DIR)/gui/devices_view.o $(BUILD_DIR)/gui/test/devices_view_test.o \
$(BUILD_DIR)/gui/pair_view.o $(BUILD_DIR)/gui/test/pair_view_test.o \
$(BUILD_DIR)/gui/contacts_view.o $(BUILD_DIR)/gui/test/contacts_view_test.o \
$(BUILD_DIR)/gui/check_view.o $(BUILD_DIR)/gui/test/check_view_test.o: \
	CXXFLAGS += $(if $(QR_DECODE_ON),-DFZN_QR_DECODE_ON)
QR_DECODE_OBJS := $(if $(QR_DECODE_ON),$(BUILD_DIR)/qr/decode.o $(QUIRC_OBJS))

# THE RECOGNISER IN THE LIBRARY, sec 1213: pairing is a toolkit, to be
# complete for consumers (the holder, sec 1208), so reading a code is the
# library's as writing one is -- a backend, FZN_QR_DECODE_ON, beside quirc's
# four units, which the manifest names as it names Monocypher's. Its suite
# joins `make test` where quirc is; `qrcheck` keeps the encoder's round trip.
SRCS      += $(if $(QR_DECODE_ON),qr/decode.c)
HDRS      += $(if $(QR_DECODE_ON),qr/decode.h)
TEST_BINS += $(if $(QR_DECODE_ON),$(BUILD_DIR)/qr/test/decode_test)
QUIRC_UNITS := quirc decode identify version_db
$(BUILD_DIR)/qr/test/decode_test.o: CFLAGS += -DQUIRC_MAX_REGIONS=65534 -I$(QUIRC_DIR)/lib
$(BUILD_DIR)/qr/test/decode_test: $(BUILD_DIR)/qr/test/decode_test.o $(BUILD_DIR)/qr/decode.o \
                                 $(BUILD_DIR)/qr/qr.o $(QUIRC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -lm -o $@

# THE CLIENT'S LINK LIST, outside GUI_ON: `make client-lib` in a build with no
# Qt took it as empty and made an archive with no client in it (vscp,
# 20261223T2126Z).
# A CONTACT CARD READ, AND WHAT THAT CALLS (sec 1484): the client reads one
# to add a contact, so every list a client is linked from carries these --
# named once, as two lists that each held `contact_card.o` alone hid the
# gap until a view called the reader. The prekey it opens is named apart:
# qtty's link carries it already.
CONTACT_CARD_OBJS := $(BUILD_DIR)/node/contact_card.o $(BUILD_DIR)/wire/generated/contact_card_record.o \
                     $(BUILD_DIR)/contact/contact.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o \
                     $(BUILD_DIR)/wire/generated/contact_devices_wire.o
RPC_LINK_OBJS := $(RPC_OBJS) $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                 $(BUILD_DIR)/local/client.o $(BUILD_DIR)/local/vocabulary.o \
                 $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/escape.o \
                 $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/peer.o \
                 $(BUILD_DIR)/local/peer_linux.o \
                 $(BUILD_DIR)/constant_time/constant_time.o \
                 $(CONTACT_CARD_OBJS) $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                 $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                 $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o $(BUILD_DIR)/location/location.o \
                 $(BUILD_DIR)/hex/hex.o

ifdef GUI_ON
# THE CAMERA, sec 1158: gui/camera_feed through Qt 6 Multimedia, where both
# are; elsewhere the feed says this build has no camera and a picture from a
# file is the way left. Its flags reach only its own object, so no other
# widget compiles against Multimedia. Qt 5's camera API is another one
# entirely, and Qt 6 is the one preferred (above).
CAMERA_ON      := $(if $(filter Qt6Widgets,$(FZN_PROBE_QT)),$(shell pkg-config --exists Qt6Multimedia 2>/dev/null && echo 1))
CAMERA_CFLAGS  := $(if $(CAMERA_ON),-DFZN_CAMERA_ON $(shell pkg-config --cflags Qt6Multimedia))
CAMERA_LIBS    := $(if $(CAMERA_ON),$(shell pkg-config --libs Qt6Multimedia))
$(BUILD_DIR)/gui/camera_feed.o: CXXFLAGS += $(CAMERA_CFLAGS)
# AND THE SCREEN, sec 2182: Qt 6 Multimedia's capture; and Qt's D-Bus, where it
# is, to know when the screen is locked. Named with the camera's libraries, as
# whatever links the one links the other.
SCREEN_DBUS_ON := $(if $(CAMERA_ON),$(shell pkg-config --exists Qt6DBus 2>/dev/null && echo 1))
SCREEN_DBUS    := $(if $(SCREEN_DBUS_ON),-DFZN_DBUS_ON $(shell pkg-config --cflags Qt6DBus))
CAMERA_LIBS    += $(if $(SCREEN_DBUS_ON),$(shell pkg-config --libs Qt6DBus))
# X11's headers, to see a lock that tells nobody and whether windows are drawn
# apart: the library is the one Qt's own plugin has open, and is not linked.
SCREEN_XCB     := $(if $(CAMERA_ON),$(shell pkg-config --exists xcb 2>/dev/null && echo -DFZN_XCB_ON && pkg-config --cflags xcb))
$(BUILD_DIR)/gui/screen_feed.o: CXXFLAGS += $(CAMERA_CFLAGS) $(SCREEN_DBUS) $(SCREEN_XCB)
$(BUILD_DIR)/gui/test/screen_feed_test.o: CXXFLAGS += $(SCREEN_DBUS) $(SCREEN_XCB)
$(BUILD_DIR)/gui/test/call_screen_test.o: CXXFLAGS += $(SCREEN_XCB)
# AND ITS TEST, sec 1409, which hands the feed a phone camera's frame.
$(BUILD_DIR)/gui/test/devices_view_test.o: CXXFLAGS += $(CAMERA_CFLAGS)
$(BUILD_DIR)/gui/test/pair_view_test.o: CXXFLAGS += $(CAMERA_CFLAGS)
# Whether the build has the system's sound to load, sec 2208.
$(BUILD_DIR)/gui/test/conversation_view_test.o: CXXFLAGS += $(CAMERA_CFLAGS)
# AND A CALL'S SOUND, sec 1236: the microphone and the speaker are Qt 6
# Multimedia too, so the same switch, on its own object alone.
$(BUILD_DIR)/gui/call_audio.o: CXXFLAGS += $(CAMERA_CFLAGS)
$(BUILD_DIR)/gui/voice_message.o: CXXFLAGS += $(CAMERA_CFLAGS)
$(BUILD_DIR)/gui/ring_here.o: CXXFLAGS += $(CAMERA_CFLAGS)
# AND OPUS, sec 1254: through FFmpeg where pkg-config finds libavcodec and
# libavutil -- the desktop's, or the one a consumer already links (Qt's
# Android kit's, through snurra) -- on its own object alone; elsewhere it
# opens nothing and a call carries mu-law.
OPUS_ON     := $(shell pkg-config --exists libavcodec libavutil 2>/dev/null && echo 1)
OPUS_CFLAGS := $(if $(OPUS_ON),-DFZN_OPUS_ON $(shell pkg-config --cflags libavcodec libavutil))
OPUS_LIBS   := $(if $(OPUS_ON),$(shell pkg-config --libs libavcodec libavutil))
$(BUILD_DIR)/gui/call_opus.o: CXXFLAGS += $(OPUS_CFLAGS)
# A VOICE MESSAGE, sec 1768, wherever the conversation view is linked: the call's
# codec and its own file. A `wire/generated/ogg.o` the link has is named once.
# WHAT SENDS A FILE TO SOMEBODY, sec 1773, reads a picture for where it was
# taken: media/tags.c and its layouts but Ogg's, which the conversation's voice
# messages bring.
SENT_COPY_OBJS := $(filter-out $(BUILD_DIR)/wire/generated/ogg.o $(BUILD_DIR)/wire/generated/situ.o,$(MEDIA_TAGS_OBJS))
VOICE_OBJS := $(BUILD_DIR)/gui/voice_message.o $(BUILD_DIR)/gui/call_opus.o $(BUILD_DIR)/media/voice.o \
              $(BUILD_DIR)/wire/generated/ogg.o

# THE HEADING, sec 1211: gui/heading_feed through Qt 6 Sensors' compass,
# where both are; elsewhere it gives no readings and the compass rose is
# north-up and says so. Its flags reach only its own object, as the camera's.
SENSORS_ON     := $(if $(filter Qt6Widgets,$(FZN_PROBE_QT)),$(shell pkg-config --exists Qt6Sensors 2>/dev/null && echo 1))
SENSORS_CFLAGS := $(if $(SENSORS_ON),-DFZN_SENSORS_ON $(shell pkg-config --cflags Qt6Sensors))
SENSORS_LIBS   := $(if $(SENSORS_ON),$(shell pkg-config --libs Qt6Sensors))
$(BUILD_DIR)/gui/heading_feed.o: CXXFLAGS += $(SENSORS_CFLAGS)

# The anchor view classifies through cli/trust_print and words itself. sec 201.
$(BUILD_DIR)/gui/test/trust_view_test: $(BUILD_DIR)/gui/test/trust_view_test.o \
                                     $(BUILD_DIR)/gui/trust_view.o \
                                     $(BUILD_DIR)/cli/trust_print.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The view renders through cli/log_print now, so it links it. sec 168.
$(BUILD_DIR)/gui/test/log_view_test: $(BUILD_DIR)/gui/test/log_view_test.o \
                                     $(BUILD_DIR)/gui/log_view.o \
                                     $(BUILD_DIR)/cli/log_print.o \
                                     $(BUILD_DIR)/log/log.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# A host's log on a widget, read from a log directory through the gather
# queries a remote host answers. sec 468.
$(BUILD_DIR)/gui/test/entries_view_test: $(BUILD_DIR)/gui/test/entries_view_test.o \
                                     $(BUILD_DIR)/gui/entries_view.o \
                                     $(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o \
                                     $(BUILD_DIR)/log/ring.o \
                                     $(BUILD_DIR)/log/view.o \
                                     $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/log/capture.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) -o $@

# The named objects on a widget, sec 1102, and the node's settings, sec 1103,
# each against a scripted node: the widgets call the typed client, so the
# client's objects come with them.
$(BUILD_DIR)/gui/test/settings_view_test: $(BUILD_DIR)/gui/test/settings_view_test.o \
                                       $(BUILD_DIR)/gui/settings_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/check_view_test: $(BUILD_DIR)/gui/test/check_view_test.o \
                                       $(BUILD_DIR)/gui/check_view.o $(BUILD_DIR)/gui/qr_view.o \
                                       $(BUILD_DIR)/gui/camera_feed.o \
                                       $(BUILD_DIR)/qr/qr.o $(QR_DECODE_OBJS) $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -lm -o $@
$(BUILD_DIR)/gui/test/contacts_view_test: $(BUILD_DIR)/gui/test/contacts_view_test.o \
                                       $(BUILD_DIR)/gui/contacts_view.o $(BUILD_DIR)/gui/group_join_view.o $(BUILD_DIR)/gui/check_view.o $(BUILD_DIR)/gui/qr_view.o \
                                       $(BUILD_DIR)/gui/camera_feed.o $(BUILD_DIR)/net/own_address.o \
                                       $(BUILD_DIR)/qr/qr.o $(QR_DECODE_OBJS) $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -lm -o $@
# The devices view draws its code with the QR widget (sec 1122).
$(BUILD_DIR)/gui/test/devices_view_test: $(BUILD_DIR)/gui/test/devices_view_test.o \
                                      $(BUILD_DIR)/gui/devices_view.o $(BUILD_DIR)/gui/pair_view.o $(QTKIT_OBJS) $(BUILD_DIR)/gui/qr_view.o \
                                      $(BUILD_DIR)/gui/camera_feed.o $(BUILD_DIR)/net/own_address.o \
                                      $(BUILD_DIR)/qr/qr.o $(QR_DECODE_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -lm -o $@
# THE JOINING HALF ON ITS OWN, sec 2004: a code typed, scanned and joined with,
# against a scripted node, and the keys handed on.
$(BUILD_DIR)/gui/test/pair_view_test: $(BUILD_DIR)/gui/test/pair_view_test.o \
                                    $(BUILD_DIR)/gui/pair_view.o $(QTKIT_OBJS) $(BUILD_DIR)/gui/camera_feed.o \
                                    $(BUILD_DIR)/qr/qr.o $(QR_DECODE_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -lm -o $@
# A NEW GROUP WITH ITS MEMBERS, sec 1508.
$(BUILD_DIR)/gui/test/new_group_view_test: $(BUILD_DIR)/gui/test/new_group_view_test.o \
                                         $(BUILD_DIR)/gui/new_group_view.o $(BUILD_DIR)/gui/group_join_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# A GROUP JOINED BY A CODE, both ends, sec 2270.
$(BUILD_DIR)/gui/test/group_code_view_test: $(BUILD_DIR)/gui/test/group_code_view_test.o \
                                         $(BUILD_DIR)/gui/group_code_view.o $(BUILD_DIR)/gui/group_join_view.o \
                                         $(BUILD_DIR)/gui/qr_view.o $(BUILD_DIR)/qr/qr.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# WHAT A PERSON IS TOLD OF CLOCKS THAT DISAGREE, sec 1507.
$(BUILD_DIR)/gui/test/clock_notice_test: $(BUILD_DIR)/gui/test/clock_notice_test.o \
                                       $(BUILD_DIR)/gui/clock_notice.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/power_view_test: $(BUILD_DIR)/gui/test/power_view_test.o \
                                    $(BUILD_DIR)/gui/power_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/hosts_view_test: $(BUILD_DIR)/gui/test/hosts_view_test.o \
                                    $(BUILD_DIR)/gui/hosts_view.o $(BUILD_DIR)/gui/apart_view.o $(BUILD_DIR)/gui/clients_view.o $(BUILD_DIR)/gui/power_view.o $(BUILD_DIR)/gui/qr_view.o \
                                    $(BUILD_DIR)/qr/qr.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/conversation_view_test: $(BUILD_DIR)/gui/test/conversation_view_test.o \
                                           $(BUILD_DIR)/gui/conversation_view.o \
                                           $(BUILD_DIR)/gui/sticker_picker_view.o $(QTKIT_OBJS) $(VOICE_OBJS) $(SENT_COPY_OBJS) \
                                           $(STICKER_RENDER_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(CAMERA_LIBS) $(OPUS_LIBS) $(LDFLAGS_GC) -lpthread -o $@
$(BUILD_DIR)/gui/test/forks_view_test: $(BUILD_DIR)/gui/test/forks_view_test.o \
                                    $(BUILD_DIR)/gui/forks_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# WHO MAY LOG IN, sec 1737: the logins from a scripted node.
$(BUILD_DIR)/gui/test/logins_view_test: $(BUILD_DIR)/gui/test/logins_view_test.o \
                                     $(BUILD_DIR)/gui/logins_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE ESTATE'S LONG WORK, sec 1705: each device's jobs from a scripted node.
$(BUILD_DIR)/gui/test/work_view_test: $(BUILD_DIR)/gui/test/work_view_test.o $(BUILD_DIR)/gui/work_view.o \
                                   $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/library_view_test: $(BUILD_DIR)/gui/test/library_view_test.o \
                                      $(BUILD_DIR)/gui/library_view.o $(QTKIT_OBJS) $(BUILD_DIR)/gui/duplicates_page.o \
                                      $(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o \
                                      $(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/catalog/catalog.o \
                                      $(BUILD_DIR)/wire/generated/attribute_row.o \
                                      $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE MUSIC CATALOGUE, sec 1449: answered in binary by the node's own
# library_binary.c over a catalogue the test fills.
$(BUILD_DIR)/gui/test/music_view_test: $(BUILD_DIR)/gui/test/music_view_test.o \
                                    $(BUILD_DIR)/gui/music_view.o $(QTKIT_OBJS) $(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o \
                                    $(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/catalog/catalog.o \
                                    $(BUILD_DIR)/wire/generated/attribute_row.o $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE README'S PICTURE, sec 1489: the music view over a demo catalogue,
# grabbed headless into doc/screenshot/. Made by `make screenshots` from the
# current build, never by hand; in no other target, the PNG being committed.
.PHONY: screenshots
screenshots: $(BUILD_DIR)/gui/test/screenshot
	@mkdir -p doc/screenshot
	QT_QPA_PLATFORM=offscreen $(BUILD_DIR)/gui/test/screenshot doc/screenshot/music.png
$(BUILD_DIR)/gui/test/screenshot: $(BUILD_DIR)/gui/test/screenshot.o \
                                  $(BUILD_DIR)/gui/music_view.o $(QTKIT_OBJS) $(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o \
                                  $(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/catalog/catalog.o \
                                  $(BUILD_DIR)/wire/generated/attribute_row.o $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE PHOTO CATALOGUE, sec 1450: the same, and the fixture's photograph read
# through the play slices.
$(BUILD_DIR)/gui/test/photo_view_test: $(BUILD_DIR)/gui/test/photo_view_test.o \
                                    $(BUILD_DIR)/gui/photo_view.o $(QTKIT_OBJS) $(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o \
                                    $(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/catalog/catalog.o \
                                    $(BUILD_DIR)/wire/generated/attribute_row.o $(MEDIA_TAGS_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE ONE SEARCH, sec 1293.
$(BUILD_DIR)/gui/test/search_view_test: $(BUILD_DIR)/gui/test/search_view_test.o \
                                     $(BUILD_DIR)/gui/search_view.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE LINES A PERSON KEEPS, sec 2185.
$(BUILD_DIR)/gui/test/kept_view_test: $(BUILD_DIR)/gui/test/kept_view_test.o \
                                   $(BUILD_DIR)/gui/kept_view.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# WHAT TAKES SPACE, sec 2301; the page is a header.
$(BUILD_DIR)/gui/test/space_view_test: $(BUILD_DIR)/gui/test/space_view_test.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# WHAT THIS NODE HAS MOVED, BY FAMILY AND BY HOST, sec 1182.
$(BUILD_DIR)/gui/test/traffic_view_test: $(BUILD_DIR)/gui/test/traffic_view_test.o \
                                      $(BUILD_DIR)/gui/traffic_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE VIEWS' CLIENT ON A HOST'S SOCKET, sec 1181.
$(BUILD_DIR)/gui/test/rpc_ask_test: $(BUILD_DIR)/gui/test/rpc_ask_test.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -lpthread -o $@
$(BUILD_DIR)/gui/test/agenda_view_test: $(BUILD_DIR)/gui/test/agenda_view_test.o \
                                     $(BUILD_DIR)/gui/agenda_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/tasks_view_test: $(BUILD_DIR)/gui/test/tasks_view_test.o \
                                    $(BUILD_DIR)/gui/tasks_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/people_view_test: $(BUILD_DIR)/gui/test/people_view_test.o \
                                     $(BUILD_DIR)/gui/people_view.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/mail_view_test: $(BUILD_DIR)/gui/test/mail_view_test.o \
                                   $(BUILD_DIR)/gui/mail_view.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/calendar_view_test: $(BUILD_DIR)/gui/test/calendar_view_test.o \
                                       $(BUILD_DIR)/gui/calendar_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

$(BUILD_DIR)/gui/test/reach_view_test: $(BUILD_DIR)/gui/test/reach_view_test.o \
                                    $(BUILD_DIR)/gui/reach_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# Its scripted node judges a statement's words by the node's own node/task.c.
$(BUILD_DIR)/gui/test/delegated_view_test: $(BUILD_DIR)/gui/test/delegated_view_test.o \
                                     $(BUILD_DIR)/gui/delegated_view.o $(BUILD_DIR)/node/task.o $(BUILD_DIR)/node/responsible.o \
                                     $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/alarms_view_test: $(BUILD_DIR)/gui/test/alarms_view_test.o \
                                     $(BUILD_DIR)/gui/alarms_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# THE OWNER'S SIDE OF A LOGIN TO THIS MACHINE, sec 1835.
$(BUILD_DIR)/gui/test/rules_view_test: $(BUILD_DIR)/gui/test/rules_view_test.o \
                                     $(BUILD_DIR)/gui/rules_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/apart_view_test: $(BUILD_DIR)/gui/test/apart_view_test.o \
                                     $(BUILD_DIR)/gui/apart_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/clients_view_test: $(BUILD_DIR)/gui/test/clients_view_test.o \
                                       $(BUILD_DIR)/gui/clients_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/visitors_view_test: $(BUILD_DIR)/gui/test/visitors_view_test.o \
                                     $(BUILD_DIR)/gui/visitors_view.o $(BUILD_DIR)/gui/rules_view.o $(BUILD_DIR)/gui/qr_view.o \
                                     $(BUILD_DIR)/qr/qr.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/connect_view_test: $(BUILD_DIR)/gui/test/connect_view_test.o \
                                     $(BUILD_DIR)/gui/connect_view.o $(BUILD_DIR)/gui/qr_view.o $(BUILD_DIR)/qr/qr.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/load_view_test: $(BUILD_DIR)/gui/test/load_view_test.o $(BUILD_DIR)/gui/load_view.o \
                                     $(BUILD_DIR)/node/load_watch.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/estate_tree_test: $(BUILD_DIR)/gui/test/estate_tree_test.o \
                                     $(BUILD_DIR)/gui/estate_tree.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/conversations_view_test: $(BUILD_DIR)/gui/test/conversations_view_test.o \
                                            $(BUILD_DIR)/gui/conversations_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/sticker_picker_view_test: $(BUILD_DIR)/gui/test/sticker_picker_view_test.o \
                                             $(BUILD_DIR)/gui/sticker_picker_view.o $(QTKIT_OBJS) \
                                             $(STICKER_RENDER_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -lpthread -o $@
# AUTHORING A PACK, sec 1568: the editor, its canvas, and the inspector in
# the renderer.
$(BUILD_DIR)/gui/test/sticker_editor_view_test: $(BUILD_DIR)/gui/test/sticker_editor_view_test.o \
                                             $(BUILD_DIR)/gui/sticker_editor_view.o $(QTKIT_OBJS) \
                                             $(BUILD_DIR)/gui/text_box_canvas.o \
                                             $(STICKER_RENDER_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -lpthread -o $@
# A call's sound between two ends on a scripted node, through the test seam
# in place of the devices (sec 1236).
$(BUILD_DIR)/gui/test/call_audio_test: $(BUILD_DIR)/gui/test/call_audio_test.o \
                                    $(BUILD_DIR)/gui/call_audio.o $(BUILD_DIR)/gui/call_opus.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(OPUS_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/call_audio_test.o: CXXFLAGS += $(OPUS_CFLAGS)
# A call's picture on the held channel, over a socketpair standing in for
# the node (sec 1237); the camera is camera_feed's.
$(BUILD_DIR)/gui/test/call_video_test: $(BUILD_DIR)/gui/test/call_video_test.o \
                                    $(BUILD_DIR)/gui/call_video.o $(BUILD_DIR)/gui/call_screen.o $(BUILD_DIR)/gui/screen_feed.o \
                                    $(BUILD_DIR)/gui/camera_feed.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# This device's screen, captured, its lock, and the other end's looked at (sec 2182).
$(BUILD_DIR)/gui/test/screen_feed_test: $(BUILD_DIR)/gui/test/screen_feed_test.o \
                                     $(BUILD_DIR)/gui/screen_feed.o $(BUILD_DIR)/gui/screen_view.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# One line for the call that matters, carrying its media (sec 1238).
$(BUILD_DIR)/gui/test/call_bar_test: $(BUILD_DIR)/gui/test/call_bar_test.o $(BUILD_DIR)/gui/call_bar.o \
                                  $(BUILD_DIR)/gui/call_audio.o $(BUILD_DIR)/gui/call_opus.o \
                                  $(BUILD_DIR)/gui/call_video.o $(BUILD_DIR)/gui/call_screen.o \
                                  $(BUILD_DIR)/gui/screen_feed.o $(BUILD_DIR)/gui/screen_view.o \
                                  $(BUILD_DIR)/gui/camera_feed.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(OPUS_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# A screen shown in a call, one bar to another (sec 2182).
$(BUILD_DIR)/gui/test/call_screen_test: $(BUILD_DIR)/gui/test/call_screen_test.o $(BUILD_DIR)/gui/call_bar.o \
                                     $(BUILD_DIR)/gui/call_audio.o $(BUILD_DIR)/gui/call_opus.o \
                                     $(BUILD_DIR)/gui/call_video.o $(BUILD_DIR)/gui/call_screen.o \
                                     $(BUILD_DIR)/gui/screen_feed.o $(BUILD_DIR)/gui/screen_view.o \
                                     $(BUILD_DIR)/gui/camera_feed.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(OPUS_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# A picture from somebody else, and changed at random (sec 2196).
$(BUILD_DIR)/gui/test/picture_load_test: $(BUILD_DIR)/gui/test/picture_load_test.o \
                                      $(BUILD_DIR)/gui/call_video.o $(BUILD_DIR)/gui/call_screen.o \
                                      $(BUILD_DIR)/gui/screen_feed.o $(BUILD_DIR)/gui/camera_feed.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# A picture cut, turned and covered before it is sent (sec 2302).
$(BUILD_DIR)/gui/test/picture_edit_test: $(BUILD_DIR)/gui/test/picture_edit_test.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# This device looked for by another of its person's (sec 2183).
$(BUILD_DIR)/gui/test/ring_here_test: $(BUILD_DIR)/gui/test/ring_here_test.o $(BUILD_DIR)/gui/ring_here.o \
                                   $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(CAMERA_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -o $@
# That this device keeps where it is, said on its own screen (sec 2197).
$(BUILD_DIR)/gui/test/place_notice_test: $(BUILD_DIR)/gui/test/place_notice_test.o $(BUILD_DIR)/gui/place_notice.o \
                                      $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# What another program shares, sent to a conversation (sec 1257).
$(BUILD_DIR)/gui/test/share_view_test: $(BUILD_DIR)/gui/test/share_view_test.o \
                                    $(BUILD_DIR)/gui/share_view.o $(QTKIT_OBJS) $(SENT_COPY_OBJS) $(BUILD_DIR)/wire/generated/ogg.o \
                                    $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/call_view_test: $(BUILD_DIR)/gui/test/call_view_test.o \
                                      $(BUILD_DIR)/gui/call_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
$(BUILD_DIR)/gui/test/group_view_test: $(BUILD_DIR)/gui/test/group_view_test.o \
                                       $(BUILD_DIR)/gui/group_view.o $(BUILD_DIR)/gui/group_code_view.o $(BUILD_DIR)/gui/qr_view.o \
                                       $(BUILD_DIR)/qr/qr.o $(QTKIT_OBJS) $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@
# The location view measures from here with location/geo.c, so the maths
# library comes with it (sec 1093).
$(BUILD_DIR)/gui/test/location_view_test: $(BUILD_DIR)/gui/test/location_view_test.o \
                                       $(BUILD_DIR)/gui/location_view.o $(BUILD_DIR)/gui/estate_tree.o $(RPC_LINK_OBJS) \
                                       $(BUILD_DIR)/gui/compass_rose.o $(BUILD_DIR)/gui/heading_feed.o \
                                       $(BUILD_DIR)/location/geo.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(SENSORS_LIBS) $(QT_LIBS) $(LDFLAGS_GC) -lm -o $@
$(BUILD_DIR)/gui/test/objects_view_test: $(BUILD_DIR)/gui/test/objects_view_test.o \
                                      $(BUILD_DIR)/gui/objects_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

# The notes widget, against the real note verbs in the same process: its
# ask callback reaches node/notes.c, and local/client is the host's. sec 439.
# The retention rules on a widget, against a node of the test's own. sec 485.
# Through the typed client since sec 1258, so its objects too.
$(BUILD_DIR)/gui/test/retention_view_test: $(BUILD_DIR)/gui/test/retention_view_test.o \
                                      $(BUILD_DIR)/gui/retention_view.o \
                                      $(BUILD_DIR)/log/rules.o \
                                      $(BUILD_DIR)/log/retain.o \
                                      $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                      $(BUILD_DIR)/trust/trust.o \
                                      $(BUILD_DIR)/session/agree.o \
                                      $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                      $(BUILD_DIR)/ratchet/ratchet.o \
                                      $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

# The estate's governance on a widget, against a node of the test's own that
# answers each verb in the node's shape. sec 1023.
# Through the typed client since sec 1261, so its objects too.
$(BUILD_DIR)/gui/test/governance_view_test: $(BUILD_DIR)/gui/test/governance_view_test.o \
                                       $(BUILD_DIR)/gui/governance_view.o \
                                       $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                       $(BUILD_DIR)/trust/trust.o \
                                       $(BUILD_DIR)/session/agree.o \
                                       $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                       $(BUILD_DIR)/ratchet/ratchet.o \
                                       $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

$(BUILD_DIR)/gui/test/notebook_view_test: $(BUILD_DIR)/gui/test/notebook_view_test.o \
                                     $(BUILD_DIR)/gui/notebook_view.o $(QTKIT_OBJS) \
                                     $(BUILD_DIR)/local/client.o \
                                     $(BUILD_DIR)/local/socket.o \
                                     $(BUILD_DIR)/local/line.o \
                                     $(BUILD_DIR)/local/peer_linux.o \
                                     $(BUILD_DIR)/node/notes.o $(BUILD_DIR)/local/escape.o \
                                     $(NOTES_READ_OBJS) \
                                     $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                                     $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
                                     $(BUILD_DIR)/wire/generated/notes_local.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/notes/store.o \
                                     $(BUILD_DIR)/notes/view.o \
                                     $(BUILD_DIR)/notes/author.o \
                                     $(BUILD_DIR)/notes/purge.o \
                                     $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                                     $(BUILD_DIR)/notes/share.o \
                                     $(BUILD_DIR)/notes/received.o \
                                     $(BUILD_DIR)/notes/import.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/alarm.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o $(BUILD_DIR)/wire/generated/tzif.o $(JSON_WALK_OBJS) \
                                     $(BUILD_DIR)/contact/contact.o \
                                     $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                     $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                     $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                     $(BUILD_DIR)/session/box.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/chain/service.o \
                                     $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                     $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                     $(BUILD_DIR)/local/vocabulary.o \
                                     $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/session/agree.o \
                                     $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                     $(BUILD_DIR)/ratchet/ratchet.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(SENT_COPY_OBJS) $(BUILD_DIR)/wire/generated/ogg.o $(RPC_LINK_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The QR widget draws what qr/ encodes and calls nothing else. sec 161.
$(BUILD_DIR)/gui/test/qr_view_test: $(BUILD_DIR)/gui/test/qr_view_test.o \
                                     $(BUILD_DIR)/gui/qr_view.o \
                                     $(BUILD_DIR)/qr/qr.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The permissions view asks chain/authz.h its questions rather than answering
# them, so it links what answers. sec 165.
$(BUILD_DIR)/gui/test/authz_view_test: $(BUILD_DIR)/gui/test/authz_view_test.o \
                                     $(BUILD_DIR)/gui/authz_view.o \
                                     $(BUILD_DIR)/cli/authz_print.o \
                                     $(BUILD_DIR)/chain/authz.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The admission screen shows cli/peer_print's line and adds the group list,
# which the line can only count. sec 204.
$(BUILD_DIR)/gui/test/peer_view_test: $(BUILD_DIR)/gui/test/peer_view_test.o \
                                     $(BUILD_DIR)/gui/peer_view.o \
                                     $(BUILD_DIR)/cli/peer_print.o \
                                     $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/local/vocabulary.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The issuer list shows cli/manifest_print's line per issuer and adds the
# aggregate no single call to the printer can make. sec 226.
$(BUILD_DIR)/gui/test/manifest_view_test: \
	$(BUILD_DIR)/gui/test/manifest_view_test.o \
	$(BUILD_DIR)/gui/manifest_view.o \
	$(BUILD_DIR)/cli/manifest_print.o \
	$(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
	$(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
	$(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
	$(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# Who has acknowledged this subject. sec 228.
$(BUILD_DIR)/gui/test/ledger_view_test: \
	$(BUILD_DIR)/gui/test/ledger_view_test.o \
	$(BUILD_DIR)/gui/ledger_view.o \
	$(BUILD_DIR)/cli/ledger_print.o \
	$(BUILD_DIR)/record/ledger.o \
	$(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# One class against the link table, with a row per link. sec 248.
$(BUILD_DIR)/gui/test/sched_view_test: \
	$(BUILD_DIR)/gui/test/sched_view_test.o \
	$(BUILD_DIR)/gui/sched_view.o \
	$(BUILD_DIR)/cli/sched_print.o \
	$(BUILD_DIR)/sched/sched.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# What this host recovered of its own stored state. sec 254.
$(BUILD_DIR)/gui/test/persist_view_test: \
	$(BUILD_DIR)/gui/test/persist_view_test.o \
	$(BUILD_DIR)/gui/persist_view.o \
	$(BUILD_DIR)/cli/persist_print.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# The paths table shows cli/link_print's line and adds a row per link. sec 202.
$(BUILD_DIR)/gui/test/link_view_test: $(BUILD_DIR)/gui/test/link_view_test.o \
                                     $(BUILD_DIR)/gui/link_view.o \
                                     $(BUILD_DIR)/cli/link_print.o \
                                     $(LINK_OBJ) \
                                     $(BUILD_DIR)/sched/sched.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

# This host's legs, hosted over the typed client, sec 1210.
$(BUILD_DIR)/gui/test/leg_view_test: $(BUILD_DIR)/gui/test/leg_view_test.o \
                                    $(BUILD_DIR)/gui/leg_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

# The pairing screen is a code plus a fingerprint, so it links the encoder,
# the QR widget and the provisioning card's parsers. sec 171.
$(BUILD_DIR)/gui/test/provision_view_test: \
                                     $(BUILD_DIR)/gui/test/provision_view_test.o \
                                     $(BUILD_DIR)/gui/provision_view.o \
                                     $(BUILD_DIR)/cli/provision_print.o \
                                     $(BUILD_DIR)/gui/qr_view.o \
                                     $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                     $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/qr/qr.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It walks a journal for the row and shows the table's own state. sec 186.
$(BUILD_DIR)/gui/test/journal_view_test: \
                                     $(BUILD_DIR)/gui/test/journal_view_test.o \
                                     $(BUILD_DIR)/gui/journal_view.o \
                                     $(BUILD_DIR)/cli/journal_print.o \
                                     $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It asks a manifest state what it can and cannot say. sec 185.
$(BUILD_DIR)/gui/test/sync_view_test: \
                                     $(BUILD_DIR)/gui/test/sync_view_test.o \
                                     $(BUILD_DIR)/gui/sync_view.o \
                                     $(BUILD_DIR)/cli/sync_print.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It reads a state cell and walks for the tombstone. sec 184.
$(BUILD_DIR)/gui/test/state_view_test: \
                                     $(BUILD_DIR)/gui/test/state_view_test.o \
                                     $(BUILD_DIR)/gui/state_view.o \
                                     $(BUILD_DIR)/cli/state_print.o \
                                     $(BUILD_DIR)/state/state.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It walks a revocation store and mutates nothing. sec 182.
$(BUILD_DIR)/gui/test/revocation_view_test: \
                                     $(BUILD_DIR)/gui/test/revocation_view_test.o \
                                     $(BUILD_DIR)/gui/revocation_view.o \
                                     $(BUILD_DIR)/cli/revocation_print.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It reads a plan and a sweep job and mutates neither. sec 181.
$(BUILD_DIR)/gui/test/sweep_view_test: \
                                     $(BUILD_DIR)/gui/test/sweep_view_test.o \
                                     $(BUILD_DIR)/gui/sweep_view.o \
                                     $(BUILD_DIR)/cli/sweep_print.o \
                                     $(BUILD_DIR)/catalog/sweep.o \
                                     $(BUILD_DIR)/catalog/retention.o \
                                     $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It reads a spool and a scheduler and mutates neither. sec 179.
$(BUILD_DIR)/gui/test/transfer_view_test: \
                                     $(BUILD_DIR)/gui/test/transfer_view_test.o \
                                     $(BUILD_DIR)/gui/transfer_view.o \
                                     $(BUILD_DIR)/cli/transfer_print.o \
                                     $(BUILD_DIR)/spool/spool.o \
                                     $(BUILD_DIR)/spool/plan.o \
                                     $(BUILD_DIR)/spool/transfer.o \
                                     $(BUILD_DIR)/blob/blob.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

# It asks the chain and the revocation store their own questions, so it links
# both. sec 166.
$(BUILD_DIR)/gui/test/capability_view_test: \
                                     $(BUILD_DIR)/gui/test/capability_view_test.o \
                                     $(BUILD_DIR)/gui/capability_view.o \
                                     $(BUILD_DIR)/cli/capability_print.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/trust/trust.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@

ifdef CLI_ON
# The form is a front door to the CLI parser, so it links it. sec 164.
$(BUILD_DIR)/gui/test/config_view_test: $(BUILD_DIR)/gui/test/config_view_test.o \
                                     $(BUILD_DIR)/gui/config_view.o \
                                     $(BUILD_DIR)/cli/cli.o $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@
$(BUILD_DIR)/gui/test/keyboard_test: $(BUILD_DIR)/gui/test/keyboard_test.o \
                                     $(BUILD_DIR)/gui/config_view.o \
                                     $(BUILD_DIR)/cli/cli.o $(SOFTKEYS_OBJS) $(QTKIT_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) -o $@
endif
endif

$(BUILD_DIR)/claim/test/claim_file_test: $(BUILD_DIR)/claim/test/claim_file_test.o \
                                     $(BUILD_DIR)/claim/claim_file.o \
                                     $(BUILD_DIR)/claim/claim.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# blob/ links only constant_time -- it calls no other module, which is the
# shape sec 16 wanted: the tree and the sealing are arithmetic over bytes the
# caller supplies, and the crypto arrives through the two vtables.
$(BUILD_DIR)/blob/test/blob_test: $(BUILD_DIR)/blob/test/blob_test.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# blob/levels, sec 490: the tree a seeder keeps outside memory, checked
# against blob/'s own array builder.
$(BUILD_DIR)/blob/test/levels_test: $(BUILD_DIR)/blob/test/levels_test.o \
                                     $(BUILD_DIR)/blob/levels.o \
                                     $(BUILD_DIR)/blob/blob.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/blob/test/blob_fuzz: $(BUILD_DIR)/blob/test/blob_fuzz.o \
                                   $(BUILD_DIR)/blob/blob.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The fuzz harness. It runs a FIXED number of cases from a seeded generator
# -- argv[1] or its own default -- so `make test` terminates and a failing
# case is reproducible from the source alone. `make fuzz CASES=n` runs a
# longer campaign without editing anything.
$(BUILD_DIR)/chunk/test/reassembly_fuzz: $(BUILD_DIR)/chunk/test/reassembly_fuzz.o \
                                          $(BUILD_DIR)/chunk/reassembly.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE REASSEMBLY TABLE ON SITU'S CODE AGAINST THE ONE IT REPLACED, sec
# 1404: chunk/reassembly.c and chunk/test/reasm_ref.h, the old table kept
# header-only as the oracle, every answer compared.
$(BUILD_DIR)/chunk/test/reasm_agree_fuzz: $(BUILD_DIR)/chunk/test/reasm_agree_fuzz.o \
                                          $(BUILD_DIR)/chunk/reassembly.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

reasm-agree: $(BUILD_DIR)/chunk/test/reasm_agree_fuzz
	$(BUILD_DIR)/chunk/test/reasm_agree_fuzz

$(BUILD_DIR)/spool/test/message_fuzz: $(BUILD_DIR)/spool/test/message_fuzz.o \
                                      $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/authz_fuzz: $(BUILD_DIR)/chain/test/authz_fuzz.o \
                                   $(BUILD_DIR)/chain/authz.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/service_fuzz: $(BUILD_DIR)/chain/test/service_fuzz.o \
                                     $(BUILD_DIR)/chain/service.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/chain_store_fuzz: $(BUILD_DIR)/chain/test/chain_store_fuzz.o \
                                         $(BUILD_DIR)/chain/chain_store.o \
                                         $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                         $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                         $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/chain_fuzz: $(BUILD_DIR)/chain/test/chain_fuzz.o \
                                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The only binary that links four modules, because it is the only one testing
# something none of them owns: the ORDER sec 4.7 puts them in.
$(BUILD_DIR)/frame/test/receive_fuzz: $(BUILD_DIR)/frame/test/receive_fuzz.o \
                                       $(BUILD_DIR)/frame/freshness.o \
                                       $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                       $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                       $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                       $(BUILD_DIR)/chunk/reassembly.o \
                                       $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/frame/test/freshness_fuzz: $(BUILD_DIR)/frame/test/freshness_fuzz.o \
                                         $(BUILD_DIR)/frame/freshness.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The same objects as manifest_test, because this harness admits real signed
# manifests against a real revocation store rather than filling structs.
$(BUILD_DIR)/chain/test/manifest_fuzz: $(BUILD_DIR)/chain/test/manifest_fuzz.o \
                                        $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                        $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                        $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The persisted formats. sec 232: one encoding per blob, and every short
# prefix refused.
# Rendering a body: it stands between an issuer's bytes and a terminal, and
# escaping is what stops one entry forging a neighbour. sec 233.
$(BUILD_DIR)/log/test/log_fuzz: $(BUILD_DIR)/log/test/log_fuzz.o \
                                          $(BUILD_DIR)/log/log.o \
                                          $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                          $(BUILD_DIR)/record/journal.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The hop budget: the one field outside the authenticated region, so every
# byte it reads is one anybody on the path may choose. sec 233.
$(BUILD_DIR)/wire/test/relay_fuzz: $(BUILD_DIR)/wire/test/relay_fuzz.o \
                                          $(BUILD_DIR)/wire/relay.o \
                                          $(BUILD_DIR)/wire/generated/frame.o \
                                          $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A calendar event, and iCalendar in and out, sec 1626, with the
# recurrence and the zones it is walked and placed by.
$(BUILD_DIR)/pim/test/event_test: $(BUILD_DIR)/pim/test/event_test.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o \
                                  $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o \
                                  $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o \
                                  $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/tzif.o \
                                  $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The iCalendar and vCard readers and writers fuzzed at the byte, sec 1690.
$(BUILD_DIR)/pim/test/vcal_fuzz: $(BUILD_DIR)/pim/test/vcal_fuzz.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o \
                                 $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o \
                                 $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/item.o \
                                 $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/recur.o \
                                 $(BUILD_DIR)/pim/tz.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o \
                                 $(BUILD_DIR)/wire/generated/tzif.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A mail message read, sec 1635: the reader and its fuzz harness link it
# alone.
$(BUILD_DIR)/pim/test/mail_test: $(BUILD_DIR)/pim/test/mail_test.o $(BUILD_DIR)/pim/mail.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/pim/test/mail_fuzz: $(BUILD_DIR)/pim/test/mail_fuzz.o $(BUILD_DIR)/pim/mail.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A repeating event's occurrences, skipped, detached and split, fuzzed:
# sec 1688.
$(BUILD_DIR)/pim/test/ical_fuzz: $(BUILD_DIR)/pim/test/ical_fuzz.o $(BUILD_DIR)/pim/alarm.o \
                                 $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task.o \
                                 $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/item.o \
                                 $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o \
                                 $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/tzif.o \
                                 $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# When an event's or a task's alarm fires, sec 1630.
$(BUILD_DIR)/pim/test/alarm_test: $(BUILD_DIR)/pim/test/alarm_test.o $(BUILD_DIR)/pim/alarm.o \
                                  $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task.o \
                                  $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/item.o \
                                  $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o \
                                  $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/tzif.o \
                                  $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# An address-book entry, and vCard in and out, sec 1621.
$(BUILD_DIR)/pim/test/person_test: $(BUILD_DIR)/pim/test/person_test.o $(BUILD_DIR)/pim/person.o \
                                   $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/content_line.o \
                                   $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# An RRULE walked, sec 1619; a zone read from its TZif file, sec 1620.
$(BUILD_DIR)/pim/test/recur_test: $(BUILD_DIR)/pim/test/recur_test.o $(BUILD_DIR)/pim/recur.o \
                                  $(BUILD_DIR)/pim/content_line.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
$(BUILD_DIR)/pim/test/tz_test: $(BUILD_DIR)/pim/test/tz_test.o $(BUILD_DIR)/pim/tz.o \
                              $(BUILD_DIR)/wire/generated/tzif.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# vCard's and iCalendar's content lines, read and written once, sec 1617.
$(BUILD_DIR)/pim/test/content_line_test: $(BUILD_DIR)/pim/test/content_line_test.o \
                                         $(BUILD_DIR)/pim/content_line.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# JSON from outside (AcoustID, gpsd, Keep), framed and walked under
# mutation, sec 1613.
$(BUILD_DIR)/wire/test/json_fuzz: $(BUILD_DIR)/wire/test/json_fuzz.o $(JSON_WALK_OBJS) \
                                  $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/persist/test/persist_fuzz: $(BUILD_DIR)/persist/test/persist_fuzz.o \
                                          $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                          $(BUILD_DIR)/trust/trust.o \
                                          $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                          $(BUILD_DIR)/ratchet/ratchet.o \
                                          $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                          $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                          $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                          $(BUILD_DIR)/session/agree.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/chain/test/revocation_fuzz: $(BUILD_DIR)/chain/test/revocation_fuzz.o \
                                          $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                          $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                          $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links both halves, like split_test: this binary is what holds the
# splitter and the reassembler to the same contract over permutations.
$(BUILD_DIR)/chunk/test/roundtrip_fuzz: $(BUILD_DIR)/chunk/test/roundtrip_fuzz.o \
                                         $(BUILD_DIR)/chunk/split.o \
                                         $(BUILD_DIR)/chunk/reassembly.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/session/test/commitment_test: \
		$(BUILD_DIR)/session/test/commitment_test.o \
		$(BUILD_DIR)/session/commitment.o \
		$(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links peer.c only. peer_linux.c is the system half and holds no
# decisions, so the suite drives every one of them without a socket.
$(BUILD_DIR)/local/test/peer_test: $(BUILD_DIR)/local/test/peer_test.o \
                                    $(BUILD_DIR)/local/peer.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/local/test/peer_fuzz: $(BUILD_DIR)/local/test/peer_fuzz.o \
                                    $(BUILD_DIR)/local/peer.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The one test that links the system half. It needs no cooperating
# process: a socketpair has both ends here, so SO_PEERCRED reports us.
$(BUILD_DIR)/local/test/peer_linux_test: $(BUILD_DIR)/local/test/peer_linux_test.o \
                                          $(BUILD_DIR)/local/peer.o \
                                          $(BUILD_DIR)/local/peer_linux.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The bounded newline framer. It chooses no shape and links nothing else.
$(BUILD_DIR)/local/test/line_test: $(BUILD_DIR)/local/test/line_test.o \
                                    $(BUILD_DIR)/local/line.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The AF_UNIX listener, against a real socket in a temporary directory. It
# links peer.c and peer_linux.c because socket.c reads a peer's credentials
# off the accepted descriptor through fzn_peer_from_fd.
$(BUILD_DIR)/local/test/socket_test: $(BUILD_DIR)/local/test/socket_test.o \
                                      $(BUILD_DIR)/local/socket.o \
                                      $(BUILD_DIR)/local/peer.o \
                                      $(BUILD_DIR)/local/peer_linux.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The datagram transport, over real loopback sockets. Its test .o reads the
# generated frame size to pin FZN_UDP_DATAGRAM_MAX against it, so it takes the
# generated include path like the four wire tests; it links only udp.o.
$(BUILD_DIR)/net/test/udp_test.o: net/test/udp_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inet -Iwire/generated -c $< -o $@

$(BUILD_DIR)/net/test/udp_test: $(BUILD_DIR)/net/test/udp_test.o \
                                $(BUILD_DIR)/net/udp.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A store that goes on when its disk will not, and what goes first, sec 917.
$(BUILD_DIR)/persist/test/delta_test: $(BUILD_DIR)/persist/test/delta_test.o \
                                      $(BUILD_DIR)/persist/delta.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/verify_memo_test: $(BUILD_DIR)/node/test/verify_memo_test.o \
                                         $(BUILD_DIR)/node/verify_memo.o \
                                         $(BUILD_DIR)/wire/generated/verify_memo_record.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

SESSION_FRAME_TEST_OBJS := $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/constant_time/constant_time.o \
                           $(BUILD_DIR)/wire/generated/session_frame_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                           $(BUILD_DIR)/session/aead_monocypher.o \
                           $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o

$(BUILD_DIR)/wire/test/session_frame_test: $(BUILD_DIR)/wire/test/session_frame_test.o \
                                           $(SESSION_FRAME_TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/wire/test/session_frame_fuzz: $(BUILD_DIR)/wire/test/session_frame_fuzz.o \
                                           $(SESSION_FRAME_TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/challenge_mschap_test: $(BUILD_DIR)/node/test/challenge_mschap_test.o \
                                               $(BUILD_DIR)/node/challenge_mschap.o \
                                               $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/rate_test: $(BUILD_DIR)/node/test/rate_test.o $(BUILD_DIR)/node/rate.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# THE METRIC LAYER'S TABLE, sec 1055, its estimate held to link/'s by linking both.
$(BUILD_DIR)/node/test/metric_test: $(BUILD_DIR)/node/test/metric_test.o $(BUILD_DIR)/node/metric.o \
                                    $(LINK_OBJ) $(BUILD_DIR)/sched/sched.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/reach_test: $(BUILD_DIR)/node/test/reach_test.o $(BUILD_DIR)/node/reach.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A CALL'S MESSAGES HELD TO THEIR GOLDEN VECTORS, sec 1068: the test situc
# generates from node/call.situ and node/call.vectors, the bytes node/live.c
# wrote. It carries its own runner since situ's gen-tests stopped using cmocka
# (sec 1087): a C compiler and the situ runtime are all it needs.
$(BUILD_DIR)/wire/test/call_vectors: wire/generated/call_vectors.c wire/generated/call.c \
                                     wire/generated/situ.c $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/status_test: $(BUILD_DIR)/wire/test/status_test.o $(BUILD_DIR)/wire/status_message.o \
                                    $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A STATUS HELD TO ITS GOLDEN VECTORS, sec 1076, as a call's messages are.
$(BUILD_DIR)/wire/test/status_vectors: wire/generated/status_vectors.c wire/generated/status.c \
                                       wire/generated/situ.c $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# AN ADDRESS HELD TO ITS GOLDEN VECTORS, sec 1077 and 1081.
$(BUILD_DIR)/wire/test/address_vectors: wire/generated/address_vectors.c \
                                           wire/generated/address.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# EVERY CONVERSATION'S NEWEST LINE AND COUNT ON THE LOCAL LEG, sec 1155.
$(BUILD_DIR)/wire/test/messages_local_vectors: wire/generated/messages_local_vectors.c \
                                           wire/generated/messages_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THIS USER'S CONTACTS ON THE LOCAL LEG, sec 1162.
$(BUILD_DIR)/wire/test/contacts_local_vectors: wire/generated/contacts_local_vectors.c \
                                           wire/generated/contacts_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THIS USER'S GROUPS ON THE LOCAL LEG, sec 1170.
$(BUILD_DIR)/wire/test/groups_local_vectors: wire/generated/groups_local_vectors.c \
                                           wire/generated/groups_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE POSITIONS HELD, ON THE LOCAL LEG, sec 1171.
$(BUILD_DIR)/wire/test/streams_local_vectors: wire/generated/streams_local_vectors.c \
                                           wire/generated/streams_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE STICKER PACKS, ON THE LOCAL LEG, sec 1172.
$(BUILD_DIR)/wire/test/stickers_local_vectors: wire/generated/stickers_local_vectors.c \
                                           wire/generated/stickers_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE NOTES UNDER A PARENT, ON THE LOCAL LEG, sec 1191.
$(BUILD_DIR)/wire/test/notes_local_vectors: wire/generated/notes_local_vectors.c \
                                           wire/generated/notes_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE FORKS, ON THE LOCAL LEG, sec 1187.
$(BUILD_DIR)/wire/test/settings_local_vectors: wire/generated/settings_local_vectors.c \
                                           wire/generated/settings_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE CLOCKS THAT DISAGREE, ON THE LOCAL LEG, sec 1184.
$(BUILD_DIR)/wire/test/time_local_vectors: wire/generated/time_local_vectors.c \
                                           wire/generated/time_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# TASKS, ON THE LOCAL LEG, sec 2212.
$(BUILD_DIR)/wire/test/tasks_local_vectors: wire/generated/tasks_local_vectors.c \
                                            wire/generated/tasks_local.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/want_vectors: wire/generated/want_vectors.c \
                                           wire/generated/want.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/backup_file_vectors: wire/generated/backup_file_vectors.c \
                                            wire/generated/backup_file.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/file_catalog_row_vectors: wire/generated/file_catalog_row_vectors.c \
                                                 wire/generated/file_catalog_row.c wire/generated/situ.c \
                                                 $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/catalog_sync_vectors: wire/generated/catalog_sync_vectors.c \
                                             wire/generated/catalog_sync.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/catalog_journal_vectors: wire/generated/catalog_journal_vectors.c \
                                                wire/generated/catalog_journal.c wire/generated/situ.c \
                                                $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/draft_row_vectors: wire/generated/draft_row_vectors.c \
                                          wire/generated/draft_row.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/visited_row_vectors: wire/generated/visited_row_vectors.c \
                                            wire/generated/visited_row.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/ring_refusal_row_vectors: wire/generated/ring_refusal_row_vectors.c \
                                            wire/generated/ring_refusal_row.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/login1_reply_vectors: wire/generated/login1_reply_vectors.c \
                                          wire/generated/login1_reply.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/lost_row_vectors: wire/generated/lost_row_vectors.c \
                                          wire/generated/lost_row.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/rule_load_row_vectors: wire/generated/rule_load_row_vectors.c \
                                               wire/generated/rule_load_row.c wire/generated/situ.c \
                                               $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/opening_wire_vectors: wire/generated/opening_wire_vectors.c \
                                              wire/generated/opening_wire.c wire/generated/situ.c \
                                               $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/load_wire_vectors: wire/generated/load_wire_vectors.c \
                                          wire/generated/load_wire.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/metered_wire_vectors: wire/generated/metered_wire_vectors.c \
                                             wire/generated/metered_wire.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/age_wire_vectors: wire/generated/age_wire_vectors.c \
                                         wire/generated/age_wire.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/visit_wire_vectors: wire/generated/visit_wire_vectors.c \
                                           wire/generated/visit_wire.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/login_wire_vectors: wire/generated/login_wire_vectors.c \
                                           wire/generated/login_wire.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/search_wire_vectors: wire/generated/search_wire_vectors.c \
                                           wire/generated/search_wire.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE PERSIST BLOBS, generated, sec 1396.
$(BUILD_DIR)/wire/test/persist_wire_vectors: wire/generated/persist_wire_vectors.c \
                                            wire/generated/persist_wire.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE ESTATE'S MEMBERS, generated, sec 1394.
$(BUILD_DIR)/wire/test/members_wire_vectors: wire/generated/members_wire_vectors.c \
                                            wire/generated/members_wire.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE NOTES SYNC VOCABULARY, generated, sec 1392.
$(BUILD_DIR)/wire/test/sync_wire_vectors: wire/generated/sync_wire_vectors.c \
                                         wire/generated/sync_wire.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# RECONCILIATION'S MESSAGES, generated, sec 1389.
$(BUILD_DIR)/wire/test/reconcile_wire_vectors: wire/generated/reconcile_wire_vectors.c \
                                              wire/generated/reconcile_wire.c wire/generated/situ.c \
                                              $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CONTACT'S DEVICES, generated, sec 1386.
$(BUILD_DIR)/wire/test/contact_devices_wire_vectors: wire/generated/contact_devices_wire_vectors.c \
                                                    wire/generated/contact_devices_wire.c wire/generated/situ.c \
                                                    $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE SPOOL'S MESSAGES, generated, sec 1385.
$(BUILD_DIR)/wire/test/message_wire_vectors: wire/generated/message_wire_vectors.c \
                                            wire/generated/message_wire.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE JOURNAL'S EXCHANGE, generated, sec 1384.
$(BUILD_DIR)/wire/test/exchange_wire_vectors: wire/generated/exchange_wire_vectors.c \
                                             wire/generated/exchange_wire.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE PROVISIONING CARD, generated and linked to the hop, the prekey and the
# root add it carries, sec 1383.
$(BUILD_DIR)/wire/test/provision_record_vectors: wire/generated/provision_record_vectors.c \
                                                wire/generated/provision_record.c wire/generated/hop_record.c \
                                                wire/generated/prekey_record.c wire/generated/root_act_record.c \
                                                wire/generated/situ.c $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A NODE'S BUCKETS, ITEMS AND REFS, generated, sec 1382.
$(BUILD_DIR)/wire/test/buckets_row_vectors: wire/generated/buckets_row_vectors.c \
                                           wire/generated/buckets_row.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CONVERSATION LINE, ITS MARKS, READ POSITIONS AND CALLS, generated, sec 1380.
$(BUILD_DIR)/wire/test/line_record_vectors: wire/generated/line_record_vectors.c \
                                           wire/generated/line_record.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# CONVERSATION KEYS BETWEEN MEMBERS, generated, sec 1378.
$(BUILD_DIR)/wire/test/keys_wire_vectors: wire/generated/keys_wire_vectors.c \
                                         wire/generated/keys_wire.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A SCREEN SHOWN IN A CALL, generated, sec 2182.
$(BUILD_DIR)/wire/test/screen_wire_vectors: wire/generated/screen_wire_vectors.c \
                                         wire/generated/screen_wire.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHOM A GROUP'S LINE NAMES, generated, sec 2156.
$(BUILD_DIR)/wire/test/names_record_vectors: wire/generated/names_record_vectors.c \
                                         wire/generated/names_record.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# DELIVERY TO A CONTACT AND SETTLEMENT, generated, sec 1377.
$(BUILD_DIR)/wire/test/deliver_wire_vectors: wire/generated/deliver_wire_vectors.c \
                                            wire/generated/deliver_wire.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A NOTE'S META AND PAYLOAD, generated, sec 1374.
$(BUILD_DIR)/wire/test/note_row_vectors: wire/generated/note_row_vectors.c \
                                        wire/generated/note_row.c wire/generated/situ.c \
                                        $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# GATHERING A HOST'S LOG, generated, sec 1372.
$(BUILD_DIR)/wire/test/gather_wire_vectors: wire/generated/gather_wire_vectors.c \
                                           wire/generated/gather_wire.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# AN ERASURE PIECE, ITS CUT AND ITS RELEASE, generated, sec 1371.
$(BUILD_DIR)/wire/test/piece_wire_vectors: wire/generated/piece_wire_vectors.c \
                                          wire/generated/piece_wire.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CATALOGUE ATTRIBUTE, generated, sec 1370.
$(BUILD_DIR)/wire/test/attribute_row_vectors: wire/generated/attribute_row_vectors.c \
                                             wire/generated/attribute_row.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE ROOT SET'S RECORDS, generated, sec 1369.
$(BUILD_DIR)/wire/test/root_act_record_vectors: wire/generated/root_act_record_vectors.c \
                                               wire/generated/root_act_record.c wire/generated/situ.c \
                                               $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A ROSTER RECORD, its shape rules `when`s, generated, sec 1367.
$(BUILD_DIR)/wire/test/roster_record_vectors: wire/generated/roster_record_vectors.c \
                                             wire/generated/roster_record.c wire/generated/hop_record.c \
                                             wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CAPABILITY CHAIN, linked to the hop's unit, generated, sec 1366.
$(BUILD_DIR)/wire/test/chain_wire_vectors: wire/generated/chain_wire_vectors.c \
                                          wire/generated/chain_wire.c wire/generated/hop_record.c \
                                          wire/generated/situ.c $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A REVOCATION MANIFEST, its pairs written through the edit layer, generated, sec 1365.
$(BUILD_DIR)/wire/test/manifest_record_vectors: wire/generated/manifest_record_vectors.c \
                                               wire/generated/manifest_record.c wire/generated/situ.c \
                                               $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A REVOCATION AND AN ADMIN'S CONFIRMATION, a withdrawal's rules `when`s, generated, sec 1364.
$(BUILD_DIR)/wire/test/revocation_record_vectors: wire/generated/revocation_record_vectors.c \
                                                 wire/generated/revocation_record.c wire/generated/situ.c \
                                                 $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A TREE NODE'S BODY, generated, sec 1363.
$(BUILD_DIR)/wire/test/tree_row_vectors: wire/generated/tree_row_vectors.c \
                                        wire/generated/tree_row.c wire/generated/situ.c \
                                        $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A REQUEST'S CAUSE ENVELOPE, generated, sec 1362.
$(BUILD_DIR)/wire/test/cause_wire_vectors: wire/generated/cause_wire_vectors.c \
                                          wire/generated/cause_wire.c wire/generated/entry_record.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A LOG ENTRY, its words' letters and half a cause the schema's, generated, sec 1361.
$(BUILD_DIR)/wire/test/entry_record_vectors: wire/generated/entry_record_vectors.c \
                                            wire/generated/entry_record.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A KEY'S SUCCESSION, opened and written through the edit layer, generated, sec 1360.
$(BUILD_DIR)/wire/test/succession_record_vectors: wire/generated/succession_record_vectors.c \
                                                 wire/generated/succession_record.c wire/generated/situ.c \
                                                 $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/trusted_row_vectors: wire/generated/trusted_row_vectors.c \
                                            wire/generated/trusted_row.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/power_row_vectors: wire/generated/power_row_vectors.c \
                                          wire/generated/power_row.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/contact_pair_vectors: wire/generated/contact_pair_vectors.c \
                                             wire/generated/contact_pair.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/trusted_set_record_vectors: wire/generated/trusted_set_record_vectors.c \
                                                 wire/generated/trusted_set_record.c wire/generated/situ.c \
                                                 $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CAPABILITY HOP, opened and written through the edit layer, generated, sec 1359.
$(BUILD_DIR)/wire/test/hop_record_vectors: wire/generated/hop_record_vectors.c \
                                          wire/generated/hop_record.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A SIGNED RECORD, its sequence rules `when`s, generated, sec 1344.
$(BUILD_DIR)/wire/test/record_row_vectors: wire/generated/record_row_vectors.c \
                                          wire/generated/record_row.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A SETTING, its two shapes the arms its length selects, generated, sec 1342.
$(BUILD_DIR)/wire/test/setting_record_vectors: wire/generated/setting_record_vectors.c \
                                              wire/generated/setting_record.c wire/generated/situ.c \
                                              $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A PREKEY, written through the edit layer, generated, sec 1340.
$(BUILD_DIR)/wire/test/prekey_record_vectors: wire/generated/prekey_record_vectors.c \
                                             wire/generated/prekey_record.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CONTACT REQUEST, its card typed as a card, generated linked to the card's
# unit rather than copying it (situ's --linked), secs 1339, 1345.
$(BUILD_DIR)/wire/test/contact_request_record_vectors: wire/generated/contact_request_record_vectors.c \
                                                      wire/generated/contact_request_record.c \
                                                      wire/generated/contact_card_record.c \
                                                      wire/generated/situ.c $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# AN OPERATION JOURNAL'S ENTRY, generated, sec 1337.
$(BUILD_DIR)/wire/test/opjournal_row_vectors: wire/generated/opjournal_row_vectors.c \
                                             wire/generated/opjournal_row.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A POSITION FIX, absent fields zero by `when`, generated, sec 1336.
$(BUILD_DIR)/wire/test/fix_row_vectors: wire/generated/fix_row_vectors.c \
                                       wire/generated/fix_row.c wire/generated/situ.c \
                                       $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A ROUTING MANIFEST, its hops typed, generated, sec 1335.
$(BUILD_DIR)/wire/test/routing_record_vectors: wire/generated/routing_record_vectors.c \
                                              wire/generated/routing_record.c wire/generated/situ.c \
                                              $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A CONTACT CARD, its host held as a contact device entry, generated, sec 1334.
$(BUILD_DIR)/wire/test/contact_card_record_vectors: wire/generated/contact_card_record_vectors.c \
                                                   wire/generated/contact_card_record.c wire/generated/situ.c \
                                                   $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE VERIFIED SIGNATURES' FILE, generated, sec 1333.
$(BUILD_DIR)/wire/test/verify_memo_record_vectors: wire/generated/verify_memo_record_vectors.c \
                                                  wire/generated/verify_memo_record.c wire/generated/situ.c \
                                                  $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHERE THE STREAMS STOOD, generated, sec 2178.
$(BUILD_DIR)/wire/test/journal_place_record_vectors: wire/generated/journal_place_record_vectors.c \
                                                    wire/generated/journal_place_record.c wire/generated/situ.c \
                                                    $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHICH RECORDS ARE LOST, generated, sec 2178.
$(BUILD_DIR)/wire/test/journal_lost_record_vectors: wire/generated/journal_lost_record_vectors.c \
                                                    wire/generated/journal_lost_record.c wire/generated/situ.c \
                                                    $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHICH KEYS THE JOURNAL'S LINES WANT, generated, sec 2178.
$(BUILD_DIR)/wire/test/message_keys_record_vectors: wire/generated/message_keys_record_vectors.c \
                                                   wire/generated/message_keys_record.c wire/generated/situ.c \
                                                   $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE NAMES A STORE'S WALKS ASK FOR, generated, sec 2178.
$(BUILD_DIR)/wire/test/file_names_record_vectors: wire/generated/file_names_record_vectors.c \
                                          wire/generated/file_names_record.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE ROWS A START READS, generated, sec 2281.
$(BUILD_DIR)/wire/test/start_rows_record_vectors: wire/generated/start_rows_record_vectors.c \
                                          wire/generated/start_rows_record.c wire/generated/situ.c \
                                          $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A GROUP'S LINE IN TRANSIT, generated, sec 1326.
$(BUILD_DIR)/wire/test/group_line_wire_vectors: wire/generated/group_line_wire_vectors.c \
                                               wire/generated/group_line_wire.c wire/generated/situ.c \
                                               $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A GROUP'S ACT, its signer held as a contact device entry, generated, sec 1323.
$(BUILD_DIR)/wire/test/group_act_record_vectors: wire/generated/group_act_record_vectors.c \
                                                wire/generated/group_act_record.c wire/generated/situ.c \
                                                $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE SESSION FRAME'S HEAD AND ITS REPLAY WINDOW, generated, sec 1320.
$(BUILD_DIR)/wire/test/session_frame_wire_vectors: wire/generated/session_frame_wire_vectors.c \
                                                  wire/generated/session_frame_wire.c wire/generated/situ.c \
                                                  $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHEN A HOST WAS LAST HEARD FROM, the first stored row generated, sec 1313.
$(BUILD_DIR)/wire/test/heard_row_vectors: wire/generated/heard_row_vectors.c \
                                         wire/generated/heard_row.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHERE A HOST WAS LAST HEARD, sec 2218.
$(BUILD_DIR)/wire/test/last_way_row_vectors: wire/generated/last_way_row_vectors.c \
                                         wire/generated/last_way_row.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/person_picture_row_vectors: wire/generated/person_picture_row_vectors.c \
                                         wire/generated/person_picture_row.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/person_name_record_vectors: wire/generated/person_name_record_vectors.c \
                                         wire/generated/person_name_record.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/wire/test/group_code_record_vectors: wire/generated/group_code_record_vectors.c \
                                         wire/generated/group_code_record.c wire/generated/situ.c \
                                         $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE ONE SEARCH ON THE LOCAL LEG, sec 1293.
$(BUILD_DIR)/wire/test/search_local_vectors: wire/generated/search_local_vectors.c \
                                            wire/generated/search_local.c wire/generated/situ.c \
                                            $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE LINKS, ON THE LOCAL LEG, sec 1183.
$(BUILD_DIR)/wire/test/reach_local_vectors: wire/generated/reach_local_vectors.c \
                                           wire/generated/reach_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHAT THIS NODE HAS MOVED, ON THE LOCAL LEG, sec 1177.
$(BUILD_DIR)/wire/test/meter_local_vectors: wire/generated/meter_local_vectors.c \
                                           wire/generated/meter_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THIS USER'S MACHINES ON THE LOCAL LEG, sec 2001.
$(BUILD_DIR)/wire/test/machines_local_vectors: wire/generated/machines_local_vectors.c \
                                             wire/generated/machines_local.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# WHO MAY LOG IN, AND THE VISITS MADE, ON THE LOCAL LEG, sec 1737 and 1835.
$(BUILD_DIR)/wire/test/logins_local_vectors: wire/generated/logins_local_vectors.c \
                                           wire/generated/logins_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THIS HOST'S IDENTITY AND A JOIN'S APPROVAL, ON THE LOCAL LEG, sec 2002.
$(BUILD_DIR)/wire/test/identity_local_vectors: wire/generated/identity_local_vectors.c \
                                             wire/generated/identity_local.c wire/generated/situ.c \
                                             $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THIS ESTATE'S OTHER HOSTS, ON THE LOCAL LEG, sec 1176.
$(BUILD_DIR)/wire/test/members_local_vectors: wire/generated/members_local_vectors.c \
                                           wire/generated/members_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# THE LIBRARY, ON THE LOCAL LEG, sec 1174.
$(BUILD_DIR)/wire/test/files_local_vectors: wire/generated/files_local_vectors.c \
                                           wire/generated/files_local.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# NAMED OBJECTS ON THE LOCAL LEG HELD TO THEIR GOLDEN VECTORS, sec 1152.
$(BUILD_DIR)/wire/test/objects_vectors: wire/generated/objects_vectors.c \
                                           wire/generated/objects.c wire/generated/situ.c \
                                           $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

# A procedure called in binary on the local leg, sec 1411: node/rrpc_local.situ's
# golden vectors.
$(BUILD_DIR)/wire/test/rrpc_local_vectors: wire/generated/rrpc_local_vectors.c \
                                              wire/generated/rrpc_local.c wire/generated/situ.c \
                                              $(wildcard wire/generated/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(GEN_CFLAGS) -Iwire/generated $(filter %.c,$^) -o $@

$(BUILD_DIR)/node/test/guard_test: $(BUILD_DIR)/node/test/guard_test.o $(BUILD_DIR)/node/guard.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/unheard_test: $(BUILD_DIR)/node/test/unheard_test.o $(BUILD_DIR)/node/unheard.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/live_test: $(BUILD_DIR)/node/test/live_test.o $(BUILD_DIR)/node/live.o \
                                  $(BUILD_DIR)/wire/generated/call.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/fresh_test: $(BUILD_DIR)/node/test/fresh_test.o $(BUILD_DIR)/node/fresh.o \
                                   $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/session/commitment.o \
                                   $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/session/random.o \
                                   $(BUILD_DIR)/session/random_linux.o $(SESSION_FRAME_TEST_OBJS) $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/sessions_test: $(BUILD_DIR)/node/test/sessions_test.o \
                                      $(BUILD_DIR)/node/sessions.o $(SESSION_FRAME_TEST_OBJS) \
                                      $(BUILD_DIR)/session/agree_monocypher.o \
                                      $(BUILD_DIR)/session/random.o \
                                      $(BUILD_DIR)/session/random_linux.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/persist/test/cache_test: $(BUILD_DIR)/persist/test/cache_test.o \
                                      $(BUILD_DIR)/persist/cache.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/pressure_test: $(BUILD_DIR)/node/test/pressure_test.o \
                                      $(BUILD_DIR)/node/pressure.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/record/test/held_test: $(BUILD_DIR)/record/test/held_test.o \
                                    $(BUILD_DIR)/record/store_held.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A frame in pieces, sec 912. It links only what it tests.
$(BUILD_DIR)/net/test/bearer_test: $(BUILD_DIR)/net/test/bearer_test.o \
                                   $(BUILD_DIR)/net/bearer.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# FRAMES OVER TCP, sec 1898: both ends as processes, and when a node goes that way.
$(BUILD_DIR)/net/test/stream_test: $(BUILD_DIR)/net/test/stream_test.o $(BUILD_DIR)/net/stream.o \
                                   $(BUILD_DIR)/net/bearer.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
$(BUILD_DIR)/node/test/tcp_way_test: $(BUILD_DIR)/node/test/tcp_way_test.o $(BUILD_DIR)/node/tcp_way.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The node's access core, decided without a socket or a key. Its test .o
# needs -Inode for "node.h"; it links the authz stack because node_decide
# calls fzn_authz_decide, and local/peer.o for the group verdict.
$(BUILD_DIR)/node/test/node_test.o: node/test/node_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -c $< -o $@

$(BUILD_DIR)/node/test/node_test: $(BUILD_DIR)/node/test/node_test.o \
                                  $(BUILD_DIR)/node/node.o \
                                  $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/chain/authz.o \
                                  $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                  $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The local access methods over a real AF_UNIX stream, driven by a
# socketpair. Adds local/line.o for the framer and version/version.o for
# the status line, on top of node_test's set.
$(BUILD_DIR)/node/test/peer_persist_test.o: node/test/peer_persist_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -c $< -o $@

# A node's own identity, loaded or generated, over stub crypto and an
# in-memory store so it runs in every arrangement. sec 375.
$(BUILD_DIR)/node/test/identity_test: $(BUILD_DIR)/node/test/identity_test.o \
                                      $(BUILD_DIR)/node/identity.o \
                                      $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                      $(BUILD_DIR)/trust/trust.o \
                                      $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/ratchet/ratchet.o \
                                      $(BUILD_DIR)/session/agree.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A user's routing manifest, sec 611.
# A routing manifest and a time answer from a lying peer: sec 689's journey
# 4, reachability.
$(BUILD_DIR)/node/test/reachability_fuzz: $(BUILD_DIR)/node/test/reachability_fuzz.o \
                                          $(BUILD_DIR)/node/routing.o $(BUILD_DIR)/node/clocks.o \
                                          $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                          $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                          $(BUILD_DIR)/chain/sign_monocypher.o \
                                          $(BUILD_DIR)/session/hash_monocypher.o \
                                          $(BUILD_DIR)/monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
                                          $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A stream's query and answer, a fix and a gpsd line from a lying peer: sec
# 689's journey 5, location (sec 770).
$(BUILD_DIR)/node/test/location_fuzz: $(BUILD_DIR)/node/test/location_fuzz.o \
                                      $(BUILD_DIR)/node/streams.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                      $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/session/agree.o \
                                      $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o \
                                      $(BUILD_DIR)/location/location.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/location/tpv.o $(JSON_WALK_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact's estate from a lying host or member: its root's records, its
# estate items, the rows members pass on and a key's act log (secs 776-783).
$(BUILD_DIR)/node/test/estate_fuzz: $(BUILD_DIR)/node/test/estate_fuzz.o \
                                    $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                    $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                    $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/routing_test: $(BUILD_DIR)/node/test/routing_test.o \
                                     $(BUILD_DIR)/node/routing.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact's devices, sec 614.
$(BUILD_DIR)/node/test/contact_devices_test: $(BUILD_DIR)/node/test/contact_devices_test.o \
                                             $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                             $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                             $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact card, sec 617.
$(BUILD_DIR)/node/test/contact_card_test: $(BUILD_DIR)/node/test/contact_card_test.o \
                                          $(BUILD_DIR)/node/contact_card.o \
                                          $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                          $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                          $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact's card and request bent, sec 689's 1:1 chat journey.
$(BUILD_DIR)/node/test/card_fuzz: $(BUILD_DIR)/node/test/card_fuzz.o \
                                  $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                  $(BUILD_DIR)/node/contact_card.o \
                                  $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact request, sec 619.
$(BUILD_DIR)/node/test/contact_request_test: $(BUILD_DIR)/node/test/contact_request_test.o \
                                             $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                             $(BUILD_DIR)/node/contact_card.o \
                                             $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                             $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                             $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One contact introduced to another, sec 2284.
$(BUILD_DIR)/node/test/contact_meet_test: $(BUILD_DIR)/node/test/contact_meet_test.o \
                                             $(BUILD_DIR)/node/contact_meet.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                             $(BUILD_DIR)/node/contact_card.o \
                                             $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                             $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                             $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Joining a group by a code, sec 2270.
$(BUILD_DIR)/node/test/group_code_test: $(BUILD_DIR)/node/test/group_code_test.o \
                                             $(BUILD_DIR)/node/group_code.o $(BUILD_DIR)/wire/generated/group_code_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                             $(BUILD_DIR)/node/contact_card.o \
                                             $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                             $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                             $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A group's log, sec 626.
$(BUILD_DIR)/node/test/group_log_test: $(BUILD_DIR)/node/test/group_log_test.o \
                                       $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                       $(BUILD_DIR)/node/group_act.o \
                                       $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                       $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                       $(BUILD_DIR)/contact/contact.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A group's epochs, sec 627: real X25519, BLAKE2b and XChaCha20-Poly1305.
$(BUILD_DIR)/node/test/groups_test: $(BUILD_DIR)/node/test/groups_test.o \
                                    $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                    $(BUILD_DIR)/node/groups_binary.o $(BUILD_DIR)/wire/generated/groups_local.o \
                                    $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                    $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                    $(BUILD_DIR)/node/group_act.o \
                                    $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                    $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                    $(BUILD_DIR)/contact/contact.o $(BUILD_DIR)/session/box.o \
                                    $(BUILD_DIR)/session/agree_monocypher.o \
                                    $(BUILD_DIR)/session/hash_monocypher.o \
                                    $(BUILD_DIR)/session/aead_monocypher.o \
                                    $(BUILD_DIR)/session/random_linux.o \
                                    $(BUILD_DIR)/monocypher.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What a group's members send, fuzzed: an act and a sealed line, sec 817.
$(BUILD_DIR)/node/test/group_fuzz: $(BUILD_DIR)/node/test/group_fuzz.o \
                                   $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                   $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                   $(BUILD_DIR)/node/group_act.o \
                                   $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                   $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                   $(BUILD_DIR)/contact/contact.o $(BUILD_DIR)/session/box.o \
                                   $(BUILD_DIR)/session/agree_monocypher.o \
                                   $(BUILD_DIR)/session/hash_monocypher.o \
                                   $(BUILD_DIR)/session/aead_monocypher.o \
                                   $(BUILD_DIR)/session/random_linux.o \
                                   $(BUILD_DIR)/monocypher.o $(NODE_SERVE_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# App streams, sec 632.
$(BUILD_DIR)/node/test/streams_test: $(BUILD_DIR)/node/test/streams_test.o \
                                     $(BUILD_DIR)/node/streams.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                     $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/session/agree.o \
                                     $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/ratchet/ratchet.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The catalogue as a node's journal says it, sec 633.
$(BUILD_DIR)/node/test/node_catalog_test: $(BUILD_DIR)/node/test/node_catalog_test.o \
                                          $(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/node/catalog_search.o \
                                          $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                                          $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
                                          $(BUILD_DIR)/search/remote.o $(BUILD_DIR)/wire/generated/search_wire.o \
                                          $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The library in binary, sec 1174.
$(BUILD_DIR)/node/test/library_binary_test: $(BUILD_DIR)/node/test/library_binary_test.o \
                                            $(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o \
                                            $(BUILD_DIR)/node/catalog.o \
                                            $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o \
                                            $(BUILD_DIR)/wire/generated/files_local.o \
                                            $(BUILD_DIR)/wire/status_message.o \
                                            $(BUILD_DIR)/wire/generated/status.o \
                                            $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The references of the estate's files, sec 634.
$(BUILD_DIR)/node/test/file_refs_test: $(BUILD_DIR)/node/test/file_refs_test.o \
                                       $(BUILD_DIR)/node/file_refs.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host's store set aside and put back, sec 1883.
$(BUILD_DIR)/node/test/apart_test: $(BUILD_DIR)/node/test/apart_test.o $(BUILD_DIR)/node/apart.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A state directory copied out and wiped, sec 620.
$(BUILD_DIR)/node/test/state_dir_test: $(BUILD_DIR)/node/test/state_dir_test.o \
                                       $(BUILD_DIR)/node/state_dir.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Relaying's two tables, sec 622.
$(BUILD_DIR)/node/test/relay_test: $(BUILD_DIR)/node/test/relay_test.o \
                                   $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/net/udp.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Local subscribers told what changed, sec 609.
$(BUILD_DIR)/node/test/events_test: $(BUILD_DIR)/node/test/events_test.o \
                                    $(BUILD_DIR)/node/events.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# When this node last heard from each host, sec 601.
$(BUILD_DIR)/node/test/scratch_test: $(BUILD_DIR)/node/test/scratch_test.o $(BUILD_DIR)/node/scratch.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/heard_test: $(BUILD_DIR)/node/test/heard_test.o \
                                   $(BUILD_DIR)/node/heard.o $(BUILD_DIR)/wire/generated/heard_row.o \
                                   $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/peer_persist_test: \
                                   $(BUILD_DIR)/node/test/peer_persist_test.o \
                                   $(BUILD_DIR)/node/peer_persist.o \
                                   $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                   $(BUILD_DIR)/persist/persist_file.o \
                                   $(BUILD_DIR)/trust/trust.o \
                                   $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/ratchet/ratchet.o \
                                   $(BUILD_DIR)/session/agree.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Local permissions, sec 852.
# Who watches whose load, sec 1867: the messages and what is decided.
$(BUILD_DIR)/node/test/load_watch_test: $(BUILD_DIR)/node/test/load_watch_test.o $(BUILD_DIR)/node/load_watch.o \
                                        $(BUILD_DIR)/wire/generated/load_wire.o $(BUILD_DIR)/wire/generated/metered_wire.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A device made to ring, sec 2183: what each end decides.
$(BUILD_DIR)/node/test/ring_test: $(BUILD_DIR)/node/test/ring_test.o $(BUILD_DIR)/node/ring.o \
                                  $(BUILD_DIR)/node/guard.o $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# This machine's load, sec 1867: its own files and nothing else.
$(BUILD_DIR)/node/test/machine_load_test: $(BUILD_DIR)/node/test/machine_load_test.o $(BUILD_DIR)/node/machine_load.o $(BUILD_DIR)/node/nvidia_load.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/permit_test: $(BUILD_DIR)/node/test/permit_test.o \
                                    $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o \
                                    $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A staged change, its object and its holding, sec 873.
$(BUILD_DIR)/node/test/stage_test: $(BUILD_DIR)/node/test/stage_test.o \
                                   $(BUILD_DIR)/node/stage.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/local_test.o: node/test/local_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -c $< -o $@

$(BUILD_DIR)/node/test/local_test: $(BUILD_DIR)/node/test/local_test.o \
                                   $(BUILD_DIR)/node/local.o \
                                   $(BUILD_DIR)/node/node.o \
                                   $(BUILD_DIR)/local/peer.o \
                                   $(BUILD_DIR)/local/line.o \
                                   $(BUILD_DIR)/local/vocabulary.o \
                                   $(BUILD_DIR)/version/version.o \
                                   $(BUILD_DIR)/chain/authz.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The remote access method under real Monocypher primitives -- the same
# crypto object set sim/test/real_crypto_test links, plus the node and authz
# objects. Its .o takes -Inode for "remote.h" and the generated include path
# the seal reaches through.
$(BUILD_DIR)/node/test/remote_test.o: node/test/remote_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -Iwire/generated -c $< -o $@

$(BUILD_DIR)/node/test/remote_test: $(BUILD_DIR)/node/test/remote_test.o \
              $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o $(BUILD_DIR)/node/node.o \
              $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
              $(BUILD_DIR)/local/peer.o $(BUILD_DIR)/chain/authz.o \
              $(BUILD_DIR)/frame/freshness.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/wire/seal.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# fuzznetd's runtime -- fzn_node_run_once driven over a real listener without
# a fork. serve_test.o needs -Inode for "serve.h".
$(BUILD_DIR)/node/test/serve_test.o: node/test/serve_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -c $< -o $@

$(BUILD_DIR)/node/test/serve_test: $(BUILD_DIR)/node/test/serve_test.o \
                                   $(NODE_SERVE_OBJS) $(BUILD_DIR)/session/aead_monocypher.o \
                                   $(BUILD_DIR)/session/hash_monocypher.o \
                                   $(BUILD_DIR)/session/random_linux.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The replies a node keeps for a resent request, sec 737.
$(BUILD_DIR)/node/test/replies_test: $(BUILD_DIR)/node/test/replies_test.o \
                                     $(BUILD_DIR)/node/replies.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@


# Pairing under real primitives: two nodes built by node/identity, the
# pairing, the card accepted, and the node's own authorisation check over the
# result. The provision_test set plus identity, pair and peer_persist, and
# since sec 505 the journal each node carries its acts in.
# sec 376.
$(BUILD_DIR)/node/test/pair_test.o: node/test/pair_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -Iwire/generated -c $< -o $@

$(BUILD_DIR)/node/test/pair_test: $(BUILD_DIR)/node/test/pair_test.o \
              $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/node/apply.o \
              $(BUILD_DIR)/node/settings.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/node/siblings.o $(BUILD_DIR)/wire/generated/heard_row.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
              $(BUILD_DIR)/node/pair.o $(BUILD_DIR)/node/identity.o \
              $(BUILD_DIR)/node/roots.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/wire/generated/trusted_row.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/lost_row.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
              $(BUILD_DIR)/node/revoke.o $(BUILD_DIR)/node/admin.o $(BUILD_DIR)/wire/status_message.o \
              $(BUILD_DIR)/node/roster.o $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
              $(BUILD_DIR)/node/succession.o $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
              $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
              $(BUILD_DIR)/contact/contact.o \
              $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o $(BUILD_DIR)/node/group_act.o \
              $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
              $(BUILD_DIR)/log/rules.o \
              $(BUILD_DIR)/notes/share.o \
              $(BUILD_DIR)/notes/store.o \
              $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
              $(BUILD_DIR)/log/retain.o \
              $(BUILD_DIR)/node/received.o $(BUILD_DIR)/notes/received.o \
              $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/node/contact_card.o \
              $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/session/box.o \
              $(BUILD_DIR)/node/state_dir.o \
              $(BUILD_DIR)/node/apart.o $(BUILD_DIR)/node/handover.o \
              $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o \
              $(BUILD_DIR)/node/peer_persist.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
              $(BUILD_DIR)/node/provision.o $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o \
              $(BUILD_DIR)/node/node.o $(BUILD_DIR)/local/peer.o \
              $(BUILD_DIR)/node/serve.o $(BUILD_DIR)/node/ages.o $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/want.o $(BUILD_DIR)/node/sessions.o $(BUILD_DIR)/node/fresh.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/node/replies.o $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/node/asks.o $(BUILD_DIR)/node/talk.o $(BUILD_DIR)/node/events.o $(BUILD_DIR)/node/caller.o \
              $(BUILD_DIR)/node/local.o $(BUILD_DIR)/local/socket.o \
              $(BUILD_DIR)/local/peer_linux.o $(BUILD_DIR)/local/line.o \
              $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/net/udp.o \
              $(BUILD_DIR)/version/version.o \
              $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/chain/service.o \
              $(BUILD_DIR)/chain/authz.o $(BUILD_DIR)/frame/freshness.o \
              $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/wire/seal.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# fuzznet's own verbs answered by a node about itself, through the real local
# path: a socketpair, fzn_node_serve_local, and the client library reading a
# reply past the old 512 bound. pair_test's set plus the local path. sec 378.
$(BUILD_DIR)/node/test/admin_test.o: node/test/admin_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -Iwire/generated -c $< -o $@

$(BUILD_DIR)/node/test/admin_test: $(BUILD_DIR)/node/test/admin_test.o \
              $(FUZZNETD_JOURNAL_OBJS) \
              $(BUILD_DIR)/node/admin.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/local/client.o \
              $(BUILD_DIR)/node/contacts_binary.o $(BUILD_DIR)/wire/generated/contacts_local.o \
              $(BUILD_DIR)/node/settings.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/node/siblings.o $(BUILD_DIR)/wire/generated/heard_row.o $(BUILD_DIR)/node/apply.o \
              $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
              $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
              $(BUILD_DIR)/contact/contact.o \
              $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o $(BUILD_DIR)/node/group_act.o \
              $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
              $(BUILD_DIR)/log/rules.o \
              $(BUILD_DIR)/notes/share.o \
              $(BUILD_DIR)/notes/store.o \
              $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
              $(BUILD_DIR)/log/retain.o \
              $(BUILD_DIR)/node/received.o $(BUILD_DIR)/notes/received.o \
              $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/node/contact_card.o \
              $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/session/box.o \
              $(BUILD_DIR)/node/state_dir.o \
              $(BUILD_DIR)/node/apart.o $(BUILD_DIR)/node/handover.o \
              $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o \
              $(BUILD_DIR)/node/roots.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/wire/generated/trusted_row.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/lost_row.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
              $(BUILD_DIR)/node/revoke.o $(BUILD_DIR)/node/caller.o \
              $(BUILD_DIR)/node/roster.o $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
              $(BUILD_DIR)/node/succession.o $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
              $(BUILD_DIR)/node/serve.o $(BUILD_DIR)/node/ages.o $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/want.o $(BUILD_DIR)/node/sessions.o $(BUILD_DIR)/node/fresh.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/node/replies.o $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/node/asks.o $(BUILD_DIR)/node/events.o $(BUILD_DIR)/net/udp.o \
              $(BUILD_DIR)/local/socket.o $(BUILD_DIR)/local/peer_linux.o \
              $(BUILD_DIR)/node/pair.o $(BUILD_DIR)/node/identity.o \
              $(BUILD_DIR)/node/peer_persist.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
              $(BUILD_DIR)/node/provision.o $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o \
              $(BUILD_DIR)/node/node.o $(BUILD_DIR)/node/local.o \
              $(BUILD_DIR)/local/peer.o $(BUILD_DIR)/local/line.o \
              $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/version/version.o \
              $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/chain/service.o \
              $(BUILD_DIR)/chain/authz.o $(BUILD_DIR)/frame/freshness.o \
              $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/wire/seal.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/node_journal_test: $(BUILD_DIR)/node/test/node_journal_test.o \
                                     $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A START THAT READS WHAT IS NEW, sec 2178.
$(BUILD_DIR)/node/test/journal_place_test: $(BUILD_DIR)/node/test/journal_place_test.o \
                                      $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# TWO HOSTS RUNNING AS ONE, sec 1967.
$(BUILD_DIR)/node/test/twin_test: $(BUILD_DIR)/node/test/twin_test.o $(BUILD_DIR)/node/twin.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A restored host's own streams mended, sec 1764.
# ANOTHER'S STREAM FOLLOWED PAST A FORK, sec 1780.
$(BUILD_DIR)/node/test/fork_follow_test: $(BUILD_DIR)/node/test/fork_follow_test.o $(BUILD_DIR)/node/fork_follow.o \
                                         $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                         $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
# A host stopped at every one of its writes, sec 2178.
$(BUILD_DIR)/node/test/journal_stop_test: $(BUILD_DIR)/node/test/journal_stop_test.o $(BUILD_DIR)/node/mend.o \
                                  $(BUILD_DIR)/persist/persist_file.o $(PERSIST_OBJS) \
                                  $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@
$(BUILD_DIR)/node/test/mend_test: $(BUILD_DIR)/node/test/mend_test.o $(BUILD_DIR)/node/mend.o \
                                  $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The operation journal, sec 523: every write through the persist ops it
# wraps, entered in a journal of its own, and the state replayed from it.
$(BUILD_DIR)/node/test/opjournal_test: $(BUILD_DIR)/node/test/opjournal_test.o \
                                  $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Conversations in the journal, sec 526, under real Ed25519, BLAKE2b and
# XChaCha20-Poly1305: a stand-in AEAD would agree with whatever sealed it.
$(BUILD_DIR)/messages/test/messages_test: $(BUILD_DIR)/messages/test/messages_test.o \
                                  $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/log/retain.o \
                                  $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o \
                                  $(BUILD_DIR)/session/random.o \
                                  $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A node's conversations, sec 527: the verbs, absorbing, and keys carried
# between three devices, a hub among them.
$(BUILD_DIR)/node/test/messages_test: $(BUILD_DIR)/node/test/messages_test.o \
                                  $(BUILD_DIR)/node/messages.o $(BUILD_DIR)/wire/generated/deliver_wire.o $(BUILD_DIR)/wire/generated/keys_wire.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                  $(BUILD_DIR)/node/messages_binary.o $(BUILD_DIR)/wire/generated/messages_local.o \
                                  $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                  $(BUILD_DIR)/wire/generated/situ.o \
                                  $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/node/search.o $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/remote.o $(BUILD_DIR)/wire/generated/search_wire.o \
                                  $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
                                  $(BUILD_DIR)/node/search_binary.o $(BUILD_DIR)/wire/generated/search_local.o \
                                  $(BUILD_DIR)/log/retain.o \
                                  $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                  $(BUILD_DIR)/contact/contact.o \
                                  $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                  $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                  $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/session/box.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                  $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                  $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                  $(BUILD_DIR)/trust/trust.o \
                                  $(BUILD_DIR)/session/agree.o \
                                  $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                  $(BUILD_DIR)/ratchet/ratchet.o \
                                  $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/session/random.o \
                                  $(FUZZNETD_JOURNAL_OBJS) \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The journal applied to the subsystems, sec 503: pair_test's set, which
# node/revoke.o's admission pulls in, and the journal.
# What node/apply.c needs linked, and its tests with it: apply_test and
# reconcile_test (sec 551), which applies objects through the same context.
NODE_APPLY_LINK := $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/node/apply.o $(BUILD_DIR)/node/holdings.o \
                   $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                   $(BUILD_DIR)/node/settings.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/node/siblings.o $(BUILD_DIR)/wire/generated/heard_row.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
                   $(BUILD_DIR)/node/pair.o $(BUILD_DIR)/node/identity.o \
                   $(BUILD_DIR)/node/roots.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/wire/generated/trusted_row.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/lost_row.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                   $(BUILD_DIR)/node/revoke.o $(BUILD_DIR)/node/admin.o $(BUILD_DIR)/wire/status_message.o \
                   $(BUILD_DIR)/node/roster.o $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
                   $(BUILD_DIR)/node/succession.o $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
                   $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
                   $(BUILD_DIR)/contact/contact.o \
                   $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o $(BUILD_DIR)/node/group_act.o \
                   $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                   $(BUILD_DIR)/log/rules.o \
                   $(BUILD_DIR)/notes/share.o \
                   $(BUILD_DIR)/notes/store.o \
                   $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                   $(BUILD_DIR)/log/retain.o \
                   $(BUILD_DIR)/node/received.o $(BUILD_DIR)/notes/received.o \
              $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/node/contact_card.o \
              $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/session/box.o \
              $(BUILD_DIR)/node/state_dir.o \
              $(BUILD_DIR)/node/apart.o $(BUILD_DIR)/node/handover.o \
                   $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o \
                   $(BUILD_DIR)/node/peer_persist.o $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                   $(BUILD_DIR)/node/provision.o $(BUILD_DIR)/node/remote.o \
                   $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
                   $(BUILD_DIR)/node/node.o $(BUILD_DIR)/local/peer.o \
                   $(BUILD_DIR)/node/serve.o $(BUILD_DIR)/node/ages.o $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/want.o $(BUILD_DIR)/node/sessions.o $(BUILD_DIR)/node/fresh.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/node/replies.o $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/node/asks.o $(BUILD_DIR)/node/events.o $(BUILD_DIR)/node/caller.o \
                   $(BUILD_DIR)/node/local.o $(BUILD_DIR)/local/socket.o \
                   $(BUILD_DIR)/local/peer_linux.o $(BUILD_DIR)/local/line.o \
                   $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/net/udp.o \
                   $(BUILD_DIR)/version/version.o \
                   $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/chain/service.o \
                   $(BUILD_DIR)/chain/authz.o $(BUILD_DIR)/frame/freshness.o \
                   $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
                   $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
                   $(BUILD_DIR)/session/hash_monocypher.o \
                   $(BUILD_DIR)/session/aead_monocypher.o \
                   $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
                   $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
                   $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
                   $(BUILD_DIR)/session/random_linux.o \
                   $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
                   $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                   $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                   $(BUILD_DIR)/wire/seal.o \
                   $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)

# Who is in charge, by several hosts with real keys, sec 1868.
$(BUILD_DIR)/node/test/trusted_test: $(BUILD_DIR)/node/test/trusted_test.o $(NODE_APPLY_LINK) $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/call_link_test: $(BUILD_DIR)/node/test/call_link_test.o \
                                       $(BUILD_DIR)/node/call_link.o $(SESSION_FRAME_TEST_OBJS) \
                                       $(BUILD_DIR)/session/agree_monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/way_test: $(BUILD_DIR)/node/test/way_test.o $(BUILD_DIR)/node/way.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/power_test: $(BUILD_DIR)/node/test/power_test.o $(BUILD_DIR)/node/power.o \
                                   $(BUILD_DIR)/wire/generated/power_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(PERSIST_OBJS) $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(filter-out %.d,$(sort $^)) -o $@

$(BUILD_DIR)/node/test/contact_check_test: $(BUILD_DIR)/node/test/contact_check_test.o \
                                           $(BUILD_DIR)/node/contact_check.o $(BUILD_DIR)/wire/generated/contact_pair.o \
                                           $(BUILD_DIR)/wire/generated/situ.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/rule_test: $(BUILD_DIR)/node/test/rule_test.o \
                                  $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/client_test: $(BUILD_DIR)/node/test/client_test.o $(BUILD_DIR)/node/client.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/spare_test: $(BUILD_DIR)/node/test/spare_test.o $(BUILD_DIR)/node/spare.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/secret_test: $(BUILD_DIR)/node/test/secret_test.o $(BUILD_DIR)/node/secret.o \
                                    $(BUILD_DIR)/node/password_monocypher.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/apply_test: $(BUILD_DIR)/node/test/apply_test.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A device of this person's that shows who it is, sec 2380.
$(BUILD_DIR)/node/test/newcomer_test: $(BUILD_DIR)/node/test/newcomer_test.o $(BUILD_DIR)/node/newcomer.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Whether another host has everything here, sec 1883.
$(BUILD_DIR)/node/test/handover_test: $(BUILD_DIR)/node/test/handover_test.o $(BUILD_DIR)/node/handover.o \
                                      $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Where each host of the estate was last heard, sec 2218.
$(BUILD_DIR)/node/test/last_way_test: $(BUILD_DIR)/node/test/last_way_test.o \
                                   $(BUILD_DIR)/node/last_way.o $(BUILD_DIR)/wire/generated/last_way_row.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/person_picture_test: $(BUILD_DIR)/node/test/person_picture_test.o \
                                   $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/asker_room_test: $(BUILD_DIR)/node/test/asker_room_test.o $(BUILD_DIR)/node/asker_room.o $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/person_name_test: $(sort $(BUILD_DIR)/node/test/person_name_test.o \
                                   $(BUILD_DIR)/node/person_name.o $(BUILD_DIR)/wire/generated/person_name_record.o \
                                   $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/node/scratch.o $(NODE_APPLY_LINK))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A person's picture (sec 2225), held to the node's own rule for one.
$(BUILD_DIR)/gui/test/face_test: $(sort $(BUILD_DIR)/gui/test/face_test.o \
                              $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o \
                              $(NODE_APPLY_LINK) $(RPC_LINK_OBJS) $(QTKIT_OBJS))
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $^ $(QT_LIBS) $(LDFLAGS_GC) -o $@

$(BUILD_DIR)/node/test/reconcile_test: $(BUILD_DIR)/node/test/reconcile_test.o \
                                       $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A conversation's record bodies bent, sec 689's 1:1 chat journey.
$(BUILD_DIR)/messages/test/line_fuzz: $(BUILD_DIR)/messages/test/line_fuzz.o \
                                      $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/wire/generated/situ.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Keys carried between the user's devices through a lying member, sec
# 689's 1:1 chat journey.
$(BUILD_DIR)/node/test/keys_fuzz: $(BUILD_DIR)/node/test/keys_fuzz.o \
                                  $(BUILD_DIR)/node/messages.o $(BUILD_DIR)/wire/generated/deliver_wire.o $(BUILD_DIR)/wire/generated/keys_wire.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                  $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/log/retain.o \
                                  $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                  $(BUILD_DIR)/contact/contact.o \
                                  $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                  $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                  $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/session/box.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                  $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                  $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                  $(BUILD_DIR)/trust/trust.o \
                                  $(BUILD_DIR)/session/agree.o \
                                  $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                  $(BUILD_DIR)/ratchet/ratchet.o \
                                  $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/session/random.o \
                                  $(FUZZNETD_JOURNAL_OBJS) \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A contact's delivery through a lying contact, sec 689's 1:1 chat journey.
$(BUILD_DIR)/node/test/delivery_fuzz: $(BUILD_DIR)/node/test/delivery_fuzz.o \
                                  $(BUILD_DIR)/node/messages.o $(BUILD_DIR)/wire/generated/deliver_wire.o $(BUILD_DIR)/wire/generated/keys_wire.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                  $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                  $(BUILD_DIR)/log/retain.o \
                                  $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                                  $(BUILD_DIR)/contact/contact.o \
                                  $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                                  $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                  $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                  $(BUILD_DIR)/session/box.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                  $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                  $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                  $(BUILD_DIR)/trust/trust.o \
                                  $(BUILD_DIR)/session/agree.o \
                                  $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                  $(BUILD_DIR)/ratchet/ratchet.o \
                                  $(BUILD_DIR)/local/vocabulary.o \
                                  $(BUILD_DIR)/local/peer.o \
                                  $(BUILD_DIR)/session/random.o \
                                  $(FUZZNETD_JOURNAL_OBJS) \
                                  $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                  $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The estate's members and its reconciliation through a lying peer, sec
# 689's estate journey.
$(BUILD_DIR)/node/test/members_fuzz: $(BUILD_DIR)/node/test/members_fuzz.o \
                                     $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
                                     $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/reconcile_fuzz: $(BUILD_DIR)/node/test/reconcile_fuzz.o \
                                       $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/reconcile_talk_fuzz: $(BUILD_DIR)/node/test/reconcile_talk_fuzz.o \
                                            $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The envelopes round another host's request, and an ask whose answer may be wide, sec 2131.
$(BUILD_DIR)/node/test/ask_wide_fuzz: $(BUILD_DIR)/node/test/ask_wide_fuzz.o $(BUILD_DIR)/node/rrpc_binary.o \
                                      $(BUILD_DIR)/wire/generated/rrpc_local.o $(BUILD_DIR)/wire/status_message.o \
                                      $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/log/capture.o \
                                      $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                                      $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                      $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The estate's acts through the one door they arrive by, sec 700.
$(BUILD_DIR)/node/test/votes_fuzz: $(BUILD_DIR)/node/test/votes_fuzz.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Append-only kinds by bucket, and their exchange, sec 564.
$(BUILD_DIR)/node/test/buckets_test: $(BUILD_DIR)/node/test/buckets_test.o \
                                     $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host's records, sec 814: a setting its host signs about itself, kept in
# the records kind of the buckets.
# THE LIBRARY'S DUPLICATES, sec 1704: the trump order, and groups found from
# made prints, 20,000 pictures among them. Pure: no decoder is called.
# DUPLICATES OVER PLAIN FOLDERS, sec 1788: sec 1704's prints, finder and
# trump order over trees no library holds, removing nothing. Its own program,
# so the client archive's users do not link FFmpeg for it.
$(BUILD_DIR)/fuzznet-duplicates: $(BUILD_DIR)/tool/duplicates_in.o $(BUILD_DIR)/node/duplicates.o \
                                 $(BUILD_DIR)/media/picture_print.o $(BUILD_DIR)/media/picture_part.o \
                                 $(BUILD_DIR)/media/fingerprint.o $(BUILD_DIR)/media/decode.o $(BUILD_DIR)/media/av.o $(MEDIA_TAGS_OBJS) $(JSON_WALK_OBJS) \
                                 $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ $(MEDIA_LOAD_LIBS) -lm -o $@
$(BUILD_DIR)/node/test/duplicates_test: $(BUILD_DIR)/node/test/duplicates_test.o $(BUILD_DIR)/node/duplicates.o \
                                       $(BUILD_DIR)/media/picture_print.o $(BUILD_DIR)/media/fingerprint.o \
                                       $(BUILD_DIR)/media/av.o $(JSON_WALK_OBJS) $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ $(MEDIA_LOAD_LIBS) -lm -o $@
$(BUILD_DIR)/node/test/records_test: $(BUILD_DIR)/node/test/records_test.o \
                                     $(BUILD_DIR)/node/records.o $(BUILD_DIR)/node/objects.o \
                                     $(BUILD_DIR)/node/objects_binary.o $(BUILD_DIR)/node/hostup.o $(BUILD_DIR)/node/wake.o $(BUILD_DIR)/node/alarms.o $(BUILD_DIR)/node/named.o \
                                     $(BUILD_DIR)/wire/generated/objects.o $(BUILD_DIR)/wire/status_message.o \
                                     $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/node/rate.o \
                                     $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                     $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
                                     $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/local/escape.o \
                                     $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                     $(BUILD_DIR)/log/capture.o \
                                     $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
# A task done once, by the best host and then by the next, sec 2212.
$(BUILD_DIR)/node/test/tasks_test: $(BUILD_DIR)/node/test/tasks_test.o \
                                     $(BUILD_DIR)/node/task.o $(BUILD_DIR)/node/tasks.o $(BUILD_DIR)/node/responsible.o $(BUILD_DIR)/hex/hex.o $(BUILD_DIR)/node/records.o \
                                   $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/node/rate.o \
                                     $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                     $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
                                     $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/local/escape.o \
                                     $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                     $(BUILD_DIR)/log/capture.o \
                                     $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# `fuzznet task-*` against a node played by the test, sec 2212.
$(BUILD_DIR)/cli/test/task_cli_test: $(BUILD_DIR)/cli/test/task_cli_test.o $(BUILD_DIR)/cli/task_cli.o \
                                     $(BUILD_DIR)/local/rpc_encoding.o $(BUILD_DIR)/hex/hex.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A profile: who may change what, and what an update keeps, sec 908.
$(BUILD_DIR)/node/test/presets_test: $(BUILD_DIR)/node/test/presets_test.o $(BUILD_DIR)/node/presets.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A client's own file, sec 908.
$(BUILD_DIR)/local/test/client_config_test: $(BUILD_DIR)/local/test/client_config_test.o \
                                            $(BUILD_DIR)/local/client_config.o $(BUILD_DIR)/node/presets.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# An invite: its text, its boxes' contents and a host's table, sec 896.
$(BUILD_DIR)/node/test/invite_test: $(BUILD_DIR)/node/test/invite_test.o $(BUILD_DIR)/node/invite.o \
                                    $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host found by a device that knows nothing of it, sec 1288.
$(BUILD_DIR)/node/test/offer_test: $(BUILD_DIR)/node/test/offer_test.o $(BUILD_DIR)/node/offer.o \
                                   $(BUILD_DIR)/node/invite.o $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The ports a host listens on, sec 1289.
$(BUILD_DIR)/net/test/ports_test: $(BUILD_DIR)/net/test/ports_test.o $(BUILD_DIR)/net/ports.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What was decided while hosts were apart, sec 895.
$(BUILD_DIR)/node/test/decisions_test: $(BUILD_DIR)/node/test/decisions_test.o \
                                     $(BUILD_DIR)/node/decisions.o $(BUILD_DIR)/node/decisions_binary.o \
                                     $(BUILD_DIR)/wire/generated/settings_local.o $(BUILD_DIR)/wire/status_message.o \
                                     $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/node/records.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                     $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
                                     $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/local/escape.o \
                                     $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                     $(BUILD_DIR)/log/capture.o \
                                     $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A value changed by the estate's k, sec 909.
$(BUILD_DIR)/node/test/votes_test: $(BUILD_DIR)/node/test/votes_test.o \
                                     $(BUILD_DIR)/node/votes.o \
                                     $(BUILD_DIR)/node/records.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                     $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/state/scope.o \
                                     $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/local/escape.o \
                                     $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                     $(BUILD_DIR)/log/capture.o \
                                     $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Who is responsible for a key, sec 820.
$(BUILD_DIR)/node/test/responsible_test: $(BUILD_DIR)/node/test/responsible_test.o \
                                         $(BUILD_DIR)/node/responsible.o $(BUILD_DIR)/local/escape.o \
                                         $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# An item as erasure-coded pieces on disk, sec 595.
$(BUILD_DIR)/node/test/pieces_test: $(BUILD_DIR)/node/test/pieces_test.o \
                                    $(BUILD_DIR)/node/pieces.o $(BUILD_DIR)/wire/generated/piece_wire.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                    $(BUILD_DIR)/chunk/erasure.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Erasure-coded pieces as bucket items, placed one to a host, sec 597.
# A piece a lying peer hands over, and the rebuild that reads it: sec 689's
# journey 3, retention and logs.
$(BUILD_DIR)/node/test/pieces_fuzz: $(BUILD_DIR)/node/test/pieces_fuzz.o \
                                    $(BUILD_DIR)/node/pieces.o $(BUILD_DIR)/wire/generated/piece_wire.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/chunk/erasure.o \
                                    $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                    $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/piece_buckets_test: $(BUILD_DIR)/node/test/piece_buckets_test.o \
                                           $(BUILD_DIR)/node/piece_buckets.o $(BUILD_DIR)/hex/hex.o \
                                           $(BUILD_DIR)/node/pieces.o $(BUILD_DIR)/wire/generated/piece_wire.o \
                                           $(BUILD_DIR)/chunk/erasure.o \
                                           $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host's packed log segments as bucket items, sec 571.
$(BUILD_DIR)/node/test/log_buckets_test: $(BUILD_DIR)/node/test/log_buckets_test.o \
                                         $(BUILD_DIR)/node/log_buckets.o \
                                         $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o \
                                         $(BUILD_DIR)/log/copy.o $(BUILD_DIR)/log/pack.o $(BUILD_DIR)/log/thin.o \
                                         $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(NODE_APPLY_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(ZSTD_LIBS)

# The node's notes, the model and the verbs over it. sec 431.
FUZZNETD_NOTES_OBJS := $(BUILD_DIR)/node/notes.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/notes/store.o \
                       $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                       $(BUILD_DIR)/notes/view.o $(BUILD_DIR)/notes/author.o \
                       $(BUILD_DIR)/notes/purge.o $(BUILD_DIR)/notes/import.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/alarm.o $(BUILD_DIR)/pim/recur.o $(BUILD_DIR)/pim/tz.o $(BUILD_DIR)/wire/generated/tzif.o \
                       $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                       $(BUILD_DIR)/notes/share.o $(BUILD_DIR)/notes/received.o \
                       $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                       $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o

# The note-text shelf fuzznetd carries where spool files are built. sec 424.
FUZZNETD_SHELF_OBJS := $(BUILD_DIR)/node/shelf.o $(BUILD_DIR)/node/files.o \
                       $(if $(STICKERS_ON),$(BUILD_DIR)/node/stickers.o $(BUILD_DIR)/search/search.o $(BUILD_DIR)/node/stickers_binary.o) \
                       $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                       $(BUILD_DIR)/blob/levels.o $(BUILD_DIR)/notes/text.o \
                       $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/spool/spool_file.o \
                       $(BUILD_DIR)/spool/spool.o $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                       $(BUILD_DIR)/spool/plan.o $(BUILD_DIR)/spool/transfer.o \
                       $(BUILD_DIR)/blob/blob.o \
                       $(BUILD_DIR)/file_catalog/sync.o $(BUILD_DIR)/file_catalog/version.o \
                       $(BUILD_DIR)/wire/generated/catalog_sync.o $(BUILD_DIR)/wire/generated/file_catalog_row.o \
                       $(BUILD_DIR)/file_catalog/journal.o $(BUILD_DIR)/wire/generated/catalog_journal.o

# The fuzznetd daemon. Its main() is in node/, so the pattern rule resolves
# "serve.h" without -Inode. FUZZNETD_LINK is everything but that main: the
# node as a call (sec 670), which another daemon's main links too.
FUZZNETD_LINK = $(BUILD_DIR)/node/daemon.o $(BUILD_DIR)/node/call_link.o $(BUILD_DIR)/node/contact_check.o $(BUILD_DIR)/wire/generated/contact_pair.o $(BUILD_DIR)/node/power.o $(BUILD_DIR)/wire/generated/power_row.o $(BUILD_DIR)/node/way.o $(BUILD_DIR)/node/tcp_way.o $(BUILD_DIR)/node/schema_files.o $(BUILD_DIR)/net/stream.o $(BUILD_DIR)/node/spare.o $(BUILD_DIR)/node/secret.o $(BUILD_DIR)/node/client.o $(BUILD_DIR)/node/machine_load.o $(BUILD_DIR)/node/nvidia_load.o $(BUILD_DIR)/node/load_watch.o $(BUILD_DIR)/node/ring.o $(BUILD_DIR)/wire/generated/load_wire.o $(BUILD_DIR)/wire/generated/metered_wire.o $(if $(RECORD_STORE_FILE_ON),$(BUILD_DIR)/node/mend.o $(BUILD_DIR)/node/fork_follow.o $(BUILD_DIR)/node/twin.o) $(BUILD_DIR)/node/backup_file.o $(BUILD_DIR)/wire/generated/backup_file.o $(BUILD_DIR)/node/drafts.o $(BUILD_DIR)/wire/generated/draft_row.o $(BUILD_DIR)/node/visited.o $(BUILD_DIR)/wire/generated/visited_row.o $(BUILD_DIR)/wire/generated/ring_refusal_row.o $(BUILD_DIR)/node/auth.o $(BUILD_DIR)/node/auth_wire.o $(BUILD_DIR)/wire/generated/login_wire.o $(BUILD_DIR)/node/challenge_mschap.o $(BUILD_DIR)/node/password_monocypher.o $(BUILD_DIR)/device/device.o $(MEDIA_TAGS_OBJS) $(MEDIA_SOUND_OBJS) $(BUILD_DIR)/node/duplicates.o \
              $(BUILD_DIR)/persist/delta.o $(BUILD_DIR)/persist/cache.o $(if $(PERSIST_FILE_ON),$(BUILD_DIR)/persist/file_names.o $(BUILD_DIR)/persist/start_rows.o) $(BUILD_DIR)/node/verify_memo.o $(BUILD_DIR)/node/pressure.o $(BUILD_DIR)/node/live.o $(BUILD_DIR)/node/reach.o $(BUILD_DIR)/node/metric.o \
              $(BUILD_DIR)/node/guard.o $(BUILD_DIR)/node/unheard.o $(BUILD_DIR)/node/newcomer.o $(BUILD_DIR)/net/bearer.o $(BUILD_DIR)/location/location.o \
              $(BUILD_DIR)/location/tpv.o $(JSON_WALK_OBJS) $(BUILD_DIR)/location/gpsd.o $(NODE_SERVE_OBJS) \
              $(LINK_OBJ) $(BUILD_DIR)/sched/sched.o \
              $(BUILD_DIR)/node/identity.o $(BUILD_DIR)/node/pair.o \
              $(BUILD_DIR)/node/roots.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/wire/generated/trusted_row.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/lost_row.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
              $(BUILD_DIR)/node/admin.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/node/revoke.o \
              $(BUILD_DIR)/node/roster.o $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
              $(BUILD_DIR)/node/succession.o $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
              $(BUILD_DIR)/contact/contact.o \
              $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o $(BUILD_DIR)/node/group_act.o \
              $(BUILD_DIR)/node/streams.o $(if $(CATALOG_ON),$(BUILD_DIR)/node/catalog.o $(BUILD_DIR)/node/catalog_search.o) \
              $(if $(CATALOG_ON),$(BUILD_DIR)/node/library_binary.o $(BUILD_DIR)/node/library_log.o $(BUILD_DIR)/node/space.o) \
              $(BUILD_DIR)/node/stage.o \
              $(BUILD_DIR)/node/file_refs.o \
              $(if $(CATALOG_ON),$(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o) \
              $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
              $(BUILD_DIR)/log/rules.o \
              $(BUILD_DIR)/node/received.o \
              $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o \
              $(BUILD_DIR)/node/provision.o $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/chain/service.o \
              $(BUILD_DIR)/cli/cli.o \
              $(BUILD_DIR)/session/agree_monocypher.o \
              $(FUZZNETD_NOTES_OBJS) \
              $(if $(SPOOL_FILE_ON),$(FUZZNETD_SHELF_OBJS)) \
              $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/node/apply.o \
              $(BUILD_DIR)/node/holdings.o $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/wire/generated/reconcile_wire.o \
              $(BUILD_DIR)/node/settings.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/node/siblings.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
              $(BUILD_DIR)/node/messages.o $(BUILD_DIR)/wire/generated/deliver_wire.o $(BUILD_DIR)/wire/generated/keys_wire.o $(BUILD_DIR)/node/messages_binary.o $(BUILD_DIR)/node/contacts_binary.o \
              $(BUILD_DIR)/node/groups_binary.o \
              $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o $(BUILD_DIR)/node/search.o $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/remote.o $(BUILD_DIR)/node/offer.o $(BUILD_DIR)/node/visit.o $(BUILD_DIR)/wire/generated/visit_wire.o \
              $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
              $(BUILD_DIR)/node/search_binary.o $(BUILD_DIR)/wire/generated/search_local.o \
              $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/log/retain.o \
              $(BUILD_DIR)/node/file_holds.o $(BUILD_DIR)/node/attachments.o \
              $(BUILD_DIR)/node/records.o $(BUILD_DIR)/node/objects.o $(BUILD_DIR)/node/objects_binary.o $(BUILD_DIR)/node/task.o $(BUILD_DIR)/node/tasks.o $(BUILD_DIR)/node/tasks_binary.o $(BUILD_DIR)/wire/generated/tasks_local.o $(BUILD_DIR)/node/hostup.o $(BUILD_DIR)/node/hostup_user.o $(BUILD_DIR)/node/wake.o $(BUILD_DIR)/node/login1.o $(BUILD_DIR)/node/netman.o $(BUILD_DIR)/node/metered.o $(BUILD_DIR)/node/root_index.o $(BUILD_DIR)/wire/generated/login1_reply.o $(BUILD_DIR)/node/alarms.o $(BUILD_DIR)/node/named.o $(BUILD_DIR)/node/rrpc_binary.o $(BUILD_DIR)/wire/generated/rrpc_local.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/node/decisions.o $(BUILD_DIR)/node/decisions_binary.o $(BUILD_DIR)/node/invite.o $(BUILD_DIR)/node/presets.o $(BUILD_DIR)/node/votes.o $(BUILD_DIR)/node/responsible.o \
              $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
              $(BUILD_DIR)/node/meter.o $(BUILD_DIR)/node/meter_binary.o $(BUILD_DIR)/node/sync_load.o $(BUILD_DIR)/fault/fault.o \
              $(BUILD_DIR)/node/rule_load.o $(BUILD_DIR)/wire/generated/rule_load_row.o $(BUILD_DIR)/node/rule_budget.o \
              $(BUILD_DIR)/node/opening.o $(BUILD_DIR)/wire/generated/opening_wire.o \
              $(BUILD_DIR)/log/view.o $(BUILD_DIR)/node/log_list.o $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/node/clocks_binary.o \
              $(if $(LOG_FILE_ON),,$(BUILD_DIR)/log/ring.o) \
              $(if $(LOG_FILE_ON),$(BUILD_DIR)/log/logger.o $(BUILD_DIR)/log/ring.o \
                $(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o) \
              $(if $(LOG_PACK_ON),$(BUILD_DIR)/log/pack.o $(BUILD_DIR)/log/thin.o $(BUILD_DIR)/log/copy.o \
                $(BUILD_DIR)/node/log_buckets.o $(BUILD_DIR)/node/pieces.o $(BUILD_DIR)/wire/generated/piece_wire.o \
                $(BUILD_DIR)/node/piece_buckets.o $(BUILD_DIR)/hex/hex.o $(BUILD_DIR)/chunk/erasure.o) \
              $(BUILD_DIR)/node/heard.o $(BUILD_DIR)/wire/generated/heard_row.o $(BUILD_DIR)/node/last_way.o $(BUILD_DIR)/wire/generated/last_way_row.o $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o $(BUILD_DIR)/node/person_name.o $(BUILD_DIR)/wire/generated/person_name_record.o $(BUILD_DIR)/node/asker_room.o $(BUILD_DIR)/node/group_code.o $(BUILD_DIR)/wire/generated/group_code_record.o $(BUILD_DIR)/node/contact_meet.o $(BUILD_DIR)/node/routing.o \
              $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/node/contact_card.o \
              $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/session/box.o \
              $(BUILD_DIR)/node/state_dir.o \
              $(BUILD_DIR)/node/apart.o $(BUILD_DIR)/node/handover.o \
              $(BUILD_DIR)/local/client.o $(BUILD_DIR)/claim/claim.o \
              $(if $(CLAIM_FILE_ON),$(BUILD_DIR)/claim/claim_file.o) \
              $(MONO_OBJS) $(FLOG_OBJS)
$(BUILD_DIR)/fuzznetd: $(BUILD_DIR)/node/fuzznetd.o $(FUZZNETD_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@ $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) $(MEDIA_SOUND_LIBS)

# A DAEMON WITH AN EXTENSION, sec 673: a main of its own calling
# fzn_daemon_main with options and verbs fuzznet does not have, as fzpd
# will. Built by `livecheck`, which runs it, and by nothing else.
EXT_DAEMON := $(if $(FUZZNETD),$(BUILD_DIR)/node/test/ext_daemon)

# THE SMALLEST HOST, sec 912: what a device runs, and all it links, as a board
# would link it plus a system random source. The bridge beside it is a program
# a person runs where a radio is plugged in, so it has a target of its own and
# is in no default build; `livecheck` builds both. DEVICE_CORE_OBJS is the list
# `device-size` measures.
BRIDGE := $(if $(FUZZNETD),$(BUILD_DIR)/fuzznet-bridge)
DEVICE_SIM := $(if $(FUZZNETD),$(BUILD_DIR)/device/test/device_sim)
DEVICE_CORE_OBJS := $(BUILD_DIR)/device/device.o $(BUILD_DIR)/net/bearer.o \
                    $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/wire/session_frame.o \
                    $(BUILD_DIR)/session/commitment.o \
                    $(BUILD_DIR)/session/random.o $(BUILD_DIR)/session/aead_monocypher.o \
                    $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o \
                    $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)

.PHONY: bridge device-check
bridge: $(BUILD_DIR)/fuzznet-bridge

# WHAT A BOARD BUILDS, compiled as a board would: freestanding, no system header
# but the compiler's own and tool/freestanding/string.h, so an include of a socket
# or of stdio in anything a device links fails here and not on somebody's bench.
DEVICE_BOARD_SRCS := device/device.c net/bearer.c wire/seal.c wire/session_frame.c session/commitment.c \
                     session/random.c session/aead_monocypher.c \
                     session/hash_monocypher.c constant_time/constant_time.c
device-check:
	@mkdir -p $(BUILD_DIR)/device-check
	@for f in $(DEVICE_BOARD_SRCS); do \
		$(CC) -std=c11 -Os -ffreestanding -nostdinc \
		      -isystem "$$($(CC) -print-file-name=include)" -Itool/freestanding \
		      -I$(MONOCYPHER_DIR)/src -Iwire/generated -I. \
		      -c $$f -o $(BUILD_DIR)/device-check/$$(basename $$f .c).o || exit 1; \
	done
	@echo "device-check: $(words $(DEVICE_BOARD_SRCS)) sources build with no system header"

$(BUILD_DIR)/fuzznet-bridge: $(BUILD_DIR)/net/bridge.o $(BUILD_DIR)/net/bearer.o \
                             $(BUILD_DIR)/net/udp.o $(BUILD_DIR)/version/version.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@

$(BUILD_DIR)/device/test/device_sim: $(BUILD_DIR)/device/test/device_sim.o $(DEVICE_CORE_OBJS) \
                                     $(BUILD_DIR)/session/random_linux.o $(BUILD_DIR)/net/udp.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@

$(BUILD_DIR)/device/test/device_test: $(BUILD_DIR)/device/test/device_test.o $(DEVICE_CORE_OBJS) \
                                      $(BUILD_DIR)/session/random_linux.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
# THE DAEMON AS A CONSUMER LINKS IT, sec 907: every object of fuzznetd but its
# main, so a program with a main of its own links `fzn_daemon_main` without
# reading this file's variables. `make daemon-flags` prints what to compile and
# link with, and `make daemon-link-check` links a main from those alone.
$(BUILD_DIR)/libfuzznetd.a: $(FUZZNETD_LINK)
	@mkdir -p $(dir $@)
	@rm -f $@
	$(AR) rcs $@ $(sort $(filter %.o,$^))

.PHONY: daemon-lib daemon-flags daemon-link-check
daemon-lib: $(BUILD_DIR)/libfuzznetd.a

daemon-flags:
	@echo "FZN_DAEMON_CFLAGS=-I$(abspath .) -I$(abspath node) -I$(abspath wire/generated)"
	@echo "FZN_DAEMON_LIBS=$(abspath $(BUILD_DIR)/libfuzznetd.a) $(LDFLAGS_GC) $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) $(MEDIA_SOUND_LIBS)"

daemon-link-check: $(BUILD_DIR)/libfuzznetd.a
	@tool/daemon_link_check.sh "$(CC)" "$(MAKE)"

# THE TYPED CLIENT AS A CONSUMER LINKS IT, sec 1418: the objects every view
# and test here links for `fzn_rpc_` (RPC_LINK_OBJS) and what they call, as
# one archive, so a
# tray or a CLI links the client without copying a source list -- raidcfgd's
# went 147 symbols stale on one pin move. `make client-flags` prints what to
# compile and link with, and `make client-link-check` links a program from
# those alone. Link this or `daemon-lib`, not both: they share objects.
# AND WHAT THOSE CALL, sec 1422: RPC_LINK_OBJS is what this tree's views and
# tests link beside their own objects, so it is not closed -- the card's
# provision.o calls the chain, the prekey and the trust, and an archive of
# it alone left raidcfgd's GUI with fourteen undefined symbols while
# client-link-check, pulling none of them, passed. Found by linking the
# whole archive and adding what it named until it named nothing; the check
# links it whole now.
# THE NODE'S COMMAND LINE, sec 1583: what `fzn_node_cli_main` calls beyond
# the typed client -- a note's items and the settings schema's words, with
# the generated layouts each reads, which an archive linked without
# --gc-sections asks for.
NODE_CLI_OBJS := $(BUILD_DIR)/term/term_gfx.o $(BUILD_DIR)/term/sticker_draw.o $(BUILD_DIR)/cli/node_cli.o $(BUILD_DIR)/cli/deploy.o $(BUILD_DIR)/cli/task_cli.o $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/pim/person_vcard.o $(BUILD_DIR)/pim/event_ical.o $(BUILD_DIR)/pim/task_ical.o $(BUILD_DIR)/pim/ical.o $(BUILD_DIR)/pim/content_line.o $(BUILD_DIR)/state/schema.o \
                 $(BUILD_DIR)/wire/generated/note_row.o $(BUILD_DIR)/wire/generated/settings_registry.o \
                 $(BUILD_DIR)/term/sent_smaller.o
# A PHOTOGRAPH SENT SMALLER, sec 1794: over libjpeg-turbo where the decoder is
# built (PNG_ON) and the library found (JPEG_ON); else its place alone taken out.
$(BUILD_DIR)/term/sent_smaller.o: CPPFLAGS += $(if $(PNG_ON),$(JPEG_CFLAGS))
# A VOICE MESSAGE READ AND HEARD, sec 1778: a terminal client plays one with
# these, the reader alone needing nothing, the decoder FFmpeg, which only a
# program that calls it links -- FZN_CLIENT_VOICE_LIBS in `client-flags`.
MEDIA_CLIENT_OBJS := $(BUILD_DIR)/media/voice.o $(BUILD_DIR)/media/voice_decode.o \
                     $(BUILD_DIR)/wire/generated/ogg.o
# AND WHAT A FILE SAYS OF WHERE IT WAS TAKEN, sec 1779: `file-send` sends a
# copy without it, as the window does.
MEDIA_CLIENT_OBJS += $(MEDIA_TAGS_OBJS) $(BUILD_DIR)/media/placeless.o
CLIENT_LIB_EXTRA := $(BUILD_DIR)/wire/generated/contact_card_record.o \
                    $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/contact/contact.o \
                    $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/chain/chain.o \
                    $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/prekey/prekey.o \
                    $(BUILD_DIR)/wire/generated/prekey_record.o \
                    $(BUILD_DIR)/wire/generated/root_act_record.o \
                    $(BUILD_DIR)/wire/generated/chain_wire.o \
                    $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/chain/manifest.o \
                    $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                    $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/record/record.o \
                    $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/state/setting.o \
                    $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/session/agree.o \
                    $(BUILD_DIR)/wire/generated/manifest_record.o $(BUILD_DIR)/ratchet/ratchet.o \
                    $(BUILD_DIR)/wire/generated/record_row.o \
                    $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/state/scope.o \
                    $(BUILD_DIR)/wire/generated/setting_record.o \
                    $(NODE_CLI_OBJS) $(PNG_OBJS) $(JPEG_OBJS) $(MEDIA_CLIENT_OBJS)
$(BUILD_DIR)/libfuzznet-client.a: $(RPC_LINK_OBJS) $(CLIENT_LIB_EXTRA) $(MONO_OBJS) $(FLOG_OBJS)
	@mkdir -p $(dir $@)
	@rm -f $@
	$(AR) rcs $@ $(sort $(filter %.o,$^))

.PHONY: client-lib client-flags client-link-check threadcheck
# EVERY STATIC A CALL WRITES, ITS THREAD'S OWN, sec 2090: read from the
# objects a view links, so one a macro or a generated file declares is not
# missed. Part of `test`, with local/test/rpc_threads_test beside it.
threadcheck: $(RPC_LINK_OBJS)
	@python3 tool/thread_check.py $(RPC_LINK_OBJS)
client-lib: $(BUILD_DIR)/libfuzznet-client.a

# `fuzznet`, THE NODE'S COMMAND LINE under fuzznet's own name (sec 1583): the
# face with nothing of its own, linked from the client archive alone, as a
# consumer's is. Not in a bare `make`: a consumer ships it under its name.
.PHONY: fuzznet-cli
fuzznet-cli: $(BUILD_DIR)/fuzznet
# THE FILE CATALOG, sec 2049: its versions, the scan and the restore, over
# node/files for the bytes -- with what node/files links, as files_test has it.
FILE_CATALOG_OBJS := $(BUILD_DIR)/file_catalog/version.o $(BUILD_DIR)/file_catalog/scan.o \
                     $(BUILD_DIR)/file_catalog/restore.o $(BUILD_DIR)/wire/generated/file_catalog_row.o \
                     $(BUILD_DIR)/file_catalog/sync.o $(BUILD_DIR)/wire/generated/catalog_sync.o \
                     $(BUILD_DIR)/file_catalog/journal.o $(BUILD_DIR)/wire/generated/catalog_journal.o \
                     $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                     $(BUILD_DIR)/node/files.o \
                     $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o \
                     $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/blob/levels.o \
                     $(BUILD_DIR)/spool/spool_file.o $(BUILD_DIR)/spool/spool.o \
                     $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                     $(BUILD_DIR)/spool/plan.o $(BUILD_DIR)/spool/transfer.o \
                     $(BUILD_DIR)/contact/contact.o \
                     $(BUILD_DIR)/node/groups.o $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o \
                     $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                     $(BUILD_DIR)/node/group_act.o $(BUILD_DIR)/wire/generated/group_act_record.o $(BUILD_DIR)/wire/generated/group_line_wire.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/routing_record.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                     $(BUILD_DIR)/session/box.o \
                     $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                     $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                     $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                     $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/session/agree.o \
                     $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/ratchet/ratchet.o \
                     $(BUILD_DIR)/local/vocabulary.o $(BUILD_DIR)/local/peer.o \
                     $(BUILD_DIR)/blob/blob.o $(BUILD_DIR)/constant_time/constant_time.o \
                     $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/session/aead_monocypher.o \
                     $(BUILD_DIR)/session/random.o $(BUILD_DIR)/session/random_linux.o \
                     $(BUILD_DIR)/monocypher.o $(BUILD_DIR)/wire/generated/situ.o

$(BUILD_DIR)/fuzznet: $(BUILD_DIR)/tool/fuzznet_main.o \
                      $(if $(SPOOL_FILE_ON),$(BUILD_DIR)/cli/catalog_cli.o $(FILE_CATALOG_OBJS)) \
                      $(BUILD_DIR)/libfuzznet-client.a
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@ $(if $(PNG_ON),$(JPEG_LIBS)) -lm

# WHAT A YEAR'S STORE COSTS THE CLIENT (sec 2007): each call a window makes,
# timed and its requests counted, for tool/live_year.py. A measuring tool.
# A PROGRAM WITH ONE FAULT, for `livecheck-san` to see reported (sec 2128).
$(BUILD_DIR)/tool/san_control: $(BUILD_DIR)/tool/san_control.o
	$(CC) $(CFLAGS) $^ -o $@

YEAR_PROBE := $(BUILD_DIR)/tool/year_probe
$(YEAR_PROBE): $(BUILD_DIR)/tool/year_probe.o $(BUILD_DIR)/libfuzznet-client.a
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@ $(if $(PNG_ON),$(JPEG_LIBS)) -lm

client-flags:
	@echo "FZN_CLIENT_CFLAGS=-I$(abspath .) -I$(abspath wire/generated)"
	@echo "FZN_CLIENT_LIBS=$(abspath $(BUILD_DIR)/libfuzznet-client.a) $(LDFLAGS_GC) -pthread -lm"
	@echo "FZN_CLIENT_VOICE_LIBS=$(MEDIA_DECODE_LIBS)"
	@echo "FZN_CLIENT_PICTURE_LIBS=$(JPEG_LIBS)"

client-link-check: $(BUILD_DIR)/libfuzznet-client.a
	@tool/client_link_check.sh "$(CC)" "$(MAKE)"

$(BUILD_DIR)/node/test/ext_daemon: $(BUILD_DIR)/node/test/ext_daemon.o $(FUZZNETD_LINK)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS_GC) $^ -o $@ $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) $(MEDIA_SOUND_LIBS)

# Provisioning the remote hop end to end under real Monocypher primitives:
# the same crypto set remote_test links, plus provision/provision.o for the
# card and net/udp.o for the real datagram.
$(BUILD_DIR)/node/test/provision_test.o: node/test/provision_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Inode -Iwire/generated -c $< -o $@

$(BUILD_DIR)/node/test/provision_test: $(BUILD_DIR)/node/test/provision_test.o \
              $(BUILD_DIR)/node/provision.o $(BUILD_DIR)/node/serve.o $(BUILD_DIR)/node/ages.o $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/want.o $(BUILD_DIR)/node/sessions.o $(BUILD_DIR)/node/fresh.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/node/replies.o $(BUILD_DIR)/node/relay.o $(BUILD_DIR)/node/asks.o $(BUILD_DIR)/node/events.o \
              $(BUILD_DIR)/node/caller.o \
              $(BUILD_DIR)/node/local.o $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o \
              $(BUILD_DIR)/node/node.o $(BUILD_DIR)/local/socket.o \
              $(BUILD_DIR)/local/peer.o $(BUILD_DIR)/local/peer_linux.o \
              $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/vocabulary.o \
              $(BUILD_DIR)/chunk/split.o $(BUILD_DIR)/chunk/reassembly.o \
              $(BUILD_DIR)/net/udp.o \
              $(BUILD_DIR)/version/version.o $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
              $(BUILD_DIR)/frame/freshness.o \
              $(BUILD_DIR)/chain/sign_monocypher.o $(BUILD_DIR)/monocypher-ed25519.o \
              $(BUILD_DIR)/session/hash_monocypher.o \
              $(BUILD_DIR)/session/aead_monocypher.o \
              $(BUILD_DIR)/session/agree_monocypher.o $(BUILD_DIR)/monocypher.o \
              $(BUILD_DIR)/session/session.o $(BUILD_DIR)/session/agree.o \
              $(BUILD_DIR)/session/commitment.o $(BUILD_DIR)/session/random.o \
              $(BUILD_DIR)/session/random_linux.o \
              $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/ratchet/ratchet.o \
              $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
              $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
              $(BUILD_DIR)/chain/authz.o $(BUILD_DIR)/wire/seal.o \
              $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Four tests read situ's output and need the generated include path, so each
# has its own compile rule rather than the pattern's. This comment said "the
# only test" until there were three of them, and three until tamper_test
# arrived -- which is the one that reads a generated header nothing else
# includes, `wire/generated/frame_tamper.h`.
$(BUILD_DIR)/wire/test/generated_test.o: wire/test/generated_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

$(BUILD_DIR)/wire/test/constants_test.o: wire/test/constants_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

# Links peer and vocabulary, which is the seam it tests. It linked four
# modules until local/line.c and local/socket.c moved to raidcfgd.
$(BUILD_DIR)/local/test/admit_test: $(BUILD_DIR)/local/test/admit_test.o \
                                     $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/local/peer_linux.o \
                                     $(BUILD_DIR)/local/vocabulary.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/local/test/vocabulary_fuzz: $(BUILD_DIR)/local/test/vocabulary_fuzz.o \
                                          $(BUILD_DIR)/local/vocabulary.o \
                                          $(BUILD_DIR)/local/peer.o \
                                          $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/local/test/client_test: $(BUILD_DIR)/local/test/client_test.o \
                                     $(BUILD_DIR)/local/client.o \
                                     $(BUILD_DIR)/local/vocabulary.o \
                                     $(BUILD_DIR)/local/socket.o \
                                     $(BUILD_DIR)/local/line.o \
                                     $(BUILD_DIR)/local/peer.o \
                                     $(BUILD_DIR)/local/peer_linux.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/local/test/escape_test: $(BUILD_DIR)/local/test/escape_test.o \
                                     $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The registry of remote request heads against its owners, sec 674:
# constants only, so it links nothing but itself.
$(BUILD_DIR)/node/test/types_test: $(BUILD_DIR)/node/test/types_test.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A position fix, sec 676.
$(BUILD_DIR)/location/test/location_test: $(BUILD_DIR)/location/test/location_test.o \
                                          $(BUILD_DIR)/location/location.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# gpsd's link, against a stand-in on loopback, sec 678.
$(BUILD_DIR)/location/test/gpsd_test: $(BUILD_DIR)/location/test/gpsd_test.o \
                                      $(BUILD_DIR)/location/gpsd.o $(BUILD_DIR)/location/tpv.o $(JSON_WALK_OBJS) \
                                      $(BUILD_DIR)/location/location.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A sticker pack and a reference as a contact sends them, sec 809.
$(BUILD_DIR)/sticker/test/sticker_fuzz: $(BUILD_DIR)/sticker/test/sticker_fuzz.o \
                                        $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A sticker pack, its spec and a reference, sec 680.
$(BUILD_DIR)/sticker/test/sticker_test: $(BUILD_DIR)/sticker/test/sticker_test.o \
                                        $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What holds a file, and the attachment rules over a conversation's files,
# sec 795.
$(BUILD_DIR)/node/test/attachments_test: $(BUILD_DIR)/node/test/attachments_test.o \
                                         $(BUILD_DIR)/node/attachments.o \
                                         $(BUILD_DIR)/node/file_holds.o \
                                         $(BUILD_DIR)/messages/attachment.o \
                                         $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/log/retain.o \
                                         $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/log/capture.o \
                                         $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What takes space: a store in a directory of its own counted in steps, sec 2301.
$(BUILD_DIR)/node/test/space_test: $(BUILD_DIR)/node/test/space_test.o \
                                   $(BUILD_DIR)/node/space.o \
                                   $(BUILD_DIR)/node/attachments.o \
                                   $(BUILD_DIR)/node/file_holds.o \
                                   $(BUILD_DIR)/messages/attachment.o \
                                   $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/log/retain.o \
                                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/log/capture.o \
                                   $(BUILD_DIR)/session/hash_monocypher.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A file sent in a conversation, as a contact writes it: sec 689's journey 2,
# the input sec 794 added.
$(BUILD_DIR)/messages/test/attachment_fuzz: $(BUILD_DIR)/messages/test/attachment_fuzz.o \
                                            $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/messages/reply.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A file sent in a conversation, its reference fuzznet's, sec 794.
$(BUILD_DIR)/messages/test/attachment_test: $(BUILD_DIR)/messages/test/attachment_test.o \
                                            $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/messages/reply.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One search over every store, sec 1287: the engine and the words.
# A PICTURE IN A TERMINAL, sec 1584: what the terminal can draw and each
# tier's encoder, pure functions over a captured stream.
$(BUILD_DIR)/term/test/term_gfx_test: $(BUILD_DIR)/term/test/term_gfx_test.o $(BUILD_DIR)/term/term_gfx.o \
                                      $(BUILD_DIR)/term/sticker_draw.o $(BUILD_DIR)/local/rpc_err.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/search/test/search_test: $(BUILD_DIR)/search/test/search_test.o \
                                      $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                                      $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o \
                                      $(BUILD_DIR)/facet/codec.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# One search asked of another host, and its answer, sec 1287 step 2.
$(BUILD_DIR)/search/test/remote_test: $(BUILD_DIR)/search/test/remote_test.o $(BUILD_DIR)/search/remote.o \
                                     $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o \
                                      $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                                      $(BUILD_DIR)/wire/generated/search_wire.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A screen shown in a call, sec 2182.
$(BUILD_DIR)/media/test/screen_test: $(BUILD_DIR)/media/test/screen_test.o $(BUILD_DIR)/media/screen.o \
                                     $(BUILD_DIR)/wire/generated/screen_wire.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Whom a group's line names, sec 2156.
$(BUILD_DIR)/messages/test/names_test: $(BUILD_DIR)/messages/test/names_test.o \
                                       $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                       $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/hex/hex.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A line about another line, a reply and a reaction, sec 1282.
$(BUILD_DIR)/messages/test/reply_test: $(BUILD_DIR)/messages/test/reply_test.o \
                                       $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/hex/hex.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What crosses the remote hop, by family, sec 685.
$(BUILD_DIR)/node/test/meter_test: $(BUILD_DIR)/node/test/meter_test.o \
                                   $(BUILD_DIR)/node/meter.o $(BUILD_DIR)/node/metric.o \
                                   $(BUILD_DIR)/node/meter_binary.o $(BUILD_DIR)/wire/generated/meter_local.o \
                                   $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                   $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                                   $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A round's first questions in one message, sec 2174.
$(BUILD_DIR)/node/test/opening_test: $(BUILD_DIR)/node/test/opening_test.o \
                                     $(BUILD_DIR)/node/opening.o $(BUILD_DIR)/wire/generated/opening_wire.o \
                                     $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# The load each rule makes, sec 2068.
$(BUILD_DIR)/node/test/rule_load_test: $(BUILD_DIR)/node/test/rule_load_test.o \
                                       $(BUILD_DIR)/node/rule_load.o $(BUILD_DIR)/wire/generated/rule_load_row.o \
                                       $(BUILD_DIR)/node/named.o $(BUILD_DIR)/hex/hex.o $(BUILD_DIR)/local/escape.o \
                                       $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What one rule may cost, heavy and suspended, sec 2081.
$(BUILD_DIR)/node/test/rule_budget_test: $(BUILD_DIR)/node/test/rule_budget_test.o \
                                         $(BUILD_DIR)/node/rule_budget.o $(BUILD_DIR)/node/rule_load.o $(BUILD_DIR)/log/retain.o \
                                         $(BUILD_DIR)/wire/generated/rule_load_row.o $(BUILD_DIR)/node/named.o \
                                         $(BUILD_DIR)/hex/hex.o $(BUILD_DIR)/local/escape.o \
                                         $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Sync-load, what waits to cross and whether it drains, sec 966.
$(BUILD_DIR)/node/test/sync_load_test: $(BUILD_DIR)/node/test/sync_load_test.o \
                                       $(BUILD_DIR)/node/sync_load.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A round's parts summed, a step's own work apart from its waits, sec 2108, 2118.
$(BUILD_DIR)/node/test/round_parts_test: $(BUILD_DIR)/node/test/round_parts_test.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# `list log`, a daemon's flight recorder read newest first, sec 711.
$(BUILD_DIR)/node/test/log_list_test: $(BUILD_DIR)/node/test/log_list_test.o \
                                      $(BUILD_DIR)/node/log_list.o $(BUILD_DIR)/log/ring.o \
                                      $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/log/capture.o \
                                      $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Peers whose clocks disagree, `list clock`, sec 717.
$(BUILD_DIR)/node/test/clocks_test: $(BUILD_DIR)/node/test/clocks_test.o $(BUILD_DIR)/node/clocks.o \
                                    $(BUILD_DIR)/node/clocks_binary.o $(BUILD_DIR)/wire/generated/time_local.o \
                                    $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o \
                                    $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/session/hash_monocypher.o \
                                    $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# A host's state in one sealed file, sec 1761.
$(BUILD_DIR)/node/test/backup_file_test: $(BUILD_DIR)/node/test/backup_file_test.o $(BUILD_DIR)/node/backup_file.o \
                                         $(BUILD_DIR)/node/password_monocypher.o $(BUILD_DIR)/session/aead_monocypher.o \
                                         $(BUILD_DIR)/wire/generated/backup_file.o $(BUILD_DIR)/wire/generated/situ.o \
                                         $(BUILD_DIR)/constant_time/constant_time.o $(BUILD_DIR)/monocypher.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/file_catalog/test/file_catalog_test: $(BUILD_DIR)/file_catalog/test/file_catalog_test.o \
                                                  $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@

$(BUILD_DIR)/file_catalog/test/catalog_sync_test: $(BUILD_DIR)/file_catalog/test/catalog_sync_test.o \
                                                  $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@

$(BUILD_DIR)/file_catalog/test/version_fuzz: $(BUILD_DIR)/file_catalog/test/version_fuzz.o \
                                             $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@

$(BUILD_DIR)/file_catalog/test/pull_fuzz: $(BUILD_DIR)/file_catalog/test/pull_fuzz.o \
                                          $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@

$(BUILD_DIR)/file_catalog/test/catalog_journal_test: $(BUILD_DIR)/file_catalog/test/catalog_journal_test.o \
                                                     $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(sort $^) -o $@

# THE FILE CATALOG IN THE GUI, sec 2114: its view reads a store through the
# library, so its test links the library and the typed client both -- the
# two lists share objects, hence the sort. Here, below FILE_CATALOG_OBJS,
# as a rule's prerequisites are read where the rule is.
ifdef GUI_ON
ifdef SPOOL_FILE_ON
TEST_BINS += $(BUILD_DIR)/gui/test/catalog_view_test
$(BUILD_DIR)/gui/test/catalog_view_test: $(BUILD_DIR)/gui/test/catalog_view_test.o \
                                       $(BUILD_DIR)/gui/catalog_view.o $(RPC_LINK_OBJS) $(QTKIT_OBJS) \
                                       $(FILE_CATALOG_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) $(sort $^) $(QT_LIBS) $(LDFLAGS_GC) -o $@
endif
endif

# What login1 says holds the machine up, sec 1830.
$(BUILD_DIR)/node/test/login1_test: $(BUILD_DIR)/node/test/login1_test.o $(BUILD_DIR)/node/login1.o \
                                    $(BUILD_DIR)/wire/generated/login1_reply.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What NetworkManager says of the connection, and what waits for it, sec 2400.
$(BUILD_DIR)/node/test/netman_test: $(BUILD_DIR)/node/test/netman_test.o $(BUILD_DIR)/node/netman.o \
                                    $(BUILD_DIR)/wire/generated/login1_reply.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
$(BUILD_DIR)/node/test/root_index_test: $(BUILD_DIR)/node/test/root_index_test.o $(BUILD_DIR)/node/root_index.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
$(BUILD_DIR)/node/test/metered_test: $(BUILD_DIR)/node/test/metered_test.o $(BUILD_DIR)/node/metered.o \
                                     $(BUILD_DIR)/wire/generated/metered_wire.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Hostup for a machine's own users, sec 1944.
$(BUILD_DIR)/node/test/hostup_user_test: $(BUILD_DIR)/node/test/hostup_user_test.o $(BUILD_DIR)/node/hostup_user.o $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# What was typed and not sent, sec 1760.
$(BUILD_DIR)/node/test/drafts_test: $(BUILD_DIR)/node/test/drafts_test.o $(BUILD_DIR)/node/drafts.o \
                                    $(BUILD_DIR)/wire/generated/draft_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                    $(BUILD_DIR)/local/escape.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Where somebody here has logged in, sec 1845.
$(BUILD_DIR)/node/test/visited_test: $(BUILD_DIR)/node/test/visited_test.o $(BUILD_DIR)/node/visited.o \
                                     $(BUILD_DIR)/wire/generated/visited_row.o $(BUILD_DIR)/wire/generated/situ.o \
                                     $(BUILD_DIR)/local/escape.o $(PERSIST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Hosts of another generation, `list version`, sec 1759.
$(BUILD_DIR)/node/test/ages_test: $(BUILD_DIR)/node/test/ages_test.o $(BUILD_DIR)/node/ages.o \
                                  $(BUILD_DIR)/wire/generated/age_wire.o $(BUILD_DIR)/wire/generated/frame.o \
                                  $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# WHAT OTHERS SEND, sec 2430: each of these harnesses has its objects in a list of its own,
# so that `make guided` can build the same sources with clang's sanitizers.
FUZZ_SAID := \
             node/test/stranger_fuzz \
             node/test/contact_said_fuzz \
             node/test/group_said_fuzz \
             node/test/call_fuzz \
             node/test/value_fuzz \
             messages/test/device_said_fuzz \
             media/test/media_fuzz \
             search/test/remote_fuzz
FUZZ_OBJS_stranger_fuzz = $(BUILD_DIR)/node/visit.o $(BUILD_DIR)/wire/generated/visit_wire.o $(BUILD_DIR)/node/invite.o $(BUILD_DIR)/node/offer.o \
                     $(BUILD_DIR)/node/opening.o $(BUILD_DIR)/wire/generated/opening_wire.o $(BUILD_DIR)/session/box.o $(BUILD_DIR)/session/agree.o \
                     $(BUILD_DIR)/node/group_code.o $(BUILD_DIR)/wire/generated/group_code_record.o $(BUILD_DIR)/node/contact_card.o $(BUILD_DIR)/wire/generated/contact_card_record.o \
                     $(BUILD_DIR)/node/auth.o $(BUILD_DIR)/node/auth_wire.o $(BUILD_DIR)/wire/generated/login_wire.o $(BUILD_DIR)/chain/service.o $(BUILD_DIR)/local/escape.o \
                     $(NODE_APPLY_LINK) $(MONO_OBJS)
FUZZ_OBJS_contact_said_fuzz = $(BUILD_DIR)/node/contact_meet.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/node/contact_card.o \
                     $(BUILD_DIR)/node/person_name.o $(BUILD_DIR)/wire/generated/person_name_record.o $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o \
                     $(NODE_APPLY_LINK)
FUZZ_OBJS_group_said_fuzz = $(BUILD_DIR)/node/person_name.o $(BUILD_DIR)/wire/generated/person_name_record.o $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o \
                     $(NODE_APPLY_LINK)
FUZZ_OBJS_call_fuzz = $(BUILD_DIR)/node/live.o $(BUILD_DIR)/wire/generated/call.o $(BUILD_DIR)/node/ring.o $(BUILD_DIR)/node/guard.o $(BUILD_DIR)/constant_time/constant_time.o \
                     $(BUILD_DIR)/media/jitter.o $(BUILD_DIR)/media/conceal.o $(BUILD_DIR)/media/screen.o $(BUILD_DIR)/wire/generated/screen_wire.o $(BUILD_DIR)/wire/generated/situ.o
FUZZ_OBJS_value_fuzz = $(BUILD_DIR)/node/load_watch.o $(BUILD_DIR)/wire/generated/load_wire.o $(BUILD_DIR)/node/named.o $(BUILD_DIR)/node/secret.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/schema.o \
                     $(NODE_APPLY_LINK)
FUZZ_OBJS_device_said_fuzz = $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                     $(BUILD_DIR)/log/retain.o $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o $(BUILD_DIR)/session/random.o \
                     $(FUZZNETD_JOURNAL_OBJS) $(BUILD_DIR)/wire/generated/situ.o \
                     $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o $(BUILD_DIR)/constant_time/constant_time.o $(MONO_OBJS)
FUZZ_OBJS_media_fuzz = $(MEDIA_TAGS_OBJS) $(BUILD_DIR)/media/voice.o
FUZZ_OBJS_remote_fuzz = $(BUILD_DIR)/search/remote.o $(BUILD_DIR)/search/filter.o $(BUILD_DIR)/facet/facet.o $(BUILD_DIR)/facet/codec.o $(BUILD_DIR)/search/search.o $(BUILD_DIR)/search/words.o \
                     $(BUILD_DIR)/wire/generated/search_wire.o $(BUILD_DIR)/wire/generated/situ.o

$(BUILD_DIR)/node/test/stranger_fuzz: $(BUILD_DIR)/node/test/stranger_fuzz.o $(sort $(FUZZ_OBJS_stranger_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/node/test/contact_said_fuzz: $(BUILD_DIR)/node/test/contact_said_fuzz.o $(sort $(FUZZ_OBJS_contact_said_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/node/test/group_said_fuzz: $(BUILD_DIR)/node/test/group_said_fuzz.o $(sort $(FUZZ_OBJS_group_said_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/node/test/call_fuzz: $(BUILD_DIR)/node/test/call_fuzz.o $(sort $(FUZZ_OBJS_call_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/node/test/value_fuzz: $(BUILD_DIR)/node/test/value_fuzz.o $(sort $(FUZZ_OBJS_value_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/messages/test/device_said_fuzz: $(BUILD_DIR)/messages/test/device_said_fuzz.o $(sort $(FUZZ_OBJS_device_said_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/media/test/media_fuzz: $(BUILD_DIR)/media/test/media_fuzz.o $(sort $(FUZZ_OBJS_media_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

$(BUILD_DIR)/search/test/remote_fuzz: $(BUILD_DIR)/search/test/remote_fuzz.o $(sort $(FUZZ_OBJS_remote_fuzz))
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GUIDED_LINK) $^ -o $@

# The settings declared, sec 686.
# FUZZNET'S SETTINGS AS SITU'S REGISTRY, held to the hand table, sec 1330.
$(BUILD_DIR)/node/test/settings_registry_test: $(BUILD_DIR)/node/test/settings_registry_test.o \
                                    $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/wire/generated/situ.o \
                                    $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o \
                                    $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o \
                                    $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/node/test/schema_test: $(BUILD_DIR)/node/test/schema_test.o \
                                    $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o \
                                    $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/state/scope.o \
                                    $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@
# EVERY PROGRAM'S DECLARED SETTINGS, sec 1903.
$(BUILD_DIR)/node/test/schema_files_test: $(BUILD_DIR)/node/test/schema_files_test.o $(BUILD_DIR)/node/schema_files.o \
                                    $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o \
                                    $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/wire/generated/situ.o $(BUILD_DIR)/state/scope.o \
                                    $(BUILD_DIR)/local/escape.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# gpsd's reports read, sec 678.
$(BUILD_DIR)/location/test/tpv_test: $(BUILD_DIR)/location/test/tpv_test.o \
                                     $(BUILD_DIR)/location/tpv.o $(JSON_WALK_OBJS) $(BUILD_DIR)/location/location.o $(BUILD_DIR)/wire/generated/fix_row.o $(BUILD_DIR)/wire/generated/opjournal_row.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/contact_card_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/wire/generated/situ.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/local/test/vocabulary_test: $(BUILD_DIR)/local/test/vocabulary_test.o \
                                          $(BUILD_DIR)/local/vocabulary.o \
                                          $(BUILD_DIR)/local/peer.o \
                                          $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/session/test/random_test: $(BUILD_DIR)/session/test/random_test.o \
                                        $(BUILD_DIR)/session/random.o \
                                        $(BUILD_DIR)/session/random_linux.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/wire/seal.o: wire/seal.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

# Same reason as seal.o: it reads the hop header through the generated
# accessors, so it needs the generated headers on its include path.
$(BUILD_DIR)/wire/relay.o: wire/relay.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

$(BUILD_DIR)/wire/test/relay_test.o: wire/test/relay_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -MMD -MP -c $< -o $@

$(BUILD_DIR)/wire/test/seal_test.o: wire/test/seal_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

# The generated tamper harness is a header of static inline functions, so it
# reaches the compiler through this test and nowhere else -- there is no
# object of its own to build and none to install. `make schema` is what keeps
# it honest against the schema; this rule only has to put
# wire/generated on the include path so `#include "frame_tamper.h"` resolves,
# exactly as the three rules above do for `frame.h`.
$(BUILD_DIR)/wire/test/tamper_test.o: wire/test/tamper_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

$(BUILD_DIR)/wire/test/err_str_test: $(BUILD_DIR)/wire/test/err_str_test.o \
                                      $(BUILD_DIR)/local/rpc_err.o \
                                      $(BUILD_DIR)/device/device.o $(BUILD_DIR)/wire/session_frame.o $(BUILD_DIR)/net/bearer.o \
                                      $(BUILD_DIR)/node/pressure.o \
                                      $(BUILD_DIR)/chunk/erasure.o \
                                      $(BUILD_DIR)/node/siblings.o \
                                      $(BUILD_DIR)/contact/contact.o \
                                      $(BUILD_DIR)/node/groups.o \
                                      $(BUILD_DIR)/node/group_lines.o $(BUILD_DIR)/node/group_line.o \
                                      $(BUILD_DIR)/log/rules.o \
                                      $(BUILD_DIR)/node/received.o \
                                      $(BUILD_DIR)/log/capture.o \
                                      $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
                                      $(BUILD_DIR)/log/ring.o \
                                      $(BUILD_DIR)/log/retain.o \
                                      $(BUILD_DIR)/log/cause.o $(BUILD_DIR)/wire/generated/cause_wire.o \
                                      $(BUILD_DIR)/node/members.o $(BUILD_DIR)/wire/generated/members_wire.o \
                                      $(BUILD_DIR)/node/remote.o $(BUILD_DIR)/node/clocks.o \
                                      $(BUILD_DIR)/node/node.o \
                                      $(BUILD_DIR)/notes/store.o \
                                      $(BUILD_DIR)/notes/sync.o $(BUILD_DIR)/wire/generated/sync_wire.o \
                                      $(BUILD_DIR)/notes/purge.o \
                                      $(BUILD_DIR)/notes/view.o \
                                      $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                      $(if $(SPOOL_FILE_ON),$(BUILD_DIR)/node/shelf.o \
                                        $(BUILD_DIR)/node/files.o \
                                        $(BUILD_DIR)/file_catalog/version.o $(BUILD_DIR)/wire/generated/file_catalog_row.o \
                                        $(BUILD_DIR)/file_catalog/journal.o $(BUILD_DIR)/wire/generated/catalog_journal.o \
                                        $(BUILD_DIR)/blob/levels.o \
                                        $(BUILD_DIR)/spool/transfer.o \
                                        $(BUILD_DIR)/notes/text.o \
                                        $(BUILD_DIR)/spool/spool_file.o) \
                                      $(if $(LOG_FILE_ON),$(BUILD_DIR)/log/logger.o \
                                        $(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o) \
                                      $(if $(LOG_PACK_ON),$(BUILD_DIR)/log/pack.o $(BUILD_DIR)/log/thin.o \
                                        $(BUILD_DIR)/log/copy.o \
                                        $(BUILD_DIR)/node/pieces.o $(BUILD_DIR)/wire/generated/piece_wire.o) \
                                      $(BUILD_DIR)/state/scope.o \
                                      $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o \
                                      $(BUILD_DIR)/node/settings.o $(BUILD_DIR)/node/rate.o $(BUILD_DIR)/local/escape.o $(BUILD_DIR)/node/schema.o $(BUILD_DIR)/node/rule.o $(BUILD_DIR)/node/permit.o $(BUILD_DIR)/wire/generated/permit.o $(BUILD_DIR)/state/schema.o $(BUILD_DIR)/wire/generated/settings_registry.o $(BUILD_DIR)/node/siblings.o \
                                      $(BUILD_DIR)/node/heard.o $(BUILD_DIR)/wire/generated/heard_row.o $(BUILD_DIR)/node/last_way.o $(BUILD_DIR)/wire/generated/last_way_row.o $(BUILD_DIR)/node/person_picture.o $(BUILD_DIR)/wire/generated/person_picture_row.o $(BUILD_DIR)/node/person_name.o $(BUILD_DIR)/wire/generated/person_name_record.o $(BUILD_DIR)/node/asker_room.o $(BUILD_DIR)/node/group_code.o $(BUILD_DIR)/wire/generated/group_code_record.o $(BUILD_DIR)/node/contact_meet.o $(BUILD_DIR)/node/routing.o \
                                      $(BUILD_DIR)/node/contact_devices.o $(BUILD_DIR)/wire/status_message.o $(BUILD_DIR)/wire/generated/status.o $(BUILD_DIR)/wire/generated/contact_devices_wire.o $(BUILD_DIR)/state/setting.o $(BUILD_DIR)/wire/generated/setting_record.o $(BUILD_DIR)/state/scope.o $(BUILD_DIR)/node/contact_card.o \
              $(BUILD_DIR)/node/contact_request.o $(BUILD_DIR)/wire/generated/contact_request_record.o $(BUILD_DIR)/wire/generated/prekey_record.o $(BUILD_DIR)/node/group_act.o \
              $(BUILD_DIR)/node/group_log.o $(BUILD_DIR)/node/scratch.o $(BUILD_DIR)/node/streams.o \
              $(BUILD_DIR)/node/catalog.o \
              $(BUILD_DIR)/session/box.o \
              $(BUILD_DIR)/node/state_dir.o \
              $(BUILD_DIR)/node/apart.o $(BUILD_DIR)/node/handover.o \
                                      $(BUILD_DIR)/node/holdings.o \
                                      $(BUILD_DIR)/node/buckets.o $(BUILD_DIR)/wire/generated/buckets_row.o \
                                      $(BUILD_DIR)/node/reconcile.o $(BUILD_DIR)/node/handover.o $(BUILD_DIR)/wire/generated/reconcile_wire.o \
                                      $(BUILD_DIR)/node/apply.o \
                                      $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                                      $(BUILD_DIR)/local/client.o \
                                      $(BUILD_DIR)/node/roots.o $(BUILD_DIR)/node/trusted.o $(BUILD_DIR)/wire/generated/trusted_row.o $(BUILD_DIR)/wire/generated/lost_row.o \
                                      $(BUILD_DIR)/roster/roster.o $(BUILD_DIR)/wire/generated/roster_record.o \
                                      $(BUILD_DIR)/chain/trusted_set.o $(BUILD_DIR)/wire/generated/trusted_set_record.o $(BUILD_DIR)/chain/root_log.o $(BUILD_DIR)/wire/generated/root_act_record.o \
                                      $(BUILD_DIR)/node/identity.o \
                                      $(BUILD_DIR)/node/pair.o \
                                      $(BUILD_DIR)/node/revoke.o \
                                      $(BUILD_DIR)/node/roster.o \
                                      $(BUILD_DIR)/node/succession.o \
                                      $(BUILD_DIR)/chain/succession.o $(BUILD_DIR)/wire/generated/succession_record.o \
                                      $(FUZZNETD_JOURNAL_OBJS) $(if $(RECORD_STORE_FILE_ON),$(BUILD_DIR)/node/fork_follow.o) \
                                      $(BUILD_DIR)/messages/messages.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                                      $(BUILD_DIR)/messages/line.o $(BUILD_DIR)/wire/generated/line_record.o \
                                      $(BUILD_DIR)/session/random.o \
                                      $(BUILD_DIR)/node/provision.o \
                                      $(BUILD_DIR)/node/peer_persist.o \
                                      $(BUILD_DIR)/node/caller.o \
                                      $(BUILD_DIR)/net/udp.o \
                                      $(BUILD_DIR)/chunk/reassembly.o \
                                      $(BUILD_DIR)/local/socket.o \
                                      $(BUILD_DIR)/local/line.o \
                                      $(BUILD_DIR)/local/vocabulary.o \
                                      $(BUILD_DIR)/local/peer_linux.o \
                                      $(BUILD_DIR)/admit/admit.o \
                                      $(BUILD_DIR)/chain/memo.o \
                                      $(BUILD_DIR)/chain/chain_store.o \
                                      $(BUILD_DIR)/qr/qr.o \
                                      $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o \
                                      $(BUILD_DIR)/disclose/disclose.o \
                                      $(BUILD_DIR)/blob/blob.o \
                                      $(BUILD_DIR)/spool/message.o $(BUILD_DIR)/wire/generated/message_wire.o \
                                      $(BUILD_DIR)/spool/transfer.o \
                                      $(BUILD_DIR)/spool/scrub.o \
                                      $(BUILD_DIR)/spool/plan.o \
                                      $(BUILD_DIR)/spool/spool.o \
                                      $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                                      $(BUILD_DIR)/record/journal.o \
                                      $(BUILD_DIR)/record/ledger.o \
                                      $(BUILD_DIR)/record/sync.o \
                                      $(BUILD_DIR)/state/state.o \
                                      $(BUILD_DIR)/trust/trust.o \
                                      $(BUILD_DIR)/log/log.o \
                                      $(BUILD_DIR)/wire/relay.o \
                                      $(BUILD_DIR)/sched/sched.o \
                                      $(LINK_OBJ) \
                                      $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                      $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                      $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                      $(BUILD_DIR)/chunk/reassembly.o \
                                      $(BUILD_DIR)/chunk/split.o \
                                      $(BUILD_DIR)/frame/freshness.o \
                                      $(BUILD_DIR)/local/peer.o \
                                      $(BUILD_DIR)/session/commitment.o \
                                      $(BUILD_DIR)/session/random.o \
                                      $(BUILD_DIR)/wire/seal.o \
                                      $(BUILD_DIR)/blob/blob.o \
                                      $(BUILD_DIR)/chain/authz.o \
                                      $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                                      $(BUILD_DIR)/ratchet/ratchet.o \
                                      $(BUILD_DIR)/session/agree.o \
                                      $(BUILD_DIR)/session/session.o \
                                      $(BUILD_DIR)/spool/spool.o \
                                      $(BUILD_DIR)/persist/persist.o $(BUILD_DIR)/wire/generated/persist_wire.o \
                                      $(BUILD_DIR)/claim/claim.o \
                                      $(BUILD_DIR)/record/store.o \
                                      $(BUILD_DIR)/facet/facet.o \
                                      $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o \
                                      $(BUILD_DIR)/catalog/retention.o \
                                      $(if $(CLI_ON),$(BUILD_DIR)/cli/cli.o) \
                                      $(BUILD_DIR)/tree/tree.o $(BUILD_DIR)/wire/generated/tree_row.o \
                                      $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(if $(LOG_PACK_ON),$(ZSTD_LIBS))

# LINKS relay.o, WHICH IT DID NOT UNTIL THE ROUND TRIP EXISTED. Sealing and
# relaying were tested in separate binaries, so nothing anywhere asserted that a
# frame survives being relayed -- the one property `wire/relay.h` is built on.
# seal_test now spends the whole hop budget between build and open, which needs
# both halves in one process.
# AND commitment.o, WHICH IT DID NOT NEED WHILE THE COMMITMENT WAS AN
# ARGUMENT. `fzn_seal_open` and `fzn_seal_build` derive the frame's commitment
# themselves now -- it depends on the nonce, which the build path draws and the
# open path reads out of the frame, so no caller can hand one in -- and that
# makes session/commitment.o a link-time dependency of wire/seal.o rather than
# of its callers.
# THE OUTERMOST DECODER, over bytes that were never a frame. seal_test's
# object list without relay.o: this harness never forwards, it only
# decodes. Stubs stand in for the crypto, so it runs in every
# arrangement rather than only where Monocypher is present.
$(BUILD_DIR)/wire/test/seal_fuzz: $(BUILD_DIR)/wire/test/seal_fuzz.o \
                                   $(BUILD_DIR)/wire/seal.o \
                                   $(BUILD_DIR)/session/commitment.o \
                                   $(BUILD_DIR)/session/random.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/wire/test/seal_test: $(BUILD_DIR)/wire/test/seal_test.o \
                                   $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/wire/relay.o \
                                   $(BUILD_DIR)/session/commitment.o \
                                   $(BUILD_DIR)/session/random.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# admit/ is the whole receive path, so its test links the whole receive path:
# every module sec 4.7 names a step for. That object list IS the finding -- a
# sequence spanning six modules is why the order was prose for a month
# (sec 350).
# The memo links only its own object and chain.o: it caches a verdict and
# never produces one (sec 354).
$(BUILD_DIR)/chain/test/memo_test: $(BUILD_DIR)/chain/test/memo_test.o \
                                   $(BUILD_DIR)/chain/memo.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o $(BUILD_DIR)/wire/generated/situ.o \
                                   $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/admit/test/sequence_test: $(BUILD_DIR)/admit/test/sequence_test.o \
                                   $(BUILD_DIR)/admit/admit.o \
                                   $(BUILD_DIR)/chain/memo.o \
                                   $(BUILD_DIR)/wire/seal.o $(BUILD_DIR)/wire/relay.o \
                                   $(BUILD_DIR)/session/commitment.o \
                                   $(BUILD_DIR)/session/random.o \
                                   $(BUILD_DIR)/frame/freshness.o \
                                   $(BUILD_DIR)/chunk/reassembly.o \
                                   $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                                   $(BUILD_DIR)/chain/chain_store.o \
                                   $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o \
                                   $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                                   $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# seal_test's object list without relay.o: this file never forwards a frame,
# because the hop is the one span the generated harness deliberately does not
# reach and asserting it here would be a second copy of a case seal_test.c and
# golden_frame_test.c already carry. commitment.o and random.o are here for
# the reasons stated above them -- `fzn_seal_open` derives the frame's
# commitment itself, and seal.o references the nonce draw whether or not this
# binary calls the build path.
$(BUILD_DIR)/wire/test/tamper_test: $(BUILD_DIR)/wire/test/tamper_test.o \
                                     $(BUILD_DIR)/wire/seal.o \
                                     $(BUILD_DIR)/session/commitment.o \
                                     $(BUILD_DIR)/session/random.o \
                                     $(BUILD_DIR)/constant_time/constant_time.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links the generated runtime for the frame views its runtime half needs;
# every other check in it is a static assert and needs no object at all.
$(BUILD_DIR)/wire/test/constants_test: $(BUILD_DIR)/wire/test/constants_test.o \
                                        $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

$(BUILD_DIR)/wire/test/generated_test: $(BUILD_DIR)/wire/test/generated_test.o \
                                        $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Links situ's output AND our reassembler, which is the only binary that
# does. It exists to compare the two implementations of one rule.
$(BUILD_DIR)/chunk/test/agreement_test.o: chunk/test/agreement_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -Iwire/generated -c $< -o $@

$(BUILD_DIR)/chunk/test/agreement_test: $(BUILD_DIR)/chunk/test/agreement_test.o \
                                         $(BUILD_DIR)/chunk/reassembly.o $(GEN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@

# Tests are built by this target and only by it, so a claim that a test
# passes or fails always goes through a rebuild. Re-running a stale binary
# after a plain build appears to pass either way.
# ctcheck runs first because it is about the library rather than the tests, and
# because a failure there is more interesting than any assertion below it.
test: codegencheck runtests threadcheck

# The suite without the codegen gate, which exists for ONE caller.
#
# `coverage` builds this tree with `--coverage`, and that instrumentation
# adds counters to every basic block -- so `codegen_gate.py`, which reads a
# disassembly and pins the shape of the constant-time primitives and the
# wipe, cannot pass and never could. `make coverage` has therefore been
# failing for as long as the gate has existed, with the tripwire's own
# "read the disassembly and decide" message on the way out. Nobody could
# re-measure a coverage figure, which is why several in `project.md` named
# a total from before the binary grew.
#
# THE GATE IS NOT WEAKENED, and skipping it here is not a relaxation: its
# subject is the code this library SHIPS, and an instrumented build is not
# that code. Making it pass under `--coverage` would mean teaching it to
# accept a shape we never ship, which is the direction `evidence.md` warns
# about -- bending the world around a check rather than asking what the
# check can be right about. `test` still runs it first, which is where it
# belongs.
# THE COMPOSED SUITES RUN LAST, and this append is deliberately the final
# word on TEST_BINS rather than a line in the list above -- the subsystem and
# Monocypher blocks append after that list, so anything placed there would
# still have unit tests behind it.
#
# WHY THE ORDER IS LOAD-BEARING AT ALL. `runtests` stops at the first binary
# that fails, so the order decides which diagnostic a reader gets. sim/ walks
# the whole library through scenarios; a failure there says a session did not
# converge. The per-module suites say which function broke and on what input.
# When one defect fails both, the second is the one worth printing, and until
# now the first was printed instead.
#
# MEASURED, AND IT COST MORE THAN A WORSE MESSAGE. `sim/test/network_test`
# sat mid-list, ahead of record/, state/, trust/, log/, sched/ and link/.
# Sabotaging record/sync.c's plan clearing took it past any bound, so the
# twenty-two binaries behind it never ran -- including record/test/sync_test,
# which catches that same defect by name in under a second and had been
# written for it years' worth of commits earlier. The harness is bounded now
# (see plan_requests there), so that particular defect fails fast either way;
# the ordering is what stops the NEXT one hiding behind it.
#
# $(MONO_REAL) is sim/test/real_crypto_test and $(MONO_PROV) is
# sim/test/provision_test; both join here rather than in the Monocypher block
# above, so that "every per-module suite runs before every composed one" holds
# however this tree is configured. They expand to nothing when the bindings are
# not built.
TEST_BINS += $(BUILD_DIR)/sim/test/network_test $(MONO_REAL) $(MONO_PROV) \
             $(MONO_DISC)

# EVERY TEST BINARY GETS flog, ONCE, AND MAKE KNOWS ABOUT IT. sec 211.
#
# As more of the library logs, more objects reference flog, and naming its
# objects per rule does not scale: two logging modules in one rule would put
# `$(FLOG_OBJS)` on the link line TWICE, which is a multiple-definition error
# rather than a duplicate the linker ignores. That is what a per-module
# variable was heading for.
#
# A prerequisite of every test binary instead. GNU make's `$^` OMITS
# DUPLICATES -- which is the whole reason this works and the reason it is
# `$^` rather than `$+` in all 113 link recipes -- so flog appears exactly
# once on each command line whether or not a rule also named it.
#
# And it is a PREREQUISITE rather than an addition to the recipe, so a moved
# flog pin relinks the tests that use it. Appending to the recipe alone would
# have been the staleness sec 210 is about, introduced by the fix for it.
#
# Expands to nothing when flog is absent, which is the whole of that build.
$(TEST_BINS): $(FLOG_OBJS)

runtests: $(TEST_BINS)
	@# PAST A FAILURE WITH RUN_ALL=1 (sec 2128), `sancheck`'s: stopped at the
	@# first, it ran none of the 115 binaries after one for a month.
	@failed=; for t in $(TEST_BINS); do echo "running $$t"; \
		$$t || { [ -n "$(RUN_ALL)" ] || exit 1; failed="$$failed $$t"; }; done; \
	 [ -z "$$failed" ] || { echo "runtests: FAILED --$$failed"; exit 1; }
	@# SAY WHEN THE MONOCYPHER BINDINGS WERE NOT BUILT, rather than leaving
	@# their absence to look like their success. Skipped, the three bindings
	@# are not compiled at all, and a run that never mentions them reads
	@# exactly like a run in which they passed. Same discipline as `analyze`
	@# and `ctcheck`, which skip loudly for the same reason.
	@#
	@# IT ASKS MONO_SKIP, NOT MONOCYPHER_DIR, and that distinction is what
	@# vendoring cost. The variable now defaults to the submodule, so an
	@# empty-variable test would say "built" for a clone whose monocypher/
	@# is an empty directory -- the notice reporting the bindings ran in the
	@# one case they could not have. MONO_SKIP is set by the same conditional
	@# that decides whether to compile them, so the notice and the build
	@# cannot disagree, and it carries the REASON because "not built" and
	@# "you have not run git submodule update --init" are different problems
	@# with different fixes.
	@#
	@# NO CHECK COUNT HERE, DELIBERATELY, AND IT USED TO SAY 43. The
	@# bindings carried 70 by then and carry more now; nobody noticed
	@# because a number in a comment is maintained by whoever remembers it
	@# exists. It was corrected once and would have drifted again -- the
	@# only figure that cannot is one taken at run time, and this target
	@# cannot take one for binaries it did not build. So the notice states
	@# what it can know: three bindings, not compiled. The count belongs to
	@# the gated run, which prints its own.
	@#
	@# The same trap then caught a REPORT about this comment, one commit
	@# later: a total measured correctly and quoted three commits after it
	@# was true. project.md sec 11 carries that incident, under the rule it
	@# produced -- a number is measured at the moment it is quoted, or it is
	@# not measured.
	@#
	@# Found by mutation: FZN_SECRET_KEY_LEN could be changed in either
	@# direction with the whole suite still green, because the module
	@# declaring it is dark in a default build.
	@if [ -n "$(MONO_SKIP)" ]; then \
		echo "test: the Monocypher bindings were NOT built, so their tests did"; \
		echo "test: not run -- $(MONO_SKIP)"; \
	fi
	@# AND WHICH SUBSYSTEMS ARE OFF, for the same reason: a subsystem that
	@# is absent and one that was never asked for look identical in a green
	@# run. The reason is carried, because "off" and "you have no POSIX" are
	@# different problems with different fixes.
	@if [ -n "$(THORVG_SKIP)" ] && [ -n "$(GUI_ON)" ]; then \
		echo "test: $(THORVG_SKIP)"; \
	fi
	@if [ -n "$(QR_DECODE_SKIP)" ] && [ -n "$(GUI_ON)" ]; then \
		echo "test: $(QR_DECODE_SKIP)"; \
	fi
	@if [ -n "$(SOFTKEYS_SKIP)" ]; then \
		echo "test: $(SOFTKEYS_SKIP)"; \
	fi
	@if [ -n "$(PNG_SKIP)" ]; then \
		echo "test: $(PNG_SKIP)"; \
	fi
	@if [ -n "$(JPEG_SKIP)" ]; then \
		echo "test: $(JPEG_SKIP)"; \
	fi
	@if [ -n "$(PERSIST_FILE_SKIP)" ]; then \
		echo "test: the file-backed persist backend was NOT built, so its tests"; \
		echo "test: did not run -- $(PERSIST_FILE_SKIP)"; \
	fi
	@if [ -n "$(SPOOL_FILE_SKIP)" ]; then \
		echo "test: the file-backed spool backend was NOT built, so its tests"; \
		echo "test: did not run -- $(SPOOL_FILE_SKIP)"; \
	fi
	@if [ -n "$(CAPTURE_RUN_SKIP)" ]; then \
		echo "test: running external tools was NOT built, so its tests"; \
		echo "test: did not run -- $(CAPTURE_RUN_SKIP)"; \
	fi
	@if [ -n "$(LOG_FILE_SKIP)" ]; then \
		echo "test: the log files were NOT built, so their tests"; \
		echo "test: did not run -- $(LOG_FILE_SKIP)"; \
	fi
	@if [ -n "$(LOG_PACK_SKIP)" ]; then \
		echo "test: packing log segments was NOT built, so its tests"; \
		echo "test: did not run -- $(LOG_PACK_SKIP)"; \
	fi

CASES ?= 200000

FUZZ_BINS := $(BUILD_DIR)/chunk/test/reassembly_fuzz \
             $(BUILD_DIR)/chunk/test/reasm_agree_fuzz \
             $(BUILD_DIR)/spool/test/message_fuzz \
             $(BUILD_DIR)/chain/test/chain_fuzz \
             $(BUILD_DIR)/chain/test/chain_store_fuzz \
             $(BUILD_DIR)/chain/test/authz_fuzz \
             $(BUILD_DIR)/chain/test/service_fuzz \
             $(BUILD_DIR)/frame/test/freshness_fuzz \
             $(BUILD_DIR)/frame/test/receive_fuzz \
             $(BUILD_DIR)/chain/test/revocation_fuzz \
             $(BUILD_DIR)/chain/test/manifest_fuzz \
             $(BUILD_DIR)/chunk/test/roundtrip_fuzz \
             $(BUILD_DIR)/local/test/peer_fuzz \
             $(BUILD_DIR)/local/test/vocabulary_fuzz \
             $(BUILD_DIR)/record/test/record_fuzz \
             $(BUILD_DIR)/record/test/store_fuzz \
             $(BUILD_DIR)/record/test/ledger_fuzz \
             $(BUILD_DIR)/tree/test/tree_fuzz \
             $(BUILD_DIR)/wire/test/seal_fuzz \
             $(BUILD_DIR)/wire/test/session_frame_fuzz \
             $(BUILD_DIR)/blob/test/blob_fuzz \
             $(BUILD_DIR)/prekey/test/prekey_fuzz \
             $(BUILD_DIR)/provision/test/provision_fuzz \
             $(BUILD_DIR)/record/test/sync_fuzz \
             $(BUILD_DIR)/record/test/exchange_fuzz \
             $(BUILD_DIR)/node/test/members_fuzz \
             $(BUILD_DIR)/node/test/delivery_fuzz \
             $(BUILD_DIR)/node/test/keys_fuzz \
             $(BUILD_DIR)/node/test/card_fuzz \
             $(BUILD_DIR)/messages/test/line_fuzz \
             $(BUILD_DIR)/messages/test/attachment_fuzz \
             $(BUILD_DIR)/node/test/stranger_fuzz \
             $(BUILD_DIR)/node/test/contact_said_fuzz \
             $(BUILD_DIR)/node/test/group_said_fuzz \
             $(BUILD_DIR)/node/test/call_fuzz \
             $(BUILD_DIR)/node/test/value_fuzz \
             $(BUILD_DIR)/messages/test/device_said_fuzz \
             $(BUILD_DIR)/media/test/media_fuzz \
             $(BUILD_DIR)/search/test/remote_fuzz \
             $(BUILD_DIR)/state/test/setting_fuzz \
             $(BUILD_DIR)/state/test/schema_agree_fuzz \
             $(BUILD_DIR)/node/test/permit_agree_fuzz \
             $(BUILD_DIR)/node/test/stage_fuzz \
             $(BUILD_DIR)/sticker/test/sticker_fuzz \
             $(BUILD_DIR)/node/test/group_fuzz \
             $(BUILD_DIR)/notes/test/note_fuzz \
             $(BUILD_DIR)/pim/test/mail_fuzz \
             $(BUILD_DIR)/pim/test/ical_fuzz \
             $(BUILD_DIR)/pim/test/vcal_fuzz \
             $(BUILD_DIR)/notes/test/notes_sync_fuzz \
             $(BUILD_DIR)/node/test/reconcile_fuzz \
             $(BUILD_DIR)/node/test/reconcile_talk_fuzz \
             $(BUILD_DIR)/node/test/ask_wide_fuzz \
             $(BUILD_DIR)/node/test/votes_fuzz \
             $(BUILD_DIR)/node/test/pieces_fuzz \
             $(BUILD_DIR)/node/test/reachability_fuzz \
             $(BUILD_DIR)/node/test/location_fuzz \
             $(BUILD_DIR)/node/test/estate_fuzz \
             $(BUILD_DIR)/disclose/test/disclose_fuzz \
             $(BUILD_DIR)/catalog/test/attribute_fuzz \
             $(BUILD_DIR)/catalog/test/plan_fuzz \
             $(BUILD_DIR)/persist/test/persist_fuzz \
             $(BUILD_DIR)/wire/test/relay_fuzz \
             $(BUILD_DIR)/wire/test/json_fuzz \
             $(BUILD_DIR)/log/test/log_fuzz \
             $(BUILD_DIR)/spool/test/transfer_fuzz \
             $(BUILD_DIR)/spool/test/scrub_fuzz \
             $(BUILD_DIR)/ratchet/test/ratchet_fuzz \
             $(BUILD_DIR)/session/test/session_fuzz \
             $(BUILD_DIR)/sched/test/sched_fuzz \
             $(BUILD_DIR)/link/test/link_fuzz \
             $(if $(SPOOL_FILE_ON),$(BUILD_DIR)/file_catalog/test/version_fuzz $(BUILD_DIR)/file_catalog/test/pull_fuzz)

fuzz: $(FUZZ_BINS)
	@for f in $(FUZZ_BINS); do echo "== $$f $(CASES)"; $$f $(CASES) || exit 1; done

# Not bare. A bare `.SECONDARY:` applies to every target matched by any
# pattern rule, silently including the object pattern above, and make does
# not rebuild a MISSING secondary when the thing depending on it already
# exists -- so adding a source would leave the build unchanged and every
# symbol in it undefined at link time. It exists to stop test objects being
# deleted as intermediates, so it names exactly those.
.SECONDARY: $(TEST_OBJS)

# The indentation, whitespace and ASCII gate. One tool, spread verbatim from
# ~/.claude/tool/style_gate.py; .style-gate.toml says which files here it
# applies to.
# TWO SECURITY PROPERTIES THE OPTIMISER COULD TAKE AWAY, each measured once by
# hand and then left in a comment. See tool/codegen_gate.py for what it does
# and does not claim -- it pins the shape each function compiles to so that a
# change stops the build, which is a tripwire rather than a proof. Skips loudly
# off x86-64 and without objdump; refuses if it cannot find a function, since
# that is indistinguishable from checking nothing.
#
# Named one per line rather than looped, because the pair is the point: a
# check added here should be a deliberate line somebody wrote.
codegencheck: $(BUILD_DIR)/constant_time/constant_time.o \
              $(BUILD_DIR)/session/commitment.o
	@# THE CONTROL, DERIVED FROM THE REAL SOURCE AND BUILT WITH THIS
	@# BUILD'S OWN CC AND FLAGS.
	@#
	@# Measured 2026-09-03 across eight cells: at clang -Os the ct check
	@# reports "shape unchanged" for an early-exit fzn_ct_memeq -- a mutant
	@# that preserves every result and destroys the only property
	@# constant_time/ exists for. -Os is this build's level and clang is
	@# what `fuzz` and `ctcheck` already use, so that is a green verdict
	@# meaning nothing on a supported toolchain.
	@#
	@# IT CANNOT BE DETECTED FROM THE OBJECT. codegen_gate.py skips for
	@# -O0, for a sanitizer build and off x86-64, all read from DWARF's
	@# producer string -- and clang records only its version there, with no
	@# flags at all, which that tool's own comment says. Nothing in a clang
	@# object says -Os.
	@#
	@# So the question is asked by experiment instead: compile a known-bad
	@# variant with the same CC and CFLAGS and see whether the gate rejects
	@# it. Rejected, the gate can discriminate here and its verdict on the
	@# real object means something. ACCEPTED, it cannot, and it says so and
	@# skips rather than reporting a pass. Same shape as `ctcheck`'s own
	@# positive control.
	@#
	@# DERIVED BY SUBSTITUTION RATHER THAN WRITTEN OUT, and that is the
	@# second version. The first was a hand-written early-exit memeq and it
	@# was REJECTED at clang -Os -- so it would have reported "this
	@# toolchain can discriminate" while the real mutant still passed. It
	@# differed from the real function in dropping `volatile uint8_t diff`,
	@# which is enough to change what clang emits. A control that is not
	@# the real function minus one line is a different program, and this
	@# one was a non-discriminating check inside the fix for a
	@# non-discriminating check.
	@#
	@# THE SUBSTITUTION IS ASSERTED TO MATCH EXACTLY ONE LINE, and that is
	@# stronger than checking the result differs. A pattern matching twice
	@# would build a control with two mutations, and a pattern matching
	@# nothing would build one identical to the real function -- which the
	@# gate would accept, correctly reporting that it cannot discriminate,
	@# but for a reason that is this recipe's fault rather than the
	@# compiler's. Naming the count tells those apart.
	@#
	@# PIPED TO THE COMPILER RATHER THAN WRITTEN OUT. BUILD_DIR defaults to
	@# `.` for the in-place build, so a generated .c lands in the source
	@# tree -- it did, in `tool/`, and `make style` refused it for its
	@# indentation. The gate catching that is the gate working; leaving a
	@# generated source where a person might read it as tracked is not
	@# something to fix by adding an exclusion.
	@mkdir -p $(BUILD_DIR)/tool
	@n=`grep -c 'diff |=' constant_time/constant_time.c`; \
	if [ "$$n" -ne 1 ]; then \
		echo "codegencheck: the control substitution matches $$n lines of" >&2; \
		echo "codegencheck: constant_time.c, wanted exactly 1 -- the control" >&2; \
		echo "codegencheck: it would build proves nothing." >&2; \
		exit 1; \
	fi
	@sed 's#^.*diff |=.*$$#        if (pa[i] != pb[i]) return 0;#' \
	  constant_time/constant_time.c \
	  | $(CC) $(FZN_PROBE_CPPFLAGS) $(CFLAGS) -Iconstant_time \
	    -x c - -c -o $(BUILD_DIR)/tool/ct_control.o
	python3 tool/codegen_gate.py ct $(BUILD_DIR)/constant_time/constant_time.o \
	                               $(BUILD_DIR)/tool/ct_control.o
	@# AND A CONTROL FOR THE WIPE CHECK, WHICH IS NOT BLIND ANYWHERE AND
	@# GETS ONE ANYWAY.
	@#
	@# Measured 2026-09-03 over the same eight cells that found the ct
	@# hole -- gcc and clang at -O1, -O2, -Os and -O3. All eight reject a
	@# derive_root missing one `fzn_wipe` call and accept the real one.
	@#
	@# THE ASYMMETRY IS THE INTERESTING PART AND IT IS STRUCTURAL. The ct
	@# check INFERS a property from instruction shape, and shape is a
	@# function of the toolchain -- which is how clang -Os came to accept
	@# a mutant. This one COUNTS CALLS TO A NAMED SYMBOL, and a call to an
	@# external function is not something an optimiser is free to reshape
	@# away: `fzn_wipe` lives in another translation unit, so without LTO
	@# there is nothing to inline. That is the general form worth
	@# remembering when a gate is written -- ask what the check is a
	@# function of, not just whether it passes.
	@#
	@# It is here because "measured robust in a session" and "re-measured
	@# every build" are different things, and this file has spent a day on
	@# the difference. It costs one compile.
	@n=`grep -c 'fzn_wipe(derived, sizeof(derived));' session/commitment.c`; \
	if [ "$$n" -ne 1 ]; then \
		echo "codegencheck: the wipe control deletes $$n lines of" >&2; \
		echo "codegencheck: commitment.c, wanted exactly 1." >&2; \
		exit 1; \
	fi
	@grep -v 'fzn_wipe(derived, sizeof(derived));' session/commitment.c \
	  | $(CC) $(FZN_PROBE_CPPFLAGS) $(CFLAGS) -Isession \
	    -x c - -c -o $(BUILD_DIR)/tool/wipe_control.o
	python3 tool/codegen_gate.py wipe $(BUILD_DIR)/session/commitment.o \
	                                 $(BUILD_DIR)/tool/wipe_control.o

# COVERAGE-GUIDED FUZZING, which is a different instrument from `fuzz`.
#
# `fuzz` runs the model-based harnesses: a PRNG generates chunk sequences and
# a model says what should have happened. That finds what the generator was
# written to reach. libFuzzer keeps inputs that reach new edges and mutates
# those, so it walks into states nobody described in advance.
#
# GUIDED_TIME is per harness and defaults low enough to be worth running
# before a commit. A real campaign is `make guided GUIDED_TIME=600`.
#
# The corpus is NOT committed. It is tens of thousands of bytes of machine-
# generated input whose value is local and perishable, and a crash worth
# keeping goes into the harness as a named byte string instead -- where it is
# reviewable and runs under plain `make test`.
#
# Skips loudly without a clang that has libFuzzer, on the same reasoning as
# `analyze` and `ctcheck`: an absent tool and a clean run are otherwise the
# same silence.
#
# First campaign 2026-08-26: 1.5M executions over chunk/reassembly.c under the
# address and undefined sanitizers, 209 of 400 edges, 292 corpus units, no
# crash. The local/ parsers were run the same way from a scratch harness:
# 15.3M executions, coverage 2 -> 82, no crash.
GUIDED_TIME ?= 60
GUIDED_DIR  ?= $(BUILD_DIR)/guided

guided:
	@if ! echo 'int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long s){(void)d;(void)s;return 0;}' \
	      | clang -fsanitize=fuzzer -x c - -o /dev/null 2>/dev/null; then \
		echo "guided: no clang with libFuzzer, so it was SKIPPED"; \
	else $(MAKE) --no-print-directory guided-each; fi

guided-each:
	@# Named one per line rather than discovered, so that adding a harness
	@# here is a deliberate act and the sources each one needs are visible.
	@$(MAKE) --no-print-directory guided-one GUIDED_NAME=reassembly \
	        GUIDED_SRC="chunk/test/reassembly_guided.c chunk/reassembly.c \
	                    constant_time/constant_time.c"
	@$(MAKE) --no-print-directory guided-one GUIDED_NAME=chain \
	        GUIDED_SRC="chain/test/chain_guided.c chain/chain.c chain/revocation.c \
	                    chain/manifest.c wire/generated/hop_record.c wire/generated/chain_wire.c \
	                    wire/generated/revocation_record.c wire/generated/manifest_record.c \
	                    wire/generated/situ.c constant_time/constant_time.c"
	@$(MAKE) --no-print-directory guided-one GUIDED_NAME=record \
	        GUIDED_SRC="record/test/record_guided.c record/record.c record/journal.c \
	                    wire/generated/record_row.c wire/generated/situ.c \
	                    state/state.c log/log.c constant_time/constant_time.c"
	@$(MAKE) --no-print-directory guided-one GUIDED_NAME=freshness \
	        GUIDED_SRC="frame/test/freshness_guided.c frame/freshness.c \
	                    constant_time/constant_time.c"
	@for h in $(FUZZ_SAID); do $(MAKE) --no-print-directory guided-said GUIDED_SAID=$$h || exit 1; done

# One of the harnesses with seeds of their own, sec 2430: as `make test` builds it, for its
# seeds, and again by the same rules with clang and its sanitizers, under GUIDED_DIR.
GUIDED_CFLAGS = -O1 -g -fsanitize=fuzzer-no-link,address,undefined -DFZN_LIBFUZZER
GUIDED_JOBS  ?= 8

guided-said: $(BUILD_DIR)/$(GUIDED_SAID)
	@mkdir -p $(GUIDED_DIR)/$(notdir $(GUIDED_SAID))
	@$(BUILD_DIR)/$(GUIDED_SAID) --seeds $(GUIDED_DIR)/$(notdir $(GUIDED_SAID))
	@$(MAKE) --no-print-directory -s -j$(GUIDED_JOBS) BUILD_DIR=$(GUIDED_DIR)/build CC=clang \
	        CFLAGS="$(GUIDED_CFLAGS)" GUIDED_LINK=-fsanitize=fuzzer $(GUIDED_DIR)/build/$(GUIDED_SAID)
	@$(MAKE) --no-print-directory guided-one GUIDED_NAME=$(notdir $(GUIDED_SAID)) \
	        GUIDED_BIN=$(GUIDED_DIR)/build/$(GUIDED_SAID)

# The least coverage a guided run may report and still be believed. A harness
# that returns on its first line reports 1; the real ones report 112 to 209
# after ten seconds. Twenty is far below every real harness and far above the
# vacuous case, which is what a tripwire wants to be.
GUIDED_COV_MIN ?= 20

guided-one:
	@mkdir -p $(GUIDED_DIR)/$(GUIDED_NAME)
	@if [ -n "$(GUIDED_BIN)" ]; then cp $(GUIDED_BIN) $(GUIDED_DIR)/$(GUIDED_NAME)/fuzz; else \
	    clang -O1 -g -fsanitize=fuzzer,address,undefined -DFZN_LIBFUZZER \
	       -o $(GUIDED_DIR)/$(GUIDED_NAME)/fuzz $(GUIDED_SRC); fi
	@echo "guided: $(GUIDED_NAME) for $(GUIDED_TIME)s"
	@# THE FUZZER'S EXIT STATUS IS READ, and until now it was thrown away.
	@#
	@# This line used to pipe the run into `grep -E "INITED|DONE|ERROR|SUMMARY"`,
	@# so the recipe's status was GREP's. libFuzzer exits non-zero when it finds
	@# a crash and prints "ERROR: libFuzzer: deadly signal" -- which grep matched,
	@# and so reported success. Measured: a harness that traps on the input "AB"
	@# produced a crash artifact, printed the error, and `make guided` exited 0.
	@#
	@# A coverage-guided fuzzer that cannot report a crash is the one instrument
	@# here whose entire purpose is finding them. The old comment on the line
	@# above -- "read the coverage, not the exit code" -- was an instruction to
	@# the person watching, standing in for a check nobody had written.
	@#
	@# Redirected to a file rather than piped, because `pipefail` is not in
	@# POSIX sh and make's shell is not guaranteed to have it.
	@# Paths below are relative BECAUSE OF THE `cd`. The first version of this
	@# kept the $(GUIDED_DIR)/$(GUIDED_NAME) prefix after changing into that
	@# directory, so every path resolved one level too deep, `cat` found no
	@# status file, and the exit-status test silently did nothing. A crashing
	@# harness was still caught -- by the coverage check below, which is a
	@# different check answering a different question. The check written for
	@# crashes had to be watched failing to fire to be found.
	@cd $(GUIDED_DIR)/$(GUIDED_NAME) && \
	    { ./fuzz . -max_total_time=$(GUIDED_TIME) -rss_limit_mb=2048 -timeout=5 -max_len=4096 \
	        > run.log 2>&1; echo $$? > run.status; }; \
	    grep -E "INITED|DONE|ERROR|SUMMARY" run.log || true; \
	    rc=`cat run.status`; \
	    if [ "$$rc" -ne 0 ]; then \
	        echo "guided: $(GUIDED_NAME) FAILED -- the fuzzer exited $$rc."; \
	        echo "guided: a crash artifact is in $(GUIDED_DIR)/$(GUIDED_NAME)/."; \
	        exit 1; \
	    fi
	@# AND THE COVERAGE IS READ, not merely printed.
	@#
	@# libFuzzer reports `cov: N` on its INITED and DONE lines. The check is
	@# an ABSOLUTE FLOOR rather than growth, and the distinction matters: the
	@# corpus directory persists between runs, so a saturated corpus
	@# legitimately finds nothing new and a growth test would fail an honest
	@# re-run. What must never pass is a harness that reached NOTHING, and
	@# that is what a floor detects. Measured: a harness whose body is
	@# `return 0` reports cov 1; the four real harnesses report 112 to 209.
	@#
	@# A missing number is a failure too. A grep that matches nothing is not a
	@# check that passed -- which is the same mistake the piped `grep` above
	@# was making with the exit status.
	@d=`grep -o 'DONE *cov: [0-9]*' $(GUIDED_DIR)/$(GUIDED_NAME)/run.log | \
	     tail -1 | tr -dc '0-9'`; \
	if [ -z "$$d" ]; then \
		echo "guided: $(GUIDED_NAME) -- no DONE coverage line, so nothing was checked."; \
		echo "guided: the run did not finish, or libFuzzer changed its output."; \
		exit 1; \
	fi; \
	if [ "$$d" -lt "$(GUIDED_COV_MIN)" ]; then \
		echo "guided: $(GUIDED_NAME) reached cov $$d, below the floor of $(GUIDED_COV_MIN)."; \
		echo "guided: the harness is not reaching the code it is meant to drive."; \
		exit 1; \
	fi; \
	echo "guided: $(GUIDED_NAME) reached cov $$d"
	@# A CORPUS THAT DID NOT GROW MEANS THE HARNESS RETURNED EARLY, which is
	@# how the first version of this reported 61 million clean executions
	@# while every one of them bailed on its first line. The check is that
	@# the run kept more than the one unit libFuzzer starts with.
	@n=`ls $(GUIDED_DIR)/$(GUIDED_NAME) | grep -c '^[0-9a-f]\{40\}$$' || true`; \
	if [ "$$n" -lt 2 ]; then \
		echo "guided: $(GUIDED_NAME) kept $$n corpus unit(s) -- it is not reaching the code"; \
		echo "guided: a run that grows no corpus is not evidence of anything."; \
		exit 1; \
	fi; \
	echo "guided: $(GUIDED_NAME) kept $$n corpus units, so the search was real"

# IS THE CONSTANT-TIME COMPARISON ACTUALLY CONSTANT-TIME?
#
# `codegencheck` above counts branches in an object file, and
# tool/codegen_gate.py is explicit that this is "a tripwire rather than a
# proof". This asks the question directly: memcheck tracks definedness per
# bit and reports any conditional jump or memory address computed from data
# it considers undefined, so marking the two buffers undefined turns valgrind
# into a secret-dependence detector. Langley's ctgrind.
#
# IT RUNS THE BINARY TWICE ON PURPOSE. A memcheck that reports nothing and a
# memcheck that was never able to report anything look identical -- the build
# lost -DFZN_HAVE_VALGRIND, the binary was stale, valgrind ran something
# else. So the second run swaps in memcmp over the same poisoned buffers and
# this target FAILS IF THAT IS NOT REPORTED. The clean run means something
# only because the dirty one was seen.
#
# Not in `test`: valgrind is not on every machine, and it skips loudly rather
# than passing, since an absent tool and a clean one are otherwise the same
# silence.
CT_VG_BIN := $(BUILD_DIR)/constant_time/test/secret_flow_valgrind

ctcheck:
	@if ! command -v valgrind >/dev/null 2>&1; then \
		echo "ctcheck: no valgrind on PATH, so it was SKIPPED"; exit 0; \
	elif [ ! -f /usr/include/valgrind/memcheck.h ]; then \
		echo "ctcheck: valgrind headers absent, so it was SKIPPED"; exit 0; \
	else \
		mkdir -p $(dir $(CT_VG_BIN)) && \
		$(CC) $(CFLAGS) -DFZN_HAVE_VALGRIND -o $(CT_VG_BIN) \
		      constant_time/test/secret_flow_test.c constant_time/constant_time.c && \
		echo "ctcheck: fzn_ct_memeq, with both inputs marked secret" && \
		valgrind -q --error-exitcode=9 --track-origins=yes $(CT_VG_BIN) || \
			{ echo "ctcheck: FAILED -- control flow depended on secret data"; exit 1; }; \
		echo "ctcheck: positive control -- memcmp over the same secrets" && \
		if valgrind -q --error-exitcode=9 $(CT_VG_BIN) --leaky >/dev/null 2>&1; then \
			echo "ctcheck: FAILED -- memcmp over secret data was NOT reported."; \
			echo "ctcheck: the clean run above therefore proves nothing."; exit 1; \
		fi; \
		echo "ctcheck: reported, so the clean run above is evidence and not silence"; \
	fi

# STATIC ANALYSIS, from two tools that disagree about what to look for.
#
# Neither is in `test`, because both are slow and neither is a gate this
# project owns -- a new compiler release inventing a finding would break a
# build that changed nothing, which is the argument that keeps -Werror out
# too. Run deliberately, and read.
#
# Both skip loudly when absent rather than passing, since a missing analyser
# and a clean one produce the same silence otherwise.
#
# First run 2026-08-20: zero findings from either, over the library and the
# tests. Recorded in project.md as a result rather than a habit -- what makes
# it worth anything is that it had never been run at all.
#
# AT -O0, NOT -Os, measured 2026-10-27 with gcc 14.2: a three-line control
# that leaks a malloc on one path draws -Wanalyzer-malloc-leak at -O0 and
# nothing at -Os, the level this target built at until then. So the zero
# of 2026-08-20 was taken by an analyser that could not see that much, and
# says less than it seems to. This is no build anybody ships, so -Os, the
# rule for those, does not bind it.
#
# THE FUZZ HARNESSES ARE LEFT OUT, measured 2026-11-02 (sec 823): at -O0 the
# analyser spent more than 65 minutes on session/test/session_fuzz.c alone,
# a 746-line driver of random inputs, and the target never reached cppcheck.
# A harness's loops over random cases are what its path search explodes on,
# and the code they drive is the library, analysed here anyway. So this
# builds the library, fuzznetd and every other test binary -- built, not
# run, since analysing needs only the compile.
ANALYZE_BINS = $(patsubst $(BUILD_DIR)/%,$(BUILD_DIR)-analyze/%, \
                 $(filter-out %_fuzz,$(TEST_BINS)) $(FUZZNETD))

analyze:
	@if $(CC) -fanalyzer -x c /dev/null -o /dev/null -c 2>/dev/null; then \
		echo "analyze: gcc -fanalyzer over the library and the tests, fuzz harnesses left out"; \
		$(MAKE) --no-print-directory $(ANALYZE_BINS) BUILD_DIR=$(BUILD_DIR)-analyze \
		        CFLAGS="-O0 -g -fanalyzer" 2>&1 | grep -E "Wanalyzer" || true; \
	else \
		echo "analyze: this compiler has no -fanalyzer, so it was SKIPPED"; \
	fi
	@# OFF THE SUB-MAKE'S LINE, sec 525: there it ran under `make -n` too.
	@rm -rf $(BUILD_DIR)-analyze
	@if command -v cppcheck >/dev/null 2>&1; then \
		echo "analyze: cppcheck --check-level=exhaustive over the library"; \
		cppcheck --enable=warning,performance,portability \
		         --check-level=exhaustive --inline-suppr \
		         --suppress=missingIncludeSystem --quiet -I. $(SRCS) 2>&1 \
		         | grep -vE "normalCheckLevel" || true; \
	else \
		echo "analyze: no cppcheck on PATH, so it was SKIPPED"; \
	fi
	@echo "analyze: done -- read the output above; this target reports and does not gate"

# WHICH GUARDS IS ANYTHING ACTUALLY HOLDING TO ACCOUNT? Breaks one at a time
# and rebuilds through `make test`. See tool/sabotage.py, which carries the
# list and the reasoning; project.md sec 36 has what the first sweep found.
#
# DELIBERATELY NOT PART OF `make test`, and not because it is slow. It
# REWRITES TRACKED FILES IN PLACE and restores them afterwards, which is not
# something a routine gate should do in a tree more than one session works
# in. It refuses outright if the files it edits have uncommitted changes, so
# the worst case after a hard kill is `git checkout` on files that had
# nothing to lose.
#
# tool/sabotage.py exits 1 when it finds a guard nothing catches, and 2 when
# the run itself cannot be trusted -- a control that was not caught, a
# pattern that matched nothing, a restore that did not reproduce the
# original. The second is not a milder version of the first: it means the
# output above it says nothing at all.
#
# THROUGH THIS TARGET BOTH ARRIVE AS make's EXIT 2, because make reports any
# failed recipe that way, so the distinction survives in the printed text
# and not in $?. Read the last lines, or run the tool directly when a script
# needs to tell the two apart. This comment said otherwise until the
# difference was measured.
#
# `sync-clear-plan` USED TO HANG rather than fail, taking
# sim/test/network_test past any sensible bound, and this comment priced a
# full run at its timeout accordingly. a1af82d bounded the plan count that
# harness walks and the entry has failed fast since; measured 2026-09-03 at
# under ten seconds, two days after the fix and with the warning still here.
# A FULL SWEEP IS AFFORDABLE, AND THIS COMMENT SAID OTHERWISE FOR LONGER
# THAN IT WAS TRUE. It read "builds plus one `make test` each, and nothing
# budgets a timeout", which is accurate about the SHAPE and was taken as a
# reason not to run one -- so the table grew from the 42 entries sec 52 swept
# to 321 with no full run in between. Measured 2026-09-08: 321 entries in
# 40.6 minutes wall clock, about 7.6 seconds each, incremental builds doing
# most of the work.
#
# Run it with `make sabotage ARGS=--timeout\ 300` after landing a batch of
# entries, and record the verdict counts. See project.md sec 52 and sec 206.
#
# `make sabotage ARGS=--verify` is the read-only half: it checks that every
# entry still names exactly one site, builds nothing, and is what `make
# style` runs. An entry whose pattern has stopped matching tests nothing
# while sitting in a table that reads as coverage.
#
# `make sabotage ARGS=--list` prints the entries without running anything.
sabotage:
	@python3 tool/sabotage.py $(ARGS)

# WHICH PUBLIC FUNCTIONS NO TEST NAMES. Hand-run and deliberately NOT part
# of `check`: it waives three names with reasons, and `evidence.md` is
# explicit that a gate carrying a waiver list is one that gets switched off
# by instalments. A tool with no target is a tool nobody runs, though, which
# is why it has a name here rather than only a path. sec 262.
reach:
	@python3 tool/public_reach.py

# EVERY GATE THIS PROJECT HAS, under the name thirteen of the seventeen
# private projects already use. Measured by collecting `.PHONY` across every
# sibling Makefile: `check` is there and it means the same thing everywhere
# -- hydra and beerssh spell it `style test`, fmake adds its version check,
# situ adds typecheck and lint. fuzznet had the gates and no entry point, so
# somebody arriving from another tree typed `make check` and got "No rule to
# make target".
#
# WHAT IS DELIBERATELY NOT IN IT. `schema` needs SITU_DIR and refuses
# without it, so it would make this target fail on a machine with no situ
# checkout -- it is a gate that runs when a second repository is present and
# says so when it is not. `fuzz` at its default 200000 cases and `coverage`
# and `analyze` are measurements rather than gates, and report without
# refusing. `sabotage` REWRITES TRACKED FILES, which nothing that reads as
# "check my work" should ever do.
#
# `test` already depends on `codegencheck`, so the constant-time and wipe
# tripwires are inside this without being named.
#
# `ctcheck` IS NAMED, AND JOINED THIS ON 2026-09-03. It was left out on the
# ground that valgrind is not on every machine -- which is an argument about
# `test`, the inner loop, and not about this target, which already tolerates
# a loud skip: `ctcheck` prints SKIPPED and exits 0 without valgrind or its
# headers, exactly as `analyze` does without cppcheck.
#
# What moved the decision is that it is a GATE and not a measurement. It
# refuses with exit 1 on a finding and carries its own positive control --
# it re-runs the same binary with `--leaky` and fails if valgrind does NOT
# report that one, so a clean first run is evidence rather than silence.
# That is the property `fuzz`, `coverage` and `analyze` lack and the reason
# they stay out.
#
# AND IT IS NOW THE ONLY PORTABLE WITNESS FOR THE PROPERTY. The codegen
# tripwire infers from instruction shape, and at clang -Os that shape does
# not distinguish `fzn_ct_memeq` from an early-exit version of it -- so
# since the control landed, the tripwire honestly SKIPS there. Without this
# line, `make check` on a clang box would verify the constant-time property
# not at all. valgrind observes the branch on secret data rather than
# inferring it, which is why it does not care which compiler emitted what.
# project.md sec 53 has the eight-cell matrix.
#
# It costs 1.8s here.
check: style cites model test installcheck device-check ctcheck sancheck arrangements qrcheck qttycheck herecheck livecheck \
       livecheck-lean

# THE TRUST RULES' MODEL, variant against variant (sec 1829): today's
# results pinned, so a change that moves them is seen. About a second.
model: $(MONO_DIVN) $(MONO_TRUST)
	timeout 120 python3 tool/auth_model.py
ifneq ($(MONO_DIVN),)
	@# AND THE DIVISION'S JUDGE, sec 1854: each of its cases made of real records.
	python3 tool/auth_division.py --cases | timeout 120 $(MONO_DIVN) -
	@# AND THE TRUSTED SET'S, sec 1863.
	python3 tool/auth_set.py --cases | timeout 120 $(MONO_TRUST) -
endif

# EVERY `sec N` THE TREE CITES NAMES A SECTION, in project.md or
# doc/journal.md (sec 1403): the checker's own cases first, so a checker
# that has stopped catching anything fails rather than passing.
cites:
	python3 tool/test_live_all.py
	python3 tool/test_sec_cites.py
	python3 tool/sec_cites.py

# THE SUITE AGAIN UNDER AddressSanitizer AND UBSan, on the holder's
# instruction 2026-09-04. What it costs is roughly the test time again; what
# it buys was measured the same day, before it was asked for: one real defect
# in one run -- a view into a stack buffer whose scope had ended, in a test
# that had passed `make check` a dozen times, `make fuzz` at 200000 cases per
# harness and three coverage runs, because the bytes were still there.
# project.md sec 86.
#
# `runtests` AND NOT `test`, WHICH IS THE WHOLE CARE IN THIS TARGET.
# `test` is `codegencheck runtests`, and `codegencheck` SKIPS a sanitizer
# build outright -- it reads the emitted shape of two security-critical
# functions, and instrumentation deliberately changes that shape. So a
# sanitized `test` would run the codegen gate, have it decline, and report a
# pass over a check that inspected nothing. Running `runtests` leaves
# `codegencheck` where it means something: on the plain build above.
#
# A SEPARATE BUILD_DIR because the header at the top of this file says so and
# says why: the objects are not interchangeable and mixing them produces a
# link nobody can explain. Derived from the caller's rather than hard-coded,
# so `make check BUILD_DIR=out` sanitizes into `out-san`; `.gitignore` covers
# both spellings.
#
# THE TREE IS KEPT, not removed. `coverage` deletes its own because it is a
# one-off measurement; this runs on every check, and rebuilding the whole
# suite under a sanitizer each time would make the gate cost what nobody
# would pay. `clean` removes it.
# EACH FEATURE OFF, ONE BUILD EACH (sec 822): every switch this file offers
# turns a feature off, and nothing built the tree that way. A daemon that
# had not compiled without spool files for weeks, and a filer the record
# store needs defined only beside log packing, both reached a phone build
# first -- fuzzypickles', at Android API 28, where libzstd is absent. So
# `check` builds `all` once with each off, in a directory of its own beside
# the sanitizer's.
ARRANGEMENTS ?= FZN_LOG_PACK=0 FZN_LOG_FILE=0 FZN_SPOOL_FILE=0 FZN_CLAIM_FILE=0 \
                FZN_FILES=0 $(LEAN_SERVICES)

arrangements:
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@for a in $(ARRANGEMENTS); do \
		$(MAKE) --no-print-directory -s all BUILD_DIR=$(BUILD_DIR)-arr-$${a%%=*} $$a \
			|| { echo "arrangements: the tree does not build with $$a"; exit 1; }; \
		echo "arrangements: builds with $$a"; \
	done
	@# THE RECOGNISER NEEDS NO QT: a consumer's terminal and command line read a card by
	@# it, and with no Qt here the manifest named none of it and their build stopped.
	@$(if $(QR_DECODE_ON),$(MAKE) --no-print-directory -s manifest FZN_GUI=0 | grep -q '^backend qr/decode.c ' \
		|| { echo "arrangements: with no GUI the manifest names no recogniser"; exit 1; },echo "arrangements: no quirc here, so no recogniser to name")
	@# NOR DOES THE FILE CATALOG, sec 2150: a phone's or a server's build takes it with no GUI.
	@$(if $(SPOOL_FILE_ON),for c in $(OVER_SPOOL_SRCS) $(if $(CLI_ON),cli/catalog_cli.c); do \
		$(MAKE_UNMARKED) --no-print-directory -s manifest FZN_GUI=0 | grep -qxF "backend $$c FZN_SPOOL_FILE_ON" \
			|| { echo "arrangements: with no GUI the manifest does not name $$c"; exit 1; }; \
	done,echo "arrangements: no spool on disk here, so no file catalog to name")

# TWO THREADS CALLING AT ONCE UNDER ThreadSanitizer, sec 2090: a race on any
# room the client writes is reported, whether or not it crossed an answer in
# this run. Its own tree, as sancheck's.
.PHONY: tsancheck
tsancheck:
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@$(MAKE) --no-print-directory BUILD_DIR=$(BUILD_DIR)-tsan SANITIZE=thread $(BUILD_DIR)-tsan/local/test/rpc_threads_test
	@$(BUILD_DIR)-tsan/local/test/rpc_threads_test
	@echo "tsancheck: two threads calling at once, no race reported"

sancheck:
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@echo "sancheck: the suite under AddressSanitizer and UBSan"
	@$(MAKE) --no-print-directory runtests BUILD_DIR=$(BUILD_DIR)-san SANITIZE=1 RUN_ALL=1

# EVERY LIVE SCRIPT, whatever fails, several at a time, sec 1849: an hour or so,
# where `livecheck` is many and ends at the first failure. LIVE_JOBS=N at once.
LIVE_JOBS ?=
# WHAT ITS SCRIPTS RUN IS ONE LIST, `livecheck`'s own, sec 2128: a second list
# here lacked the year's probe, and live_year failed in every run of this. The
# faults build is needed by both: `livecheck` runs three of its scripts on it.
LIVE_NEEDS := $(FUZZNETD) $(EXT_DAEMON) $(BRIDGE) $(DEVICE_SIM) $(RPC_PROBE) $(BUILD_DIR)/fuzznet \
              $(BUILD_DIR)/fuzznet-duplicates $(YEAR_PROBE) $(BUILD_DIR)/local/test/rpc_threads_test
.PHONY: live-needs
live-needs: $(LIVE_NEEDS)
livecheck-all: $(LIVE_NEEDS) fuzznetd-faults
	@python3 tool/test_live_all.py
	@MAKE="$(MAKE_UNMARKED)" python3 tool/live_all.py $(BUILD_DIR) $(LIVE_JOBS)

# THE LIVE SCRIPTS OVER A SANITIZED DAEMON, sec 889: `sancheck` reaches what
# the suite does, and two faults only a running node reached were found from
# outside it. Any report fails, whatever the script said. Its own target, an
# hour or so by LIVE_JOBS=14; every script since sec 2317.
livecheck-san:
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@$(MAKE) --no-print-directory SANITIZE=1 BUILD_DIR=$(BUILD_DIR)-san live-needs fuzznetd-faults $(BUILD_DIR)-san/tool/san_control
	@MAKE="$(MAKE_UNMARKED)" timeout 21000 python3 tool/live_sanitized.py $(BUILD_DIR)-san $(LIVE_JOBS)

# AND WITH EACH HOST DAMAGING what it says to the others, sec 2323, LIVE_DAMAGE
# per cent of it: what a trusted peer may send is read by the whole of a host here.
LIVE_DAMAGE ?= 3
livecheck-damage:
	@$(MAKE) --no-print-directory SANITIZE=1 BUILD_DIR=$(BUILD_DIR)-san live-needs fuzznetd-faults $(BUILD_DIR)-san/tool/san_control
	@MAKE="$(MAKE_UNMARKED)" timeout 21000 python3 tool/live_sanitized.py $(BUILD_DIR)-san $(or $(LIVE_JOBS),4) $(LIVE_DAMAGE)

# A SUB-MAKE MAKE DOES NOT MARK RECURSIVE. sec 525. Make runs a recipe line
# naming $(MAKE) even under `make -n`, and the sub-make inherits the -n --
# so EVERYTHING ELSE ON THAT LINE runs for real in a dry run, and anything
# reading the sub-make's output reads its printed commands instead. `make -n
# style` harvested `echo`, `for` and `printf` as manifest kinds and failed
# naming the README; `make -n qtty` took a real `git archive` and qmake and
# then failed, the sub-build having only printed.
#
# THE INDIRECTION IS THE FIX. Make marks a line recursive only when its
# recipe text names $(MAKE) or ${MAKE} itself -- measured with GNU make
# 4.4.1, a line naming it through this variable is printed under -n like any
# other and not run, and a real run is unchanged. So: $(MAKE) literally only
# on a line that does nothing but recurse; through this where the line also
# reads what the sub-make prints or works around it; and a state write
# never shares a line with a literal $(MAKE) (`analyze` keeps its `rm -rf`
# on a line of its own). The question that finds these is what else is on
# the line, not whether its output is read -- claude-guidelines, from
# raidcfgd.
MAKE_UNMARKED = $(MAKE)

# STYLE BUILDS WHAT IT INSPECTS, since sec 231. The renderer sweep reads
# `nm` over $(SRCS)'s objects and the guard above refuses when one is
# missing -- correctly, since a sweep over a subset reports a pass over less
# than the build made. But `check` runs `style` FIRST, so on a fresh clone
# the documented entry point stopped at a message telling the reader to build
# something `check` was about to build anyway.
#
# Measured on a clone of this repository: `make check` failed at
# `constant_time/constant_time.o is missing` before compiling anything, under
# this Makefile AND under the one before sec 231 -- so it has been that way
# since the guard was added on 2026-09-04, and widening the guard did not
# cause it.
#
# The prerequisite costs nothing on a warm tree and costs `check` nothing at
# all, since `test` builds the same objects a moment later. What it removes is
# a first impression that reads as a broken makefile.
style: $(OBJS)
	@# THE GATE'S OWN CONTROL, AND IT RUNS BEFORE THE GATE'S VERDICT.
	@# `style_gate.py` is a detector whose failure mode is SILENCE: run
	@# over a conforming tree it prints the same sentence whether every
	@# rule is live or every rule has been deleted, so a pass is evidence
	@# only once something has shown it can fail. That suite arrived here
	@# in 83cf7ff and had no caller; a control nobody runs is a control
	@# that has stopped controlling.
	@#
	@# The ORDER is the point rather than the inclusion. Running it after
	@# the gate would let a gate that can no longer speak report "35 files
	@# conform" first, which is the sentence somebody quotes. Running it
	@# first means make stops before that sentence exists.
	@#
	@# About 8 seconds, stdlib only. THE TEST COUNT IS DELIBERATELY NOT
	@# WRITTEN HERE: this file is copied from ~/.claude/tool and another
	@# session synced two more controls into it within the hour, taking it
	@# from 101 to 103 while this comment was being drafted. A count in a
	@# comment beside a file somebody else keeps in sync is stale by
	@# construction. Measured 2026-09-05: it
	@# spawns one bounded subprocess per case with `timeout=120`, builds
	@# every fixture inside a `TemporaryDirectory` context manager, and
	@# left zero directories behind in /tmp -- counted, not assumed.
	@#
	@# IT HAD A HOLE, found by sabotaging it rather than by trusting it.
	@# Neutering `python_ascii_problems` so it reports nothing silenced the
	@# gate on a valid Python file whose em dash sits in a comment, and the
	@# whole suite still passed: C's tokeniser path had a fixture and
	@# Python's did not. Fixed at the source on the holder's instruction and
	@# taken back with `sync.py fuzznet`; project.md sec 112 has it.
	@#
	@# THE COMMENT STAYS BECAUSE THE NEXT HOLE WILL NOT ANNOUNCE ITSELF
	@# EITHER. A suite that has been sabotaged once is a suite with one
	@# known hole closed, not a suite without holes, and "the gate has a
	@# test suite" is the sentence somebody will quote instead.
	python3 tool/test_style_gate.py
	python3 tool/style_gate.py check
	@# AND project.md HELD TO THE TREE, which `check` cannot see: it reads
	@# whitespace and indentation, while a heading stated twice or a
	@# backticked path naming no file is a `docs`-mode finding. Added
	@# 2026-10-07 on the holder's instruction, after a sweep found this
	@# target running one half of the gate it is named for. No count
	@# written here, for the reason given above about synced files.
	python3 tool/style_gate.py docs
	@# THE SABOTAGE TABLE IS A LIST KEPT BY HAND, and it is the one list
	@# here whose staleness is invisible. `make sabotage` says so when it
	@# runs, and it rewrites tracked files, so it is deliberately outside
	@# `check` and gets run when somebody remembers -- which left
	@# `seal-open-clears-out` matching two sites, and therefore testing
	@# nothing, from 2026-09-01 to 2026-09-03. See project.md sec 52.
	@#
	@# `--verify` counts substrings. It opens no compiler and writes no
	@# byte, which is what makes it safe to put in a routine gate that
	@# `sabotage` itself can never be part of.
	python3 tool/sabotage.py --verify
	@# AND NO TWO ENUMERATORS SHARE A VALUE, which nothing else here would
	@# catch: a value clash is not a type error, so it compiles, passes every
	@# unit gate, and surfaces as one family being routed into another's
	@# handler. fuzzypickles paid for exactly that on 2026-09-04 and reported
	@# it; wire/bytes.h answers it for the object tags with a static-assert
	@# chain, and this answers it for the other 37. project.md sec 74.
	python3 tool/enum_gate.py
	@# AND NO LIBRARY SOURCE THROWS AWAY A STATUS IT WAS HANDED, which is
	@# sec 75's finding one step out: that seam cannot report a failure, and
	@# this is a failure reported and dropped. Zero today across 131
	@# status-returning functions, and a property nobody checks is one that
	@# stops being true quietly. project.md sec 76.
	python3 tool/status_gate.py
	@# AND EVERY LITERAL REPLY OPENS WITH A WORD THE VOCABULARY HAS: one it
	@# does not reads as no reply at all. fuzznetd said `absent` in three
	@# places until fuzzypickles' client refused it. project.md sec 646.
	python3 tool/reply_gate.py
	@# EVERY .c IN THE TREE MUST BE IN A LIST -- the fourth instance of one
	@# pattern and the last that was not mechanically checked. HDRS against
	@# `install`, GEN_SRCS against `coverage`, TEST_BINS against .gitignore,
	@# and SRCS against the tree: each is a list kept by hand, and each guard
	@# is only as wide as the list it iterates. The first three are compared
	@# against another list. This one has no second list, so it is compared
	@# against the filesystem.
	@#
	@# It is what would have caught the Monocypher bindings, which were in the
	@# tree, built, linked and run, and in no list `make coverage` reads.
	@# `.claude/` IS PRUNED FROM EVERY SWEEP BELOW, along with the build
	@# directories. It holds tooling configuration rather than project
	@# content -- and, when more than one agent is working in this tree, git
	@# worktrees under `.claude/worktrees/`, each a full checkout. Without
	@# the prune every sweep here reports several hundred copies of the same
	@# files as unlisted, which is a gate that has stopped saying anything.
	@# TWO SOURCES ARE BUILT ONLY BY THEIR OWN TARGET and belong in no list
	@# a default build reads: `tool/consumer_check.c` needs an installed
	@# tree, and `qr/test/qr_quirc_check.c` needs a quirc checkout. Naming
	@# them here rather than widening the sweep keeps the gate exact -- a
	@# third one has to be added deliberately and says why. The third and
	@# fourth: `qr/decode.c` and its suite, the recogniser over quirc,
	@# built by `qrcheck` for the same reason as the quirc check. The fifth:
	@# `tool/rpc_probe.c`, the typed client at a running node, built by
	@# `livecheck`, which starts the node it needs (sec 1098). The sixth:
	@# `tool/sticker_convert.c`, built by `sticker-convert` and by its test,
	@# kept apart so it can be retired (sec 1278). The seventh:
	@# `tool/year_probe.c`, what a year's store costs the client, built by
	@# `livecheck` for tool/live_year.py (sec 2007).
	@# The eighth: `tool/san_control.c`, which does wrong on purpose so that
	@# `livecheck-san` proves its sanitizer reports, built by that alone (sec 2129).
	@# And the log's packing, listed whether or not this machine has zstd to
	@# build it with: without, style failed on the NAS for no fault of a file's.
	@known=" $(SRCS) $(PROG_SRCS) $(TEST_SRCS) $(GEN_SRCS) $(GEN_TEST_SRCS) $(MONO_SRCS) $(MONO_TSRC) \
	         $(FLOG_TSRC) tool/consumer_check.c qr/test/qr_quirc_check.c \
	         qr/decode.c qr/test/decode_test.c tool/rpc_probe.c tool/sticker_convert.c tool/year_probe.c tool/san_control.c $(BOARD_SRCS) \
	         term/png_decode.c term/test/png_decode_test.c term/jpeg_decode.c term/test/jpeg_decode_test.c \
	         $(LOG_PACK_SRCS) $(LOG_PACK_TSRC) "; \
	unlisted=; n=0; \
	for c in `find . -name '*.c' -not -path './build/*' -not -path './san/*' \
	                 -not -path './*-coverage/*' -not -path './.claude/*' \
	                 $(VENDOR_PRUNE) | sed 's|^\./||' | sort`; do \
		n=$$((n + 1)); \
		case "$$known" in *" $$c "*) ;; *) unlisted="$$unlisted $$c" ;; esac; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no C sources found, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$unlisted" ]; then \
		echo "style: C sources in the tree and in no list:$$unlisted"; \
		echo "style: nothing reading SRCS -- coverage, installcheck -- can see them."; \
		exit 1; \
	fi; \
	echo "style: $$n C sources, all named in a list"
	@# AND EVERY FUZZ HARNESS MUST BE IN FUZZ_BINS, a fifth hand-maintained
	@# list and the one still unchecked.
	@#
	@# vocabulary_fuzz.c was in TEST_SRCS and TEST_BINS, so `make test` ran
	@# it at the default case count, and absent from FUZZ_BINS, so `make
	@# fuzz CASES=2000000` never touched it. The deep campaign is the one
	@# place that omission costs anything, and nothing said so: the suite
	@# was green either way.
	@#
	@# `*_fuzz.c` is the convention every harness here follows, so the
	@# filesystem is asked directly rather than compared against another
	@# list somebody also maintains.
	@missing=; n=0; \
	listed=; \
	for b in $(FUZZ_BINS); do listed="$$listed $${b#$(BUILD_DIR)/}"; done; \
	for f in `find . -name '*_fuzz.c' -not -path './build/*' -not -path './san/*' \
	                 -not -path './*-coverage/*' -not -path './.claude/*' \
	                 $(VENDOR_PRUNE) | sed 's|^\./||' | sort`; do \
		n=$$((n + 1)); \
		bin=`echo "$$f" | sed 's/\.c$$//'`; \
		case " $$listed " in *" $$bin "*) ;; *) missing="$$missing $$bin" ;; esac; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no fuzz harnesses found, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "style: fuzz harnesses not in FUZZ_BINS:$$missing"; \
		echo "style: 'make fuzz' would never run them, whatever CASES said."; \
		exit 1; \
	fi; \
	echo "style: $$n fuzz harnesses, all in FUZZ_BINS"
	@# THE THIRD HAND-MAINTAINED LIST, and the third time one has drifted.
	@# .gitignore names each test binary rather than globbing them, for a
	@# stated reason: a pattern would also hide a source file added under
	@# that name by mistake. The cost is a line per test, and forgetting it
	@# leaves a build product in `git status` -- which matters here because
	@# the rule against blanket `git add` depends on that output being
	@# trustworthy. Noise trains people to stop reading it.
	@#
	@# HDRS versus `install` and GEN_SRCS versus `coverage` were the first
	@# two, and both were found by something breaking rather than by
	@# anybody comparing the lists. So this compares them.
	@#
	@# BUILD_DIR IS STRIPPED RATHER THAN SKIPPED ON. Both this check and the
	@# FUZZ_BINS one above used to refuse to run unless BUILD_DIR was the
	@# in-place default, on the reasoning that the paths would not match --
	@# but the prefix is incidental to what they compare, which is list
	@# membership. Stripping it makes them answer in every configuration,
	@# and a check that skips for anybody who habitually builds out of tree
	@# is a check those people do not have.
	@missing=; n=0; \
	for b in $(TEST_BINS); do \
		n=$$((n + 1)); \
		p=$${b#$(BUILD_DIR)/}; \
		grep -qx -- "/$$p" .gitignore || missing="$$missing $$p"; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no test binaries to check, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "style: test binaries missing from .gitignore:$$missing"; exit 1; \
	fi; \
	echo "style: $$n test binaries all named in .gitignore"
	@# THE CALLS QTTY BANS, BANNED HERE. project.md sec 158.
	@#
	@# `qtty` renders an unmodified Qt Widgets application on a character
	@# cell grid, and its design.md sec 7 names the four calls that make a
	@# layout unportable to one: `setContentsMargins`, `setSpacing`,
	@# `setFixedSize` and `setFixedWidth`. They hardcode pixels, and a cell
	@# is not a pixel.
	@#
	@# THAT PROJECT ENFORCES IT ON ITS OWN SHARED VIEW CODE AND CANNOT
	@# ENFORCE IT ON OURS. `gui/` exists so that every consumer shows an
	@# anchor the same way -- sec 140 -- and a widget here that a terminal
	@# cannot lay out is one a headless daemon cannot use, which is half
	@# the reason the widgets are Qt Widgets rather than QML.
	@#
	@# A GATE RATHER THAN A CONVENTION because the cost lands somewhere
	@# else: the call compiles, the desktop looks right, and the terminal
	@# is where it goes wrong -- so nothing on the machine writing it
	@# complains. sec 158 found a defect of exactly that shape by rendering
	@# rather than by reading, and this is the half that needs no qtty
	@# installed to run.
	@# AND EVERY MENU THROUGH ONE HOOK, sec 1511: a QMenu is a popup, and
	@# Qt's Android plugin aborts an app making one under TalkBack. A view
	@# opens a menu with fzn_menu_exec (gui/menu_exec.h), which a host may
	@# point at its own in-window sheet; a menu's own exec( or popup(
	@# anywhere else in gui/ is refused.
	@n=0; bare=; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		n=$$((n + 1)); \
		if grep -inE '[a-z_]*menu[a-z_]*(\.|->)(exec|popup)\(|setMenu\(' "$$f" | grep -v 'menu-exec-allow:' | grep -q .; then \
			bare="$$bare $$f"; \
		fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for menus"; exit 1; \
	elif [ -n "$$bare" ]; then \
		echo "style: a menu opened past fzn_menu_exec, which aborts an Android app under TalkBack, in:$$bare"; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) open every menu through fzn_menu_exec"; \
	fi
	@# AND NO MENU ON THE STACK IS A WINDOW'S CHILD, sec 2182: the window
	@# may go while it stands, and takes it along, and its function's end
	@# then deletes it again. A submenu, declared after its menu, may be
	@# that menu's.
	@n=0; bare=; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		n=$$((n + 1)); \
		if grep -nE '^[[:space:]]*QMenu [a-z_]+\([^)]' "$$f" | grep -q .; then \
			bare="$$bare $$f"; \
		fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for a menu with a parent"; exit 1; \
	elif [ -n "$$bare" ]; then \
		echo "style: a menu on the stack with a parent, which aborts the program where the parent goes first, in:$$bare"; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) make no menu on the stack with a parent"; \
	fi
	@# AND NOBODY PUT IN A FIELD WITHOUT A KEYBOARD, sec 2202: setFocus()
	@# brings none up on Android, so a field a person's press brings up is
	@# taken by fzn_type_here (gui/type_here.h). A field here is a name its
	@# file or that file's header declares as one; what is no plain name,
	@# as (a ? b : c)->setFocus(), hides which it is and is refused too.
	@n=0; bare=; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		[ "$$f" = gui/type_here.h ] && continue; \
		n=$$((n + 1)); h=$${f%.cpp}; h=$${h%.h}.h; [ -f "$$h" ] || h=$$f; \
		for w in $$(grep -v 'keyboard-not:' "$$f" | grep -oE '[A-Za-z_0-9)]+(->|\.)setFocus\(' | sed -E 's/(->|\.)setFocus\($$//' | sort -u); do \
			case "$$w" in *\)) bare="$$bare $$f:$$w"; continue;; esac; \
			if grep -qE "\\b(Q[A-Za-z]*Edit|QSpinBox|QDoubleSpinBox|qtkit_line_box)\\b[^;(]*\\*(const )?$$w\\b" "$$f" "$$h"; then \
				bare="$$bare $$f:$$w"; \
			fi; \
		done; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for a field without a keyboard"; exit 1; \
	elif [ -n "$$bare" ]; then \
		echo "style: a field given the focus with no keyboard on a phone (fzn_type_here, or keyboard-not: and why), in:$$bare"; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) put nobody in a field without a keyboard"; \
	fi
	@# AND NO DIALOG OF QT'S, sec 1515: a QInputDialog or QMessageBox is a
	@# second top-level window, the same abort under TalkBack as a menu. A
	@# view asks inline -- a line under its list, a press again to confirm.
	@n=0; bare=; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		n=$$((n + 1)); \
		if grep -qE 'QInputDialog|QMessageBox' "$$f"; then bare="$$bare $$f"; fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for dialogs"; exit 1; \
	elif [ -n "$$bare" ]; then \
		echo "style: a dialog of Qt's, a second window that aborts an Android app under TalkBack, in:$$bare"; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) ask inline, with no dialog of Qt's"; \
	fi
	@# AND EVERY LABEL PLAIN, sec 1506: a QLabel on Qt::AutoText turns to
	@# rich text when its text looks like markup, so whoever named a file
	@# restyled the line quoting it. gui/plain_label.h makes them plain;
	@# a `new QLabel(` anywhere else in gui/ is refused.
	@n=0; bare=; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		n=$$((n + 1)); \
		[ "$$f" = gui/plain_label.h ] && continue; \
		if grep -q 'new QLabel(' "$$f"; then bare="$$bare $$f"; fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for plain labels"; exit 1; \
	elif [ -n "$$bare" ]; then \
		echo "style: a QLabel made outside gui/plain_label.h, which may render others' words as rich text, in:$$bare"; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) make every label plain"; \
	fi
	@banned=; n=0; \
	for f in $(wildcard gui/*.cpp gui/*.h); do \
		n=$$((n + 1)); \
		if grep -nE 'set(ContentsMargins|Spacing|FixedSize|FixedWidth|FixedHeight)\(' \
		        "$$f" | grep -v 'qtty-allow:' | grep -q .; then \
			banned="$$banned $$f"; \
		fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no gui sources to check for qtty portability"; \
	elif [ -n "$$banned" ]; then \
		echo "style: pixel geometry a character cell cannot honour, in:$$banned"; \
		echo "style: qtty design.md sec 7 bans these; sec 158 says why we do too."; \
		echo "style: a deliberate one carries a 'qtty-allow:' comment and a reason."; \
		exit 1; \
	else \
		echo "style: $$n gui source(s) free of pixel geometry qtty cannot honour"; \
	fi
	@# AND EVERY HEADER MUST BE IN HDRS, which is the sixth pairing and the
	@# one still open. installcheck already refuses when an HDRS entry is
	@# not exercised by the consumer check; nothing looked the other way,
	@# and a header in the tree that HDRS does not name is one `make
	@# install` never ships -- which surfaces as a consumer's include
	@# failing on a machine that is not this one.
	@#
	@# A HEADER THE MANIFEST NAMES HAS ITS SOURCE NAMED, sec 2172: a consumer building
	@# from those lines met seventeen of them as undefined symbols. MANIFEST_APART is
	@# what is left out on purpose, each with its reason where it is set; one of those
	@# that is named after all, or gone, is refused, and so is a `link` line for a
	@# source no line names.
	@$(MAKE_UNMARKED) --no-print-directory -s manifest | awk -v apart="$(MANIFEST_APART)" ' \
		$$1 == "header" { header[$$2] = 1; next } \
		$$1 == "link" { link[$$2] = 1; next } \
		$$2 ~ /\.c(pp)?$$/ { named[$$2] = 1 } \
		END { \
			n = split(apart, a, " "); \
			for (i = 1; i <= n; i++) { \
				left[a[i]] = 1; \
				h = a[i]; sub(/\.c$$/, ".h", h); \
				if ((a[i] in named) || !(h in header) || (getline line < a[i]) <= 0) \
					{ print "style: MANIFEST_APART holds " a[i] ", which the manifest names or has no header of"; bad = 1 } \
			} \
			for (h in header) { \
				c = h; sub(/\.h$$/, ".c", c); seen++; \
				if (!(c in named) && !(c in left) && (getline line < c) > 0) \
					{ print "style: the manifest names " h " and not " c; bad = 1 } \
			} \
			for (c in link) if (!(c in named)) \
				{ print "style: the manifest has a link line for " c ", which no line names"; bad = 1 } \
			if (seen < 100) { print "style: the manifest named " seen + 0 " headers, so nothing was compared"; bad = 1 } \
			if (bad) exit 1; \
			print "style: each of " seen " headers the manifest names has its source named, or a reason" \
		}'
	@# NO INSTALLED HEADER DECLARES A REALM, and this is a gate rather
	@# than a comment because the discipline it enforces cannot be
	@# expressed any other way.
	@#
	@# project.md sec 19: a realm is established by four different
	@# mechanisms and is a property of the authenticated relationship on
	@# the channel a message arrived over, computed per arrival. It is a
	@# verb, not a column. fuzzypickles settled that from inside their own
	@# tree, and settled it by quoting THIS library's rule back at it --
	@# chain.h's "capabilities are opaque ... a library that assumed a
	@# total order would be wrong for netcfgd on its first day". A realm
	@# enum is that same error one layer up: Registered and Unregistered
	@# are propositions about a chat product and mean nothing to a library
	@# reconfiguring a router.
	@#
	@# THE STRUCTURAL FORM IS THE POINT. "Computed per arrival, never
	@# stored" held by a comment lasts until the next session that reaches
	@# for the obvious field -- which is what this one nearly built. If
	@# the library offers nowhere to PUT a realm, the discipline is
	@# enforced by there being no field to store it in, which is the same
	@# move as the ratchet's unsafe advance having no spelling.
	@#
	@# IT MATCHES DECLARATIONS, NOT THE WORD. `realm` already appears in
	@# this tree meaning something else entirely -- "root A's realm", the
	@# scope of a root key, in revocation.h and two test files -- which is
	@# the fifth question sitting in the tree before anybody looked. A
	@# check on the word would fire on correct prose; this one fires on a
	@# type or a field.
	@#
	@# AND IT CARRIES ITS CONTROL, because a pattern that matches nothing
	@# and a tree that declares nothing look identical. The control is a
	@# declaration this gate must reject, classified before any header is
	@# read.
	@ctl='	fzn_realm_t realm;'; \
	if ! printf '%s\n' "$$ctl" | grep -qE 'fzn_realm|[^a-z_]realm[ \t]*(;|\[)'; then \
		echo "style: the realm pattern does not match its own control,"; \
		echo "style: so a clean result below would mean nothing."; \
		exit 2; \
	fi
	@found=`grep -nE 'fzn_realm|[^a-z_]realm[ \t]*(;|\[)' $(HDRS) 2>/dev/null`; \
	if [ -n "$$found" ]; then \
		echo "style: an installed header declares a realm:"; \
		echo "$$found" | sed 's/^/  /'; \
		echo "style: a realm is computed per arrival and never stored -- sec 19."; \
		exit 1; \
	fi; \
	echo "style: no installed header declares a realm, and the pattern was checked"

# A `default:` IN A PRINTER'S STATE SWITCH SILENCES THE ONE WARNING THAT
# GUARDS IT. sec 8 says why -- `-Wall`'s `-Wswitch` names an enumerator with
# no case only where there is no default -- and sec 264 measured what it
# cost: eight of the 24 printers carried one, so a state added to any of
# their enums would have joined the default's line with nothing said. That
# is the FZN_TRUST_SELF defect of sec 193, which is what produced the rule.
#
# The compiler catches the second step and nothing caught the first, which
# is what this is. IT COVERS THE WIDGETS TOO, and did not at first: the same
# eight modules carried a `default:` on the gui side, which is sec 267 and is
# this gate's own population being narrower than its subject. It reads the
# switch a `default:` belongs to rather than the file, because
# `cli/provision_print.c` has one that is RIGHT: it maps
# an unnamed verify error to FZN_PROVISION_LINE_REFUSED, and a fall-through
# to a refusal fails closed where a fall-through to a line does not.
	@bad=; n=0; \
	for f in $(wildcard cli/*_print.c gui/*_view.cpp); do \
		n=$$((n + 1)); \
		if awk '/switch \(/ { sw = $$0 } \
		        /^[ \t]*default:/ { \
		                if (sw ~ /switch \((state|stream_state|said)\)/) \
		                        print FILENAME ":" NR; \
		        }' "$$f" | grep -q .; then \
			bad="$$bad $$f"; \
		fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no printers or widgets to check for absorbed states"; exit 1; \
	elif [ -n "$$bad" ]; then \
		echo "style: a default in a state switch, so a new state is absorbed:$$bad"; \
		echo "style: name the state it handles; sec 264 for a printer, 267 for a widget."; \
		exit 1; \
	else \
		echo "style: $$n printers and widgets name every state, so -Wswitch guards them"; \
	fi

	@# ./installcheck/ IS EXCLUDED BECAUSE IT IS A COPY OF THIS LIST. It is
	@# installcheck's DESTDIR staging tree, and BUILD_DIR defaults to `.`,
	@# so it lands in the root. The target removes it at both ends -- but
	@# only on the paths it reaches, and an installcheck that FAILS leaves
	@# it behind, at which point `make style` reports all 28 installed
	@# headers as unlisted. That is a false finding in a gate, and it says
	@# nothing about the tree: every path it names is a copy of a file the
	@# walk has already accepted a line above. .gitignore has carried the
	@# same incident since it happened; the walk had not been told.
	@#
	@# MONO_HDRS IS NO LONGER UNIONED IN, and its absence is now doing
	@# work rather than merely being tidy. HDRS gained the binding headers
	@# only under `ifdef MONO_ON` until `make installcheck MONOCYPHER_DIR=`
	@# proved that wrong, and the union here is what kept this walk quiet
	@# about it -- the four headers were in the tree, absent from what
	@# `install` shipped, and named by the union anyway. Asking $(HDRS)
	@# alone means a re-conditionalising of that append fails here, with
	@# the message below saying exactly what would break.
	@#
	@# MONO_SRCS stays unioned into the C source check above, and the
	@# asymmetry is deliberate: those sources genuinely are not compiled
	@# without the submodule. Generated headers are situ's and tool/ is
	@# not installed, so both are excluded rather than listed.
	@# GUI_HDRS IS UNIONED IN RATHER THAN ADDED TO HDRS, the same asymmetry
	@# MONO_SRCS has above and for a sharper reason: HDRS is the C API, and
	@# `tool/consumer_check.c` includes every member of it while
	@# `installcheck`'s C++ arm parses every member without Qt's flags. A
	@# C++-only header that needs `QWidget` fails both. It is a real public
	@# header and it is installed below; it is not a C one. sec 140.
	@# A HEADER UNDER A test/ DIRECTORY IS A SUITE'S, compiled into its
	@# binaries and nothing else: `chain/test/acts_stub.h`, the act-log stub
	@# three suites ask a cut of since sec 509. Installing it would ship a
	@# stub as API, so it is excluded rather than listed.
	@known=" $(HDRS) $(GUI_HDRS) $(SPEC_HDRS) $(CHECK_HDRS) $(VENDOR_SHIM_HDRS) $(LOG_PACK_HDRS) "; missing=; n=0; \
	for h in `find . -name '*.h' -not -path './.git/*' -not -path './.claude/*' \
	                 -not -path './wire/generated/*' -not -path './tool/*' \
	                 -not -path '*/test/*' \
	                 -not -path './build/*' -not -path './san/*' \
	                 -not -path './installcheck/*' \
	                 -not -path './*-coverage/*' $(VENDOR_PRUNE) \
	                 | sed 's|^\./||' | sort`; do \
		n=$$((n + 1)); \
		case "$$known" in *" $$h "*) ;; *) missing="$$missing $$h" ;; esac; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no headers found, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "style: headers in the tree and not in HDRS:$$missing"; \
		echo "style: 'make install' would not ship them."; \
		exit 1; \
	fi; \
	echo "style: $$n headers, all named in HDRS"
	@# AND EVERY TEST SOURCE MUST PRODUCE A BINARY `make test` RUNS.
	@#
	@# TEST_SRCS is what gets compiled and dependency-tracked; TEST_BINS is
	@# what `test:` iterates. A source in the first and not the second
	@# builds cleanly and never runs -- and that is not hypothetical, it is
	@# what happened to local/test/vocabulary_fuzz.c one list over, which
	@# sat in TEST_SRCS and TEST_BINS but not FUZZ_BINS and so was never
	@# reached by the deep campaign. The same slip here costs a test that
	@# never runs at all, which is worse and just as quiet.
	@#
	@# The SRCS-against-the-tree check above does not cover it: a source in
	@# TEST_SRCS is in a list, which is all that one asks.
	@srcs=`for f in $(TEST_SRCS); do echo "$${f%.c}"; done | sort -u`; \
	bins=`for b in $(TEST_BINS); do echo "$${b#$(BUILD_DIR)/}"; done | sort -u`; \
	n=`echo "$$srcs" | grep -c .`; \
	missing=; \
	for t in $$srcs; do \
		case " `echo $$bins` " in *" $$t "*) ;; *) missing="$$missing $$t" ;; esac; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no test sources found, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$missing" ]; then \
		echo "style: test sources that build but never run:$$missing"; \
		echo "style: they are in TEST_SRCS and not in TEST_BINS."; \
		exit 1; \
	fi; \
	echo "style: $$n test sources, all reached by 'make test'"
	@# EVERY ERROR RENDERER IS WALKED BY THE SWEEP, derived from the sources
	@# rather than from a list somebody keeps.
	@#
	@# WHAT IT COSTS TO GET WRONG, measured 2026-09-04: the library defined
	@# 26 `_err_str`/`_verdict_str` renderers and `wire/test/err_str_test.c`
	@# named 17. The nine missing were every enum that counts UP from OK,
	@# because the table had a hand-written direction column and the sixteen
	@# error enums in it all count DOWN -- so 33 arms had never rendered,
	@# including `fzn_spool_err_str`, which nothing in this tree calls at
	@# all. project.md sec 67.
	@#
	@# THE ROSTER IS THE TEST'S OWN `SUBJECTS[]` NAMES, so this creates no
	@# second list: the left side is what the compiler emitted, the right is
	@# what the sweep says it walks, and a renderer in one and not the other
	@# is named. Same shape as the TEST_SRCS check above and as
	@# `installcheck`'s symbol probe.
	@# EVERY OBJECT MUST BE THERE, WHICH THIS DID NOT CHECK. `nm` was run
	@# with `2>/dev/null`, so a source whose object had not been built was
	@# skipped in silence and its renderers were invisible -- and the guard
	@# below only catches the case where NONE exist. Measured 2026-09-04:
	@# adding `disclose/` and running `make style` before anything compiled
	@# it reported "27 error renderers, all walked", a true statement about
	@# the objects that happened to be present. `evidence.md`'s nastier
	@# variant: a check that inspected the wrong thing rather than nothing.
	@# OVER $(SRCS) SINCE sec 231, because the sweep below is. It was
	@# $(CORE_SRCS) while the sweep was, and widening one without the other
	@# would have reopened exactly what this guard closed -- for the 27
	@# sources that are in SRCS and not in CORE_SRCS.
	@for o in $(SRCS:%.c=$(BUILD_DIR)/%.o); do \
		if [ ! -e "$$o" ]; then \
			echo "style: $$o is missing, so the renderer sweep below would"; \
			echo "style: skip it silently and report a pass over less than"; \
			echo "style: what the build made. Build the objects first."; \
			exit 1; \
		fi; \
	done
	@# EVERY SUITE NAMES ITSELF IN ITS FAILURE LINES, because a suite that
	@# does not cannot be credited with what it catches: `tool/sabotage.py`
	@# reports one failure line per sabotage and cannot prefer a suite that
	@# does not say who it is. project.md sec 139 found one, sec 141 found a
	@# second, and sec 143 swept the rest -- this is what stops the next one
	@# arriving.
	@#
	@# ONLY LINES THAT PRINT are examined. A first version read every string
	@# literal and flagged a COMMENT in sign_monocypher_test.c that quotes
	@# the word, which is the detector reporting on prose rather than on
	@# output.
	@n=0; bad=; \
	for f in `git ls-files '*/test/*.c' '*/test/*.cpp'`; do \
		stem=`basename $$f | sed 's/\.[cp]*$$//'`; \
		n=$$((n + 1)); \
		if grep -E '(printf|fputs)' $$f | grep -oE '"[^"]*FAIL[^"]*"' \
		   | grep -qv "$$stem"; then \
			bad="$$bad $$f"; \
		fi; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no test sources found, which cannot be right"; exit 1; \
	fi; \
	if [ -n "$$bad" ]; then \
		echo "style: suites whose failure lines name no file:$$bad"; \
		echo "style: a failure nobody can attribute is one the sabotage"; \
		echo "style: harness credits to whichever suite ran last."; \
		exit 1; \
	fi; \
	echo "style: $$n test sources, every failure line names its suite"
	@# OVER $(SRCS), NOT $(CORE_SRCS). The narrower list is the library
	@# only, so `fzn_cli_err_str` -- a real renderer with real arms -- sat
	@# outside the population this walks while having a row in the sweep.
	@# Deleting that row, or adding an arm with no row, was invisible here:
	@# "all walked" stayed true because the renderer was never in the set.
	@# Measured 2026-09-09: 39 over CORE_SRCS, 40 over SRCS, and the sweep
	@# has 40 rows. project.md sec 231.
	@#
	@# THE MISSING-OBJECT GUARD IS THE ONE ABOVE, WIDENED WITH THIS. A second
	@# copy was added here first, because the comment on that guard narrates
	@# the defect in the past tense -- "EVERY OBJECT MUST BE THERE, WHICH THIS
	@# DID NOT CHECK" -- and reads as a description of the present to anybody
	@# skimming for whether a check exists. It exists; it was pointed at the
	@# narrower list.
	have=`nm --defined-only $(SRCS:%.c=$(BUILD_DIR)/%.o) 2>/dev/null \
	       | awk '$$2 == "T" { print $$3 }' \
	       | grep -E '^fzn_[a-z_]+_str$$' | sort -u`; 	walked=`grep -oE '"fzn_[a-z_]+_str"' wire/test/err_str_test.c \
	        | tr -d '"' | sort -u`; 	n=`echo "$$have" | grep -c .`; 	w=`echo "$$walked" | grep -c .`; 	if [ "$$n" -eq 0 ]; then 		echo "style: the renderer probe matched no symbols, so it proves"; 		echo "style: nothing -- build the objects before running this."; 		exit 1; 	fi; 	missing=; \
	for r in $$have; do \
		case " `echo $$walked` " in *" $$r "*) ;; *) missing="$$missing $$r" ;; esac; \
	done; 	if [ -n "$$missing" ]; then 		echo "style: error renderers the sweep does not walk:" $$missing; 		echo "style: add a row to SUBJECTS[] in wire/test/err_str_test.c,"; 		echo "style: or its arms render text no test has ever read."; 		exit 1; 	fi; 	echo "style: $$n error renderers, all walked by err_str_test ($$w rows)"

# EVERY SUITE PRINTS ITS OWN NAME, and until 2026-09-22 three printed one
# name. `provision/`, `node/` and `sim/` each ended with "provision_test:",
# so `make check` carried one label three times with different counts and a
# reader could not tell which had failed -- the same collision `admit/` walked
# into the day before and caught only because the two counts differed
# conspicuously. Nothing checked, so it accumulated. project.md sec 351.
#
# It reads the SOURCES rather than the check log, because the log is not a
# population: `sim/test/disclosure_test` prints other suites' names in its own
# output, and a log-based version of this credited that one binary with every
# label in the tree. The absurd answer is what said the instrument was wrong.
	@dupes=`for f in $(TEST_SRCS); do 		sed -n 's/.*printf("\([a-z_]*_\(test\|fuzz\)\):.*/\1/p' "$$f" 		        | head -1; 	done | sort | uniq -d`; 	total=`echo "$(TEST_SRCS)" | wc -w`; 	if [ "$$total" -eq 0 ]; then 		echo "style: no test sources to check for label collisions"; exit 1; 	fi; 	if [ -n "$$dupes" ]; then 		echo "style: these labels are printed by more than one suite:" $$dupes; 		echo "style: two binaries under one name in one check log cannot be"; 		echo "style: told apart -- qualify all but the module's own suite."; 		exit 1; 	fi; 	echo "style: $$total test sources, every label unique"
	@# RETENTION AND FILING NEVER REACH THE WIRE, and this is what keeps
	@# that true rather than remembered. sec 332.
	@#
	@# C5a HOST: one host's keep intent and one host's disk layout are its
	@# own, and a retention or filing that travelled would make them an
	@# assertion another host had to accept. sec 317 asked for that to be
	@# CONFIRMED rather than assumed, because the first cut of that program
	@# got it wrong -- which is exactly the kind of regression a comment
	@# cannot stop.
	@#
	@# IT ASKS THE OBJECTS, NOT THE SOURCES. A grep for `encode` in the .c
	@# would miss a call reached through a macro or an inlined helper, and
	@# would trip over the word in a comment. The undefined symbols of the
	@# built object are what the module can actually call.
	@#
	@# THE PROBE MUST HAVE SOMETHING TO READ: an absent object has no
	@# undefined symbols and would pass silently, which is the vacuous pass
	@# this tree keeps paying for.
	@for o in $(BUILD_DIR)/catalog/retention.o $(BUILD_DIR)/catalog/filing.o; do \
		test -f "$$o" || { \
			echo "style: $$o is not built, so the per-host check read"; \
			echo "style: nothing -- build before running this."; exit 1; }; \
		bad=`nm --undefined-only "$$o" | awk '{ print $$2 }' \
		     | grep -E 'encode|decode|sign|_record|write|open|send' || true`; \
		if [ -n "$$bad" ]; then \
			echo "style: $$o can reach the wire:" $$bad; \
			echo "style: retention and filing are per-host (C5a HOST) and"; \
			echo "style: must have no wire form -- see sec 332."; \
			exit 1; \
		fi; \
	done; \
	echo "style: retention and filing call nothing that could serialise them"
	@# AND EVERY WIDGET IS PUT IN FRONT OF A TERMINAL. sec 249.
	@#
	@# `gui/test/qtty_render_test.cpp` names its subjects by including their
	@# headers, and that list is written by hand: a widget added to the tree
	@# joins the build, the suite and this gate without joining the one check
	@# that renders it. `gui/sched_view.h` was the only one of eighteen
	@# absent, and nothing said so -- the sweep reported "116 checks, 0
	@# failure(s)" over the seventeen it knew about.
	@#
	@# THE POPULATION IS THE DIRECTORY, NOT GUI_SRCS. The first version read
	@# the make variable and had a branch for the GUI being off -- which is
	@# unreachable, because `GUI_SRCS :=` seeds two widgets before the
	@# FZN_GUI decision and never empties. It would also have reported "2
	@# widgets, all rendered" on a machine with no Qt: a true sentence about
	@# a narrower population, which is the fault this gate exists to catch.
	@# Asking the filesystem gives the same answer on every machine.
	@#
	@# WHAT IT PROVES IS USE, NOT A RENDER, and the message says so. It
	@# requires the header AND a reference to the type, which is what shows
	@# a widget is constructed rather than merely compiled against. It does
	@# NOT require a row in the sweep's `cases[]` table, because three
	@# widgets are deliberately exercised elsewhere in that file --
	@# `trust_view` and `log_view` in their own blocks, and `qr_view`
	@# through a decoder rather than a string match -- so demanding a row
	@# would be demanding the wrong shape of test for a quarter of them.
	@# NOT A WIDGET, AND NAMED: gui/sticker_render draws a sticker's art for
	@# the widgets that show one (sec 1151) and is put in front of a terminal
	@# through them, and gui/camera_feed hands a widget the camera's frames
	@# (sec 1158) and draws nothing; gui/heading_feed hands one the compass's
	@# heading and draws nothing, and gui/compass_rose is drawn inside
	@# location_view, which is (sec 1211); gui/call_audio and gui/call_video
	@# carry a call's sound and picture and draw nothing (secs 1236, 1237),
	@# as do gui/call_screen and gui/screen_feed a screen's (sec 2182),
	@# and gui/call_opus is the sound's codec (sec 1254), and
	@# gui/voice_message records and plays one (sec 1768); gui/clock_notice
	@# is words for a host's notice line, and draws nothing (sec 1507).
	@# Listed rather than inferred from
	@# a name, so a widget named otherwise is still counted.
	@# USED BY ITS CLASS'S WHOLE NAME, fzn_ and the source's: a widget not
	@# named *_view (call_bar, sec 1238) was never found by a pattern that
	@# required the suffix. A token is matched whole, so fzn_call_bar_x
	@# would not count as fzn_call_bar.
	@have=`ls gui/*.cpp 2>/dev/null | sed -e 's|gui/||' -e 's|\.cpp$$||' \
	       | grep -vxF -e sticker_render -e camera_feed -e heading_feed -e compass_rose -e call_audio -e voice_message -e call_opus -e call_video -e call_screen -e screen_feed -e clock_notice | sort -u`; \
	walked=`grep -oE '#include "\.\./[a-z_]+\.h"' gui/test/qtty_render_test.cpp \
	         | sed -e 's|.*/||' -e 's|\.h"||' | sort -u`; \
	used=`grep -oE 'fzn_[a-z_]+' gui/test/qtty_render_test.cpp \
	       | sed -e 's|^fzn_||' | sort -u`; \
	n=`echo "$$have" | grep -c .`; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: no widget sources were found, so this checked nothing --"; \
		echo "style: the probe is broken, not the tree."; \
		exit 1; \
	fi; \
	missing=; \
	for v in $$have; do \
		case " `echo $$walked` " in \
		*" $$v "*) ;; \
		*) missing="$$missing $$v" ;; \
		esac; \
		case " `echo $$used` " in \
		*" $$v "*) ;; \
		*) missing="$$missing $$v(unused)" ;; \
		esac; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "style: widgets qtty_render_test does not use:" $$missing; \
		echo "style: include the header AND construct the widget, or it is"; \
		echo "style: never put in front of a terminal."; \
		exit 1; \
	fi; \
	echo "style: $$n widgets, each one used by qtty_render_test"
	@# AND THE README NAMES EVERY KIND THE MANIFEST EMITS. sec 255.
	@#
	@# That paragraph is the format description a consuming build reads to
	@# learn what `make manifest` prints, and it had gone stale: it named
	@# five kinds where the target emits eight, missing `header`,
	@# `subsystem` and `version`. A consumer following it would not know
	@# two of those lines exist -- and one of them, `subsystem`, is how the
	@# front ends are found at all.
	@#
	@# THE KINDS, NOT THE PROSE. This asks only that each key appear
	@# somewhere in README.md as a backticked word, so the paragraph can be
	@# rewritten freely and only a kind going unmentioned fails. A gate over
	@# wording would be a gate somebody deletes.
	@kinds=`$(MAKE_UNMARKED) -s --no-print-directory manifest 2>/dev/null \
	        | awk '{ print $$1 }' | grep -v '^#' | sort -u`; \
	n=`echo "$$kinds" | grep -c .`; \
	if [ "$$n" -eq 0 ]; then \
		echo "style: the manifest emitted no kinds, so this checked nothing --"; \
		echo "style: the target is broken, not the README."; \
		exit 1; \
	fi; \
	missing=; \
	for k in $$kinds; do \
		grep -qF '`'"$$k"'`' README.md || missing="$$missing $$k"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "style: manifest kinds the README does not name:" $$missing; \
		echo "style: a consuming build reads that paragraph to learn the"; \
		echo "style: format, and a kind it omits is one nobody knows to read."; \
		exit 1; \
	fi; \
	echo "style: $$n manifest kinds, each named in README.md"
	@# AND version/version.h MUST STILL SPELL WHAT VERSION SAYS, an eighth
	@# hand-maintained agreement. The header is a copy on purpose --
	@# version.h says why, and it is the reason constants_test.c gives about
	@# the field lengths: a generated header would put a build step between a
	@# consumer and a constant. What was missing there and here is anything
	@# to notice when a copy stops being one.
	@#
	@# The packing bound is checked too. At a minor or patch of 100 the
	@# arithmetic carries and 0.1.100 compares equal to 0.2.0 -- two releases
	@# indistinguishable, which is worse than either being wrong.
	@test -s VERSION || { echo "style: VERSION is missing or empty"; exit 1; }
	@v=`tr -d ' \t\n' < VERSION`; \
	h=version/version.h; \
	maj=`sed -n 's/^#define FZN_VERSION_MAJOR \([0-9][0-9]*\).*/\1/p' $$h`; \
	min=`sed -n 's/^#define FZN_VERSION_MINOR \([0-9][0-9]*\).*/\1/p' $$h`; \
	pat=`sed -n 's/^#define FZN_VERSION_PATCH \([0-9][0-9]*\).*/\1/p' $$h`; \
	str=`sed -n 's/^#define FZN_VERSION_STRING "\([^"]*\)".*/\1/p' $$h`; \
	if [ -z "$$maj" ] || [ -z "$$min" ] || [ -z "$$pat" ] || [ -z "$$str" ]; then \
		echo "style: could not read the version macros out of $$h."; \
		echo "style: a macro this could not find is not one it checked."; \
		exit 1; \
	fi; \
	if [ "`printf '%d.%02d' $$maj $$min`" != "$$v" ] || [ "$$pat" != 0 ]; then \
		echo "style: $$h says $$maj, $$min and $$pat, and VERSION says $$v"; \
		exit 1; \
	fi; \
	if [ "$$str" != "$$v" ]; then \
		echo "style: FZN_VERSION_STRING is \"$$str\" and VERSION says $$v"; \
		exit 1; \
	fi; \
	if [ "$$min" -gt 99 ] || [ "$$pat" -gt 99 ]; then \
		echo "style: $$v does not pack -- a minor or patch above 99 carries"; \
		echo "style: into the next field, so 0.1.100 would equal 0.2.0."; \
		exit 1; \
	fi; \
	echo "style: version/version.h and VERSION agree at $$v"

	@# AND project.md IS HELD TO THE TREE. `docs` is a mode of the same gate
	@# this target opens with, and fuzznet was the ONE private project of
	@# seventeen carrying the tool and never running it -- measured by
	@# grepping every sibling Makefile, sixteen run it.
	@#
	@# What it buys is the failure this document is most prone to. A heading
	@# that appears twice means whichever one you find, the other is the one
	@# with the answer; a named file that does not exist sends a reader
	@# looking for something that moved. Both are silent, both survive every
	@# other gate here, and project.md is 13000 lines and authoritative over
	@# the code.
	@#
	@# It found one on its first run: "What building it changed, 2026-08-28"
	@# was the heading of sec 13c's implementation notes AND of sec 15c's,
	@# two unrelated subjects, in a file that cites sections by name. The
	@# vendoring one is renamed; 13c's keeps the name its two citations use.
	python3 tool/style_gate.py docs
	@# EVERY SUBSYSTEM THIS LIBRARY LOGS UNDER IS ASSERTED BY A TEST.
	@# sec 211: a subsystem string is printed and never compared, so a
	@# misspelled one files a normal-looking line where nobody greps and no
	@# suite can fail on it. Refuses an empty sweep with its own exit code,
	@# because finding no emit sites means the detector stopped matching
	@# rather than that the tree is clean.
	python3 tool/log_gate.py

# Installs the commit-msg and pre-push hooks from tool/hooks/ where git keeps
# hooks. In the tree rather than only in .git so that it is reviewable,
# survives a clone, and can be diffed against its siblings in the other
# projects. Git is asked where that is: in a worktree `.git` is a file, and
# installing into `.git/hooks/` by its literal path fails there (the shape
# every other tree has; claude-guidelines' message 20261123T1242Z).
hooks:
	@dir=$$(git rev-parse --git-common-dir 2>/dev/null); \
	if [ -z "$$dir" ]; then echo "hooks: not a git repository" >&2; exit 1; fi; \
	set -e; \
	mkdir -p "$$dir/hooks"; \
	install -m 0755 tool/hooks/commit-msg "$$dir/hooks/commit-msg"; \
	install -m 0755 tool/hooks/pre-push "$$dir/hooks/pre-push"; \
	echo "hooks: commit-msg and pre-push installed into $$dir/hooks/"

# Headers only. project.md sec 7 is explicit that this is not a system
# package and not a shared library -- a .so would put wire compatibility in
# the hands of whatever the distribution shipped, which is the failure a
# pinned submodule commit exists to prevent. DESTDIR is honoured because
# dh_auto_install calls it, and every private project honours it.
install: $(HDRS)
	@# The GUI headers ship only when they were built, which is the whole
	@# point of the option: a build without Qt installs no header that
	@# needs it. sec 140.
	@for h in $(HDRS) $(if $(GUI_ON),$(GUI_HDRS)); do \
		install -d $(DESTDIR)$(PREFIX)/include/fuzznet/`dirname $$h`; \
		install -m 0644 $$h $(DESTDIR)$(PREFIX)/include/fuzznet/$$h; \
	done
	@echo "installed `echo $(HDRS) $(if $(GUI_ON),$(GUI_HDRS)) | wc -w` header(s) under $(DESTDIR)$(PREFIX)/include/fuzznet"

# THE PROGRAMS A PERSON RUNS, into $(PREFIX)/bin (sec 1788): `fuzznet`, the
# node's command line, and `fuzznet-duplicates`. Not `install`, which puts the
# headers a consumer vendoring this library compiles against.
install-programs: $(BUILD_DIR)/fuzznet $(BUILD_DIR)/fuzznet-duplicates
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(BUILD_DIR)/fuzznet $(BUILD_DIR)/fuzznet-duplicates $(DESTDIR)$(PREFIX)/bin/

# What do the suites never execute? Measured rather than assumed.
#
# Reports lines AND branches taken both ways, because the second is the
# honest number: 100% of lines is compatible with every decision in the
# library having only ever gone one way. It found two real gaps -- the
# malformed-argument guards of fzn_revocation_merge and fzn_split_at, each
# untested while its sibling function's was -- and one behaviour nobody had
# exercised, delegating a grant SHORTER than the chain allows.
#
# Instrumented objects go in their own BUILD_DIR: --coverage changes the
# objects, and mixing them with a plain build's is how a stale profile
# produces a number nobody can reproduce.
coverage:
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@rm -rf $(BUILD_DIR)-coverage *.gcov
	@$(MAKE) --no-print-directory runtests BUILD_DIR=$(BUILD_DIR)-coverage \
	         CFLAGS="-Og -g --coverage" GEN_EXTRA="--coverage" >/dev/null
	@printf '%-30s %-14s %s\n' file lines "branches both ways"
	@unexercised=; \
	for c in $(SRCS); do \
		d=`dirname $$c`; \
		out=`gcov -b -o $(BUILD_DIR)-coverage/$$d $$c 2>/dev/null`; \
		l=`echo "$$out" | grep -m1 'Lines executed' | sed 's/.*://'`; \
		b=`echo "$$out" | grep -m1 'Taken at least once' | sed 's/.*://'`; \
		printf '%-30s %-14s %s\n' $$c "$$l" "$$b"; \
		case "$$l" in ""|0.00%*) unexercised="$$unexercised $$c" ;; esac; \
	done; \
	for c in $(GEN_SRCS); do \
		d=`dirname $$c`; \
		out=`gcov -b -o $(BUILD_DIR)-coverage/$$d $$c 2>/dev/null`; \
		l=`echo "$$out" | grep -m1 'Lines executed' | sed 's/.*://'`; \
		printf '%-30s %-14s %s\n' $$c "$$l" "(generated)"; \
		case "$$l" in ""|0.00%*) unexercised="$$unexercised $$c" ;; esac; \
	done; \
	rm -rf $(BUILD_DIR)-coverage *.gcov; \
	if [ -n "$$unexercised" ]; then \
		echo; \
		echo "coverage: NO TEST EXERCISES:$$unexercised"; \
		echo "coverage: a source linked into no test binary reports a blank"; \
		echo "coverage: line and exits 0, which is why this refuses instead."; \
		exit 1; \
	fi

# Refusing there rather than printing a blank is the point of the target
# beyond the numbers. Twice in one session a file reached the tree with
# nothing exercising it -- `fzn_peer_is_member`, added to answer a
# colleague's question rather than to fix a failing case, and
# `local/peer_linux.c`, believed untestable and not -- and both were found
# by a human reading the coverage table rather than by anything failing. A
# table nobody reads is a gate over an empty file list.

# Is the committed byte contract still what the schema says?
#
# project.md sec 7's reason for pinning a dependency is that this is a
# PROTOCOL: two hosts must agree about bytes, and a floating one is how they
# come to disagree silently. That reason applies hardest to the contract
# itself, so `wire/frame.situ.wire` and `.map` are committed and this target
# refuses when the schema has moved without them.
#
# SITU IS NOT A SUBMODULE, deliberately, and the distinction is what decides
# it: Monocypher is a submodule because it is LINKED -- its bytes end up in
# the binary. situ is a build-time tool. Vendoring it would make every clone
# carry a Python compiler and, worse, would push situc onto every consumer,
# since sec 7 has them compiling these sources into their own objects.
# fuzzypickles cross-compiles for Android; requiring situc there buys nothing
# at run time. Submodule what you link, not what you run at build time.
#
# So the schema's artifacts are committed and consumers need nothing extra.
# Checking them needs situc, which is why this is out of `make test`:
#
#   make schema
#
# AGAINST THE INSTALLED SITUC (the holder, 2026-12-12: our own tools are used
# installed): `situc` on PATH, SITUC naming another, its runtime from the
# package's share/situc/runtime/c beside it. At least SITU_MIN, said by
# `situc --version`. THE CODE IS COMPARED, NOT WHICH SITUC WROTE IT: each file
# names that in its first line, and 1.04-003 writing what 1.03 wrote failed
# the gate at the first of 357 files with nothing in any of them changed.
# Without one it fails, saying to install the situc package -- a target that
# no-ops when its tool is absent is a gate over an empty file list.
#
# A DEVELOPER'S SOURCE TREE instead: `make schema SITU_DIR=../situ`, checked
# against its HEAD (below).
SITUC ?= situc
SITU_MIN := 1.27
SITU_DIR ?=

# The spec schemas: hand-written layouts also described as situ schemas and
# adopted as checked contracts (committed .wire/.map, pinned by `schema`),
# with the hand-written codec still producing the bytes. sec 304-305.
SITU_SPECS := chain/hop_record.situ chain/revocation_record.situ chain/manifest_record.situ \
              prekey/prekey_record.situ persist/persist_wire.situ spool/message_wire.situ \
              spool/sidecar.situ record/record_row.situ tree/tree_row.situ \
              chain/chain_wire.situ provision/provision_record.situ \
              record/store_file.situ catalog/attribute_row.situ \
              roster/roster_record.situ chain/root_act_record.situ chain/succession_record.situ chain/trusted_set_record.situ node/trusted_row.situ node/contact_pair.situ node/power_row.situ node/call.situ wire/status.situ node/address.situ \
              record/exchange_wire.situ \
              wire/session_frame_wire.situ node/verify_memo_record.situ node/journal_place_record.situ node/journal_lost_record.situ node/message_keys_record.situ persist/file_names_record.situ persist/start_rows_record.situ notes/sync_wire.situ node/members_wire.situ notes/note_row.situ node/opjournal_row.situ messages/line_record.situ \
              messages/keys_wire.situ messages/names_record.situ messages/deliver_wire.situ state/setting_record.situ \
              node/reconcile_wire.situ node/buckets_row.situ \
              log/entry_record.situ log/cause_wire.situ log/gather_wire.situ chunk/piece_wire.situ \
              node/heard_row.situ node/last_way_row.situ node/person_picture_row.situ node/person_name_record.situ node/group_code_record.situ node/routing_record.situ node/contact_devices_wire.situ \
              node/contact_card_record.situ node/contact_request_record.situ node/group_act_record.situ \
              node/settings_registry.situ node/group_line_wire.situ location/fix_row.situ sticker/pack.situ node/objects.situ node/rrpc_local.situ node/permit.situ \
              media/exif.situ media/id3.situ media/flac.situ media/ogg.situ media/mp4.situ media/mpeg.situ media/json.situ media/screen_wire.situ pim/tzif.situ pim/item.situ \
              node/messages_local.situ node/contacts_local.situ node/groups_local.situ \
              node/streams_local.situ node/stickers_local.situ node/files_local.situ \
              node/members_local.situ node/meter_local.situ node/reach_local.situ \
              node/machines_local.situ \
              node/logins_local.situ \
              node/identity_local.situ \
              node/time_local.situ node/tasks_local.situ node/settings_local.situ node/notes_local.situ node/want.situ node/login_wire.situ node/visit_wire.situ node/age_wire.situ node/load_wire.situ node/metered_wire.situ node/draft_row.situ node/visited_row.situ node/ring_refusal_row.situ node/login1_reply.situ node/lost_row.situ node/rule_load_row.situ node/opening_wire.situ node/backup_file.situ file_catalog/file_catalog_row.situ file_catalog/catalog_sync.situ file_catalog/catalog_journal.situ \
              search/search_ask.situ search/search_wire.situ node/search_local.situ

# THE WIDGETS, RENDERED BY QTTY ONTO A CHARACTER CELL GRID. sec 158.
#
# THIS STRICT TARGET IS NOT PART OF `make check`: a developer who types it
# wants an error when it cannot run. `qttycheck` below runs the same work in
# `check`, with each missing precondition turned into a SKIP (sec 205). The
# names the test uses are all in qtty's documents, which qtty's own
# `guide-check` compiles in its `check`, so a qtty change removing one fails
# there first (sec 834).
#
# WHAT IT BUYS THAT THEY CANNOT. They assert what a widget HOLDS and what it
# does not CALL. This renders, and rendering is what found a trust view
# showing 63 hex digits of a 64-digit fingerprint at 80 columns while every
# text assertion passed.
#
# CHECKED AGAINST A COMMIT, NOT A WORKING TREE, which is `make schema`'s rule
# and its reason: comparing against $(QTTY_DIR) as it sits on disk makes the
# answer depend on whether anybody is mid-edit over there, and a session
# usually is. `git archive` touches nothing in their tree.
#
# QMAKE6 AND NOT QMAKE. Measured: qtty HEAD does not build under Qt 5 --
# `QPalette::Accent` is Qt 6.6 and later -- and the bare `qmake` on a Debian
# with both installed is Qt 5's. A first attempt here built for four minutes
# and failed on that, and a second failed again because qtty.pro is a subdirs
# project and the stale sub-Makefile from the first was still Qt 5's.
# DOES WHAT THIS ENCODES DECODE? sec 160.
#
# The only check that can answer it. `qr/test/qr_test.c` asserts shape --
# finders, timing, sizing, refusals -- and a QR code can satisfy every one of
# those and decode as nothing: the encoder was wrong in five separate ways
# during its first afternoon, and that suite would have passed four of them.
#
# QUIRC IS THE SECOND WITNESS, and it is an independent implementation rather
# than a second reading of this one -- `evidence.md`'s rule that a
# known-answer test generated by the code under test is one witness however
# many files it fills. It is vendored by fuzzypickles, which is why this takes
# a directory rather than a version.
#
# EVERY VERSION AND EVERY LEVEL, at each one's largest payload, because a
# per-version table error looks like nothing until the version that has it:
# the alignment coordinates were wrong for exactly version 14 and right for
# the other fourteen.
#
# PART OF `make check` SINCE sec 173, AND IT WAS NOT BEFORE.
#
# The reason it was excluded was written here and said "it needs a sibling
# checkout, and a gate that breaks for another tree's reasons is one people
# switch off". That reason EXPIRED when sec 169 vendored quirc, in the same
# session, and nobody noticed -- an exclusion outliving its own justification,
# which is the shape evidence.md calls a claim that outlived its subject.
#
# What it buys is the thing neither tree had. fuzzypickles proved its encoder
# against zbar and libqrencode once, recorded it, and then had to make the
# STANDING check use their own recogniser, because "a committed test cannot
# depend on a package that happens to be installed" -- so their gate is their
# encoder against their decoder, which they say plainly is not proof the
# symbol is readable by the rest of the world. Vendoring quirc removes exactly
# that constraint: an independent decoder that needs nothing installed can run
# every time.
#
# It SKIPS rather than fails when the vendored copy is missing, because that
# is an unfinished clone rather than a broken tree -- the three cases
# MONOCYPHER_DIR keeps apart, and the skip names the command. An override
# pointing at nothing is still an error: somebody asked for this by naming a
# path.
#
# The old comment, kept because it is still true of what it described: it needs a sibling
# checkout, and a gate that breaks for another tree's reasons is one people
# switch off.
#
# QUIRC IS VENDORED, AND THE DEFAULT IS THE VENDORED COPY. sec 169. It used to
# be reached at ../fuzzypickles/quirc, which had this library depending on its
# own CONSUMER: fuzzypickles vendors fuzznet, so the only independent witness
# the QR encoder has lived at a path that existed if you happened to have
# cloned a different project next door.
#
# The three cases are kept apart the way MONOCYPHER_DIR keeps them: empty is
# off, a missing vendored copy is an unfinished clone and names the command,
# and an OVERRIDE that points at nothing is an error rather than a skip --
# somebody asked for this by naming a path.
# QUIRC IS COMPILED SEPARATELY AND QUIETLY, which is not the same act as
# reducing a check's output. Built with this tree's flags it emitted 43
# warnings about code fuzznet does not own and will not change, and they
# buried the one line the target exists to print. Our own sources keep every
# flag; only the vendored translation units are compiled with -w.
# QUIRC_VENDORED and QUIRC_DIR are set with the GUI's scanner, above: a
# prerequisite list is expanded as it is read, and the devices view's link
# names quirc's objects long before this line.

# THE DAEMON ITSELF, run: its message trim end to end, sec 534, the
# journal's window cut end to end, sec 548, a member away past the window
# rejoining two daemons over loopback, sec 554, and its bridge witnessed by a
# third, sec 558, a removed contact's shares pulled no further, sec 576,
# siblings reaching one another, sec 579, a note's history trimmed by the
# rules, sec 582, log segments archived, sec 588, a line delivered to a
# contact, sec 613, and to any host of a contact from any device, sec 614,
# two strangers paired by a card, sec 619, an identity backed up, reset
# and restored, sec 620, a line relayed to a host behind a NAT, sec 622, and
# a sibling reached through an introduction, sec 623. The only target here that starts fuzznetd. A line old enough to trim can only be
# written under an earlier clock, so `faketime` writes it, and the script
# says SKIPPED when it is absent. It needs a fuzznetd, the record store its
# conversations live in, and log files, because it waits on the daemon's
# own debug line saying a trim or cut pass ran -- a build without one of
# those has nothing to run, and says which. tool/live_trim.py,
# tool/live_cut.py, tool/live_rejoin.py, tool/live_witness.py,
# tool/live_shares.py, tool/live_siblings.py, tool/live_history.py,
# tool/live_archive.py, tool/live_events.py, tool/live_deliver.py,
# tool/live_contacts.py, tool/live_pairing.py, tool/live_identity.py,
# tool/live_relay.py, tool/live_introduce.py, tool/live_lan.py,
# tool/live_groups.py, tool/live_catalog.py and tool/live_erasure.py bound
# themselves: one
# deadline, each daemon in its own process group, scratch removed. Six hosts
# going round in turn take live_erasure.py past the others' 240 s, so its own
# deadline is 480 s and its timeout 600, and live_contacts.py's 900 and 1080; it needs packed logs to cut, and says
# it is skipped in a build without them.
# STATIC MEMORY PAST RAM AND SWAP IS REFUSED AT EXEC, sec 941, before anything can be
# logged: a small machine, by default overcommit. What grows goes on the heap.
FUZZNETD_BSS_MAX := 536870912
livecheck: $(LIVE_NEEDS) fuzznetd-faults
ifeq ($(and $(FUZZNETD),$(RECORD_STORE_FILE_ON),$(LOG_FILE_ON),$(NOTES_ON),$(GROUPS_ON)),)
	@echo "livecheck: SKIPPED -- it needs fuzznetd, the record store, log files, notes" \
	      "and groups (its scripts use both to test others), and this build lacks one"
else
	@bss=$$(size $(FUZZNETD) | awk 'NR==2{print $$3}'); \
	 echo "livecheck: $$bss bytes of bss, at most $(FUZZNETD_BSS_MAX)"; \
	 test "$$bss" -le $(FUZZNETD_BSS_MAX)
	@timeout 420 python3 tool/live_trim.py $(FUZZNETD)
	@timeout 300 python3 tool/live_cut.py $(FUZZNETD)
	@timeout 300 python3 tool/live_rejoin.py $(FUZZNETD)
	@timeout 300 python3 tool/live_witness.py $(FUZZNETD)
	@timeout 300 python3 tool/live_shares.py $(FUZZNETD)
	@timeout 920 python3 tool/live_share_soon.py $(FUZZNETD)
	@timeout 660 python3 tool/live_siblings.py $(FUZZNETD)
	@timeout 300 python3 tool/live_history.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_note_devices.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_note_versions.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_note_purged.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@timeout 300 python3 tool/live_archive.py $(FUZZNETD)
	@timeout 120 python3 tool/live_events.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 180 python3 tool/live_alarm_clock.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 60 python3 tool/live_log_fallback.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 90 python3 tool/live_no_card.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 300 python3 tool/live_late_lines.py $(FUZZNETD)
	@# LINES LET GO AND CONVERSATIONS CLEARED, on every device, secs 2158 and 2159.
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_letgo.py $(BUILD_DIR)/faults/fuzznetd
	@# THIS HOST'S OWN WINDOWS ANSWERED while its other devices are silent, sec 2193.
	@TMPDIR=/dev/shm timeout 330 python3 tool/live_local_waits.py $(BUILD_DIR)/faults/fuzznetd
	@# LINES KEPT past a clear, a rule and a device, sec 2185.
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_kept.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# WHAT TAKES SPACE, and files let go of on one device alone, sec 2301.
	@TMPDIR=/dev/shm timeout 300 python3 tool/live_space.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A CONNECTION PAID BY AMOUNT: what nobody asked for in person waits, sec 2400.
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_metered.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A FILE ON A DEVICE SAID TO BE THERE, whatever came first, sec 2315.
	@TMPDIR=/dev/shm timeout 400 python3 tool/live_claimed.py $(BUILD_DIR)/faults/fuzznetd
	@# A NOTE'S TEXT AFTER ITS RECORD: its alarm rings, its list is joined, sec 2340.
	@TMPDIR=/dev/shm timeout 320 python3 tool/live_text_late.py $(BUILD_DIR)/faults/fuzznetd
	@# GIVEN TO SOMEBODY A DEVICE HAS NOT HEARD OF YET, sec 2340.
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_before_known.py $(BUILD_DIR)/faults/fuzznetd
	@# A LINE ON ONE DEVICE, what takes it back on another, sec 2340.
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_unsend_apart.py $(BUILD_DIR)/faults/fuzznetd
	@# A DEVICE THAT JOINS TWO of over sixty days ago knows both, sec 2340.
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_join_late.py $(BUILD_DIR)/faults/fuzznetd
	@# A RULE TO LET LINES GO, taken back while a device was off, sec 2340.
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_trim_unheard.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 960 python3 tool/live_later.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A HOST OFF, ASLEEP OR CUT OFF hears the others before it acts, sec 2214.
	@TMPDIR=/dev/shm timeout 1140 python3 tool/live_away.py $(BUILD_DIR)/faults/fuzznetd
	@# THE ROAD BACK FROM A BACKUP, walked whole, sec 2192.
	@TMPDIR=/dev/shm timeout 800 python3 tool/live_road_back.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A START READS WHAT IS NEW, and is right about the rest, sec 2178.
	@TMPDIR=/dev/shm timeout 730 python3 tool/live_start_new.py $(BUILD_DIR)/faults/fuzznetd
	@# AND THE ROWS IT READS from one file, sec 2281.
	@TMPDIR=/dev/shm timeout 300 python3 tool/live_start_rows.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 440 python3 tool/live_deliver.py $(FUZZNETD)
	@# WHAT IS STILL OWED OF 5200 LINES, from those alone, sec 1989.
	@TMPDIR=/dev/shm timeout 240 python3 tool/live_owed.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# A CONVERSATION WRITTEN OUT, by the command, in binary and by the verb, sec 1991.
	@TMPDIR=/dev/shm timeout 120 python3 tool/live_export.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# A YEAR'S LINES LISTED AND SEARCHED AT ANY DEPTH, sec 2006, AND WHAT A
	@# YEAR'S STORE COSTS THE CLIENT, sec 2007: 18000 lines, 3000 mails.
	@TMPDIR=/dev/shm timeout 1800 python3 tool/live_year.py $(FUZZNETD) $(BUILD_DIR)/fuzznet $(YEAR_PROBE)
	@# A YEAR'S MAIL IMPORTED, EVERY STATUS ANSWERED MEANWHILE, sec 2013.
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_import_step.py $(FUZZNETD)
	@timeout 1080 python3 tool/live_contacts.py $(FUZZNETD)
	@timeout 1000 python3 tool/live_pairing.py $(FUZZNETD)
	@timeout 1330 python3 tool/live_identity.py $(FUZZNETD)
	@# AND ITS NOTES, CATALOGUE AND LINES BESIDE A THIRD HOST, sec 2184.
	@FZN_TUNE_CATCH_UP_S=15 TMPDIR=/dev/shm timeout 1130 python3 tool/live_restored_third.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 860 python3 tool/live_started_again.py $(FUZZNETD)
	@# NUMBERS USED TWICE BY A RESTORED HOST lose no line on either, sec 2184.
	@TMPDIR=/dev/shm timeout 430 python3 tool/live_numbers.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 600 python3 tool/live_relay.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 540 python3 tool/live_introduce.py $(FUZZNETD)
	@timeout 540 python3 tool/live_lan.py $(FUZZNETD)
	@timeout 540 python3 tool/live_strangers.py $(FUZZNETD)
	@timeout 430 python3 tool/live_moved.py $(FUZZNETD)
	@timeout 570 python3 tool/live_rot.py $(FUZZNETD)
	@timeout 1560 python3 tool/live_names.py $(FUZZNETD)
	@timeout 430 python3 tool/live_share_sibling.py $(FUZZNETD)
	@timeout 600 python3 tool/live_groups.py $(FUZZNETD)
	@# AND WITH EVERY IDLE TABLE FREED AT ONCE (sec 1828): each phase runs on
	@# group copies given back and taken again, and phase i sees it said.
	@FZN_TUNE_SCRATCH_IDLE_MS=1 timeout 700 python3 tool/live_groups.py $(BUILD_DIR)/faults/fuzznetd
	@$(if $(GROUPS_ON),timeout 800 python3 tool/live_soon.py $(FUZZNETD),echo \
	  "livecheck: news soon SKIPPED -- this build has no groups")
	@$(if $(GROUPS_ON),timeout 200 python3 tool/live_name_cells.py $(FUZZNETD),echo \
	  "livecheck: name cells SKIPPED -- this build has no groups")
ifdef CATALOG_ON
	@timeout 540 python3 tool/live_catalog.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
endif
	@timeout 1360 python3 tool/live_auth.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 420 python3 tool/live_join.py $(FUZZNETD)
	@timeout 540 python3 tool/live_invite.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 1110 python3 tool/live_here.py $(FUZZNETD)
	@timeout 450 python3 tool/live_regained.py $(FUZZNETD)
	@timeout 330 python3 tool/live_first_heard.py $(FUZZNETD)
	@# A CALL OF A HOST THAT DOES NOT ANSWER HOLDS NOBODY ELSE, sec 2020.
	@TMPDIR=/dev/shm timeout 750 python3 tool/live_call_waits.py $(FUZZNETD)
	@# AND WHAT IT FOUND IS WRITTEN ON THAT HOST, sec 2209.
	@TMPDIR=/dev/shm timeout 300 python3 tool/live_call_rows.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 280 python3 tool/live_device.py $(FUZZNETD) $(BRIDGE) $(DEVICE_SIM) $(BUILD_DIR)/fuzznet
	@timeout 310 python3 tool/live_objects.py $(FUZZNETD)
	@# WHAT A PEER'S RULES LET GO OF IS ASKED OF IN A FEW ASKS, sec 2253.
	@TMPDIR=/dev/shm timeout 310 python3 tool/live_trimmed_away.py $(FUZZNETD)
	@# NAMED FILES landed where wanted, sec 1821; the faults build, so one
	@# that cannot land is an alarm in seconds.
	@timeout 440 python3 tool/live_named.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 170 python3 tool/live_session.py $(EXT_DAEMON) $(BRIDGE) $(DEVICE_SIM)
	@timeout 310 python3 tool/live_host_session.py $(EXT_DAEMON)
	@TMPDIR=/dev/shm timeout 290 python3 tool/live_fresh.py $(BUILD_DIR)/faults/fuzznetd
	@# WHO ELSE IS RUNG, LEARNT AFTER THE RING, sec 2089: FZN_TUNE_OTHERS_LATE_MS,
	@# which only this build reads, holds it from the last rung for 3 s. And
	@# CALL_NO_HAND_OVER: a caller who leaves carries their call on, as where
	@# nobody can take it; that somebody does is live_call_carried's, sec 2390.
	@FZN_TUNE_CALL_NO_HAND_OVER=1 FZN_TUNE_OTHERS_LATE_MS=3000 timeout 720 python3 tool/live_group_call.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 480 python3 tool/live_sibling_call.py $(FUZZNETD) $(DEVICE_SIM)
	@timeout 660 python3 tool/live_many_notes.py $(FUZZNETD)
	@timeout 440 python3 tool/live_many_shared.py $(FUZZNETD)
	@timeout 220 python3 tool/live_many_contacts.py $(FUZZNETD)
	@$(if $(GROUPS_ON),timeout 700 python3 tool/live_many_groups.py $(FUZZNETD),echo \
	  "livecheck: many groups SKIPPED -- this build has no groups")
	@timeout 120 python3 tool/live_rpc.py $(FUZZNETD) $(RPC_PROBE)
	@TMPDIR=/dev/shm timeout 200 python3 tool/live_threads.py $(FUZZNETD) $(BUILD_DIR)/local/test/rpc_threads_test
	@# A WRITE ASKED AGAIN AFTER NO ANSWER, done once (sec 2027): the node
	@# stopped while the typed client asks, then let go and asked again.
	@TMPDIR=/dev/shm timeout 150 python3 tool/live_asked.py $(FUZZNETD) $(RPC_PROBE)
	@timeout 200 python3 tool/live_node_cli.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@$(if $(GROUPS_ON),timeout 200 python3 tool/live_display_names.py $(FUZZNETD) $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: display names SKIPPED -- this build has no groups")
	@$(if $(GROUPS_ON),timeout 200 python3 tool/live_names_carried.py $(FUZZNETD) $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: names carried SKIPPED -- this build has no groups")
	@# A NAME PAST ASCII IS THE ESTATE'S TOO, secs 2078 and 2087: kept through
	@# rounds, carried as UTF-8, and a host's name past ASCII too.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 330 python3 tool/live_names_past_ascii.py $(FUZZNETD) $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: names past ASCII SKIPPED -- this build has no groups")
	@timeout 330 python3 tool/live_typing.py $(FUZZNETD)
	@# MET AGAIN WHERE LAST HEARD, after a start and a restore elsewhere, sec 2218.
	@TMPDIR=/dev/shm timeout 620 python3 tool/live_last_way.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_picture.py $(BUILD_DIR)/faults/fuzznetd
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 840 python3 tool/live_group_picture.py $(BUILD_DIR)/faults/fuzznetd,echo \
	  "livecheck: a group's picture SKIPPED -- this build has no groups")
	@# A MEMBER WHO IS NO CONTACT ASKED TO BE ONE, sec 2266.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_member_contact.py $(FUZZNETD) $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: a member asked to be a contact SKIPPED -- this build has no groups")
	@# ONE CONTACT INTRODUCED TO ANOTHER, sec 2284.
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_meet.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A CARD'S REQUEST ON EVERY DEVICE of whoever's card it is, sec 2335.
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_card_devices.py $(BUILD_DIR)/faults/fuzznetd
	@# WHAT STAYS BEHIND ONCE SOMEBODY IS GONE, sec 2286.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_left_behind.py $(FUZZNETD) $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: what stays behind SKIPPED -- this build has no groups")
	@# DO NOT DISTURB, on every device of a person's, sec 2288.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_quiet.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: do not disturb SKIPPED -- this build has no groups")
	@# WHAT WAS SAID OF SOMEBODY, OR BY A DEVICE, ENDS WITH THEM, sec 2289.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_no_contact.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: what ends with somebody SKIPPED -- this build has no groups")
	@# WHAT A GROUP'S PEOPLE CALL THEMSELVES, sec 2267.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_member_name.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: what people call themselves SKIPPED -- this build has no groups")
	@# A GROUP JOINED BY A CODE, by people who are nobody's contact in it, sec 2270.
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 660 python3 tool/live_group_code.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet,echo \
	  "livecheck: a group joined by a code SKIPPED -- this build has no groups")
	@timeout 240 python3 tool/live_store_trouble.py $(FUZZNETD)
	@timeout 240 python3 tool/live_full_disk.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@timeout 300 python3 tool/live_preset.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@timeout 700 python3 tool/live_votes.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@timeout 1100 python3 tool/live_group_hosts.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 1160 python3 tool/live_group_backfill.py $(FUZZNETD)
	@# A ROSTER CHANGED ELSEWHERE, TOLD AS IT HAPPENS (sec 1985).
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_group_roster.py $(FUZZNETD)
	@# A MEMBER'S HOLDING TOLD AS IT MOVES, A REMOVAL UNDONE NOT TOLD (sec 2010).
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_group_holding.py $(FUZZNETD)
	@# A GROUP OF TEN SETTLED IN SECONDS, NO ACT LOSING A FORK, ITS MAKER
	@# ANSWERING MEANWHILE (sec 2040).
	@$(if $(GROUPS_ON),TMPDIR=/dev/shm timeout 900 python3 tool/live_group_settle.py $(FUZZNETD),echo \
	  "livecheck: group settle SKIPPED -- this build has no groups")
	@# A READING IN A GROUP TOLD, ONE TAKEN OUT TOLD SO (sec 2046).
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_group_reading.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# A HOST PUT BACK FROM AN OLDER COPY IS HEARD IN ITS GROUPS (sec 2201).
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_group_put_back.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# A PLACE CLAIMED FOR ANOTHER HOST'S LINE (sec 2203): the lie is the faults build's.
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_group_claimed.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A MEMBER'S HOST THAT MOVED, FOUND BY ONE NOT ITS CONTACT (sec 2047).
	@TMPDIR=/dev/shm timeout 560 python3 tool/live_group_moved.py $(FUZZNETD)
	@timeout 90 python3 tool/live_socket.py $(FUZZNETD)
	@timeout 60 python3 tool/live_help.py $(FUZZNETD) $(BRIDGE)
	@timeout 150 python3 tool/live_tags.py $(FUZZNETD)
	@timeout 300 python3 tool/live_sound.py $(FUZZNETD)
	@timeout 300 python3 tool/live_duplicates.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@FZN_TUNE_DUPLICATES_GAP_MS=5000 timeout 300 python3 tool/live_duplicates.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 300 python3 tool/live_duplicates_in.py $(BUILD_DIR)/fuzznet-duplicates
	@# THE FILE CATALOG, sec 2049: a tree scanned, restored, read apart by Python.
	@timeout 300 python3 tool/live_file_catalog.py $(BUILD_DIR)/fuzznet
	@# THE FILE CATALOG'S CHANGE JOURNAL, a scan reading what moved (sec 2072).
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_file_catalog_journal.py $(BUILD_DIR)/fuzznet
	@# THE FILE CATALOG PULLED BY ANOTHER HOST, granted, resumed, refused (sec 2056).
	@TMPDIR=/dev/shm timeout 700 python3 tool/live_catalog_pull.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# THE NODE KEEPING A JOURNAL'S WATCHER, AND VERSIONS AS DELTAS (sec 2083).
	@TMPDIR=/dev/shm timeout 360 python3 tool/live_catalog_watch.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@timeout 150 python3 tool/live_face.py $(FUZZNETD)
	@timeout 560 python3 tool/live_ext.py $(EXT_DAEMON) $(FUZZNETD)
	@timeout 300 python3 tool/live_visit_ext.py $(EXT_DAEMON) $(BUILD_DIR)/fuzznet
	@timeout 220 python3 tool/live_other_user.py $(FUZZNETD)
	@timeout 170 python3 tool/live_location.py $(FUZZNETD)
ifdef STICKERS_ON
	@timeout 150 python3 tool/live_stickers.py $(FUZZNETD)
endif
	@timeout 150 python3 tool/live_transfer.py $(FUZZNETD)
	@timeout 600 python3 tool/live_files_many.py $(FUZZNETD)
	@timeout 280 python3 tool/live_lamp.py $(FUZZNETD) $(BRIDGE) $(DEVICE_SIM)
	@timeout 450 python3 tool/live_browse.py $(FUZZNETD)
	@timeout 300 python3 tool/live_fetch_serving.py $(FUZZNETD)
	@$(if $(LOG_PACK_ON),timeout 600 python3 tool/live_erasure.py $(FUZZNETD),echo \
	  "livecheck: erasure SKIPPED -- this build does not pack logs")
endif

# FUZZNETD WITH FAULTS, sec 689 step 0b: the whole daemon built again into
# a directory of its own with FZN_TEST_FAULTS, so its objects never mix
# with a normal build's. `fault/fault.h` says which environment variables
# drive it.
fuzznetd-faults:
	$(MAKE) FAULTS=1 BUILD_DIR=$(BUILD_DIR)/faults $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/faults/node/test/ext_daemon

# FUZZNETD WITH THE CONSUMER SERVICES LEFT OUT, sec 856: built again into a
# directory of its own, and asked whether each service is gone and the
# node still carries what it carried.
lean:
	$(MAKE) $(LEAN_SERVICES) BUILD_DIR=$(BUILD_DIR)/lean $(BUILD_DIR)/lean/fuzznetd

livecheck-lean: lean $(FUZZNETD)
	@timeout 620 python3 tool/live_lean.py $(BUILD_DIR)/lean/fuzznetd $(FUZZNETD)

# A CALL BETWEEN AN OLD HOST AND A NEW, sec 2021: people update one phone at a
# time, so a host from before a ring named its group (sec 1984) rings this
# one and is rung by it. OLD_BUILD a directory holding that host's fuzznetd
# and fuzznet, built from CALL_OLD_REV, the last commit before the group:
#   git worktree add --detach DIR $(CALL_OLD_REV)
#   (cd DIR && git submodule update --init monocypher miniz flog quirc &&
#    fmake --share make -j16 fuzznetd fuzznet)
#   make livecheck-versions OLD_BUILD=DIR
CALL_OLD_REV ?= b2b8f66207a6d14037d97bbb34072bf349fb44f0
livecheck-versions: $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@test -n "$(OLD_BUILD)" && test -x "$(OLD_BUILD)/fuzznetd" && test -x "$(OLD_BUILD)/fuzznet" \
	 || { echo "livecheck-versions: OLD_BUILD must name a build of $(CALL_OLD_REV) holding fuzznetd and fuzznet; the Makefile says how" >&2; exit 2; }
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_call_versions.py $(FUZZNETD) $(BUILD_DIR)/fuzznet \
	 $(OLD_BUILD)/fuzznetd $(OLD_BUILD)/fuzznet

# AN OLDER BUILD'S LIVE SCRIPTS WITH HALF THE HOSTS OF THIS ONE, sec 2147: old and
# new programs of one estate speak to each other for weeks. OLD_BUILD is that
# commit's own tree -- a consumer's, best -- with fuzznetd, faults/fuzznetd and
# fuzznet built in it, and TURN says which half is old, 0 to 3, or 4 for all of them. A
# failure is read: some scripts read words that are said otherwise since.
TURN ?= 0
livecheck-mixed: $(FUZZNETD) $(EXT_DAEMON) $(BRIDGE) $(DEVICE_SIM) $(RPC_PROBE) $(BUILD_DIR)/fuzznet \
                 $(BUILD_DIR)/fuzznet-duplicates fuzznetd-faults $(BUILD_DIR)/local/test/rpc_threads_test $(BUILD_DIR)/tool/year_probe
	@test -n "$(OLD_BUILD)" || { echo "livecheck-mixed: OLD_BUILD must name a build holding fuzznetd and faults/fuzznetd" >&2; exit 2; }
	@MAKE="$(MAKE_UNMARKED)" python3 tool/live_mixed.py $(BUILD_DIR) $(OLD_BUILD) $(TURN) $(LIVE_JOBS)

# A MEMBER ADDED WHILE A HOST IS OLD, AND THAT HOST UPDATED, sec 2076: the old
# host took an ADD naming the newcomer's hosts without listing them, and once
# updated must read the group anew from its acts. OLD_BUILD as above, built
# from UPGRADE_OLD_REV -- fuzzypickles' 0.10-014 -- or any commit before sec
# 2040 (CALL_OLD_REV is one).
UPGRADE_OLD_REV ?= 1f1cd534b4fa31eeee8e79aa3099183254fe26c8
# The faults build, whose FZN_TUNE_GROUP_KEYER_WAITS lets the old host's KEYS act
# win the new epoch, as it did in fuzzypickles' walk, rather than by the hashes.
livecheck-upgrade: fuzznetd-faults
	@test -n "$(OLD_BUILD)" && test -x "$(OLD_BUILD)/fuzznetd" \
	 || { echo "livecheck-upgrade: OLD_BUILD must name a build of $(UPGRADE_OLD_REV) holding fuzznetd; the Makefile says how" >&2; exit 2; }
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_group_upgrade.py $(BUILD_DIR)/faults/fuzznetd $(OLD_BUILD)/fuzznetd

# ONE TAKEN OUT WHO PUTS THEMSELVES BACK at a host from before sec 2230, and that host
# updated. OLD_BUILD as above, built from OUT_OLD_REV or a commit not long before it: one
# from before sec 2040 stands still at an act of the log it does not know, and tells nothing.
OUT_OLD_REV ?= fcb98eb9
livecheck-out-upgrade: fuzznetd-faults
	@test -n "$(OLD_BUILD)" && test -x "$(OLD_BUILD)/fuzznetd" \
	 || { echo "livecheck-out-upgrade: OLD_BUILD must name a build of $(OUT_OLD_REV) holding fuzznetd; the Makefile says how" >&2; exit 2; }
	@TMPDIR=/dev/shm timeout 1160 python3 tool/live_taken_out_stays.py $(BUILD_DIR)/faults/fuzznetd $(OLD_BUILD)/fuzznetd

# THE EMBEDDED PROFILE, sec 922: nearly everything off, `FZN_NOTES=1` and its like
# bringing back what a board needs. Held to what the lean build is held to, and to
# carrying a device, with tables a board can give.
EMBEDDED_BSS_MAX := 16777216
embedded:
	$(MAKE) PRESET=embedded-device BUILD_DIR=$(BUILD_DIR)/embedded $(BUILD_DIR)/embedded/fuzznetd

# THE SMALLEST HOST ON A BOARD, sec 1481: the device core, `device/board/`'s
# start and UARTs and the EABI's helpers, built by clang for a Cortex-M3 and
# linked by lld into an ELF qemu boots as Arm's MPS2 AN385. Its own target,
# as the build needs a cross toolchain no other target does: clang names
# the target, and lld is `ld.lld` or Debian's `ld.lld-19`. Each object keeps
# its .d beside it, read below, so a header changed rebuilds it.
BOARD_CC ?= clang
BOARD_LD ?= $(firstword $(shell for l in ld.lld ld.lld-19; do command -v $$l; done 2>/dev/null))
BOARD_DIR := $(BUILD_DIR)/device-board
BOARD_SRCS := device/board/mps2.c device/board/aeabi.c
BOARD_ALL := $(BOARD_SRCS) $(DEVICE_BOARD_SRCS) monocypher/src/monocypher.c \
             wire/generated/situ.c wire/generated/frame.c wire/generated/session_frame_wire.c \
             wire/generated/frame_relate.c
BOARD_OBJS := $(addprefix $(BOARD_DIR)/,$(BOARD_ALL:.c=.o))
BOARD_CFLAGS = --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -std=c11 -Os -g -ffreestanding \
               -nostdinc -isystem $(shell $(BOARD_CC) -print-file-name=include) -Itool/freestanding \
               -I$(MONOCYPHER_DIR)/src -Iwire/generated -I. -ffunction-sections -fdata-sections \
               -Wall -Wextra -MMD -MP
.PHONY: device-board livecheck-board livecheck-board-hull
device-board: $(BOARD_DIR)/mps2.elf
$(BOARD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(BOARD_CC) $(BOARD_CFLAGS) -c $< -o $@
$(BOARD_DIR)/mps2.elf: $(BOARD_OBJS) device/board/mps2.ld
	@test -n "$(BOARD_LD)" || { echo "device-board: no ld.lld here"; exit 1; }
	$(BOARD_LD) -T device/board/mps2.ld --gc-sections $(BOARD_OBJS) -o $@
-include $(BOARD_OBJS:.o=.d)

# THE BOARD ASKING A REAL HOST, sec 1481: qemu-system-arm boots the ELF,
# fuzznet-bridge holds its UART0, and tool/live_board.py is the bench.
livecheck-board: device-board $(BRIDGE) $(FUZZNETD)
	@timeout 300 python3 tool/live_board.py $(FUZZNETD) $(BRIDGE) $(BOARD_DIR)/mps2.elf
# THE SAME BOARD RUN BY HULL, sec 1514 (sec 1100 step 2): its UART0 held by
# `hull exec ID -- console` on pipes as the bridge's stdin and stdout, its
# UART1 read as `console 2`. HULL names a hull with console 2 (hull c60f6cb
# or later); without one the script says so and exits 77, taken as a skip.
# Not in livecheck: hull is another project's tool, there where the host
# has installed it (the hull package).
HULL ?= hull
livecheck-board-hull: device-board $(BRIDGE) $(FUZZNETD)
	@timeout 330 python3 tool/live_board_hull.py --hull=$$(command -v $(HULL) || echo $(HULL)) \
	         $(FUZZNETD) $(BRIDGE) $(BOARD_DIR)/mps2.elf; rc=$$?; [ $$rc -eq 77 ] && exit 0; exit $$rc

livecheck-embedded: embedded $(FUZZNETD) $(BRIDGE) $(DEVICE_SIM)
	@bss=$$(size $(BUILD_DIR)/embedded/fuzznetd | awk 'NR==2{print $$3}'); \
	 echo "livecheck: embedded: $$bss bytes of bss, at most $(EMBEDDED_BSS_MAX)"; \
	 test "$$bss" -le $(EMBEDDED_BSS_MAX)
	@timeout 620 python3 tool/live_lean.py --minimal $(BUILD_DIR)/embedded/fuzznetd $(FUZZNETD)
	@timeout 280 python3 tool/live_device.py $(BUILD_DIR)/embedded/fuzznetd $(BRIDGE) $(DEVICE_SIM)
	@timeout 310 python3 tool/live_objects.py $(BUILD_DIR)/embedded/fuzznetd
	@timeout 280 python3 tool/live_lamp.py $(BUILD_DIR)/embedded/fuzznetd $(BRIDGE) $(DEVICE_SIM)

# AN ESTATE OF MANY HOSTS ON ONE MACHINE, measured, sec 2067: SCALE_HOSTS
# daemons of one estate (30), their CPU, memory, traffic a round, how long
# every host takes to ask every sibling and one setting to reach every host,
# and the loop-held warnings. Long, so in no livecheck. `scale-gate` runs it
# at 100 hosts and fails where an estate's size costs a host more than it
# should: the gate others run before a change to what a round does -- and
# where a round's end held a loop past 1 s at any time, a start's included
# (sec 2085). Its daemons hold thousands of ephemeral ports: on a shared machine run it under
# test-run, whose loopback is its own, so no other live script loses a port.
SCALE_HOSTS ?= 30
# KiB the journal may cross a member a round, for each host of the estate.
# While a digest named every stream it grew with the estate: 2.9-3.2 a host
# at 30 and 100 hosts (sec 2067), 5.3-6.6 while the push read the digest a
# second time. By sums (sec 2075), 0.12 at 100.
SCALE_GATE_JOURNAL_KIB ?= 0.5
# The same for the members, which named every member with its chain: 2.0-3.4
# a host at 100 (sec 2067), by sums 0.07 (sec 2075).
SCALE_GATE_MEMBERS_KIB ?= 0.4
# KiB the root's host may move a round, for each host: asked by every member
# every round it moved 7-64 a host at 100 (sec 2067); in its turn, 0.41 (sec
# 2075).
SCALE_GATE_ROOT_KIB ?= 3.0
# KiB a member may move a round, NOT for each host: its round's questions go in one
# message and what is agreed on answers in a byte (sec 2174). At 100 hosts 60 before
# and 11 after with rounds of a minute.
SCALE_GATE_ROUND_KIB ?= 30
# MiB a member may hold of its own at 100 hosts: 7.1 the most of them, and 18 to 28
# where glibc put its tables in the heap and cleared each whole (sec 2174).
SCALE_GATE_MEMORY_MIB ?= 10
# SECONDS A ROUND, and the window measured (sec 2139). 300 daemons fit their
# rounds into 10 s on 24 cores; more of them want longer rounds, or what is
# measured is the machine: 30 s at 600, the real 60 s at 1000, and a window of
# several rounds. SCALE_ARGS is what else the script is to be told.
SCALE_ROUND ?= 10
SCALE_WINDOW ?= 60
SCALE_ARGS ?=
# THE RUN'S OWN DEADLINE, seconds, from the host count and the round (sec 2108,
# sec 2139): 900, 10 a host and a fifth of a round a host, a member asking eight
# siblings a round -- 4500 at 300 hosts and 10 s, 22900 at 1000 and 60 s; or
# SCALE_DEADLINE. The script ends its asked phase early enough to keep its
# window, spread, reads and stopping inside it, and ends there; `timeout`, 300 s
# past it, is only for a script that hung. A run of 300 measured everything and
# was then killed by the hour this line used to give every size.
SCALE_DEADLINE ?= $(shell echo $$((900 + 10 * $(SCALE_HOSTS) + $(SCALE_HOSTS) * $(SCALE_ROUND) / 5)))
scale: fuzznetd-faults
	@TMPDIR=/dev/shm timeout $$(($(SCALE_DEADLINE) + 300)) python3 tool/scale_estate.py \
	 --hosts $(SCALE_HOSTS) --round $(SCALE_ROUND) --window $(SCALE_WINDOW) \
	 --deadline $(SCALE_DEADLINE) $(SCALE_ARGS) $(BUILD_DIR)/faults/fuzznetd
scale-gate: fuzznetd-faults
	@TMPDIR=/dev/shm timeout 3600 python3 tool/scale_estate.py --hosts 100 --gate \
	 --journal-kib $(SCALE_GATE_JOURNAL_KIB) --members-kib $(SCALE_GATE_MEMBERS_KIB) \
	 --root-kib $(SCALE_GATE_ROOT_KIB) --round-kib $(SCALE_GATE_ROUND_KIB) \
	 --memory-mib $(SCALE_GATE_MEMORY_MIB) --deadline 3500 $(BUILD_DIR)/faults/fuzznetd

# THE FAULTS FIRE, sec 689 step 0b: tool/live_faults.py against the faulty
# daemon, so a scenario built on a fault is known to have one. Then the
# estate's journey (sec 707), on rounds the fault build makes short, and a
# later member's floor with the adder's clock 900 s behind (sec 722). And
# an estate of eleven members past a round's siblings, asked in turns (sec 964);
# and sync-load saying a queue the rounds do not drain (sec 966).
livecheck-faults: fuzznetd-faults $(BUILD_DIR)/fuzznet
	@timeout 2500 python3 tool/live_faults.py $(BUILD_DIR)/faults/fuzznetd
	@# A CALL OF ANOTHER HOST ANSWERED WIDE, in pieces sent at once; at loss; of a host from before (sec 2082).
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_rrpc_wide.py $(BUILD_DIR)/faults/node/test/ext_daemon
	@# EVERYONE'S OLD ORDER READ A STEP AT A TIME, from where it got, sec 2022.
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_old_order.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 1000 python3 tool/live_estate.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 700 python3 tool/live_estate_turns.py $(BUILD_DIR)/faults/fuzznetd
	@# WHAT EVERY HOST SEES, said by one of them, sec 2166.
	@TMPDIR=/dev/shm timeout 1000 python3 tool/live_alarm_once.py $(BUILD_DIR)/faults/fuzznetd
	@# WORK DONE ONCE BY THE BEST HOST, and by the next where it fails, sec 2212.
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_tasks.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# AND EACH TIME IT IS DUE, though one host's clock is two days on, sec 2249.
	@TMPDIR=/dev/shm timeout 400 python3 tool/live_tasks_clock.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A FILE SEVERAL HOSTS HOLD, listened to by one of them, sec 2213.
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_sound_once.py $(BUILD_DIR)/faults/fuzznetd
	@# A LINE WHOSE TIME HAS COME, sent by one of many devices, sec 2213.
	@TMPDIR=/dev/shm timeout 540 python3 tool/live_later_many.py $(BUILD_DIR)/faults/fuzznetd
	@# A LINE TO A CONTACT eleven of whose twelve devices are off, sec 2235.
	@TMPDIR=/dev/shm timeout 500 python3 tool/live_deliver_there.py $(BUILD_DIR)/faults/fuzznetd
	@# A MACHINE NEEDED AND SILENT, woken by one of the others at a time, sec 2213.
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_wake_once.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 480 python3 tool/live_wake_again.py $(BUILD_DIR)/faults/fuzznetd
	@# AN IDLE ESTATE'S MEMORY, a few MiB a daemon and no FFmpeg mapped, sec 2066.
	@TMPDIR=/dev/shm timeout 500 python3 tool/live_memory.py $(BUILD_DIR)/faults/fuzznetd
	@# AN ESTATE'S ROUND BY SUMS, ITS ROOT'S HOST IN TURNS, sec 2075.
	@TMPDIR=/dev/shm timeout 700 python3 tool/live_estate_sums.py $(BUILD_DIR)/faults/fuzznetd
	@# A ROUND'S FIRST QUESTIONS IN ONE MESSAGE, and a host from before it, sec 2174.
	@TMPDIR=/dev/shm timeout 700 python3 tool/live_round_opening.py $(BUILD_DIR)/faults/fuzznetd
	@# A CONTACT WHOSE ESTATE HAS THREE HUNDRED HOSTS, its devices told by sums, sec 2140.
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_contact_scale.py $(BUILD_DIR)/faults/fuzznetd
	@# EMPTYING THE TRASH IN AN ESTATE OF FORTY, past a purge's 32 hosts, sec 2088.
	@TMPDIR=/dev/shm timeout 1900 python3 tool/live_purge_wide.py $(BUILD_DIR)/faults/fuzznetd
	@# THE RULES READ ON A CHANGE, THE SETTINGS' HASHES REMEMBERED WHOLE, THE
	@# SIBLINGS' POSITIONS FOR THE SETTERS ALONE, sec 2093.
	@TMPDIR=/dev/shm timeout 800 python3 tool/live_rules_read.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 330 python3 tool/live_sync_load.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 150 python3 tool/live_loop_held.py $(BUILD_DIR)/faults/fuzznetd
	@# A CLOSED SEGMENT OF 96 MiB PACKED while `status` is answered, sec 2085, and
	@# the rules over the lines of others applied, sec 2219.
	@TMPDIR=/dev/shm timeout 510 python3 tool/live_log_pack.py $(BUILD_DIR)/faults/fuzznetd
	@# A ROUND'S PARTS, sec 2108: they add up to the round, and a sibling's late
	@# reconciliation reads as a wait, not as work.
	@TMPDIR=/dev/shm timeout 280 python3 tool/live_round_parts.py $(BUILD_DIR)/faults/fuzznetd
	@# A PEER WHOSE RECONCILIATION NEVER ENDS, sec 2130: cut, and the rounds go on.
	@TMPDIR=/dev/shm timeout 320 python3 tool/live_round_cut.py $(BUILD_DIR)/faults/fuzznetd
	@# TWO HOSTS RUNNING AS ONE, sec 1967: a backup restored beside the device it
	@# came from, said on both; minutes apart made seconds by the knob.
	@TMPDIR=/dev/shm FZN_TUNE_TWIN_APART_MS=20000 FZN_TUNE_TWIN_HOLD_MS=40000 FZN_TUNE_ALARM_GRACE_MS=1 timeout 540 python3 tool/live_twin.py $(BUILD_DIR)/faults/fuzznetd
	@# AND WITH A FRIEND THE ONLY THIRD, one device restored beside the one it came from, sec 2064.
	@TMPDIR=/dev/shm FZN_TUNE_TWIN_APART_MS=20000 FZN_TUNE_TWIN_HOLD_MS=40000 FZN_TUNE_ALARM_GRACE_MS=1 timeout 660 python3 tool/live_twin_friend.py $(BUILD_DIR)/faults/fuzznetd
	@# WHAT TWO BUILDS MISS OF EACH OTHER, sec 2167: said while they talk, and a request made
	@# for a rule sent to a host from before sec 2068 as it reads it.
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_wire_level.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 450 python3 tool/live_stream.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 700 python3 tool/live_group_skew.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 500 python3 tool/live_logs.py $(BUILD_DIR)/faults/fuzznetd
	@# THE LOAD EACH RULE MAKES, sec 2068: two rules on two hosts, each counted
	@# against its own at both ends, kept across a restart and summed.
	@TMPDIR=/dev/shm timeout 500 python3 tool/live_rule_load.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A RULE TOO HEAVY, sec 2081: warned of, suspended by a device and taken up
	@# for the estate by the root, never a prune, resumed by hand.
	@TMPDIR=/dev/shm timeout 980 python3 tool/live_rule_budget.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# AND ONLY BY ITS OWN ESTATE'S HOSTS, sec 2131: a contact and a refused host naming it.
	@TMPDIR=/dev/shm timeout 340 python3 tool/live_rule_outsider.py $(BUILD_DIR)/faults/fuzznetd
	@# EVERY OTHER KIND'S LOAD, secs 2136 and 2137: counted at both ends, judged, stopped
	@# by its suspension and begun again by its resume.
	@TMPDIR=/dev/shm timeout 1220 python3 tool/live_rule_kinds.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A CALL WHOSE ANSWER'S FIRST SAYING IS LOST, sec 1498: FZN_TUNE_LOSE_ANSWER,
	@# which only this build reads.
	@timeout 700 python3 tool/live_call.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A FILE STORED SLOWLY, sec 1982: FZN_TUNE_PUT_LEAF_US, a disk slower than
	@# the ten seconds one request waits, sent by the command line in steps.
	@TMPDIR=/dev/shm timeout 200 python3 tool/live_file_send.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A LARGE FILE PUT, WRITTEN OUT AND MENDED while others are answered, sec
	@# 2171: FZN_TUNE_EXPORT_LEAF_US and TREE_LEAF_US too.
	@TMPDIR=/dev/shm timeout 330 python3 tool/live_file_loop.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# FILES PUT FOR A REQUEST that brings them, sec 2179: a note's film, a mail's
	@# parts and a sticker pack, others answered meanwhile.
	@TMPDIR=/dev/shm timeout 330 python3 tool/live_files_apart.py $(BUILD_DIR)/faults/fuzznetd
	@# ONE THING THAT WILL NOT GO HOLDS UP NOTHING ELSE, sec 2440: FZN_TUNE_FETCH_PEERS
	@# and _FETCH_TURN_MS, and FZN_FAULT_REFUSE, which only this build reads.
	@TMPDIR=/dev/shm timeout 560 python3 tool/live_held_up.py $(BUILD_DIR)/faults/fuzznetd
	@# A GROUP'S TYPING, sec 1796: a group past the bound with three hosts by
	@# FZN_TUNE_GROUP_TYPING_MEMBERS, which only this build reads.
	@timeout 600 python3 tool/live_group_typing.py $(BUILD_DIR)/faults/fuzznetd
	@# A NEWCOMER KEYED WITHOUT ITS ADDER, AND A MEMBER'S LINE WAITING FOR ITS
	@# HOST, sec 2039: FZN_TUNE_GROUP_HOST_UNSAID and _ADD_NO_HOSTS, which only this build reads.
	@TMPDIR=/dev/shm timeout 1200 python3 tool/live_group_newcomer.py $(BUILD_DIR)/faults/fuzznetd
	@# A DEVICE A CONTACT NAMES AS THEIRS AND IS NOT, sec 2221: FZN_TUNE_OFFER_ANOTHERS,
	@# which only this build reads.
	@TMPDIR=/dev/shm timeout 960 python3 tool/live_device_of_another.py $(BUILD_DIR)/faults/fuzznetd
	@# A MEMBER TAKEN OUT WHO PUTS THEMSELVES BACK, sec 2230: FZN_TUNE_GROUP_PUT_SELF_BACK
	@# and _GROUP_ACTS_PAGE, which only this build reads.
	@TMPDIR=/dev/shm timeout 1160 python3 tool/live_taken_out_stays.py $(BUILD_DIR)/faults/fuzznetd
	@# A CHANGE'S ROUND THAT MISSED A LIVE SIBLING, sec 1149: R cut off by
	@# FZN_FAULT_MUTE_FILE, which only this build has.
	@timeout 330 python3 tool/live_object_missed.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 330 python3 tool/live_quiet_round.py $(BUILD_DIR)/faults/fuzznetd
	@# JOURNEY 2, 1:1 chat over two users of two hosts (sec 731), and a call ringing
	@# every host of a user (sec 1071): run by hand only until then.
	@timeout 900 python3 tool/live_chat.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 300 python3 tool/live_identify.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 800 python3 tool/live_keep.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 300 python3 tool/live_last_copy.py $(BUILD_DIR)/faults/fuzznetd
	@# MANY FILES KEPT, sec 2205: some that nobody has among them.
	@TMPDIR=/dev/shm timeout 330 python3 tool/live_keep_many.py $(BUILD_DIR)/faults/fuzznetd
	@# HOLDS, sec 1815: the faults build, so a silent target is found in 5 s.
	@timeout 1620 python3 tool/live_hostup.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# THE ESTATE'S FIRST DEVICE STOLEN, the owner going to the others, sec 1831.
	@timeout 580 python3 tool/live_lost.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A DEVICE MADE TO RING so that it is found, sec 2183.
	@timeout 720 python3 tool/live_ring.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# WHERE ONE'S OWN DEVICES WERE LAST, held on another of them, sec 2190.
	@timeout 540 python3 tool/live_places.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# ONE OF THIS USER'S MACHINES CONFIGURED FROM ANOTHER, sec 1834.
	@timeout 300 python3 tool/live_at.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 300 python3 tool/live_visit.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 600 python3 tool/live_division.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A DEVICE IN CHARGE STOLEN, answered from one other, secs 1868-1869.
	@timeout 740 python3 tool/live_stolen.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A DEVICE REPLACED, taken out with it, sec 1980.
	@timeout 420 python3 tool/live_replaced.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A DEVICE TAKEN OUT WHERE k WANTS MORE, said to wait and the others told, sec 2026.
	@TMPDIR=/dev/shm timeout 380 python3 tool/live_out_waits.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# WHERE TWO DEVICES ARE NEEDED, each act says so and holds, and one taken out is told, sec 2034.
	@TMPDIR=/dev/shm timeout 580 python3 tool/live_two_needed.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet

	@# A JOIN REFUSED SAID AT ONCE, AND A RESTORE BESIDE A THIEF WITH ITS WAY OUT, sec 2035.
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_restore_way.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A MAIL MARKED ON ANOTHER DEVICE, AND LINES THE RULES ENDED, told, sec 2012:
	@# FZN_TUNE_TRIM_EVERY, which only this build reads.
	@TMPDIR=/dev/shm timeout 660 python3 tool/live_told.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# THE ONLY ONE IN CHARGE LOST, and the way out that works, sec 1969.
	@timeout 420 python3 tool/live_alone.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 420 python3 tool/live_settled.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 440 python3 tool/live_halt.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# WHAT A RETENTION RULE WEIGHS, seen before it is added, and a heavy one refused, sec 2069:
	@# FZN_TUNE_PULL_EVERY, which only the faults build reads.
	@TMPDIR=/dev/shm timeout 520 python3 tool/live_weigh.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# AN ESTATE'S INVITE DEPLOYED OVER SSH, and joined by, sec 1894.
	@timeout 670 python3 tool/live_deploy.py $(FUZZNETD) $(BUILD_DIR)/fuzznet
	@# A HOST REACHED OVER A STREAM, as over ssh, sec 1891.
	@timeout 480 python3 tool/live_via.py $(FUZZNETD) $(BRIDGE)
	@timeout 450 python3 tool/live_tcp.py $(FUZZNETD) $(BRIDGE)
	@timeout 550 python3 tool/live_introduce_phone.py $(FUZZNETD)
	@# ONE THAT IS OFF is not asked after every round, sec 2254.
	@TMPDIR=/dev/shm timeout 290 python3 tool/live_asked_after.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 420 python3 tool/live_gone_view.py $(BUILD_DIR)/faults/fuzznetd
	@# A FRESH HOST'S FIRST CALL to one gone, held once, sec 1890.
	@timeout 150 python3 tool/live_call_cold.py $(FUZZNETD)
	@# A SOCKET TAKEN AWAY WITH ITS DIRECTORY, at a last logout, sec 1887.
	@timeout 90 python3 tool/live_socket_gone.py $(FUZZNETD)
	@# THE FACE TO THE PROGRAM THAT CARRIES MOST of the node, sec 1886.
	@timeout 350 python3 tool/live_due.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/faults/node/test/ext_daemon
	@timeout 360 python3 tool/live_face_carries.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/faults/node/test/ext_daemon
	@# A PROGRAM THAT CAN SWITCH THE MACHINE OFF, behind a face that cannot, sec 2070.
	@TMPDIR=/dev/shm timeout 300 python3 tool/live_face_off.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/faults/node/test/ext_daemon
	@# WHAT ONE DEVICE SHARES, shared by the others when it is gone, sec 1885.
	@timeout 430 python3 tool/live_share_outlives.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 430 python3 tool/live_share_late.py $(BUILD_DIR)/faults/fuzznetd
	@# A PERSON AND THEIR MACHINES IN ONE ESTATE, taken apart, sec 1883.
	@timeout 590 python3 tool/live_apart.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A HOST OUT OF ITS ESTATE BY ITS OWN ACT, sec 2256.
	@TMPDIR=/dev/shm timeout 460 python3 tool/live_leave.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# PUT IN CHARGE, a host keeps the name it took last, sec 2257.
	@TMPDIR=/dev/shm timeout 290 python3 tool/live_name_kept.py $(BUILD_DIR)/faults/fuzznetd
	@# WHAT SOMEBODY MAY DO, said once for every machine, sec 1871.
	@timeout 680 python3 tool/live_rules.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 430 python3 tool/live_tcp_call.py $(BUILD_DIR)/faults/fuzznetd
	@timeout 900 python3 tool/live_friend_relay.py $(BUILD_DIR)/faults/fuzznetd
	@# AND BY A MACHINE OF ANOTHER ESTATE both are paired to, sec 2460.
	@TMPDIR=/dev/shm timeout 280 python3 tool/live_hub_relay.py $(BUILD_DIR)/faults/fuzznetd
	@# WHOEVER IS BACK IS SENT WHAT WAITS at once, sec 2287.
	@TMPDIR=/dev/shm timeout 430 python3 tool/live_back_at_once.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 430 python3 tool/live_tcp_moved.py $(BUILD_DIR)/faults/fuzznetd
	@# A NO REMEMBERED IS LET GO OF as its cause is over, sec 2306.
	@TMPDIR=/dev/shm timeout 730 python3 tool/live_no_ends.py $(BUILD_DIR)/faults/fuzznetd
	@# A LINE THAT WAITS ON ONE CONTACT, as the contacts change under it, sec 2211.
	@TMPDIR=/dev/shm timeout 260 python3 tool/live_targets_moved.py $(BUILD_DIR)/faults/fuzznetd
	@TMPDIR=/dev/shm timeout 700 python3 tool/live_home.py $(FUZZNETD)
	@# THE MACHINE THAT LET ANOTHER IN AT A NEW ADDRESS, sec 2240, found by one that serves no port.
	@TMPDIR=/dev/shm timeout 790 python3 tool/live_root_moved.py $(BUILD_DIR)/faults/fuzznetd
	@# THREE HOSTS THAT MOVE AT ONCE, found again, sec 1914.
	@TMPDIR=/dev/shm timeout 1140 python3 tool/live_together.py $(FUZZNETD)
	@# A CONTACT'S HOST HELD AT TWO WAYS, the unused one measured, sec 2146.
	@TMPDIR=/dev/shm timeout 800 python3 tool/live_contact_ways.py $(FUZZNETD)
	@TMPDIR=/dev/shm timeout 900 python3 tool/live_between.py $(FUZZNETD)
	@# A FILE FETCHED OVER A SLOW LINK, the estate's asks answered beside it, sec 1996.
	@TMPDIR=/dev/shm timeout 620 python3 tool/live_yield.py $(FUZZNETD)
	@timeout 590 python3 tool/live_contact_check.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# WHOSE KEY WROTE EACH OF A GROUP'S LINES, two of them of one name, sec 2411.
	@timeout 590 python3 tool/live_group_writers.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 440 python3 tool/live_power.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# THE SECRET, three words and an hour's work, sec 1938.
	@timeout 400 python3 tool/live_secret.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A CALL OF SEVERAL GOES ON when the device that carries it goes off, sec 2390.
	@TMPDIR=/dev/shm timeout 2590 python3 tool/live_call_carried.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@timeout 590 python3 tool/live_call_path.py $(BUILD_DIR)/faults/fuzznetd
	@# A CALLEE WHOSE MAPPING CHANGES WHILE IT IS RUNG, rung at its new way, sec 2014.
	@TMPDIR=/dev/shm timeout 430 python3 tool/live_ring_ways.py $(BUILD_DIR)/faults/fuzznetd
	@# EVERY MACHINE'S LOAD, watched from one, sec 1867.
	@timeout 320 python3 tool/live_load.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# AND OF AN ESTATE ASKED IN TURNS, AND A MACHINE VISITED, sec 2053.
	@TMPDIR=/dev/shm timeout 440 python3 tool/live_load_turns.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A MEMBER'S HOST THAT MOVED, FOUND BY ONE OUTSIDE ITS TURN, sec 2053.
	@TMPDIR=/dev/shm timeout 560 python3 tool/live_group_moved_turns.py $(BUILD_DIR)/faults/fuzznetd
	@# A PERSON'S FIRST HOST TAKEN BACK, as their contacts see it, sec 1864.
	@timeout 1020 python3 tool/live_first_host.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# TAKEN BACK BEFORE A HOST WAS THERE TO HEAR IT: one joined since, and one put back from a backup, sec 2331.
	@TMPDIR=/dev/shm timeout 1660 python3 tool/live_taken_back.py $(BUILD_DIR)/faults/fuzznetd
	@# A PHONE PUT BACK FROM A BACKUP, and a device that joined after it, one stolen too, sec 2380.
	@TMPDIR=/dev/shm timeout 680 python3 tool/live_restored_new.py $(BUILD_DIR)/faults/fuzznetd
	@# A CARD WITH NO CHAIN FROM THE FIRST KEY, taken by a stranger on its word, sec 1995.
	@TMPDIR=/dev/shm timeout 600 python3 tool/live_far_card.py $(BUILD_DIR)/faults/fuzznetd
	@# AND AS THE GROUPS THEY ARE IN SEE IT, sec 1977.
	@TMPDIR=/dev/shm timeout 660 python3 tool/live_first_host_group.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A STOLEN DEVICE THAT PUT THE OTHERS OUT, AS A FRIEND SEES IT once they win, and what it sent, secs 2032, 2043, 2062.
	@TMPDIR=/dev/shm timeout 1460 python3 tool/live_stolen_friend.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# AND WHAT IT SEALED INTO A GROUP, told back and disowned, sec 2062.
	@TMPDIR=/dev/shm timeout 960 python3 tool/live_stolen_group.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A DEVICE TAKEN OUT OVERNIGHT, ACTING IN A GROUP as its person: cut where it was taken out, sec 2051.
	@TMPDIR=/dev/shm timeout 960 python3 tool/live_taken_out_group.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# A GROUP'S HOST ITS PERSON TOOK OUT, sealed nothing and taken out of the group; and one
	@# dropped as taken out that never answers asked less and less, sec 2052.
	@TMPDIR=/dev/shm timeout 960 python3 tool/live_group_host_out.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@TMPDIR=/dev/shm timeout 700 python3 tool/live_heard_backoff.py $(BUILD_DIR)/faults/fuzznetd $(BUILD_DIR)/fuzznet
	@# STORE ALARMS raised and cleared by their checks, sec 1817.
	@timeout 220 python3 tool/live_alarms.py $(BUILD_DIR)/faults/fuzznetd
	@# EVERY ALARM CHECK ON AND OFF through its refusal point, sec 1823.
	@timeout 320 python3 tool/live_alarm_faults.py $(BUILD_DIR)/faults/fuzznetd

# FUZZYPICKLES' CLIENT OVER fuzznetd, sec 710: its `fzp --node-socket`
# driving the subset across fault-build daemons. Not part of
# livecheck-faults: it runs the fzp a sibling tree has built, whatever that
# tree holds at the time, so a gate on it would fail on another session's
# work in progress. FZP names the client; without one it is SKIPPED.
livecheck-fzp: fuzznetd-faults
	@timeout 900 python3 tool/live_fzp.py $(BUILD_DIR)/faults/fuzznetd

# NAT ON HULL, sec 692 and 695: machines on segments of their own, a
# member behind a gateway's nftables NAT joining its root; and two estates
# behind NATs end to end, which no target ran before sec 1002; and again with
# gateway B symmetric, where only a relay carries a call (sec 1046). Needs hull
# (HULL, or hull on the PATH) and /dev/kvm; skipped, saying so, without
# hull. tool/hull_nat.py bounds every machine and the run. And the file
# catalog restored as root (catalog-root-check, below).
livecheck-hull: $(FUZZNETD) fuzznetd-faults catalog-root-check
	@timeout 600 python3 tool/hull_nat.py $(FUZZNETD); rc=$$?; [ $$rc -eq 2 ] || exit $$rc
	@timeout 800 python3 tool/hull_estates.py $(BUILD_DIR)/faults/fuzznetd; rc=$$?; \
	 [ $$rc -eq 2 ] || exit $$rc
	@HULL_ESTATES_SYMMETRIC_B=1 timeout 800 python3 tool/hull_estates.py $(BUILD_DIR)/faults/fuzznetd; \
	 rc=$$?; [ $$rc -eq 2 ] || exit $$rc
	@# HOSTUP END TO END, sec 1815: switched off when idle, woken by a magic
	@# packet and by its own clock (hull 0.90-010's (wake lan rtc)).
	@timeout 1100 python3 tool/hull_hostup.py $(BUILD_DIR)/faults/fuzznetd; rc=$$?; [ $$rc -eq 2 ] || exit $$rc
	@# AND A TARGET SERVING NO SOCKET, heard through its own frames (sec 1826).
	@HULL_HOSTUP_CLIENT=1 timeout 1100 python3 tool/hull_hostup.py $(BUILD_DIR)/faults/fuzznetd; rc=$$?; \
	 [ $$rc -eq 2 ] || exit $$rc

# THE FILE CATALOG AS ROOT, sec 2061: a tree of every kind -- other owners,
# devices, set-id bits, ACLs on root's files, trusted.* and security.*
# attributes, immutable and append-only flags -- scanned and restored as root
# and read again by Python, then file_catalog_test as root, in a throwaway
# hull machine on an ext4 filesystem of its own; and the change journal heard
# by fanotify there, catalog_journal_test and live_file_catalog_journal.py
# (sec 2072). NOT IN `make test` OR livecheck: it needs hull (HULL, or hull
# on the PATH) and /dev/kvm, and root, which test-run's account is not;
# skipped, saying so, without them. tool/hull_file_catalog_root.py bounds the
# machine and the run.
catalog-root-check: $(BUILD_DIR)/fuzznet $(BUILD_DIR)/file_catalog/test/file_catalog_test \
                    $(BUILD_DIR)/file_catalog/test/catalog_journal_test
	@timeout 1300 python3 tool/hull_file_catalog_root.py $(BUILD_DIR)/fuzznet \
	   $(BUILD_DIR)/file_catalog/test/file_catalog_test; rc=$$?; \
	 [ $$rc -eq 2 ] || exit $$rc

# THE LIVE SCRIPTS AGAIN AND AGAIN, sec 689 step 0a: RUNS times each of
# SCRIPTS, named as livecheck runs them (`deliver` for live_deliver.py), a
# failure's scratch -- the daemons' logs and stores -- kept under
# REPEAT_DIR. tool/live_repeat.py bounds each run with livecheck's own
# timeout and kills what a stopped run left behind.
RUNS ?= 3
REPEAT_DIR ?= $(BUILD_DIR)/live-repeat
livecheck-repeat: $(FUZZNETD)
	@test -n "$(SCRIPTS)" || { echo "livecheck-repeat: name SCRIPTS, e.g. SCRIPTS=\"deliver contacts\""; exit 2; }
	python3 tool/live_repeat.py --out $(REPEAT_DIR) --runs $(RUNS) --fuzznetd $(FUZZNETD) $(SCRIPTS)

# ONE SHELL, BECAUSE A SKIP MUST STOP THE TARGET. Written first as separate
# recipe lines with an `exit 0` in the skip, which does not skip anything:
# make gives each line its own shell, so the skip printed its notice and the
# next line then failed for the reason the skip had just excused. It reported
# SKIPPED and non-zero in one run -- both halves true and the pair meaningless,
# which is evidence.md's count-and-exit-code again.
# QUIRC'S REGIONS PAST 254, sec 977: it labels connected regions in a pixel of
# eight bits by default, and a code past about version 25 has more, so it found
# no code at all -- every mask, every level -- where the code was whole.
qrcheck:
	@set -e; \
	if [ -z "$(QUIRC_DIR)" ]; then \
		echo "qrcheck: QUIRC_DIR is empty, so nothing DECODED what we encode."; \
		exit 1; \
	fi; \
	if [ ! -f "$(QUIRC_DIR)/lib/quirc.h" ]; then \
		if [ "$(QUIRC_DIR)" = "$(QUIRC_VENDORED)" ]; then \
			echo "qrcheck: SKIPPED -- the vendored $(QUIRC_VENDORED)/ is empty."; \
			echo "qrcheck: run 'git submodule update --init $(QUIRC_VENDORED)'."; \
			echo "qrcheck: nothing independent decoded what this tree encodes."; \
			exit 0; \
		fi; \
		echo "qrcheck: no quirc.h under $(QUIRC_DIR)/lib"; \
		exit 1; \
	fi; \
	scratch=$(BUILD_DIR)/.qrcheck; \
	case "$$scratch" in "" | "/" | "/*") \
		echo "qrcheck: refusing to work in '$$scratch'"; exit 1;; esac; \
	trap 'rm -rf "$$scratch"' EXIT INT TERM; \
	rm -rf "$$scratch"; mkdir -p "$$scratch"; \
	for u in quirc decode identify version_db; do \
		$(CC) $(GEN_CFLAGS) -w -DQUIRC_MAX_REGIONS=65534 -I"$(QUIRC_DIR)/lib" -c \
		      "$(QUIRC_DIR)/lib/$$u.c" -o "$$scratch/$$u.o"; \
	done; \
	$(CC) $(CFLAGS) -DQUIRC_MAX_REGIONS=65534 -I. -I"$(QUIRC_DIR)/lib" qr/test/qr_quirc_check.c qr/qr.c \
	      cli/qr_print.c "$$scratch"/quirc.o "$$scratch"/decode.o \
	      "$$scratch"/identify.o "$$scratch"/version_db.o \
	      -lm -o "$$scratch/qrcheck"; \
	"$$scratch/qrcheck"; \
	$(CC) $(CFLAGS) -DQUIRC_MAX_REGIONS=65534 -I. -I"$(QUIRC_DIR)/lib" qr/test/decode_test.c \
	      qr/decode.c qr/qr.c "$$scratch"/quirc.o "$$scratch"/decode.o \
	      "$$scratch"/identify.o "$$scratch"/version_db.o \
	      -lm -o "$$scratch/decode_test"; \
	"$$scratch/decode_test"

#
# QTTY IS VENDORED TOO, and for a reason narrower than the dependency rule:
# nothing this library ships links it. sec 169. It is a test INSTRUMENT, and
# sec 158 and sec 159 recorded measurements taken THROUGH it -- so a live
# sibling meant those findings were measured against whatever that tree's HEAD
# happened to be, which is a method that cannot be re-run. The submodule pins
# it. A developer working on qtty itself points QTTY_DIR at their checkout.
QTTY_VENDORED := qtty
QTTY_DIR      ?= $(QTTY_VENDORED)

# THE RENDER SWEEP, AS PART OF `check` RATHER THAN ONLY ON REQUEST.
#
# `qtty` itself is strict: a developer who types it and cannot run it wants an
# error, not a shrug. This is the same work with the preconditions turned into
# SKIPS, so it rides with the widget suites -- `make GUI_ON=1 CLI_ON=1 check`
# renders every widget, and a plain `make check` says out loud that nothing
# did.
#
# It exists because the opt-in arrangement failed exactly as evidence.md says
# a check that runs only elsewhere fails. The target did not LINK for some
# time -- cli/provision_print.o was added to it without provision/provision.o
# -- and while it was unbuildable the sec 193 consolidation changed the wording
# of four widgets out from under its expectations. Nothing reported either,
# because nobody had reason to type the target. sec 205.
#
# A SKIP SAYS WHAT WAS NOT CHECKED. A silent one is a green line claiming
# coverage it never had, which is the whole failure above wearing a tidier
# face.
# THE LIBRARY CROSS-COMPILES FOR ANDROID, and this is the only gate that says
# so from inside this tree. sec 333.
#
# fuzznet's sources already ship on Android: fuzzypickles' core/ compiles them
# with the NDK clang and the result goes into a real APK. So the question this
# answers is not "can it" -- that is settled by a consumer shipping it -- but
# WHO FINDS OUT WHEN IT STOPS. Today that is fuzzypickles, at the moment they
# move their pin, which is the worst time and somebody else's tree.
#
# IT BUILDS THE LIBRARY AND NOTHING ELSE. No APK, no Qt, no packaging, no
# APP_ID, and no tool/android.mk -- that fragment is shaped for a Qt
# application and this is a library plus a 93-line daemon. Android has no host
# for a daemon a normal app can run, so there is nothing here to package.
#
# IT FAILS RATHER THAN SKIPS when there is no NDK, which is this tree's
# convention for an optional-tool gate: `schema` and `qttycheck` both refuse
# rather than passing quietly, because a gate that skips is indistinguishable
# from one that found nothing.
#
# `-MMD -MP` COME OUT OF CPPFLAGS. fuzznet learned this from its own POSIX
# probe and it is recorded in evidence.md: a dependency flag against
# `-o /dev/null` tries to open `/dev/null.d` and fails on permission, sending
# every probe to "no" on a machine whose library builds perfectly.
ANDROID_NDK_ROOT ?= /usr/lib/android-ndk
ANDROID_API ?= 30

androidcheck:
	@ndk_cc=`ls $(ANDROID_NDK_ROOT)/toolchains/llvm/prebuilt/*/bin/aarch64-linux-android$(ANDROID_API)-clang 2>/dev/null | head -1`; \
	if [ -z "$$ndk_cc" ]; then \
		echo "androidcheck: no NDK clang under $(ANDROID_NDK_ROOT)"; \
		echo "androidcheck: set ANDROID_NDK_ROOT=/path/to/ndk, or"; \
		echo "androidcheck: ANDROID_API=<level> if $(ANDROID_API) is not built."; \
		exit 1; \
	fi; \
	echo "androidcheck: against `basename $$ndk_cc`"; \
	printf 'int main(void){return 0;}\n' > $(BUILD_DIR)/.ndkprobe.c; \
	$$ndk_cc -c $(BUILD_DIR)/.ndkprobe.c -o /dev/null 2>/dev/null || { \
		echo "androidcheck: that clang cannot compile a trivial program, so"; \
		echo "androidcheck: nothing below would have meant anything."; \
		rm -f $(BUILD_DIR)/.ndkprobe.c; exit 1; }; \
	rm -f $(BUILD_DIR)/.ndkprobe.c; \
	n=0; bad=0; \
	for s in $(SRCS); do \
		n=`expr $$n + 1`; \
		$$ndk_cc $(CFLAGS) $(filter-out -MMD -MP -MD,$(CPPFLAGS)) \
		         -Iwire/generated -Inet -c $$s -o /dev/null || bad=`expr $$bad + 1`; \
	done; \
	if [ "$$n" -eq 0 ]; then \
		echo "androidcheck: no sources were compiled, so this checked nothing."; \
		exit 1; \
	fi; \
	if [ "$$bad" -ne 0 ]; then \
		echo "androidcheck: $$bad of $$n library sources do not build for Android."; \
		exit 1; \
	fi; \
	echo "androidcheck: $$n library sources build for aarch64 android-$(ANDROID_API)"

# WHO android/FuzznetHere.java TAKES FOR ONE PERSON'S APPS, sec 2003: the
# file compiled against android.jar, then run by android/test/here_test.java
# against stand-ins. tool/here_check.py says why both, and fails without a
# JDK or an android.jar (ANDROID_JAR=, or ANDROID_SDK_ROOT=).
herecheck:
	@python3 tool/here_check.py

qttycheck:
	@if [ -z "$(GUI_ON)" ] || [ -z "$(CLI_ON)" ]; then \
		echo "qttycheck: SKIPPED -- the widgets are not built."; \
		echo "qttycheck: no widget was rendered on a character grid."; \
		echo "qttycheck: run 'make FZN_GUI=1 FZN_CLI=1 check' to include it."; \
		exit 0; \
	fi; \
	if [ -z "$(QTTY_DIR)" ] || [ ! -f "$(QTTY_DIR)/qtty.pro" ]; then \
		echo "qttycheck: SKIPPED -- no qtty under '$(QTTY_DIR)'."; \
		echo "qttycheck: run 'git submodule update --init $(QTTY_VENDORED)'."; \
		echo "qttycheck: no widget was rendered on a character grid."; \
		exit 0; \
	fi; \
	if ! command -v qmake6 >/dev/null 2>&1; then \
		echo "qttycheck: SKIPPED -- no qmake6, and qtty HEAD needs Qt 6."; \
		echo "qttycheck: no widget was rendered on a character grid."; \
		exit 0; \
	fi; \
	$(MAKE) --no-print-directory qtty

# THE OBJECTS THIS TARGET LINKS, AS A VARIABLE, SO THEY ARE ALSO
# PREREQUISITES. `qtty` had NONE AT ALL: it named twenty-eight objects on its
# link line and asked make for nothing, so on a freshly cleaned tree it failed
# in the linker naming a dozen files. It had never been seen to, because
# `check` runs `test` first and nobody had run this target alone after a
# `clean` -- which is the same shape as everything else in sec 219, a rule
# that is right only because of what ran before it.
#
# `build-and-commit.md`'s warning about `$^` is this one pointed the other
# way: there a header added to the prerequisites reaches the command line,
# here a command line has no prerequisites behind it. One variable is what
# keeps the two lists from being two lists.
#
# ONLY WHEN IT WILL ACTUALLY LINK. The recipe's first lines refuse without
# FZN_GUI and FZN_CLI, and building twenty-eight objects before printing that
# would be a slower way to say the same thing.
# HOW MANY COMPILES AT ONCE when building qtty's library, settable because a
# hardcoded number is a decision taken for every machine. Four is the default
# and is right on an idle desktop; it is also four Qt C++ compiles at once,
# which is enough to be killed for memory on a machine somebody else is also
# using -- measured three times on this one. `make qttycheck QTTY_JOBS=1` is
# the way through that, and a fixed -j4 offered no way at all.
QTTY_JOBS ?= 4

# THE TYPED CLIENT for the views that ask through it (objects_view, sec 1102):
# its objects and what they reach that the list below does not already hold.
QTTY_RPC_OBJS := $(RPC_OBJS) $(BUILD_DIR)/local/escape.o $(CONTACT_CARD_OBJS) \
                 $(BUILD_DIR)/messages/attachment.o $(BUILD_DIR)/messages/reply.o $(BUILD_DIR)/messages/names.o $(BUILD_DIR)/wire/generated/names_record.o \
                 $(BUILD_DIR)/sticker/pack.o $(BUILD_DIR)/search/words.o $(BUILD_DIR)/location/location.o $(BUILD_DIR)/hex/hex.o \
                 $(BUILD_DIR)/location/geo.o
QTTY_RENDER_OBJS := $(QTKIT_OBJS) $(BUILD_DIR)/media/voice.o $(BUILD_DIR)/cli/log_print.o $(BUILD_DIR)/qr/qr.o $(BUILD_DIR)/net/own_address.o \
                    $(filter-out $(BUILD_DIR)/wire/generated/situ.o,$(MEDIA_TAGS_OBJS)) \
                    $(BUILD_DIR)/cli/manifest_print.o \
                    $(BUILD_DIR)/cli/ledger_print.o $(BUILD_DIR)/record/ledger.o \
                    $(BUILD_DIR)/cli/cli.o $(BUILD_DIR)/state/state.o \
                    $(BUILD_DIR)/cli/sync_print.o $(BUILD_DIR)/cli/journal_print.o \
                    $(BUILD_DIR)/cli/sweep_print.o $(BUILD_DIR)/cli/transfer_print.o \
                    $(BUILD_DIR)/cli/capability_print.o $(BUILD_DIR)/cli/state_print.o \
                    $(BUILD_DIR)/cli/revocation_print.o $(BUILD_DIR)/cli/authz_print.o \
                    $(BUILD_DIR)/cli/provision_print.o $(BUILD_DIR)/cli/link_print.o \
                    $(BUILD_DIR)/cli/peer_print.o $(BUILD_DIR)/local/peer.o \
                    $(BUILD_DIR)/cli/sched_print.o \
                    $(BUILD_DIR)/cli/persist_print.o \
                    $(BUILD_DIR)/local/client.o $(BUILD_DIR)/local/socket.o \
                    $(BUILD_DIR)/local/line.o $(BUILD_DIR)/local/peer_linux.o \
                    $(BUILD_DIR)/provision/provision.o $(BUILD_DIR)/wire/generated/provision_record.o $(BUILD_DIR)/wire/generated/root_act_record.o $(BUILD_DIR)/prekey/prekey.o $(BUILD_DIR)/wire/generated/prekey_record.o \
                    $(BUILD_DIR)/local/vocabulary.o \
                    $(LINK_OBJ) $(BUILD_DIR)/sched/sched.o \
                    $(BUILD_DIR)/spool/spool.o $(BUILD_DIR)/spool/plan.o \
                    $(BUILD_DIR)/spool/transfer.o $(BUILD_DIR)/blob/blob.o \
                    $(BUILD_DIR)/trust/trust.o $(BUILD_DIR)/log/log.o \
                    $(BUILD_DIR)/record/journal.o $(BUILD_DIR)/record/record.o $(BUILD_DIR)/wire/generated/record_row.o \
                    $(BUILD_DIR)/chain/authz.o $(BUILD_DIR)/chain/chain.o $(BUILD_DIR)/wire/generated/hop_record.o $(BUILD_DIR)/wire/generated/chain_wire.o \
                    $(BUILD_DIR)/chain/revocation.o $(BUILD_DIR)/wire/generated/revocation_record.o $(BUILD_DIR)/chain/manifest.o $(BUILD_DIR)/wire/generated/manifest_record.o \
                    $(FLOG_OBJS) \
                    $(BUILD_DIR)/catalog/sweep.o $(BUILD_DIR)/catalog/retention.o \
                    $(BUILD_DIR)/catalog/catalog.o $(BUILD_DIR)/wire/generated/attribute_row.o \
                    $(BUILD_DIR)/notes/note.o $(BUILD_DIR)/pim/person.o $(BUILD_DIR)/pim/item.o $(BUILD_DIR)/pim/item_lines.o $(BUILD_DIR)/pim/event.o $(BUILD_DIR)/pim/task.o $(BUILD_DIR)/pim/mail.o $(BUILD_DIR)/wire/generated/item.o $(BUILD_DIR)/wire/generated/note_row.o \
                    $(BUILD_DIR)/constant_time/constant_time.o $(QTTY_RPC_OBJS)
# THE FILE CATALOG'S VIEW reads a store through the library (sec 2114): what
# of it the rest do not link already, where the library is built at all.
QTTY_RENDER_OBJS += $(filter-out $(QTTY_RENDER_OBJS),$(if $(SPOOL_FILE_ON),$(FILE_CATALOG_OBJS)))

# THE VIEWS THE RENDER DRAWS, AS OBJECTS OF THEIR OWN, sec 2119. They were
# one g++ call with the test, every view compiled in turn on one core: 1306 s
# at a load of 70, and with qtty's library before it a `make qttycheck` was
# killed at 40 minutes with the test never started, which read as a hang.
# As objects they compile side by side, on icecream under fmake, and a second
# run compiles none. Their own tree and not $(BUILD_DIR)/gui: the window's
# objects carry flags this render must not -- call_audio.o and camera_feed.o
# are built with Qt Multimedia there, and this test opens no sound device.
QTTY_VIEW_SRCS := gui/trust_view.cpp gui/log_view.cpp \
                  gui/qr_view.cpp gui/authz_view.cpp gui/capability_view.cpp \
                  gui/sweep_view.cpp gui/revocation_view.cpp gui/journal_view.cpp \
                  gui/sync_view.cpp gui/transfer_view.cpp gui/state_view.cpp \
                  gui/config_view.cpp gui/link_view.cpp gui/leg_view.cpp gui/peer_view.cpp \
                  gui/manifest_view.cpp gui/ledger_view.cpp gui/sched_view.cpp \
                  gui/persist_view.cpp gui/notebook_view.cpp gui/retention_view.cpp \
                  gui/governance_view.cpp gui/objects_view.cpp gui/settings_view.cpp gui/contacts_view.cpp gui/check_view.cpp \
                  gui/devices_view.cpp gui/pair_view.cpp gui/hosts_view.cpp gui/power_view.cpp gui/conversation_view.cpp gui/forks_view.cpp gui/logins_view.cpp \
                  gui/library_view.cpp gui/duplicates_page.cpp gui/work_view.cpp gui/music_view.cpp gui/photo_view.cpp gui/reach_view.cpp gui/load_view.cpp gui/alarms_view.cpp gui/connect_view.cpp gui/visitors_view.cpp gui/rules_view.cpp gui/apart_view.cpp gui/clients_view.cpp gui/estate_tree.cpp gui/agenda_view.cpp gui/tasks_view.cpp gui/delegated_view.cpp gui/people_view.cpp gui/mail_view.cpp gui/calendar_view.cpp gui/conversations_view.cpp gui/traffic_view.cpp gui/search_view.cpp gui/kept_view.cpp \
                  gui/sticker_picker_view.cpp gui/sticker_editor_view.cpp gui/text_box_canvas.cpp \
                  gui/call_view.cpp gui/group_view.cpp gui/share_view.cpp \
                  gui/call_bar.cpp gui/ring_here.cpp gui/place_notice.cpp gui/call_audio.cpp gui/voice_message.cpp gui/call_opus.cpp gui/call_video.cpp gui/call_screen.cpp gui/screen_feed.cpp gui/screen_view.cpp gui/new_group_view.cpp gui/group_code_view.cpp gui/group_join_view.cpp \
                  gui/sticker_render.cpp \
                  gui/camera_feed.cpp gui/compass_rose.cpp gui/heading_feed.cpp \
                  gui/location_view.cpp \
                  gui/provision_view.cpp \
                  $(if $(SPOOL_FILE_ON),gui/catalog_view.cpp) \
                  $(if $(LOG_FILE_ON),gui/entries_view.cpp)
QTTY_VIEW_OBJS := $(QTTY_VIEW_SRCS:gui/%.cpp=$(BUILD_DIR)/qtty-build/gui/%.o)
# The defines the one call gave every source, the test's own included.
QTTY_VIEW_DEFS := $(if $(THORVG_ON),-DFZN_THORVG_ON -I$(THORVG_DIR)/inc) \
                  $(if $(SPOOL_FILE_ON),-DFZN_SPOOL_FILE_ON) $(if $(LOG_FILE_ON),-DFZN_LOG_FILE_ON)
ifdef GUI_ON
$(QTTY_VIEW_OBJS): $(BUILD_DIR)/qtty-build/gui/%.o: gui/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS_BUILD) $(CXXFLAGS_WARN) $(QT_CFLAGS) $(QTTY_VIEW_DEFS) -MMD -MP -c $< -o $@
endif

qtty: $(if $(and $(GUI_ON),$(CLI_ON)),$(QTTY_VIEW_OBJS) $(QTTY_RENDER_OBJS) $(if $(THORVG_ON),$(THORVG_OBJS)) $(if $(LOG_FILE_ON),$(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o $(BUILD_DIR)/log/ring.o $(BUILD_DIR)/log/view.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o $(BUILD_DIR)/log/capture.o))
	@if [ -z "$(QTTY_DIR)" ]; then \
		echo "qtty: QTTY_DIR is empty, so the widgets were NOT rendered."; \
		exit 1; \
	fi
	@test -f "$(QTTY_DIR)/qtty.pro" || { \
		if [ "$(QTTY_DIR)" = "$(QTTY_VENDORED)" ]; then \
			echo "qtty: the vendored $(QTTY_VENDORED)/ is empty."; \
			echo "qtty: run 'git submodule update --init $(QTTY_VENDORED)'."; \
		else \
			echo "qtty: no qtty.pro under $(QTTY_DIR)"; \
		fi; exit 1; }
	@command -v qmake6 >/dev/null 2>&1 || { \
		echo "qtty: no qmake6, and qtty HEAD does not build under Qt 5"; exit 1; }
	@test -n "$(GUI_ON)" || { \
		echo "qtty: the widgets are not built -- this needs FZN_GUI"; exit 1; }
	@# THE LOG VIEW RENDERS THROUGH cli/log_print SINCE sec 168, so this
	@# needs FZN_CLI as well -- and it links the OBJECT rather than
	@# compiling the .c here, because $(CXX) would mangle its symbols and
	@# they would not match the C-built log/log.o. Measured by the linker.
	@test -n "$(CLI_ON)" || { \
		echo "qtty: the log view needs FZN_CLI -- add CLI_ON=1"; exit 1; }
	@# ONE SHELL WITH A TRAP, BECAUSE A FAILURE HERE LEAVES A SOURCE TREE IN
	@# THE REPOSITORY. Measured the hard way: BUILD_DIR defaults to `.`, so
	@# the scratch is `./.qtty` -- and the first failing run of this target
	@# left 9.6 MB of qtty's sources in fuzznet's root, where `make style`
	@# duly walked them and reported 1070 convention violations in 321
	@# files. A recipe that cleans up only on the success path does not
	@# clean up, since failure is when there is something to clean up.
	@#
	@# `.qtty/` is in .gitignore as well, which is the backstop rather than
	@# the fix: it stops a leftover being committed and does nothing about
	@# the gate that reads the working tree.
	@# ONE SCRATCH PER RUN, NAMED BY PID. sec 208.
	@#
	@# It was `$(BUILD_DIR)/.qtty`, fixed -- and every run does `rm -rf` on
	@# it at the start AND again from its exit trap. So two concurrent runs
	@# destroy each other deterministically rather than racily: the second
	@# one's `rm -rf` deletes the first's unpacked tree mid-build, and the
	@# first's trap deletes the second's. The failure surfaces as
	@# "their library would not build", which blames qtty for a collision
	@# in this file.
	@#
	@# It became reachable when sec 205 put this sweep into `make check`:
	@# these trees have more than one session, and two of them running
	@# `make check` is the ordinary case rather than an exotic one.
	@#
	@# The `.qtty-` PREFIX is kept because sec 205's style-gate prune
	@# depends on it -- a scratch left behind by a killed run is still
	@# pruned, and a random name would have defeated that.
	@set -e; \
	scratch=$(BUILD_DIR)/.qtty-$$$$; \
	case "$$scratch" in "" | "/" | "/*" | "$(BUILD_DIR)/.qtty-") \
		echo "qtty: refusing to work in '$$scratch'"; exit 1;; esac; \
	trap 'rm -rf "$$scratch"' EXIT INT TERM; \
	rm -rf "$$scratch"; mkdir -p "$$scratch"; \
	if git -C "$(QTTY_DIR)" rev-parse --git-dir >/dev/null 2>&1; then \
		git -C "$(QTTY_DIR)" archive HEAD | tar -x -C "$$scratch"; \
		echo "qtty: against qtty `git -C $(QTTY_DIR) rev-parse --short HEAD`"; \
	else \
		echo "qtty: $(QTTY_DIR) is not a git checkout, so nothing can be pinned"; \
		exit 1; \
	fi; \
	( cd "$$scratch" && qmake6 qtty.pro >/dev/null 2>&1 && \
	  $(MAKE_UNMARKED) -j$(QTTY_JOBS) >qtty-build.log 2>&1 ) || { \
		echo "qtty: their library would not build; the log goes with the scratch"; \
		exit 1; }; \
	test -f "$$scratch/lib/libqtty.a" || { \
		echo "qtty: the build reported success and produced no libqtty.a"; exit 1; }; \
	qflags=; qobjs=; \
	if [ -n "$(QUIRC_DIR)" ]; then \
		test -f "$(QUIRC_DIR)/lib/quirc.h" || { \
			echo "qtty: no quirc.h under $(QUIRC_DIR)/lib"; exit 1; }; \
		mkdir -p "$$scratch/quirc"; \
		for f in quirc decode identify version_db; do \
			$(CC) $(GEN_CFLAGS) -w -I"$(QUIRC_DIR)/lib" -c \
			      "$(QUIRC_DIR)/lib/$$f.c" -o "$$scratch/quirc/$$f.o"; \
		done; \
		qflags="-DFZN_HAVE_QUIRC -I$(QUIRC_DIR)/lib"; \
		qobjs="$$scratch/quirc/quirc.o $$scratch/quirc/decode.o \
		       $$scratch/quirc/identify.o $$scratch/quirc/version_db.o -lm"; \
		echo "qtty: with quirc, so the render is DECODED as well as shaped"; \
	else \
		echo "qtty: QUIRC_DIR unset -- the render is checked for SHAPE only."; \
		echo "qtty: add QUIRC_DIR=../fuzzypickles/quirc to decode it too."; \
	fi; \
	$(CXX) $(CXXFLAGS_BUILD) $(CXXFLAGS_WARN) $(QT_CFLAGS) $(QTTY_VIEW_DEFS) $$qflags -I"$$scratch/include" \
	       gui/test/qtty_render_test.cpp $(QTTY_VIEW_OBJS) $(if $(THORVG_ON),$(THORVG_OBJS)) \
	       $(if $(LOG_FILE_ON),$(BUILD_DIR)/log/gather.o $(BUILD_DIR)/wire/generated/gather_wire.o \
	         $(BUILD_DIR)/log/ring.o $(BUILD_DIR)/log/view.o $(BUILD_DIR)/log/entry.o $(BUILD_DIR)/wire/generated/entry_record.o \
	         $(BUILD_DIR)/log/capture.o) \
	       $(QTTY_RENDER_OBJS) \
	       "$$scratch/lib/libqtty.a" $$qobjs $(QT_LIBS) $(LDFLAGS_GC) -lm \
	       $(if $(and $(LOG_FILE_ON),$(LOG_PACK_ON)),$(ZSTD_LIBS)) -o "$$scratch/render_test"; \
	"$$scratch/render_test"

schema:
	@# THE INSTALLED SITUC, unless SITU_DIR names a source tree: its program and
	@# runtime put where the checks below look, so each check is the same
	@# either way.
	@if [ -z "$(SITU_DIR)" ]; then \
		situc=`command -v $(SITUC)` || { \
			echo "schema: no situc on the PATH, so the committed contract was NOT checked."; \
			echo "schema: install the situc package, or name a source tree:"; \
			echo "schema: make schema SITU_DIR=../situ"; exit 1; }; \
		have=`$$situc --version 2>/dev/null | sed -n '1s/^situc //p'`; \
		if [ -z "$$have" ] || [ "`printf '%s\n%s\n' '$(SITU_MIN)' "$$have" | sort -V | head -1`" != "$(SITU_MIN)" ]; then \
			echo "schema: $$situc is situc '$$have', older than $(SITU_MIN), whose code is committed here:"; \
			echo "schema: install a newer situc package, or name a source tree with SITU_DIR"; exit 1; \
		fi; \
		runtime=`dirname $$situc`/../share/situc/runtime/c; \
		test -f "$$runtime/situ.h" && test -f "$$runtime/situ.c" || { \
			echo "schema: no situ runtime at $$runtime: install the situc package whole"; exit 1; }; \
		rm -rf $(BUILD_DIR)/.situ-head && mkdir -p $(BUILD_DIR)/.situ-head/bin $(BUILD_DIR)/.situ-head/runtime/c; \
		ln -s "$$situc" $(BUILD_DIR)/.situ-head/bin/situc; \
		cp "$$runtime/situ.h" "$$runtime/situ.c" $(BUILD_DIR)/.situ-head/runtime/c/; \
		echo "schema: against the installed situc $$have ($$situc)"; \
	fi
	@test -z "$(SITU_DIR)" || test -x "$(SITU_DIR)/bin/situc" || { echo "schema: no situc at $(SITU_DIR)/bin"; exit 1; }
	@# CHECKED AGAINST A COMMIT, NOT AGAINST A WORKING TREE.
	@#
	@# Everything below compares this repository's committed artifacts with
	@# what situ produces. Comparing against $(SITU_DIR) as it sits on disk
	@# makes that answer depend on whether anybody is mid-edit over there --
	@# and a session usually is.
	@#
	@# Both failure directions happened here within a minute. The target
	@# refused, naming our vendored runtime as drifted; our copy turned out
	@# identical to situ's HEAD, and the difference was an uncommitted
	@# change in their working tree. Re-vendoring "to fix the drift" then
	@# took that work in progress and stamped it with a commit hash that
	@# does not contain it -- a provenance banner that was a lie, and a
	@# check that would afterwards have passed. The dangerous direction is
	@# the pass, not the failure.
	@#
	@# So HEAD is extracted read-only with `git archive`, which touches
	@# nothing in their tree -- no worktree, no stash, no checkout, all of
	@# which would disturb a session working there. The commit is printed,
	@# because "matches situ" is not a claim and "matches situ at cd0cb01"
	@# is.
	@if [ -z "$(SITU_DIR)" ]; then \
		:; \
	elif git -C "$(SITU_DIR)" rev-parse --git-dir >/dev/null 2>&1; then \
		rm -rf $(BUILD_DIR)/.situ-head && mkdir -p $(BUILD_DIR)/.situ-head; \
		git -C "$(SITU_DIR)" archive HEAD | tar -x -C $(BUILD_DIR)/.situ-head; \
		echo "schema: against situ `git -C $(SITU_DIR) rev-parse --short HEAD`"; \
	else \
		echo "schema: $(SITU_DIR) is not a git checkout, so nothing can be pinned"; \
		rm -rf $(BUILD_DIR)/.situ-head; exit 1; \
	fi
	@# A REFUSAL REMOVES THE EXTRACTION TOO: left in the tree, its C sources
	@# are ones no list names, and `make style` goes red on them (sec 471).
	@$(BUILD_DIR)/.situ-head/bin/situc wire --check wire/frame.situ \
		|| { rm -rf $(BUILD_DIR)/.situ-head; exit 1; }
	@$(BUILD_DIR)/.situ-head/bin/situc map wire/frame.situ > $(BUILD_DIR)/.frame.map.new \
		|| { rm -rf $(BUILD_DIR)/.situ-head; exit 1; }
	@if ! cmp -s $(BUILD_DIR)/.frame.map.new wire/frame.situ.map; then \
		echo "schema: wire/frame.situ.map is stale -- the schema moved without it"; \
		rm -f $(BUILD_DIR)/.frame.map.new; rm -rf $(BUILD_DIR)/.situ-head; exit 1; \
	fi
	@rm -f $(BUILD_DIR)/.frame.map.new
	@# The spec schemas: layouts converted to situ as a CHECKED CONTRACT (sec
	@# 304-305). Each has a committed .wire and .map, pinned here; the
	@# hand-written codec still produces the bytes, and generating the
	@# accessors (and the owned form) to replace each is the next increment.
	@for s in $(SITU_SPECS); do \
		$(BUILD_DIR)/.situ-head/bin/situc wire --check $$s \
			|| { rm -rf $(BUILD_DIR)/.situ-head; exit 1; }; \
		$(BUILD_DIR)/.situ-head/bin/situc map $$s > $(BUILD_DIR)/.spec.map.new \
			|| { rm -f $(BUILD_DIR)/.spec.map.new; rm -rf $(BUILD_DIR)/.situ-head; exit 1; }; \
		if ! cmp -s $(BUILD_DIR)/.spec.map.new $$s.map; then \
			echo "schema: $$s.map is stale -- the schema moved without it"; \
			rm -f $(BUILD_DIR)/.spec.map.new; rm -rf $(BUILD_DIR)/.situ-head; exit 1; \
		fi; \
		rm -f $(BUILD_DIR)/.spec.map.new; \
	done
	@# The generated C and the vendored runtime, same argument as the
	@# contract: committed so consumers need no situc, checked so they
	@# cannot quietly diverge from the schema that produced them.
	@rm -rf $(BUILD_DIR)/.gen.new && mkdir -p $(BUILD_DIR)/.gen.new
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --layer relate \
	         --out $(BUILD_DIR)/.gen.new wire/frame.situ >/dev/null 2>&1
	@# THE RESEND SCHEDULE'S DRIVER, sec 1227: `reply_to`'s, which
	@# node/asks.c steps -- generated on its own, its layer reaching past the
	@# relate layer's files, which it writes again identically.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --layer drive \
	         --out $(BUILD_DIR)/.gen.new wire/frame.situ >/dev/null 2>&1
	@# AND THE TAMPER HARNESS, on exactly the same argument. It is
	@# `wire/test/tamper_test.c`'s statement of which bytes the tag reaches,
	@# and a harness that could drift from the schema is worth less than the
	@# hand-written cases it supplements: it would keep flipping the bytes
	@# the layout used to have and keep reporting SITU_OK.
	@#
	@# `--out` IS NOT DECORATION HERE. `situc gen-tamper` writes
	@# `frame_tamper.h` into the CURRENT DIRECTORY by default rather than to
	@# stdout, so a run of it from a repository root drops a header in the
	@# root -- which is how this was first met. Naming the scratch directory
	@# keeps every byte situc writes inside $(BUILD_DIR), which is already
	@# gitignored and already removed below, so a situc that fails halfway
	@# leaves a partial file there for the comparison to refuse and never a
	@# half-written header in wire/.
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tamper wire/frame.situ \
	         --out $(BUILD_DIR)/.gen.new >/dev/null 2>&1 || { \
		echo "schema: situc gen-tamper failed"; \
		rm -rf $(BUILD_DIR)/.gen.new $(BUILD_DIR)/.situ-head; exit 1; }
	@# AND THE CALL FAMILY'S READER AND WRITER, sec 1068 and 1083, AND ITS VECTORS' TEST.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_call --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/call.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_call \
	         --out $(BUILD_DIR)/.gen.new node/call.situ node/call.vectors >/dev/null 2>&1
	@# AND A STATUS'S READER AND BUILDER, and its vectors' test, sec 1076.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_status --layer edit \
	         --out $(BUILD_DIR)/.gen.new wire/status.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_status \
	         --out $(BUILD_DIR)/.gen.new wire/status.situ wire/status.vectors >/dev/null 2>&1
	@# AND AN ADDRESS, sec 1077 and 1081.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_address --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/address.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_address \
	         --out $(BUILD_DIR)/.gen.new node/address.situ node/address.vectors >/dev/null 2>&1
	@# AND EVERY CONVERSATION'S NEWEST LINE AND COUNT ON THE LOCAL LEG, sec 1155.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_messages_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/messages_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_messages_local \
	         --out $(BUILD_DIR)/.gen.new node/messages_local.situ node/messages_local.vectors >/dev/null 2>&1
	@# AND THIS USER'S CONTACTS ON THE LOCAL LEG, sec 1162.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_contacts_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/contacts_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_contacts_local \
	         --out $(BUILD_DIR)/.gen.new node/contacts_local.situ node/contacts_local.vectors >/dev/null 2>&1
	@# AND THIS USER'S GROUPS ON THE LOCAL LEG, sec 1170.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_groups_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/groups_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_groups_local \
	         --out $(BUILD_DIR)/.gen.new node/groups_local.situ node/groups_local.vectors >/dev/null 2>&1
	@# AND THE POSITIONS HELD, ON THE LOCAL LEG, sec 1171.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_streams_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/streams_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_streams_local \
	         --out $(BUILD_DIR)/.gen.new node/streams_local.situ node/streams_local.vectors >/dev/null 2>&1
	@# AND THE STICKER PACKS, ON THE LOCAL LEG, sec 1172.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_stickers_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/stickers_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_stickers_local \
	         --out $(BUILD_DIR)/.gen.new node/stickers_local.situ node/stickers_local.vectors >/dev/null 2>&1
	@# AND THE FORKS, ON THE LOCAL LEG, sec 1187.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_settings_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/settings_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_settings_local \
	         --out $(BUILD_DIR)/.gen.new node/settings_local.situ node/settings_local.vectors >/dev/null 2>&1
	@# AND THE CLOCKS THAT DISAGREE, ON THE LOCAL LEG, sec 1184.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_time_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/time_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_time_local \
	         --out $(BUILD_DIR)/.gen.new node/time_local.situ node/time_local.vectors >/dev/null 2>&1
	@# AND TASKS, ON THE LOCAL LEG, sec 2212.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_tasks_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/tasks_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_tasks_local \
	         --out $(BUILD_DIR)/.gen.new node/tasks_local.situ node/tasks_local.vectors >/dev/null 2>&1
	@# AND A KEPT REPLY'S PIECES WANTED AGAIN, between hosts, sec 1214.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_want --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/want.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_want \
	         --out $(BUILD_DIR)/.gen.new node/want.situ node/want.vectors >/dev/null 2>&1
	@# AND A LOGIN'S QUESTION AND VERDICT, between hosts, sec 1753.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_login_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/login_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_login_wire \
	         --out $(BUILD_DIR)/.gen.new node/login_wire.situ node/login_wire.vectors >/dev/null 2>&1
	@# AND WHAT A VISITOR AND ITS HOST SAY, sec 1835.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_visit_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/visit_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_visit_wire \
	         --out $(BUILD_DIR)/.gen.new node/visit_wire.situ node/visit_wire.vectors >/dev/null 2>&1
	@# AND WHICH FRAMES A HOST SPEAKS, sec 1759.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_load_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/load_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_load_wire \
	         --out $(BUILD_DIR)/.gen.new node/load_wire.situ node/load_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_metered_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/metered_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_metered_wire \
	         --out $(BUILD_DIR)/.gen.new node/metered_wire.situ node/metered_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_age_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/age_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_age_wire \
	         --out $(BUILD_DIR)/.gen.new node/age_wire.situ node/age_wire.vectors >/dev/null 2>&1
	@# AND WHAT WAS TYPED AND NOT SENT, sec 1760.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_draft_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/draft_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_draft_row \
	         --out $(BUILD_DIR)/.gen.new node/draft_row.situ node/draft_row.vectors >/dev/null 2>&1
	@# AND WHERE SOMEBODY LOGGED IN, sec 1845.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_visited_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/visited_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_visited_row \
	         --out $(BUILD_DIR)/.gen.new node/visited_row.situ node/visited_row.vectors >/dev/null 2>&1
	@# AND WHAT IS HELD AGAINST ONE THAT MADE THIS DEVICE RING, sec 2194.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_ring_refusal_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/ring_refusal_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_ring_refusal_row \
	         --out $(BUILD_DIR)/.gen.new node/ring_refusal_row.situ node/ring_refusal_row.vectors >/dev/null 2>&1
	@# AND WHAT LOGIN1 SAYS HOLDS THE MACHINE, sec 1830.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_login1_reply --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/login1_reply.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_login1_reply \
	         --out $(BUILD_DIR)/.gen.new node/login1_reply.situ node/login1_reply.vectors >/dev/null 2>&1
	@# AND A KEY MARKED LOST BY HAND, sec 1831.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_lost_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/lost_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_lost_row \
	         --out $(BUILD_DIR)/.gen.new node/lost_row.situ node/lost_row.vectors >/dev/null 2>&1
	@# AND THE LOAD A RULE MADE, KEPT, sec 2068.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_rule_load_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/rule_load_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_rule_load_row \
	         --out $(BUILD_DIR)/.gen.new node/rule_load_row.situ node/rule_load_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_opening_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/opening_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_opening_wire \
	         --out $(BUILD_DIR)/.gen.new node/opening_wire.situ node/opening_wire.vectors >/dev/null 2>&1
	@# AND A HOST'S STATE IN ONE FILE, sec 1761.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_backup_file --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/backup_file.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_backup_file \
	         --out $(BUILD_DIR)/.gen.new node/backup_file.situ node/backup_file.vectors >/dev/null 2>&1
	@# AND A VERSION OF A FILE CATALOG, sec 2049.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_file_catalog_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new file_catalog/file_catalog_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_file_catalog_row \
	         --out $(BUILD_DIR)/.gen.new file_catalog/file_catalog_row.situ file_catalog/file_catalog_row.vectors >/dev/null 2>&1
	@# AND A FILE CATALOG PULLED FROM ANOTHER HOST, sec 2056.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_catalog_sync --layer edit \
	         --out $(BUILD_DIR)/.gen.new file_catalog/catalog_sync.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_catalog_sync \
	         --out $(BUILD_DIR)/.gen.new file_catalog/catalog_sync.situ file_catalog/catalog_sync.vectors >/dev/null 2>&1
	@# AND A FILE CATALOG'S CHANGE JOURNAL, sec 2072.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_catalog_journal --layer edit \
	         --out $(BUILD_DIR)/.gen.new file_catalog/catalog_journal.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_catalog_journal \
	         --out $(BUILD_DIR)/.gen.new file_catalog/catalog_journal.situ file_catalog/catalog_journal.vectors >/dev/null 2>&1
	@# AND ONE SEARCH ASKED OF ANOTHER HOST, sec 1287 step 2.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_search_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new search/search_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_search_wire \
	         --out $(BUILD_DIR)/.gen.new search/search_wire.situ search/search_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_search_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/search_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_search_local \
	         --out $(BUILD_DIR)/.gen.new node/search_local.situ node/search_local.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_heard_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/heard_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_last_way_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/last_way_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_person_picture_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/person_picture_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_person_name_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/person_name_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_group_code_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/group_code_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_persist_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new persist/persist_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_persist_wire \
	         --out $(BUILD_DIR)/.gen.new persist/persist_wire.situ persist/persist_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_members_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/members_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_members_wire \
	         --out $(BUILD_DIR)/.gen.new node/members_wire.situ node/members_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_sync_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new notes/sync_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_sync_wire \
	         --out $(BUILD_DIR)/.gen.new notes/sync_wire.situ notes/sync_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_reconcile_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/reconcile_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_reconcile_wire \
	         --out $(BUILD_DIR)/.gen.new node/reconcile_wire.situ node/reconcile_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_contact_devices_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/contact_devices_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_contact_devices_wire \
	         --out $(BUILD_DIR)/.gen.new node/contact_devices_wire.situ \
	         node/contact_devices_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_message_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new spool/message_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_message_wire \
	         --out $(BUILD_DIR)/.gen.new spool/message_wire.situ spool/message_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_exchange_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new record/exchange_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_exchange_wire \
	         --out $(BUILD_DIR)/.gen.new record/exchange_wire.situ record/exchange_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_provision_record --layer edit \
	         --linked ../chain/hop_record.situ=fzn_hop_record \
	         --linked ../prekey/prekey_record.situ=fzn_prekey_record \
	         --linked ../chain/root_act_record.situ=fzn_root_act_record \
	         --out $(BUILD_DIR)/.gen.new provision/provision_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_provision_record \
	         --out $(BUILD_DIR)/.gen.new provision/provision_record.situ \
	         provision/provision_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_buckets_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/buckets_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_buckets_row \
	         --out $(BUILD_DIR)/.gen.new node/buckets_row.situ node/buckets_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_line_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new messages/line_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_line_record \
	         --out $(BUILD_DIR)/.gen.new messages/line_record.situ messages/line_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_keys_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new messages/keys_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_keys_wire \
	         --out $(BUILD_DIR)/.gen.new messages/keys_wire.situ messages/keys_wire.vectors >/dev/null 2>&1
	@# AND A SCREEN SHOWN IN A CALL, sec 2182.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_screen_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new media/screen_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_screen_wire \
	         --out $(BUILD_DIR)/.gen.new media/screen_wire.situ media/screen_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_names_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new messages/names_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_names_record \
	         --out $(BUILD_DIR)/.gen.new messages/names_record.situ messages/names_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_deliver_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new messages/deliver_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_deliver_wire \
	         --out $(BUILD_DIR)/.gen.new messages/deliver_wire.situ messages/deliver_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_note_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new notes/note_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_note_row \
	         --out $(BUILD_DIR)/.gen.new notes/note_row.situ notes/note_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_gather_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new log/gather_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_gather_wire \
	         --out $(BUILD_DIR)/.gen.new log/gather_wire.situ log/gather_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_piece_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new chunk/piece_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_piece_wire \
	         --out $(BUILD_DIR)/.gen.new chunk/piece_wire.situ chunk/piece_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_attribute_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new catalog/attribute_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_attribute_row \
	         --out $(BUILD_DIR)/.gen.new catalog/attribute_row.situ catalog/attribute_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_root_act_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/root_act_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_root_act_record \
	         --out $(BUILD_DIR)/.gen.new chain/root_act_record.situ \
	         chain/root_act_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_roster_record --layer edit \
	         --linked ../chain/hop_record.situ=fzn_hop_record \
	         --out $(BUILD_DIR)/.gen.new roster/roster_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_roster_record \
	         --out $(BUILD_DIR)/.gen.new roster/roster_record.situ roster/roster_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_chain_wire --layer edit \
	         --linked hop_record.situ=fzn_hop_record \
	         --out $(BUILD_DIR)/.gen.new chain/chain_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_chain_wire \
	         --out $(BUILD_DIR)/.gen.new chain/chain_wire.situ chain/chain_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_manifest_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/manifest_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_manifest_record \
	         --out $(BUILD_DIR)/.gen.new chain/manifest_record.situ \
	         chain/manifest_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_revocation_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/revocation_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_revocation_record \
	         --out $(BUILD_DIR)/.gen.new chain/revocation_record.situ \
	         chain/revocation_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_tree_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new tree/tree_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_tree_row \
	         --out $(BUILD_DIR)/.gen.new tree/tree_row.situ tree/tree_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_cause_wire --layer edit \
	         --linked entry_record.situ=fzn_entry_record \
	         --out $(BUILD_DIR)/.gen.new log/cause_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_cause_wire \
	         --out $(BUILD_DIR)/.gen.new log/cause_wire.situ log/cause_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_entry_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new log/entry_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_entry_record \
	         --out $(BUILD_DIR)/.gen.new log/entry_record.situ log/entry_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_succession_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/succession_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_succession_record \
	         --out $(BUILD_DIR)/.gen.new chain/succession_record.situ \
	         chain/succession_record.vectors >/dev/null 2>&1
	@# AND WHO A PERSON OR AN ESTATE IS, sec 1863.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_trusted_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/trusted_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_trusted_row \
	         --out $(BUILD_DIR)/.gen.new node/trusted_row.situ node/trusted_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_contact_pair --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/contact_pair.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_contact_pair \
	         --out $(BUILD_DIR)/.gen.new node/contact_pair.situ node/contact_pair.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_power_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/power_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_power_row \
	         --out $(BUILD_DIR)/.gen.new node/power_row.situ node/power_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_trusted_set_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/trusted_set_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_trusted_set_record \
	         --out $(BUILD_DIR)/.gen.new chain/trusted_set_record.situ \
	         chain/trusted_set_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_hop_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new chain/hop_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_hop_record \
	         --out $(BUILD_DIR)/.gen.new chain/hop_record.situ chain/hop_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_record_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new record/record_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_record_row \
	         --out $(BUILD_DIR)/.gen.new record/record_row.situ record/record_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_setting_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new state/setting_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_setting_record \
	         --out $(BUILD_DIR)/.gen.new state/setting_record.situ state/setting_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_prekey_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new prekey/prekey_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_prekey_record \
	         --out $(BUILD_DIR)/.gen.new prekey/prekey_record.situ prekey/prekey_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_contact_request_record --layer edit \
	         --linked contact_card_record.situ=fzn_contact_card_record \
	         --out $(BUILD_DIR)/.gen.new node/contact_request_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_contact_request_record \
	         --out $(BUILD_DIR)/.gen.new node/contact_request_record.situ \
	         node/contact_request_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_opjournal_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/opjournal_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_opjournal_row \
	         --out $(BUILD_DIR)/.gen.new node/opjournal_row.situ node/opjournal_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_fix_row --layer edit \
	         --out $(BUILD_DIR)/.gen.new location/fix_row.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_fix_row \
	         --out $(BUILD_DIR)/.gen.new location/fix_row.situ location/fix_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_routing_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/routing_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_routing_record \
	         --out $(BUILD_DIR)/.gen.new node/routing_record.situ node/routing_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_contact_card_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/contact_card_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_contact_card_record \
	         --out $(BUILD_DIR)/.gen.new node/contact_card_record.situ node/contact_card_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_verify_memo_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/verify_memo_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_verify_memo_record \
	         --out $(BUILD_DIR)/.gen.new node/verify_memo_record.situ node/verify_memo_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_journal_place_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/journal_place_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_journal_place_record \
	         --out $(BUILD_DIR)/.gen.new node/journal_place_record.situ node/journal_place_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_journal_lost_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/journal_lost_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_journal_lost_record \
	         --out $(BUILD_DIR)/.gen.new node/journal_lost_record.situ node/journal_lost_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_message_keys_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/message_keys_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_message_keys_record \
	         --out $(BUILD_DIR)/.gen.new node/message_keys_record.situ node/message_keys_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_file_names_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new persist/file_names_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_start_rows_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new persist/start_rows_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_file_names_record \
	         --out $(BUILD_DIR)/.gen.new persist/file_names_record.situ persist/file_names_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_start_rows_record \
	         --out $(BUILD_DIR)/.gen.new persist/start_rows_record.situ persist/start_rows_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_settings_registry \
	         --out $(BUILD_DIR)/.gen.new node/settings_registry.situ >/dev/null 2>&1
	@# AND THE LOCAL PERMIT'S GRAMMAR, sec 1415.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_permit \
	         --out $(BUILD_DIR)/.gen.new node/permit.situ >/dev/null 2>&1
	@# AND WHAT A FILE SAYS OF ITSELF, sec 1447.
	@for m in exif id3 flac ogg mp4 mpeg json; do \
		$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_$$m \
		         --out $(BUILD_DIR)/.gen.new media/$$m.situ >/dev/null 2>&1 || exit 1; \
	done
	@# AND A TIME ZONE'S FILE, sec 1620.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_tzif \
	         --out $(BUILD_DIR)/.gen.new pim/tzif.situ >/dev/null 2>&1
	@# AND A PIM ITEM's FIELDS, every item's, sec 1625, with its builders.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_item --layer edit \
	         --out $(BUILD_DIR)/.gen.new pim/item.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_group_line_wire --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/group_line_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_group_line_wire \
	         --out $(BUILD_DIR)/.gen.new node/group_line_wire.situ node/group_line_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_group_act_record --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/group_act_record.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_group_act_record \
	         --out $(BUILD_DIR)/.gen.new node/group_act_record.situ node/group_act_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_session_frame_wire --layer converse \
	         --out $(BUILD_DIR)/.gen.new wire/session_frame_wire.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_session_frame_wire \
	         --out $(BUILD_DIR)/.gen.new wire/session_frame_wire.situ wire/session_frame_wire.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_heard_row \
	         --out $(BUILD_DIR)/.gen.new node/heard_row.situ node/heard_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_last_way_row \
	         --out $(BUILD_DIR)/.gen.new node/last_way_row.situ node/last_way_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_person_picture_row \
	         --out $(BUILD_DIR)/.gen.new node/person_picture_row.situ node/person_picture_row.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_person_name_record \
	         --out $(BUILD_DIR)/.gen.new node/person_name_record.situ node/person_name_record.vectors >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_group_code_record \
	         --out $(BUILD_DIR)/.gen.new node/group_code_record.situ node/group_code_record.vectors >/dev/null 2>&1
	@# AND THE LINKS, ON THE LOCAL LEG, sec 1183.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_reach_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/reach_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_reach_local \
	         --out $(BUILD_DIR)/.gen.new node/reach_local.situ node/reach_local.vectors >/dev/null 2>&1
	@# AND WHAT THIS NODE HAS MOVED, ON THE LOCAL LEG, sec 1177.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_meter_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/meter_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_meter_local \
	         --out $(BUILD_DIR)/.gen.new node/meter_local.situ node/meter_local.vectors >/dev/null 2>&1
	@# AND THIS USER'S MACHINES, ON THE LOCAL LEG, sec 2001.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_machines_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/machines_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_machines_local \
	         --out $(BUILD_DIR)/.gen.new node/machines_local.situ node/machines_local.vectors >/dev/null 2>&1
	@# AND WHO MAY LOG IN, AND THE VISITS MADE, ON THE LOCAL LEG, sec 1737 and 1835.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_logins_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/logins_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_logins_local \
	         --out $(BUILD_DIR)/.gen.new node/logins_local.situ node/logins_local.vectors >/dev/null 2>&1
	@# AND THIS HOST'S IDENTITY AND A JOIN'S APPROVAL, ON THE LOCAL LEG, sec 2002.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_identity_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/identity_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_identity_local \
	         --out $(BUILD_DIR)/.gen.new node/identity_local.situ node/identity_local.vectors >/dev/null 2>&1
	@# AND THIS ESTATE'S OTHER HOSTS, ON THE LOCAL LEG, sec 1176.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_members_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/members_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_members_local \
	         --out $(BUILD_DIR)/.gen.new node/members_local.situ node/members_local.vectors >/dev/null 2>&1
	@# AND THE LIBRARY, ON THE LOCAL LEG, sec 1174.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_files_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/files_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_files_local \
	         --out $(BUILD_DIR)/.gen.new node/files_local.situ node/files_local.vectors >/dev/null 2>&1
	@# AND THE NOTES UNDER A PARENT, ON THE LOCAL LEG, sec 1191.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_notes_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/notes_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_notes_local \
	         --out $(BUILD_DIR)/.gen.new node/notes_local.situ node/notes_local.vectors >/dev/null 2>&1
	@# AND NAMED OBJECTS ON THE LOCAL LEG, sec 1152.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_objects --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/objects.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_objects \
	         --out $(BUILD_DIR)/.gen.new node/objects.situ node/objects.vectors >/dev/null 2>&1
	@# AND A PROCEDURE CALLED IN BINARY ON THE LOCAL LEG, sec 1411.
	@$(BUILD_DIR)/.situ-head/bin/situc build --target c --prefix fzn_rrpc_local --layer edit \
	         --out $(BUILD_DIR)/.gen.new node/rrpc_local.situ >/dev/null 2>&1
	@$(BUILD_DIR)/.situ-head/bin/situc gen-tests --target c --prefix fzn_rrpc_local \
	         --out $(BUILD_DIR)/.gen.new node/rrpc_local.situ node/rrpc_local.vectors >/dev/null 2>&1
	@for f in frame.c frame.h frame_relate.c frame_relate.h frame_tamper.h frame_converse.h frame_drive.h frame_reassemble.h call.c call.h \
	          call_vectors.c call_edit.h call_build.h status.c status.h status_edit.h status_build.h \
	          status_vectors.c \
	          address.c address.h address_edit.h address_build.h \
	          address_vectors.c \
	          objects.c objects.h objects_edit.h objects_build.h objects_vectors.c \
	          rrpc_local.c rrpc_local.h rrpc_local_edit.h rrpc_local_build.h rrpc_local_vectors.c \
	          permit.c permit.h exif.c exif.h id3.c id3.h flac.c flac.h ogg.c ogg.h mp4.c mp4.h mpeg.c mpeg.h json.c json.h tzif.c tzif.h item.c item.h item_build.h item_edit.h \
	          messages_local.c messages_local.h messages_local_edit.h messages_local_build.h \
	          messages_local_vectors.c contacts_local.c contacts_local.h contacts_local_edit.h \
	          contacts_local_build.h contacts_local_vectors.c groups_local.c groups_local.h \
	          groups_local_edit.h groups_local_build.h groups_local_vectors.c streams_local.c \
	          streams_local.h streams_local_edit.h streams_local_build.h streams_local_vectors.c \
	          stickers_local.c stickers_local.h stickers_local_edit.h stickers_local_build.h \
	          stickers_local_vectors.c files_local.c files_local.h files_local_edit.h \
	          files_local_build.h files_local_vectors.c members_local.c members_local.h \
	          machines_local.c machines_local.h machines_local_edit.h machines_local_build.h machines_local_vectors.c \
	          logins_local.c logins_local.h logins_local_edit.h logins_local_build.h logins_local_vectors.c \
	          identity_local.c identity_local.h identity_local_edit.h identity_local_build.h identity_local_vectors.c \
	          members_local_edit.h members_local_build.h members_local_vectors.c meter_local.c \
	          meter_local.h meter_local_edit.h meter_local_build.h meter_local_vectors.c reach_local.c \
	          reach_local.h reach_local_edit.h reach_local_build.h reach_local_vectors.c time_local.c \
	          time_local.h time_local_build.h time_local_vectors.c tasks_local.c tasks_local.h tasks_local_build.h tasks_local_vectors.c want.c want.h want_build.h want_vectors.c \
	          login_wire.c login_wire.h login_wire_build.h login_wire_vectors.c \
	          visit_wire.c visit_wire.h visit_wire_build.h visit_wire_vectors.c \
	          age_wire.c age_wire.h age_wire_build.h age_wire_vectors.c \
	          load_wire.c load_wire.h load_wire_build.h load_wire_vectors.c metered_wire.c metered_wire.h metered_wire_build.h metered_wire_vectors.c \
	          draft_row.c draft_row.h draft_row_edit.h draft_row_build.h draft_row_vectors.c \
	          visited_row.c visited_row.h visited_row_build.h visited_row_vectors.c \
	          ring_refusal_row.c ring_refusal_row.h ring_refusal_row_build.h ring_refusal_row_vectors.c \
	          login1_reply.c login1_reply.h login1_reply_edit.h login1_reply_build.h login1_reply_vectors.c \
	          lost_row.c lost_row.h lost_row_build.h lost_row_vectors.c \
	          rule_load_row.c rule_load_row.h rule_load_row_build.h rule_load_row_edit.h rule_load_row_vectors.c \
	          opening_wire.c opening_wire.h opening_wire_build.h opening_wire_edit.h opening_wire_vectors.c \
	          backup_file.c backup_file.h backup_file_edit.h backup_file_build.h backup_file_vectors.c \
	          file_catalog_row.c file_catalog_row.h file_catalog_row_edit.h file_catalog_row_build.h file_catalog_row_vectors.c \
	          catalog_sync.c catalog_sync.h catalog_sync_edit.h catalog_sync_build.h catalog_sync_vectors.c \
	          catalog_journal.c catalog_journal.h catalog_journal_edit.h catalog_journal_build.h catalog_journal_vectors.c \
	          search_wire.c search_wire.h search_wire_edit.h search_wire_build.h search_wire_vectors.c \
	          search_local.c search_local.h search_local_edit.h search_local_build.h search_local_vectors.c \
	          heard_row.c heard_row.h heard_row_build.h heard_row_vectors.c \
	          last_way_row.c last_way_row.h last_way_row_edit.h last_way_row_build.h last_way_row_vectors.c \
	          person_picture_row.c person_picture_row.h person_picture_row_edit.h person_picture_row_build.h person_picture_row_vectors.c \
	          person_name_record.c person_name_record.h person_name_record_edit.h person_name_record_build.h person_name_record_vectors.c \
	          group_code_record.c group_code_record.h group_code_record_edit.h group_code_record_build.h group_code_record_vectors.c \
	          session_frame_wire.c session_frame_wire.h session_frame_wire_build.h session_frame_wire_frame.h \
	          session_frame_wire_replay.h session_frame_wire_vectors.c \
	          group_act_record.c group_act_record.h group_act_record_build.h group_act_record_edit.h \
	          group_act_record_vectors.c \
	          group_line_wire.c group_line_wire.h group_line_wire_build.h group_line_wire_edit.h \
	          group_line_wire_vectors.c settings_registry.c settings_registry.h \
	          verify_memo_record.c verify_memo_record.h verify_memo_record_build.h \
	          verify_memo_record_vectors.c \
	          journal_place_record.c journal_place_record.h journal_place_record_build.h \
	          journal_place_record_vectors.c \
	          journal_lost_record.c journal_lost_record.h journal_lost_record_build.h journal_lost_record_vectors.c \
	          message_keys_record.c message_keys_record.h message_keys_record_build.h message_keys_record_vectors.c \
	          file_names_record.c start_rows_record.c file_names_record.h start_rows_record.h file_names_record_build.h start_rows_record_build.h file_names_record_vectors.c start_rows_record_vectors.c \
	          contact_card_record.c contact_card_record.h contact_card_record_build.h contact_card_record_edit.h \
	          contact_card_record_vectors.c \
	          routing_record.c routing_record.h routing_record_build.h routing_record_edit.h routing_record_vectors.c \
	          fix_row.c fix_row.h fix_row_build.h fix_row_vectors.c \
	          opjournal_row.c opjournal_row.h opjournal_row_build.h opjournal_row_vectors.c \
	          contact_request_record.c contact_request_record.h contact_request_record_build.h \
	          contact_request_record_edit.h contact_request_record_vectors.c \
	          prekey_record.c prekey_record.h prekey_record_vectors.c \
	          setting_record.c setting_record.h setting_record_build.h setting_record_vectors.c \
	          record_row.c record_row.h record_row_build.h record_row_edit.h record_row_vectors.c \
	          hop_record.c hop_record.h hop_record_vectors.c \
	          succession_record.c succession_record.h succession_record_vectors.c \
	          trusted_set_record.c trusted_set_record.h trusted_set_record_build.h trusted_set_record_vectors.c \
	          trusted_row.c trusted_row.h trusted_row_build.h trusted_row_vectors.c \
	          contact_pair.c contact_pair.h contact_pair_build.h contact_pair_vectors.c \
	          power_row.c power_row.h power_row_build.h power_row_vectors.c \
	          entry_record.c entry_record.h entry_record_build.h entry_record_edit.h entry_record_vectors.c \
	          cause_wire.c cause_wire.h cause_wire_build.h cause_wire_edit.h cause_wire_vectors.c \
	          tree_row.c tree_row.h tree_row_build.h tree_row_edit.h tree_row_vectors.c \
	          revocation_record.c revocation_record.h revocation_record_vectors.c \
	          manifest_record.c manifest_record.h manifest_record_build.h manifest_record_vectors.c \
	          chain_wire.c chain_wire.h chain_wire_vectors.c \
	          roster_record.c roster_record.h roster_record_edit.h roster_record_vectors.c \
	          root_act_record.c root_act_record.h root_act_record_vectors.c \
	          attribute_row.c attribute_row.h attribute_row_build.h attribute_row_edit.h attribute_row_vectors.c \
	          piece_wire.c piece_wire.h piece_wire_build.h piece_wire_edit.h piece_wire_vectors.c \
	          gather_wire.c gather_wire.h gather_wire_build.h gather_wire_edit.h gather_wire_vectors.c \
	          note_row.c note_row.h note_row_build.h note_row_edit.h note_row_vectors.c \
	          deliver_wire.c deliver_wire.h deliver_wire_build.h deliver_wire_edit.h deliver_wire_vectors.c \
	          screen_wire.c screen_wire.h screen_wire_build.h screen_wire_edit.h screen_wire_vectors.c names_record.c names_record.h names_record_build.h names_record_vectors.c \
	          keys_wire.c keys_wire.h keys_wire_build.h keys_wire_vectors.c \
	          line_record.c line_record.h line_record_build.h line_record_edit.h line_record_vectors.c \
	          buckets_row.c buckets_row.h buckets_row_build.h buckets_row_edit.h buckets_row_vectors.c \
	          provision_record.c provision_record.h provision_record_edit.h provision_record_vectors.c \
	          exchange_wire.c exchange_wire.h exchange_wire_build.h exchange_wire_edit.h exchange_wire_vectors.c \
	          message_wire.c message_wire.h message_wire_build.h message_wire_vectors.c \
	          contact_devices_wire.c contact_devices_wire.h contact_devices_wire_build.h contact_devices_wire_edit.h \
	          contact_devices_wire_vectors.c \
	          reconcile_wire.c reconcile_wire.h reconcile_wire_build.h reconcile_wire_edit.h reconcile_wire_vectors.c \
	          sync_wire.c sync_wire.h sync_wire_build.h sync_wire_edit.h sync_wire_vectors.c \
	          members_wire.c members_wire.h members_wire_build.h members_wire_edit.h members_wire_vectors.c \
	          persist_wire.c persist_wire.h persist_wire_build.h persist_wire_edit.h persist_wire_vectors.c \
	          settings_local.c settings_local.h \
	          settings_local_edit.h settings_local_build.h settings_local_vectors.c notes_local.c \
	          notes_local.h notes_local_edit.h notes_local_build.h notes_local_vectors.c; do \
		sed '1s/ by situc [^ ]* from / from /' $(BUILD_DIR)/.gen.new/$$f > $(BUILD_DIR)/.gen.new/said; \
		sed '1s/ by situc [^ ]* from / from /' wire/generated/$$f | cmp -s - $(BUILD_DIR)/.gen.new/said || { \
			echo "schema: wire/generated/$$f is stale"; \
			rm -rf $(BUILD_DIR)/.gen.new $(BUILD_DIR)/.situ-head; exit 1; }; \
	done
	@for f in situ.h situ.c; do \
		tail -n +2 wire/generated/$$f | sed '1,/^ \*\//d' > $(BUILD_DIR)/.gen.new/$$f.body; \
		cmp -s $(BUILD_DIR)/.gen.new/$$f.body $(BUILD_DIR)/.situ-head/runtime/c/$$f || { \
			echo "schema: wire/generated/$$f has drifted from situ's runtime"; \
			rm -rf $(BUILD_DIR)/.gen.new $(BUILD_DIR)/.situ-head; exit 1; }; \
	done
	@rm -rf $(BUILD_DIR)/.gen.new
	@# AND THE VENDORING EXCEPTION RE-MEASURES ITSELF. sec 334.
	@#
	@# wire/generated/situ.{h,c} carry a banner whose argument for vendoring
	@# rather than submoduling is a RATIO: how much of situ a submodule
	@# would drag in per line of C runtime obtained. A number written into a
	@# comment is a fact recorded without its method, and this tree has been
	@# bitten by those often enough to mechanise one when it is cheap. This
	@# prints the live figure beside every schema run, so the banner's dated
	@# measurement can be compared by eye rather than trusted.
	@#
	@# It REPORTS rather than refuses, deliberately: there is no threshold
	@# anyone has agreed, and the clause's real trigger is situ shipping its
	@# runtime as its own repository, which is not a number at all.
	@c=`wc -l $(BUILD_DIR)/.situ-head/runtime/c/situ.h $(BUILD_DIR)/.situ-head/runtime/c/situ.c 2>/dev/null | tail -1 | awk '{print $$1}'`; \
	py=`find $(BUILD_DIR)/.situ-head -name '*.py' | xargs wc -l 2>/dev/null | tail -1 | awk '{print $$1}'`; \
	if [ -n "$$c" ] && [ -n "$$py" ] && [ "$$py" -gt 0 ] && [ "$$c" -gt 0 ]; then \
		echo "schema: the vendoring ratio is `expr $$py / $$c`:1 -- $$py python lines dragged per line of the $$c-line C runtime obtained"; \
	else \
		echo "schema: the vendoring ratio is not measured against an installed situc (SITU_DIR"; \
		echo "schema: measures it), so the banner's figure stands unchecked this run."; \
	fi
	@rm -rf $(BUILD_DIR)/.situ-head
	@echo "schema: contract, map, generated C, tamper harness and vendored runtime all match"

# Does a consumer outside this tree still work? Nothing else asks.
#
# project.md sec 10 step 5 makes netcfgd's agent the first real consumer and
# sec 7 says how it takes this library: a submodule, sources compiled into
# its own objects, no archive. Every suite here builds from inside the tree,
# which is the one arrangement a consumer never has. Two silent failures
# follow from that and this target is what catches them -- a header added to
# a module and not to HDRS, which is hand-maintained and read back by
# nothing; and a relative include between modules that resolves in the
# source layout and not in the installed one.
#
# The staging directory is created here and removed here. It is guarded
# rather than trusted: an unset BUILD_DIR would make the rm below something
# else entirely, which is the failure `build-and-commit.md` names.
# Depends on the OBJECTS as well as the sources now, because the symbol probe
# below reads them. Naming them as prerequisites is what makes the probe's
# subject exist; the explicit absence check inside is the backstop for anyone
# who runs the recipe another way.
installcheck: $(HDRS) $(SRCS) $(OBJS) tool/consumer_check.c
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@# Every installed header must be one the consumer actually includes.
	@# Without this the target's guarantee narrows silently as modules are
	@# added: it can only catch a break in a header somebody remembered to
	@# include, and `session/commitment.h` and `local/peer.h` were both
	@# installed and unchecked for several commits.
	@# AN #include LINE, NOT A MENTION. This asked `grep -q "$$h"` for the
	@# header's NAME anywhere in the file, and a name in a COMMENT satisfied
	@# that as loudly as a real include -- so the gate could report a header
	@# checked while nothing compiled it. The dead-`#ifdef` form of the same
	@# vacuity has already bitten once here and was fixed by hand, which is
	@# the argument for closing the prose form before it does.
	@#
	@# Measured before tightening rather than after: all 40 entries already
	@# match the stricter pattern, so this refuses nothing that passes today.
	@# The optional `fuzznet/` is what makes one pattern cover both forms the
	@# file carries -- `<fuzznet/chain/chain.h>` installed and
	@# `"chain/chain.h"` from the source tree.
	@#
	@# It still cannot tell a live include from one in a branch this
	@# arrangement does not compile; only asking the compiler for its
	@# dependency list would, and that is a bigger change than the gap
	@# currently justifies. persist_file.h and spool_file.h are the two
	@# conditional includes, and the Makefile turns their define on in the
	@# same place it adds them to HDRS, so the two cannot disagree.
	@missing=; \
	for h in $(HDRS); do \
		grep -qE "^[ \t]*#[ \t]*include[ \t]*[<\"](fuzznet/)?$$h[\">]" \
		     tool/consumer_check.c || missing="$$missing $$h"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "installcheck: installed but not included by the consumer:$$missing"; \
		echo "installcheck: the check would pass whatever those headers did."; \
		exit 1; \
	fi
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@rm -rf $(BUILD_DIR)/installcheck
	@$(MAKE) --no-print-directory install DESTDIR=$(BUILD_DIR)/installcheck PREFIX=/usr >/dev/null
	@# FIRST, THE ARRANGEMENT A CONSUMER ACTUALLY HAS: the core sources, the
	@# installed headers, and Monocypher nowhere on the command line. This
	@# arm is the one that can fail if a core source ever grows an include
	@# of a primitive, and it is deliberately first because the two arms
	@# below cannot: they hand the compiler Monocypher, so a core source
	@# that included it would compile there and be found by nobody.
	@echo "installcheck: the core alone, with no Monocypher anywhere"
	@# NO SUBSYSTEM DEFINES ON THIS ARM. It compiles CORE_SRCS, which is
	@# frozen before any subsystem can append to it -- so claiming a
	@# subsystem here would promise a symbol this arm does not link, which
	@# is what it did for one build until the linker said so. The core arm
	@# is about the core.
	@$(CC) $(CFLAGS) -DFZN_CONSUMER_INSTALLED \
	       -I$(BUILD_DIR)/installcheck/usr/include \
	       -o $(BUILD_DIR)/installcheck/consumer_core \
	       -Iwire/generated tool/consumer_check.c $(CORE_SRCS) $(GEN_SRCS)
	@$(BUILD_DIR)/installcheck/consumer_core
	@# THAT ARM'S REAL FORCE IS THE LINK, and it is worth saying which
	@# failure it is. A core source that INCLUDED <monocypher.h> would not
	@# compile, there being no include path; one that CALLED a primitive
	@# through a declaration of its own would compile and fail to link. Both
	@# are hard failures of the arm above, so there is nothing left for a
	@# symbol probe to add on that side -- a linked binary has no undefined
	@# crypto symbol to find, because it could not have linked.
	@#
	@# WHAT THE LINK CANNOT SEE is a core source that DEFINES a primitive --
	@# a copy of BLAKE2b pasted into the tree links perfectly and gives a
	@# consumer the second implementation sec 15c exists to prevent. So the
	@# probe asks the object files for definitions, not the binary for
	@# references.
	@#
	@# AND IT CARRIES ITS CONTROL, because an empty answer otherwise means
	@# only that the pattern was wrong. The same pattern is run against a
	@# translation unit known to define these -- the vendored monocypher.o --
	@# and must find some. Without that this is evidence.md's probe that
	@# could not have succeeded, reported as a clean result.
	@if [ -n "$(MONO_ON)" ]; then \
		if [ ! -f $(BUILD_DIR)/monocypher.o ]; then \
			echo "installcheck: monocypher.o absent, so the control cannot run."; \
			exit 1; \
		fi; \
		ctl=`nm --defined-only $(BUILD_DIR)/monocypher.o 2>/dev/null \
		     | grep -Ec '$(CRYPTO_SYMS)'`; \
		if [ "$$ctl" = "0" ]; then \
			echo "installcheck: the crypto-symbol pattern matches nothing in"; \
			echo "installcheck: monocypher.o -- the probe below proves nothing."; \
			exit 1; \
		fi; \
		echo "installcheck: symbol probe verified against monocypher.o ($$ctl symbols)"; \
	fi
	@# AND THE OBJECTS MUST BE THERE TO ASK. nm over a path that does not
	@# exist prints a diagnostic and nothing else, which greps to empty and
	@# reads exactly like a clean core -- the vacuous pass one more time, in
	@# the check written to stop one. This target does not depend on the
	@# objects, so a probe run before a build would have found nothing every
	@# time; the count is what makes the difference visible.
	@absent=; for o in $(CORE_SRCS:%.c=$(BUILD_DIR)/%.o) $(GEN_OBJS); do \
		[ -f "$$o" ] || absent="$$absent $$o"; \
	done; \
	if [ -n "$$absent" ]; then \
		echo "installcheck: cannot probe -- objects absent:$$absent"; \
		echo "installcheck: run 'make' first; an unbuilt probe finds nothing."; \
		exit 1; \
	fi
	@defined=`nm --defined-only $(CORE_SRCS:%.c=$(BUILD_DIR)/%.o) $(GEN_OBJS) 2>/dev/null \
	          | grep -E '$(CRYPTO_SYMS)'`; \
	if [ -n "$$defined" ]; then \
		echo "installcheck: a core object DEFINES a crypto primitive:"; \
		echo "$$defined" | sed 's/^/  /'; \
		exit 1; \
	fi
	@echo "installcheck: against the installed headers"
	@$(CC) $(CFLAGS) $(if $(PERSIST_FILE_ON),-DFZN_PERSIST_FILE_ON) $(if $(SPOOL_FILE_ON),-DFZN_SPOOL_FILE_ON) $(if $(CLAIM_FILE_ON),-DFZN_CLAIM_FILE_ON) $(if $(CAPTURE_RUN_ON),-DFZN_CAPTURE_RUN_ON) $(if $(LOG_FILE_ON),-DFZN_LOG_FILE_ON) $(if $(LOG_PACK_ON),-DFZN_LOG_PACK_ON) $(if $(RECORD_STORE_FILE_ON),-DFZN_RECORD_STORE_FILE_ON) $(if $(CLI_ON),-DFZN_CLI_ON) -DFZN_CONSUMER_INSTALLED \
	       -I$(BUILD_DIR)/installcheck/usr/include \
	       -o $(BUILD_DIR)/installcheck/consumer_installed \
	       -Iwire/generated $(MONO_CONSUMER) tool/consumer_check.c \
	       $(filter-out qr/decode.c,$(SRCS)) $(GEN_SRCS) \
	       $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) -lm
	@# qr/decode.c LEFT TO ITS OWN ARM below (sec 1213), which compiles it
	@# against quirc as the manifest says to.
	@$(BUILD_DIR)/installcheck/consumer_installed
	@# AS A QT CONSUMER SEES THEM: Qt defines `slots`, `signals` and `emit`
	@# as macros, so a header naming any of them breaks every Qt translation
	@# unit that includes it after a Qt header -- raidcfgd's bridge met
	@# `node/asks.h`'s field `slots` that way (inbox 20261023T2023Z). Each
	@# defined empty, so a use as an identifier is a syntax error here.
	@# The headers alone, the C ones the consumer check includes: its own
	@# names -- it has an array `slots` -- are a consumer's, and `gui/`'s
	@# headers are C++, read by the Qt build itself.
	@echo "installcheck: the installed headers under Qt's keyword macros"
	@inc=$(BUILD_DIR)/installcheck/usr/include; \
	n=0; : > $(BUILD_DIR)/installcheck/qt_keywords.c; \
	for h in `sed -n 's/^#include <\(fuzznet\/[^>]*\.h\)>.*/\1/p' tool/consumer_check.c | sort -u`; do \
		test -f $$inc/$$h || { case " $(LOG_PACK_HDRS) " in *" $${h#fuzznet/} "*) continue;; esac; }; \
		echo "#include <$$h>" >> $(BUILD_DIR)/installcheck/qt_keywords.c; n=$$((n+1)); \
	done; \
	test $$n -gt 0 || { echo "installcheck: no headers installed to read"; exit 1; }; \
	$(CC) $(CFLAGS) $(if $(PERSIST_FILE_ON),-DFZN_PERSIST_FILE_ON) $(if $(SPOOL_FILE_ON),-DFZN_SPOOL_FILE_ON) $(if $(CLAIM_FILE_ON),-DFZN_CLAIM_FILE_ON) $(if $(CAPTURE_RUN_ON),-DFZN_CAPTURE_RUN_ON) $(if $(LOG_FILE_ON),-DFZN_LOG_FILE_ON) $(if $(LOG_PACK_ON),-DFZN_LOG_PACK_ON) $(if $(RECORD_STORE_FILE_ON),-DFZN_RECORD_STORE_FILE_ON) $(if $(CLI_ON),-DFZN_CLI_ON) -DFZN_CONSUMER_INSTALLED \
	       '-Dslots=' '-Dsignals=' '-Demit=' -fsyntax-only \
	       -I$$inc -Iwire/generated $(BUILD_DIR)/installcheck/qt_keywords.c \
	&& echo "installcheck: $$n header(s) compile with slots, signals and emit defined away"
	@echo "installcheck: against the source tree, from another directory"
	@cd $(BUILD_DIR)/installcheck && $(CC) $(CFLAGS) \
	       $(if $(PERSIST_FILE_ON),-DFZN_PERSIST_FILE_ON) $(if $(SPOOL_FILE_ON),-DFZN_SPOOL_FILE_ON) $(if $(CLAIM_FILE_ON),-DFZN_CLAIM_FILE_ON) $(if $(CAPTURE_RUN_ON),-DFZN_CAPTURE_RUN_ON) $(if $(LOG_FILE_ON),-DFZN_LOG_FILE_ON) $(if $(LOG_PACK_ON),-DFZN_LOG_PACK_ON) $(if $(RECORD_STORE_FILE_ON),-DFZN_RECORD_STORE_FILE_ON) $(if $(CLI_ON),-DFZN_CLI_ON) -I$(CURDIR) \
	       -I$(CURDIR)/wire/generated \
	       -o consumer_source $(CURDIR)/tool/consumer_check.c \
	       $(patsubst %,$(CURDIR)/%,$(filter-out qr/decode.c,$(SRCS))) \
	       $(patsubst %,$(CURDIR)/%,$(GEN_SRCS)) $(MONO_CONSUMER) \
	       $(if $(LOG_PACK_ON),$(ZSTD_LIBS)) -lm
	@$(BUILD_DIR)/installcheck/consumer_source
	@# THE FOREIGN BUILD, DRIVEN BY `make manifest` AND NOTHING ELSE. This
	@# arm exists to make the manifest load-bearing: it reads the emitted
	@# lines, builds a command line from them, and compiles the same
	@# consumer. A manifest that omits a source fails to link here rather
	@# than failing in somebody else's tree a week later, which is the
	@# whole difference between a generated list and a transcribed one.
	@#
	@# NO MONOCYPHER ON THIS LINE, deliberately. README promises a consumer
	@# compiling the core gets it nowhere on the command line, and the
	@# manifest's `source` lines are that core -- so this arm is also the
	@# proof that following the manifest cannot silently pull a primitive
	@# in. The bindings are emitted under `binding` and not compiled here,
	@# which is what the split means.
	@echo "installcheck: against the manifest a foreign build would read"
	@$(MAKE_UNMARKED) --no-print-directory manifest > $(BUILD_DIR)/installcheck/manifest.txt
	@srcs=; incs=; \
	while read -r key val; do \
		case "$$key" in \
		source|generated) srcs="$$srcs $(CURDIR)/$$val" ;; \
		include) incs="$$incs -I$(CURDIR)/$$val" ;; \
		esac; \
	done < $(BUILD_DIR)/installcheck/manifest.txt; \
	test -n "$$srcs" || { \
		echo "installcheck: the manifest named no sources"; exit 1; \
	}; \
	cd $(BUILD_DIR)/installcheck && $(CC) $(CFLAGS) $$incs \
	       -o consumer_manifest $(CURDIR)/tool/consumer_check.c $$srcs
	@$(BUILD_DIR)/installcheck/consumer_manifest
	@# THE BINDINGS, FROM THE MANIFEST AND A MONOCYPHER CHECKOUT ALONE. The
	@# arm above leaves them out on purpose, which meant nothing checked that
	@# a `binding` line could be built from what the manifest says -- and it
	@# could not, since sec 390, until fuzzypickles met the missing optional
	@# unit. Only where a Monocypher is here to build against. sec 393.
	@if [ -n "$(MONO_ON)" ]; then \
		srcs=; incs=; \
		while read -r key val; do \
			case "$$key" in \
			source|generated|binding) srcs="$$srcs $(CURDIR)/$$val" ;; \
			include) incs="$$incs -I$(CURDIR)/$$val" ;; \
			monocypher-source) srcs="$$srcs $(MONO_ABS)/$$val" ;; \
			monocypher-include) incs="$$incs -I$(MONO_ABS)/$$val" ;; \
			esac; \
		done < $(BUILD_DIR)/installcheck/manifest.txt; \
		grep -q '^monocypher-source ' $(BUILD_DIR)/installcheck/manifest.txt || { \
			echo "installcheck: the manifest names no Monocypher sources"; exit 1; }; \
		( cd $(BUILD_DIR)/installcheck && $(CC) $(CFLAGS) -DFZN_CONSUMER_MONOCYPHER $$incs \
		       -o consumer_bindings $(CURDIR)/tool/consumer_check.c $$srcs ) || exit 1; \
		$(BUILD_DIR)/installcheck/consumer_bindings || exit 1; \
		echo "installcheck: the bindings build from the manifest alone"; \
	fi
	@# THE RECOGNISER, sec 1213, from the manifest alone: its backend, quirc's
	@# units compiled as a consumer would -- with their define and quietly,
	@# quirc being somebody else's code -- and the link line the backend asks
	@# for. Where quirc is not vendored the manifest names none, and there is
	@# nothing to build.
	@if [ -n "$(QR_DECODE_ON)" ]; then \
		srcs=; incs=; defs=; libs=; quirc=; \
		while read -r key val rest; do \
			case "$$key" in \
			source|generated) srcs="$$srcs $(CURDIR)/$$val" ;; \
			include) incs="$$incs -I$(CURDIR)/$$val" ;; \
			backend) [ "$$rest" = FZN_QR_DECODE_ON ] && srcs="$$srcs $(CURDIR)/$$val" ;; \
			quirc-source) quirc="$$quirc $(abspath $(QUIRC_DIR))/$$val" ;; \
			quirc-include) incs="$$incs -I$(abspath $(QUIRC_DIR))/$$val" ;; \
			quirc-define) defs="$$defs -D$$val" ;; \
			link) [ "$$val" = qr/decode.c ] && libs="$$libs $$rest" ;; \
			esac; \
		done < $(BUILD_DIR)/installcheck/manifest.txt; \
		test -n "$$quirc" || { \
			echo "installcheck: the manifest names no quirc sources"; exit 1; }; \
		mkdir -p $(BUILD_DIR)/installcheck/quirc; \
		for q in $$quirc; do \
			$(CC) $(GEN_CFLAGS) -w $$defs $$incs -c $$q \
			      -o $(BUILD_DIR)/installcheck/quirc/`basename $$q .c`.o || exit 1; \
		done; \
		( cd $(BUILD_DIR)/installcheck && $(CC) $(CFLAGS) -DFZN_CONSUMER_QR_DECODE $$defs $$incs \
		       -o consumer_qr $(CURDIR)/tool/consumer_check.c $$srcs quirc/*.o $$libs ) || exit 1; \
		$(BUILD_DIR)/installcheck/consumer_qr || exit 1; \
		echo "installcheck: the QR recogniser builds from the manifest alone"; \
	fi
	@# EVERY BACKEND, secs 2150 and 2172, from the manifest alone: each with the define
	@# its line names, what needs the maths library, the bindings and a Monocypher, and
	@# the file catalog's command where there is a CLI. The recogniser has its own arm.
	@if [ -n "$(MONO_ON)" ] && [ -n "$(SPOOL_FILE_ON)" ] && [ -n "$(CLI_ON)" ]; then \
		srcs=; incs=; defs=; libs=; \
		while read -r key val rest; do \
			case "$$key" in \
			source|generated|binding) srcs="$$srcs $(CURDIR)/$$val" ;; \
			include) incs="$$incs -I$(CURDIR)/$$val" ;; \
			maths) srcs="$$srcs $(CURDIR)/$$val" ;; \
			backend) [ "$$rest" = FZN_QR_DECODE_ON ] || { srcs="$$srcs $(CURDIR)/$$val"; defs="$$defs -D$$rest"; } ;; \
			link) [ "$$val" = qr/decode.c ] || libs="$$libs $$rest" ;; \
			monocypher-source) srcs="$$srcs $(MONO_ABS)/$$val" ;; \
			monocypher-include) incs="$$incs -I$(MONO_ABS)/$$val" ;; \
			esac; \
		done < $(BUILD_DIR)/installcheck/manifest.txt; \
		( cd $(BUILD_DIR)/installcheck && $(CC) $(CFLAGS) -DFZN_CONSUMER_FILE_CATALOG $$defs $$incs \
		       -o consumer_file_catalog $(CURDIR)/tool/consumer_check.c $$srcs $$libs ) || exit 1; \
		$(BUILD_DIR)/installcheck/consumer_file_catalog || exit 1; \
		echo "installcheck: every backend, and the file catalog over them, builds from the manifest alone"; \
	fi
	@# THE HEADERS MUST PARSE AS C++, AND THE LIST IS DERIVED FROM HDRS
	@# rather than written out, so it cannot fall behind the way a second
	@# hand-maintained list would. Three headers used `_Static_assert`,
	@# which C++ does not have, and no consumer had ever been C++ -- so the
	@# defect was found by the first Qt widget instead of by a gate. This
	@# arm is what stops that arriving again. sec 140.
	@if [ "$(FZN_PROBE_CXX)" = yes ]; then \
		mkdir -p $(BUILD_DIR)/installcheck; \
		: > $(BUILD_DIR)/installcheck/cxx_headers.cpp; \
		for h in $(HDRS); do \
			echo "#include \"$(CURDIR)/$$h\"" \
			        >> $(BUILD_DIR)/installcheck/cxx_headers.cpp; \
		done; \
		n=`grep -c include $(BUILD_DIR)/installcheck/cxx_headers.cpp`; \
		test "$$n" -gt 0 || { \
			echo "installcheck: the C++ arm was handed no headers, so"; \
			echo "installcheck: passing it would prove nothing."; exit 1; }; \
		echo "int main(void) { return 0; }" \
		        >> $(BUILD_DIR)/installcheck/cxx_headers.cpp; \
		$(if $(CXX),$(CXX),c++) -x c++ -std=c++17 -Wall -Wextra -I$(CURDIR) \
		       -I$(CURDIR)/wire/generated -Imonocypher/src \
		       $(if $(PERSIST_FILE_ON),-DFZN_PERSIST_FILE_ON) \
		       $(if $(SPOOL_FILE_ON),-DFZN_SPOOL_FILE_ON) \
		       $(if $(CLAIM_FILE_ON),-DFZN_CLAIM_FILE_ON) \
		       $(if $(CAPTURE_RUN_ON),-DFZN_CAPTURE_RUN_ON) \
		       $(if $(LOG_FILE_ON),-DFZN_LOG_FILE_ON) \
		       $(if $(LOG_PACK_ON),-DFZN_LOG_PACK_ON) \
		       $(if $(RECORD_STORE_FILE_ON),-DFZN_RECORD_STORE_FILE_ON) \
		       $(if $(CLI_ON),-DFZN_CLI_ON) \
		       -c $(BUILD_DIR)/installcheck/cxx_headers.cpp \
		       -o $(BUILD_DIR)/installcheck/cxx_headers.o \
		|| { echo "installcheck: the public headers do not parse as C++;"; \
		     echo "installcheck: a C++ consumer cannot include them."; exit 1; }; \
		echo "installcheck: $$n public headers parse as C++"; \
	else \
		echo "installcheck: no C++ compiler, so the C++ header arm was skipped"; \
	fi
	@rm -rf $(BUILD_DIR)/installcheck
	@echo "installcheck: every arrangement builds and runs"

# INSTALLED, AND NO SOURCE NAMED IN THE MANIFEST, sec 2172, each for its reason:
# the terminal client's two picture decoders compile against somebody else's
# headers, miniz's and libjpeg-turbo's, which `make client-flags` says and the
# manifest has no line for. libfuzznet-client.a carries them.
MANIFEST_APART := term/png_decode.c term/jpeg_decode.c

# WHAT A FOREIGN BUILD SYSTEM NEEDS, emitted rather than transcribed.
#
# README says a consumer compiles CORE_SRCS, and that sentence is the whole
# integration contract -- but a consumer whose build is not make has to COPY
# the list into its own files. fuzzypickles vendors this tree as a source
# subdirectory under a CMake parent, which is the arrangement `installcheck`
# already compiles; what it does not have is a way to learn the list without
# reading this file and writing it down somewhere else.
#
# A COPIED LIST IS THE FAILURE THIS TREE KEEPS CLOSING. `constants_test.c`
# exists because four modules restate a length the schema also defines;
# `installcheck` exists because HDRS is hand-maintained and nothing read it
# back. A consumer's transcription of CORE_SRCS is the same shape one tree
# further out, and it goes stale silently every time a module is added --
# which happened six times in one day on 2026-09-01.
#
# The format is one `key value` per line so that anything can read it:
# CMake's file(STRINGS), a shell loop, or a person. Sources are relative to
# this directory, which is the only root a vendoring consumer has.
#
# IT IS NOT A CHECKED-IN FILE. Generating it on demand is what stops it
# becoming the stale copy it exists to prevent, and `installcheck` compiles
# a consumer from nothing but this output, so a manifest that omits a source
# fails to link rather than being believed.
manifest:
	@echo "# fuzznet build manifest -- generated by \`make manifest\`"
	@# THE VERSION COMES FROM THE HEADER, not from a Makefile variable that
	@# would be a second place to change it. version/version.h is where
	@# `fzn_version_string` reads it from too.
	@printf 'version %d.%02d\n' \
	  `sed -n 's/^#define FZN_VERSION_MAJOR *//p' version/version.h` \
	  `sed -n 's/^#define FZN_VERSION_MINOR *//p' version/version.h`
	@for c in $(CORE_SRCS); do echo "source $$c"; done
	@for c in $(GEN_SRCS); do echo "generated $$c"; done
	@# AND THE HEADERS, because some of them are code.
	@#
	@# A header carrying `static inline` bodies is compiled into every
	@# consumer's translation unit, which makes it more exposed than a `.c`
	@# rather than less -- and record/record.h holds eleven such bodies, every
	@# accessor of the richest format here. The sabotage census read this
	@# target for its population and this target named no header, so that file
	@# had never been sabotaged while a coverage figure was printed over 92 of
	@# 93 sources. project.md sec 234.
	@#
	@# Emitted whole rather than filtered to the ones with bodies: which
	@# headers are code is a question about their contents, and the reader
	@# already has to open them to answer it.
	@for h in $(HDRS); do echo "header $$h"; done
	@echo "include ."
	@echo "include wire/generated"
	@# WHAT IS OPTIONAL IS NAMED SEPARATELY AND CARRIES ITS OWN DEFINE.
	@#
	@# The first draft emitted bare `define` lines from this build's own
	@# configuration while `source` held CORE_SRCS -- which excludes the
	@# file backends -- so it described an arrangement that does not link:
	@# the define switches a consumer's block on and the source that
	@# satisfies it was never named. The manifest arm caught it, which is
	@# the argument for the arm.
	@#
	@# CORE_SRCS EXCLUDES BOTH ON PURPOSE, and installcheck's own core arm
	@# says so in as many words -- "no subsystem defines on this arm". A
	@# binding needs the consumer's Monocypher; a backend needs its define.
	@# Neither is something a consumer should acquire by following a list,
	@# so each is named with what it costs and taken deliberately.
	@for c in $(MONO_SRCS); do echo "binding $$c"; done
	@# WHAT A BINDING NEEDS FROM THE CONSUMER'S MONOCYPHER, relative to that
	@# checkout's root. The signer needs Monocypher's optional Ed25519 unit
	@# since sec 390, and until these lines only this Makefile knew it:
	@# fuzzypickles, building from the manifest, met it as a missing header
	@# while moving its pin (2026-09-28). The binding arm of installcheck
	@# builds from these lines alone, so a line missing here fails there.
	@for c in $(MONO_NEEDS_SRC); do echo "monocypher-source $$c"; done
	@for c in $(MONO_NEEDS_INC); do echo "monocypher-include $$c"; done
	@$(if $(PERSIST_FILE_ON),for f in $(PERSIST_FILE_SRCS); do echo "backend $$f FZN_PERSIST_FILE_ON"; done;)
	@$(if $(CLAIM_FILE_ON),echo "backend claim/claim_file.c FZN_CLAIM_FILE_ON";)
	@$(if $(CAPTURE_RUN_ON),echo "backend log/capture_run.c FZN_CAPTURE_RUN_ON";)
	@# THE RECOGNISER, sec 1213: a backend over quirc, whose four units are
	@# named relative to its checkout's root, as Monocypher's are, with the
	@# define they are compiled with -- quirc's own region bound, raised past
	@# 254 for a busy frame (sec 977). Without the vendored quirc, nothing.
	@$(if $(QR_DECODE_ON),echo "backend qr/decode.c FZN_QR_DECODE_ON";)
	@$(if $(QR_DECODE_ON),for u in $(QUIRC_UNITS); do echo "quirc-source lib/$$u.c"; done;)
	@$(if $(QR_DECODE_ON),echo "quirc-include lib";)
	@$(if $(QR_DECODE_ON),echo "quirc-define QUIRC_MAX_REGIONS=65534";)
	@$(if $(QR_DECODE_ON),echo "link qr/decode.c -lm";)
	@# A TUNE HEARD, sec 1457: the detector's arithmetic is libm's. Its
	@# decoder, media/decode.c, compiles without FZN_MEDIA_DECODE_ON into
	@# the form that says it has none, so a consumer building from this
	@# manifest needs no FFmpeg unless it asks for one.
	@# WHAT NEEDS THE MATHS LIBRARY, sec 2172, and what stands on it: installed and
	@# outside the core, which links without one. Their headers were named and no
	@# source of them.
	@for c in $(MATHS_SRCS); do echo "maths $$c"; done
	@echo "link location/geo.c -lm"
	@echo "link media/analysis.c -lm"
	@echo "link media/fingerprint.c -lm"
	@echo "link media/picture_print.c -lm"
	@echo "link media/picture_part.c -lm"
	@$(if $(LOG_FILE_ON),echo "backend log/logger.c FZN_LOG_FILE_ON";)
	@$(if $(LOG_FILE_ON),echo "backend log/gather.c FZN_LOG_FILE_ON";)
	@$(if $(LOG_PACK_ON),for c in $(LOG_PACK_SRCS); do echo "backend $$c FZN_LOG_PACK_ON"; done;)
	@# A LIBRARY A BACKEND LINKS, sec 459: the backend's source, then what
	@# to put on the consumer's link line for it.
	@$(if $(LOG_PACK_ON),echo "link log/pack.c $(ZSTD_LIBS)";)
	@$(if $(LOG_PACK_ON),echo "link log/copy.c $(ZSTD_LIBS)";)
	@$(if $(and $(LOG_FILE_ON),$(LOG_PACK_ON)),echo "link log/gather.c $(ZSTD_LIBS)";)
	@$(if $(RECORD_STORE_FILE_ON),for c in $(RECORD_STORE_FILE_SRCS); do echo "backend $$c FZN_RECORD_STORE_FILE_ON"; done;)
	@# ONE LINE PER SOURCE, as `binding` and `backend` already are. These two
	@# were a hand-written literal naming `cli/cli.c` and a bare directory
	@# `gui/`, and the first had drifted: CLI_SRCS holds sixteen files, so a
	@# consumer following this output built the parser and none of the
	@# fifteen printers. Nothing read these lines back -- they were the only
	@# kind in this target no gate checked -- which is how a list that said
	@# one where the tree has sixteen went unnoticed. The sabotage census
	@# reads them now. project.md sec 225.
	@$(if $(CLI_ON),for c in $(CLI_SRCS); do echo "subsystem $$c FZN_CLI_ON"; done;)
	@for c in $(DAEMON_SRCS); do echo "daemon $$c"; done
	@$(if $(GUI_ON),for c in $(GUI_SRCS); do \
		echo "subsystem $$c FZN_GUI_ON against $(FZN_PROBE_QT)"; done;)
	@$(if $(SPOOL_FILE_ON),echo "backend spool/spool_file.c FZN_SPOOL_FILE_ON";)
	@# THE FILES HELD AND THE FILE CATALOG OVER THEM, sec 2150: their headers were
	@# installed and named, and no source of them. Over spool_file's define, and a
	@# Monocypher for the command, which names the bindings. file_catalog/scan.c
	@# calls statx(), which Android has from API 30: a build for an older one
	@# leaves file_catalog/ and the command out, and node/files.c in.
	@$(if $(SPOOL_FILE_ON),for c in $(OVER_SPOOL_SRCS); do echo "backend $$c FZN_SPOOL_FILE_ON"; done;)
	@$(if $(and $(CLI_ON),$(SPOOL_FILE_ON)),echo "backend cli/catalog_cli.c FZN_SPOOL_FILE_ON";)
	@# THE STICKER SHELF, sec 2172, under the define the daemon keeps one by.
	@$(if $(and $(SPOOL_FILE_ON),$(STICKERS_ON)),for c in $(STICKER_SHELF_SRCS); do echo "backend $$c FZN_STICKERS_ON"; done;)

# Named targets only, and it lists them. No rm -rf of a directory and no
# wildcard sweep: a clean target is the one thing everybody runs without
# reading, and an unset variable in an `rm -rf $(VAR)` is how one eats
# something it should not.
# WHAT THE MONOCYPHER BINDING BUILT IS NAMED UNCONDITIONALLY, because the
# build that made those files and the one running `clean` need not agree
# about whether the binding was on.
#
# OBJS, TEST_OBJS and TEST_BINS gain the Monocypher half only inside the
# `ifdef MONO_ON` above, so `make test MONOCYPHER_DIR=...` followed by a plain
# `make clean` left thirteen objects and three binaries in the tree and
# printed "fuzznet: clean". That is build-and-commit.md's warning in its other
# direction: a clean target that removes LESS than was built, and says so as
# loudly as one that removed everything. It survives the vendored default,
# which only moves the case: `make clean MONOCYPHER_DIR=` is now the way to
# reach it.
#
# Named rather than globbed, per the same rule. MONO_SRCS and MONO_TSRC are
# already outside the conditional for the style check, so the names are here
# to be had; monocypher.o is the vendored upstream source and is spelled out.
MONO_CLEAN := $(MONO_SRCS:%.c=$(BUILD_DIR)/%.o) $(MONO_SRCS:%.c=$(BUILD_DIR)/%.d) \
              $(MONO_TSRC:%.c=$(BUILD_DIR)/%.o) $(MONO_TSRC:%.c=$(BUILD_DIR)/%.d) \
              $(MONO_TSRC:%.c=$(BUILD_DIR)/%) \
              $(BUILD_DIR)/monocypher.o $(BUILD_DIR)/monocypher.d
# The daemon, named whether or not this build made it: `clean` removes what
# SOME build made, and the one before may have had the binding.
PROG_CLEAN := $(PROG_OBJS) $(PROG_OBJS:.o=.d) $(BUILD_DIR)/fuzznetd \
              $(BUILD_DIR)/node/test/ext_daemon $(BUILD_DIR)/fuzznet-bridge \
              $(BUILD_DIR)/device/test/device_sim $(BUILD_DIR)/fuzznet $(BUILD_DIR)/fuzznet-duplicates
# EACH WITH ITS OBJECT: its .d went with DEPS and the object stayed, so after a clean
# nothing said which headers it was of, and one of an older `rpc.h` was linked on.
PROG_CLEAN += $(BUILD_DIR)/tool/rpc_probe $(BUILD_DIR)/tool/rpc_probe.o \
              $(BUILD_DIR)/tool/sticker_convert $(BUILD_DIR)/tool/sticker_convert.o \
              $(BUILD_DIR)/tool/year_probe $(BUILD_DIR)/tool/year_probe.o \
              $(BUILD_DIR)/tool/san_control $(BUILD_DIR)/tool/san_control.o
# THE TERMINAL CLIENT'S PICTURE DECODERS, linked by path into the command line and in no
# list of sources: `clean` left the two and failed on them (sec 2129).
PROG_CLEAN += $(PNG_OBJS) $(JPEG_OBJS) $(BUILD_DIR)/libfuzznet-client.a

clean:
	@# THE SANITIZER TREE, which `sancheck` keeps between runs so that an
	@# incremental build is possible and the gate costs the test time rather
	@# than a full rebuild. Removed here by directory rather than by named
	@# file, which `build-and-commit.md` permits for exactly this shape -- a
	@# tree the build created and owns -- and only after checking the path
	@# is non-empty and relative, because an unset variable in an `rm -rf`
	@# is how a clean target eats something it should not.
	@test -n "$(BUILD_DIR)" || { echo "BUILD_DIR is empty; refusing"; exit 1; }
	@case "$(BUILD_DIR)" in /*) echo "BUILD_DIR must be relative; refusing"; exit 1 ;; esac
	@if [ -d "$(BUILD_DIR)-san" ]; then \
		echo "removing $(BUILD_DIR)-san"; \
		rm -rf "$(BUILD_DIR)-san"; \
	fi
	@# AND THE TWO DAEMONS BUILT AGAIN INTO TREES OF THEIR OWN, the same
	@# shape: `fuzznetd-faults`' and `lean`'s (sec 856), each a directory
	@# the build made under the checked BUILD_DIR. Neither was in a list
	@# here, and the check below named their objects when either existed.
	@# thorvg's objects too (sec 1151), kept out of the submodule, and
	@# quirc's the devices view links (sec 1158).
	@for d in "$(BUILD_DIR)/faults" "$(BUILD_DIR)/lean" "$(BUILD_DIR)/embedded" \
	          "$(BUILD_DIR)/thorvg-build" "$(BUILD_DIR)/quirc-build" "$(BUILD_DIR)/miniz-build" \
	          "$(BUILD_DIR)/qtkit-build" "$(BUILD_DIR)/softkeys-build" "$(BUILD_DIR)/qtty-build" \
	          "$(BOARD_DIR)"; do \
		if [ -d "$$d" ]; then echo "removing $$d"; rm -rf "$$d"; fi; \
	done
	@# AND `arrangements`' trees, one an arrangement, each named from the
	@# list that made it -- `.-arr-FZN_LOG_FILE` and its kind were left
	@# behind by every run, and the check below named them.
	@for a in $(ARRANGEMENTS); do \
		d="$(BUILD_DIR)-arr-$${a%%=*}"; \
		if [ -d "$$d" ]; then echo "removing $$d"; rm -rf "$$d"; fi; \
	done
	@# THE CODEGEN CONTROLS, which `ctcheck` compiles from a sed of a real
	@# source into $(BUILD_DIR)/tool/ and which were in no list here. They
	@# have no `.d`: both are built from stdin with $(FZN_PROBE_CPPFLAGS),
	@# which filters -MMD out for the reason the probe rules give.
	@for f in $(OBJS) $(TEST_OBJS) $(DEPS) $(TEST_BINS) $(MONO_CLEAN) $(PROG_CLEAN) \
	          $(FLOG_CLEAN) $(GUI_CLEAN) $(BUILD_DIR)/tool/ct_control.o \
	          $(BUILD_DIR)/tool/wipe_control.o $(FLAGS_STAMP); do \
		if [ -e "$$f" ]; then echo "removing $$f"; rm -f "$$f"; fi; \
	done
	@# CLEAN CHECKS ITS OWN WORK, which is the only way "quietly removed
	@# nothing" and "removed everything" stop looking alike. Only for the
	@# in-place default: an out-of-tree BUILD_DIR leaves the tree with no
	@# artifacts to find whether it worked or not.
	@#
	@# THE VENDORED TREE IS PRUNED, and here that matters twice over. This
	@# build never writes into it -- monocypher.o is kept under $(BUILD_DIR),
	@# which is fuzzypickles' refinement and keeps the checkout clean -- but
	@# somebody who ran the submodule's OWN makefile would leave objects
	@# there, and without the prune `clean` would fail naming files it must
	@# not remove. build-and-commit.md forbids a `find .` from the root that
	@# walks a vendored tree, and the check is the one place here that still
	@# does one.
	@if [ "$(BUILD_DIR)" = "." ]; then \
		left=`find . \( -name '*.o' -o -name '*.d' -o -name '*.gcno' \
		                 -o -name '*.gcda' \) -not -path './.git/*' \
		                 -not -path './.claude/*' $(VENDOR_PRUNE) | sort`; \
		if [ -n "$$left" ]; then \
			echo "clean: build artifacts survived:"; \
			echo "$$left" | sed 's/^/  /'; \
			echo "clean: something the build produces is in no list clean reads."; \
			exit 1; \
		fi; \
	fi
	@echo "fuzznet: clean"

# THE FLAGS AN OBJECT WAS COMPILED WITH, a stamp per build tree that moves
# only when they do (makefile-hazards: write .new, cmp, replace on a
# difference), and every object built here depends on it. A define comes
# and goes with what is present: `-DFZN_FLOG_ON` appears once the flog
# submodule is fetched. Objects compiled before that kept their flog-less
# code, the .d files saw no change, and revocation_test failed in a tree
# with nothing wrong in it -- which made every sabotage entry run there
# read CAUGHT by a test unrelated to it (sec 1683). Placed last, so every
# object list is whole when the line naming them is read.
FLAGS_STAMP := $(BUILD_DIR)/.compile-flags
FLAGS_NOW = $(CC) $(CFLAGS) $(CPPFLAGS) $(GEN_CFLAGS) $(CXX) $(CXXFLAGS) $(QT_CFLAGS)
.PHONY: flags-stamp-every-time
$(FLAGS_STAMP): flags-stamp-every-time
	@mkdir -p $(@D)
	@printf '%s\n' '$(subst ','\'',$(FLAGS_NOW))' > $@.new
	@if cmp -s $@.new $@; then rm -f $@.new; else mv $@.new $@; fi
# Objects built by rules of their own are named too: flog's were left out,
# so a build that added -fPIC rebuilt everything but flog.o, and a phone's
# shared library refused it at link time (netcfgd, 2026-12-25).
$(OBJS) $(TEST_OBJS) $(GUI_OBJS) $(GUI_TOBJ) $(THORVG_OBJS) $(QR_DECODE_OBJS) $(PROG_OBJS) \
$(PNG_OBJS) $(JPEG_OBJS) $(FLOG_OBJS) $(MONO_OBJS) $(QTKIT_OBJS) $(MINIZ_OBJS) $(QUIRC_OBJS) \
$(SOFTKEYS_OBJS) $(QTTY_VIEW_OBJS) $(BUILD_DIR)/qr/test/decode_test.o $(BUILD_DIR)/gui/test/screenshot.o: $(FLAGS_STAMP)

-include $(DEPS)
