/* What a consumer does, compiled two ways, so that neither quietly breaks.
 *
 * project.md sec 10 step 5 makes netcfgd's agent the first real consumer,
 * and sec 7 says how it will take this library: a git submodule, built from
 * source, with these sources compiled into that project's own objects and
 * no shipped archive. Nothing tested that. The suites all build from inside
 * the tree, which is the one arrangement a consumer never has.
 *
 * Two failures it is here to catch, and both are silent:
 *
 *   - a header added to a module and not to the Makefile's HDRS, so
 *     `make install` ships an incomplete set and a consumer's include
 *     fails on a machine that is not this one. HDRS is hand-maintained and
 *     nothing else reads it back.
 *   - a relative include between modules that resolves inside the tree and
 *     not once installed -- chain.h reaches constant_time.h that way, and
 *     the two layouts are not the same shape.
 *
 * It is deliberately dull. It calls one function from each module and
 * checks the answers it can check, because its job is to prove the headers
 * and sources go together, not to test behaviour the suites already cover.
 *
 * A FAILURE PRINTS ITSELF. See `FAIL` below: each check keeps its own small
 * code, and the code and line are written to stderr rather than encoded in
 * the exit status, which is 1 for every failure.
 *
 * WHAT THIS REPLACED, because the reasoning is worth keeping and one half of
 * it was wrong. The codes used to BE the report, so reading a failure meant
 * finding the number in this file. A comment here also claimed the scheme
 * was nearly exhausted -- "213 distinct codes, seven remain" -- and both
 * figures were wrong: 213 counted every `return <literal>` line including
 * the vtable callbacks above, whose `return 1;` is the seam's success
 * convention, and "seven" was 255 minus 248, **a ceiling minus a maximum
 * presented as remaining capacity**. Measured, there were 204 sites, 174
 * distinct codes, and 81 free values.
 *
 * So the change was made for the OUTPUT and not for the exhaustion. It does
 * retire a real edge as a side effect -- a 256th code would have exited 0
 * and reported a pass -- but that edge was 81 codes away and was not the
 * reason. project.md sec 49 carries the wrong arithmetic as its own instance
 * of a class this tree signalled to the workspace the same day.
 *
 * Compiled twice by `make installcheck`: once against an installed tree
 * with angle-bracket includes, once against the source tree with module
 * paths, which are the two arrangements a consumer can be in.
 */

#ifdef FZN_CONSUMER_INSTALLED
#include <fuzznet/chain/chain.h>
#include <fuzznet/chain/manifest.h>
#include <fuzznet/chain/authz.h>
#include <fuzznet/chain/chain_store.h>
#include <fuzznet/chain/service.h>
#include <fuzznet/claim/claim.h>
#include <fuzznet/record/store.h>
#include <fuzznet/facet/facet.h>
#include <fuzznet/facet/codec.h>
#include <fuzznet/chain/memo.h>
#include <fuzznet/admit/admit.h>
#include <fuzznet/catalog/catalog.h>
#include <fuzznet/catalog/retention.h>
#include <fuzznet/catalog/sweep.h>
#include <fuzznet/catalog/copy.h>
#include <fuzznet/catalog/filing.h>
#include <fuzznet/catalog/purge.h>
#include <fuzznet/catalog/shard.h>
#include <fuzznet/catalog/materialise.h>
#include <fuzznet/catalog/source.h>
#include <fuzznet/catalog/index.h>
#include <fuzznet/qr/qr.h>
#if defined(FZN_CLI_ON)
#include <fuzznet/cli/qr_print.h>
#include <fuzznet/cli/log_print.h>
#include <fuzznet/cli/sync_print.h>
#include <fuzznet/cli/journal_print.h>
#include <fuzznet/cli/sweep_print.h>
#include <fuzznet/cli/transfer_print.h>
#include <fuzznet/cli/capability_print.h>
#include <fuzznet/cli/state_print.h>
#include <fuzznet/cli/revocation_print.h>
#include <fuzznet/cli/authz_print.h>
#include <fuzznet/cli/provision_print.h>
#include <fuzznet/cli/trust_print.h>
#include <fuzznet/cli/link_print.h>
#include <fuzznet/cli/peer_print.h>
#include <fuzznet/cli/manifest_print.h>
#include <fuzznet/cli/ledger_print.h>
#include <fuzznet/cli/replay_print.h>
#include <fuzznet/cli/reasm_print.h>
#include <fuzznet/cli/sched_print.h>
#include <fuzznet/cli/claim_print.h>
#include <fuzznet/cli/prekey_print.h>
#include <fuzznet/cli/persist_print.h>
#include <fuzznet/cli/relay_print.h>
#include <fuzznet/cli/store_print.h>
#endif
#include <fuzznet/blob/blob.h>
#include <fuzznet/blob/levels.h>
#include <fuzznet/ratchet/ratchet.h>
#include <fuzznet/prekey/prekey.h>
#include <fuzznet/provision/provision.h>
#include <fuzznet/roster/roster.h>
#include <fuzznet/disclose/disclose.h>
#include <fuzznet/session/agree.h>
#include <fuzznet/session/session.h>
#include <fuzznet/session/box.h>
#include <fuzznet/persist/persist.h>
#include <fuzznet/spool/spool.h>
#include <fuzznet/spool/plan.h>
#include <fuzznet/spool/message.h>
#include <fuzznet/spool/transfer.h>
#include <fuzznet/spool/scrub.h>
/* The default backend's header ships whenever the subsystem is built, so the
 * installcheck gate requires this file to include it -- a header named in
 * HDRS and included by nothing passes that gate as loudly as one a consumer
 * exercises. It declares a type and one function over `persist.h`'s own
 * types and pulls in no POSIX of its own, so including it costs a consumer
 * that never calls it exactly nothing. */
#ifdef FZN_PERSIST_FILE_ON
#include <fuzznet/persist/persist_file.h>
#include <fuzznet/persist/file_names.h>
#include <fuzznet/persist/start_rows.h>
#endif
#ifdef FZN_SPOOL_FILE_ON
#include <fuzznet/spool/spool_file.h>
#include <fuzznet/node/shelf.h>
#include <fuzznet/node/files.h>
#include <fuzznet/file_catalog/file_catalog.h>
#include <fuzznet/file_catalog/version.h>
#include <fuzznet/file_catalog/sync.h>
#include <fuzznet/file_catalog/journal.h>
#include <fuzznet/cli/catalog_cli.h>
#include <fuzznet/cli/tr.h>
#include <fuzznet/node/stickers.h>
#include <fuzznet/node/stickers_binary.h>
#endif
#ifdef FZN_CLAIM_FILE_ON
#include <fuzznet/claim/claim_file.h>
#endif
#ifdef FZN_CAPTURE_RUN_ON
#include <fuzznet/log/capture_run.h>
#endif
#ifdef FZN_LOG_FILE_ON
#include <fuzznet/log/logger.h>
#include <fuzznet/log/gather.h>
#endif
#ifdef FZN_LOG_PACK_ON
#include <fuzznet/log/copy.h>
#include <fuzznet/log/pack.h>
#include <fuzznet/node/log_buckets.h>
#include <fuzznet/node/pieces.h>
#include <fuzznet/node/piece_buckets.h>
#endif
#ifdef FZN_RECORD_STORE_FILE_ON
#include <fuzznet/record/store_file.h>
#include <fuzznet/node/mend.h>
#include <fuzznet/node/fork_follow.h>
#include <fuzznet/node/twin.h>
#endif
#include <fuzznet/node/journal_lost.h>
#include <fuzznet/node/journal_place.h>
#include <fuzznet/node/message_keys.h>
#include <fuzznet/node/journal.h>
#include <fuzznet/node/opjournal.h>
#include <fuzznet/messages/line.h>
#include <fuzznet/messages/attachment.h>
#include <fuzznet/messages/names.h>
#include <fuzznet/messages/reply.h>
#include <fuzznet/search/words.h>
#include <fuzznet/search/search.h>
#include <fuzznet/node/search.h>
#include <fuzznet/node/search_binary.h>
#include <fuzznet/node/catalog_search.h>
#include <fuzznet/node/offer.h>
#include <fuzznet/search/remote.h>
#include <fuzznet/search/filter.h>
#include <fuzznet/net/ports.h>
#include <fuzznet/node/library_log.h>
#include <fuzznet/node/file_holds.h>
#include <fuzznet/node/attachments.h>
#include <fuzznet/node/records.h>
#include <fuzznet/node/duplicates.h>
#include <fuzznet/node/objects.h>
#include <fuzznet/node/objects_binary.h>
#include <fuzznet/node/task.h>
#include <fuzznet/node/tasks.h>
#include <fuzznet/node/word.h>
#include <fuzznet/node/tasks_binary.h>
#include <fuzznet/node/hostup.h>
#include <fuzznet/node/hostup_user.h>
#include <fuzznet/node/load_watch.h>
#include <fuzznet/node/ring.h>
#include <fuzznet/node/machine_load.h>
#include <fuzznet/node/nvidia_load.h>
#include <fuzznet/node/login1.h>
#include <fuzznet/node/metered.h>
#include <fuzznet/node/root_index.h>
#include <fuzznet/node/netman.h>
#include <fuzznet/node/wake.h>
#include <fuzznet/node/wake_words.h>
#include <fuzznet/node/alarms.h>
#include <fuzznet/node/named.h>
#include <fuzznet/wire/drawable.h>
#include <fuzznet/node/rrpc_binary.h>
#include <fuzznet/node/decisions.h>
#include <fuzznet/node/decisions_binary.h>
#include <fuzznet/node/invite.h>
#include <fuzznet/node/visit.h>
#include <fuzznet/node/presets.h>
#include <fuzznet/node/votes.h>
#include <fuzznet/local/client_config.h>
#include <fuzznet/node/stage.h>
#include <fuzznet/node/permit.h>
#include <fuzznet/node/responsible.h>
#include <fuzznet/node/sibling_turn.h>
#include <fuzznet/messages/messages.h>
#include <fuzznet/node/messages.h>
#include <fuzznet/node/messages_binary.h>
#include <fuzznet/node/contacts_binary.h>
#include <fuzznet/node/groups_binary.h>
#include <fuzznet/node/asked.h>
#include <fuzznet/node/round_parts.h>
#include <fuzznet/node/apply.h>
#include <fuzznet/node/settings.h>
#include <fuzznet/node/siblings.h>
#include <fuzznet/node/heard.h>
#include <fuzznet/node/last_way.h>
#include <fuzznet/node/person_picture.h>
#include <fuzznet/node/person_name.h>
#include <fuzznet/node/asker_room.h>
#include <fuzznet/node/group_code.h>
#include <fuzznet/node/contact_meet.h>
#include <fuzznet/node/events.h>
#include <fuzznet/node/routing.h>
#include <fuzznet/node/contact_devices.h>
#include <fuzznet/node/contact_card.h>
#include <fuzznet/node/contact_request.h>
#include <fuzznet/node/group_act.h>
#include <fuzznet/node/group_log.h>
#include <fuzznet/node/scratch.h>
#include <fuzznet/node/group_line.h>
#include <fuzznet/node/group_lines.h>
#include <fuzznet/node/streams.h>
#include <fuzznet/node/catalog.h>
#include <fuzznet/node/library_binary.h>
#include <fuzznet/node/space.h>
#include <fuzznet/node/file_refs.h>
#include <fuzznet/node/asks.h>
#include <fuzznet/node/talk.h>
#include <fuzznet/node/state_dir.h>
#include <fuzznet/node/apart.h>
#include <fuzznet/node/handover.h>
#include <fuzznet/node/relay.h>
#include <fuzznet/node/holdings.h>
#include <fuzznet/node/buckets.h>
#include <fuzznet/node/reconcile.h>
#include <fuzznet/node/types.h>
#include <fuzznet/location/location.h>
#include <fuzznet/location/geo.h>
#include <fuzznet/location/tpv.h>
#include <fuzznet/location/gpsd.h>
#include <fuzznet/sticker/pack.h>
#ifdef FZN_CLI_ON
#include <fuzznet/cli/cli.h>
#include <fuzznet/node/daemon.h>
#endif
#include <fuzznet/chain/revocation.h>
#include <fuzznet/chunk/reassembly.h>
#include <fuzznet/chunk/split.h>
#include <fuzznet/chunk/erasure.h>
#include <fuzznet/constant_time/constant_time.h>
#include <fuzznet/frame/freshness.h>
#include <fuzznet/local/peer.h>
#include <fuzznet/local/vocabulary.h>
#include <fuzznet/local/line.h>
#include <fuzznet/local/socket.h>
#include <fuzznet/local/escape.h>
#include <fuzznet/local/estate.h>
#include <fuzznet/hex/hex.h>
#include <fuzznet/hex/base32.h>
#include <fuzznet/local/client.h>
#include <fuzznet/local/rpc.h>
#include <fuzznet/cli/node_cli.h>
#include <fuzznet/cli/deploy.h>
#include <fuzznet/cli/task_cli.h>
#include <fuzznet/term/term_gfx.h>
#include <fuzznet/term/sticker_draw.h>
#include <fuzznet/term/png_decode.h>
#include <fuzznet/term/jpeg_decode.h>
#include <fuzznet/term/sent_smaller.h>
#include <fuzznet/term/miniz_export.h>
#include <fuzznet/local/rpc_types.h>
#include <fuzznet/local/rpc_err.h>
#include <fuzznet/local/rpc_capability.h>
#include <fuzznet/local/rpc_limits.h>
#include <fuzznet/local/rpc_encoding.h>
#include <fuzznet/local/rpc_compat.h>
#include <fuzznet/local/per_thread.h>
#include <fuzznet/local/rpc_sticker_read.h>
#include <fuzznet/local/rpc_media.h>
#include <fuzznet/local/call_sound.h>
#include <fuzznet/local/deploy.h>
#include <fuzznet/local/notes_out.h>
#include <fuzznet/local/rpc_binary.h>
#include <fuzznet/net/udp.h>
#include <fuzznet/net/own_address.h>
#include <fuzznet/media/ulaw.h>
#include <fuzznet/media/jitter.h>
#include <fuzznet/media/conceal.h>
#include <fuzznet/media/screen.h>
#include <fuzznet/media/tags.h>
#include <fuzznet/media/analysis.h>
#include <fuzznet/media/decode.h>
#include <fuzznet/media/fingerprint.h>
#include <fuzznet/media/picture_print.h>
#include <fuzznet/media/picture_part.h>
#include <fuzznet/media/av.h>
#include <fuzznet/media/voice.h>
#include <fuzznet/media/voice_decode.h>
#include <fuzznet/media/voice_speed.h>
#include <fuzznet/media/placeless.h>
#include <fuzznet/net/bearer.h>
#include <fuzznet/net/stream.h>
#include <fuzznet/node/verify_memo.h>
#include <fuzznet/node/sessions.h>
#include <fuzznet/node/fresh.h>
#include <fuzznet/node/call_link.h>
#include <fuzznet/node/live.h>
#include <fuzznet/node/reach.h>
#include <fuzznet/node/rate.h>
#include <fuzznet/node/metric.h>
#include <fuzznet/node/guard.h>
#include <fuzznet/node/unheard.h>
#include <fuzznet/node/newcomer.h>
#include <fuzznet/wire/session_frame.h>
#include <fuzznet/persist/cache.h>
#include <fuzznet/persist/delta.h>
#include <fuzznet/node/pressure.h>
#include <fuzznet/record/store_held.h>
#include <fuzznet/device/device.h>
#include <fuzznet/node/node.h>
#include <fuzznet/node/local.h>
#include <fuzznet/node/remote.h>
#include <fuzznet/node/serve.h>
#include <fuzznet/node/replies.h>
#include <fuzznet/node/provision.h>
#include <fuzznet/node/caller.h>
#include <fuzznet/fault/fault.h>
#include <fuzznet/node/meter.h>
#include <fuzznet/node/meter_binary.h>
#include <fuzznet/node/rule_load.h>
#include <fuzznet/node/rule_budget.h>
#include <fuzznet/node/sync_load.h>
#include <fuzznet/node/log_list.h>
#include <fuzznet/node/clocks.h>
#include <fuzznet/node/ages.h>
#include <fuzznet/node/drafts.h>
#include <fuzznet/node/visited.h>
#include <fuzznet/node/backup_file.h>
#include <fuzznet/node/clocks_binary.h>
#include <fuzznet/node/schema.h>
#include <fuzznet/node/auth.h>
#include <fuzznet/node/challenge_mschap.h>
#include <fuzznet/state/schema.h>
#include <fuzznet/node/peer_persist.h>
#include <fuzznet/node/identity.h>
#include <fuzznet/node/pair.h>
#include <fuzznet/node/admin.h>
#include <fuzznet/node/revoke.h>
#include <fuzznet/node/roots.h>
#include <fuzznet/node/trusted.h>
#include <fuzznet/node/contact_check.h>
#include <fuzznet/node/power.h>
#include <fuzznet/node/way.h>
#include <fuzznet/node/tcp_way.h>
#include <fuzznet/node/schema_files.h>
#include <fuzznet/node/spare.h>
#include <fuzznet/node/secret.h>
#include <fuzznet/node/client.h>
#include <fuzznet/node/rule.h>
#include <fuzznet/node/roster.h>
#include <fuzznet/node/succession.h>
#include <fuzznet/chain/root_log.h>
#include <fuzznet/chain/succession.h>
#include <fuzznet/chain/trusted_set.h>
#include <fuzznet/session/aead.h>
#include <fuzznet/session/commitment.h>
#include <fuzznet/session/random.h>
#include <fuzznet/record/journal.h>
#include <fuzznet/record/ledger.h>
#include <fuzznet/log/log.h>
#include <fuzznet/record/record.h>
#include <fuzznet/tree/tree.h>
#include <fuzznet/link/link.h>
#include <fuzznet/sched/sched.h>
#include <fuzznet/record/sync.h>
#include <fuzznet/record/bucket_sum.h>
#include <fuzznet/record/exchange.h>
#include <fuzznet/state/state.h>
#include <fuzznet/state/scope.h>
#include <fuzznet/state/setting.h>
#include <fuzznet/notes/note.h>
#include <fuzznet/notes/text.h>
#include <fuzznet/notes/store.h>
#include <fuzznet/notes/view.h>
#include <fuzznet/notes/author.h>
#include <fuzznet/notes/purge.h>
#include <fuzznet/notes/import.h>
#include <fuzznet/notes/sync.h>
#include <fuzznet/notes/share.h>
#include <fuzznet/notes/received.h>
#include <fuzznet/log/capture.h>
#include <fuzznet/log/entry.h>
#include <fuzznet/log/ring.h>
#include <fuzznet/log/retain.h>
#include <fuzznet/log/thin.h>
#include <fuzznet/pim/content_line.h>
#include <fuzznet/pim/recur.h>
#include <fuzznet/pim/tz.h>
#include <fuzznet/pim/item.h>
#include <fuzznet/pim/person.h>
#include <fuzznet/pim/event.h>
#include <fuzznet/pim/ical.h>
#include <fuzznet/pim/task.h>
#include <fuzznet/pim/alarm.h>
#include <fuzznet/pim/mail.h>
#include <fuzznet/pim/item_lines.h>
#include <fuzznet/log/cause.h>
#include <fuzznet/log/view.h>
#include <fuzznet/node/received.h>
#include <fuzznet/node/members.h>
#include <fuzznet/node/opening.h>
#include <fuzznet/node/ring_held.h>
#include <fuzznet/contact/contact.h>
#include <fuzznet/node/groups.h>
#include <fuzznet/log/rules.h>
#include <fuzznet/node/notes.h>
#include <fuzznet/trust/trust.h>
#include <fuzznet/session/random_system.h>
#include <fuzznet/version/version.h>
#include <fuzznet/wire/relay.h>
#include <fuzznet/wire/status.h>
#include <fuzznet/wire/cmd.h>
#include <fuzznet/wire/seal.h>
#include <fuzznet/wire/level.h>
#include <fuzznet/wire/json_walk.h>
#else
#include "chain/chain.h"
#include "chain/manifest.h"
#include "chain/authz.h"
#include "chain/chain_store.h"
#include "chain/service.h"
#include "claim/claim.h"
#include "record/store.h"
#include "facet/facet.h"
#include "facet/codec.h"
#include "chain/memo.h"
#include "admit/admit.h"
#include "catalog/catalog.h"
#include "catalog/retention.h"
#include "catalog/sweep.h"
#include "catalog/copy.h"
#include "catalog/filing.h"
#include "catalog/purge.h"
#include "catalog/shard.h"
#include "catalog/materialise.h"
#include "catalog/source.h"
#include "catalog/index.h"
#include "qr/qr.h"
#include "qr/decode.h"
#if defined(FZN_CLI_ON)
#include "cli/qr_print.h"
#include "cli/log_print.h"
#include "cli/sync_print.h"
#include "cli/journal_print.h"
#include "cli/sweep_print.h"
#include "cli/transfer_print.h"
#include "cli/capability_print.h"
#include "cli/state_print.h"
#include "cli/revocation_print.h"
#include "cli/authz_print.h"
#include "cli/provision_print.h"
#include "cli/trust_print.h"
#include "cli/link_print.h"
#include "cli/peer_print.h"
#include "cli/manifest_print.h"
#include "cli/ledger_print.h"
#include "cli/replay_print.h"
#include "cli/reasm_print.h"
#include "cli/sched_print.h"
#include "cli/claim_print.h"
#include "cli/prekey_print.h"
#include "cli/persist_print.h"
#include "cli/relay_print.h"
#include "cli/store_print.h"
#endif
#include "blob/blob.h"
#include "blob/levels.h"
#include "ratchet/ratchet.h"
#include "prekey/prekey.h"
#include "provision/provision.h"
#include "roster/roster.h"
#include "disclose/disclose.h"
#include "session/agree.h"
#include "session/session.h"
#include "session/box.h"
#include "persist/file_time.h"
#include "persist/persist.h"
#include "spool/spool.h"
#include "spool/plan.h"
#include "spool/message.h"
#include "spool/transfer.h"
#include "spool/scrub.h"
#ifdef FZN_PERSIST_FILE_ON
#include "persist/persist_file.h"
#include "persist/file_names.h"
#include "persist/start_rows.h"
#endif
#ifdef FZN_SPOOL_FILE_ON
#include "spool/spool_file.h"
#include "node/shelf.h"
#include "node/files.h"
#include "file_catalog/file_catalog.h"
#include "file_catalog/version.h"
#include "file_catalog/sync.h"
#include "file_catalog/journal.h"
#include "cli/catalog_cli.h"
#include "cli/tr.h"
#include "node/stickers.h"
#include "node/stickers_binary.h"
#endif
#ifdef FZN_CLAIM_FILE_ON
#include "claim/claim_file.h"
#endif
#ifdef FZN_CAPTURE_RUN_ON
#include "log/capture_run.h"
#endif
#ifdef FZN_LOG_FILE_ON
#include "log/logger.h"
#include "log/gather.h"
#endif
#ifdef FZN_LOG_PACK_ON
#include "log/copy.h"
#include "log/pack.h"
#include "node/log_buckets.h"
#include "node/pieces.h"
#include "node/piece_buckets.h"
#endif
#ifdef FZN_RECORD_STORE_FILE_ON
#include "record/store_file.h"
#endif
#include "node/journal_lost.h"
#include "node/journal_place.h"
#include "node/message_keys.h"
#include "node/journal.h"
#include "node/opjournal.h"
#include "messages/line.h"
#include "messages/attachment.h"
#include "messages/names.h"
#include "messages/reply.h"
#include "search/words.h"
#include "search/search.h"
#include "node/search.h"
#include "node/search_binary.h"
#include "node/catalog_search.h"
#include "node/offer.h"
#include "search/remote.h"
#include "net/ports.h"
#include "node/library_log.h"
#include "node/file_holds.h"
#include "node/attachments.h"
#include "node/records.h"
#include "node/duplicates.h"
#include "node/objects.h"
#include "node/objects_binary.h"
#include "node/task.h"
#include "node/tasks.h"
#include "node/word.h"
#include "node/tasks_binary.h"
#include "node/hostup.h"
#include "node/hostup_user.h"
#include "node/machine_load.h"
#include "node/wake.h"
#include "node/wake_words.h"
#include "node/alarms.h"
#include "node/named.h"
#include "wire/drawable.h"
#include "node/rrpc_binary.h"
#include "node/decisions.h"
#include "node/invite.h"
#include "node/visit.h"
#include "node/presets.h"
#include "node/votes.h"
#include "local/client_config.h"
#include "node/stage.h"
#include "node/permit.h"
#include "node/responsible.h"
#include "node/sibling_turn.h"
#include "messages/messages.h"
#include "node/messages.h"
#include "node/messages_binary.h"
#include "node/contacts_binary.h"
#include "node/groups_binary.h"
#include "node/asked.h"
#include "node/round_parts.h"
#include "node/apply.h"
#include "node/settings.h"
#include "node/siblings.h"
#include "node/heard.h"
#include "node/events.h"
#include "node/routing.h"
#include "node/contact_devices.h"
#include "node/contact_card.h"
#include "node/contact_request.h"
#include "node/group_act.h"
#include "node/group_log.h"
#include "node/scratch.h"
#include "node/group_line.h"
#include "node/group_lines.h"
#include "node/streams.h"
#include "node/catalog.h"
#include "node/library_binary.h"
#include "node/space.h"
#include "node/file_refs.h"
#include "node/asks.h"
#include "node/talk.h"
#include "node/state_dir.h"
#include "node/apart.h"
#include "node/handover.h"
#include "node/relay.h"
#include "node/holdings.h"
#include "node/buckets.h"
#include "node/reconcile.h"
#include "node/types.h"
#include "location/location.h"
#include "location/geo.h"
#include "location/tpv.h"
#include "location/gpsd.h"
#include "sticker/pack.h"
#ifdef FZN_CLI_ON
#include "cli/cli.h"
#include "node/daemon.h"
#endif
#include "chain/revocation.h"
#include "chunk/reassembly.h"
#include "chunk/split.h"
#include "chunk/erasure.h"
#include "constant_time/constant_time.h"
#include "frame/freshness.h"
#include "local/peer.h"
#include "local/vocabulary.h"
#include "local/line.h"
#include "local/socket.h"
#include "local/escape.h"
#include "local/estate.h"
#include "hex/hex.h"
#include "hex/base32.h"
#include "local/rpc.h"
#include "cli/node_cli.h"
#include "cli/deploy.h"
#include "cli/task_cli.h"
#include "term/term_gfx.h"
#include "term/sticker_draw.h"
#include "term/png_decode.h"
#include "term/jpeg_decode.h"
#include "term/sent_smaller.h"
#include "term/miniz_export.h"
#include "local/rpc_types.h"
#include "local/rpc_err.h"
#include "local/rpc_capability.h"
#include "local/rpc_limits.h"
#include "local/rpc_encoding.h"
#include "local/rpc_compat.h"
#include "local/per_thread.h"
#include "local/rpc_sticker_read.h"
#include "local/rpc_media.h"
#include "local/call_sound.h"
#include "local/rpc_binary.h"
#include "net/udp.h"
#include "net/own_address.h"
#include "media/ulaw.h"
#include "media/jitter.h"
#include "media/conceal.h"
#include "media/screen.h"
#include "media/tags.h"
#include "media/analysis.h"
#include "media/decode.h"
#include "media/fingerprint.h"
#include "media/picture_print.h"
#include "media/picture_part.h"
#include "media/voice.h"
#include "media/voice_decode.h"
#include "media/voice_speed.h"
#include "media/placeless.h"
#include "net/bearer.h"
#include "node/verify_memo.h"
#include "node/sessions.h"
#include "node/fresh.h"
#include "node/call_link.h"
#include "node/live.h"
#include "node/reach.h"
#include "node/rate.h"
#include "node/metric.h"
#include "node/guard.h"
#include "node/unheard.h"
#include "node/newcomer.h"
#include "wire/session_frame.h"
#include "persist/cache.h"
#include "persist/delta.h"
#include "node/pressure.h"
#include "record/store_held.h"
#include "device/device.h"
#include "node/node.h"
#include "node/local.h"
#include "node/remote.h"
#include "node/serve.h"
#include "node/replies.h"
#include "node/provision.h"
#include "node/roots.h"
#include "node/roster.h"
#include "node/succession.h"
#include "chain/root_log.h"
#include "chain/succession.h"
#include "chain/trusted_set.h"
#include "session/aead.h"
#include "session/commitment.h"
#include "session/random.h"
#include "record/journal.h"
#include "record/ledger.h"
#include "log/log.h"
#include "record/record.h"
#include "tree/tree.h"
#include "link/link.h"
#include "sched/sched.h"
#include "record/sync.h"
#include "record/bucket_sum.h"
#include "record/exchange.h"
#include "state/state.h"
#include "state/scope.h"
#include "state/setting.h"
#include "notes/note.h"
#include "notes/text.h"
#include "notes/store.h"
#include "notes/view.h"
#include "notes/author.h"
#include "notes/purge.h"
#include "notes/import.h"
#include "notes/sync.h"
#include "notes/share.h"
#include "notes/received.h"
#include "log/capture.h"
#include "log/entry.h"
#include "log/ring.h"
#include "log/retain.h"
#include "log/thin.h"
#include "pim/content_line.h"
#include "pim/recur.h"
#include "pim/tz.h"
#include "pim/item.h"
#include "pim/person.h"
#include "pim/event.h"
#include "pim/ical.h"
#include "pim/task.h"
#include "pim/alarm.h"
#include "pim/mail.h"
#include "pim/item_lines.h"
#include "log/cause.h"
#include "log/view.h"
#include "node/received.h"
#include "node/members.h"
#include "node/opening.h"
#include "node/ring_held.h"
#include "contact/contact.h"
#include "node/groups.h"
#include "log/rules.h"
#include "node/notes.h"
#include "trust/trust.h"
#include "session/random_system.h"
#include "version/version.h"
#include "wire/bytes.h"
#include "wire/relay.h"
#include "wire/status.h"
#include "wire/cmd.h"
#include "wire/seal.h"
#include "wire/level.h"
#include "wire/json_walk.h"
#endif

/* The optional Monocypher bindings, which `install` puts in the tree
 * alongside the rest.
 *
 * They are here because the HDRS check above them found them missing: with
 * the bindings built, `make installcheck` refused, saying it would "pass
 * whatever those headers did". It was right. Two headers were installable and
 * unverifiable, in the configuration that is hardest to notice because the
 * default build never produces it.
 *
 * THE INCLUDES ARE UNCONDITIONAL AND THE USE BELOW IS NOT, which is the
 * point rather than an inconsistency. None of these three headers includes
 * <monocypher.h> -- they declare vtables over this library's own types --
 * so they compile in the arrangement that has no Monocypher at all, and
 * that is the arrangement in which they most need checking: they ship
 * whether or not the consumer has the primitive, and a header nobody can
 * compile without a dependency it does not name is the fault this whole
 * target exists to find. Guarding the includes as well as the use put them
 * back out of reach of the only arm that could have caught it -- the HDRS
 * check greps this file for a NAME, so a mention inside a dead #ifdef
 * satisfied it and proved nothing.
 *
 * What still needs the define is the reference to the vtable OBJECTS, which
 * needs them linked. */
#ifdef FZN_CONSUMER_INSTALLED
#include <fuzznet/chain/sign_monocypher.h>
#include <fuzznet/session/hash_monocypher.h>
#include <fuzznet/session/aead_monocypher.h>
#include <fuzznet/session/agree_monocypher.h>
#include <fuzznet/node/password_monocypher.h>
#else
#include "chain/sign_monocypher.h"
#include "session/hash_monocypher.h"
#include "session/aead_monocypher.h"
#include "session/agree_monocypher.h"
#include "node/password_monocypher.h"
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int always_good(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg,
                       size_t msg_len, const uint8_t sig[FZN_SIG_LEN])
{
	(void)ctx;
	(void)pubkey;
	(void)msg;
	(void)msg_len;
	(void)sig;
	return 1;
}

/* A mixing function and a toy AEAD, so the blob path below can be exercised
 * rather than merely compiled. Neither is cryptography and neither pretends
 * to be -- blob/test/blob_test.c is where the properties are checked. What
 * this file asks is narrower and is the thing an installed header can get
 * wrong: that the declarations, the constants and the sources agree, and
 * that a consumer holding only the installed prefix can call them. */
static int consumer_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in,
                         size_t in_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	(void)ctx;
	h ^= (uint64_t)out_len;
	h *= 0x100000001b3ull;
	for (i = 0; i < in_len; i++) {
		h ^= in[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < out_len; i++) {
		h ^= (uint64_t)i + 0x9e3779b97f4a7c15ull;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 32);
	}
	return 1;
}

/* Record identity for `fzn_revocation_admit`, over the same seam every other
 * hash in this consumer uses. */
static const fzn_hash_ops_t CONSUMER_HASH = { consumer_hash, NULL };

/* A counting source. A consumer would use `fzn_random_system_init`; this file
 * is checking that the HEADERS compose from outside the tree, so it supplies
 * its own rather than depending on a platform backend being present. It is
 * not entropy and does not pretend to be -- what it exercises is that a
 * consumer can fill the seam at all. */
static unsigned consumer_counter;

static int consumer_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)(consumer_counter * 97u + i * 13u + 5u);
	consumer_counter++;
	return 1;
}

static int consumer_seal(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN],
                         const uint8_t nonce[FZN_AEAD_NONCE_LEN], const uint8_t *aad,
                         size_t aad_len, uint8_t *text, size_t text_len,
                         uint8_t tag[FZN_AEAD_TAG_LEN])
{
	size_t i;

	(void)ctx;
	(void)aad;
	(void)aad_len;
	for (i = 0; i < text_len; i++)
		text[i] = (uint8_t)(text[i] ^ key[i % FZN_AEAD_KEY_LEN] ^ nonce[i % FZN_AEAD_NONCE_LEN]);
	for (i = 0; i < FZN_AEAD_TAG_LEN; i++)
		tag[i] = (uint8_t)(key[i] ^ nonce[i] ^ (uint8_t)text_len);
	return 1;
}

static int consumer_open(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN],
                         const uint8_t nonce[FZN_AEAD_NONCE_LEN], const uint8_t *aad,
                         size_t aad_len, uint8_t *text, size_t text_len,
                         const uint8_t tag[FZN_AEAD_TAG_LEN])
{
	uint8_t want[FZN_AEAD_TAG_LEN];
	size_t i;

	(void)ctx;
	(void)aad;
	(void)aad_len;
	for (i = 0; i < FZN_AEAD_TAG_LEN; i++)
		want[i] = (uint8_t)(key[i] ^ nonce[i] ^ (uint8_t)text_len);
	if (memcmp(want, tag, FZN_AEAD_TAG_LEN) != 0)
		return 0;
	for (i = 0; i < text_len; i++)
		text[i] = (uint8_t)(text[i] ^ key[i % FZN_AEAD_KEY_LEN] ^ nonce[i % FZN_AEAD_NONCE_LEN]);
	return 1;
}

/* A toy key agreement: commutative, which is the one property the block below
 * asserts. Not Diffie-Hellman -- a consumer supplies the real thing, and
 * session/test/agree_monocypher_test.c exercises X25519 behind this seam. */
static int consumer_public_of(void *ctx, uint8_t out[FZN_AGREE_PUBLIC_LEN],
                              const uint8_t secret[FZN_AGREE_SECRET_LEN])
{
	unsigned i;

	(void)ctx;
	for (i = 0; i < FZN_AGREE_PUBLIC_LEN; i++)
		out[i] = (uint8_t)(secret[i] ^ 0x3cu);
	return 1;
}

static int consumer_agree(void *ctx, uint8_t out[FZN_AGREE_SHARED_LEN],
                          const uint8_t secret[FZN_AGREE_SECRET_LEN],
                          const uint8_t peer[FZN_AGREE_PUBLIC_LEN])
{
	unsigned i;

	(void)ctx;
	/* Commutative because `peer` is the other side's secret xored with a
	 * constant, so undoing it before combining gives both sides the same
	 * answer. */
	for (i = 0; i < FZN_AGREE_SHARED_LEN; i++)
		out[i] = (uint8_t)(secret[i] ^ (peer[i] ^ 0x3cu));
	return 1;
}

/* The signing half. A consumer that builds a record or mints a hop needs one,
 * and the installed headers are what this file exercises. */
static int always_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t msg_len)
{
	uint32_t acc = 0x9e3779b9u;
	size_t i;

	(void)ctx;
	for (i = 0; i < msg_len; i++)
		acc = (acc * 31u) + msg[i];
	for (i = 0; i < FZN_SIG_LEN; i++)
		sig[i] = (uint8_t)(acc >> ((i % 4u) * 8u));
	return 1;
}

/* WHERE A FAILURE SAYS WHAT IT WAS.
 *
 * Each check used to `return` its own small integer and the exit status was
 * the whole report, so reading a failure meant finding that number in this
 * file. The number is better on stderr: it costs nothing, it can carry the
 * LINE as well, and the arrangement that failed is already printed by the
 * Makefile above it.
 *
 * The codes are unchanged and still identify a check -- 174 of them, reused
 * where sites belong to one check. What changed is that they are printed
 * rather than encoded in eight bits of exit status, which also retires the
 * edge the previous comment here was about: a 256th code would have exited
 * 0 and reported a pass. That is now impossible rather than distant, and it
 * is a side effect of the change and not its reason.
 *
 * Returns 1 for every failure, because `make` asks only whether this
 * process failed and the detail it used to encode is now in the output. */
#define FAIL(code)                                                             \
	do {                                                                   \
		fprintf(stderr, "consumer_check: failed check %d, line %d\n",  \
		        (code), __LINE__);                                     \
		return 1;                                                      \
	} while (0)

static void count_told(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text)
{
	(void)level;
	(void)subsystem;
	(void)text;
	(*(unsigned *)ctx)++;
}

int main(void)
{
	uint8_t hop_bytes[FZN_HOP_LEN];
	fzn_sign_ops_t sign = { always_good, always_sign, NULL };
	fzn_replay_entry_t window_storage[4];
	fzn_replay_window_t window;
	fzn_revocation_store_t store = { 0 };
	fzn_revocation_t store_storage[4];
	fzn_chain_hop_t hop;
	fzn_chain_t chain;
	fzn_split_t plan;
	uint8_t root[FZN_PUBKEY_LEN], nonce[FZN_NONCE_LEN];
	fzn_cap_id_t cap;
	uint8_t equal_a[4] = { 0 }, equal_b[4] = { 0 };

	memset(root, 0x01, sizeof(root));
	memset(cap.b, 0x02, sizeof(cap.b));
	memset(nonce, 0x03, sizeof(nonce));

	if (!fzn_ct_memeq(equal_a, equal_b, sizeof(equal_a)))
		FAIL(1);

	/* A LOG GIVEN TO THE CLIENTS IS TOLD of a call that fails, in a build that
	 * defines nothing the manifest does not name: compiled out, a consumer set
	 * one and heard nothing (sec 1836). */
#ifndef FZN_RPC_LOG_OFF
	{
		static fzn_rpc_t client;
		const char *rest;
		size_t rest_len;
		unsigned told = 0;

		fzn_rpc_log_to(count_told, &told);
		fzn_rpc_init(&client);
		fzn_rpc_log_to(NULL, NULL);
		if (fzn_rpc_node(&client, "get", "identity", 8u, &rest, &rest_len) == FZN_RPC_OK || told != 1u)
			FAIL(574);
	}
#endif

	/* The version a consumer compiled against must be the one it linked.
	 * This is the comparison version.h asks every consumer to make at
	 * startup, made here so that the installed arrangement proves the
	 * function is reachable and answers -- an installed header declaring a
	 * function nothing calls would link fine and mean nothing. */
	/* The journal, reached through installed headers: a record's position
	 * is admitted, and admitting it twice is refused. An installed header
	 * declaring functions nothing calls would link and mean nothing. */
	{
		fzn_journal_t journal;
		fzn_journal_entry_t slots[2];
		uint8_t issuer[FZN_PUBKEY_LEN];

		memset(issuer, 0x77, sizeof(issuer));
		if (fzn_journal_init(&journal, slots, 2) != FZN_JOURNAL_OK)
			FAIL(30);
		/* FOLLOWING AN ISSUER IS A DECISION. Admitting no longer adopts
		 * one, so a consumer anchors first -- which is the step this
		 * file exists to show. */
		if (fzn_journal_anchor(&journal, issuer, 0, 0) != FZN_JOURNAL_OK)
			FAIL(30);
		if (fzn_journal_admit(&journal, issuer, 0, 1) != FZN_JOURNAL_OK)
			FAIL(31);
		if (fzn_journal_admit(&journal, issuer, 0, 1) != FZN_JOURNAL_ERR_DUPLICATE)
			FAIL(32);
		if (fzn_journal_next(&journal, issuer, 0) != 2)
			FAIL(33);
		{
			fzn_sync_position_t theirs;
			fzn_sync_request_t want;
			fzn_sync_plan_t sync_plan;

			memcpy(theirs.issuer, issuer, FZN_PUBKEY_LEN);
			theirs.stream = 0;
			theirs.received = 4;
			if (fzn_sync_plan_fetch(&journal, &theirs, 1, 8, &want, 1, &sync_plan) !=
			    FZN_SYNC_OK)
				FAIL(34);
			if (sync_plan.request_count != 1 || want.from != 2 || want.count != 3)
				FAIL(35);
		}
	}

	/* And the state layer: a value set, superseded by its own issuer, and
	 * refused to another's. Reached through installed headers. */
	{
		fzn_state_t st;
		fzn_state_entry_t slots[2];
		fzn_record_t r;
		fzn_sign_ops_t ops;
		uint8_t alice[FZN_PUBKEY_LEN], mallory[FZN_PUBKEY_LEN];
		uint8_t subject[FZN_SUBJECT_LEN];
		static uint8_t wire[FZN_RECORD_MAX_LEN];
		static const uint8_t body[] = "v";
		size_t wrote = 0;

		if (fzn_state_init(&st, slots, 2) != FZN_STATE_OK)
			FAIL(40);
		memset(&ops, 0, sizeof(ops));
		ops.sign = always_sign;
		memset(alice, 0x01, sizeof(alice));
		memset(mallory, 0x09, sizeof(mallory));
		memset(subject, 0x02, sizeof(subject));

		/* A RECORD IS BUILT, NOT FILLED IN. This block used to memset a
		 * struct and set its fields; a record is a view over the bytes
		 * its signature covers now, so a consumer signs one and opens
		 * it -- which is what this file exists to demonstrate. */
		if (fzn_record_sign(alice, subject, 0, 1, 1, NULL, 1, body, sizeof(body), &ops, wire,
		                    sizeof(wire), &wrote) != FZN_RECORD_OK)
			FAIL(41);
		if (fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(41);
		if (fzn_state_apply(&st, &r) != FZN_STATE_OK)
			FAIL(41);

		if (fzn_record_sign(alice, subject, 0, 1, 2, NULL, 1, body, sizeof(body), &ops, wire,
		                    sizeof(wire), &wrote) != FZN_RECORD_OK ||
		    fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(42);
		if (fzn_state_apply(&st, &r) != FZN_STATE_OK)
			FAIL(42);

		if (fzn_record_sign(alice, subject, 0, 1, 1, NULL, 1, body, sizeof(body), &ops, wire,
		                    sizeof(wire), &wrote) != FZN_RECORD_OK ||
		    fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(43);
		if (fzn_state_apply(&st, &r) != FZN_STATE_ERR_STALE)
			FAIL(43);

		if (fzn_record_sign(mallory, subject, 0, 1, 99, NULL, 1, body, sizeof(body), &ops, wire,
		                    sizeof(wire), &wrote) != FZN_RECORD_OK ||
		    fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(44);
		if (fzn_state_apply(&st, &r) != FZN_STATE_ERR_CONFLICT)
			FAIL(44);
		if (fzn_state_count(&st) != 1)
			FAIL(45);
	}

	/* Trust on first use, through installed headers: adopted once, and a
	 * second different root refused. */
	{
		fzn_trust_t anchor;
		uint8_t k1[FZN_PUBKEY_LEN], k2[FZN_PUBKEY_LEN];

		memset(k1, 0x31, sizeof(k1));
		memset(k2, 0x32, sizeof(k2));
		fzn_trust_init(&anchor);
		if (fzn_trust_root(&anchor) != NULL)
			FAIL(50);
		if (fzn_trust_adopt(&anchor, k1, 7) != FZN_TRUST_OK)
			FAIL(51);
		if (fzn_trust_adopt(&anchor, k2, 8) != FZN_TRUST_ERR_ANCHORED)
			FAIL(52);
		if (memcmp(fzn_trust_root(&anchor), k1, FZN_PUBKEY_LEN) != 0)
			FAIL(53);
	}

	/* The log, through installed headers: append past capacity, and the
	 * evicted sequence must answer GONE rather than merely absent. */
	{
		fzn_log_t lg;
		fzn_log_entry_t slots[2];
		fzn_record_t r;
		fzn_journal_t jr;
		fzn_journal_entry_t jslots[2];
		fzn_sign_ops_t ops;
		const fzn_log_entry_t *e;
		uint8_t who[FZN_PUBKEY_LEN], subject[FZN_SUBJECT_LEN];
		static uint8_t wire[FZN_RECORD_MAX_LEN];
		static const uint8_t b[] = "x";
		size_t wrote = 0;

		if (fzn_log_init(&lg, slots, 2) != FZN_LOG_OK)
			FAIL(60);
		if (fzn_journal_init(&jr, jslots, 2) != FZN_JOURNAL_OK)
			FAIL(60);
		memset(&ops, 0, sizeof(ops));
		ops.sign = always_sign;
		memset(who, 0x41, sizeof(who));
		memset(subject, 0, sizeof(subject));
		if (fzn_journal_anchor(&jr, who, 0, 0) != FZN_JOURNAL_OK)
			FAIL(60);

		for (uint64_t q = 1; q <= 3; q++) {
			if (fzn_record_sign(who, subject, 0, 1, q, NULL, 1, b, sizeof(b), &ops, wire,
			                    sizeof(wire), &wrote) != FZN_RECORD_OK ||
			    fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
				FAIL(61);
			if (fzn_log_append(&lg, &r) != FZN_LOG_OK)
				FAIL(61);
			if (fzn_journal_admit(&jr, who, 0, q) != FZN_JOURNAL_OK)
				FAIL(61);
		}
		/* GONE COMES FROM THE POSITION, so the journal is a parameter --
		 * a log alone cannot tell what retention removed from what never
		 * arrived. */
		if (fzn_log_get(&lg, &jr, who, 0, 1, &e) != FZN_LOG_ERR_GONE)
			FAIL(62);
		if (fzn_log_get(&lg, &jr, who, 0, 9, &e) != FZN_LOG_ERR_ABSENT)
			FAIL(63);
		if (fzn_log_dropped(&lg) != 1)
			FAIL(64);
	}

	/* The hop budget, through installed headers: an inflated claim must be
	 * clamped rather than believed. */
	{
		uint8_t hop_frame[64];
		uint8_t budget = 0;

		memset(hop_frame, 0, sizeof(hop_frame));
		hop_frame[0] = 1;
		hop_frame[1] = 255;
		if (fzn_relay_budget(hop_frame, sizeof(hop_frame), FZN_RELAY_MAX_HOPS,
		                     &budget) != FZN_RELAY_OK)
			FAIL(70);
		if (budget != FZN_RELAY_MAX_HOPS)
			FAIL(71);
		if (fzn_relay_spend(hop_frame, sizeof(hop_frame), FZN_RELAY_MAX_HOPS) !=
		    FZN_RELAY_OK)
			FAIL(72);
		if (hop_frame[1] != FZN_RELAY_MAX_HOPS - 1u)
			FAIL(73);
	}

	/* Link selection, through installed headers: two classes over the same
	 * two links must disagree, which is the property the module exists for. */
	{
		fzn_sched_candidate_t pair[2] = {
			{ 1, 10, 20, 150, 1500, 1 },
			{ 2, 10, 4000, 1, 1500, 1 },
		};
		fzn_class_t voice = { 200, 0, 0, 0, 10, 0 };
		fzn_class_t important = { 0, 50, 0, 0, 0, 100 };
		size_t pick = 99;

		if (fzn_sched_select(pair, 2, &voice, &pick) != FZN_SCHED_OK || pick != 0)
			FAIL(80);
		if (fzn_sched_select(pair, 2, &important, &pick) != FZN_SCHED_OK || pick != 1)
			FAIL(81);
	}

	/* Link tracking feeding link selection, through installed headers: a
	 * link that declared itself quick and measures slow must lose. */
	{
		fzn_link_table_t lt;
		fzn_link_entry_t rows[2];
		fzn_sched_candidate_t snap[2];
		fzn_class_t any = { 0, 0, 0, 0, 1, 0 };
		size_t pick = 99, n;

		if (fzn_link_table_init(&lt, rows, 2) != FZN_LINK_OK)
			FAIL(90);
		if (fzn_link_register(&lt, 1, 0, 10, 0, 1500) != FZN_LINK_OK)
			FAIL(91);
		if (fzn_link_register(&lt, 2, 0, 60, 0, 1500) != FZN_LINK_OK)
			FAIL(92);
		for (int k = 0; k < 40; k++) {
			if (fzn_link_observe_ack(&lt, 1, 5000, (uint64_t)k) != FZN_LINK_OK)
				FAIL(93);
		}
		{
			size_t dropped = 1;

			n = fzn_link_snapshot(&lt, snap, 2, &dropped);
			if (n != 2 || dropped != 0)
				FAIL(94);
		}
		if (fzn_sched_select(snap, n, &any, &pick) != FZN_SCHED_OK || pick != 1)
			FAIL(95);
	}

	if (fzn_version_number() != (unsigned long)FZN_VERSION_NUMBER)
		FAIL(20);
	if (strcmp(fzn_version_string(), FZN_VERSION_STRING) != 0)
		FAIL(21);

	if (fzn_split_plan(100, 8, &plan) != FZN_SPLIT_OK || plan.chunks != 13)
		FAIL(2);

	/*
	 * REASSEMBLY, WHICH THIS FILE HAS NEVER TOUCHED despite being one of
	 * the two halves a consumer takes from `chunk/`. The property walked
	 * is the one a consumer reaches by FORGETTING -- ignoring the return
	 * code and reading the range count as the answer.
	 *
	 * A plan for a message the table does not hold must be ABSENT and not
	 * OK-with-nothing, because OK with zero ranges reads as "I have every
	 * chunk". That is the fail-open direction, and a zeroed sender with id
	 * zero is the exact query that reaches a free slot -- release and
	 * expire both zero a slot, so no other query can.
	 */
	{
		fzn_reasm_t table;
		fzn_partial_t slot;
		uint8_t slot_bytes[64];
		uint8_t nobody[FZN_SENDER_LEN];
		fzn_reasm_range_t ranges[4];
		size_t range_count = 99u;

		memset(&slot, 0, sizeof(slot));
		memset(nobody, 0, sizeof(nobody));
		if (fzn_reasm_slot_init(&slot, slot_bytes, sizeof(slot_bytes)) != FZN_REASM_OK)
			FAIL(96);
		if (fzn_reasm_init(&table, &slot, 1u, 1u, 1000u) != FZN_REASM_OK)
			FAIL(97);
		if (fzn_reasm_plan_want(&table, nobody, 0u, 8u, ranges, 4u, &range_count)
		    != FZN_REASM_ERR_ABSENT)
			FAIL(98);
		/* And a bound a caller forgot is refused rather than read as no
		 * bound, which is `record/sync.h`'s rule that every planner in
		 * this library inherits. */
		if (fzn_reasm_plan_want(&table, nobody, 0u, 0u, ranges, 4u, &range_count)
		    != FZN_REASM_ERR_MALFORMED)
			FAIL(99);
	}

	/* The horizon is set beside the capacity, because they are two halves
	 * of one sizing decision: the window must hold what can arrive within
	 * the longest expiry it will accept. */
	if (fzn_replay_init(&window, window_storage, 4, 4000) != FZN_FRESH_OK)
		FAIL(3);
	if (fzn_replay_admit(&window, nonce, 2000, FZN_EXPIRY_REQUIRED, 1000) != FZN_FRESH_OK)
		FAIL(4);
	if (fzn_replay_admit(&window, nonce, 2000, FZN_EXPIRY_REQUIRED, 1000) !=
	    FZN_FRESH_ERR_REPLAY)
		FAIL(5);

	if (fzn_revocation_store_init(&store, store_storage, 4) != FZN_CHAIN_OK)
		FAIL(6);

	/* A REAL HOP, MINTED AND OPENED. This used to point `signed_region` at
	 * the literal "a signed region" while filling the fields separately --
	 * which demonstrated to every consumer reading this file exactly the
	 * shape that made a captured signature reusable with rewritten fields.
	 * A hop is a view over the bytes its signature covers now, so there is
	 * no separate set of fields to disagree. */
	{
		uint8_t grantee[FZN_PUBKEY_LEN];

		memset(grantee, 0x09, sizeof(grantee));
		if (fzn_chain_mint(root, grantee, &cap, 100, FZN_NO_EXPIRY, 0, &sign,
		                   hop_bytes) != FZN_CHAIN_OK)
			FAIL(7);
		if (fzn_hop_open(hop_bytes, FZN_HOP_LEN, &hop) != FZN_CHAIN_OK)
			FAIL(7);
	}

	if (fzn_chain_verify(&hop, 1, root, &cap, 2000, &sign, &store, NULL, &chain) != FZN_CHAIN_OK)
		FAIL(7);
	if (chain.hop_count != 1)
		FAIL(8);

	/* REVOCATION, END TO END, AND THIS FILE COULD NOT SEE IT BEFORE.
	 *
	 * `installcheck` guarantees coverage at HEADER granularity: it refuses
	 * when an installed header is not named here, and a header that IS
	 * named passes as loudly whether the functions it declares are called
	 * or not. `chain/revocation.h` was included and nothing in it was
	 * called except `fzn_revocation_store_init`, so the consumer-facing
	 * gate could not see a change to the revocation API at all. Measured:
	 * giving `fzn_revocation_covers` a bogus extra parameter left
	 * `make installcheck` at exit 0 while `make test` failed with 15
	 * errors -- the gate whose whole job is to catch a break a consumer
	 * would hit was the one that missed it.
	 *
	 * So the sequence a consumer actually performs is performed: issue a
	 * record, open it, ask before, admit, ask after, and hand the store to
	 * the verifier. Each step's arity and types are now the consumer's
	 * problem, which is the only way this gate can have an opinion. */
	{
		uint8_t rev_bytes[FZN_REVOCATION_LEN];
		uint8_t grantee[FZN_PUBKEY_LEN];
		fzn_revocation_record_t rec;

		memset(grantee, 0x09, sizeof(grantee));
		if (fzn_revocation_issue(root, &cap, grantee, 1500, 0u, NULL, &sign, rev_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(100);
		if (fzn_revocation_open(rev_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(101);
		if (fzn_revocation_covers(&store, fzn_revocation_issuer(rec),
		                          fzn_revocation_capability(rec),
		                          fzn_revocation_grantee(rec)) != 0)
			FAIL(102);
		if (fzn_revocation_admit(&store, fzn_revocation_offer_root(rec), root, &sign, &CONSUMER_HASH,
		                         NULL) != FZN_CHAIN_OK)
			FAIL(103);
		if (store.used != 1)
			FAIL(104);
		if (fzn_revocation_covers(&store, fzn_revocation_issuer(rec),
		                          fzn_revocation_capability(rec),
		                          fzn_revocation_grantee(rec)) != 1)
			FAIL(105);

		/* The store reaches the verifier, which is the property the
		 * signature change of 2026-08-27 exists for: the same hop that
		 * verified above must now be refused. */
		if (fzn_chain_verify(&hop, 1, root, &cap, 2000, &sign, &store, NULL, &chain) !=
		    FZN_CHAIN_ERR_REVOKED)
			FAIL(106);

		/* And NULL still means "no revocations known", which is what
		 * the old `NULL, 0` said and what a consumer holding no store
		 * relies on. */
		if (fzn_chain_verify(&hop, 1, root, &cap, 2000, &sign, NULL, NULL, &chain) !=
		    FZN_CHAIN_OK)
			FAIL(107);
	}

	/* SCOPES, sec 420: the zero byte is host-private and has no subject; a
	 * host-scoped value derives one. The consumer's calls, arity and all. */
	{
		uint8_t id[FZN_SUBJECT_LEN], subject[FZN_SUBJECT_LEN];
		fzn_scope_t parsed = FZN_SCOPE_HOST_PRIVATE;

		memset(id, 0x0c, sizeof(id));
		if (fzn_scope_read(0u) != FZN_SCOPE_HOST_PRIVATE)
			FAIL(452);
		if (fzn_scope_subject(FZN_SCOPE_HOST_PRIVATE, id, &CONSUMER_HASH, subject)
		    != FZN_SCOPE_ERR_PRIVATE)
			FAIL(453);
		if (fzn_scope_subject(FZN_SCOPE_HOST, id, &CONSUMER_HASH, subject) != FZN_SCOPE_OK)
			FAIL(454);
		if (!fzn_scope_parse((const uint8_t *)"group", 5u, &parsed)
		    || parsed != FZN_SCOPE_GROUP || !fzn_scope_widens(FZN_SCOPE_GROUP, FZN_SCOPE_HOST))
			FAIL(455);
	}

	/* A NOTE, sec 514: its meta, naming its sealed content, built and read
	 * back. */
	{
		uint8_t content[FZN_NOTE_META_LEN];
		fzn_note_meta_t meta, back;

		memset(&meta, 0, sizeof(meta));
		memset(&meta.content, 0x0d, sizeof(meta.content));
		meta.content.length = 5000u;
		if (fzn_note_meta_write(&meta, content) != FZN_NOTE_OK
		    || fzn_note_meta_open(FZN_NOTE_TYPE_NOTE, content, sizeof(content), &back)
		               != FZN_NOTE_OK
		    || back.content.length != 5000u)
			FAIL(456);
		/* NOT HERE YET on a host holding no spool for it, sec 423. */
		if (fzn_note_text_state(&back.content, NULL) != FZN_NOTE_TEXT_PENDING)
			FAIL(457);
	}

	/* THE NOTES MODEL, sec 425: a policy nobody spelled admits nothing,
	 * before the record is read, and a store needs a backend that lists. */
	{
		fzn_notes_policy_t unspelled;
		fzn_notes_denial_t why = FZN_NOTES_DENIAL_NONE;
		fzn_notes_store_t notes;

		memset(&unspelled, 0, sizeof(unspelled));
		if (fzn_notes_admit(unspelled, NULL, 0u, NULL, &why) != FZN_NOTES_DENIED
		    || why != FZN_NOTES_DENIAL_POLICY_UNSPELLED)
			FAIL(460);
		if (fzn_notes_store_init(&notes, NULL, NULL) != FZN_NOTES_ERR_MALFORMED)
			FAIL(461);
		/* And writing one needs an author to write as (sec 426). */
		if (fzn_notes_move(NULL, NULL, NULL, 0u) != FZN_NOTES_ERR_MALFORMED)
			FAIL(462);
		/* A purge needs a spelled set of hosts to ask (sec 427). */
		{
			fzn_notes_asking_t none;
			uint8_t id[FZN_TREE_ID_LEN] = { 1 };
			int complete = 0;

			memset(&none, 0, sizeof(none));
			memset(&notes, 0, sizeof(notes));
			if (!fzn_notes_asking(NULL, 0u).spelled
			    || fzn_notes_purge_add(&notes, id, none, 0u, &complete)
			    != FZN_NOTES_ERR_MALFORMED)
				FAIL(463);
		}
		/* An import needs a hook to hand each note to (sec 429). */
		if (fzn_notes_import_keep((const uint8_t *)"{}", 2u, NULL, NULL, NULL, NULL)
		    != FZN_NOTES_ERR_MALFORMED)
			FAIL(464);
		/* And a node's notes need a store to keep them in (sec 431). */
		if (fzn_node_notes_init(NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0u, NULL, 0u, NULL)
		    != FZN_NOTES_ERR_MALFORMED)
			FAIL(465);
		/* A sync answer is 0 for what is no sync message (sec 432). */
		{
			uint8_t out[8];

			if (fzn_notes_sync_answer(&notes, fzn_notes_policy_writers(NULL, 0u), NULL, 0u,
			                          (const uint8_t *)"get", 3u, out, sizeof(out))
			    != 0u)
				FAIL(466);
		}
		/* A group is found by this host's name for it, and its log takes
		 * nothing from a null (sec 626). */
		{
			uint8_t id[FZN_GROUP_ID_LEN];
			fzn_group_offer_t did;
			size_t dropped = 0;

			if (fzn_node_group_find(NULL, "g", 1u, id) != FZN_CONTACT_ERR_MALFORMED
			    || fzn_group_log_offer(NULL, NULL, 0u, &did, &dropped)
			               != FZN_GROUP_LOG_ERR_MALFORMED)
				FAIL(478);
		}
		/* A rule kept is kept in one spelling (sec 475). */
		{
			fzn_retain_rule_t r;
			char t[FZN_RETAIN_TEXT_MAX];
			size_t len = 0;

			if (fzn_retain_parse("prune * age 720h", 16u, &r) != FZN_RETAIN_OK
			    || fzn_retain_text(&r, t, sizeof(t), &len) != FZN_RETAIN_OK
			    || strcmp(t, "prune * age 30d") != 0
			    || fzn_log_rules_add(NULL, NULL, &r, 0u) != FZN_LOG_RULES_ERR_MALFORMED)
				FAIL(479);
		}
		/* A contact's name as a person writes it, spaces and all; a
		 * control character refused (secs 435, 2017). */
		if (!fzn_contact_name_ok("alice", 5u) || !fzn_contact_name_ok("a b", 3u) || fzn_contact_name_ok("a\tb", 3u))
			FAIL(467);
		/* A tool's output is escaped before it is a log line (sec 441). */
		{
			char esc[16];

			if (fzn_capture_escape((const uint8_t *)"a\nb", 3u, esc, sizeof(esc)) != 6u
			    || strcmp(esc, "a\\x0ab") != 0)
				FAIL(469);
		}
		/* A log entry's level is a letter on its line (sec 456). */
		if (fzn_entry_level_letter(FZN_ENTRY_WARNING) != 'W'
		    || fzn_entry_level_letter((fzn_entry_level_t)0) != 0)
			FAIL(470);
		/* The flight recorder's size is the holder's, 256 KiB (sec 457). */
		if (FZN_RING_BYTES != 262144u || FZN_ENTRY_RECORD_MAX > 65535u)
			FAIL(471);
		/* A retention rule from its line (sec 460). */
		{
			fzn_retain_rule_t r;

			if (fzn_retain_parse("keep * age 7d", 13u, &r) != FZN_RETAIN_OK
			    || r.kind != FZN_RETAIN_KEEP)
				FAIL(474);
		}
		/* A bare request is no envelope of causes (sec 462). */
		{
			fzn_entry_name_t c, o;
			const uint8_t *in = NULL;
			size_t in_len = 0;

			if (fzn_cause_unwrap((const uint8_t *)"get peer", 8u, &c, &o, &in, &in_len)
			    != FZN_CAUSE_NONE)
				FAIL(475);
		}
		/* The viewer refuses an entry that is none (sec 467). */
		{
			char shown[64];
			size_t shown_len = 0;

			if (fzn_entry_view(NULL, NULL, NULL, "h", shown, sizeof(shown), &shown_len)
			    != FZN_ENTRY_ERR_MALFORMED)
				FAIL(477);
		}
#ifdef FZN_LOG_FILE_ON
		/* A logger's segment, unless the caller names one (sec 458). */
		if (FZN_LOGGER_SEGMENT_DEFAULT != 8u * 1024u * 1024u
		    || fzn_logger_identify(NULL, NULL, "x", NULL) != FZN_LOGGER_ERR_MALFORMED)
			FAIL(472);
		/* A verb line is no gather query (sec 463). */
		{
			uint8_t reply[64];

			if (fzn_gather_answer("/nonexistent", (const uint8_t *)"get peer", 8u, reply,
			                      sizeof(reply))
			    != 0u)
				FAIL(476);
		}
#endif
#ifdef FZN_LOG_PACK_ON
		/* A packer asked for nothing refuses (sec 459). */
		{
			size_t packed = 0;

			if (fzn_log_pack_dir(NULL, "x", NULL, NULL, 0u, 0u, &packed)
			    != FZN_LOG_PACK_ERR_MALFORMED)
				FAIL(473);
		}
		/* A packed segment's name is read for its closing time, and a name
		 * that is none is 0 (secs 483, 573). */
		if (fzn_log_copy_packed_time("fuzznetd.17.42.log.zst") != 17u
		    || fzn_log_copy_packed_time("a/b.17.42.log.zst") != 0u)
			FAIL(480);
		/* The logs kind refuses a store it was not given (sec 571). */
		{
			fzn_log_buckets_t lb;

			if (fzn_log_buckets_init(&lb, NULL, "/tmp", NULL, NULL, NULL))
				FAIL(571);
		}
#endif
		/* A received share's host is one word (sec 437). */
		if (!fzn_node_received_host_ok("example.org", 11u)
		    || fzn_node_received_host_ok("a b", 3u))
			FAIL(468);
	}

	/* THE ROOT SET, as a node holds it (secs 405 to 407): a second root
	 * added by the first, admitted, and a member of the settled view. The
	 * sequence is the consumer's, so each call's arity is this gate's. */
	{
		static fzn_node_roots_t roots;
		uint8_t add[FZN_ROOT_ADD_LEN];
		uint8_t second[FZN_PUBKEY_LEN];

		memset(second, 0x0b, sizeof(second));
		if (fzn_node_roots_init(&roots, root, &sign, &CONSUMER_HASH) != FZN_NODE_ROOTS_OK)
			FAIL(447);
		if (roots.ops.member(roots.ops.ctx, second))
			FAIL(448);
		if (fzn_root_add_issue(root, second, &sign, add) != FZN_ROOT_LOG_OK)
			FAIL(449);
		if (fzn_root_set_admit(&roots.set, add, sizeof(add), &sign, &CONSUMER_HASH)
		    != FZN_ROOT_LOG_OK)
			FAIL(450);
		(void)fzn_root_view_init(&roots.view, &roots.set, &roots.acts);
		if (!roots.ops.member(roots.ops.ctx, second))
			FAIL(451);
	}

	/* GRANTOR-REVOKES-DESCENDANT, END TO END, for the reason the block
	 * above states about header granularity. `fzn_revocation_admit` and
	 * `fzn_revocation_merge` changed shape on 2026-08-28 -- both take an
	 * `fzn_revocation_offer_t` now, because a batch whose members are
	 * issued by different keys cannot be an array of records with one
	 * chain beside it -- and a consumer that only ever built root offers
	 * would compile against the new header and exercise none of it.
	 *
	 * So the sequence a consumer performs is performed: mint a delegable
	 * grant, delegate it onward, have the MIDDLE key withdraw the
	 * capability from the leaf, admit that with the chain that entitles
	 * it, and watch the two-hop chain be refused. */
	{
		uint8_t mid_bytes[FZN_HOP_LEN], leaf_bytes[FZN_HOP_LEN];
		uint8_t rev_bytes[FZN_REVOCATION_LEN];
		uint8_t mid[FZN_PUBKEY_LEN], leaf[FZN_PUBKEY_LEN];
		fzn_chain_hop_t pair[2];
		fzn_revocation_record_t rec;
		fzn_revocation_store_t estate = { 0 };
		fzn_revocation_t estate_storage[4];
		fzn_chain_err_t merged = FZN_CHAIN_OK;
		fzn_revocation_offer_t offer;

		memset(mid, 0x21, sizeof(mid));
		memset(leaf, 0x22, sizeof(leaf));

		if (fzn_revocation_store_init(&estate, estate_storage, 4) != FZN_CHAIN_OK)
			FAIL(130);
		if (fzn_chain_mint(root, mid, &cap, 100, FZN_NO_EXPIRY, 1, &sign, mid_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(131);
		if (fzn_hop_open(mid_bytes, FZN_HOP_LEN, &pair[0]) != FZN_CHAIN_OK)
			FAIL(132);
		if (fzn_chain_delegate(pair, 1, root, &cap, 2000, leaf, FZN_NO_EXPIRY, 0, &sign,
		                       NULL, leaf_bytes) != FZN_CHAIN_OK)
			FAIL(133);
		if (fzn_hop_open(leaf_bytes, FZN_HOP_LEN, &pair[1]) != FZN_CHAIN_OK)
			FAIL(134);
		if (fzn_chain_verify(pair, 2, root, &cap, 2000, &sign, &estate, NULL, &chain) !=
		    FZN_CHAIN_OK)
			FAIL(135);

		/* The middle key withdraws the capability from the leaf. */
		if (fzn_revocation_issue(mid, &cap, leaf, 1500, 0u, NULL, &sign, rev_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(136);
		if (fzn_revocation_open(rev_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(137);

		/* With no chain it is a stranger's record, refused exactly as
		 * it always was -- which is what makes the offer below the
		 * thing that changed. */
		if (fzn_revocation_admit(&estate, fzn_revocation_offer_root(rec), root, &sign, &CONSUMER_HASH,
		                         NULL) != FZN_CHAIN_ERR_WRONG_ROOT)
			FAIL(138);

		offer = fzn_revocation_offer_chain(rec, pair, 1);
		if (fzn_revocation_merge(&estate, &offer, 1, root, &sign, &CONSUMER_HASH, &merged, NULL) != 1 ||
		    merged != FZN_CHAIN_OK)
			FAIL(139);
		if (estate.used != 1)
			FAIL(140);
		if (fzn_chain_verify(pair, 2, root, &cap, 2000, &sign, &estate, NULL, &chain) !=
		    FZN_CHAIN_ERR_REVOKED)
			FAIL(141);

		/* And the entitled set is derived from the chain rather than
		 * supplied: the same store says nothing about the middle key's
		 * own one-hop chain, which the middle key is not an ancestor
		 * of. */
		if (fzn_chain_verify(pair, 1, root, &cap, 2000, &sign, &estate, NULL, &chain) !=
		    FZN_CHAIN_OK)
			FAIL(142);

		/* The verify-side predicate directly, so a change to its arity
		 * or its types is the consumer's problem too. */
		{
			uint8_t revoked[FZN_CHAIN_MAX_HOPS];

			fzn_revocation_covers_chain(&estate, pair, 2, &cap, revoked);
			if (revoked[0] != 0 || revoked[1] != 1)
				FAIL(143);
		}
	}


	/* WITHDRAWAL, END TO END, for the reason the two blocks around it
	 * state: a header named in HDRS and called by nothing passes this gate
	 * as loudly as one a consumer really exercises. `fzn_revocation_admit`
	 * and `fzn_revocation_merge` grew a hash seam on 2026-09-03 and the
	 * record grew a `supersedes` field, so a consumer that only ever
	 * revoked would compile against the new header and exercise none of
	 * it.
	 *
	 * THE SEQUENCE IS THE ONE A CONSUMER PERFORMS, in the order it
	 * performs it: revoke, discover the pair is revoked, withdraw, watch
	 * it come back, then try to revoke again -- which is where a consumer
	 * meets the chaining rule as a REFUSAL rather than as a paragraph, and
	 * is the step most likely to be got wrong. The last leg is the
	 * withdrawal arriving before the revocation it undoes, which on a mesh
	 * is ordinary rather than exceptional. */
	{
		uint8_t rev_bytes[FZN_REVOCATION_LEN];
		uint8_t wd_bytes[FZN_REVOCATION_LEN];
		uint8_t again_bytes[FZN_REVOCATION_LEN];
		uint8_t id[FZN_REVOCATION_ID_LEN];
		uint8_t grantee[FZN_PUBKEY_LEN];
		fzn_revocation_record_t rec;
		fzn_revocation_store_t wd_store = { 0 };
		fzn_revocation_t storage[4];

		memset(grantee, 0x31, sizeof(grantee));
		if (fzn_revocation_store_init(&wd_store, storage, 4) != FZN_CHAIN_OK)
			FAIL(260);

		/* Revoke, and read the pair back as revoked. */
		if (fzn_revocation_issue(root, &cap, grantee, 1000, 0u, NULL, &sign, rev_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(261);
		if (fzn_revocation_open(rev_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(262);
		if (fzn_revocation_is_withdrawal(rec))
			FAIL(263);
		if (fzn_revocation_admit(&wd_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_OK)
			FAIL(264);
		if (fzn_revocation_covers(&wd_store, root, &cap, grantee) != 1)
			FAIL(265);

		/* THE RECORD'S IDENTITY IS THE CONSUMER'S TO COMPUTE, over the
		 * whole record and with the same seam it hands to `admit`. A
		 * consumer that hashed the signed range instead would build a
		 * withdrawal naming nothing this store holds. */
		if (!consumer_hash(NULL, id, sizeof(id), rev_bytes, FZN_REVOCATION_LEN))
			FAIL(266);

		if (fzn_revocation_issue_withdrawal(root, &cap, grantee, 2000, 0u, id, &sign,
		                                    wd_bytes) != FZN_CHAIN_OK)
			FAIL(267);
		if (fzn_revocation_open(wd_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(268);
		if (!fzn_revocation_is_withdrawal(rec))
			FAIL(269);
		if (memcmp(fzn_revocation_supersedes(rec), id, sizeof(id)) != 0)
			FAIL(270);
		if (fzn_revocation_admit(&wd_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_OK)
			FAIL(271);

		/* THE TWO PREDICATES ANSWER DIFFERENTLY NOW, and a consumer
		 * that reads the wrong one loops. `covers` is the
		 * authorization question and says no; `known` is the
		 * replication question -- do I still need to fetch this -- and
		 * says yes, because the entry is still here. */
		if (fzn_revocation_covers(&wd_store, root, &cap, grantee) != 0)
			FAIL(272);
		if (fzn_revocation_known(&wd_store, root, &cap, grantee) != 1)
			FAIL(273);
		if (wd_store.used != 1)
			FAIL(274);

		/* RE-REVOKING WITH `issue` IS REFUSED, and this is the step a
		 * consumer gets wrong. The record it mints names nothing, and
		 * against a store holding a withdrawal for this triple that is
		 * exactly the un-chained re-revocation the design forbids. The
		 * error is its own so the consumer can tell it from a forgery.
		 *
		 * A LATER `issued_at` IS WHAT REACHES THE RULE. At the
		 * original instant the record is byte-identical to the first
		 * and is refused one line earlier, as the stale copy it cannot
		 * be told apart from. */
		if (fzn_revocation_issue(root, &cap, grantee, 4000, 0u, NULL, &sign, again_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(275);
		if (fzn_revocation_open(again_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(276);
		if (fzn_revocation_admit(&wd_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_ERR_UNKNOWN_TARGET)
			FAIL(277);
		if (fzn_revocation_covers(&wd_store, root, &cap, grantee) != 0)
			FAIL(278);

		/* And the call that is correct for this case. */
		if (fzn_revocation_reissue(root, &cap, grantee, 5000, 0u, id, NULL, &sign,
		                           again_bytes) != FZN_CHAIN_OK)
			FAIL(279);
		if (fzn_revocation_open(again_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(280);
		if (fzn_revocation_admit(&wd_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_OK)
			FAIL(281);
		if (fzn_revocation_covers(&wd_store, root, &cap, grantee) != 1)
			FAIL(282);
		if (wd_store.used != 1)
			FAIL(283);
	}

	/* THE WITHDRAWAL THAT ARRIVES FIRST, which is a separate store because
	 * the point is a host that has never held the revocation. On a mesh
	 * this is what happens whenever the withdrawing host has a shorter
	 * path to a peer than the revoking host did. */
	{
		uint8_t rev_bytes[FZN_REVOCATION_LEN];
		uint8_t wd_bytes[FZN_REVOCATION_LEN];
		uint8_t id[FZN_REVOCATION_ID_LEN];
		uint8_t grantee[FZN_PUBKEY_LEN];
		fzn_revocation_record_t rec;
		fzn_revocation_store_t dup_store = { 0 };
		fzn_revocation_t storage[4];

		memset(grantee, 0x32, sizeof(grantee));
		if (fzn_revocation_store_init(&dup_store, storage, 4) != FZN_CHAIN_OK)
			FAIL(284);

		/* Minted in order, delivered in the other. */
		if (fzn_revocation_issue(root, &cap, grantee, 1000, 0u, NULL, &sign, rev_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(285);
		if (!consumer_hash(NULL, id, sizeof(id), rev_bytes, FZN_REVOCATION_LEN))
			FAIL(286);
		if (fzn_revocation_issue_withdrawal(root, &cap, grantee, 2000, 0u, id, &sign,
		                                    wd_bytes) != FZN_CHAIN_OK)
			FAIL(287);

		if (fzn_revocation_open(wd_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(288);
		if (fzn_revocation_admit(&dup_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_OK)
			FAIL(289);

		/* The revocation it undoes, arriving late. It must not take
		 * effect -- not "take effect and then be undone", which would
		 * leave a window in which the host was revoked. */
		if (fzn_revocation_open(rev_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(290);
		if (fzn_revocation_admit(&dup_store, fzn_revocation_offer_root(rec), root, &sign,
		                         &CONSUMER_HASH, NULL) != FZN_CHAIN_OK)
			FAIL(291);
		if (fzn_revocation_covers(&dup_store, root, &cap, grantee) != 0)
			FAIL(292);
		if (dup_store.used != 1)
			FAIL(293);
	}

	/* THE MANIFEST, END TO END, for the reason the block above states: a
	 * header named in HDRS and called by nothing passes this gate as
	 * loudly as one a consumer really exercises. So the whole sequence
	 * runs -- follow, issue from the issuer's own store, open, admit
	 * against a host that holds nothing, read the deficit back, then admit
	 * the revocation and watch the deficit drain. */
	{
		static uint8_t man_bytes[FZN_MANIFEST_LEN(4)];
		fzn_manifest_state_t manifest;
		fzn_manifest_issuer_t followed[2];
		fzn_manifest_deficit_t missing[4];
		fzn_manifest_pair_t want[4];
		fzn_manifest_record_t man;
		fzn_revocation_store_t fresh = { 0 };
		fzn_revocation_t fresh_storage[4];
		fzn_revocation_record_t rec;
		uint8_t rev_bytes[FZN_REVOCATION_LEN];
		uint8_t grantee[FZN_PUBKEY_LEN];
		/* A SECOND GRANTEE, for the gate legs below. The deficit is
		 * about `grantee`, so a chain to that key would be refused as
		 * REVOKED once the fetch lands and the gate leg would prove
		 * nothing. The gate is scoped to a chain's GRANTORS, so a hop
		 * `root` granted to anybody is refused while this host is behind
		 * `root` -- and once the deficit drains, one granted to somebody
		 * the revocation does not name verifies again. */
		uint8_t other[FZN_PUBKEY_LEN];
		uint8_t other_bytes[FZN_HOP_LEN];
		fzn_chain_hop_t other_hop;
		fzn_chain_t proven;
		size_t man_len = 0, dropped = 1;

		memset(grantee, 0x09, sizeof(grantee));
		if (fzn_manifest_init(&manifest, followed, 2, missing, 4) != FZN_MANIFEST_OK)
			FAIL(110);
		if (fzn_manifest_follow(&manifest, root) != FZN_MANIFEST_OK)
			FAIL(111);

		/* `store` holds the one revocation the block above admitted,
		 * so the manifest derived from it names exactly that pair. */
		if (fzn_manifest_issue(root, &store, &sign, man_bytes, sizeof(man_bytes),
		                       &man_len) != FZN_MANIFEST_OK)
			FAIL(112);
		if (man_len != FZN_MANIFEST_LEN(1))
			FAIL(113);
		if (fzn_manifest_open(man_bytes, man_len, &man) != FZN_MANIFEST_OK)
			FAIL(114);
		if (fzn_manifest_count(man) != 1)
			FAIL(115);

		/* Admitted by a host that knows of no revocations, which is
		 * the fresh joiner: the pair it names is a deficit. */
		if (fzn_manifest_admit(&manifest, NULL, man, &sign) != FZN_MANIFEST_OK)
			FAIL(116);
		if (fzn_manifest_pending(&manifest, root) != 1)
			FAIL(117);
		if (fzn_manifest_overflowed(&manifest, root) != 0)
			FAIL(118);
		if (fzn_manifest_deficit(&manifest, root, want, 4, &dropped) != 1 || dropped != 0)
			FAIL(119);
		if (!fzn_ct_memeq(want[0].grantee, grantee, FZN_PUBKEY_LEN))
			FAIL(120);

		/* THE GATE, WHICH EVERY OTHER CALL IN THIS FILE PASSES NULL FOR.
		 * `fzn_chain_verify` and `fzn_authz_decide` grew a manifest
		 * argument when stage 2 landed, and a consumer reading this file
		 * for the worked example found it spelled NULL at every call and
		 * no demonstration that passing a state does anything. That is
		 * the state the revocation block above exists to refuse --
		 * declared, compiled against, never exercised -- one feature
		 * later. */
		memset(other, 0x0b, sizeof(other));
		if (fzn_chain_mint(root, other, &cap, 100, FZN_NO_EXPIRY, 0, &sign,
		                   other_bytes) != FZN_CHAIN_OK)
			FAIL(300);
		if (fzn_hop_open(other_bytes, FZN_HOP_LEN, &other_hop) != FZN_CHAIN_OK)
			FAIL(300);

		/* NO STATE IS NO GATE, and that must stay true or every consumer
		 * that has not adopted the manifest has silently had its
		 * behaviour changed by a feature it did not ask for. */
		if (fzn_chain_verify(&other_hop, 1, root, &cap, 2000, &sign, &store, NULL,
		                     &proven) != FZN_CHAIN_OK)
			FAIL(301);
		/* AND WITH THE STATE IT REFUSES what it cannot judge -- as
		 * INCOMPLETE rather than REVOKED, because what is wrong is this
		 * host's evidence and not the chain. */
		if (fzn_chain_verify(&other_hop, 1, root, &cap, 2000, &sign, &store,
		                     &manifest, &proven) != FZN_CHAIN_ERR_INCOMPLETE)
			FAIL(301);
		/* THE DECISION LAYER MUST HAND IT ON. A consumer calls
		 * `fzn_authz_decide` rather than the verifier, so a gate only the
		 * verifier honours is a gate no consumer has. Nothing held that
		 * forwarding until `sim/test/network_test.c` did; project.md sec
		 * 59 has the measurement. */
		if (fzn_authz_decide(fzn_authz_requires(&cap, FZN_ORIGIN_ANY),
		                     FZN_ORIGIN_REMOTE, &other_hop, 1, root, 2000, &sign,
		                     &store, &manifest) != FZN_AUTHZ_DENIED)
			FAIL(302);

		/* THE RESUMABLE FORM, AND `from = 0` MUST BE THE PLAIN ONE.
		 * `fzn_manifest_deficit` is defined as this call's zero case, so
		 * a consumer that has adopted the cursor and one that has not
		 * must get the same answer for the same table. Checked against
		 * the result above rather than restated, so the two cannot drift
		 * apart without this failing. */
		{
			fzn_manifest_pair_t resumed[4];
			size_t from_dropped = 1, next = 1;

			memset(resumed, 0, sizeof(resumed));
			if (fzn_manifest_deficit_from(&manifest, root, 0, resumed, 4,
			                              &from_dropped, &next) != 1)
				FAIL(36);
			if (from_dropped != 0)
				FAIL(37);
			/* A table that fits leaves nothing for a next request,
			 * and `next` says so rather than pointing past the end. */
			if (next != 0)
				FAIL(38);
			if (!fzn_ct_memeq(resumed[0].grantee, want[0].grantee,
			                  FZN_PUBKEY_LEN))
				FAIL(39);
		}

		/* And the revocation arriving settles it, which is the whole
		 * of the parameter `fzn_revocation_admit` gained. */
		if (fzn_revocation_store_init(&fresh, fresh_storage, 4) != FZN_CHAIN_OK)
			FAIL(121);
		if (fzn_revocation_issue(root, &cap, grantee, 1500, 0u, NULL, &sign, rev_bytes) !=
		    FZN_CHAIN_OK)
			FAIL(122);
		if (fzn_revocation_open(rev_bytes, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK)
			FAIL(123);
		if (fzn_revocation_admit(&fresh, fzn_revocation_offer_root(rec), root, &sign, &CONSUMER_HASH,
		                         &manifest) != FZN_CHAIN_OK)
			FAIL(124);
		if (fzn_manifest_pending(&manifest, root) != 0)
			FAIL(125);

		/* AND IT RECOVERS, which is what makes the gate a gate rather
		 * than a brick: the deficit drained, so this host judges that
		 * issuer's chains again. Both calls, because the consumer-facing
		 * one is the one that had no holder. */
		if (fzn_chain_verify(&other_hop, 1, root, &cap, 2000, &sign, &store,
		                     &manifest, &proven) != FZN_CHAIN_OK)
			FAIL(303);
		if (fzn_authz_decide(fzn_authz_requires(&cap, FZN_ORIGIN_ANY),
		                     FZN_ORIGIN_REMOTE, &other_hop, 1, root, 2000, &sign,
		                     &store, &manifest) != FZN_AUTHZ_GRANTED_BY_CHAIN)
			FAIL(304);

		/* THE SERVE SIDE, and it must come after the admit above:
		 * `fresh` is the store that now holds the one revocation, so a
		 * peer naming that triple is answered "held" and a peer naming a
		 * grantee nobody revoked is answered "not held" rather than
		 * being left out -- the per-item verdict the header argues for.
		 * Placed before the admit in the first draft, where it failed
		 * against an empty store, which is the check working. */
		{
			fzn_manifest_deficit_t asked[2];
			uint8_t holds[2] = { 9u, 9u };
			fzn_manifest_offer_t offer;

			memset(asked, 0, sizeof(asked));
			memcpy(asked[0].issuer, root, FZN_PUBKEY_LEN);
			asked[0].capability = want[0].capability;
			memcpy(asked[0].grantee, want[0].grantee, FZN_PUBKEY_LEN);
			asked[1] = asked[0];
			memset(asked[1].grantee, 0xEE, FZN_PUBKEY_LEN);

			memset(&offer, 0, sizeof(offer));
			if (fzn_manifest_plan_offer(&fresh, asked, 2, holds, 2,
			                            &offer) != FZN_MANIFEST_OK)
				FAIL(46);
			if (offer.examined != 2 || offer.truncated != 0)
				FAIL(47);
			if (holds[0] != 1u || holds[1] != 0u)
				FAIL(48);
			if (offer.held != 1)
				FAIL(49);

			/* A ceiling of zero is refused rather than read as
			 * unlimited, which is the rule a serve path needs
			 * because the peer chooses the count. */
			if (fzn_manifest_plan_offer(&fresh, asked, 2, holds, 0,
			                            &offer) != FZN_MANIFEST_ERR_MALFORMED)
				FAIL(54);
		}
		if (fzn_manifest_err_str(FZN_MANIFEST_ERR_UNKNOWN_ISSUER) == NULL)
			FAIL(126);
	}

	/* The two modules added after this file was written, and the reason
	 * `installcheck` now checks its own coverage: both were installed and
	 * neither was included here, so a break in either would have passed. */
	{
		fzn_peer_t peer;

		memset(&peer, 0, sizeof(peer));
		if (fzn_peer_groups_parse("Groups:\t20 24\n", 14, &peer) != 1)
			FAIL(9);
		if (peer.group_count != 2 || !peer.groups_known)
			FAIL(10);
		if (fzn_peer_is_member(&peer, 24) != 1)
			FAIL(11);
		if (fzn_peer_group_verdict(&peer, 999) != FZN_PEER_NOT_MEMBER)
			FAIL(12);

		/* The vocabulary bound over the same peer: a table that
		 * names the verb for a group it holds admits it, and an
		 * empty table denies. */
		{
			static const uint8_t verb[] = "status";
			const fzn_verb_rule_t rules[] = {
				{ 24, verb, sizeof(verb) - 1u }
			};

			if (fzn_vocabulary_admit(&peer, verb, sizeof(verb) - 1u,
			                         rules, 1) != FZN_PEER_MEMBER)
				FAIL(22);
			if (fzn_vocabulary_admit(&peer, verb, sizeof(verb) - 1u,
			                         rules, 0) != FZN_PEER_NOT_MEMBER)
				FAIL(23);
		}

		/* THE ASSERTION THAT WAS HERE COULD NOT FAIL, and then it could
		 * fail for the wrong reason. It read
		 *
		 *     FZN_DERIVED_LEN != FZN_AEAD_KEY_LEN + FZN_COMMITMENT_LEN
		 *
		 * which was the same expression twice while `FZN_DERIVED_LEN`
		 * was defined as that sum -- `wire/test/constants_test.c`
		 * deleted its identical copy for exactly that reason. When the
		 * commitment split into a root derivation and a per-frame one,
		 * the derived block became key plus COMMITMENT KEY, and the
		 * tautology started failing while nothing was wrong.
		 *
		 * A check that cannot fail, and then fails spuriously the first
		 * time the code around it moves, is worse than no check. What
		 * this file exists to prove is that the installed headers build
		 * and link, which the calls above do. */
	}

	/* THESE TWO BLOCKS WERE INSIDE `#ifdef FZN_CONSUMER_MONOCYPHER`, and
	 * neither needs it: one opens a frame with a NULL AEAD to reach the
	 * argument guard, the other drives the nonce source. So in a default
	 * `make installcheck` -- the arrangement almost everyone runs --
	 * neither was COMPILED, and this file reported that headers and sources
	 * agree without having asked them about the frame path at all.
	 *
	 * Found when `fzn_seal_open` grew two parameters and every other caller
	 * in the tree failed to build while this one did not. A check that
	 * cannot fail is a shape this project keeps finding; a check that is
	 * not compiled is the same shape with the compiler's help removed. */
	/* The blob path, walked end to end rather than compiled: seal two
	 * leaves, hash them, build the tree, take the root, and verify an
	 * inclusion proof against it. A header named in HDRS and called by
	 * nothing passes this gate as loudly as one a consumer exercises,
	 * which is the same argument the manifest block above makes. */
	{
		fzn_hash_ops_t bhash = { consumer_hash, NULL };
		fzn_aead_ops_t baead = { consumer_seal, consumer_open, NULL };
		fzn_blob_tree_t tree;
		uint8_t ckey[FZN_BLOB_KEY_LEN];
		uint8_t plain[64];
		uint8_t sealed[FZN_BLOB_SEALED_MAX];
		uint8_t leaf[2][FZN_BLOB_HASH_LEN];
		uint8_t blob_root[FZN_BLOB_HASH_LEN];
		uint8_t siblings[FZN_BLOB_MAX_DEPTH * FZN_BLOB_HASH_LEN];
		uint8_t back[64];
		size_t sealed_len = 0, back_len = 0;
		unsigned sibling_count = 0;
		unsigned i;

		memset(ckey, 0x3c, sizeof(ckey));
		memset(plain, 0x5e, sizeof(plain));

		fzn_blob_tree_init(&tree);
		for (i = 0; i < 2u; i++) {
			plain[0] = (uint8_t)i;
			if (fzn_blob_leaf_seal(&bhash, &baead, ckey, i, plain, sizeof(plain),
			                       sealed, sizeof(sealed), &sealed_len)
			    != FZN_BLOB_OK)
				FAIL(130);
			if (sealed_len != sizeof(plain) + FZN_BLOB_LEAF_OVERHEAD)
				FAIL(131);
			if (fzn_blob_leaf_hash(&bhash, sealed, sealed_len, leaf[i]) != FZN_BLOB_OK)
				FAIL(132);
			if (fzn_blob_tree_push(&bhash, &tree, leaf[i]) != FZN_BLOB_OK)
				FAIL(133);
		}
		if (fzn_blob_leaf_open(&bhash, &baead, ckey, 1u, sealed, sealed_len, back,
		                       sizeof(back), &back_len) != FZN_BLOB_OK)
			FAIL(134);
		if (back_len != sizeof(plain) || back[0] != 1u)
			FAIL(135);
		if (fzn_blob_tree_root(&bhash, &tree, blob_root) != FZN_BLOB_OK)
			FAIL(136);
		if (fzn_blob_proof_build(&bhash, leaf[0], 2u, 1u, siblings, sizeof(siblings),
		                         &sibling_count) != FZN_BLOB_OK)
			FAIL(137);
		if (fzn_blob_proof_verify(&bhash, leaf[1], 1u, 2u, siblings, sibling_count,
		                          blob_root) != FZN_BLOB_OK)
			FAIL(138);
		/* And a refusal, so the acceptance above is not the only
		 * outcome this consumer can observe. */
		if (fzn_blob_proof_verify(&bhash, leaf[0], 1u, 2u, siblings, sibling_count,
		                          blob_root) != FZN_BLOB_ERR_PROOF)
			FAIL(139);
	}

	/* PER-PEER-PER-CAPABILITY OPT-IN, WHICH THIS TREE ALREADY HAS UNDER
	 * ANOTHER NAME, and this block is here to prove that rather than let
	 * project.md assert it.
	 *
	 * fuzzypickles carries `share_location` as a named boolean on their
	 * peer record with `fzp_peer_may_share_location` as its gate. A
	 * library serving three consumers cannot have a field per subsystem,
	 * so the generic form is forced -- and `state/` already is it: a cell
	 * keyed on a 32-byte SUBJECT and a u32 KIND. Put the peer's key in
	 * the subject and the capability in the kind and the map exists.
	 *
	 * Granted, read back as permitted, withdrawn by its own issuer, read
	 * back as absent. The withdrawal is the half a boolean gets right by
	 * accident and a map has to be shown doing.
	 */
	{
		fzn_state_t opt;
		fzn_state_entry_t opt_slots[2];
		fzn_record_t r;
		fzn_sign_ops_t ops;
		const fzn_state_entry_t *cell;
		uint8_t owner[FZN_PUBKEY_LEN];
		uint8_t peer_key[FZN_SUBJECT_LEN];
		static uint8_t wire[FZN_RECORD_MAX_LEN];
		static const uint8_t yes[] = "1";
		/* A capability the consumer names; this library never reads it. */
		const uint32_t KIND_SHARE_LOCATION = 0x10cu;
		size_t wrote = 0;

		memset(&ops, 0, sizeof(ops));
		ops.sign = always_sign;
		memset(owner, 0x51, sizeof(owner));
		memset(peer_key, 0x52, sizeof(peer_key));

		if (fzn_state_init(&opt, opt_slots, 2) != FZN_STATE_OK)
			FAIL(170);
		if (fzn_record_sign(owner, peer_key, 0, KIND_SHARE_LOCATION, 1, NULL, 1, yes,
		                    sizeof(yes), &ops, wire, sizeof(wire), &wrote)
		    != FZN_RECORD_OK)
			FAIL(171);
		if (fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(172);
		if (fzn_state_apply(&opt, &r) != FZN_STATE_OK)
			FAIL(173);

		cell = fzn_state_get(&opt, peer_key, KIND_SHARE_LOCATION);
		if (!cell || !cell->live)
			FAIL(174);
		/* And a DIFFERENT capability for the same peer is a different
		 * cell, which is the whole of "per capability". */
		if (fzn_state_get(&opt, peer_key, KIND_SHARE_LOCATION + 1u) != NULL)
			FAIL(175);

		if (fzn_record_sign(owner, peer_key, 0, KIND_SHARE_LOCATION, 2, NULL, 1, yes,
		                    sizeof(yes), &ops, wire, sizeof(wire), &wrote)
		    != FZN_RECORD_OK)
			FAIL(176);
		if (fzn_record_open(wire, wrote, &r) != FZN_RECORD_OK)
			FAIL(177);
		if (fzn_state_clear(&opt, &r) != FZN_STATE_OK)
			FAIL(178);
		if (fzn_state_get(&opt, peer_key, KIND_SHARE_LOCATION) != NULL)
			FAIL(179);
	}

	/* The piece store, which is what a consumer assembling a blob out of
	 * order needs and should not have to write. The property walked here
	 * is the one that makes it safe to point at a stranger: an unverified
	 * leaf never reaches the backend. */
	{
		fzn_spool_t sp;
		uint8_t map[FZN_SPOOL_BITMAP_LEN(2)];
		uint8_t fake_root[FZN_BLOB_HASH_LEN];
		fzn_spool_ops_t nops;

		memset(&nops, 0, sizeof(nops));
		memset(fake_root, 0x77, sizeof(fake_root));
		/* A backend with no write is refused at open rather than at the
		 * first placement. */
		if (fzn_spool_open(&sp, fake_root, 2u, map, sizeof(map), &nops)
		    != FZN_SPOOL_ERR_MALFORMED)
			FAIL(240);
		/* And a blob past the ceiling costs a comparison, not a bitmap. */
		if (fzn_spool_open(&sp, fake_root, (uint64_t)FZN_SPOOL_MAX_LEAVES + 1u, map,
		                   sizeof(map), &nops) != FZN_SPOOL_ERR_MALFORMED
		    && fzn_spool_open(&sp, fake_root, (uint64_t)FZN_SPOOL_MAX_LEAVES + 1u, map,
		                      sizeof(map), &nops) != FZN_SPOOL_ERR_TOO_LARGE)
			FAIL(241);

		/* The transfer planners, which is what a consumer needs to
		 * ask a peer for what it lacks. The property walked is the
		 * one a consumer would get wrong: a request naming nothing
		 * must buy nothing, which is the defect `record/sync` shipped
		 * once and this library must not ship twice. */
		{
			fzn_spool_range_t ranges[2];
			size_t plan_n = 99u;

			if (fzn_spool_open(&sp, fake_root, 2u, map, sizeof(map), &nops)
			    != FZN_SPOOL_ERR_MALFORMED)
				FAIL(245);
			memset(&sp, 0, sizeof(sp));
			sp.present = map;
			sp.leaves = 2u;
			sp.present_len = sizeof(map);
			map[0] = 0x03u;
			if (fzn_spool_plan_offer(&sp, NULL, 0u, 100u, ranges, 2u, &plan_n)
			    != FZN_SPOOL_OK)
				FAIL(246);
			if (plan_n != 0u)
				FAIL(247);
			/* And a bound a caller forgot is refused rather than
			 * read as no bound. */
			if (fzn_spool_plan_want(&sp, 0u, 0u, ranges, 2u, &plan_n)
			    != FZN_SPOOL_ERR_MALFORMED)
				FAIL(248);
		}

		/* The wire vocabulary. A consumer needs the plan above to
		 * encode without modification, so that is what is walked --
		 * not that the symbols link. The refusals chosen are the two
		 * a consumer would otherwise have to re-derive: an empty
		 * message buys nothing, and a have-set larger than the
		 * caller's array is refused rather than truncated. */
		{
			fzn_spool_range_t ranges[2] = { { 0u, 1u }, { 1u, 1u } };
			fzn_spool_range_t back[2];
			uint8_t msg[FZN_MSG_HAVE_LEN(2)];
			uint8_t cookie[FZN_MSG_COOKIE_LEN];
			uint8_t back_root[FZN_BLOB_HASH_LEN];
			uint8_t back_cookie[FZN_MSG_COOKIE_LEN];
			uint64_t leaves = 0u;
			fzn_msg_type_t type;
			size_t len = 0u, n = 99u;

			memset(cookie, 0x5a, sizeof(cookie));
			if (fzn_msg_have_encode(fake_root, 2u, cookie, ranges, 2u, msg, sizeof(msg),
			                        &len) != FZN_MSG_OK)
				FAIL(332);
			if (len != FZN_MSG_HAVE_LEN(2))
				FAIL(333);
			if (fzn_msg_peek(msg, len, &type) != FZN_MSG_OK || type != FZN_MSG_HAVE)
				FAIL(334);
			if (fzn_msg_have_parse(msg, len, back_root, &leaves, back_cookie, back, 2u,
			                       &n) != FZN_MSG_OK)
				FAIL(335);
			if (n != 2u || back[1].first != 1u || back[1].count != 1u)
				FAIL(336);
			/* Refused, not truncated. */
			n = 99u;
			if (fzn_msg_have_parse(msg, len, back_root, &leaves, back_cookie, back, 1u,
			                       &n) != FZN_MSG_ERR_TOO_LARGE)
				FAIL(337);
			if (n != 99u)
				FAIL(338);
			/* A message naming nothing. */
			if (fzn_msg_want_encode(1u, cookie, fake_root, 0u, 0u, msg, sizeof(msg),
			                        &len) != FZN_MSG_ERR_EMPTY)
				FAIL(339);
			if (fzn_msg_err_str(FZN_MSG_ERR_EMPTY) == NULL)
				FAIL(340);
		}

		/* The transfer, walked for the one thing a consumer must not
		 * get wrong: NONE and FULL are both ordinary and they mean
		 * opposite things. NONE says stop asking; FULL says wait for
		 * a reply and ask again. A consumer treating either as an
		 * error stalls, and one treating them as the same spins. */
		{
			fzn_transfer_t tr;
			fzn_transfer_assign_t tslots[2];
			fzn_spool_range_t want;

			memset(&sp, 0, sizeof(sp));
			sp.present = map;
			sp.leaves = 2u;
			sp.present_len = sizeof(map);
			sp.ops = &nops;

			/* Nothing held: the window is one, so the first ask
			 * is answered and the second is FULL rather than
			 * NONE. */
			map[0] = 0x00u;
			if (fzn_transfer_open(&tr, &sp, tslots, 2u) != FZN_TRANSFER_OK)
				FAIL(341);
			if (fzn_transfer_window(&tr) != 1u)
				FAIL(342);
			if (fzn_transfer_next_want(&tr, 1u, 0u, 1u, 10u, &want) != FZN_TRANSFER_OK)
				FAIL(343);
			if (fzn_transfer_next_want(&tr, 2u, 0u, 1u, 10u, &want) != FZN_TRANSFER_FULL)
				FAIL(344);

			/* A stalled peer's range comes back, and the window
			 * halves without reaching zero. */
			if (fzn_transfer_expire(&tr, 10u) != 1u)
				FAIL(345);
			if (fzn_transfer_window(&tr) != 1u)
				FAIL(346);

			/* Everything held: NONE, and it is not an error. */
			map[0] = 0x03u;
			if (fzn_transfer_open(&tr, &sp, tslots, 2u) != FZN_TRANSFER_OK)
				FAIL(347);
			if (fzn_transfer_next_want(&tr, 1u, 0u, 1u, 10u, &want) != FZN_TRANSFER_NONE)
				FAIL(348);
			if (fzn_transfer_err_str(FZN_TRANSFER_FULL) == NULL)
				FAIL(349);
		}

		/* The scrub, walked for the thing a consumer must size before
		 * it can call anything: the grid. An array sized by guess is
		 * refused rather than written past. */
		{
			fzn_scrub_t sc;
			uint8_t cell_roots[FZN_SCRUB_MAX_CELLS(2) * FZN_BLOB_HASH_LEN];
			uint8_t cell_seals[FZN_SCRUB_SEALED_LEN(FZN_SCRUB_MAX_CELLS(2))];

			memset(&sp, 0, sizeof(sp));
			sp.present = map;
			sp.leaves = 2u;
			sp.present_len = sizeof(map);
			sp.ops = &nops;
			map[0] = 0x03u;
			sp.have = 2u;

			if (fzn_scrub_cells(2u) != 1u)
				FAIL(350);
			if (fzn_scrub_cells(0u) != 0u)
				FAIL(351);
			if (fzn_scrub_open(&sc, &sp, cell_roots, FZN_SCRUB_MAX_CELLS(2),
			                   cell_seals, sizeof(cell_seals)) != FZN_SCRUB_OK)
				FAIL(352);
			/* Too small for the grid: refused, not written past. */
			if (fzn_scrub_open(&sc, &sp, cell_roots, 0u, cell_seals,
			                   sizeof(cell_seals)) != FZN_SCRUB_ERR_MALFORMED)
				FAIL(353);
			if (fzn_scrub_err_str(FZN_SCRUB_DONE) == NULL)
				FAIL(354);
		}

		/* TIER NAMESPACES, which this library does not have and does
		 * not need. Sec 110 carries the argument; this is the
		 * demonstration, because a design claim nothing runs is a
		 * claim rather than a fact.
		 *
		 * A tier is a per-blob policy value. `state/` resolves "a
		 * value some issuer set, for some subject, of some kind" and
		 * interprets none of them -- and FZN_SUBJECT_LEN is 32, which
		 * is exactly FZN_BLOB_HASH_LEN. So a blob's tier IS a record
		 * about that blob, addressed by the thing that already names
		 * it, and the consumer picks the `kind` that means "tier". */
		{
			fzn_state_t tiers;
			fzn_state_entry_t tier_slots[4];
			fzn_record_t tr;
			fzn_sign_ops_t tops;
			uint8_t owner[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
			uint8_t blob[FZN_SUBJECT_LEN];
			/* THREE BUFFERS, NOT ONE, and the first draft used one
			 * and failed here. A state entry holds `body` as a
			 * POINTER into the record's bytes -- `state.h` says
			 * that buffer "must outlive every view of it and
			 * everything those views are stored in" -- so signing
			 * the next record into the same array rewrites the
			 * value the store is still handing out. The stranger's
			 * refused record corrupted the live one it could not
			 * replace, which is a consumer mistake worth making
			 * here rather than in somebody's daemon. */
			static uint8_t twire[FZN_RECORD_MAX_LEN];
			static uint8_t twire2[FZN_RECORD_MAX_LEN];
			static uint8_t twire3[FZN_RECORD_MAX_LEN];
			static const uint8_t cold[] = "cold";
			static const uint8_t hot[] = "hot";
			const fzn_state_entry_t *cell;
			size_t twrote = 0;
			/* The consumer's number for "this record says a tier".
			 * Nothing in the library knows it. */
			const uint32_t KIND_TIER = 0x54494552u;

			memset(&tops, 0, sizeof(tops));
			tops.sign = always_sign;
			memset(owner, 0x11, sizeof(owner));
			memset(stranger, 0x99, sizeof(stranger));
			memset(blob, 0xb1, sizeof(blob));

			if (fzn_state_init(&tiers, tier_slots, 4) != FZN_STATE_OK)
				FAIL(355);

			if (fzn_record_sign(owner, blob, 0, KIND_TIER, 1, NULL, 1, cold, sizeof(cold),
			                    &tops, twire, sizeof(twire), &twrote) != FZN_RECORD_OK
			    || fzn_record_open(twire, twrote, &tr) != FZN_RECORD_OK)
				FAIL(356);
			if (fzn_state_apply(&tiers, &tr) != FZN_STATE_OK)
				FAIL(356);

			cell = fzn_state_get(&tiers, blob, KIND_TIER);
			if (!cell || cell->body_len != sizeof(cold) ||
			    memcmp(cell->body, cold, sizeof(cold)) != 0)
				FAIL(357);

			/* Retiering is an ordinary later record. */
			if (fzn_record_sign(owner, blob, 0, KIND_TIER, 2, NULL, 2, hot, sizeof(hot),
			                    &tops, twire2, sizeof(twire2), &twrote) != FZN_RECORD_OK
			    || fzn_record_open(twire2, twrote, &tr) != FZN_RECORD_OK)
				FAIL(358);
			if (fzn_state_apply(&tiers, &tr) != FZN_STATE_OK)
				FAIL(358);
			cell = fzn_state_get(&tiers, blob, KIND_TIER);
			if (!cell || memcmp(cell->body, hot, sizeof(hot)) != 0)
				FAIL(359);

			/* AND THE PROPERTY A DIRECTORY NAME DOES NOT HAVE: a
			 * stranger cannot retier somebody else's blob. A tier
			 * expressed as a record is authenticated and
			 * issuer-scoped; a tier expressed as a storage
			 * namespace is whoever can write the directory. */
			if (fzn_record_sign(stranger, blob, 0, KIND_TIER, 99, NULL, 3, cold,
			                    sizeof(cold), &tops, twire3, sizeof(twire3), &twrote)
			            != FZN_RECORD_OK
			    || fzn_record_open(twire3, twrote, &tr) != FZN_RECORD_OK)
				FAIL(360);
			if (fzn_state_apply(&tiers, &tr) != FZN_STATE_ERR_CONFLICT)
				FAIL(360);
			cell = fzn_state_get(&tiers, blob, KIND_TIER);
			if (!cell || memcmp(cell->body, hot, sizeof(hot)) != 0)
				FAIL(361);
		}

		/* RETENTION, FROM OUTSIDE THE LIBRARY. Included above, so the
		 * header compiles for a consumer; called here, so the symbols
		 * are proven EXPORTED as well -- an installed header whose
		 * functions do not link is a header that compiles and lies.
		 *
		 * The cycle is the one a consumer actually performs: say keep
		 * until a deadline, watch the word change AT the deadline, draw
		 * the due list, and give the row back. */
		{
			fzn_catalog_hold_t rows[2];
			fzn_catalog_holds_t holds;
			uint8_t ret_entity[FZN_SUBJECT_LEN];
			fzn_catalog_entity_t out[2];
			size_t dropped = 0;

			memset(ret_entity, 0x5e, sizeof(ret_entity));
			if (fzn_catalog_holds_init(&holds, rows, 2) != FZN_CATALOG_OK)
				FAIL(362);
			if (fzn_catalog_retain_until(&holds, ret_entity, FZN_SUBJECT_LEN,
			                               FZN_CATALOG_RETAIN_KEEP, 100,
			                               FZN_CATALOG_RETAIN_DROP)
			    != FZN_CATALOG_OK)
				FAIL(363);
			if (!fzn_catalog_keeps(&holds, ret_entity, FZN_SUBJECT_LEN, 99))
				FAIL(364);
			if (fzn_catalog_keeps(&holds, ret_entity, FZN_SUBJECT_LEN, 100))
				FAIL(365);
			if (fzn_catalog_due(&holds, 100, out, 2, &dropped) != 1
			    || dropped != 0)
				FAIL(366);
			if (fzn_catalog_retain(&holds, ret_entity, FZN_SUBJECT_LEN,
			                         FZN_CATALOG_RETAIN_DEFAULT)
			    != FZN_CATALOG_OK)
				FAIL(367);
			if (fzn_catalog_hold_count(&holds) != 0)
				FAIL(368);
			if (strcmp(fzn_catalog_retention_str(
			                   FZN_CATALOG_RETAIN_KEEP), "keep") != 0)
				FAIL(369);
		}

		/* THE SWEEP PLANNER, FROM OUTSIDE. It plans and removes
		 * nothing, so a consumer can run it here without a filestore --
		 * which is the property worth proving from outside as much as
		 * the symbols are. */
		{
			uint8_t host_a[32], host_b[32], sweep_e[FZN_SUBJECT_LEN];
			fzn_catalog_assertion_t aset[2];
			fzn_catalog_sweep_t sjob;
			fzn_catalog_removal_t srows[2], srow;
			fzn_catalog_sweep_plan_t splan;
			size_t sdone = 0, stotal = 0;
			size_t k;

			memset(host_a, 0x71, sizeof(host_a));
			memset(host_b, 0x72, sizeof(host_b));
			memset(sweep_e, 0x73, sizeof(sweep_e));
			for (k = 0; k < 2; k++) {
				memset(&aset[k], 0, sizeof(aset[k]));
				aset[k].entity = sweep_e;
				aset[k].entity_len = sizeof(sweep_e);
				aset[k].name = (const uint8_t *)"held";
				aset[k].name_len = 4;
				aset[k].attr_class = FZN_CATALOG_FACT;
				aset[k].scope = FZN_CATALOG_ESTATE;
				aset[k].merge = FZN_CATALOG_UNION;
				aset[k].capability = FZN_CATALOG_CAP_HOLDER;
				aset[k].live = 1;
				aset[k].issuer_len = 32;
			}
			aset[0].issuer = host_a;
			aset[1].issuer = host_b;

			if (fzn_catalog_sweep_capture(aset, 2, NULL, host_a, 32, 1, 0,
			                                NULL, &sjob, srows, 2, &splan)
			    != FZN_CATALOG_OK)
				FAIL(370);
			if (splan.planned != 1)
				FAIL(371);
			if (fzn_catalog_sweep_at(&sjob, &srow) != FZN_CATALOG_OK
			    || memcmp(srow.entity, sweep_e, sizeof(sweep_e)) != 0)
				FAIL(372);
			if (fzn_catalog_sweep_advance(&sjob) != FZN_CATALOG_OK)
				FAIL(373);
			if (fzn_catalog_sweep_progress(&sjob, &sdone, &stotal)
			            != FZN_CATALOG_OK
			    || sdone != 1 || stotal != 1)
				FAIL(374);
			/* And the last copy is refused, which is the guard a
			 * consumer most needs to be sure is alive. */
			if (fzn_catalog_sweep_capture(aset, 1, NULL, host_a, 32, 1, 0,
			                                NULL, &sjob, srows, 2, &splan)
			    != FZN_CATALOG_OK)
				FAIL(375);
			if (splan.planned != 0 || splan.last_copy != 1)
				FAIL(376);

			/* COPY, over the same set. The offer's scope check is
			 * the one worth proving from outside: without it a
			 * want list is a request for any bytes whose hash a
			 * peer can name. */
			{
				fzn_catalog_copy_t cplan;
				fzn_catalog_entity_t cout[2], cwants[2];
				uint8_t stranger[FZN_SUBJECT_LEN];

				memset(stranger, 0x74, sizeof(stranger));
				memcpy(cwants[0].b, sweep_e, sizeof(sweep_e));
				memcpy(cwants[1].b, stranger, sizeof(stranger));

				if (fzn_catalog_copy_holdings(aset, 2, host_a, 32, cout, 2,
				                                &cplan) != FZN_CATALOG_OK)
					FAIL(377);
				if (cplan.written != 1 || cplan.already_held != 1)
					FAIL(378);
				if (fzn_catalog_copy_offer(aset, 2, host_a, 32, cwants, 2,
				                             cout, 2, &cplan)
				    != FZN_CATALOG_OK)
					FAIL(379);
				if (cplan.written != 1 || cplan.unknown != 1)
					FAIL(380);
			}

			/* FILING, from outside. The property worth proving
			 * here is the one that moved: a filing whose link is
			 * retracted stops answering, with nothing calling in
			 * to say the link went away. */
			{
				fzn_catalog_assertion_t fset[1];
				fzn_catalog_filing_t frows[2];
				fzn_catalog_filings_t filings;
				fzn_catalog_move_t fmoves[2];
				fzn_catalog_refile_t fjob;
				const uint8_t dim[] = "place";
				const uint8_t where[] = "/photos/2026";

				memset(&fset[0], 0, sizeof(fset[0]));
				fset[0].issuer = host_a;   fset[0].issuer_len = 32;
				fset[0].entity = sweep_e;
				fset[0].entity_len = sizeof(sweep_e);
				fset[0].name = dim;        fset[0].name_len = 5;
				fset[0].value = where;     fset[0].value_len = 12;
				fset[0].attr_class = FZN_CATALOG_LABEL;
				fset[0].scope = FZN_CATALOG_ESTATE;
				fset[0].merge = FZN_CATALOG_UNION;
				fset[0].capability = FZN_CATALOG_CAP_NONE;
				fset[0].live = 1;

				if (fzn_catalog_filings_init(&filings, frows, 2)
				    != FZN_CATALOG_OK)
					FAIL(381);
				if (fzn_catalog_file_under(&filings, fset, 1, sweep_e,
				                             sizeof(sweep_e), dim, 5,
				                             where, 12) != FZN_CATALOG_OK)
					FAIL(382);
				if (!fzn_catalog_filed_under(&filings, fset, 1, sweep_e,
				                               sizeof(sweep_e)))
					FAIL(383);
				if (fzn_catalog_refile_capture(&filings, &fjob, fmoves, 2)
				    != FZN_CATALOG_OK || fjob.used != 1)
					FAIL(384);

				/* The link is retracted, and nothing tells the
				 * filing table. */
				fset[0].live = 0;
				if (fzn_catalog_filed_under(&filings, fset, 1, sweep_e,
				                              sizeof(sweep_e)))
					FAIL(385);
				if (fzn_catalog_filing_prune(&filings, fset, 1) != 1)
					FAIL(386);
				if (fzn_catalog_filing_count(&filings) != 0)
					FAIL(387);
			}

			/* THE QUEUED PURGE, from outside. The property worth
			 * proving here is the one C19a names as the thing an
			 * implementation gets wrong by being helpful: the
			 * consensus set is pinned when the purge is queued. */
			{
				fzn_catalog_purge_t prows[2];
				fzn_catalog_purges_t purges;
				size_t pinned = 0, agreed = 0;

				if (fzn_catalog_purges_init(&purges, prows, 2)
				    != FZN_CATALOG_OK)
					FAIL(388);
				if (fzn_catalog_purge_queue(&purges, aset, 2, sweep_e,
				                            sizeof(sweep_e))
				    != FZN_CATALOG_OK)
					FAIL(389);
				if (fzn_catalog_purge_progress(&purges, sweep_e,
				                               sizeof(sweep_e), &pinned,
				                               &agreed) != FZN_CATALOG_OK
				    || pinned != 2 || agreed != 0)
					FAIL(390);
				/* Not eliminable until every pinned host agrees. */
				if (fzn_catalog_purge_eliminate(&purges, sweep_e,
				                                sizeof(sweep_e))
				    != FZN_CATALOG_ERR_BUSY)
					FAIL(391);
				if (fzn_catalog_purge_agree(&purges, sweep_e,
				                            sizeof(sweep_e), host_a, 32)
				    != FZN_CATALOG_OK)
					FAIL(392);
				if (fzn_catalog_purge_agree(&purges, sweep_e,
				                            sizeof(sweep_e), host_b, 32)
				    != FZN_CATALOG_OK)
					FAIL(393);
				if (!fzn_catalog_purge_closed(&purges, sweep_e,
				                              sizeof(sweep_e)))
					FAIL(394);
				if (fzn_catalog_purge_eliminate(&purges, sweep_e,
				                                sizeof(sweep_e))
				    != FZN_CATALOG_OK)
					FAIL(395);
			}

			/* C22 FROM OUTSIDE, and the one property a consumer
			 * must not have to re-derive: the ASYMMETRY. A
			 * pattern's own `/` makes a directory, because the
			 * pattern is the operator's. A VALUE's `/` does not,
			 * because a value is another host's assertion and so
			 * is untrusted input that happens to arrive signed. */
			{
				static const uint8_t pat[] = "{place}/{title}";
				static const uint8_t nm_place[] = "place";
				static const uint8_t nm_title[] = "title";
				static const uint8_t v_ok[] = "loft";
				static const uint8_t v_out[] = "../../etc";
				static const uint8_t v_title[] = "roof";
				fzn_catalog_assertion_t mset[2];
				uint8_t path[64];
				size_t plen = 0, at = 0;

				memset(mset, 0, sizeof(mset));
				mset[0].entity = sweep_e;
				mset[0].entity_len = sizeof(sweep_e);
				mset[0].name = nm_place;
				mset[0].name_len = sizeof(nm_place) - 1u;
				mset[0].value = v_ok;
				mset[0].value_len = sizeof(v_ok) - 1u;
				mset[0].live = 1;
				mset[1] = mset[0];
				mset[1].name = nm_title;
				mset[1].name_len = sizeof(nm_title) - 1u;
				mset[1].value = v_title;
				mset[1].value_len = sizeof(v_title) - 1u;

				/* The control, which must still pass -- a
				 * refusal that refused everything would
				 * satisfy the attack case and protect
				 * nothing. */
				if (fzn_catalog_materialise(pat, sizeof(pat) - 1u, mset, 2,
				                            sweep_e, sizeof(sweep_e),
				                            path, sizeof(path), &plen, &at)
				    != FZN_CATALOG_OK
				    || plen != 9u || memcmp(path, "loft/roof", 9) != 0)
					FAIL(396);

				/* The same pattern, one value climbing out of
				 * the managed root (C14). */
				mset[0].value = v_out;
				mset[0].value_len = sizeof(v_out) - 1u;
				if (fzn_catalog_materialise(pat, sizeof(pat) - 1u, mset, 2,
				                            sweep_e, sizeof(sweep_e),
				                            path, sizeof(path), &plen, &at)
				    != FZN_CATALOG_ERR_KIND)
					FAIL(397);
				/* And the rule is reachable on its own, for a
				 * consumer naming a file some other way. */
				if (fzn_catalog_path_component_ok(v_out, sizeof(v_out) - 1u)
				    || !fzn_catalog_path_component_ok(v_ok, sizeof(v_ok) - 1u))
					FAIL(398);

				/* A missing attribute is refused, not
				 * substituted empty: " - roof" is a name
				 * nobody asked for, and the offset says
				 * which `{` could not be answered. */
				mset[0].live = 0;
				at = 0;
				if (fzn_catalog_materialise(pat, sizeof(pat) - 1u, mset, 2,
				                            sweep_e, sizeof(sweep_e),
				                            path, sizeof(path), &plen, &at)
				    != FZN_CATALOG_ERR_ABSENT || at != 0u)
					FAIL(399);
			}

			/* C15 FROM OUTSIDE. The property a consumer must not
			 * have to re-derive is the reach of a promotion: it
			 * makes ONE entity writable in ONE place, and the
			 * predicate is asked at the write rather than held. */
			{
				static const uint8_t arch[] = "archive";
				fzn_catalog_source_t source_rows[2];
				fzn_catalog_source_table_t csources;
				fzn_catalog_promotion_t crows[2];
				fzn_catalog_promotions_t cproms;

				if (fzn_catalog_sources_init(&csources, source_rows, 2)
				    != FZN_CATALOG_OK)
					FAIL(400);
				if (fzn_catalog_promotions_init(&cproms, crows, 2)
				    != FZN_CATALOG_OK)
					FAIL(401);
				if (fzn_catalog_source_declare(&csources, arch,
				                               sizeof(arch) - 1u,
				                               FZN_CATALOG_POLICY_REFERENCED)
				    != FZN_CATALOG_OK)
					FAIL(402);
				/* Read-only until somebody names an entry. */
				if (fzn_catalog_writable(&csources, &cproms, sweep_e,
				                         sizeof(sweep_e), arch,
				                         sizeof(arch) - 1u,
				                         (const uint8_t *)"a/b", 3))
					FAIL(403);
				if (fzn_catalog_promote(&cproms, &csources, sweep_e,
				                        sizeof(sweep_e), arch,
				                        sizeof(arch) - 1u,
				                        (const uint8_t *)"a/b", 3)
				    != FZN_CATALOG_OK)
					FAIL(404);
				/* The control: that entry, at that path. */
				if (!fzn_catalog_writable(&csources, &cproms, sweep_e,
				                          sizeof(sweep_e), arch,
				                          sizeof(arch) - 1u,
				                          (const uint8_t *)"a/b", 3))
					FAIL(405);
				/* And not the directory holding it. */
				if (fzn_catalog_writable(&csources, &cproms, sweep_e,
				                         sizeof(sweep_e), arch,
				                         sizeof(arch) - 1u,
				                         (const uint8_t *)"a", 1))
					FAIL(406);
				/* A promotion is withdrawable, which is what
				 * makes the predicate a question and not a
				 * grant a caller may keep. */
				if (fzn_catalog_demote(&cproms, sweep_e, sizeof(sweep_e))
				    != FZN_CATALOG_OK)
					FAIL(407);
				if (fzn_catalog_writable(&csources, &cproms, sweep_e,
				                         sizeof(sweep_e), arch,
				                         sizeof(arch) - 1u,
				                         (const uint8_t *)"a/b", 3))
					FAIL(408);
			}

			/* THE SIGNED SHARD INDEX, from outside. A consumer's
			 * first act on a received index blob is the order
			 * check, because the lookup binary-searches and
			 * cannot notice that what it searches is out of
			 * order -- so the precondition is exercised here
			 * rather than left true and unwritten. */
			{
				fzn_catalog_index_t ix, back;
				fzn_catalog_shard_t shard_plan[3];
				fzn_catalog_blob_root_t roots[3];
				uint8_t head[256];
				uint8_t ibody[3u * FZN_CATALOG_INDEX_ENTRY_LEN];
				fzn_catalog_shard_key_t key;
				size_t hlen = 0, blen = 0, which = 0, i;

				for (i = 0; i < 3; i++) {
					memset(shard_plan[i].first.b, 0, sizeof(shard_plan[i].first.b));
					shard_plan[i].first.b[0] = (uint8_t)(i * 4u);
					shard_plan[i].entries = FZN_CATALOG_SHARD_ENTRIES_MIN;
					memset(roots[i].b, (int)(0x50u + i),
					       sizeof(roots[i].b));
				}
				if (fzn_catalog_index_body_encode(shard_plan, roots, 3, ibody,
				                                  sizeof(ibody), &blen)
				    != FZN_CATALOG_OK)
					FAIL(409);
				if (!fzn_catalog_index_body_ok(ibody, blen, 3))
					FAIL(410);

				memset(&ix, 0, sizeof(ix));
				ix.floor = FZN_CATALOG_SHARD_ENTRIES_MIN;
				ix.shards = 3;
				memset(ix.root.b, 0x5f, sizeof(ix.root.b));
				/* C23c: an index carries its provenance, and all
				 * three fields are required. A consumer that
				 * omits the METHOD is making the one assertion
				 * C23c says an index must not be able to make,
				 * so the encoder refuses it. */
				ix.reg = (const uint8_t *)"a register";
				ix.reg_len = 10;
				ix.snapshot = (const uint8_t *)"v1";
				ix.snapshot_len = 2;
				ix.method = (const uint8_t *)"checked its signature";
				ix.method_len = 21;
				if (fzn_catalog_index_encode(&ix, head, sizeof(head), &hlen)
				    != FZN_CATALOG_OK
				    || hlen != fzn_catalog_index_head_len(10, 2, 21))
					FAIL(411);
				if (fzn_catalog_index_decode(head, hlen, &back)
				    != FZN_CATALOG_OK
				    || back.shards != 3
				    || back.floor != FZN_CATALOG_SHARD_ENTRIES_MIN
				    || back.method_len != 21)
					FAIL(412);
				/* And an index with no method is refused, which
				 * is the half a consumer would otherwise have
				 * to be told. */
				{
					fzn_catalog_index_t bare = ix;

					bare.method_len = 0;
					if (fzn_catalog_index_encode(&bare, head,
					                             sizeof(head), &hlen)
					    != FZN_CATALOG_ERR_MALFORMED)
						FAIL(434);
					fzn_catalog_index_encode(&ix, head, sizeof(head),
					                         &hlen);
				}
				/* The floor travels so a consumer can see the
				 * anonymity set it is about to reveal
				 * interest in, before fetching anything. */
				if (!fzn_catalog_index_body_ok(ibody, blen, back.shards))
					FAIL(413);

				/* A key at a shard's own start belongs to that
				 * shard, which is the boundary a search gets
				 * wrong. */
				key = shard_plan[2].first;
				if (fzn_catalog_index_lookup(ibody, blen, &key, &which)
				    != FZN_CATALOG_OK || which != 2)
					FAIL(414);
				/* And a key below every start is the first
				 * shard's: the ranges cover the whole key
				 * space, so there is no "before the index". */
				memset(key.b, 0, sizeof(key.b));
				if (fzn_catalog_index_lookup(ibody, blen, &key, &which)
				    != FZN_CATALOG_OK || which != 0)
					FAIL(415);
			}

			/* FACET'S CODEC, from outside -- and facet had no
			 * exercise here at all before this, only an include,
			 * so nothing had ever called it as a consumer would.
			 *
			 * The property worth proving is the one the encoding
			 * exists for: an expression has ONE encoding, so
			 * encode-decode-encode is the same bytes and the
			 * result can be hashed for identity. */
			{
				static const uint8_t fdim[] = "genre";
				fzn_facet_term_t fp[2], fdp[2], fdn[2];
				fzn_facet_node_t fmem[2], fdmem[4];
				fzn_facet_expr_t fexpr, fback;
				uint8_t fbuf[128], fagain[128];
				size_t flen = 0, flen2 = 0, fat = 0;

				memset(fp, 0, sizeof(fp));
				fp[0].kind = FZN_FACET_PREFIX;
				fp[0].node.dim = fdim;
				fp[0].node.dim_len = sizeof(fdim) - 1u;
				fp[0].node.id = (const uint8_t *)"aaa";
				fp[0].node.id_len = 3;
				fp[1].kind = FZN_FACET_ALT;
				fp[1].node.dim = fdim;
				fp[1].node.dim_len = sizeof(fdim) - 1u;
				fmem[0].dim = fdim;
				fmem[0].dim_len = sizeof(fdim) - 1u;
				fmem[0].id = (const uint8_t *)"bbb";
				fmem[0].id_len = 3;
				fmem[1] = fmem[0];
				fmem[1].id = (const uint8_t *)"ccc";
				fp[1].members = fmem;
				fp[1].member_count = 2;

				fexpr.pos = fp;
				fexpr.pos_count = 2;
				fexpr.neg = NULL;
				fexpr.neg_count = 0;

				if (fzn_facet_expr_encode(&fexpr, fbuf, sizeof(fbuf),
				                          &flen) != FZN_FACET_OK)
					FAIL(416);
				if (fzn_facet_expr_decode(fbuf, flen, fdp, 2, fdn, 2,
				                          fdmem, 4, &fback, &fat)
				    != FZN_FACET_OK)
					FAIL(417);
				if (fzn_facet_expr_encode(&fback, fagain,
				                          sizeof(fagain), &flen2)
				    != FZN_FACET_OK)
					FAIL(418);
				/* THE CONTROL AND THE POINT: one encoding. */
				if (flen2 != flen || memcmp(fbuf, fagain, flen) != 0)
					FAIL(419);
				/* F8 is structural: a decoded member takes the
				 * term's one dimension, so an alternation
				 * spanning dimensions is not expressible. */
				if (fback.pos[1].members[1].dim != fback.pos[1].node.dim)
					FAIL(420);
				/* And a trailing byte is a second spelling,
				 * which would be a second identity. */
				if (fzn_facet_expr_decode(fbuf, flen + 1u, fdp, 2, fdn,
				                          2, fdmem, 4, &fback, &fat)
				    != FZN_FACET_ERR_MALFORMED)
					FAIL(421);
			}

			/* AND F16 FROM OUTSIDE. A consumer building an
			 * expression has it in whatever order it made the
			 * marks; encode REFUSES that rather than sorting it,
			 * so the sort is the call that makes the refusal
			 * survivable. Exercised here because nothing else in
			 * the library produces F16's order. */
			{
				static const uint8_t fdim2[] = "genre";
				fzn_facet_term_t terms[3];
				fzn_facet_expr_t sexpr;
				uint8_t sbuf[128], sscratch[128];
				size_t spc = 3, snc = 0, slen = 0;
				size_t si;
				static const char *sids[3] = { "ccc", "aaa", "bbb" };

				memset(terms, 0, sizeof(terms));
				for (si = 0; si < 3; si++) {
					terms[si].kind = FZN_FACET_PREFIX;
					terms[si].node.dim = fdim2;
					terms[si].node.dim_len = sizeof(fdim2) - 1u;
					terms[si].node.id = (const uint8_t *)sids[si];
					terms[si].node.id_len = 3;
				}
				sexpr.pos = terms;
				sexpr.pos_count = spc;
				sexpr.neg = NULL;
				sexpr.neg_count = 0;

				/* The control: refused before the sort, so the
				 * pass after it is the sort's doing. */
				if (fzn_facet_expr_encode(&sexpr, sbuf, sizeof(sbuf),
				                          &slen)
				    != FZN_FACET_ERR_MALFORMED)
					FAIL(426);
				if (fzn_facet_expr_sort(terms, &spc, NULL, &snc, sscratch,
				                        sizeof(sscratch))
				    != FZN_FACET_OK)
					FAIL(427);
				sexpr.pos_count = spc;
				if (spc != 3
				    || memcmp(terms[0].node.id, "aaa", 3) != 0
				    || memcmp(terms[2].node.id, "ccc", 3) != 0)
					FAIL(428);
				if (fzn_facet_expr_encode(&sexpr, sbuf, sizeof(sbuf),
				                          &slen) != FZN_FACET_OK)
					FAIL(429);
			}

			/* THE RECEIVE SEQUENCE, from outside. A consumer's
			 * first contact with it is a refusal, so what has to
			 * be usable without the whole fixture is reading one:
			 * which step, which vocabulary, and the module's own
			 * code underneath. */
			{
				fzn_admit_result_t ar;
				fzn_admit_key_t acand[1];
				uint8_t junk[8];

				memset(junk, 0, sizeof(junk));
				/* A null environment is refused before
				 * anything runs, and says so as a shape
				 * fault rather than crashing. */
				fzn_admit(junk, sizeof(junk), 1, NULL, acand, 1, &ar);
				if (ar.step != FZN_ADMIT_SHAPE
				    || ar.vocab != FZN_ADMIT_VOCAB_SEAL)
					FAIL(430);
				/* The two renderers a consumer needs to log a
				 * refusal without a table of its own. */
				if (strcmp(fzn_admit_step_str(FZN_ADMIT_REPLAY),
				           "replay") != 0)
					FAIL(431);
				if (strcmp(fzn_admit_vocab_str(FZN_ADMIT_VOCAB_NO_CHAIN),
				           "no-chain") != 0)
					FAIL(432);
				/* An out-of-range step still renders rather
				 * than reading off the end of a table. */
				if (strcmp(fzn_admit_step_str((fzn_admit_step_t)99),
				           "unknown") != 0)
					FAIL(433);
			}

			/* The chain memo, from outside. The property a consumer
			 * must not have to re-derive is that a hit is never
			 * wrong: a revocation landing and a chain expiring both
			 * end it, and sec 4.7c names only the first. */
			{
				fzn_chain_memo_entry_t ments[2];
				fzn_chain_memo_t cmemo;
				fzn_chain_t cv;
				uint8_t croot[FZN_PUBKEY_LEN];
				uint8_t cpeer[FZN_PUBKEY_LEN];
				fzn_cap_id_t ccap;

				memset(croot, 0xa0, sizeof(croot));
				memset(cpeer, 0xb1, sizeof(cpeer));
				memset(ccap.b, 0xc2, sizeof(ccap.b));
				memset(&cv, 0, sizeof(cv));
				memcpy(cv.root, croot, sizeof(cv.root));
				memcpy(cv.grantee, cpeer, sizeof(cv.grantee));
				cv.capability = ccap;
				cv.hop_count = 1;
				cv.expires_at = 500;

				if (fzn_chain_memo_init(&cmemo, ments, 2) != FZN_CHAIN_OK)
					FAIL(435);
				if (fzn_chain_memo_allows(&cmemo, croot, cpeer, &ccap, 9, 100))
					FAIL(436);
				if (fzn_chain_memo_record(&cmemo, &cv, 9) != FZN_CHAIN_OK)
					FAIL(437);
				/* The control: it hits while live. */
				if (!fzn_chain_memo_allows(&cmemo, croot, cpeer, &ccap, 9,
				                           100))
					FAIL(438);
				/* A revocation landing. */
				if (fzn_chain_memo_allows(&cmemo, croot, cpeer, &ccap, 10,
				                          100))
					FAIL(439);
				/* And the expiry, which the generation cannot
				 * see. */
				if (fzn_chain_memo_allows(&cmemo, croot, cpeer, &ccap, 9,
				                          500))
					FAIL(440);
			}

			/* F20 FROM OUTSIDE: the width belongs to the
			 * dimension, and a run that outgrows it says so. A
			 * consumer that reads the key and not the flag has a
			 * key that misorders and no way to know. */
			{
				static const uint8_t yr[] = "year";
				fzn_facet_dimension_t fdim;
				uint8_t key[32];
				size_t klen = 0;
				int unpadded = -1;

				fdim.name = yr;
				fdim.name_len = sizeof(yr) - 1u;
				fdim.collation = FZN_FACET_COLLATE_NATURAL;
				fdim.digit_width = 4;
				if (fzn_facet_dimension_find(&fdim, 1, yr,
				                             sizeof(yr) - 1u) != &fdim)
					FAIL(422);
				if (fzn_facet_collate_for(&fdim, (const uint8_t *)"9", 1,
				                          key, sizeof(key), &klen,
				                          &unpadded) != FZN_FACET_OK
				    || klen != 4 || memcmp(key, "0009", 4) != 0
				    || unpadded != 0)
					FAIL(423);
				/* A five-digit run in a four-wide dimension. */
				if (fzn_facet_collate_for(&fdim,
				                          (const uint8_t *)"44100", 5,
				                          key, sizeof(key), &klen,
				                          &unpadded) != FZN_FACET_OK
				    || unpadded != 1)
					FAIL(424);
				/* RAW never reports one: there is no padding
				 * for a run to fall short of. */
				fdim.collation = FZN_FACET_COLLATE_RAW;
				if (fzn_facet_collate_for(&fdim,
				                          (const uint8_t *)"44100", 5,
				                          key, sizeof(key), &klen,
				                          &unpadded) != FZN_FACET_OK
				    || klen != 5 || unpadded != 0)
					FAIL(425);
			}
		}

#ifdef FZN_SPOOL_FILE_ON
		/* And the default backend refuses a path it cannot open rather
		 * than handing back ops that fail later. A consumer checking
		 * NULL here is checking the whole of it. */
		{
			fzn_spool_file_t backend;

			if (fzn_spool_file_open(&backend, NULL) != NULL)
				FAIL(242);
			/* Safe on a struct that never opened -- which is the
			 * shape of every cleanup path a caller writes after
			 * the line above returns NULL. */
			backend.fd = -1;
			fzn_spool_file_close(&backend);
			/* And the resume half, which is what a consumer
			 * needs before its first restart mid-transfer: a
			 * checkpoint through a backend that is not open
			 * must refuse rather than write a bitmap for data
			 * it cannot sync. */
			if (fzn_spool_file_checkpoint(&backend, &sp) != FZN_SPOOL_ERR_MALFORMED)
				FAIL(243);
			if (fzn_spool_file_resume(&backend, fake_root, 2u, map, sizeof(map))
			    != FZN_SPOOL_ERR_MALFORMED
			    && fzn_spool_file_resume(&backend, fake_root, 2u, map, sizeof(map))
			       != FZN_SPOOL_ERR_ABSENT)
				FAIL(244);
		}
		/* The node's shelf of note texts, built with the backend it
		 * keeps them in (sec 424): a directory it cannot hold is
		 * refused before anything is made, and its errors render. */
		{
			static fzn_node_shelf_t shelf;

			if (fzn_node_shelf_init(&shelf, "", NULL, NULL, NULL)
			    != FZN_NODE_SHELF_ERR_MALFORMED)
				FAIL(458);
			if (strcmp(fzn_node_shelf_err_str(FZN_NODE_SHELF_ERR_ABSENT), "unknown") == 0)
				FAIL(459);
		}
		/* And its files, sec 490, the same way. */
		{
			static fzn_node_files_t store;

			if (fzn_node_files_init(&store, "", NULL, NULL, NULL)
			    != FZN_NODE_FILES_ERR_MALFORMED)
				FAIL(481);
			if (strcmp(fzn_node_files_err_str(FZN_NODE_FILES_ERR_BUSY), "unknown") == 0)
				FAIL(482);
		}
#endif
	}

	/* Persistence: the contract a consumer needs before its first restart.
	 * Walked rather than compiled, because the property that matters is
	 * the one a naive round trip would lose -- an adopted anchor coming
	 * back adopted rather than claiming it was confirmed. */
	{
		fzn_trust_t anchor_in, anchor_back;
		uint8_t blob[FZN_PERSIST_MAX];
		uint8_t k[FZN_PUBKEY_LEN];
		size_t blob_len = 0;

		memset(k, 0x64, sizeof(k));
		fzn_trust_init(&anchor_in);
		if (fzn_trust_adopt(&anchor_in, k, 99u) != FZN_TRUST_OK)
			FAIL(230);
		if (fzn_persist_trust_pack(&anchor_in, blob, sizeof(blob), &blob_len)
		    != FZN_PERSIST_OK)
			FAIL(231);
		if (fzn_persist_trust_open(blob, blob_len, &anchor_back) != FZN_PERSIST_OK)
			FAIL(232);
		if (!fzn_trust_root(&anchor_back))
			FAIL(233);
		if (memcmp(fzn_trust_root(&anchor_back), k, FZN_PUBKEY_LEN) != 0)
			FAIL(234);
		if (fzn_trust_source_of(&anchor_back) != FZN_TRUST_ADOPTED)
			FAIL(235);
		/* An unanchored trust must not pack: saving one over a real
		 * anchor would succeed and erase it. */
		fzn_trust_init(&anchor_in);
		if (fzn_persist_trust_pack(&anchor_in, blob, sizeof(blob), &blob_len)
		    != FZN_PERSIST_ERR_MALFORMED)
			FAIL(236);

#ifdef FZN_PERSIST_FILE_ON
		/* And the default backend installs, which is the whole point of
		 * shipping one: a consumer should not have to write it. */
		{
			fzn_persist_file_t backend;

			if (fzn_persist_file_init(&backend, NULL) != NULL)
				FAIL(237);
		}
#endif
	}

	/* The authorisation decision, which is the question a consumer asks
	 * before it trusts a record's issuer. Walked rather than compiled,
	 * because the case that matters is the one a consumer produces by
	 * FORGETTING: a zeroed policy must deny. */
	{
		fzn_authz_policy_t zeroed;
		fzn_revocation_store_t empty = { 0 };
		fzn_revocation_t empty_slots[1];
		fzn_cap_id_t any_cap;

		memset(&zeroed, 0, sizeof(zeroed));
		memset(any_cap.b, 0x5b, sizeof(any_cap.b));
		if (fzn_revocation_store_init(&empty, empty_slots, 1) != FZN_CHAIN_OK)
			FAIL(220);

		/* A memset policy is not "unguarded". */
		if (fzn_authz_decide(zeroed, FZN_ORIGIN_REMOTE, NULL, 0, root, 1000, &sign, &empty, NULL)
		    != FZN_AUTHZ_DENIED)
			FAIL(221);
		/* Nor is a required capability with no chain held. */
		if (fzn_authz_decide(fzn_authz_requires(&any_cap, FZN_ORIGIN_ANY), FZN_ORIGIN_REMOTE, NULL, 0, root, 1000, &sign,
		                     &empty, NULL) != FZN_AUTHZ_DENIED)
			FAIL(222);
		/* Only saying so out loud grants, and it says which grant it is. */
		if (fzn_authz_decide(fzn_authz_unguarded(FZN_ORIGIN_ANY), FZN_ORIGIN_REMOTE, NULL, 0, root, 1000, &sign, &empty, NULL)
		    != FZN_AUTHZ_GRANTED_UNGUARDED)
			FAIL(223);
		if ((int)FZN_AUTHZ_DENIED != 0)
			FAIL(224);
	}

	/* The chain store: somewhere for a verified chain to live between
	 * arriving and being needed.
	 *
	 * WALKED RATHER THAN COMPILED, because an installed header nothing
	 * calls is a header this check would pass whatever it declared --
	 * which is what `installcheck` refuses, and rightly.
	 *
	 * The property exercised is the one the module exists to make
	 * difficult to get wrong: holding is not authorising. A chain is
	 * admitted, found, and then looked up again past its expiry, where
	 * the store must refuse to hand it back. */
	{
		fzn_chain_store_t held;
		fzn_chain_entry_t slots[1];
		uint8_t chain_hop_bytes[FZN_HOP_LEN];
		fzn_chain_hop_t chain_hop;
		uint8_t grantee[FZN_PUBKEY_LEN];
		fzn_cap_id_t chain_cap;
		const uint8_t *found = NULL;
		size_t found_len = 0;

		memset(grantee, 0x6d, sizeof(grantee));
		memset(chain_cap.b, 0x6e, sizeof(chain_cap.b));

		if (fzn_chain_store_init(&held, slots, 1) != FZN_CHAIN_OK)
			FAIL(256);
		if (fzn_chain_store_count(&held) != 0u)
			FAIL(257);
		if (fzn_chain_mint(root, grantee, &chain_cap, 100, 5000, 1, &sign, chain_hop_bytes)
		    != FZN_CHAIN_OK)
			FAIL(258);
		if (fzn_hop_open(chain_hop_bytes, FZN_HOP_LEN, &chain_hop) != FZN_CHAIN_OK)
			FAIL(259);
		if (fzn_chain_store_admit(&held, &chain_hop, 1, root, &chain_cap, 200, &sign, NULL, NULL)
		    != FZN_CHAIN_OK)
			FAIL(260);
		if (fzn_chain_store_count(&held) != 1u)
			FAIL(261);
		if (!fzn_chain_store_lookup(&held, root, &chain_cap, grantee, 200, &found, &found_len))
			FAIL(262);
		if (found == NULL || found_len == 0u)
			FAIL(263);
		/* Past its expiry it is withheld, and the out-parameters are
		 * cleared rather than left pointing at the last answer. */
		if (fzn_chain_store_lookup(&held, root, &chain_cap, grantee, 9000, &found, &found_len))
			FAIL(264);
		if (found != NULL || found_len != 0u)
			FAIL(265);

		/* And the serve side: a verdict per want, clipped by the
		 * caller's array, with a zero capacity refused rather than
		 * read as unlimited. */
		{
			fzn_chain_want_t want[2];
			uint8_t holds[2];
			fzn_chain_offer_t offer;

			memset(want, 0, sizeof(want));
			memcpy(want[0].root, root, FZN_PUBKEY_LEN);
			want[0].capability = chain_cap;
			memcpy(want[0].subject, grantee, FZN_PUBKEY_LEN);
			memset(want[1].root, 0x7a, FZN_PUBKEY_LEN);
			memset(want[1].capability.b, 0x7b, FZN_CAP_ID_LEN);
			memset(want[1].subject, 0x7c, FZN_PUBKEY_LEN);

			memset(holds, 0xff, sizeof(holds));
			if (fzn_chain_plan_offer(&held, want, 2, holds, 2, 200, &offer)
			    != FZN_CHAIN_OK)
				FAIL(266);
			if (offer.examined != 2u || offer.held != 1u || offer.truncated != 0)
				FAIL(267);
			if (holds[0] != 1u || holds[1] != 0u)
				FAIL(268);

			memset(holds, 0xff, sizeof(holds));
			if (fzn_chain_plan_offer(&held, want, 2, holds, 1, 200, &offer)
			    != FZN_CHAIN_OK)
				FAIL(269);
			if (offer.examined != 1u || offer.truncated != 1)
				FAIL(270);
			/* The unexamined tail is left alone, so a peer can tell
			 * "not held" from "not looked at". */
			if (holds[1] != 0xffu)
				FAIL(271);
			if (fzn_chain_plan_offer(&held, want, 2, holds, 0, 200, &offer)
			    != FZN_CHAIN_ERR_MALFORMED)
				FAIL(272);
		}
	}

	/* The delivery ledger: what each peer has confirmed holding.
	 *
	 * Walked rather than compiled, because an installed header nothing
	 * calls is one this check would pass whatever it declared. The two
	 * properties exercised are the ones that are not bookkeeping: a
	 * confirmation never moves backwards, and everything unknown is
	 * behind. */
	{
		fzn_ledger_t ledger;
		fzn_ledger_entry_t rows[2];
		uint8_t who[FZN_PUBKEY_LEN], what[FZN_SUBJECT_LEN];

		memset(who, 0x8a, sizeof(who));
		memset(what, 0x8b, sizeof(what));

		if (fzn_ledger_init(&ledger, rows, 2) != FZN_LEDGER_OK)
			FAIL(273);
		if (fzn_ledger_behind(&ledger, who, what, 1u, 1u) == 0)
			FAIL(274);
		if (fzn_ledger_confirm(&ledger, who, what, 1u, 5u) != FZN_LEDGER_OK)
			FAIL(275);
		if (fzn_ledger_confirmed(&ledger, who, what, 1u) != 5u)
			FAIL(276);
		if (fzn_ledger_behind(&ledger, who, what, 1u, 5u) != 0)
			FAIL(277);
		/* A late acknowledgement is reordering, not retraction. */
		if (fzn_ledger_confirm(&ledger, who, what, 1u, 3u) != FZN_LEDGER_ERR_STALE)
			FAIL(278);
		if (fzn_ledger_confirmed(&ledger, who, what, 1u) != 5u)
			FAIL(279);
		if (fzn_ledger_count(&ledger) != 1u)
			FAIL(280);
		if (fzn_ledger_err_str(FZN_LEDGER_ERR_STALE) == NULL)
			FAIL(281);
	}

	/* Key agreement: the seam a consumer fills to get deletable material
	 * into a session transcript. Walked rather than compiled -- install,
	 * agree both ways, rotate, and confirm the rotation destroyed what it
	 * replaced, which is the property forward secrecy rests on. */
	{
		fzn_agree_ops_t aops = { consumer_public_of, consumer_agree, NULL };
		fzn_agree_secret_t a, b;
		uint8_t a_sec[FZN_AGREE_SECRET_LEN], b_sec[FZN_AGREE_SECRET_LEN];
		uint8_t rotated[FZN_AGREE_SECRET_LEN];
		uint8_t sa[FZN_AGREE_SHARED_LEN], sb[FZN_AGREE_SHARED_LEN];
		uint8_t after[FZN_AGREE_SHARED_LEN];
		unsigned i;

		memset(&a, 0, sizeof(a));
		memset(&b, 0, sizeof(b));
		for (i = 0; i < FZN_AGREE_SECRET_LEN; i++) {
			a_sec[i] = (uint8_t)(i + 2u);
			b_sec[i] = (uint8_t)((i * 3u) + 5u);
			rotated[i] = (uint8_t)((i * 7u) + 13u);
		}
		if (fzn_agree_secret_install(&a, &aops, a_sec) != FZN_AGREE_OK)
			FAIL(180);
		if (fzn_agree_secret_install(&b, &aops, b_sec) != FZN_AGREE_OK)
			FAIL(181);
		if (!fzn_agree_secret_public(&a) || !fzn_agree_secret_public(&b))
			FAIL(182);
		if (fzn_agree_shared(&a, &aops, fzn_agree_secret_public(&b), sa) != FZN_AGREE_OK)
			FAIL(183);
		if (fzn_agree_shared(&b, &aops, fzn_agree_secret_public(&a), sb) != FZN_AGREE_OK)
			FAIL(184);
		if (memcmp(sa, sb, FZN_AGREE_SHARED_LEN) != 0)
			FAIL(185);

		/* Rotate, and the old secret must be gone. */
		if (fzn_agree_secret_install(&a, &aops, rotated) != FZN_AGREE_OK)
			FAIL(186);
		if (fzn_agree_secret_generation(&a) != 1u)
			FAIL(187);
		if (fzn_agree_shared(&a, &aops, fzn_agree_secret_public(&b), after) != FZN_AGREE_OK)
			FAIL(188);
		if (memcmp(sa, after, FZN_AGREE_SHARED_LEN) == 0)
			FAIL(189);
		fzn_agree_secret_wipe(&a);
		if (fzn_agree_secret_public(&a) != NULL)
			FAIL(190);
		if (fzn_agree_shared(&a, &aops, fzn_agree_secret_public(&b), after)
		    != FZN_AGREE_ERR_ABSENT)
			FAIL(191);
	}

	/* A session, established from both sides. The property a consumer
	 * depends on is that two hosts reach the same root without agreeing
	 * who started it, so this checks exactly that through the installed
	 * headers -- and then that rotating a prekey moves the root, which is
	 * where the forward secrecy comes from. */
	{
		fzn_agree_ops_t aops = { consumer_public_of, consumer_agree, NULL };
		fzn_hash_ops_t shash = { consumer_hash, NULL };
		fzn_agree_secret_t pa, pb;
		uint8_t sa[FZN_AGREE_SECRET_LEN], sb[FZN_AGREE_SECRET_LEN];
		uint8_t rot[FZN_AGREE_SECRET_LEN];
		uint8_t ida[FZN_SESSION_IDENTITY_LEN], idb[FZN_SESSION_IDENTITY_LEN];
		uint8_t ka[FZN_AEAD_KEY_LEN], kb[FZN_AEAD_KEY_LEN], kc[FZN_AEAD_KEY_LEN];
		uint8_t ca[FZN_COMMITMENT_KEY_LEN], cb[FZN_COMMITMENT_KEY_LEN];
		unsigned i;

		memset(&pa, 0, sizeof(pa));
		memset(&pb, 0, sizeof(pb));
		for (i = 0; i < FZN_AGREE_SECRET_LEN; i++) {
			sa[i] = (uint8_t)(i + 17u);
			sb[i] = (uint8_t)((i * 5u) + 23u);
			rot[i] = (uint8_t)((i * 11u) + 41u);
		}
		memset(ida, 0x1a, sizeof(ida));
		memset(idb, 0xb2, sizeof(idb));

		if (fzn_agree_secret_install(&pa, &aops, sa) != FZN_AGREE_OK)
			FAIL(200);
		if (fzn_agree_secret_install(&pb, &aops, sb) != FZN_AGREE_OK)
			FAIL(201);
		if (!fzn_agree_secret_public(&pa) || !fzn_agree_secret_public(&pb))
			FAIL(202);
		if (fzn_session_establish(&pa, &aops, &shash, ida, idb,
		                          fzn_agree_secret_public(&pb), ka, ca) != FZN_SESSION_OK)
			FAIL(203);
		if (fzn_session_establish(&pb, &aops, &shash, idb, ida,
		                          fzn_agree_secret_public(&pa), kb, cb) != FZN_SESSION_OK)
			FAIL(204);
		/* No role was negotiated and both sides must still agree. */
		if (memcmp(ka, kb, FZN_AEAD_KEY_LEN) != 0)
			FAIL(205);
		if (memcmp(ca, cb, FZN_COMMITMENT_KEY_LEN) != 0)
			FAIL(206);

		/* And a rotation must move the root, or rotation buys nothing. */
		if (fzn_agree_secret_install(&pb, &aops, rot) != FZN_AGREE_OK)
			FAIL(207);
		if (fzn_session_establish(&pa, &aops, &shash, ida, idb,
		                          fzn_agree_secret_public(&pb), kc, ca) != FZN_SESSION_OK)
			FAIL(208);
		if (memcmp(ka, kc, FZN_AEAD_KEY_LEN) == 0)
			FAIL(209);
		/* A session with yourself has no canonical order and is refused. */
		if (fzn_session_establish(&pa, &aops, &shash, ida, ida,
		                          fzn_agree_secret_public(&pb), kc, ca)
		    != FZN_SESSION_ERR_SELF)
			FAIL(210);

		/* And the ephemeral exchange, both halves, since a consumer
		 * that wants sender-side forward secrecy drives exactly this
		 * pair and needs them to agree. */
		{
			fzn_agree_secret_t eph;
			uint8_t es[FZN_AGREE_SECRET_LEN];
			uint8_t ki[FZN_AEAD_KEY_LEN], kr[FZN_AEAD_KEY_LEN];
			uint8_t cki[FZN_COMMITMENT_KEY_LEN], ckr[FZN_COMMITMENT_KEY_LEN];

			memset(&eph, 0, sizeof(eph));
			for (i = 0; i < FZN_AGREE_SECRET_LEN; i++)
				es[i] = (uint8_t)((i * 13u) + 7u);
			if (fzn_agree_secret_install(&eph, &aops, es) != FZN_AGREE_OK)
				FAIL(211);
			if (fzn_session_establish_initiator(&pa, &eph, &aops, &shash, ida, idb,
			                                    fzn_agree_secret_public(&pb), ki,
			                                    cki) != FZN_SESSION_OK)
				FAIL(212);
			if (fzn_session_establish_responder(&pb, &aops, &shash, idb, ida,
			                                    fzn_agree_secret_public(&pa),
			                                    fzn_agree_secret_public(&eph), kr,
			                                    ckr) != FZN_SESSION_OK)
				FAIL(213);
			if (memcmp(ki, kr, FZN_AEAD_KEY_LEN) != 0)
				FAIL(214);
			/* And it is a different session from the base one. */
			if (memcmp(ki, kc, FZN_AEAD_KEY_LEN) == 0)
				FAIL(215);
			/* The ephemeral is destroyed by the caller, which is
			 * the property; this is where a consumer does it. */
			fzn_agree_secret_wipe(&eph);
		}
		fzn_agree_secret_wipe(&pa);
		fzn_agree_secret_wipe(&pb);
	}

	/* The prekey record and the act of pinning it, which are one feature
	 * and are exercised as one: issue, open, verify, pin, then the three
	 * refusals a consumer has to be able to tell apart. */
	{
		uint8_t host[FZN_PUBKEY_LEN], pk1[FZN_PREKEY_LEN], pk2[FZN_PREKEY_LEN];
		uint8_t other[FZN_PUBKEY_LEN];
		uint8_t rec1[FZN_PREKEY_LEN_TOTAL], rec2[FZN_PREKEY_LEN_TOTAL];
		uint8_t rec3[FZN_PREKEY_LEN_TOTAL];
		fzn_prekey_record_t r1, r2, r3;
		fzn_prekey_peer_t peer;

		memset(host, 0x2a, sizeof(host));
		memset(other, 0x2b, sizeof(other));
		memset(pk1, 0x3a, sizeof(pk1));
		memset(pk2, 0x3b, sizeof(pk2));

		if (fzn_prekey_issue(host, pk1, 100u, &sign, rec1) != FZN_PREKEY_OK)
			FAIL(150);
		if (fzn_prekey_issue(host, pk2, 200u, &sign, rec2) != FZN_PREKEY_OK)
			FAIL(151);
		if (fzn_prekey_issue(other, pk1, 300u, &sign, rec3) != FZN_PREKEY_OK)
			FAIL(152);
		if (fzn_prekey_open(rec1, sizeof(rec1), &r1) != FZN_PREKEY_OK)
			FAIL(153);
		if (fzn_prekey_open(rec2, sizeof(rec2), &r2) != FZN_PREKEY_OK)
			FAIL(154);
		if (fzn_prekey_open(rec3, sizeof(rec3), &r3) != FZN_PREKEY_OK)
			FAIL(155);
		if (fzn_prekey_verify(r1, &sign) != FZN_PREKEY_OK)
			FAIL(156);

		fzn_prekey_peer_init(&peer);
		if (fzn_prekey_pin(&peer, r1, &sign, FZN_TRUST_ADOPTED, 1u) != FZN_PREKEY_OK)
			FAIL(157);
		if (fzn_trust_source_of(&peer.trust) != FZN_TRUST_ADOPTED)
			FAIL(158);
		/* A rotation forward, then the same record back again, then a
		 * different host: three outcomes, three codes. */
		if (fzn_prekey_pin(&peer, r2, &sign, FZN_TRUST_ADOPTED, 2u) != FZN_PREKEY_OK)
			FAIL(159);
		if (fzn_prekey_pin(&peer, r1, &sign, FZN_TRUST_ADOPTED, 3u)
		    != FZN_PREKEY_ERR_ROLLBACK)
			FAIL(160);
		if (fzn_prekey_pin(&peer, r3, &sign, FZN_TRUST_ADOPTED, 4u)
		    != FZN_PREKEY_ERR_WRONG_HOST)
			FAIL(161);
		/* And a rotation must not raise an adopted anchor to a
		 * confirmed one, which is the provenance a consumer shows its
		 * user. */
		if (fzn_trust_source_of(&peer.trust) != FZN_TRUST_ADOPTED)
			FAIL(162);
	}

	/* Selective disclosure: commit two fields, take the root over them, and
	 * verify one against it without the other. A consumer doing this
	 * touches every call in the module, so every call is exercised rather
	 * than merely declared. */
	{
		uint8_t committed[2][FZN_DISCLOSE_MAX_LEN];
		uint8_t leaves[2][FZN_BLOB_HASH_LEN];
		uint8_t droot[FZN_BLOB_HASH_LEN];
		uint8_t dproof[FZN_BLOB_MAX_DEPTH * FZN_BLOB_HASH_LEN];
		static const uint8_t SHOWN[] = "region: north";
		static const uint8_t WITHHELD[] = "exact street";
		fzn_blob_tree_t dtree;
		fzn_hash_ops_t dhash = { consumer_hash, NULL };
		fzn_random_ops_t drng = { consumer_fill, NULL };
		const uint8_t *back = NULL;
		size_t dlens[2] = { 0, 0 };
		size_t back_len = 0;
		unsigned dcount = 0;

		if (fzn_disclose_commit(&drng, SHOWN, sizeof(SHOWN) - 1u, committed[0],
		                        sizeof(committed[0]), &dlens[0]) != FZN_DISCLOSE_OK)
			FAIL(318);
		if (fzn_disclose_commit(&drng, WITHHELD, sizeof(WITHHELD) - 1u, committed[1],
		                        sizeof(committed[1]), &dlens[1]) != FZN_DISCLOSE_OK)
			FAIL(319);
		if (memcmp(committed[0], committed[1], FZN_DISCLOSE_SALT_LEN) == 0)
			FAIL(320);

		fzn_blob_tree_init(&dtree);
		if (fzn_disclose_leaf(&dhash, committed[0], dlens[0], leaves[0])
		    != FZN_DISCLOSE_OK)
			FAIL(321);
		if (fzn_disclose_leaf(&dhash, committed[1], dlens[1], leaves[1])
		    != FZN_DISCLOSE_OK)
			FAIL(322);
		if (fzn_blob_tree_push(&dhash, &dtree, leaves[0]) != FZN_BLOB_OK)
			FAIL(323);
		if (fzn_blob_tree_push(&dhash, &dtree, leaves[1]) != FZN_BLOB_OK)
			FAIL(324);
		if (fzn_blob_tree_root(&dhash, &dtree, droot) != FZN_BLOB_OK)
			FAIL(325);
		if (fzn_blob_proof_build(&dhash, &leaves[0][0], 2u, 0u, dproof, sizeof(dproof),
		                         &dcount) != FZN_BLOB_OK)
			FAIL(326);
		if (fzn_disclose_verify(&dhash, committed[0], dlens[0], 0u, 2u, dproof, dcount,
		                        droot, &back, &back_len) != FZN_DISCLOSE_OK)
			FAIL(327);
		if (back_len != sizeof(SHOWN) - 1u || memcmp(back, SHOWN, back_len) != 0)
			FAIL(328);
		/* The withheld field is not in this disclosure, and claiming
		 * the disclosed one sits where it does not is refused. */
		if (fzn_disclose_verify(&dhash, committed[0], dlens[0], 1u, 2u, dproof, dcount,
		                        droot, &back, &back_len) != FZN_DISCLOSE_ERR_PROOF)
			FAIL(329);
		if (back != NULL || back_len != 0)
			FAIL(330);
		if (fzn_disclose_err_str(FZN_DISCLOSE_ERR_PROOF) == NULL)
			FAIL(331);
	}

	/* The provisioning card: packed, opened, verified, and taken through
	 * the text form a code carries and back. A consumer that provisions a
	 * device touches all five calls, so all five are exercised rather than
	 * merely declared. */
	{
		uint8_t card_root[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
		uint8_t pk[FZN_PREKEY_LEN];
		uint8_t card_hop[FZN_HOP_LEN];
		uint8_t rec[FZN_PREKEY_LEN_TOTAL];
		uint8_t card[FZN_PROVISION_MAX_LEN];
		uint8_t back[FZN_PROVISION_MAX_LEN];
		char text[FZN_PROVISION_TEXT_MAX_LEN];
		fzn_provision_card_t opened;
		fzn_cap_id_t card_cap;
		size_t card_len = 0;
		size_t back_len = 0;

		memset(card_root, 0x4a, sizeof(card_root));
		memset(grantee, 0x4b, sizeof(grantee));
		memset(pk, 0x4c, sizeof(pk));
		memset(&card_cap, 0x4d, sizeof(card_cap));

		if (fzn_chain_mint(card_root, grantee, &card_cap, 100u, 0u, 1, &sign, card_hop)
		    != FZN_CHAIN_OK)
			FAIL(305);
		if (fzn_prekey_issue(card_root, pk, 100u, &sign, rec) != FZN_PREKEY_OK)
			FAIL(306);
		if (fzn_provision_pack(card_root, (const uint8_t (*)[FZN_HOP_LEN])card_hop, 1u, NULL, 0, rec,
		                       900u, &sign, card, sizeof(card), &card_len)
		    != FZN_PROVISION_OK)
			FAIL(307);
		if (card_len != FZN_PROVISION_LEN(1, 0))
			FAIL(308);
		if (fzn_provision_open(card, card_len, &opened) != FZN_PROVISION_OK)
			FAIL(309);
		if (opened.expires_at != 900u)
			FAIL(310);
		if (fzn_provision_verify(opened, &sign, 800u) != FZN_PROVISION_OK)
			FAIL(311);
		if (fzn_provision_verify(opened, &sign, 901u) != FZN_PROVISION_ERR_EXPIRED)
			FAIL(312);
		/* A truncated card is refused for its shape, which is the code a
		 * consumer distinguishes from a bad signature. */
		if (fzn_provision_open(card, card_len - 1u, &opened) != FZN_PROVISION_ERR_SHAPE)
			FAIL(313);
		if (fzn_provision_text(card, card_len, text, sizeof(text)) != FZN_PROVISION_OK)
			FAIL(314);
		if (fzn_provision_from_text(text, back, sizeof(back), &back_len)
		    != FZN_PROVISION_OK)
			FAIL(315);
		if (back_len != card_len || memcmp(back, card, card_len) != 0)
			FAIL(316);
		if (fzn_provision_err_str(FZN_PROVISION_ERR_EXPIRED) == NULL)
			FAIL(317);
	}

	/* The roster: the root adds a subject and removes it, and a consumer
	 * reads the answer. sec 388. */
	{
		static fzn_roster_entry_t entries[4];
		static fzn_roster_writer_t writers[2];
		uint8_t writer[FZN_PUBKEY_LEN], subject[FZN_PUBKEY_LEN];
		uint8_t inc[FZN_ROSTER_INCARNATION_LEN], got[FZN_ROSTER_INCARNATION_LEN];
		uint8_t rec[FZN_ROSTER_MAX_LEN];
		size_t rec_len = 0;
		fzn_roster_t roster;
		fzn_roster_record_t view;
		fzn_roster_authority_t authority;
		fzn_cap_id_t roster_cap;

		memset(writer, 0x4a, sizeof(writer));
		memset(subject, 0x5a, sizeof(subject));
		memset(inc, 0x5b, sizeof(inc));
		memset(&roster_cap, 0x5c, sizeof(roster_cap));
		memset(&authority, 0, sizeof(authority));
		authority.root = writer;
		authority.capability = &roster_cap;
		authority.sign = &sign;

		if (fzn_roster_init(&roster, entries, 4, writers, 2) != FZN_ROSTER_OK)
			FAIL(441);
		if (fzn_roster_issue_add(writer, subject, inc, 1u, &sign, rec, sizeof(rec), &rec_len)
		            != FZN_ROSTER_OK
		    || fzn_roster_open(rec, rec_len, &view) != FZN_ROSTER_OK
		    || fzn_roster_admit(&roster, view, NULL, 0u, &authority) != FZN_ROSTER_OK)
			FAIL(442);
		if (!fzn_roster_active(&roster, subject, NULL, 1u, got)
		    || memcmp(got, inc, sizeof(inc)) != 0)
			FAIL(443);
		if (fzn_roster_issue_remove(writer, subject, inc, 2u, &sign, rec, sizeof(rec),
		                            &rec_len) != FZN_ROSTER_OK
		    || fzn_roster_open(rec, rec_len, &view) != FZN_ROSTER_OK
		    || fzn_roster_admit(&roster, view, NULL, 0u, &authority) != FZN_ROSTER_OK)
			FAIL(444);
		if (fzn_roster_active(&roster, subject, NULL, 1u, got)
		    || fzn_roster_state(&roster, subject, inc, NULL, 1u) != FZN_ROSTER_RETIRED)
			FAIL(445);
		if (fzn_roster_err_str(FZN_ROSTER_ERR_UNSUPPORTED) == NULL)
			FAIL(446);
	}

	/* The ratchet, walked rather than compiled: one step, a fast-forward
	 * that must agree with stepping, and the two refusals a consumer has
	 * to be able to tell apart. */
	{
		fzn_hash_ops_t rhash = { consumer_hash, NULL };
		fzn_ratchet_chain_t ratchet;
		fzn_ratchet_chain_t next_ratchet;
		uint8_t ck[FZN_CHAIN_KEY_LEN];
		uint8_t stepped[FZN_CHAIN_KEY_LEN];
		uint8_t mk[FZN_MESSAGE_KEY_LEN];
		uint8_t jumped[FZN_MESSAGE_KEY_LEN];
		unsigned i;

		memset(ck, 0x71, sizeof(ck));
		memcpy(stepped, ck, sizeof(stepped));
		for (i = 0; i <= 3u; i++)
			if (fzn_ratchet_derive(&rhash, stepped, mk, stepped) != FZN_RATCHET_OK)
				FAIL(140);

		fzn_ratchet_init(&ratchet, ck, 0);
		/* THE WHOLE RECIPE, since it is the thing a consumer has to get
		 * right: derive into a SEPARATE chain, verify, then commit. The
		 * in-place form is refused, so there is no other way to spell
		 * it. */
		if (fzn_ratchet_advance(&rhash, &ratchet, 3u, jumped, &next_ratchet, NULL, 0,
		                        NULL, NULL) != FZN_RATCHET_OK)
			FAIL(141);
		if (memcmp(jumped, mk, FZN_MESSAGE_KEY_LEN) != 0)
			FAIL(142);
		if (ratchet.seq != 0u || next_ratchet.seq != 4u)
			FAIL(143);
		ratchet = next_ratchet; /* committed, as a real caller would after opening */
		if (fzn_ratchet_advance(&rhash, &ratchet, 3u, jumped, &ratchet, NULL, 0, NULL,
		                        NULL) != FZN_RATCHET_ERR_IN_PLACE)
			FAIL(144);
		/* A duplicate and a caller bug must not share a code, which is
		 * the distinction a consumer's logging depends on. */
		if (fzn_ratchet_advance(&rhash, &ratchet, 0, jumped, &next_ratchet, NULL, 0,
		                        NULL, NULL) != FZN_RATCHET_ERR_BEHIND)
			FAIL(145);
		if (fzn_ratchet_advance(&rhash, &ratchet,
		                        ratchet.seq + (uint64_t)FZN_RATCHET_MAX_ADVANCE + 1u,
		                        jumped, &next_ratchet, NULL, 0, NULL, NULL)
		    != FZN_RATCHET_ERR_TOO_FAR)
			FAIL(146);
		fzn_ratchet_wipe(&ratchet);
		fzn_ratchet_wipe(&next_ratchet);
	}

	/* The frame path. A consumer takes this to open a datagram, so the
	 * check is that the header and the source go together and that a
	 * refused open is refused -- not that the cryptography works, which
	 * wire/test/seal_test.c covers. A null AEAD is the cheapest refusal
	 * that reaches the argument guard. */
	{
		fzn_opened_t opened;
		uint8_t frame[144];
		uint8_t key[FZN_AEAD_KEY_LEN], ckey[FZN_COMMITMENT_KEY_LEN];
		fzn_hash_ops_t hash;

		memset(frame, 0, sizeof(frame));
		memset(key, 0x11, sizeof(key));
		memset(ckey, 0x22, sizeof(ckey));
		memset(&hash, 0, sizeof(hash));
		/* The commitment is derived per frame from the nonce now, so a
		 * consumer hands over the commitment KEY and a hash seam rather
		 * than a finished commitment it could not have computed. */
		if (fzn_seal_open(frame, sizeof(frame), key, ckey, &hash, NULL, &opened) !=
		    FZN_SEAL_ERR_MALFORMED)
			FAIL(18);
		if (FZN_AEAD_NONCE_LEN != FZN_NONCE_LEN)
			FAIL(19);

		/* PEEKING REFUSES WHAT OPENING REFUSES, which is the property a
		 * consumer selecting a key depends on: `fzn_seal_peek_sender`
		 * runs before any key is chosen, so if it accepted frames
		 * `fzn_seal_open` will not, a receiver would select on a pointer
		 * into something that is not a frame. Asked of the same buffer
		 * the line above just had refused, so the two answers are about
		 * one input rather than two. */
		{
			fzn_peek_t peek, zeroed;
			const uint8_t *claimed = (const uint8_t *)&peek;

			memset(&peek, 0xA5, sizeof(peek));
			memset(&zeroed, 0, sizeof(zeroed));
			/* SHAPE, NOT MALFORMED, AND THE DIFFERENCE IS THE
			 * POINT. `fzn_seal_open` above answers MALFORMED for
			 * this buffer because it was handed a null AEAD --
			 * a caller's bug. Peek takes no ops at all, so the only
			 * thing it can object to is the bytes, and it says so
			 * with its own code: an all-zero frame is not the shape
			 * the schema describes. A consumer that folded the two
			 * together would report its own mistakes as a peer's
			 * bad datagrams. */
			if (fzn_seal_peek(frame, sizeof(frame), &peek) !=
			    FZN_SEAL_ERR_SHAPE)
				FAIL(25);
			/* A REFUSAL LEAVES THE STRUCT ZEROED, which is better
			 * than leaving it alone and is what a consumer can
			 * rely on: both peek calls clear their output BEFORE
			 * validating, so a caller that ignores the return code
			 * reads zeroes rather than whatever was on its stack.
			 * Compared whole rather than field by field, because a
			 * check naming two fields passes a refusal that wrote
			 * a third. */
			if (memcmp(&peek, &zeroed, sizeof(peek)) != 0)
				FAIL(26);
			if (fzn_seal_peek_sender(frame, sizeof(frame), &claimed) !=
			    FZN_SEAL_ERR_SHAPE)
				FAIL(27);
			/* And the narrow call nulls its pointer for the same
			 * reason, rather than leaving the caller's sentinel. */
			if (claimed != NULL)
				FAIL(28);
		}

		/* THE COMMAND VOCABULARY, AS LITERALS. `fzn_kind` is a closed
		 * four-value set with a consumer's own commands in the sealed
		 * payload beneath it, so these numbers are part of what two
		 * implementations must agree on. Written out rather than
		 * compared against each other: a check that says only that they
		 * differ is satisfied by any four values. */
		if (FZN_KIND_NOP != 0u || FZN_KIND_UNIT != 1u ||
		    FZN_KIND_CHUNK != 2u || FZN_KIND_ACK != 3u)
			FAIL(29);
	}

	/* The nonce source. A consumer needs one before it can seal anything,
	 * and the property worth a line here is the refusal: an ops with no
	 * fill must not produce a nonce, which is what a platform without a
	 * source leaves behind. */
	{
		fzn_random_ops_t rng = { NULL, NULL };
		/* `aead_nonce` rather than `nonce`, which is taken by the
		 * outer FZN_NONCE_LEN buffer. The two constants are equal
		 * and wire/seal.c now asserts they stay so, but a consumer
		 * building with -Wshadow should not have to establish that
		 * from a warning our own conformance check emitted. */
		uint8_t aead_nonce[FZN_AEAD_NONCE_LEN];

		memset(aead_nonce, 0x5a, sizeof(aead_nonce));
		if (fzn_nonce_next(&rng, aead_nonce) != 0)
			FAIL(20);
		fzn_random_system_init(&rng);
#if defined(__linux__)
		if (!rng.fill || fzn_nonce_next(&rng, aead_nonce) != 1)
			FAIL(21);
#endif
	}

	/* THE TREE, EXERCISED RATHER THAN MERELY INCLUDED. `installcheck`
	 * requires every installed header to be included here, and an include
	 * alone proves only that the header parses. These calls are the ones a
	 * consumer building a nesting structure actually makes, and the two
	 * that matter are the ones with no single right answer to guess:
	 * running out of order keys, and a set the root cannot fully reach. */
	{
		uint8_t parent[FZN_TREE_ID_LEN];
		uint8_t ids[2][FZN_TREE_ID_LEN];
		uint8_t body[FZN_RECORD_BODY_MAX];
		fzn_tree_node_t nodes[2];
		const fzn_tree_node_t *kids[2];
		fzn_tree_walk_t walk;
		uint8_t mark[2];
		uint64_t order = 0u;
		size_t body_len = 0u;

		memset(parent, 0, sizeof parent);
		if (!fzn_tree_is_root(parent))
			FAIL(249);

		if (fzn_tree_body(parent, 100u, 1u, NULL, 0u,
		                  body, sizeof body, &body_len) != FZN_TREE_OK)
			FAIL(250);
		if (body_len != (size_t)FZN_TREE_BODY_HEADER_LEN)
			FAIL(251);

		/* Adjacent neighbours have no midpoint, and the library says so
		 * without refusing to answer -- a consumer inserting between two
		 * notes needs the key back either way. */
		if (fzn_tree_order_between(4u, 5u, &order) != FZN_TREE_ORDER_EXHAUSTED)
			FAIL(252);
		if (order != 4u)
			FAIL(253);

		memset(ids[0], 1, sizeof ids[0]);
		memset(ids[1], 2, sizeof ids[1]);
		nodes[0].id = ids[0];
		nodes[0].parent = parent;
		nodes[0].content = NULL;
		nodes[0].content_len = 0u;
		nodes[0].order = 10u;
		nodes[0].content_type = 0u;
		/* Node 2 names node 2 as its own parent: a one-node cycle, which
		 * is the shape a walk without a mark array never returns from. */
		nodes[1] = nodes[0];
		nodes[1].id = ids[1];
		nodes[1].parent = ids[1];

		if (fzn_tree_children(nodes, 2u, parent, kids, 2u, &walk) != FZN_TREE_OK)
			FAIL(254);
		if (walk.emitted != 1u || walk.truncated != 0)
			FAIL(255);

		if (fzn_tree_reachable(nodes, 2u, mark, sizeof mark, &walk) != FZN_TREE_OK)
			FAIL(13);
		if (mark[0] == 0u || mark[1] != 0u)
			FAIL(24);
	}

#if defined(FZN_CLI_ON) && defined(FZN_CONSUMER_MONOCYPHER)
	/* THE NODE AS A CALL, sec 670: taken by its address rather than run,
	 * since running it serves for ever. The arrangements that have cli/ and
	 * the binding compile node/daemon.c, so this fails to link where one
	 * leaves it out; daemon.c including the header is what holds the two
	 * to one signature. VOLATILE, because a pointer known not to be NULL
	 * is folded away at -Os and the reference with it: measured, the arm
	 * linked with node/daemon.c left out until it was. */
	{
		int (*volatile run)(int, char **, const fzn_daemon_ext_t *) = fzn_daemon_main;

		if (!run)
			FAIL(572);
	}
#endif

#ifdef FZN_CONSUMER_QR_DECODE
	/* THE RECOGNISER, sec 1213, from the manifest's backend and quirc's
	 * units alone: an empty frame holds no code, and a scan with no
	 * scanner is a usage error. Enough to prove the header, the source
	 * and quirc go together; qr/test/decode_test.c reads real codes. */
	{
		static uint8_t frame[64u * 64u];
		uint8_t out[64];
		fzn_qr_scanner_t *s = fzn_qr_scanner_new(64u, 64u);

		if (!s || fzn_qr_scan_frame(s, frame, 64u, 64u, out, sizeof(out)) != 0
		    || fzn_qr_scan_frame(NULL, frame, 64u, 64u, out, sizeof(out)) != -1)
			FAIL(573);
		fzn_qr_scanner_free(s);
	}
	printf("consumer_check: headers and sources agree, the QR recogniser included\n");
	return 0;
#endif

#ifdef FZN_CONSUMER_FILE_CATALOG
	/* THE FILE CATALOG, sec 2150, from the manifest's backends, the bindings
	 * and a Monocypher: a store that is not there is said to be absent, a
	 * watcher is not run without one, a restore and a pull are asked of
	 * nothing, and a line that is none of the command's is left to its
	 * caller. Enough to prove each source is named and goes with the rest. */
	{
		static fzn_file_catalog_store_t store;
		static fzn_file_catalog_pull_t pull;
		fzn_file_catalog_scan_result_t made;
		fzn_file_catalog_restore_result_t restored;
		fzn_file_catalog_watch_opts_t watch;
		fzn_hash_ops_t hash;
		fzn_aead_ops_t aead;
		fzn_random_ops_t rng;
		char name[] = "consumer", none[] = "none-of-them";
		char *argv[] = { name, none, NULL };

		fzn_hash_monocypher_init(&hash);
		fzn_aead_monocypher_init(&aead);
		fzn_random_system_init(&rng);
		memset(&watch, 0, sizeof(watch));
		if (fzn_file_catalog_store_open(&store, "/nonexistent/fzn", 0, &hash, &aead, &rng) != FZN_FILE_CATALOG_ERR_ABSENT)
			FAIL(576);
		if (fzn_file_catalog_scan(NULL, "/", 0, NULL, NULL, &made) != FZN_FILE_CATALOG_ERR_MALFORMED
		    || fzn_file_catalog_restore(NULL, 1, "/", NULL, NULL, &restored) != FZN_FILE_CATALOG_ERR_MALFORMED)
			FAIL(577);
		if (fzn_file_catalog_watch(NULL, "/", &watch, NULL, NULL, NULL, NULL) == FZN_FILE_CATALOG_OK)
			FAIL(578);
		memset(&pull, 0, sizeof(pull));
		if (!fzn_file_catalog_pull_over(&pull))
			FAIL(579);
		if (fzn_catalog_cli(2, argv, "consumer", NULL) != -1)
			FAIL(580);
	}
	printf("consumer_check: headers and sources agree, the file catalog included\n");
	return 0;
#endif

#ifdef FZN_CONSUMER_MONOCYPHER
	/* One call through each binding, which is this file's standard: enough
	 * to prove the header and the source go together, not a test of the
	 * cryptography -- chain/test/sign_monocypher_test.c does that. */
	{
		fzn_sign_monocypher_t signer;
		fzn_sign_ops_t real_sign;
		fzn_hash_ops_t real_hash;
		/* THE THIRD BINDING, and it was the one left out. The comment
		 * above says two headers were installable and unverifiable; the
		 * fix that followed it covered two of the three and missed
		 * `aead_monocypher.h`, so `make installcheck MONOCYPHER_DIR=...`
		 * failed on exactly the header nobody had included -- in the
		 * configuration the default build never produces, which is why
		 * it went unnoticed. Counting the headers a fix covers against
		 * the headers that exist is the check that was missing. */
		fzn_aead_ops_t real_aead;
		uint8_t derived[FZN_DERIVED_LEN];
		/* SOMETHING TO HASH, AND IT WAS MISSING ENTIRELY. The call below
		 * has always named `region`, which is declared nowhere in this
		 * file -- so this whole block has NEVER COMPILED. It could not
		 * be noticed, because it builds only under
		 * FZN_CONSUMER_MONOCYPHER and that arrangement failed the
		 * header-coverage check first, before the compiler ever reached
		 * this line. A gate that refuses early hides whatever is behind
		 * it. */
		static const uint8_t region[] = "a region to hash";

		memset(&signer, 0, sizeof(signer));
		fzn_sign_monocypher_init(&real_sign, &signer);
		if (!real_sign.verify || real_sign.ctx != &signer)
			FAIL(14);

		/* A verify-only signer holds no key and must not claim to sign. */
		if (signer.can_sign)
			FAIL(15);

		/* PEEK AGAINST A FRAME THAT REALLY IS ONE. The block in the
		 * common path proves peek refuses what open refuses; it cannot
		 * prove peek reads the right fields, because a frame peek would
		 * accept needs the crypto to build. So the positive half lives
		 * here, and it is the half a receiver depends on: `sender` is
		 * what sec 4.7 step 2 selects a key on, and it must be the
		 * sender that was put in rather than some other 32 bytes of a
		 * plaintext head. */
		{
			fzn_send_t what;
			fzn_peek_t peek;
			const uint8_t *claimed = NULL;
			fzn_random_ops_t sys_rng;
			fzn_hash_ops_t peek_hash;
			fzn_aead_ops_t peek_aead;
			uint8_t built[FZN_SEAL_OVERHEAD + 8];
			uint8_t sender_id[FZN_PUBKEY_LEN];
			uint8_t cap_id[FZN_CAP_ID_LEN];
			uint8_t seal_key[FZN_AEAD_KEY_LEN];
			uint8_t seal_ckey[FZN_COMMITMENT_KEY_LEN];
			static const uint8_t payload[8] = "peekable";
			size_t built_len = 0;

			memset(sender_id, 0x7E, sizeof(sender_id));
			memset(cap_id, 0x3C, sizeof(cap_id));
			memset(seal_key, 0x41, sizeof(seal_key));
			memset(seal_ckey, 0x42, sizeof(seal_ckey));
			fzn_hash_monocypher_init(&peek_hash);
			fzn_aead_monocypher_init(&peek_aead);
			fzn_random_system_init(&sys_rng);

			memset(&what, 0, sizeof(what));
			what.sender = sender_id;
			what.capability = cap_id;
			what.payload = payload;
			what.payload_len = sizeof(payload);
			/* Seconds, as the call takes them, within what the frame's
			 * microseconds hold (sec 1417): every byte still distinct. */
			what.expires_at = 0x0000000102030405ull;
			what.msg = 0xCAFEBABEu;
			what.index = 2u;
			what.chunks = 5u;
			what.kind = FZN_KIND_CHUNK;

			if (fzn_seal_build(built, sizeof(built), &built_len, &what,
			                   seal_key, seal_ckey, &peek_hash, &sys_rng,
			                   &peek_aead) != FZN_SEAL_OK)
				FAIL(55);
			if (built_len != sizeof(built))
				FAIL(56);

			/* Every field the head carries, against what went in,
			 * one at a time so a failure names which field moved
			 * rather than only that the head disagrees. */
			if (fzn_seal_peek(built, built_len, &peek) != FZN_SEAL_OK)
				FAIL(57);
			if (memcmp(peek.sender, sender_id, FZN_PUBKEY_LEN) != 0)
				FAIL(58);
			if (peek.expires_at != what.expires_at)
				FAIL(59);
			if (peek.msg != what.msg)
				FAIL(62);
			if (peek.index != what.index)
				FAIL(63);
			if (peek.chunks != what.chunks)
				FAIL(64);
			if (peek.kind != FZN_KIND_CHUNK)
				FAIL(65);
			/* The two pointers are into the frame, so they must land
			 * inside it rather than merely be non-null. */
			if (peek.nonce < built || peek.nonce >= built + built_len)
				FAIL(66);
			if (peek.commitment < built ||
			    peek.commitment >= built + built_len)
				FAIL(67);

			/* AND THE CHEAP ACCESSOR AGREES WITH THE WHOLE HEAD.
			 * Two functions reading one field is exactly where a
			 * layout change breaks one and not the other. */
			if (fzn_seal_peek_sender(built, built_len, &claimed) !=
			    FZN_SEAL_OK)
				FAIL(68);
			if (claimed != peek.sender)
				FAIL(69);

			/* A CLAIM, NOT A FACT, MADE CHECKABLE. The head is
			 * plaintext, so anyone can write any sender into a
			 * frame: rewriting it must still peek, and must report
			 * the NEW bytes. A consumer reading this should see
			 * that peek is for choosing a key, not for deciding who
			 * sent something. The byte is reached through the
			 * pointer peek returned rather than through an offset,
			 * which needs no layout knowledge -- the same thing
			 * peek exists to spare a consumer. */
			{
				uint8_t *in_head = (uint8_t *)(uintptr_t)peek.sender;

				in_head[0] ^= 0xFFu;
				if (fzn_seal_peek_sender(built, built_len,
				                         &claimed) != FZN_SEAL_OK)
					FAIL(70);
				if (memcmp(claimed, sender_id,
				           FZN_PUBKEY_LEN) == 0)
					FAIL(71);
				in_head[0] ^= 0xFFu;
				if (memcmp(claimed, sender_id,
				           FZN_PUBKEY_LEN) != 0)
					FAIL(72);
			}
		}
		fzn_sign_monocypher_wipe(&signer);

		fzn_hash_monocypher_init(&real_hash);
		if (!real_hash.hash)
			FAIL(16);
		if (!real_hash.hash(real_hash.ctx, derived, sizeof(derived), region,
		                    sizeof(region) - 1))
			FAIL(17);

		/* One call through the AEAD binding, to the same standard as the
		 * two above: enough to prove the header and the source go
		 * together. A null op here is the whole failure this is watching
		 * for -- a binding that installs and does not link. */
		fzn_aead_monocypher_init(&real_aead);
		if (!real_aead.seal || !real_aead.open)
			FAIL(18);

		/* And the agreement binding, to the same standard: a binding
		 * that installs and does not link is the failure this watches
		 * for. */
		{
			fzn_agree_ops_t real_agree;

			fzn_agree_monocypher_init(&real_agree);
			if (!real_agree.public_of || !real_agree.agree)
				FAIL(19);
		}
	}

	printf("consumer_check: headers and sources agree, Monocypher bindings included\n");
	return 0;
#else
	printf("consumer_check: headers and sources agree\n");
	return 0;
#endif
}
