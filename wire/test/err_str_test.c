/* Every error code this library hands back, rendered.
 *
 * Seven public enums carry forty codes between them, and until these
 * functions existed **nothing rendered any of them**. situ's generated header
 * ships `situ_err_str`; this library shipped nothing, so a consumer wanting
 * to log why a frame was refused had to write its own switch -- and a
 * consumer's switch goes stale silently the day a code is added here.
 *
 * WHAT THE COMPILER ALREADY COVERS, so that this file does not duplicate it.
 * Each renderer is a switch with no `default:`, which is what makes
 * `-Wswitch` warn about an enumerator with no case. Verified rather than
 * assumed: adding a code to `fzn_split_err_t` and no case for it produces
 * "enumeration value 'FZN_SPLIT_ERR_INVENTED' not handled in switch".
 *
 * SO THIS FILE TESTS WHAT THE COMPILER CANNOT SEE, which is three things:
 *
 *   - **Distinctness.** Two codes rendering the same text is a copy-paste in
 *     a switch, it compiles perfectly, and it destroys the one thing these
 *     functions are for. `FZN_SEAL_ERR_TAG` and `FZN_SEAL_ERR_COMMITMENT`
 *     are distinct on purpose -- seal.h says so -- and a reader who cannot
 *     tell them apart in a log has lost that distinction no matter how
 *     carefully the enum preserved it.
 *   - **Never NULL**, including for a value that is not an enumerator, since
 *     the header promises a caller may printf the result without a check.
 *   - **The fallback is reached, and is not any real code's text.** A value
 *     off the end must render "unknown" and nothing else may.
 *
 * HOW THE COUNT IS CHECKED, and why it is not a hand-written list of names.
 * A list of enumerators here would be an eighth place to keep in step, and
 * it would drift exactly like the consumer switch this whole change exists
 * to spare people. Instead each renderer is walked from zero in its own
 * direction until the fallback answers, which measures how many codes render
 * as themselves, and that count is pinned. Adding a code WITH a case moves
 * the count and fails here, which makes the addition deliberate; adding one
 * WITHOUT a case is the compiler's half above.
 *
 * The error enums run 0, -1, -2 ...; `fzn_peer_verdict_t` runs 0, 1, 2. The
 * direction is per subject rather than assumed, because a verdict is not an
 * error and this file would otherwise quietly test three codes as one.
 */

#include "../../chain/chain.h"
#include "../../chain/manifest.h"
#include "../../chunk/reassembly.h"
#include "../../chunk/split.h"
#include "../../frame/freshness.h"
#include "../../local/peer.h"
#include "../../local/client.h"
#include "../../local/rpc_err.h"
#include "../../node/caller.h"
#include "../../device/device.h"
#include "../../node/pressure.h"
#include "../../node/identity.h"
#include "../../node/pair.h"
#include "../../node/revoke.h"
#include "../../node/roster.h"
#include "../../record/journal.h"
#include "../../record/ledger.h"
#include "../../record/sync.h"
#include "../../state/state.h"
#include "../../state/scope.h"
#include "../../notes/note.h"
#include "../../log/log.h"
#include "../../link/link.h"
#include "../../sched/sched.h"
#include "../../trust/trust.h"
#include "../../record/record.h"
#include "../../session/commitment.h"
#include "../relay.h"
#include "../seal.h"
#include "../../blob/blob.h"
#include "../../spool/message.h"
#include "../../spool/transfer.h"
#include "../../spool/scrub.h"
#include "../../chain/authz.h"
#include "../../prekey/prekey.h"
#include "../../provision/provision.h"
#include "../../disclose/disclose.h"
#include "../../facet/facet.h"
#include "../../catalog/catalog.h"
#include "../../catalog/retention.h"
#include "../../ratchet/ratchet.h"
#include "../../session/agree.h"
#include "../../session/session.h"
#include "../../session/box.h"
#include "../../spool/spool.h"
#include "../../claim/claim.h"
#include "../../record/store.h"
#include "../../qr/qr.h"
#ifdef FZN_CLI_ON
#include "../../cli/cli.h"
#endif
#ifdef FZN_SPOOL_FILE_ON
#include "../../node/shelf.h"
#include "../../node/files.h"
#include "../../file_catalog/file_catalog.h"
#include "../../file_catalog/journal.h"
#endif
#include "../../record/exchange.h"
#ifdef FZN_RECORD_STORE_FILE_ON
#include "../../node/journal.h"
#include "../../node/fork_follow.h"
#include "../../messages/messages.h"
#include "../../node/settings.h"
#include "../../node/buckets.h"
#include "../../node/siblings.h"
#include "../../node/heard.h"
#include "../../node/routing.h"
#include "../../node/contact_devices.h"
#include "../../node/contact_card.h"
#include "../../node/contact_request.h"
#include "../../node/group_act.h"
#include "../../node/group_log.h"
#include "../../node/group_line.h"
#include "../../node/group_lines.h"
#include "../../node/streams.h"
#include "../../node/catalog.h"
#include "../../chunk/erasure.h"
#include "../../node/holdings.h"
#include "../../node/reconcile.h"
#include "../../node/handover.h"
#include "../../state/setting.h"
#endif
#ifdef FZN_LOG_FILE_ON
#include "../../log/logger.h"
#include "../../log/gather.h"
#endif
#ifdef FZN_LOG_PACK_ON
#include "../../log/pack.h"
#include "../../node/pieces.h"
#endif
#include "../../persist/persist.h"
#include "../../tree/tree.h"
#include "../../admit/admit.h"
#include "../../roster/roster.h"
#include "../../chain/root_log.h"
#include "../../chain/trusted_set.h"
#include "../../node/roots.h"
#include "../../notes/store.h"
#include "../../notes/sync.h"
#include "../../contact/contact.h"
#include "../../log/rules.h"
#include "../../node/received.h"
#include "../../log/capture.h"
#include "../../log/entry.h"
#include "../../log/ring.h"
#include "../../log/retain.h"
#include "../../log/cause.h"
#include "../../node/members.h"
#include "../../node/clocks.h"

#include <stdio.h>
#include <string.h>

#define FZN_FALLBACK "unknown"
/* Past the longest enum walked: the typed client's 75 codes (sec 1098). */
#define FZN_SCAN_CAP 96

static int failures;
static int checks;

static void expect(int ok, const char *subject, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		fprintf(stderr, "  FAIL err_str_test.c: %s: %s\n", subject, what);
	}
}

/* One wrapper per enum, taking `int`, because the subjects below are walked
 * through a common function pointer and a cast between function types with
 * different parameter types would not be one this library should rely on. */
static const char *r_chain(int v) { return fzn_chain_err_str((fzn_chain_err_t)v); }
static const char *r_manifest(int v) { return fzn_manifest_err_str((fzn_manifest_err_t)v); }
static const char *r_commitment(int v) { return fzn_commitment_err_str((fzn_commitment_err_t)v); }
static const char *r_fresh(int v) { return fzn_fresh_err_str((fzn_fresh_err_t)v); }
static const char *r_reasm(int v) { return fzn_reasm_err_str((fzn_reasm_err_t)v); }
static const char *r_split(int v) { return fzn_split_err_str((fzn_split_err_t)v); }
static const char *r_seal(int v) { return fzn_seal_err_str((fzn_seal_err_t)v); }
static const char *r_peer(int v) { return fzn_peer_verdict_str((fzn_peer_verdict_t)v); }
static const char *r_client(int v) { return fzn_client_err_str((fzn_client_err_t)v); }
static const char *r_rpc(int v) { return fzn_rpc_err_str(v); }
static const char *r_caller(int v) { return fzn_caller_err_str((fzn_caller_err_t)v); }
static const char *r_device(int v) { return fzn_device_err_str((fzn_device_err_t)v); }
static const char *r_pressure(int v)
{
	return fzn_pressure_state_str((fzn_pressure_state_t)v);
}
static const char *r_pair(int v) { return fzn_node_pair_err_str((fzn_node_pair_err_t)v); }
static const char *r_node_roster(int v)
{
	return fzn_node_roster_err_str((fzn_node_roster_err_t)v);
}

static const char *r_revoke(int v)
{
	return fzn_node_revoke_err_str((fzn_node_revoke_err_t)v);
}
static const char *r_pull(int v)
{
	return fzn_node_pull_err_str((fzn_node_pull_err_t)v);
}
static const char *r_root_log(int v)
{
	return fzn_root_log_err_str((fzn_root_log_err_t)v);
}
static const char *r_trusted_set(int v)
{
	return fzn_trusted_set_err_str((fzn_trusted_set_err_t)v);
}
static const char *r_node_roots(int v)
{
	return fzn_node_roots_err_str((fzn_node_roots_err_t)v);
}
static const char *r_note(int v)
{
	return fzn_note_err_str((fzn_note_err_t)v);
}
static const char *r_notes(int v) { return fzn_notes_err_str((fzn_notes_err_t)v); }
static const char *r_contact(int v) { return fzn_contact_err_str((fzn_contact_err_t)v); }
static const char *r_log_rules(int v) { return fzn_log_rules_err_str((fzn_log_rules_err_t)v); }
static const char *r_capture(int v) { return fzn_capture_err_str((fzn_capture_err_t)v); }
static const char *r_entry(int v) { return fzn_entry_err_str((fzn_entry_err_t)v); }
static const char *r_ring(int v) { return fzn_ring_err_str((fzn_ring_err_t)v); }
static const char *r_retain(int v) { return fzn_retain_err_str((fzn_retain_err_t)v); }
static const char *r_cause(int v) { return fzn_cause_err_str((fzn_cause_err_t)v); }
static const char *r_members(int v)
{
	return fzn_node_members_err_str((fzn_node_members_err_t)v);
}
static const char *r_received(int v)
{
	return fzn_node_received_err_str((fzn_node_received_err_t)v);
}
static const char *r_notes_sync(int v)
{
	return fzn_notes_sync_err_str((fzn_notes_sync_err_t)v);
}
static const char *r_notes_denial(int v)
{
	return fzn_notes_denial_str((fzn_notes_denial_t)v);
}

static const char *r_scope(int v)
{
	return fzn_scope_err_str((fzn_scope_err_t)v);
}

static const char *r_roster(int v)
{
	return fzn_roster_err_str((fzn_roster_err_t)v);
}
static const char *r_identity(int v)
{
	return fzn_node_identity_err_str((fzn_node_identity_err_t)v);
}
static const char *r_record(int v) { return fzn_record_err_str((fzn_record_err_t)v); }
static const char *r_journal(int v) { return fzn_journal_err_str((fzn_journal_err_t)v); }
static const char *r_ledger(int v) { return fzn_ledger_err_str((fzn_ledger_err_t)v); }
static const char *r_sync(int v) { return fzn_sync_err_str((fzn_sync_err_t)v); }
static const char *r_state(int v) { return fzn_state_err_str((fzn_state_err_t)v); }
static const char *r_tsource(int v) { return fzn_trust_source_str((fzn_trust_source_t)v); }
static const char *r_trust(int v) { return fzn_trust_err_str((fzn_trust_err_t)v); }
static const char *r_log(int v) { return fzn_log_err_str((fzn_log_err_t)v); }
static const char *r_relay(int v) { return fzn_relay_err_str((fzn_relay_err_t)v); }
static const char *r_sched(int v) { return fzn_sched_err_str((fzn_sched_err_t)v); }
static const char *r_link(int v) { return fzn_link_err_str((fzn_link_err_t)v); }
static const char *r_blob(int v) { return fzn_blob_err_str((fzn_blob_err_t)v); }
static const char *r_authz(int v) { return fzn_authz_verdict_str((fzn_authz_verdict_t)v); }
static const char *r_prekey(int v) { return fzn_prekey_err_str((fzn_prekey_err_t)v); }
static const char *r_ratchet(int v) { return fzn_ratchet_err_str((fzn_ratchet_err_t)v); }
static const char *r_agree(int v) { return fzn_agree_err_str((fzn_agree_err_t)v); }
static const char *r_session(int v) { return fzn_session_err_str((fzn_session_err_t)v); }
static const char *r_spool(int v) { return fzn_spool_err_str((fzn_spool_err_t)v); }
static const char *r_claim(int v) { return fzn_claim_err_str((fzn_claim_err_t)v); }
static const char *r_qr(int v) { return fzn_qr_err_str((fzn_qr_err_t)v); }
static const char *r_rstore(int v) { return fzn_record_store_err_str((fzn_record_store_err_t)v); }
#ifdef FZN_CLI_ON
static const char *r_cli(int v) { return fzn_cli_err_str((fzn_cli_err_t)v); }
#endif
static const char *r_exchange(int v) { return fzn_exchange_err_str((fzn_exchange_err_t)v); }
static const char *r_messages(int v) { return fzn_messages_err_str((fzn_messages_err_t)v); }
static const char *r_setting(int v) { return fzn_setting_err_str((fzn_setting_err_t)v); }
static const char *r_node_settings(int v)
{
	return fzn_node_settings_err_str((fzn_node_settings_err_t)v);
}
static const char *r_holdings(int v) { return fzn_holdings_err_str((fzn_holdings_err_t)v); }
static const char *r_buckets(int v) { return fzn_buckets_err_str((fzn_buckets_err_t)v); }
static const char *r_erasure(int v) { return fzn_erasure_err_str((fzn_erasure_err_t)v); }
static const char *r_heard(int v) { return fzn_heard_err_str((fzn_heard_err_t)v); }
static const char *r_routing(int v) { return fzn_routing_err_str((fzn_routing_err_t)v); }
static const char *r_contact_device(int v)
{
	return fzn_contact_device_err_str((fzn_contact_device_err_t)v);
}
static const char *r_contact_request(int v)
{
	return fzn_contact_request_err_str((fzn_contact_request_err_t)v);
}
static const char *r_group_act(int v) { return fzn_group_act_err_str((fzn_group_act_err_t)v); }
static const char *r_group_log(int v) { return fzn_group_log_err_str((fzn_group_log_err_t)v); }
static const char *r_node_catalog(int v)
{
	return fzn_node_catalog_err_str((fzn_node_catalog_err_t)v);
}
static const char *r_streams(int v) { return fzn_streams_err_str((fzn_streams_err_t)v); }
static const char *r_group_lines(int v)
{
	return fzn_group_lines_err_str((fzn_group_lines_err_t)v);
}
static const char *r_group_line(int v)
{
	return fzn_group_line_err_str((fzn_group_line_err_t)v);
}
static const char *r_box(int v) { return fzn_box_err_str((fzn_box_err_t)v); }
static const char *r_contact_card(int v)
{
	return fzn_contact_card_err_str((fzn_contact_card_err_t)v);
}
static const char *r_siblings(int v)
{
	return fzn_node_siblings_err_str((fzn_node_siblings_err_t)v);
}
static const char *r_reconcile(int v) { return fzn_reconcile_err_str((fzn_reconcile_err_t)v); }
static const char *r_handover(int v) { return fzn_handover_err_str((fzn_handover_err_t)v); }
#ifdef FZN_RECORD_STORE_FILE_ON
static const char *r_njournal(int v)
{
	return fzn_node_journal_err_str((fzn_node_journal_err_t)v);
}
static const char *r_follow(int v) { return fzn_fork_follow_result_str((fzn_fork_follow_result_t)v); }
#endif
#ifdef FZN_SPOOL_FILE_ON
static const char *r_shelf(int v) { return fzn_node_shelf_err_str((fzn_node_shelf_err_t)v); }
static const char *r_files(int v) { return fzn_node_files_err_str((fzn_node_files_err_t)v); }
static const char *r_file_catalog(int v) { return fzn_file_catalog_err_str((fzn_file_catalog_err_t)v); }
static const char *r_walk_why(int v) { return fzn_file_catalog_walk_why_str(v, 0); }
#endif
#ifdef FZN_LOG_FILE_ON
static const char *r_logger(int v) { return fzn_logger_err_str((fzn_logger_err_t)v); }
static const char *r_gather(int v) { return fzn_gather_err_str((fzn_gather_err_t)v); }
#endif
#ifdef FZN_LOG_PACK_ON
static const char *r_pack(int v) { return fzn_log_pack_err_str((fzn_log_pack_err_t)v); }
static const char *r_pieces(int v) { return fzn_pieces_err_str((fzn_pieces_err_t)v); }
#endif
static const char *r_msg(int v) { return fzn_msg_err_str((fzn_msg_err_t)v); }
static const char *r_transfer(int v) { return fzn_transfer_err_str((fzn_transfer_err_t)v); }
static const char *r_scrub(int v) { return fzn_scrub_err_str((fzn_scrub_err_t)v); }
static const char *r_persist(int v) { return fzn_persist_err_str((fzn_persist_err_t)v); }
static const char *r_tree(int v) { return fzn_tree_err_str((fzn_tree_err_t)v); }
static const char *r_provision(int v) { return fzn_provision_err_str((fzn_provision_err_t)v); }
static const char *r_disclose(int v) { return fzn_disclose_err_str((fzn_disclose_err_t)v); }
static const char *r_facet(int v) { return fzn_facet_err_str((fzn_facet_err_t)v); }
/* admit/ renders two things rather than an error: WHERE the sequence stopped
 * and WHICH module's vocabulary its code belongs to. Both are arms a consumer
 * logs, so both are swept here for the same reason the error renderers are --
 * an arm no test reads is text nobody has checked. */
static const char *r_admit_step(int v) { return fzn_admit_step_str((fzn_admit_step_t)v); }
static const char *r_admit_vocab(int v) { return fzn_admit_vocab_str((fzn_admit_vocab_t)v); }
static const char *r_clock_state(int v)
{
	return fzn_node_clock_state_str((fzn_node_clock_state_t)v);
}
static const char *r_catalogue(int v) { return fzn_catalog_err_str((fzn_catalog_err_t)v); }
static const char *r_cat_retain(int v)
{
	return fzn_catalog_retention_str((fzn_catalog_retention_t)v);
}

struct subject {
	const char *name;
	const char *(*render)(int);
	int codes;
};

/* The pinned counts. Each is the number of enumerators in that type, and
 * moving one without moving the other is the failure this table catches.
 *
 * THE DIRECTION IS NO LONGER A COLUMN, and that column is why nine renderers
 * sat outside this sweep for a week. Sixteen of the seventeen rows here were
 * error enums counting DOWN from `OK = 0`, and the nine that were missing all
 * count UP -- so the table had quietly become a table of one family, and a
 * tenth row added without noticing would have been walked in the wrong
 * direction and reported as rendering one code. `check_subject` probes for it
 * now and refuses an enum that answers in both directions. project.md sec 67. */
static const struct subject SUBJECTS[] = {
	{ "fzn_chain_err_str", r_chain, 11 },
	{ "fzn_manifest_err_str", r_manifest, 7 },
	{ "fzn_commitment_err_str", r_commitment, 4 },
	{ "fzn_fresh_err_str", r_fresh, 7 },
	{ "fzn_reasm_err_str", r_reasm, 9 },
	{ "fzn_split_err_str", r_split, 4 },
	{ "fzn_seal_err_str", r_seal, 9 },
	{ "fzn_peer_verdict_str", r_peer, 3 },
	{ "fzn_client_err_str", r_client, 8 },
	{ "fzn_rpc_err_str", r_rpc, 76 },
	{ "fzn_caller_err_str", r_caller, 8 },
	{ "fzn_device_err_str", r_device, 6 },
	{ "fzn_pressure_state_str", r_pressure, 4 },
	{ "fzn_node_identity_err_str", r_identity, 7 },
	{ "fzn_node_pair_err_str", r_pair, 8 },
	{ "fzn_node_revoke_err_str", r_revoke, 9 },
	{ "fzn_node_roster_err_str", r_node_roster, 9 },
	{ "fzn_node_pull_err_str", r_pull, 6 },
	{ "fzn_roster_err_str", r_roster, 8 },
	{ "fzn_scope_err_str", r_scope, 3 },
	{ "fzn_note_err_str", r_note, 13 },
	{ "fzn_notes_err_str", r_notes, 11 },
	{ "fzn_notes_sync_err_str", r_notes_sync, 5 },
	{ "fzn_contact_err_str", r_contact, 10 },
	{ "fzn_log_rules_err_str", r_log_rules, 7 },
	{ "fzn_node_received_err_str", r_received, 6 },
	{ "fzn_capture_err_str", r_capture, 3 },
	{ "fzn_entry_err_str", r_entry, 3 },
	{ "fzn_ring_err_str", r_ring, 2 },
	{ "fzn_retain_err_str", r_retain, 2 },
	{ "fzn_cause_err_str", r_cause, 4 },
	{ "fzn_node_members_err_str", r_members, 4 },
	{ "fzn_notes_denial_str", r_notes_denial, 6 },
	{ "fzn_root_log_err_str", r_root_log, 6 },
	{ "fzn_trusted_set_err_str", r_trusted_set, 6 },
	{ "fzn_node_roots_err_str", r_node_roots, 12 },
	{ "fzn_record_err_str", r_record, 6 },
	{ "fzn_journal_err_str", r_journal, 9 },
	{ "fzn_ledger_err_str", r_ledger, 4 },
	{ "fzn_sync_err_str", r_sync, 2 },
	{ "fzn_state_err_str", r_state, 7 },
	{ "fzn_trust_err_str", r_trust, 4 },
	{ "fzn_trust_source_str", r_tsource, 4 },
	{ "fzn_log_err_str", r_log, 5 },
	{ "fzn_relay_err_str", r_relay, 5 },
	{ "fzn_sched_err_str", r_sched, 3 },
	{ "fzn_link_err_str", r_link, 5 },
	{ "fzn_blob_err_str", r_blob, 9 },
	{ "fzn_authz_verdict_str", r_authz, 3 },
	{ "fzn_prekey_err_str", r_prekey, 7 },
	{ "fzn_ratchet_err_str", r_ratchet, 6 },
	{ "fzn_agree_err_str", r_agree, 5 },
	{ "fzn_session_err_str", r_session, 5 },
	{ "fzn_spool_err_str", r_spool, 6 },
	{ "fzn_claim_err_str", r_claim, 5 },
	{ "fzn_record_store_err_str", r_rstore, 6 },
	{ "fzn_qr_err_str", r_qr, 4 },
#ifdef FZN_CLI_ON
	{ "fzn_cli_err_str", r_cli, 4 },
#endif
	{ "fzn_exchange_err_str", r_exchange, 5 },
	{ "fzn_messages_err_str", r_messages, 11 },
	{ "fzn_setting_err_str", r_setting, 5 },
	{ "fzn_node_settings_err_str", r_node_settings, 6 },
	{ "fzn_holdings_err_str", r_holdings, 4 },
	{ "fzn_buckets_err_str", r_buckets, 7 },
	{ "fzn_node_siblings_err_str", r_siblings, 6 },
	{ "fzn_heard_err_str", r_heard, 4 },
	{ "fzn_routing_err_str", r_routing, 8 },
	{ "fzn_contact_device_err_str", r_contact_device, 8 },
	{ "fzn_contact_card_err_str", r_contact_card, 5 },
	{ "fzn_box_err_str", r_box, 5 },
	{ "fzn_contact_request_err_str", r_contact_request, 9 },
	{ "fzn_group_act_err_str", r_group_act, 4 },
	{ "fzn_group_log_err_str", r_group_log, 11 },
	{ "fzn_group_line_err_str", r_group_line, 6 },
	{ "fzn_group_lines_err_str", r_group_lines, 6 },
	{ "fzn_streams_err_str", r_streams, 7 },
	{ "fzn_node_catalog_err_str", r_node_catalog, 4 },
	{ "fzn_erasure_err_str", r_erasure, 3 },
	{ "fzn_reconcile_err_str", r_reconcile, 6 },
	{ "fzn_handover_err_str", r_handover, 6 },
#ifdef FZN_RECORD_STORE_FILE_ON
	{ "fzn_node_journal_err_str", r_njournal, 6 },
	{ "fzn_fork_follow_result_str", r_follow, 5 },
#endif
#ifdef FZN_SPOOL_FILE_ON
	{ "fzn_node_shelf_err_str", r_shelf, 9 },
	{ "fzn_node_files_err_str", r_files, 14 },
	{ "fzn_file_catalog_err_str", r_file_catalog, 11 },
	{ "fzn_file_catalog_walk_why_str", r_walk_why, 12 },
#endif
#ifdef FZN_LOG_FILE_ON
	{ "fzn_logger_err_str", r_logger, 4 },
	{ "fzn_gather_err_str", r_gather, 6 },
#endif
#ifdef FZN_LOG_PACK_ON
	{ "fzn_log_pack_err_str", r_pack, 7 },
	{ "fzn_pieces_err_str", r_pieces, 5 },
#endif
	{ "fzn_msg_err_str", r_msg, 4 },
	{ "fzn_transfer_err_str", r_transfer, 5 },
	{ "fzn_scrub_err_str", r_scrub, 4 },
	{ "fzn_persist_err_str", r_persist, 6 },
	{ "fzn_tree_err_str", r_tree, 8 },
	{ "fzn_provision_err_str", r_provision, 6 },
	{ "fzn_disclose_err_str", r_disclose, 6 },
	{ "fzn_facet_err_str", r_facet, 8 },
	{ "fzn_catalog_err_str", r_catalogue, 8 },
	{ "fzn_catalog_retention_str", r_cat_retain, 3 },
	{ "fzn_admit_step_str", r_admit_step, 9 },
	{ "fzn_admit_vocab_str", r_admit_vocab, 8 },
	{ "fzn_node_clock_state_str", r_clock_state, 3 },
};

static void check_subject(const struct subject *s)
{
	const char *seen[FZN_SCAN_CAP];
	int n = 0;
	int step;

	/* WHICH WAY THIS ENUM COUNTS, ASKED RATHER THAN DECLARED. Exactly one
	 * of -1 and 1 must render something other than the fallback: an enum
	 * answering in NEITHER direction has only `OK` or does not fall back,
	 * and one answering in BOTH is mixed-sign, which this walk cannot
	 * enumerate and would silently half-cover. */
	{
		int neg = strcmp(s->render(-1), FZN_FALLBACK) != 0;
		int pos = strcmp(s->render(1), FZN_FALLBACK) != 0;

		if (neg == pos) {
			expect(0, s->name,
			       neg ? "renders codes in both directions, which this "
			             "walk cannot enumerate"
			           : "renders nothing either side of zero");
			return;
		}
		step = neg ? -1 : 1;
	}

	/* Walk until the fallback answers, which is where this type's codes
	 * stop. Capped so that a renderer which never falls back -- one that
	 * grew a `default:` returning something else -- fails here rather than
	 * looping. */
	while (n < FZN_SCAN_CAP) {
		const char *text = s->render(step * n);

		if (!text) {
			expect(0, s->name, "rendered NULL, which the header forbids");
			return;
		}
		if (strcmp(text, FZN_FALLBACK) == 0)
			break;
		seen[n++] = text;
	}

	expect(n == s->codes, s->name,
	       "renders a different number of codes than this table pins");

	/* Distinctness, which is the copy-paste a compiler cannot see. */
	for (int i = 0; i < n; i++)
		for (int j = i + 1; j < n; j++)
			expect(strcmp(seen[i], seen[j]) != 0, s->name,
			       "two codes render the same text");

	/* And well past the end, where nothing is an enumerator. */
	expect(strcmp(s->render(step * (FZN_SCAN_CAP + 1)), FZN_FALLBACK) == 0, s->name,
	       "a value far outside the enum did not render the fallback");
}

int main(void)
{
	size_t count = sizeof(SUBJECTS) / sizeof(SUBJECTS[0]);

	for (size_t i = 0; i < count; i++)
		check_subject(&SUBJECTS[i]);

	printf("err_str_test: %d checks over %zu renderers, %d failure(s)\n",
	       checks, count, failures);
	return failures == 0 ? 0 : 1;
}
