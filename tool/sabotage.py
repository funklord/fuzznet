#!/usr/bin/env python3
"""Break one guard at a time and see whether anything goes red.

A guard nothing holds to account is a guard that is correct today and
load-bearing tomorrow, and reading the code finds none of them: both halves
look identical on the page. The only observation that separates "defended"
from "defended-looking" is removing the line and watching the suite.

WHAT THIS IS FOR, and it is not carefulness. evidence.md: the argument for a
sabotage harness is that it removes the moment where being careful is a
choice. project.md sec 11 records two guards found this way -- a body bound
in `fzn_record_is_open` whose removal left all 47 binaries green, and a
clearing in reassembly's `admit_first` that `release` already did -- and sec
36 records two more, both in `chain/manifest.c`, whose identical siblings in
`chain/chain.c` were defended all along.

THE POLARITY IS INVERTED HERE AND THAT IS THE WHOLE DESIGN PROBLEM.
Everywhere else in this tree a passing check is the thing to distrust. In a
sabotage sweep the SURVIVOR is the result, so a harness that quietly mutated
nothing reports every entry as a finding and is wrong about all of them.
Hence CONTROLS below, which must be caught, and whose failure suppresses the
report rather than annotating it.

HOW IT STOPS: a fixed list, one `make test` per entry, a timeout on each,
no recursion and nothing backgrounded. The worst case is
len(SABOTAGES) * TIMEOUT, and `--only` narrows it to one.

WHAT IT REFUSES TO DO: run in a tree with uncommitted changes to the files
it edits. It rewrites tracked files in place and restores them from memory,
so if it is killed hard the recovery is `git checkout -- <file>` -- and
CLAUDE.md is emphatic that a discard is unrecoverable in a way a bad commit
is not. Requiring those files to be clean first is what makes the recovery
safe to recommend.
"""

import argparse
import hashlib
import io
import os
import signal
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Roughly ten times a healthy `make test` on this tree. The old 1800 was
# headroom nothing needed, and it bought a single hang half an hour.
TIMEOUT = 600

# id, file, exact text to remove, what replaces it, why it is a candidate.
#
# THE OLD TEXT IS MATCHED EXACTLY AND MUST OCCUR ONCE. project.md sec 4
# records a sweep whose pattern for `peer.c` matched nothing while the run
# reported a clean result, which is the same vacuous pass this tree keeps
# meeting: a mutation that did not apply and a check that cannot fail are
# indistinguishable from the output.
SABOTAGES = [
	(
		"facet-both-sides-refuses",
		"facet/facet.c",
		"\t\t\t\treturn FZN_FACET_ERR_BOTH_SIDES;\n",
		"\t\t\t\treturn FZN_FACET_OK;\n",
		"F27: a term in both P and N always denotes the empty set, so validate must refuse it; returning OK admits an expression a tri-state editor cannot produce. facet_test's both-sides check catches it.",
	),
	(
		"facet-alt-spans-dimensions",
		"facet/facet.c",
		"\t\t\treturn FZN_FACET_ERR_ALT_DIMENSION;\n",
		"\t\t\treturn FZN_FACET_OK;\n",
		"F8: an alternation whose members span dimensions is cross-facet union smuggled inside one term; accepting it reintroduces the commutativity failure the (P, N) form settles. facet_test's cross-dimension check catches it.",
	),
	(
		"facet-collation-pads-digit-runs",
		"facet/facet.c",
		"\t\t\tpad = (run < digit_width) ? (digit_width - run) : 0;\n",
		"\t\t\tpad = 0;\n",
		"F20: the collation key zero-pads each digit run so 9 sorts before 10 and 720p before 1080p; with no padding a range term silently drops values. facet_test's collation checks catch it.",
	),
	(
		"facet-eval-intersects-positives",
		"facet/facet.c",
		"\t\t\tif (entity_in(&out[j], scratch, sn))\n",
		"\t\t\tif (!entity_in(&out[j], scratch, sn))\n",
		"F11-F13: a positive term intersects -- an entity stays only if every P term's postings hold it. Inverting keeps the ones they do NOT, which is not the algebra. facet_test's house-and-y1994 case catches it.",
	),
	(
		"facet-eval-refuses-incomplete-negative",
		"facet/facet.c",
		"\t\t\treturn FZN_FACET_ERR_INCOMPLETE;\n",
		"\t\t\treturn FZN_FACET_OK;\n",
		"F24: a negative term incomplete on this host makes the subtraction over-include, which could drive a deletion, so evaluate refuses. Returning OK proceeds with a wrong set. facet_test's incomplete-N case catches it.",
	),
	(
		"gather-page-exact-length",
		"log/gather.c",
		"\t\t    || fzn_gather_wire_fzn_gather_lines_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t\t    || need != reply_len)\n",
		"\t\t    || fzn_gather_wire_fzn_gather_lines_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t\t    || need > reply_len)\n",
		"a page with bytes after its last line taken, one page with two readings -- sec 1372",
	),
	(
		"gather-page-validated",
		"log/gather.c",
		"\t\t    || fzn_gather_wire_fzn_gather_lines_validate(v) != SITU_OK)\n",
		"\t\t    || 0)\n",
		"a page whose done flag is neither 0 nor 1 taken -- sec 1372",
	),
	(
		"catalogue-refuses-a-mixed-attribute-set",
		"catalog/catalog.c",
		"\t\t\treturn FZN_CATALOG_ERR_NOT_ONE_ATTRIBUTE;\n",
		"\t\t\treturn FZN_CATALOG_OK;\n",
		"C28: a resolution set must be one attribute; accepting a mixed set resolves values that were never about the same thing. catalog_test's differing name/merge/entity cases catch it.",
	),
	(
		"catalogue-refuses-an-unknown-enum",
		"catalog/catalog.c",
		"\t\t    || which == FZN_ATTRIBUTE_ROW_FZN_CATALOG_ATTRIBUTE_CAPABILITY_CHECK)\n\t\t\treturn FZN_CATALOG_ERR_KIND;\n",
		"\t\t    || which == FZN_ATTRIBUTE_ROW_FZN_CATALOG_ATTRIBUTE_CAPABILITY_CHECK)\n\t\t\treturn FZN_CATALOG_ERR_RANGE;\n",
		"C28/F26: an unknown class/scope/merge/capability is refused, never skipped. catalog_test's unknown-class case catches it.",
	),
	(
		"catalogue-marks-the-authority",
		"catalog/catalog.c",
		"\t\t\te = emit(out, &n, out_cap, &set[i], 1);\n",
		"\t\t\te = emit(out, &n, out_cap, &set[i], 0);\n",
		"C5b AUTHORITATIVE names whose value is the authority's; without the mark a view cannot tell a preference from a consensus. catalog_test's authoritative case catches it.",
	),
	(
		"catalogue-attribute-value-is-exactly-the-remaining-bytes",
		"catalog/catalog.c",
		"\t    || need != body_len)\n",
		"\t    || need > body_len)\n",
		"One canonical encoding (C8): the value must be EXACTLY the bytes left, so a trailing byte is refused rather than ignored. `>` admits a shorter value_len than the bytes present, a second spelling of one assertion the signature differs over. catalog_test's trailing-byte case catches it.",
	),
	(
		"catalogue-attribute-body-must-fit-a-record",
		"catalog/catalog.c",
		"\tif (total > cap || total > (size_t)FZN_RECORD_BODY_MAX)\n",
		"\tif (total > cap)\n",
		"A body no record can carry is not an encoding at all (catalog/'s FZN_CATALOG_INLINE_MAX): the value bound accounts for the head, not FZN_RECORD_BODY_MAX. Dropping the record-body check admits a body that fits the caller's buffer but no record. catalog_test's overflow case catches it.",
	),
	(
		"catalogue-attribute-decode-refuses-an-oversize-body",
		"catalog/catalog.c",
		"\tif (body_len > (size_t)FZN_RECORD_BODY_MAX)\n\t\treturn FZN_CATALOG_ERR_RANGE;\n",
		"\tif (body_len > (size_t)FZN_RECORD_BODY_MAX && 0)\n\t\treturn FZN_CATALOG_ERR_RANGE;\n",
		"Decode's body-size bound is symmetric with encode's, so a body that decodes always re-encodes. Without it an internally-consistent body larger than a record body decodes yet cannot re-encode, breaking the canonical invariant. catalog_test's oversize case and attribute_fuzz's canonical check catch it.",
	),
	(
		"catalogue-referenced-counts-only-live",
		"catalog/catalog.c",
		"if (set[i].live && set[i].capability != FZN_CATALOG_CAP_HOLDER",
		"if (1 && set[i].capability != FZN_CATALOG_CAP_HOLDER",
		"Reachability (sec 317) counts only LIVE assertions: a retracted link does not keep an entity referenced. Counting non-live assertions would keep a withdrawn entity alive, defeating any later GC. catalog_test's non-live case catches it.",
	),
	(
		"catalogue-sources-counts-a-dropped-issuer-once",
		"catalog/catalog.c",
		"\t\t\tint earlier = 0;\n\t\t\tfor (j = 0; j < i; j++)\n\t\t\t\tif (bytes_eq(set[j].issuer, set[j].issuer_len,\n\t\t\t\t             a->issuer, a->issuer_len)) {\n\t\t\t\t\tearlier = 1;\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\tif (!earlier)\n\t\t\t\td++;\n",
		"\t\t\tint earlier = 0;\n\t\t\tfor (j = 0; j < i; j++)\n\t\t\t\tif (bytes_eq(set[j].issuer, set[j].issuer_len,\n\t\t\t\t             a->issuer, a->issuer_len)) {\n\t\t\t\t\tearlier = 1;\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\tif (!earlier || 1)\n\t\t\t\td++;\n",
		"An overflowing issuer is dropped once, not per assertion (reach.c's rule), so `dropped` is a count of distinct issuers a reader must still account for. Counting per row inflates it and a caller sizing a catch-up buffer over-allocates. catalog_test's repeated-dropped-issuer case catches it.",
	),
	(
		"materialise-a-value-cannot-make-directories",
		"catalog/materialise.c",
		"if (value[i] == '/' || value[i] == '\\\\')",
		"if (0)",
		"the pattern is the OPERATOR's and a value is another host's "
		"assertion, so the pattern's own separators make directories and a "
		"value's must not. Admitting one lets anybody who can assert an "
		"attribute about an entity create directories the pattern never asked "
		"for, inside the one place C14 says an organiser may write. "
		"materialise_test drives a value of evil/name against a control of an "
		"unusual but safe name. sec 338",
	),
	(
		"materialise-refuses-a-climbing-value",
		"catalog/materialise.c",
		"\tif (len == 2u && value[0] == '.' && value[1] == '.')\n\t\treturn 0;",
		"\tif (0)\n\t\treturn 0;",
		"a value of `..` climbs OUT of the managed source, which is a write "
		"outside the one place C14 permits one -- and it arrives as an "
		"ordinary signed assertion from any host in the estate. "
		"materialise_test substitutes `..` and requires the refusal, with a "
		"safe control beside it. sec 338",
	),
	(
		"materialise-never-picks-a-winner",
		"catalog/materialise.c",
		"\t\tif (found)\n\t\t\treturn FZN_CATALOG_ERR_KIND;",
		"\t\tif (0)\n\t\t\treturn FZN_CATALOG_ERR_KIND;",
		"C5b one layer out: two DIFFERENT live values for an attribute is a "
		"disagreement between hosts, and choosing one to build a filename "
		"from resolves it in the one place nobody would look for a "
		"resolution. The pair asserting the SAME value is the control -- that "
		"is agreement, not disagreement, and refusing it would make a "
		"filename depend on how many hosts happened to say so. sec 338",
	),
	(
		"materialise-a-missing-attribute-is-refused",
		"catalog/materialise.c",
		"return found ? FZN_CATALOG_OK : FZN_CATALOG_ERR_ABSENT;",
		"return FZN_CATALOG_OK;",
		"`{artist} - {title}` with no artist gives ' - title', a name a person "
		"did not ask for and would have to notice. Refusing is recoverable, "
		"because C22 stores the result and a consumer may supply a path "
		"itself; a malformed name is not. materialise_test drives a missing "
		"attribute and a retracted one. sec 338",
	),
	(
		"source-a-policy-cannot-be-flipped",
		"catalog/source.c",
		"\t\treturn found->policy == policy ? FZN_CATALOG_OK\n\t\t                               : FZN_CATALOG_ERR_KIND;",
		"\t\treturn FZN_CATALOG_OK;",
		"re-declaring a source with a different policy is the ONE call that "
		"would make an entire referenced collection writable at once, and a "
		"typo in an enum argument is how it would happen. C15 as settled "
		"makes promotion per entry precisely so no single call has that "
		"reach. source_test replays the same policy as its control -- that "
		"must stay OK, or a caller re-reading its own config is punished. "
		"sec 340",
	),
	(
		"source-a-promotion-is-one-place",
		"catalog/source.c",
		"\treturn bytes_eq(row->path, row->path_len, path, path_len);",
		"\treturn 1;",
		"a promotion binds to the entity AND the place. Without the place "
		"the permission follows the entity around the disk, so an organiser "
		"may write wherever it thinks the entity is -- including the "
		"directory above it, which is the subtree C15 exists to protect. "
		"source_test asks about the containing directory, a prefix of the "
		"promoted path and a path the owner has moved it to, against the "
		"promoted path itself as the control. sec 340",
	),
	(
		"source-a-promotion-is-one-source",
		"catalog/source.c",
		"\tif (!bytes_eq(row->source, row->source_len, source, source_len))\n\t\treturn 0;",
		"\tif (0)\n\t\treturn 0;",
		"two collections can easily share a relative path, so a promotion "
		"that does not compare the source name reaches into a second "
		"referenced collection at the same relative path. source_test "
		"declares a second referenced source rather than using an undeclared "
		"name, because an undeclared name is caught by the lookup and proves "
		"nothing about this comparison. sec 340",
	),
	(
		"source-the-predicate-asks-the-path-rule",
		"catalog/source.c",
		"\tif (!fzn_catalog_relative_path_ok(path, path_len))\n\t\treturn 0;\n\n\tsrc = fzn_catalog_source_find",
		"\tif (0)\n\t\treturn 0;\n\n\tsrc = fzn_catalog_source_find",
		"a path `fzn_catalog_promote` would refuse must not be one "
		"`fzn_catalog_writable` approves, or the refusal is only as strong "
		"as the caller's habit of going through promote -- and the managed "
		"source is where it bites, since everything there is writable "
		"without a row. source_test asks the predicate about every bad path "
		"it asks promote about. sec 340",
	),
	(
		"source-managed-needs-no-promotion",
		"catalog/source.c",
		"\tif (src->policy == FZN_CATALOG_POLICY_MANAGED)\n\t\treturn FZN_CATALOG_ERR_KIND;",
		"\tif (0)\n\t\treturn FZN_CATALOG_ERR_KIND;",
		"promoting inside a managed source is refused rather than accepted "
		"as a no-op, because a caller who believes the promotion granted the "
		"write also believes demoting would take it away -- and it would "
		"not. source_test requires the refusal and that no row is left "
		"behind. sec 340",
	),
	(
		"index-refuses-a-trailing-byte",
		"catalog/index.c",
		"\tif (at != body_len)\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"\tif (0)\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"the signature is over these bytes, so two spellings of one index "
		"would let a peer re-sign a different one -- the attribute and purge "
		"codecs refuse a trailing byte for the same reason. index_test "
		"decodes the same head at its own length as the control and one byte "
		"longer as the case. sec 341",
	),
	(
		"index-guards-the-multiplication",
		"catalog/index.c",
		"\tif (shards > (size_t)-1 / FZN_CATALOG_INDEX_ENTRY_LEN)\n\t\treturn FZN_CATALOG_ERR_RANGE;",
		"\tif (0)\n\t\treturn FZN_CATALOG_ERR_RANGE;",
		"the shard count arrives over the wire, and on a 32-bit host a peer "
		"naming 2^26 shards wraps the body length to something small and "
		"plausible. A wrapped product is a legal size_t and cannot be "
		"checked afterwards, which is why the guard is BEFORE the multiply. "
		"index_test drives the boundary and the value one below it as the "
		"control. sec 341",
	),
	(
		"index-refuses-overlapping-ranges",
		"catalog/index.c",
		"\t\tif (!key_before(plan[i - 1u].first.b, plan[i].first.b))\n\t\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"\t\tif (0)\n\t\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"an index whose ranges overlap cannot say which blob holds a key, and "
		"nothing downstream notices -- the lookup returns a confident wrong "
		"shard. shard_plan refuses an unsorted key list for the same reason. "
		"index_test swaps two entries and also gives two shards one start, "
		"since EQUAL is overlapping too. sec 341",
	),
	(
		"index-body-ok-checks-order",
		"catalog/index.c",
		"\t\tif (!key_before(&body[(i - 1u) * FZN_CATALOG_INDEX_ENTRY_LEN],\n\t\t                &body[i * FZN_CATALOG_INDEX_ENTRY_LEN]))\n\t\t\treturn 0;",
		"\t\tif (0)\n\t\t\treturn 0;",
		"the encoder refuses an out-of-order plan, and a blob arrives from "
		"somewhere that may not have used the encoder. This is the one pass "
		"that makes the binary search sound, so a consumer runs it when the "
		"blob lands; a search cannot notice that what it searches is out of "
		"order. index_test swaps two entries in the ENCODED body. sec 341",
	),
	(
		"index-lookup-finds-the-shard-a-key-is-in",
		"catalog/index.c",
		"\t*index_out = lo == 0 ? 0 : lo - 1u;",
		"\t*index_out = lo;",
		"the search wants the LAST entry whose first key is at or below the "
		"key, and the loop leaves `lo` one past it. Off by one, every key "
		"routes to the next shard along and a fetch reveals interest in the "
		"wrong range. Caught by an INDEPENDENT LINEAR MODEL in index_test "
		"rather than by cases the author of the search chose -- that is what "
		"makes the agreement evidence. sec 341",
	),
	(
		"facet-codec-refuses-a-trailing-byte",
		"facet/codec.c",
		"\tif (at != body_len) {",
		"\tif (0) {",
		"facet.h section 4 encodes an expression so that equal expressions "
		"are byte-equal and can be hashed for identity. A trailing byte "
		"ignored is a second spelling of one expression, which is a second "
		"IDENTITY -- two cache keys, two dedup entries, for one thing. "
		"codec_test decodes the same expression at its own length as the "
		"control and one byte longer as the case. sec 342",
	),
	(
		"facet-codec-refuses-terms-out-of-order",
		"facet/codec.c",
		"\t\t\tif (i > 0 && enc_cmp(&body[prev_at], prev_len,\n\t\t\t                     &body[here], at - here) >= 0) {",
		"\t\t\tif (0) {",
		"F16 gives an expression exactly one encoding, and F27 requires "
		"refusing an encoding that violates F16 to F19. Bytes arrive from "
		"somewhere that may not have used this encoder, so a decoder that "
		"trusts the order accepts several encodings of one expression and "
		"the identity hash stops being an identity. codec_test swaps two "
		"equal-length terms where they lie on the wire. sec 342",
	),
	(
		"facet-codec-refuses-members-out-of-order",
		"facet/codec.c",
		"\t\t\tif (i > 0 && enc_cmp(&body[prev_at], prev_len,\n\t\t\t                     &body[here], *at - here) >= 0) {",
		"\t\t\tif (0) {",
		"F18 applies F16's order recursively to an alternation's members, so "
		"the same argument as the terms above applies one level down and is "
		"a separate check that can be lost separately. codec_test swaps two "
		"members' identifier bytes on the wire. sec 342",
	),
	(
		"facet-codec-refuses-an-unknown-kind",
		"facet/codec.c",
		"\tif (kind != (uint8_t)FZN_FACET_PREFIX && kind != (uint8_t)FZN_FACET_RANGE\n\t    && kind != (uint8_t)FZN_FACET_ALT)\n\t\treturn FZN_FACET_ERR_KIND;",
		"\tif (0)\n\t\treturn FZN_FACET_ERR_KIND;",
		"F26: an implementation MUST refuse a term kind it does not know and "
		"MUST NOT SKIP it, because skipping evaluates a DIFFERENT expression "
		"while reporting success -- and an expression drives a placement or "
		"a delete. codec_test refuses one on the way out; the way in is this "
		"site. sec 342",
	),
	(
		"facet-codec-hoists-the-alternation-dimension",
		"facet/codec.c",
		"\t\t\tif (enc_cmp(t->members[i].dim, t->members[i].dim_len,\n\t\t\t            t->node.dim, t->node.dim_len) != 0)\n\t\t\t\treturn FZN_FACET_ERR_ALT_DIMENSION;",
		"\t\t\tif (0)\n\t\t\t\treturn FZN_FACET_ERR_ALT_DIMENSION;",
		"F8 binds an alternation to ONE dimension, and admitting a spanning "
		"one would be expression-level union, which F13 forbids. The "
		"encoding hoists the dimension so a spanning alternation cannot be "
		"SPELLED -- this check is what keeps the encoder from writing bytes "
		"that say something other than what the caller handed it. "
		"codec_test puts a member in a second dimension, with the "
		"one-dimension alternation beside it as the control. sec 342",
	),
	(
		"facet-reports-an-unpadded-run",
		"facet/facet.c",
		"\t\t\tif (pad == 0 && run >= digit_width && unpadded)\n\t\t\t\t*unpadded = 1;",
		"\t\t\tif (0)\n\t\t\t\t*unpadded = 1;",
		"a digit run at or above the dimension's width is left unpadded, and "
		"the key MISORDERS from there: unpadded 9999 sorts after unpadded "
		"10000. No width removes that, it only moves where it starts, so the "
		"report is what makes a per-dimension width safe -- a caller doing "
		"F7 must treat it as a refusal, because a RANGE on a misordering key "
		"selects the wrong files and F25 forbids that. facet_test checks the "
		"flag AND that the misordering it warns about is real. sec 343",
	),
	(
		"facet-refuses-a-natural-width-of-zero",
		"facet/facet.c",
		"\tif (dim->digit_width == 0)\n\t\treturn FZN_FACET_ERR_MALFORMED;",
		"\tif (0)\n\t\treturn FZN_FACET_ERR_MALFORMED;",
		"a NATURAL declaration of width zero pads nothing, which is RAW said "
		"a second way -- one spelling per thing, F19's instinct applied to a "
		"declaration rather than to a term. Accepting it lets a dimension be "
		"raw while claiming to be natural, and the next reader of the "
		"declaration believes the claim. facet_test drives it with the "
		"restored width beside it as the control. sec 343",
	),
	(
		"facet-sort-orders-the-terms",
		"facet/codec.c",
		"\t\t\tif (c <= 0)\n\t\t\t\tbreak;",
		"\t\t\tbreak;",
		"F16 gives an expression exactly ONE encoding so that equal "
		"expressions are byte-equal and can be hashed for identity, and "
		"nothing else in the library produces that order -- expr_encode "
		"REFUSES an unsorted array rather than sorting it. A sort that does "
		"not sort therefore leaves every consumer's expression unencodable, "
		"or worse, encodable in whatever order it happened to build them. "
		"codec_test drives an out-of-order fixture that must be refused "
		"BEFORE the sort and accepted after. sec 346",
	),
	(
		"facet-sort-dedups-the-terms",
		"facet/codec.c",
		"\t\tif (c != 0)\n\t\t\tarr[w++] = arr[i];",
		"\t\tarr[w++] = arr[i];",
		"F19 removes duplicate terms within P and within N, and "
		"expr_encode requires STRICTLY ascending -- so a sort that orders "
		"without deduplicating produces an array that still will not "
		"encode, which is the one outcome worse than not sorting, because "
		"the caller now believes it has canonicalised. codec_test puts the "
		"same PREFIX term in P twice. sec 346",
	),
	(
		"facet-sort-dedups-the-members",
		"facet/codec.c",
		"\t\tif (member_cmp(&m[w - 1u], &m[i]) != 0)\n\t\t\tm[w++] = m[i];",
		"\t\tm[w++] = m[i];",
		"F18 sorts AND deduplicates an alternation's members. A repeated "
		"member is the commonest thing a tri-state editor produces (F32/F33 "
		"-- two marks on one node in one dimension), so this is not an edge "
		"case, and two spellings of one alternation are two identities for "
		"one expression. facet.h claimed fzn_facet_normalize did this and it "
		"never did; sec 346 records that. codec_test repeats a member. "
		"sec 346",
	),
	(
		"facet-sort-collapses-a-dedup-to-a-prefix",
		"facet/codec.c",
		"\t\tif (arr[i].member_count == 1u) {\n\t\t\tarr[i].kind = FZN_FACET_PREFIX;",
		"\t\tif (0) {\n\t\t\tarr[i].kind = FZN_FACET_PREFIX;",
		"F19: one member is not an alternation, and the codec refuses an "
		"alternation of fewer than two members outright -- so an "
		"alternation the member dedup reduced to one is unencodable unless "
		"it is collapsed. This is why the collapse sits BETWEEN the member "
		"dedup and the term sort: earlier there is nothing to collapse, "
		"later the term has already sorted under the wrong encoding. "
		"codec_test gives an alternation three copies of one member. "
		"sec 346",
	),
	(
		"admit-an-expired-frame-never-reaches-replay",
		"admit/admit.c",
		"\tif (fr != FZN_FRESH_OK) {\n\t\trefuse(out, FZN_ADMIT_FRESHNESS, FZN_ADMIT_VOCAB_FRESH, (int)fr);\n\t\treturn;\n\t}",
		"\tif (fr != FZN_FRESH_OK)\n\t\trefuse(out, FZN_ADMIT_FRESHNESS, FZN_ADMIT_VOCAB_FRESH, (int)fr);",
		"sec 4.7's rule that is not an ordering: a refusal at any step must "
		"not have cost a slot at a LATER one. Replay is the first mutation, "
		"so a freshness refusal that falls through takes a window entry for "
		"a frame it just rejected -- and the genuine frame carrying that "
		"nonce is then refused as a replay. An off-path attacker with no key "
		"fills the window with expired frames. sequence_test runs the genuine "
		"frame after every refusal above replay and requires it admitted. "
		"sec 350",
	),
	(
		"admit-an-unknown-sender-is-a-drop",
		"admit/admit.c",
		"\tif (n == 0 || n > candidate_cap) {",
		"\tif (n > candidate_cap) {",
		"sec 4.7 step 2 calls this the constraint a consumer is likeliest to "
		"get wrong: an unknown sender must produce a DROP, not an object. "
		"Falling through hands the later steps a key set that does not "
		"exist, and every natural repair for it -- a pending-peer entry, a "
		"negative cache -- is an unauthenticated write. sequence_test requires "
		"the refusal to name KEY SELECT rather than a step further down, "
		"because where it stops is what says nothing was built. sec 350",
	),
	(
		"admit-fails-closed-without-a-chain",
		"admit/admit.c",
		"\tif (!fzn_chain_store_lookup(env->chains, root, &cap, out->opened.sender,\n\t                            now, &chain_bytes, &chain_len)) {",
		"\tif (0) {",
		"a capability this host cannot prove is one it does not act on. The "
		"chain is not in the frame (sec 13), so the store answering nothing "
		"is the whole of what this host knows -- proceeding would verify "
		"whatever bytes happened to be in hand. sequence_test drives a frame "
		"whose capability no chain covers and requires the NO_CHAIN "
		"vocabulary, which is what says the chain module was never reached. "
		"sec 350",
	),
	(
		"admit-an-absence-is-not-a-chain-error",
		"admit/admit.c",
		"\t\trefuse(out, FZN_ADMIT_CHAIN, FZN_ADMIT_VOCAB_NO_CHAIN, 0);\n\t\treturn;\n\t}\n\tmemcpy(cap.b",
		"\t\trefuse(out, FZN_ADMIT_CHAIN, FZN_ADMIT_VOCAB_CHAIN,\n\t\t       (int)FZN_CHAIN_ERR_UNKNOWN_TARGET);\n\t\treturn;\n\t}\n\tmemcpy(cap.b",
		"this is the defect the first draft of admit.c shipped, kept as a "
		"sabotage because it compiled and read well. A sender anchored to no "
		"root never reaches `chain/`, so there is no chain error to give -- "
		"and FZN_CHAIN_ERR_UNKNOWN_TARGET means something specific and "
		"different, an out-of-order revocation record, with a comment in "
		"chain.h warning that folding an ordinary absence into it \"would "
		"make ordinary propagation look like an attack\". sequence_test asserts "
		"the vocabulary, not just the step. sec 350",
	),
	(
		"index-requires-its-provenance",
		"catalog/index.c",
		"\t    || !prov_ok(ix->method, ix->method_len, FZN_CATALOG_METHOD_MAX))\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"\t    || 0)\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"C23c: nobody downstream can re-check an index against the register, "
		"so the importer's diligence is the only check there is and the "
		"METHOD is where it is recorded. An index that says only which "
		"register it came from asserts a fact with no method beside it, which "
		"is the one assertion C23c says an index must not be able to make -- "
		"so an empty method is refused rather than defaulted. index_test "
		"drives each of the three fields empty against a fully attributed "
		"control. sec 352",
	),
	(
		"index-provenance-survives-the-wire",
		"catalog/index.c",
		"\tif (n == 0 || n > FZN_CATALOG_METHOD_MAX || at + n > body_len)\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"\tif (n > FZN_CATALOG_METHOD_MAX || at + n > body_len)\n\t\treturn FZN_CATALOG_ERR_MALFORMED;",
		"the encoder refusing an empty method is half the rule; an index "
		"arrives from another host, which may not have used this encoder. A "
		"decoder that accepts a method length of zero lets the unattributed "
		"index C23c forbids into the estate through the only door that "
		"matters. index_test zeroes the method length in an otherwise sound "
		"encoded head. sec 352",
	),
	(
		"memo-a-revocation-invalidates-every-verdict",
		"chain/memo.c",
		"\t\tif (e->generation == 0 || e->generation != generation)\n\t\t\tcontinue;",
		"\t\tif (e->generation == 0)\n\t\t\tcontinue;",
		"the generation is the only thing connecting a cached verdict to the "
		"revocation store. Without the comparison a revoked peer keeps its "
		"cached authorisation for as long as the entry lives, which is "
		"exactly the wrong answer a cache exists to be suspected of. Coarse "
		"on purpose: every entry goes stale at once, because deciding per "
		"entry whether a revocation could have mattered is the verification "
		"being avoided. memo_test asserts the stale generation misses AND "
		"that the original still hits, so the miss is about the generation "
		"rather than the entry having been destroyed. sec 354",
	),
	(
		"memo-an-expired-chain-never-hits",
		"chain/memo.c",
		"\t\tif (e->expires_at != FZN_NO_EXPIRY && now >= e->expires_at)\n\t\t\tcontinue;",
		"\t\tif (0)\n\t\t\tcontinue;",
		"sec 4.7c names the revocation generation as the invalidator and "
		"stops there, and a memo built to that description alone goes on "
		"authorising a chain after it has expired -- no revocation need ever "
		"land for that to happen, because a verdict is a function of `now` "
		"too. The gap is in the specification rather than in an "
		"implementation of it. memo_test drives the expiry exactly, one "
		"second before it and long after, against a live chain as control. "
		"sec 354",
	),
	(
		"revocation-generation-moves-on-a-write",
		"chain/revocation.c",
		"\tstore->entries[store->used].withdrawn = 0;\n\tstore->entries[store->used].epoch = fzn_revocation_epoch(record);\n\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n\t/* An answer this store gives may now differ; sec 354. */\n\tstore->generation++;",
		"\tstore->entries[store->used].withdrawn = 0;\n\tstore->entries[store->used].epoch = fzn_revocation_epoch(record);\n\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;",
		"the store counts its own writes so a cache can tell an answer might "
		"have changed. A write that does not bump leaves every memo entry "
		"looking current, so a peer revoked a moment ago keeps its cached "
		"authorisation -- the store is right and the cache is confidently "
		"wrong. revocation_test asserts the number moves across an admit, "
		"because that is the suite with a real record to admit. sec 354",
	),
	(
		"revocation-generation-moves-on-an-un-withdrawal",
		"chain/revocation.c",
		"\t\t\tentry->withdrawn = 0;\n\t\t\tentry->epoch = fzn_revocation_epoch(record);\n\t\t\tstore->generation++;",
		"\t\t\tentry->withdrawn = 0;\n\t\t\tentry->epoch = fzn_revocation_epoch(record);",
		"a re-revocation over a withdrawal turns NOT REVOKED back into "
		"REVOKED, which is the largest answer this store can change -- and "
		"`fzn_revocation_lookup` answers on exactly this field. Without the "
		"bump a chain memo keeps authorising the peer that was just "
		"re-revoked, for as long as the entry lives. Found by an independent "
		"review of sec 354's own commit, two hours after it landed. "
		"revocation_test asserts the number moves across the exact "
		"re-revocation. sec 356",
	),
	(
		"facet-codec-encode-enforces-f18",
		"facet/codec.c",
		"\t\t\tif (i > 0 && member_cmp(&t->members[i - 1u],\n\t\t\t                        &t->members[i]) >= 0)\n\t\t\t\treturn FZN_FACET_ERR_MALFORMED;",
		"\t\t\tif (0)\n\t\t\t\treturn FZN_FACET_ERR_MALFORMED;",
		"`take_term` refuses an alternation whose members are out of order, "
		"and the encoder did not -- so it wrote bytes its own decoder "
		"rejects, and gave ONE alternation two encodings. That is the single "
		"thing F16 exists to prevent: an expression is hashed for identity, "
		"and two byte-strings for one expression are two identities. "
		"codec_test's two-member fixture is ascending for this reason. "
		"sec 356",
	),
	(
		"node-loop-uses-the-consumers-buffer",
		"node/serve.c",
		"\tsize_t reply_cap = state->reply ? state->reply_cap : sizeof(own);",
		"\tsize_t reply_cap = sizeof(own);",
		"a consumer that supplied a reply buffer gets its SIZE used too. "
		"Taking the pointer and the node's own 512 leaves a handler with "
		"answers larger than that unable to answer at all, which is the "
		"state raidcfgd reported and this change exists to end. "
		"provision_test drives a 3,230-byte reply over real loopback UDP. "
		"sec 363",
	),
	(
		"node-loop-sends-every-piece",
		"node/serve.c",
		"\tfor (i = 0; i < plan.chunks; i++) {\n\t\tsize_t off = 0, len = 0;\n\n\t\tif (fzn_split_at(&plan, i, &off, &len) != FZN_SPLIT_OK)\n\t\t\tbreak;\n\t\tif (fzn_node_seal_reply_chunk(",
		"\tfor (i = 0; i < 1u; i++) {\n\t\tsize_t off = 0, len = 0;\n\n\t\tif (fzn_split_at(&plan, i, &off, &len) != FZN_SPLIT_OK)\n\t\t\tbreak;\n\t\tif (fzn_node_seal_reply_chunk(",
		"every piece the plan names is sent. Sending only the first leaves "
		"a receiver holding one chunk of four for ever -- the message never "
		"completes, so the symptom is a reply that silently never arrives "
		"rather than a short one. sec 363",
	),
	(
		"node-loop-refuses-an-overclaimed-reply",
		"node/serve.c",
		"\tif (reply_len > reply_cap)\n\t\treply_len = 0;",
		"\tif (0)\n\t\treply_len = 0;",
		"a handler claiming more than its buffer is treated as having "
		"written nothing. Unlike the local seam's version of this bound, "
		"the cost is not a truncated reply: fzn_split_plan would plan over "
		"a length the buffer does not have and the send loop would read "
		"past it. The guard went untested in sec 362 and the sabotage run "
		"said so; provision_test reaches it now. sec 363",
	),
	(
		"node-reply-kind-follows-the-count",
		"node/remote.c",
		"\twhat.kind = (chunks == 1u) ? FZN_KIND_UNIT : FZN_KIND_CHUNK;",
		"\twhat.kind = FZN_KIND_UNIT;",
		"a reply of several pieces seals as CHUNK and a reply of one as "
		"UNIT, derived from the count rather than passed, so a caller "
		"cannot build a CHUNK frame claiming to be alone or a UNIT frame "
		"that is one of several. A receiver reads `kind` to know which it "
		"holds, and those two disagreeing is not a state this library "
		"should let anyone construct. remote_test drives raidcfgd's "
		"measured 3,230-byte status as four pieces. sec 362",
	),
	(
		"node-reply-piece-carries-its-index",
		"node/remote.c",
		"\twhat.index = index;",
		"\twhat.index = 0u;",
		"every piece of a chunked reply carries its own index. All-zero "
		"indices make reassembly see one piece repeated: it accepts the "
		"first, treats the rest as duplicates of it, and the message never "
		"completes -- so the symptom is a reply that silently never "
		"arrives rather than one that arrives wrong. sec 362",
	),
	(
		"vocabulary-compose-token-hides-no-separator",
		"local/vocabulary.c",
		"\t\tif (token[i] == (uint8_t)' ' || token[i] == (uint8_t)'\\n')",
		"\t\tif (0)",
		"a composed verb carries neither a space nor a newline. A verb of "
		"`get x` arrives at the server as `get` with an argument -- past "
		"any rule written for the whole string -- and one carrying a "
		"newline arrives as two request lines. Refused rather than "
		"escaped, because an escape is a second grammar. sec 364",
	),
	(
		"vocabulary-compose-keeps-the-empty-argument",
		"local/vocabulary.c",
		"\tif (arg) {\n\t\tout[(*out_len)++] = (uint8_t)' ';",
		"\tif (arg_len) {\n\t\tout[(*out_len)++] = (uint8_t)' ';",
		"`get ` and `get` are different requests -- the first asks for the "
		"empty subject -- and the separating space is the only thing that "
		"distinguishes them. fzn_vocabulary_split reads the difference "
		"back, so a composer that dropped it would make one request "
		"unsayable while the parser went on expecting it. sec 364",
	),
	(
		"media-tags-v23-read-as-v24",
		"media/tags.c",
		"\t\tif (major == 3u) {\n\t\t\tif (fzn_id3_id3v23_frame_required",
		"\t\tif (major == 99u) {\n\t\t\tif (fzn_id3_id3v23_frame_required",
		"a v2.3 frame's size is a plain u32, synchsafe only in v2.4; tags_test's 183-byte album -- sec 1447",
	),
	(
		"media-tags-utf16-bom-ignored",
		"media/tags.c",
		"\t\t\tbig = 0, i = 2;\n",
		"\t\t\ti = 2;\n",
		"a little-endian UTF-16 text read big-endian; tags_test's v2.3 title -- sec 1447",
	),
	(
		"media-tags-exif-order-fixed",
		"media/tags.c",
		"\tt.order = fzn_exif_tiff_header_byte_order_get(head);\n",
		"\tt.order = 0x4949u;\n",
		"EXIF's byte order is the file's; tags_test's big-endian photo -- sec 1447",
	),
	(
		"media-tags-file-time-over-original",
		"media/tags.c",
		"\t\tput_text(out, N_TAKEN, taken[0] ? taken : when);\n",
		"\t\tput_text(out, N_TAKEN, when[0] ? when : taken);\n",
		"when a photo was taken is DateTimeOriginal, the file's time only without it -- sec 1447",
	),
	(
		"media-tags-track-total-dropped",
		"media/tags.c",
		"\t\t\tif (part[p][1] && part_len[p][1] && part_len[p][0] <= 16u",
		"\t\t\tif (0 && part_len[p][1] && part_len[p][0] <= 16u",
		"Vorbis keeps a track's total apart; the catalogue's track is N/M -- sec 1447",
	),
	(
		"music-view-tracks-out-of-order",
		"gui/music_view.cpp",
		"\t\t\t\treturn x->track < y->track;\n",
		"\t\t\t\treturn x->track > y->track;\n",
		"an album's tracks in their order, disc then track -- sec 1449",
	),
	(
		"music-view-guest-unnamed",
		"gui/music_view.cpp",
		"\t\t\tt->setText(1, (o == BY_ALBUM && artist == by) || o == BY_ARTIST ? QString() : artist);\n",
		"\t\t\tt->setText(1, QString());\n",
		"a compilation's track says whose it is -- sec 1449",
	),
	(
		"music-view-tempo-span-ignored",
		"gui/music_view.cpp",
		"\t\t\tif (!(bpm > 0 && bpm >= t.lo - 0.5 && bpm < t.hi + 0.5))\n",
		"\t\t\tif (!(bpm > 0 && bpm >= t.lo - 0.5 && bpm < t.lo + 0.5))\n",
		"a span of tempos finds every track within it, not only its low end -- sec 1467",
	),
	(
		"music-view-key-place-as-letters",
		"gui/music_view.cpp",
		"\t\t} else if (place.match(w[i]).hasMatch()) {\n",
		"\t\t} else if (false) {\n",
		"a key's place finds the tune in that key, not a word holding its letters -- sec 1467",
	),
	(
		"music-view-one-term-enough",
		"gui/music_view.cpp",
		"\t\t\tif (track->data(0, ROLE_PLACE).toString() != t.word)\n\t\t\t\treturn false;\n",
		"\t\t\tif (track->data(0, ROLE_PLACE).toString() == t.word)\n\t\t\t\treturn true;\n",
		"every term typed is held at once -- sec 1467",
	),
	(
		"catalog-search-filter-dims-last",
		"node/catalog_search.c",
		"\t\t\tconst int asked = !kind\n",
		"\t\t\tconst int asked = 0 && !kind\n",
		"a hit carries the claims its filter names before any other, or `where` never sees them -- sec 1468",
	),
	(
		"notes-search-filter-labels-last",
		"node/notes.c",
		"\t\t\t\t    && fzn_search_filter_names(&asked, \"label\", 5u, (const char *)l, l_len) == (pass == 0))\n",
		"\t\t\t\t    && pass == 1)\n",
		"a hit carries the labels its filter names before its others, or `where label=` misses a note's fourth -- sec 1468",
	),
	(
		"acoustid-members-first-only",
		"wire/json_walk.c",
		"\twhile (fzn_json_members_entries_next(members, &cursor, &member) == SITU_OK)\n",
		"\tif (fzn_json_members_entries_next(members, &cursor, &member) == SITU_OK)\n",
		"every member of an answer's object is read, the run walked to its end -- sec 1469",
	),
	(
		"json-walk-first-element-only",
		"wire/json_walk.c",
		"\twhile (fzn_json_elements_entries_next(elements, &cursor, &element) == SITU_OK)\n",
		"\tif (fzn_json_elements_entries_next(elements, &cursor, &element) == SITU_OK)\n",
		"every element of an array is walked to the run's end -- sec 1470",
	),
	(
		"json-walk-unvalidated",
		"wire/json_walk.c",
		"\treturn fzn_json_value_view(msg, 0, need, out) == SITU_OK && fzn_json_value_validate(*out) == SITU_OK;\n",
		"\treturn fzn_json_value_view(msg, 0, need, out) == SITU_OK;\n",
		"a document that frames and is not JSON is refused whole, before a member is read -- sec 1470",
	),
	(
		"library-binary-companion-any-case",
		"node/library_binary.c",
		"\t\tconst int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;\n",
		"\t\tconst int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;\n",
		"a companion is a root in lower-case hex, the form every host writes, or it names none -- sec 1472",
	),
	(
		"companions-not-linked",
		"node/daemon.c",
		"\treturn put + link_companions(root);\n",
		"\treturn put;\n",
		"a tune and its lyrics, tracklist or video read where both are held are linked; live_tags j -- sec 1472",
	),
	(
		"companions-any-stem",
		"node/daemon.c",
		"\t\t    || e->value[stem] != '.' || memcmp(e->value, name, stem) != 0\n",
		"\t\t    || e->value[stem] != '.'\n",
		"only a file of the same name stem is a tune's companion; live_tags j's sung.lrc -- sec 1472",
	),
	(
		"companion-any-value",
		"node/daemon.c",
		"\t\tif (companion_name(name, name_len) && !companion_root(plain, plain_len, root))\n",
		"\t\tif (0)\n",
		"a companion asserted by hand is another file's root; live_tags j's refusals -- sec 1472",
	),
	(
		"keep-video-with-music",
		"node/daemon.c",
		"\tif (kind_len > 6u && !memcmp(kind, \"video/\", 6u))\n\t\treturn KEEP_VIDEO;\n",
		"\tif (kind_len > 6u && !memcmp(kind, \"video/\", 6u))\n\t\treturn KEEP_MUSIC;\n",
		"a host keeping music does not fetch a video unless it keeps video too; live_keep a -- sec 1473",
	),
	(
		"keep-no-companions",
		"node/daemon.c",
		"\t\tif ((classes & (KEEP_MUSIC | KEEP_ALL)) && companion_name(e->name, e->name_len)\n",
		"\t\tif (0 && companion_name(e->name, e->name_len)\n",
		"a host keeping music keeps each tune's lyrics, whatever their kind; live_keep a -- sec 1473",
	),
	(
		"keep-only-on-timer",
		"node/daemon.c",
		"\tif (now < kept_copies.next && node_catalog.changed == kept_copies.changed)\n",
		"\tif (now < kept_copies.next)\n",
		"a file catalogued is looked at as it arrives, not at the next timer; live_keep a -- sec 1473",
	),
	(
		"keep-word-any",
		"node/schema.c",
		"\t\tif (end == at || !one_word(fzn_settings_registry_keep_validate, value + at, end - at))\n",
		"\t\tif (end == at)\n",
		"library/keep names a class of files; live_keep c -- sec 1473",
	),
	(
		"stream-never-marked",
		"node/daemon.c",
		"\t\t\t\tif (fresh)\n\t\t\t\t\tstream_mark(which);\n",
		"\t\t\t\t(void)fresh;\n",
		"a file streamed and not kept is let go once idle; live_keep d (faults build) -- sec 1474",
	),
	(
		"stream-kept-when-asked-ignored",
		"node/daemon.c",
		"\t\t\t} else if (request->parsed == FZN_VERB_FETCH) {\n\t\t\t\tstream_forget(which);\n",
		"\t\t\t} else if (request->parsed == FZN_VERB_FETCH) {\n",
		"a plain fetch after a stream keeps the copy; live_keep e (faults build) -- sec 1474",
	),
	(
		"stream-idle-from-restart",
		"node/daemon.c",
		"\t\t\tstreamed[n_streamed++].last = last && last <= now ? last : now;\n",
		"\t\t\tstreamed[n_streamed++].last = now;\n",
		"a restart does not make a streamed copy fresh again; live_keep d (faults build) -- sec 1474",
	),
	(
		"rpc-music-companions-dropped",
		"local/rpc.c",
		"\t\te->has_##f = 1;                                                                           \\\n",
		"\t\te->has_##f = 0;                                                                           \\\n",
		"a tune's companions reach the client from its music row; music_view_test -- sec 1472",
	),
	(
		"music-view-video-not-kept",
		"gui/music_view.cpp",
		"\t\t\t\t\tt->setData(0, ROLE_VIDEO, QByteArray((const char *)e->video, 32));\n",
		"\t\t\t\t\t(void)e->video;\n",
		"a track's video is played from its row; music_view_test -- sec 1472",
	),
	(
		"keep-fetches-let-go",
		"node/daemon.c",
		"\tif (fzn_node_files_status(&files, root, &st) == FZN_NODE_FILES_OK || keep_aside(root, now)\n\t    || unkept_at(root) != SIZE_MAX)\n",
		"\tif (fzn_node_files_status(&files, root, &st) == FZN_NODE_FILES_OK || keep_aside(root, now))\n",
		"a kept file its user let go is not fetched back; live_keep f (faults build) -- sec 1476",
	),
	(
		"gallery-shows-music-videos",
		"node/library_binary.c",
		"\t\tif (n_videos && bsearch(e->entity, videos, n_videos, sizeof(*videos), root_order))\n",
		"\t\tif (0 && bsearch(e->entity, videos, n_videos, sizeof(*videos), root_order))\n",
		"a tune's music video is the music's, not listed among the photographs -- sec 1477",
	),
	(
		"keep-companion-not-music",
		"node/daemon.c",
		"\tif (name && (role = companion_role(name, name_len, kind, kind_len, &stem)) != NULL && *role\n",
		"\tif (0 && name && (role = companion_role(name, name_len, kind, kind_len, &stem)) != NULL && *role\n",
		"a file named as a tune's lyrics is music to a music node before anything links it; live_keep g -- sec 1478",
	),
	(
		"keep-arrival-not-linked",
		"node/daemon.c",
		"\t\t\tif (known && link_companions(kept_copies.root) > 0) {\n",
		"\t\t\tif (0 && known && link_companions(kept_copies.root) > 0) {\n",
		"a kept copy arriving whole is linked to its tune; live_keep g -- sec 1478",
	),
	(
		"board-division-wrong",
		"device/board/aeabi.c",
		"\t\t\tq |= (uint64_t)1 << i;\n",
		"\t\t\tq |= (uint64_t)1 << (i / 2);\n",
		"a board divides 64-bit numbers as C does; make livecheck-board (qemu) -- sec 1481",
	),
	(
		"search-view-filter-dropped",
		"gui/search_view.cpp",
		"\tm_where = filter_of(m_words);\n",
		"\tm_where.clear();\n",
		"a filter typed in the search words reaches the search -- sec 1482",
	),
	(
		"conversations-view-group-not-made",
		"gui/conversations_view.cpp",
		"\tif (fzn_rpc_group_create(&m_rpc->c, n.constData(), (size_t)n.size(), &out) != FZN_RPC_OK) {\n",
		"\tif ((void)out, 0) {\n",
		"a group made from the view is asked of the node -- sec 1483",
	),
	(
		"contacts-view-card-name-ignored",
		"gui/contacts_view.cpp",
		"\tconst QByteArray local = (name.trimmed().isEmpty() ? QString::fromUtf8(offered) : name.trimmed()).toUtf8();\n",
		"\tconst QByteArray local = name.trimmed().toUtf8();\n",
		"a card added with no name typed is named as it offers -- sec 1484",
	),
	(
		"library-view-added-kindless",
		"gui/library_view.cpp",
		"\t\tif (kind != QStringLiteral(\"application/octet-stream\") && kind.size() < (int)sizeof(entry.kind)) {\n",
		"\t\tif (0) {\n",
		"a file added from the view is catalogued with the kind the system names, which the music and photo catalogues sort by -- sec 1485",
	),
	(
		"devices-view-offer-not-ended",
		"gui/devices_view.cpp",
		"\tif (fzn_rpc_device_offer_end(&m_rpc->c) != FZN_RPC_OK) {\n",
		"\tif (0) {\n",
		"an offer ended from the view is ended at the node -- sec 1486",
	),
	(
		"music-view-album-choice-dropped",
		"gui/music_view.cpp",
		"\t\tif (!kept_group.isEmpty() && !again && head->text(0) + QLatin1Char('\\x1f') + head->text(1) == kept_group)\n",
		"\t\tif (0)\n",
		"a chosen album stays chosen across a refresh, so a host's poll does not take its Play away -- sec 1487",
	),
	(
		"photo-view-month-choice-dropped",
		"gui/photo_view.cpp",
		"\t\t\tif (!kept_month.isEmpty() && !again && month->text(0) == kept_month)\n",
		"\t\t\tif (0)\n",
		"a chosen month stays chosen across a refresh -- sec 1487",
	),
	(
		"retention-view-choice-dropped",
		"gui/retention_view.cpp",
		"\tfzn_keep_place kept(list);\n",
		"",
		"a row chosen stays chosen across a refresh, as a host polls -- sec 1488",
	),
	(
		"forks-view-choice-dropped",
		"gui/forks_view.cpp",
		"\tfzn_keep_place kept(m_tree);\n",
		"",
		"a row chosen stays chosen across a refresh, as a host polls -- sec 1488",
	),
	(
		"governance-view-choice-dropped",
		"gui/governance_view.cpp",
		"\tfzn_keep_place kept(m_votes);\n",
		"",
		"a row chosen stays chosen across a refresh, as a host polls -- sec 1488",
	),
	(
		"call-bar-rung-unnamed",
		"gui/call_bar.cpp",
		"m_rung.value(id, tr(\"someone\"))",
		"tr(\"someone\")",
		"a call rung here is named for whom it rang where the node names no user -- sec 1491",
	),
	(
		"call-bar-stale-picture",
		"gui/call_bar.cpp",
		"(age < 0 || age > FZN_CALL_BAR_STILL_MS)",
		"(age > 600000)",
		"a picture that stopped arriving is blanked, not left standing -- sec 1491",
	),
	(
		"call-video-closed-reopened",
		"gui/call_video.cpp",
		"\t\t\tm_closed_id = m_id;\n",
		"",
		"a channel the node closed is not opened again for that call -- sec 1491",
	),
	(
		"call-bar-reason-unlogged",
		"gui/call_bar.cpp",
		"\t\t\tlog(tr(\"Missed call from %1: %2.\").arg(it->who, words));\n",
		"\t\t\t;\n",
		"a missed call's reason reaches the host's log -- sec 1491",
	),
	(
		"call-bar-kind-unsaid",
		"gui/call_bar.cpp",
		"m_said->setText(tr(\"Calling %1 (%2)...\").arg(m_who, what));",
		"m_said->setText(tr(\"Calling %1...\").arg(m_who));",
		"a call ringing out says what it carries -- sec 1491",
	),
	(
		"library-view-remove-unasked",
		"gui/library_view.cpp",
		"\tm_confirm->offer(tr(\"Remove this device's copy of %1? Other hosts keep theirs.\").arg(chosen_name()),\n",
		"\t(void)remove();\n\tm_confirm->offer(tr(\"Remove this device's copy of %1? Other hosts keep theirs.\").arg(chosen_name()),\n",
		"remove asks inline before it acts -- sec 1493",
	),
	(
		"library-view-family-exact",
		"gui/library_view.cpp",
		"|| (kind.endsWith(QLatin1String(\"/*\")) && k.startsWith(kind.chopped(1))));",
		"|| (0));",
		"every audio kind shows every audio kind -- sec 1493",
	),
	(
		"library-view-name-cut",
		"gui/library_view.cpp",
		"\t\tif ((size_t)name.size() >= sizeof(entry.name)) {\n",
		"\t\tif (0) {\n",
		"a name too long for the library is refused, not stored or cut -- sec 1493",
	),
	(
		"library-view-save-open",
		"gui/library_view.cpp",
		"\t\tout.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);\n",
		"",
		"a part saved is written private, 0600 -- sec 1493",
	),
	(
		"library-view-elsewhere-unfetched",
		"gui/library_view.cpp",
		"\t    && !fetch())\n\t\treturn false;\n",
		"\t    && 1)\n\t\treturn false;\n",
		"play on a file held elsewhere asks for it and hands it on -- sec 1493",
	),
	(
		"library-view-narrow-full",
		"gui/library_view.cpp",
		"\t\tm_table->setColumnHidden(c, narrow);\n",
		"\t\t(void)c;\n",
		"narrow drops Kind, Size and Length -- sec 1493",
	),
	(
		"call-opus-own-encoder-refused",
		"gui/call_opus.cpp",
		"\t    || o->enc->frame_size > (int)FZN_CALL_OPUS_FRAME) {\n",
		"\t    || (o->enc->frame_size > 0 && o->enc->frame_size != (int)FZN_CALL_OPUS_FRAME)) {\n",
		"FFmpeg's own Opus encoder, Android's only one, opens -- sec 1495",
	),
	(
		"call-opus-frame-size-ignored",
		"gui/call_opus.cpp",
		"\t\to->enc_frame = (size_t)o->enc->frame_size;\n",
		"\t\t(void)0;\n",
		"an encoder is fed frames of its own size -- sec 1495",
	),
	(
		"conversations-view-capped",
		"gui/conversations_view.cpp",
		"\t\tif (total > room || unread_total > room) {\n",
		"\t\tif (0) {\n",
		"every conversation listed, past any first room -- sec 1496",
	),
	(
		"conversations-view-node-order",
		"gui/conversations_view.cpp",
		"\tstd::stable_sort(m_rows.begin(), m_rows.end(), [](const row &a, const row &b) { return a.stime_ms > b.stime_ms; });\n",
		"",
		"newest first by the view's own order -- sec 1496",
	),
	(
		"conversations-view-click-inert",
		"gui/conversations_view.cpp",
		"\t\tconst QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();\n\t\topened(to);\n",
		"\t\tconst QString to = item ? item->data(0, ROLE_OPEN).toString() : QString();\n",
		"one click opens a conversation -- sec 1496",
	),
	(
		"conversations-view-choice-dropped",
		"gui/conversations_view.cpp",
		"\tif (keep)\n\t\t(void)select(",
		"\tif (0)\n\t\t(void)select(",
		"the open conversation stays chosen on a desktop across a refresh -- sec 1496",
	),
	(
		"conversations-view-read-late",
		"gui/conversations_view.cpp",
		"\t\t\tr.unread = 0;\n",
		"\t\t\t(void)0;\n",
		"a conversation marked read changes the count at once -- sec 1496",
	),
	(
		"conversations-view-double-open",
		"gui/conversations_view.cpp",
		"\t\tif (to == m_last_open && QDateTime::currentMSecsSinceEpoch() - m_last_open_at\n",
		"\t\tif (0 && QDateTime::currentMSecsSinceEpoch() - m_last_open_at\n",
		"a double click opens a conversation once -- sec 1496",
	),
	(
		"library-view-holders-unnamed",
		"gui/library_view.cpp",
		"\t\t\t\t\tif (!memcmp(siblings->entries[k].host_pubkey, prefix[i], 8))\n",
		"\t\t\t\t\tif (0)\n",
		"a file's holders are named as this user's hosts are -- sec 1497",
	),
	(
		"rpc-library-holders-bad-hex",
		"local/rpc.c",
		"\t\t\t\tif (hi < 0 || lo < 0) return unreadable(c);\n\t\t\t\tprefix[*count][k] = (uint8_t)(hi << 4 | lo);\n",
		"\t\t\t\tprefix[*count][k] = (uint8_t)(hi << 4 | lo);\n",
		"a claimant that is not hex is refused, not read as a host -- sec 1497",
	),
	(
		"live-answer-said-once",
		"node/daemon.c",
		"\t\t(void)fzn_daemon_say(host, word, len);\n\tlive_say_again(host, word, len);\n}\n",
		"\t\t(void)fzn_daemon_say(host, word, len);\n}\n",
		"a call's answer is said again, so one lost datagram does not leave the caller ringing -- sec 1498",
	),
	(
		"conversations-view-inactive-offered",
		"gui/conversations_view.cpp",
		"\t\tfor (const QString &a : out)\n\t\t\tm_refused.insert(a, standing);\n",
		"",
		"a contact no longer active is not offered sending as if ordinary -- sec 1499",
	),
	(
		"library-view-root-hidden",
		"gui/library_view.cpp",
		"\t\tif (m_table->isRowHidden(r)) {\n\t\t\tset_find(QString());\n",
		"\t\tif (0) {\n\t\t\tset_find(QString());\n",
		"a file opened by its root is chosen though a find hid it -- sec 1500",
	),
	(
		"conversations-view-delivered-waiting",
		"gui/conversations_view.cpp",
		"\t\t\t\tif (d->delivered)\n\t\t\t\t\tcontinue;\n",
		"",
		"a line delivered is not counted as waiting -- sec 1501",
	),
	(
		"conversations-view-member-unasked",
		"gui/conversations_view.cpp",
		"\tif (what == tr(\"Remove\") || what == tr(\"Make an admin\") || what == tr(\"Stop being an admin\")) {\n",
		"\tif (0) {\n",
		"taking a member out or changing an admin is confirmed before it is done -- sec 1501",
	),
	(
		"conversations-view-share-exact-only",
		"gui/conversations_view.cpp",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, precision, &siblings)\n",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, 0 * precision, &siblings)\n",
		"location is shared at the precision chosen -- sec 1501",
	),
	(
		"governance-view-withdraw-unasked",
		"gui/governance_view.cpp",
		"\tm_vote_bar->setProperty(\"withdraw\", true);\n\tm_vote_yes->setText(QStringLiteral(\"Withdraw\"));\n",
		"\tm_vote_bar->setProperty(\"withdraw\", true);\n\tm_vote_yes->setText(QStringLiteral(\"Withdraw\"));\n\t(void)fzn_rpc_host_unrevoke(&m_rpc->c, (const uint8_t *)QByteArray::fromHex(key.toLatin1()).constData());\n",
		"withdrawing this host's vote is asked before it is sent -- sec 1502",
	),
	(
		"conversations-view-prekey-member",
		"gui/conversations_view.cpp",
		"\t\t\t\tif (!memcmp(peers.entries[i].root_pubkey, no_root, 32))\n",
		"\t\t\t\tif (0)\n",
		"a contact added from a prekey is not offered to a group as if verified -- sec 1502",
	),
	(
		"contacts-view-shared-unnamed",
		"gui/contacts_view.cpp",
		"\t\tfiles << (fzn_rpc_library_show(&m_rpc->c, roots[i], shown) == FZN_RPC_OK && shown->name_len\n",
		"\t\tfiles << (0 && shown->name_len\n",
		"what a contact may fetch is said by the files' names -- sec 1504",
	),
	(
		"hosts-view-held-all-usable",
		"gui/hosts_view.cpp",
		"e->revoked ? tr(\" (revoked)\") : e->valid ? tr(\" (usable)\") : tr(\" (does not verify)\");",
		"e->revoked ? tr(\" (revoked)\") : tr(\" (usable)\");",
		"a capability that does not verify is not called usable -- sec 1505",
	),
	(
		"clock-notice-cut-not-rounded",
		"gui/clock_notice.cpp",
		"estate.offset_ms : estate.offset_ms) + 500) / 1000;",
		"estate.offset_ms : estate.offset_ms) + 0) / 1000;",
		"an offset a few ms short of fifteen minutes is said as fifteen -- sec 1507",
	),
	(
		"clock-notice-siblings-unnamed",
		"gui/clock_notice.cpp",
		"\t\t\t\tnames.insert(QByteArray((const char *)siblings->entries[i].host_pubkey, 32),\n",
		"\t\t\t\tnames.insert(QByteArray(32, 0),\n",
		"a sibling whose clock disagrees is named as this user's device -- sec 1507",
	),
	(
		"conversations-view-members-untold",
		"gui/conversations_view.cpp",
		"\tif (m_members_told)\n\t\tm_members_told(group);\n",
		"",
		"a group's members changed are told the host -- sec 1508",
	),
	(
		"conversations-view-notice-unsaid",
		"gui/conversations_view.cpp",
		"\tif (m_notice_told && !line.isEmpty())\n\t\tm_notice_told(line);\n}\n\n/* A ROW'S MENU",
		"}\n\n/* A ROW'S MENU",
		"an act's result is told a host whose controls hide the status line -- sec 1508",
	),
	(
		"conversations-view-new-group-kept",
		"gui/conversations_view.cpp",
		"\t\tif (m_new_group_told)\n\t\t\tm_new_group_told();\n\t\telse\n",
		"\t\tif (0)\n\t\t\tm_new_group_told();\n\t\telse\n",
		"New group is handed to a host with its own form -- sec 1508",
	),
	(
		"new-group-view-prekey-ticked",
		"gui/new_group_view.cpp",
		"\t\tif (!memcmp(peers.entries[i].root_pubkey, no_root, 32)) {\n",
		"\t\tif (0) {\n",
		"a contact added from a prekey cannot be ticked into a new group -- sec 1508",
	),
	(
		"new-group-view-refusal-unsaid",
		"gui/new_group_view.cpp",
		"\t\telse\n\t\t\tm_failed << tr(\"%1 -- %2\").arg(who, QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));\n",
		"",
		"who could not be added to a new group is said, with why -- sec 1508",
	),
	(
		"conversation-view-file-reply-plain",
		"gui/conversation_view.cpp",
		"\tconst bool replying = open_here && m_reply_to.size() == (int)FZN_MESSAGE_ID_LEN;\n",
		"\tconst bool replying = false;\n",
		"a file sent while replying names the line it answers -- sec 1510",
	),
	(
		"group-view-water-unsaid",
		"gui/group_view.cpp",
		"\t\tif (watered && !you && show.own_high_seq)\n",
		"\t\tif (0)\n",
		"the roster says what each member holds of this host's lines -- sec 1510",
	),
	(
		"conversations-view-menu-popup",
		"gui/conversations_view.cpp",
		"\tQAction *chosen = fzn_menu_exec(&menu, m_tree, at);\n",
		"\tQAction *chosen = menu.exec(at);\n",
		"a row's menu goes through the host's hook, no popup of Qt's under TalkBack -- sec 1511",
	),
	(
		"library-view-share-popup",
		"gui/library_view.cpp",
		"\t\tQAction *a = fzn_menu_exec(&menu, m_share, m_share->mapToGlobal(QPoint(0, m_share->height())));\n",
		"\t\tQAction *a = menu.exec(m_share->mapToGlobal(QPoint(0, m_share->height())));\n",
		"Share's menu goes through the host's hook, no popup of Qt's under TalkBack -- sec 1511",
	),
	(
		"conversations-view-restore-reopens",
		"gui/conversations_view.cpp",
		"\t\tif (!to.isEmpty() && to == m_restored) {\n",
		"\t\tif (0) {\n",
		"a refresh restoring the open conversation does not open it again -- sec 1512",
	),
	(
		"conversations-view-phone-by-layout",
		"gui/conversations_view.cpp",
		"\tif (m_keep_chosen == 0 || (m_keep_chosen < 0 && m_flat)) {\n",
		"\tif (m_flat) {\n",
		"a host's phone keeping headings leaves the list on opening -- sec 1512",
	),
	(
		"conversations-view-location-untold",
		"gui/conversations_view.cpp",
		"\t\tif (m_location_told)\n\t\t\tm_location_told(to, on);\n",
		"",
		"a share taken by the node is told the host -- sec 1513",
	),
	(
		"conversations-view-group-as-contact",
		"gui/conversations_view.cpp",
		"\tif (contact_called(m_rpc, name.trimmed())) {\n",
		"\tif (0) {\n",
		"a group is not named as a contact is -- sec 1513",
	),
	(
		"new-group-view-group-as-contact",
		"gui/new_group_view.cpp",
		"\t\tif (taken) {\n",
		"\t\tif (0) {\n",
		"a new group is not named as a contact is -- sec 1513",
	),
	(
		"call-bar-buttons-shown-unread",
		"gui/call_bar.cpp",
		"\tfor (QPushButton *b : { m_answer, m_decline, m_mute, m_camera, m_hang_up })\n\t\tb->hide();\n",
		"",
		"a bar over a node that lists no calls offers no buttons -- sec 1513",
	),
	(
		"conversation-view-react-own-menu",
		"gui/conversation_view.cpp",
		"\t\tQAction *chosen = fzn_menu_exec(&menu, m_react, m_react->mapToGlobal(QPoint(0, m_react->height())));\n",
		"\t\tQAction *chosen = nullptr;\n",
		"React opens through the host's hook -- sec 1515",
	),
	(
		"sticker-picker-words-unasked",
		"gui/sticker_picker_view.cpp",
		"\t\t\tok = ask_words(limit, &words);\n",
		"\t\t\tok = false;\n",
		"a sticker's words are asked on the picker's own row with no host hook -- sec 1515",
	),
	(
		"sticker-picker-let-go-unasked",
		"gui/sticker_picker_view.cpp",
		"\t\tif (m_forget_armed != at || now > m_forget_armed_at + 10) {\n",
		"\t\tif (0) {\n",
		"letting a pack go is asked by pressing again -- sec 1515",
	),
	(
		"hosts-view-address-refilled",
		"gui/hosts_view.cpp",
		"\t\tif (host != m_address_for)\n",
		"\t\tif (1)\n",
		"a refresh does not wipe the address being typed -- sec 1515",
	),
	(
		"contacts-view-name-refilled",
		"gui/contacts_view.cpp",
		"\t\tif (key != m_name_for) {\n\t\t\tm_name->setText(proposed",
		"\t\tif (1) {\n\t\t\tm_name->setText(proposed",
		"a refresh does not wipe the name being typed -- sec 1515",
	),
	(
		"contacts-view-remove-unasked",
		"gui/contacts_view.cpp",
		"\t\tif (m_again.confirmed(QStringLiteral(\"remove \") + who))\n",
		"\t\tif (1)\n",
		"removing a contact is asked by pressing again -- sec 1515",
	),
	(
		"group-view-leave-unasked",
		"gui/group_view.cpp",
		"\t\tif (m_again.confirmed(m_group))\n",
		"\t\tif (1)\n",
		"leaving a group is asked by pressing again -- sec 1515",
	),
	(
		"group-view-water-as-time",
		"gui/group_view.cpp",
		"tr(\" -- has %1 of your %2 lines\")",
		"tr(\" -- has your lines to %1 %2\")",
		"what a member holds is said as a count, not a time -- sec 1515",
	),
	(
		"traffic-view-place-dropped",
		"gui/traffic_view.cpp",
		"\tfzn_keep_place kept(tree);\n",
		"",
		"a refresh keeps the traffic view's row and place -- sec 1515",
	),
	(
		"contacts-view-card-unasked",
		"gui/contacts_view.cpp",
		"\t\tm_card_row->show();\n\t\tm_card->setFocus();\n",
		"",
		"Add from a card asks the card inline -- sec 1515",
	),
	(
		"conversations-view-name-cut",
		"gui/conversations_view.cpp",
		"\tif (name_w >= width)\n\t\treturn fm.elidedText(name, Qt::ElideRight, width);\n",
		"\tif (name_w >= 0)\n\t\treturn fm.elidedText(name + rest, Qt::ElideRight, width);\n",
		"a narrow row shows the name whole and cuts only the line after it -- sec 1517",
	),
	(
		"conversations-view-no-row-delegate",
		"gui/conversations_view.cpp",
		"\tm_tree->setItemDelegateForColumn(0, new row_delegate(m_tree));\n",
		"",
		"column 0 is drawn name first by its own delegate -- sec 1517",
	),
	(
		"conversations-view-empty-columns-shown",
		"gui/conversations_view.cpp",
		"\t\tm_tree->setColumnHidden(c, !used[c]);\n",
		"",
		"an empty column takes no width in a narrow pane -- sec 1517",
	),
	(
		"conversations-view-sideways-scroll",
		"gui/conversations_view.cpp",
		"\tm_tree->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);\n",
		"",
		"a narrow pane never scrolls the list sideways -- sec 1517",
	),
	(
		"conversations-view-names-not-first",
		"gui/conversations_view.cpp",
		"\t\tneed = std::max(need, w);\n",
		"\t\tneed = 0 * w;\n",
		"the name column is given the widest name's room before the other columns -- sec 1517",
	),
	(
		"conversation-view-marks-unasked",
		"gui/conversation_view.cpp",
		"\tconst bool mark = !m_may_mark || m_may_mark();\n",
		"\tconst bool mark = true;\n",
		"lines are marked read only when the host allows -- sec 1518",
	),
	(
		"conversation-view-place-pulled-down",
		"gui/conversation_view.cpp",
		"\t\t\t\tm_follow = v >= bar->maximum();\n",
		"\t\t\t\tm_follow = true;\n",
		"a reader scrolled up stays where they are across a refresh -- sec 1518",
	),
	(
		"groups-secret-uncommitted",
		"node/groups.c",
		"\treturn secret_of(g, held, epoch, out) ? FZN_GROUP_LOG_OK : FZN_GROUP_LOG_ERR_ABSENT;\n",
		"\treturn fzn_node_groups_secret(g, held->id, epoch, out);\n",
		"a line is sealed and opened only under the secret its epoch committed to -- sec 1519",
	),
	(
		"group-lines-reissued-twice",
		"node/group_lines.c",
		"\t\t    || fzn_group_lines_issued_again(l, group, host, s, head.have, line.id, committed, aead))\n",
		"\t\t    || 0)\n",
		"a line issued again under the committed secret is not issued a second time -- sec 1520",
	),
	(
		"groups-forked-secret-dropped",
		"node/groups.c",
		"\tforked_keep(g, held->id, epoch, secret);\n",
		"",
		"a lost fork's secret is kept for this host's own lines before it is forgotten -- sec 1520",
	),
	(
		"conversation-view-watch-never-started",
		"gui/conversation_view.cpp",
		"\tm_watch->start();\n",
		"",
		"a shown conversation watches for new lines by itself -- sec 1522",
	),
	(
		"conversation-view-watch-blind",
		"gui/conversation_view.cpp",
		"\tif (now.isEmpty() || now == m_newest_seen)\n",
		"\tif (1)\n",
		"the watch refreshes when the newest line changed -- sec 1522",
	),
	(
		"conversation-view-watch-forgets",
		"gui/conversation_view.cpp",
		"\tm_newest_seen = r ? newest_now() : QByteArray();\n",
		"\tm_newest_seen = QByteArray();\n",
		"a refresh notes the newest line it showed, so the watch acts only on what is newer -- sec 1522",
	),
	(
		"group-log-backfill-no-step-over",
		"node/group_log.c",
		"\t\t\tif (e != fzn_group_backfill_next(g, h))\n",
		"\t\t\tif (e + 1u != h->backfilled_to)\n",
		"a backfill's step over an epoch never keyed is taken by the log -- sec 1523",
	),
	(
		"group-backfill-next-stops-at-gap",
		"node/group_log.c",
		"\t\tif (fzn_group_commit(g, --e))\n\t\t\treturn e;\n",
		"\t\treturn --e;\n",
		"the next epoch a backfill gives steps over one never keyed -- sec 1523",
	),
	(
		"conversation-view-pick-unstaged",
		"gui/conversation_view.cpp",
		"\tconst QString node_path = fzn_stage_in(from, staged);\n",
		"\tconst QString node_path = from;\n",
		"a picked content:// file is copied for the node before it is sent -- sec 1524",
	),
	(
		"conversation-view-save-unstaged",
		"gui/conversation_view.cpp",
		"\tconst QString node_path = fzn_stage_out(where, staged);\n",
		"\tconst QString node_path = where;\n",
		"a save to a content:// target goes through a staged file -- sec 1524",
	),
	(
		"group-lines-issued-again-any-id",
		"node/group_lines.c",
		"\t\t    && memcmp(later.id, id, FZN_GROUP_LINE_ID_LEN) == 0\n",
		"",
		"a line counts as issued again only by its own id -- sec 1525",
	),
	(
		"conversation-view-pending-forgotten",
		"gui/conversation_view.cpp",
		"\t\tm_pending.append({ ref, where, QDateTime::currentSecsSinceEpoch() });\n",
		"",
		"a file asked for by opening it is kept to be saved when it lands -- sec 1526",
	),
	(
		"conversation-view-pending-saved-partial",
		"gui/conversation_view.cpp",
		"\t\tif (!st.known || !st.complete) {\n",
		"\t\tif (0) {\n",
		"a waiting file is written only once whole -- sec 1526",
	),
	(
		"conversation-view-sticker-not-reply",
		"gui/conversation_view.cpp",
		"\tif (!send_as_reply(ref.toUtf8()))\n",
		"\tif (!send_line(ref.toUtf8()))\n",
		"a sticker sent while replying goes as the reply -- sec 1527",
	),
	(
		"conversation-view-suggestion-not-reply",
		"gui/conversation_view.cpp",
		"\t/* A REFUSED SEND SAYS SO ITSELF, and the words stay. */\n\tif (!send_as_reply(QByteArray(ref, (int)ref_len)))\n",
		"\t/* A REFUSED SEND SAYS SO ITSELF, and the words stay. */\n\tif (!send_line(QByteArray(ref, (int)ref_len)))\n",
		"a suggestion sent while replying goes as the reply -- sec 1527",
	),
	(
		"conversation-view-reply-bar-hidden",
		"gui/conversation_view.cpp",
		"\t\tm_reply_row->setVisible(!m_reply_to.isEmpty());\n",
		"",
		"the reply under way is said, with a Cancel -- sec 1527",
	),
	(
		"conversation-view-show-line-blind",
		"gui/conversation_view.cpp",
		"\t\t\tif (m_lines->item(i)->data(ROLE_ID).toByteArray() == id) {\n",
		"\t\t\tif (0) {\n",
		"a search hit is shown and chosen by its id -- sec 1528",
	),
	(
		"conversation-view-send-to-open-only",
		"gui/conversation_view.cpp",
		"\tQByteArray who = conversation.toUtf8();\n",
		"\tQByteArray who = m_contact.toUtf8();\n",
		"a line a host sends to another conversation reaches that one -- sec 1529",
	),
	(
		"conversation-view-menu-no-reactions",
		"gui/conversation_view.cpp",
		"\t\tfor (const QString &r : reactions())\n\t\t\tout << react_words(r);\n",
		"",
		"a line's menu offers each reaction -- sec 1530",
	),
	(
		"conversation-view-menu-choice-dropped",
		"gui/conversation_view.cpp",
		"\t\t(void)line_act(row, chosen->data().toString());\n",
		"\t\t(void)row;\n",
		"a choice from a line's menu is done for the line under the press -- sec 1530",
	),
	(
		"sticker-picker-pick-unstaged",
		"gui/sticker_picker_view.cpp",
		"\t\tconst QByteArray at = fzn_stage_in(f, staged).toUtf8();\n",
		"\t\tconst QByteArray at = f.toUtf8();\n",
		"a picked content:// pack is staged for the node -- sec 1532",
	),
	(
		"notebook-attach-unstaged",
		"gui/notebook_view.cpp",
		"\t/* A PHONE'S PICKED FILE, staged for the node (sec 1532). */\n\tconst QString node_path = fzn_stage_in(path, staged);\n",
		"\t/* A PHONE'S PICKED FILE, staged for the node (sec 1532). */\n\tconst QString node_path = path;\n",
		"a picked content:// file is staged before it is attached -- sec 1532",
	),
	(
		"staged-file-passes-uri",
		"gui/staged_file.h",
		"\tif (!fzn_picked_uri(picked))\n\t\treturn picked;\n",
		"\tif (1)\n\t\treturn picked;\n",
		"a content:// path is copied for the node, not handed to it -- sec 1532",
	),
	(
		"notice-line-said-untold",
		"gui/notice_line.h",
		"\t\tif (m_said && !text.isEmpty() && !from_refresh)\n\t\t\tm_said(text);\n",
		"",
		"what an act came to is told the host's log -- sec 1533",
	),
	(
		"sticker-picker-add-own-dialog",
		"gui/sticker_picker_view.cpp",
		"\t\tif (m_add_packs)\n\t\t\tm_add_packs();\n\t\telse\n",
		"\t\tif (0)\n\t\t\tm_add_packs();\n\t\telse\n",
		"adding sticker packs is handed to a host that asks for it -- sec 1533",
	),
	(
		"conversation-view-keeps-kept-again",
		"gui/conversation_view.cpp",
		"\t\t\t\theld = root.size() == 32 && !memcmp(packs.entries[i].root, root.constData(), 32);\n",
		"\t\t\t\theld = false;\n",
		"a pack kept already is said so, not kept again -- sec 1534",
	),
	(
		"conversation-view-art-never-redrawn",
		"gui/conversation_view.cpp",
		"\tif (!waiting)\n\t\treturn 0;\n\tdraw_stickers();\n",
		"\tif (!waiting)\n\t\treturn 0;\n",
		"a sticker whose pack lands later is drawn then -- sec 1534",
	),
	(
		"conversation-view-touch-pin-ignored",
		"gui/conversation_view.cpp",
		"\tm_bubbles->narrow = m_touch_pin < 0 ? fzn_phone_layout(width()) : m_touch_pin == 1;\n",
		"\tm_bubbles->narrow = fzn_phone_layout(width());\n",
		"touch follows the host's word where it gives one -- sec 1535",
	),
	(
		"sticker-picker-words-not-handed",
		"gui/sticker_picker_view.cpp",
		"\tif (limit > 0 && m_pick_words) {\n",
		"\tif (0) {\n",
		"a sticker that takes words is handed to a host that asks -- sec 1536",
	),
	(
		"conversation-view-words-sent-as-line",
		"gui/conversation_view.cpp",
		"\tif (!m_words_pack.isEmpty()) {\n",
		"\tif (0) {\n",
		"a sticker's words written in the composer go with the sticker -- sec 1536",
	),
	(
		"staged-file-force-ignored",
		"gui/staged_file.h",
		"\treturn fzn_stage_forced() || path.startsWith(QLatin1String(\"content:\"));\n",
		"\treturn path.startsWith(QLatin1String(\"content:\"));\n",
		"a suite that forces staging walks the phone's path -- sec 1537",
	),
	(
		"conversation-view-waiting-packs-none",
		"gui/conversation_view.cpp",
		"\t\t\twaiting++;\n\t}\n\treturn waiting;\n",
		"\t\t\twaiting++;\n\t}\n\treturn 0;\n",
		"the stickers waiting for their pack are counted for a host's suite -- sec 1537",
	),
	(
		"contacts-view-card-address-unoffered",
		"gui/contacts_view.cpp",
		"\tm_address_row->show();\n\tsay(m_card_address->count()",
		"\tsay(m_card_address->count()",
		"a card refused for want of an address offers where peers see this host -- sec 1539",
	),
	(
		"group-view-earlier-unread-unsaid",
		"gui/group_view.cpp",
		"\tif (!unread.isEmpty())\n\t\tm_status->setText(unread);\n",
		"",
		"an unreadable earlier-lines setting is said, the roster shown -- sec 1540",
	),
	(
		"conversation-view-hold-never-starts",
		"gui/conversation_view.cpp",
		"\t\t\t\tm_hold->start();\n",
		"",
		"a press held on a line opens its menu -- sec 1541",
	),
	(
		"conversation-view-tap-opens-menu",
		"gui/conversation_view.cpp",
		"\t\t} else if (t == QEvent::MouseButtonRelease || t == QEvent::Leave) {\n",
		"\t\t} else if (t == QEvent::Leave) {\n",
		"a tap, released, opens no menu -- sec 1541",
	),
	(
		"conversation-view-list-own-room",
		"gui/conversation_view.cpp",
		"\tm_lines->setMinimumHeight(2 * m_lines->fontMetrics().height() + 2 * m_lines->frameWidth());\n",
		"",
		"the lines ask two lines' room, not a list's own -- sec 1541",
	),
	(
		"hosts-view-lapsed-as-current",
		"gui/hosts_view.cpp",
		"\t\t\t\t\tline += ((qint64)e->expires_at <= now ? tr(\", lapsed %1\") : tr(\", until %1\"))\n",
		"\t\t\t\t\tline += (tr(\", until %1\"))\n",
		"a grant that lapsed is said lapsed -- sec 1542",
	),
	(
		"hosts-view-grants-unread-as-none",
		"gui/hosts_view.cpp",
		"\t\t\tm_granted->setText(tr(\"What this host has granted could not be read: %1\").arg(failed_words(m_rpc)));\n",
		"",
		"a failed read of the grants is said, not shown as none -- sec 1542",
	),
	(
		"conversation-view-hold-by-point",
		"gui/conversation_view.cpp",
		"\t\t\t\t(void)open_line_menu(m_lines->visualItemRect(m_lines->item(i)).center());\n",
		"\t\t\t\t(void)open_line_menu(m_hold_at);\n",
		"a held press opens the menu of the line pressed, where it is now -- sec 1543",
	),
	(
		"sticker-picker-click-never-sends",
		"gui/sticker_picker_view.cpp",
		"\tif (m_click_sends)\n\t\t(void)pick_item(item);\n",
		"",
		"a click sends where the host asks for one click -- sec 1544",
	),
	(
		"group-view-left-untold",
		"gui/group_view.cpp",
		"\tif (m_left)\n\t\tm_left(m_group);\n",
		"",
		"the host is told a group was left -- sec 1545",
	),
	(
		"contacts-view-request-unexplained",
		"gui/contacts_view.cpp",
		"\t\t\tsay(request_detail(row));\n",
		"",
		"a request chosen says its age, address and whole key -- sec 1546",
	),
	(
		"sticker-picker-art-asked-again",
		"gui/sticker_picker_view.cpp",
		"\t\tif (pack.size() != 64 || item->data(ROLE_ART_TRIED).toBool() || !item->icon().isNull())\n",
		"\t\tif (pack.size() != 64)\n",
		"a sticker's art is asked once, not at every look -- sec 1547",
	),
	(
		"group-view-members-uncounted",
		"gui/group_view.cpp",
		"\tm_members->setAccessibleName(tr(\"Members (%1)\").arg(m_members->count()));\n",
		"",
		"the roster says how many members -- sec 1548",
	),
	(
		"sticker-picker-pick-untold",
		"gui/sticker_picker_view.cpp",
		"\tif (m_picked)\n\t\tm_picked();\n",
		"",
		"a host is told a sticker was picked -- sec 1548",
	),
	(
		"group-view-badge-unsaid",
		"gui/group_view.cpp",
		"\t\tif (!badge.isEmpty())\n\t\t\tsaid += QStringLiteral(\" -- \") + badge;\n",
		"",
		"a member's badge from the host is said on its row -- sec 1549",
	),
	(
		"contacts-view-veto-unasked",
		"gui/contacts_view.cpp",
		"\tconst QString why = m_veto ? m_veto(name) : QString();\n",
		"\tconst QString why;\n",
		"a host's rule for names is asked before a name is used -- sec 1550",
	),
	(
		"conversation-view-unknown-wait-dropped",
		"gui/conversation_view.cpp",
		"\t\tif (!st.known || !st.complete) {\n",
		"\t\tif (st.known && !st.complete) {\n",
		"a file not known yet keeps its wait -- sec 1551",
	),
	(
		"group-view-stale-roster",
		"gui/group_view.cpp",
		"\tif (name != m_group) {\n\t\tm_members->clear();\n",
		"\tif (0) {\n\t\tm_members->clear();\n",
		"another group chosen empties the roster at once -- sec 1552",
	),
	(
		"contacts-view-enter-ignored",
		"gui/contacts_view.cpp",
		"\t\t\t(void)approve();\n\t\telse if (m_contacts->currentRow() >= 0)\n",
		"\t\t\t;\n\t\telse if (m_contacts->currentRow() >= 0)\n",
		"Enter in the name approves the request chosen -- sec 1553",
	),
	(
		"contacts-view-log-untold",
		"gui/contacts_view.cpp",
		"\tif (m_log && !line.isEmpty())\n\t\tm_log(line);\n",
		"",
		"every act's outcome is told the host's log -- sec 1553",
	),
	(
		"hosts-view-capabilities-untold",
		"gui/hosts_view.cpp",
		"\tif (m_capabilities_changed)\n\t\tm_capabilities_changed();\n",
		"",
		"the host is told when a chain applied here -- sec 1553",
	),
	(
		"contacts-view-approve-ignores-typing",
		"gui/contacts_view.cpp",
		"\t\tm_approve->setEnabled(row >= 0 && row < m_keys->request.size() && !typed.trimmed().isEmpty());\n",
		"\t\t(void)typed;\n\t\t(void)row;\n",
		"Approve follows the name being typed -- sec 1553",
	),
	(
		"hosts-view-chain-undrawn",
		"gui/hosts_view.cpp",
		"\tm_chain_qr->show_text(m_given->text(), FZN_QR_LEVEL_M);\n",
		"",
		"the chain granted is drawn as a code to scan -- sec 1554",
	),
	(
		"contacts-view-card-undrawn",
		"gui/contacts_view.cpp",
		"\t\t\tm_card_qr->show_text(card, FZN_QR_LEVEL_M);\n",
		"",
		"my card is drawn as a code to scan -- sec 1555",
	),
	(
		"contacts-view-remove-undo-unsaid",
		"gui/contacts_view.cpp",
		"\"back from this list.\")",
		"\"\")",
		"removing a contact says how to undo it -- sec 1555",
	),
	(
		"contacts-view-shares-unread",
		"gui/contacts_view.cpp",
		"\tfzn_rpc_peer_shares(&m_rpc->c, &list);\n",
		"",
		"who sees this user's location is read back with the contacts -- sec 1556",
	),
	(
		"contacts-view-share-level-dropped",
		"gui/contacts_view.cpp",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, (uint8_t)precision,\n",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0, (uint8_t)0,\n",
		"a share from the contacts page is asked at the level chosen -- sec 1557",
	),
	(
		"contacts-view-key-column-kept-narrow",
		"gui/contacts_view.cpp",
		"\tconst bool narrow = fzn_phone_layout(event->size().width());\n",
		"\tconst bool narrow = false;\n",
		"a phone's width folds the key column away -- sec 1558",
	),
	(
		"hosts-view-key-column-kept-narrow",
		"gui/hosts_view.cpp",
		"\tconst bool narrow = fzn_phone_layout(event->size().width());\n",
		"\tconst bool narrow = false;\n",
		"a phone's width folds the key column away -- sec 1558",
	),
	(
		"contacts-view-cards-taken-whole",
		"gui/contacts_view.cpp",
		"\tif (cards.size() <= 1)\n",
		"\tif (true)\n",
		"several cards pasted together are each asked -- sec 1559",
	),
	(
		"contacts-view-scan-asks-again",
		"gui/contacts_view.cpp",
		"\tif (text.isEmpty() || text == m_scanned)\n",
		"\tif (text.isEmpty())\n",
		"a card the camera keeps seeing is asked once -- sec 1559",
	),
	(
		"contacts-view-scan-any-code",
		"gui/contacts_view.cpp",
		"\tif (!text.startsWith(\"FZC1:\")) {\n",
		"\tif (false) {\n",
		"a scanned code that is not a card is refused as one -- sec 1559",
	),
	(
		"leg-view-phone-at-400",
		"gui/leg_view.cpp",
		"\tnarrow(fzn_phone_layout(event->size().width()));\n",
		"\tnarrow(event->size().width() < 400);\n",
		"a Pixel's 411 dp is laid out for a phone -- secs 1271, 1560",
	),
	(
		"reach-view-phone-at-400",
		"gui/reach_view.cpp",
		"\tnarrow(fzn_phone_layout(event->size().width()));\n",
		"\tnarrow(event->size().width() < 400);\n",
		"a Pixel's 411 dp is laid out for a phone -- secs 1271, 1560",
	),
	(
		"contacts-view-card-own-interfaces-unoffered",
		"gui/contacts_view.cpp",
		"\t\tif (fzn_rpc_status(&m_rpc->c, &self) == FZN_RPC_OK && self.peer_port) {\n",
		"\t\tif (false) {\n",
		"a fresh host's card offers its own interfaces on the peer port -- sec 1561",
	),
	(
		"contacts-view-typed-port-unchecked",
		"gui/contacts_view.cpp",
		"\tif (colon <= 0 || !port_ok || port == 0u || port > 65535u) {\n",
		"\tif (colon <= 0) {\n",
		"an address typed without a usable port is refused -- sec 1561",
	),
	(
		"contacts-view-badge-unsaid",
		"gui/contacts_view.cpp",
		"\t\t\t\tsaid += (said.isEmpty() ? QString() : QStringLiteral(\" -- \")) + badge;\n",
		"\t\t\t\t;\n",
		"the host's badge is said on a contact's row -- sec 1561",
	),
	(
		"contacts-view-badge-never-dim",
		"gui/contacts_view.cpp",
		"\t\t\t\tcell->setForeground(palette().brush(QPalette::Disabled, QPalette::Text));\n",
		"",
		"a stale badge is dimmed -- sec 1561",
	),
	(
		"sticker-picker-save-unwritten",
		"gui/sticker_picker_view.cpp",
		"\tif (fzn_rpc_sticker_file_write(&m_rpc->c, root, at.constData(), (size_t)at.size(), nullptr) != FZN_RPC_OK) {\n",
		"\tif (false) {\n",
		"a pack saved to a file is written by the node -- sec 1562",
	),
	(
		"sticker-picker-show-pack-ignored",
		"gui/sticker_picker_view.cpp",
		"\t\t\tm_tabs->setCurrentIndex(t);\n\t\t\treturn true;\n",
		"\t\t\treturn true;\n",
		"a pack named by its root is brought forward -- sec 1562",
	),
	(
		"conversation-view-art-wait-by-looks",
		"gui/conversation_view.cpp",
		"\t\t\telse if (now - since.value() >= m_art_wait_ms)\n",
		"\t\t\telse\n",
		"many looks are not a minute: a sticker's art waits by time -- sec 1563",
	),
	(
		"conversation-view-art-wait-never-starts",
		"gui/conversation_view.cpp",
		"\t\t\t\tm_art_since.insert(key, now);\n",
		"\t\t\t\t;\n",
		"a sticker's art is left as its words once its wait is spent -- sec 1563",
	),
	(
		"traffic-view-never-narrow",
		"gui/traffic_view.cpp",
		"\tconst bool narrow = fzn_phone_layout(event->size().width());\n",
		"\tconst bool narrow = false;\n",
		"a phone's width folds the traffic trees to name and rate -- sec 1564",
	),
	(
		"settings-view-held-not-reread",
		"gui/settings_view.cpp",
		"\t\t\tif (current_row() == row)\n\t\t\t\t(void)select(row);\n",
		"\t\t\tif (current_row() == row)\n\t\t\t\t;\n",
		"a held write is read again once it lands -- sec 1565",
	),
	(
		"settings-view-restart-unsaid",
		"gui/settings_view.cpp",
		"\tconst bool waits = restart || (e->flags & FZN_SCHEMA_RESTART);\n",
		"\tconst bool waits = restart;\n",
		"a value that waits for a restart says so -- sec 1565",
	),
	(
		"settings-view-log-untold",
		"gui/settings_view.cpp",
		"\t\tm_log(words);\n",
		"\t\t;\n",
		"each act's outcome is told to the host's log -- sec 1565",
	),
	(
		"share-view-picked-unstaged",
		"gui/share_view.cpp",
		"fzn_stage_in(file, staged).toUtf8()",
		"file.toUtf8()",
		"a phone's picked file goes to the node through a staged copy -- sec 1566",
	),
	(
		"share-view-offers-retired",
		"gui/share_view.cpp",
		"\t\t\tif (peers->entries[i].state == FZN_RPC_CONTACT_ACTIVE)\n",
		"\t\t\tif (true)\n",
		"only active contacts are offered to share with -- sec 1566",
	),
	(
		"sticker-picker-log-untold",
		"gui/sticker_picker_view.cpp",
		"\t\tm_log(words);\n",
		"\t\t;\n",
		"each act's outcome is told to the host's log -- sec 1567",
	),
	(
		"sticker-picker-refusals-unlogged",
		"gui/sticker_picker_view.cpp",
		"\t\t\tm_log(w);\n",
		"\t\t\t;\n",
		"each file a batch refused is a line to the host's log -- sec 1567",
	),
	(
		"sticker-picker-pack-lost-on-refresh",
		"gui/sticker_picker_view.cpp",
		"\t\t(void)show_pack(QString::fromLatin1(was));\n",
		"\t\t;\n",
		"the pack chosen is kept across a refresh -- sec 1567",
	),
	(
		"sticker-editor-same-art-unnamed",
		"gui/sticker_editor_view.cpp",
		"art_of(m.entries[i]) == art_of(m.entries[j])",
		"false",
		"two stickers of the same art are named by their places -- sec 1568",
	),
	(
		"sticker-inspect-by-extension",
		"gui/sticker_render.cpp",
		"\tif (head.startsWith(QByteArray(png_magic, 8))) {\n",
		"\tif (path.endsWith(QStringLiteral(\".png\"))) {\n",
		"a rendition's format is read from its bytes, not its name -- sec 1568",
	),
	(
		"sticker-editor-outside-folder-taken",
		"gui/sticker_editor_view.cpp",
		"\tif (relative.startsWith(QStringLiteral(\"../\")) || relative == QStringLiteral(\"..\")\n",
		"\tif (false\n",
		"art from outside the pack folder is refused -- sec 1568",
	),
	(
		"text-box-canvas-widget-pixels",
		"gui/text_box_canvas.cpp",
		"\tconst qreal x = (p.x() - r.left()) * m_art.width() / r.width();\n",
		"\tconst qreal x = p.x();\n",
		"a box dragged is in the art's pixels, whatever its shown size -- sec 1568",
	),
	(
		"sticker-editor-ink-into-fill",
		"gui/sticker_editor_view.cpp",
		"\tQLineEdit *into = m_text_pick_ink->isChecked() ? m_text_ink : m_text_fill;\n",
		"\tQLineEdit *into = m_text_fill;\n",
		"an ink picked goes to the ink, not the fill -- sec 1568",
	),
	(
		"sticker-editor-big-on-emoji",
		"gui/sticker_editor_view.cpp",
		"\tm_flag_big->setEnabled(have && fzn_sticker_field_applies(type, flags, FZN_STICKER_FIELD_FLAG_BIG));\n",
		"\tm_flag_big->setEnabled(have);\n",
		"a kind's fields are greyed where the format says it lacks them -- sec 1568",
	),
	(
		"sticker-editor-kept-untold",
		"gui/sticker_editor_view.cpp",
		"\tif (m_kept)\n\t\tm_kept(root_hex);\n",
		"",
		"the host is told the root of a pack the node kept -- sec 1568",
	),
	(
		"sticker-editor-never-phone",
		"gui/sticker_editor_view.cpp",
		"\tset_layout_mode(fzn_phone_layout(event->size().width()) ? layout_mode::mobile : layout_mode::desktop);\n",
		"\tset_layout_mode(layout_mode::desktop);\n",
		"a phone's width arranges the editor for a phone -- sec 1568",
	),
	(
		"stage-out-name-held",
		"gui/staged_file.h",
		"\tQFile::remove(staged.fileName());\n",
		"",
		"a staged save hands the node a fresh name, not a file it refuses to write over -- sec 1569",
	),
	(
		"stage-out-existing-unstaged",
		"gui/staged_file.h",
		"\tif (!fzn_picked_uri(where) && !QFileInfo::exists(where))\n",
		"\tif (!fzn_picked_uri(where))\n",
		"a save over a file that exists is staged and copied out -- sec 1569",
	),
	(
		"settings-view-typed-lost",
		"gui/settings_view.cpp",
		"\t\t\tchoose(typed);\n",
		"\t\t\t;\n",
		"a value typed and not applied is kept across a refresh -- sec 1570",
	),
	(
		"settings-view-choice-lost",
		"gui/settings_view.cpp",
		"\t\tif (!select(row))\n\t\t\tbreak;\n",
		"\t\tbreak;\n",
		"the setting chosen is chosen again after a refresh -- sec 1570",
	),
	(
		"settings-view-withheld-flag-guessed",
		"gui/settings_view.cpp",
		"\t\tm_value->setCurrentIndex(m_value->findText(QString::fromUtf8(got.value)));\n",
		"\t\tm_value->setCurrentIndex(2);\n",
		"a withheld flag that is set opens with nothing chosen, and Apply writes nothing -- sec 1572",
	),
	(
		"share-view-sends-twice",
		"gui/share_view.cpp",
		"\tlet_go();\n\tm_notice->say(went.isEmpty()",
		"\tm_notice->say(went.isEmpty()",
		"nothing is held after a send that went, so it is not sent again -- sec 1573",
	),
	(
		"share-view-first-file-only",
		"gui/share_view.cpp",
		"\t\twent << QString::fromUtf8(base);\n\t}\n",
		"\t\twent << QString::fromUtf8(base);\n\t\tbreak;\n\t}\n",
		"several files shared are each sent -- sec 1573",
	),
	(
		"share-view-words-dropped-with-files",
		"gui/share_view.cpp",
		"\tif (!text.isEmpty()\n",
		"\tif (false\n",
		"words shared with files are sent after them -- sec 1573",
	),
	(
		"share-view-decline-untold",
		"gui/share_view.cpp",
		"\tif (m_declined)\n\t\tm_declined();\n",
		"",
		"a share declined tells the host, to drop its copies -- sec 1573",
	),
	(
		"clock-words-no-hours",
		"gui/clock_words.h",
		"return s >= 3600u ?",
		"return s >= 3600000000u ?",
		"an hour and a half is 1:27:03, not 87:03 -- sec 1490",
	),
	(
		"music-view-empty-album-shown",
		"gui/music_view.cpp",
		"\t\talbum->setHidden(!left);\n",
		"\t\talbum->setHidden(false);\n",
		"an album with no track found is not shown -- sec 1449",
	),
	(
		"library-binary-music-total-lost",
		"node/library_binary.c",
		"(uint16_t)leading(v[13], l[13], 0xffffu), (uint16_t)total_of(v[13], l[13], 0xffffu),",
		"(uint16_t)leading(v[13], l[13], 0xffffu), (uint16_t)0u,",
		"a track's \"3/12\" is 3 of 12 -- sec 1449",
	),
	(
		"library-binary-pole-is-a-place",
		"node/library_binary.c",
		"|| !(a >= -90.0 && a <= 90.0) ||",
		"|| !(a >= -900.0 && a <= 900.0) ||",
		"a latitude past the pole is no place -- sec 1449",
	),
	(
		"photo-view-orientation-ignored",
		"gui/photo_view.cpp",
		"\tQImageReader reader(&buf);\n\treader.setAutoTransform(true);\n",
		"\tQImageReader reader(&buf);\n\treader.setAutoTransform(false);\n",
		"a photograph shown as its camera turned it -- sec 1450",
	),
	(
		"photo-view-oldest-first",
		"gui/photo_view.cpp",
		"\t\treturn c ? c > 0 : memcmp(a->root, b->root, 32) < 0;\n",
		"\t\treturn c ? c < 0 : memcmp(a->root, b->root, 32) < 0;\n",
		"the newest month first -- sec 1450",
	),
	(
		"media-tags-ogg-first-packet",
		"media/tags.c",
		"\t\t\tif (packets == 1u) {\n",
		"\t\t\tif (packets == 0u) {\n",
		"an Ogg stream's comments are its second packet, after the identification header -- sec 1451",
	),
	(
		"media-tags-mp4-moov-in-the-head",
		"media/tags.c",
		"\tif (!mp4_find(m, 0, m->file_len, \"moov\", &moov, &moov_size, &head))\n",
		"\tif (!mp4_find(m, 0, m->file_len < FZN_MEDIA_TAGS_HEAD ? m->file_len : FZN_MEDIA_TAGS_HEAD, \"moov\", &moov, &moov_size, &head))\n",
		"a phone's MP4 keeps its movie box after the media; it is found by the sizes -- sec 1452",
	),
	(
		"media-tags-mp4-meta-full-box",
		"media/tags.c",
		"\t\tat += 4u;\n\tif (!mp4_find(m, at, meta + meta_size, \"ilst\", &ilst, &ilst_size, &h4)",
		"\t\tat += 0u;\n\tif (!mp4_find(m, at, meta + meta_size, \"ilst\", &ilst, &ilst_size, &h4)",
		"meta is a full box: its version and flags stand before its children -- sec 1452",
	),
	(
		"catalog-search-artist-unread",
		"node/catalog_search.c",
		"\"name\", \"kind\", \"title\", \"artist\", \"album\",",
		"\"name\", \"kind\", \"title\", \"album\",",
		"music is found by its artist -- sec 1454",
	),
	(
		"media-tags-thumbnail-offset-for-length",
		"media/tags.c",
		"\t\tif (fzn_exif_ifd_entry_tag_get(e, t.order) == 0x0201u)\n",
		"\t\tif (fzn_exif_ifd_entry_tag_get(e, t.order) == 0x0202u)\n",
		"IFD1's 0x0201 is the thumbnail's offset, 0x0202 its length -- sec 1455",
	),
	(
		"photo-view-no-thumbnails-wanted",
		"gui/photo_view.cpp",
		"\t\tif (e->held_here && !e->video)\n\t\t\tm_thumbs_wanted",
		"\t\tif (0)\n\t\t\tm_thumbs_wanted",
		"a photograph held here shows the camera's own thumbnail -- sec 1455",
	),
	(
		"media-tags-opus-pre-skip-counted",
		"media/tags.c",
		"(unsigned long long)((granule - info->pre_skip) * 1000u / info->rate)",
		"(unsigned long long)(granule * 1000u / info->rate)",
		"an Opus stream's length is its last granule less the pre-skip -- sec 1456",
	),
	(
		"media-tags-mp3-frame-samples",
		"media/tags.c",
		"\t\tspf = layer == 3u ? 384u : layer == 2u || version == 3u ? 1152u : 576u;\n",
		"\t\tspf = layer == 3u ? 384u : 1152u;\n",
		"an MPEG-2 or 2.5 layer III frame is 576 samples, not 1152 -- sec 1456",
	),
	(
		"media-tags-mp3-side-info",
		"media/tags.c",
		"\t\tside = version == 3u ? (mono ? 17u : 32u) : (mono ? 9u : 17u);\n",
		"\t\tside = version == 3u ? (mono ? 17u : 32u) : (mono ? 17u : 17u);\n",
		"the Xing header stands after the side information, 9 bytes for MPEG-2 mono -- sec 1456",
	),
	(
		"sticker-raster-any-canvas",
		"gui/sticker_render.cpp",
		"\treturn !s.isValid() || ((unsigned)s.width() <= APNG_SIDE_MAX && (unsigned)s.height() <= APNG_SIDE_MAX);\n",
		"\treturn true;\n",
		"a contact's 256 KiB PNG of an 8000-pixel canvas decoded to half a gigabyte "
		"in 540 ms -- sec 1446",
	),
	(
		"sticker-apng-composed-from-the-first-frame-each-tick",
		"gui/sticker_render.cpp",
		"\tif (p.shown < 0 || (size_t)p.shown > index) {\n",
		"\tif (1) {\n",
		"each tick composed frames 0..N again: a 44-frame 1024-pixel APNG took a "
		"quarter second a tick on the GUI thread -- sec 1445",
	),
	(
		"client-face-copy-through-a-link",
		"local/client.c",
		"\tfd = open(at, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);\n\tif (fd < 0)\n\t\treturn 0;\n\tif (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != sock_st.st_uid\n",
		"\tfd = open(at, O_RDONLY | O_CLOEXEC);\n\tif (fd < 0)\n\t\treturn 0;\n\tif (fstat(fd, &st) != 0 || st.st_uid != sock_st.st_uid\n",
		"a link is followed to whatever it names, so the owner judged is the target's -- sec 1434",
	),
	(
		"client-face-copy-others-may-write",
		"local/client.c",
		"\t    || (st.st_mode & (S_IWGRP | S_IWOTH)) || !(f = fdopen(fd, \"r\"))) {\n",
		"\t    || !(f = fdopen(fd, \"r\"))) {\n",
		"a copy others may write is one they may point at their own socket -- sec 1434",
	),
	(
		"client-asks-for-the-request-bound",
		"local/client.c",
		"\tswitch (fzn_vocabulary_compose(out, cap, FZN_REQUEST_MAX, out_len, verb,",
		"\tswitch (fzn_vocabulary_compose(out, cap, FZN_REPLY_MAX, out_len, verb,",
		"a line past FZN_REQUEST_MAX is refused here rather than sent. The "
		"server answered an overlong line with a DENIAL until sec 772, so a "
		"client that let it go turned its own framing mistake into what read "
		"like an access decision; it says malformed now, after a round trip. "
		"sec 364",
	),
	(
		"client-refuses-an-overlong-reply",
		"local/client.c",
		"\t\t\treturn FZN_CLIENT_ERR_REPLY_TOO_LONG;",
		"\t\t\treturn FZN_CLIENT_OK;",
		"a reply longer than the caller's buffer is refused whole. A "
		"prefix of a reply is a different reply, which is the refusal "
		"fzn_node_status_line makes by returning 0 and local/vocabulary.h "
		"makes by rejecting an overlong verb rather than cutting it to one "
		"a rule names. sec 364",
	),
	(
		"client-times-out-a-silent-daemon",
		"local/client.c",
		"\t\t\tif (errno == EAGAIN || errno == EWOULDBLOCK)\n"
		"\t\t\t\treturn FZN_CLIENT_ERR_TIMEOUT;",
		"\t\t\tif (0)\n\t\t\t\treturn FZN_CLIENT_ERR_TIMEOUT;",
		"a daemon that accepts and says nothing is reported as a timeout "
		"rather than as IO. The two want different responses -- a timeout "
		"says the daemon is there and wedged, IO says the socket broke -- "
		"and collapsing them sends an operator to the wrong half. The "
		"server sets the same receive timeout on its own side for the "
		"mirror-image reason. sec 364",
	),
	(
		"reply-ok-is-only-ok",
		"local/vocabulary.c",
		"\treturn reply == FZN_REPLY_OK;",
		"\treturn reply != FZN_REPLY_DENIED;",
		"only FZN_REPLY_OK reads as success, and FZN_REPLY_NONE -- a reply "
		"this library does not offer -- must not. The direction matters: "
		"the failure is a caller carrying on after something did not "
		"happen, so an unrecognised token answering 1 is the expensive way "
		"to be wrong. sec 365",
	),
	(
		"reply-parses-on-its-whole-length",
		"local/vocabulary.c",
		"\t\tif (REPLIES[i].name == NULL || REPLIES[i].len != token_len)",
		"\t\tif (REPLIES[i].name == NULL)",
		"a reply token parses only on its whole length. No reply token is a "
		"prefix of another, so unlike the verb set this has no natural "
		"collision and the test must CONSTRUCT one -- `o` against `ok`. "
		"The first version of the case did not, and this mutation went "
		"undetected until the sabotage run said so. sec 365",
	),
	(
		"compose-reads-the-wire-limit",
		"local/vocabulary.c",
		"\tif (need > limit)",
		"\tif (0)",
		"a line past the protocol's bound is refused as TOO_LONG. Distinct "
		"from the buffer bound below because they are different findings -- "
		"ask for less, against give me a bigger buffer -- and a caller told "
		"the wrong one looks in the wrong place. sec 365",
	),
	(
		"compose-reads-the-buffer-bound",
		"local/vocabulary.c",
		"\tif (need > cap)",
		"\tif (0)",
		"the other half of the same pair, and the one that writes out of "
		"bounds if it goes: `cap` is the caller's buffer, and a line longer "
		"than it is memcpy'd past the end. sec 365",
	),
	(
		"node-status-line-leads-with-a-reply-token",
		"node/local.c",
		"\t\tif (fzn_reply_compose((uint8_t *)out, cap - 1u, &len,\n"
		"\t\t                      FZN_REPLY_DENIED, NULL, 0u) != FZN_COMPOSE_OK)",
		"\t\tif (fzn_reply_compose((uint8_t *)out, cap - 1u, &len,\n"
		"\t\t                      FZN_REPLY_ERROR, NULL, 0u) != FZN_COMPOSE_OK)",
		"a refused caller is told `denied` and not `error`. They are "
		"different answers: one is an access decision about this caller and "
		"the other says the daemon tried and failed, and local_test reads "
		"the node's own line back with fzn_reply_of rather than matching a "
		"substring. sec 365",
	),
	(
		"node-peers-load-checks-the-filing",
		"node/peer_persist.c",
		"\tif (memcmp(into->sender, subject, FZN_PUBKEY_LEN) != 0) {\n",
		"\tif (0) {\n",
		"a record filed under one identity and carrying another is refused. "
		"Serving it means the node answers to a key its own store does not "
		"index -- findable by nothing and removable by nothing -- and the "
		"file is either a corrupted store or one somebody placed. sec 367",
	),
	(
		"persist-file-list-refuses-truncation",
		"persist/persist_file.c",
		"\t\tif (found >= max) {\n\t\t\t(void)closedir(d);\n\t\t\treturn 0;\n\t\t}",
		"\t\tif (found >= max) {\n\t\t\tbreak;\n\t\t}",
		"a store holding more than the caller's array fails rather than "
		"returning the first few. A node serving SOME of its peers with "
		"nothing saying which are missing is worse than one serving none, "
		"because the second shows and the first does not. sec 367",
	),
	(
		"persist-file-list-skips-a-half-written-save",
		"persist/persist_file.c",
		"\t\tif (strlen(n) != prefix_len + 64u)\n\t\t\tcontinue;",
		"\t\tif (0)\n\t\t\tcontinue;",
		"`file_save` writes `<name>.tmp` and renames, so an interrupted "
		"save leaves `<slot>-<64 hex>.tmp` -- the right prefix and a valid "
		"subject with four bytes glued on. Without the length check it "
		"lists as a peer, duplicating one already there. An UNRELATED file "
		"cannot drive this: it fails on the prefix first, which is why the "
		"first fixture reported MISSED. sec 367",
	),
	(
		"node-drops-a-fragment-without-a-table",
		"node/serve.c",
		"\t\tif (!state->reassembly)\n\t\t\treturn;",
		"\t\tif (0)\n\t\t\treturn;",
		"a node with no reassembly table drops a chunked request whole "
		"rather than handing a fragment up: a fragment is not the request "
		"anybody sent, and a handler that cannot tell one from a whole "
		"message is how a partial command gets executed. Observable only "
		"on the DENIED path -- `fzn_reasm_accept` refuses a NULL table "
		"itself, so the granted path returns either way, which is why the "
		"fixture is a denied chunked request. sec 370",
	),
	(
		"node-waits-for-the-whole-message",
		"node/serve.c",
		"\t\t\tif (!done)\n\t\t\t\treturn;\t/* accepted, not yet whole */",
		"\t\t\tif (0)\n\t\t\t\treturn;\t/* accepted, not yet whole */",
		"the handler is called once, when the message completes -- not "
		"per piece, and not with a slot that is not finished. sec 370",
	),
	(
		"node-hands-no-dropped-frame-up",
		"node/serve.c",
		"\tif (result != FZN_NODE_REMOTE_DROPPED)\n"
		"\t\tserve_reply(state, peer, &from, result, &opened, now);",
		"\tserve_reply(state, peer, &from, result, &opened, now);",
		"a frame that never authenticated reaches no handler. This guard "
		"was LOST for one build while `serve_reply` was being extracted: "
		"the call replaced an `if (result != DROPPED && state->on_remote)` "
		"and kept only the second half. The replay case caught it, which "
		"is what a test asserting a handler did NOT run is for. sec 370",
	),
	(
		"node-does-not-reassemble-denied-chunks",
		"node/serve.c",
		"\t\tif (result == FZN_NODE_REMOTE_DENIED) {\n"
		"\t\t\tif (opened.index != 0u)\n\t\t\t\treturn;",
		"\t\tif (0) {\n\t\t\t\tif (opened.index != 0u)\n\t\t\t\t\treturn;",
		"a caller the node has refused must not occupy reassembly slots by "
		"sending pieces, and is told once on the first piece rather than "
		"per chunk. THE HANDLER COUNT DOES NOT DISCRIMINATE: reassembled "
		"denied chunks still call it exactly once, on the last piece. What "
		"separates them is what it was handed -- the first piece alone, or "
		"the whole request a refused caller was allowed to build. sec 370",
	),
	(
		"caller-request-piece-carries-its-index",
		"node/caller.c",
		"\t\twhat.index = i;",
		"\t\twhat.index = 0u;",
		"every piece of a chunked request carries its own index. All-zero "
		"indices make the node's reassembly read the pieces as duplicates "
		"of the first, so the message never completes and the handler is "
		"never called -- a request that silently vanishes rather than one "
		"that arrives wrong. sec 370",
	),
	(
		"siblings-list-passes-over-unlinked",
		"node/siblings.c",
		"\t                    : in->store && fzn_node_siblings_unlinked(in->store, host, NULL))\n\t\treturn 1;",
		"\t                    : 0)\n\t\treturn 1;",
		"the siblings' listing passes over a host unlinked here: every way "
		"a host reaches its siblings -- the round, the pairing pass, settling, "
		"sealing, the devices offered to contacts -- reads it, so a host "
		"listed after an unlink is sent everything as before. sec 1595",
	),
	(
		"search-typed-name-either-case",
		"search/filter.c",
		"|| (w[i] >= 'A' && w[i] <= 'Z') || w[i] == '_'))",
		"|| w[i] == '_'))",
		"a typed filter's name is read in either case: a phone capitalises a "
		"field's first letter, and `Kind:text/plain` was searched as words. "
		"sec 1596",
	),
	(
		"search-typed-name-lowered",
		"search/filter.c",
		"\t\t\t\t\t\tterm[c] = (char)(term[c] - 'A' + 'a');",
		"\t\t\t\t\t\tterm[c] = term[c];",
		"a capitalised filter name is written lowered, so `Kind:` asks for the "
		"facet `kind` and not one that never exists. sec 1596",
	),
	(
		"conversation-picker-gets-the-sound",
		"gui/conversation_view.cpp",
		"\tm_picker->on_sound(play);\n",
		"",
		"the composer's sticker picker plays with the player the host gives "
		"the conversation view: a host can reach no picker inside it, and a "
		"sticker touched there played its picture and not its sound "
		"(fuzzypickles, inbox 20261201T1636Z). sec 1597",
	),
	(
		"conversation-picker-gets-the-log",
		"gui/conversation_view.cpp",
		"\tm_picker->on_log(log);\n",
		"",
		"the composer's sticker picker tells the host's log what it did -- a "
		"pack kept, a file refused and why -- as the view's own acts are. "
		"sec 1597",
	),
	(
		"files-read-as-it-lands",
		"node/files.c",
		"\tf->files->receiving = &f->h.spool;",
		"\t(void)0;",
		"a leaf a fetch has placed is read and said held at once, not when "
		"its turn's bitmap is checkpointed: at 20 per cent loss a turn of "
		"4096 leaves took 37 s, and a player waited all of it for its "
		"playhead's 64 KiB. sec 1601",
	),
	(
		"serve-drains-a-burst-in-one-pass",
		"node/serve.c",
		"\t} while (++n < most && more.fd >= 0",
		"\t} while (++n < 1u && more.fd >= 0",
		"a pass reads what waits on the serving socket, not one datagram: "
		"a reply's 67 pieces relayed back through it overflowed its buffer "
		"while the daemon's loop went round, and a file's fetch took 83 s "
		"for 4 MB (fuzzypickles' inbox 20261201T1121Z). sec 1594",
	),
	(
		"caller-branch-numbers-apart",
		"node/caller.c",
		"\tto->next_msg = 0;\n\tstart_numbering(to);\n\tif (",
		"\tif (0 && ",
		"a caller branched onto a socket of its own numbers apart from the "
		"one it was copied from. Numbered on from it, a fetch leg and the "
		"round asking the same host sent one number twice on one session, "
		"and the answer routed back by it went to the other's socket "
		"(fuzzypickles' inbox 20261201T1121Z). sec 1593",
	),
	(
		"caller-skips-another-msgs-reply",
		"node/caller.c",
		"\t\tif (!any && opened.msg != *msg) {\n\t\t\tcaller->elsewhere++;\n\t\t\tcontinue;",
		"\t\tif (0) {\n\t\t\tcaller->elsewhere++;\n\t\t\tcontinue;",
		"a reply carrying another `msg` is skipped, not returned as the "
		"answer to this question. The socket can hold a late reply to an "
		"earlier ask. The fixture has to LEAVE one there -- the first "
		"version asked for an unsent msg with nothing queued and timed "
		"out whether or not the check existed. sec 369",
	),
	(
		"caller-refuses-past-the-reassembly-ceiling",
		"node/caller.c",
		"\tif (fzn_split_plan(payload_len ? payload_len : 1u,\n"
		"\t                   (size_t)FZN_SPLIT_MAX_PAYLOAD, &plan) != FZN_SPLIT_OK)\n"
		"\t\treturn FZN_CALLER_ERR_REQUEST_TOO_LONG;",
		"\tif (fzn_split_plan(payload_len ? payload_len : 1u,\n"
		"\t                   (size_t)FZN_SPLIT_MAX_PAYLOAD, &plan) == FZN_SPLIT_ERR_MALFORMED)\n"
		"\t\treturn FZN_CALLER_ERR_REQUEST_TOO_LONG;",
		"a request past what a RECEIVER will reassemble is refused rather "
		"than planned. sec 369 refused anything past ONE FRAME, because "
		"the node reassembled nothing; sec 370 gave the node step 8, so "
		"the ceiling moved to FZN_REASM_MAX_CHUNKS pieces and the entry "
		"moved with it -- a plan that plans is a request that can arrive. "
		"sec 370",
	),
	(
		"caller-refuses-a-reply-past-the-buffer",
		"node/caller.c",
		"\t\tif (whole_len > reply_cap) {",
		"\t\tif (0) {",
		"a reply larger than the caller's buffer is refused whole rather "
		"than copied as far as it fits. A prefix of a reply is a different "
		"reply, which is the refusal fzn_node_status_line and the verb "
		"bound both already make. sec 369",
	),
	(
		"caller-releases-a-refused-reply",
		"node/caller.c",
		"\t\t\tfzn_reasm_release(done);\n\t\t\treturn FZN_CALLER_ERR_REPLY_TOO_LONG;",
		"\t\t\treturn FZN_CALLER_ERR_REPLY_TOO_LONG;",
		"a refused reply gives its reassembly slot back, or it holds one "
		"until the table expires it and the next ask finds the table full. "
		"The fixture uses a ONE-slot table: with two, a held slot still "
		"leaves one free and the leak cannot be seen. sec 369",
	),
	(
		"caller-begins-its-numbers-at-0",
		"node/caller.c",
		"\tif (caller->next_msg != 0u || !caller->rng || !caller->rng->fill\n",
		"\tif (1 || caller->next_msg != 0u || !caller->rng || !caller->rng->fill\n",
		"a caller begins its numbers somewhere of its own. From 0, a host "
		"started again is its last run by sender, number and bytes, and its "
		"first request, repeated from a new port, is dropped as a stranger's "
		"copy of the old one: 3 s and no answer. sec 910",
	),
	(
		"caller-reports-the-msg-it-sent",
		"node/caller.c",
		"\t*msg = caller->next_msg++;\n\treturn send_as(",
		"\t*msg = caller->next_msg++ + 1u;\n\treturn send_as(",
		"the msg handed back is the one that went out on the wire. It is "
		"the caller's only handle on its own answer, so a value that is "
		"off by anything means recv skips the reply it is waiting for and "
		"reports a timeout against a node that answered. sec 369",
	),
	(
		"node-peer-pack-bounds-the-hop-count",
		"node/peer_persist.c",
		"\tif (peer->hop_count > (size_t)FZN_CHAIN_MAX_HOPS)\n"
		"\t\treturn FZN_PERSIST_ERR_MALFORMED;",
		"\tif (0)\n\t\treturn FZN_PERSIST_ERR_MALFORMED;",
		"a peer with more hops than fzn_chain_verify accepts is not "
		"written down: the pack would read peer->hop_bytes one past an "
		"array of exactly FZN_CHAIN_MAX_HOPS. The first fixture could not "
		"see this -- a buffer of exactly FZN_NODE_PEER_BLOB_MAX makes the "
		"head writer refuse the over-large body on CAPACITY first, so the "
		"case is driven with an oversized buffer that lets the pack reach "
		"the guard. sec 366",
	),
	(
		"node-peer-open-bounds-the-hop-count",
		"node/peer_persist.c",
		"\t    || fzn_persist_wire_fzn_persist_node_peer_body_validate(b) != SITU_OK)\n"
		"\t\treturn FZN_PERSIST_ERR_SHAPE;\n"
		"\thop_count = fzn_persist_wire_fzn_persist_node_peer_body_hop_count_get(b);\n"
		"\tif (hop_count > (size_t)FZN_CHAIN_MAX_HOPS\n",
		")\n"
		"\t\treturn FZN_PERSIST_ERR_SHAPE;\n"
		"\thop_count = fzn_persist_wire_fzn_persist_node_peer_body_hop_count_get(b);\n"
		"\tif (0\n",
		"the same bound where the count arrives from a FILE rather than "
		"from a caller, which is the case that matters. The forged blob "
		"has to be SELF-CONSISTENT -- a declared count of nine with a "
		"length that agrees with nine -- or the exactness check refuses it "
		"first and the bound is never reached. Without it out->hop_bytes "
		"is written one past its end from a crafted file. sec 366",
	),
	(
		"vocabulary-split-refuses-a-leading-space",
		"local/vocabulary.c",
		"\tif (i == 0 || i > FZN_VERB_MAX)",
		"\tif (i > FZN_VERB_MAX)",
		"a request line beginning with a space has no verb. Skipping the "
		"space instead makes ` destroy` and `destroy` the same request, "
		"which is the shape of every filter somebody gets past by adding "
		"whitespace -- and the verb that then reaches fzn_vocabulary_admit "
		"is the empty one, which no rule names, so the refusal would look "
		"like policy rather than a parse. sec 361",
	),
	(
		"vocabulary-split-bounds-the-verb",
		"local/vocabulary.c",
		"\tif (i == 0 || i > FZN_VERB_MAX)",
		"\tif (i == 0)",
		"the other half of the same guard. A verb longer than FZN_VERB_MAX "
		"is one no rule could name, so splitting it out and handing it on "
		"would let `split` and `admit` disagree about what a verb even is. "
		"The same bound fzn_verb_parse applies, for the same reason. "
		"sec 361",
	),
	(
		"vocabulary-parse-reads-the-whole-verb",
		"local/vocabulary.c",
		"\t\tif (VERBS[i].name == NULL || VERBS[i].len != verb_len)",
		"\t\tif (VERBS[i].name == NULL)",
		"a verb parses only on its whole length. Without the equality the "
		"compare runs over verb_len bytes of the table's spelling, so "
		"`stat` parses as STATUS and `get` as GET where a longer entry "
		"shares the prefix -- a request reaching a rule written for a verb "
		"it does not name. vocabulary_test drives the prefix and the "
		"superstring, which are the two a wholly different word cannot "
		"separate. sec 361",
	),
	(
		"node-local-handler-not-on-a-denial",
		"node/local.c",
		"\tif (on_local && verdict != FZN_AUTHZ_DENIED &&\n"
		"\t    fzn_vocabulary_split(line, line_len, &request)) {",
		"\tif (on_local &&\n"
		"\t    fzn_vocabulary_split(line, line_len, &request)) {",
		"the local handler seam is not consulted for a caller the node "
		"refused. on_remote is called for any result that is not DROPPED, "
		"a denied one included, and this deliberately differs: a denial is "
		"the node's whole answer on the local path, and a seam that could "
		"write to a refused caller would widen the decision it was given "
		"to observe. local_test drives a stranger with a handler that "
		"would answer, and requires the handler never to run. sec 360",
	),
	(
		"node-local-reply-bound-is-read",
		"node/local.c",
		"\t\tif (n > 0 && n <= sizeof(resp))",
		"\t\tif (n > 0)",
		"a handler claiming more than the cap it was given wrote nothing "
		"this function may send. Sending sizeof(resp) of it instead is a "
		"TRUNCATION -- a different reply rather than a shorter one, which "
		"is the failure fzn_node_status_line refuses by returning 0 and "
		"local/vocabulary.h refuses by rejecting an overlong verb rather "
		"than cutting it to one a rule names. sec 360",
	),
	(
		"node-local-handler-reply-reaches-the-wire",
		"node/local.c",
		"\t\tif (n > 0 && n <= sizeof(resp))\n\t\t\tresp_len = n;",
		"\t\tif (0)\n\t\t\tresp_len = n;",
		"the other direction of the same branch, and the reason the seam "
		"exists at all: what a handler wrote is what the caller gets. "
		"Discarding it leaves the node answering with its own status line "
		"and every handler inert -- which no existing case could see, "
		"because before sec 360 the status line was the only answer there "
		"was. sec 360",
	),
	(
		"revocation-a-gap-is-reported-not-drained",
		"chain/revocation.c",
		"\t\t\t\tif (fzn_ct_memeq(fzn_revocation_supersedes(record),\n\t\t\t\t                 NAMES_NOTHING, FZN_REVOCATION_ID_LEN))",
		"\t\t\t\tif (1)",
		"a re-revocation whose `supersedes` this host does not recognise means "
		"the chain moved on WITHOUT it, and this host is BEHIND. Refusing it "
		"leaves the pair unrevoked and cannot be healed: the bridging record "
		"is one nothing retains, because this store holds a hash and a flag "
		"rather than a record. So the host authorises a grantee the root has "
		"revoked, silently and for ever. revocation_test builds a converged "
		"peer, lets the victim fall a record behind, and requires the "
		"re-revocation to take. sec 358, sec 359",
	),
	(
		"revocation-drains-when-the-record-names-nothing",
		"chain/revocation.c",
		"\t\t\t\tif (fzn_ct_memeq(fzn_revocation_supersedes(record),\n\t\t\t\t                 NAMES_NOTHING, FZN_REVOCATION_ID_LEN))",
		"\t\t\t\tif (0)",
		"the other direction of the same branch, and the reason it is a branch "
		"at all. A ZERO `supersedes` is what fzn_revocation_issue writes: a "
		"peer that never heard the withdrawal, revoking the pair afresh. That "
		"peer is behind US, so the deficit must drain or the refusal and the "
		"re-fetch chase each other for ever. manifest_test's leg 2 is what "
		"catches it, and it caught the first version of the sec 358 fix, which "
		"stopped draining unconditionally. sec 358",
	),
	(
		"shard-absorbs-the-remainder",
		"catalog/shard.c",
		"\t\tif (i + 1u == shards)\n\t\t\tout[i].entries = count - at;\n\t\telse\n\t\t\tout[i].entries = min_entries;",
		"\t\tout[i].entries = min_entries;\n\t\tif (i + 1u == shards)\n\t\t\tout[i].entries = min_entries;",
		"C26 makes the shard size the anonymity set, so a shard smaller than "
		"min_entries is a range where a fetch reveals more than the number "
		"promises -- and the division's remainder puts it at the END of the "
		"key space, where nobody looks for it. Dropping the absorb leaves the "
		"tail uncovered instead, so keys past the last boundary belong to no "
		"shard. shard_test plans 3000 at 1024 and requires two shards "
		"totalling 3000. sec 337",
	),
	(
		"shard-a-small-register-is-one-shard",
		"catalog/shard.c",
		"\tif (shards == 0)\n\t\tshards = 1;",
		"\tif (0)\n\t\tshards = 1;",
		"a register smaller than one shard is ONE shard, not none: the whole "
		"register is then the anonymity set, which is the best available and "
		"is what a fetch already reveals. Without this a small register plans "
		"zero shards, so every key belongs to nothing and no fetch can be "
		"routed at all. shard_test plans ten keys and one key. sec 337",
	),
	(
		"shard-refuses-an-unsorted-register",
		"catalog/shard.c",
		"if (memcmp(keys[i - 1u].b, keys[i].b, FZN_CATALOG_SHARD_KEY_LEN) > 0)",
		"if (0)",
		"a shard is a key RANGE, so cutting an unsorted list produces ranges "
		"that OVERLAP -- and an index mapping overlapping ranges to blobs "
		"cannot say which blob holds a key. The check is one pass over data "
		"already in hand against a failure that is otherwise silent. "
		"shard_test swaps two keys, with a sorted control and an "
		"equal-adjacent-keys case that must still pass. sec 337",
	),
	(
		"purge-decode-refuses-a-second-spelling",
		"catalog/purge.c",
		"if (body_len != want)",
		"if (body_len < want)",
		"one canonical encoding (C8): the body must be EXACTLY what its host "
		"count says. Admitting a longer one lets two byte strings decode to "
		"the same purge command, and the signature is over those bytes -- so a "
		"peer could re-sign a different spelling of what a host queued. "
		"purge_test decodes at len+1 and len-1 and requires both refused. "
		"sec 336",
	),
	(
		"purge-agreement-binds-to-one-command",
		"catalog/purge.c",
		"\t\tif (!bytes_eq(a->value, a->value_len, purge_id, purge_id_len))\n\t\t\tcontinue;",
		"\t\tif (0)\n\t\t\tcontinue;",
		"an agreement's VALUE is the identity of the command it agrees to. "
		"Without the binding, agreement given to LAST week's purge of an "
		"entity counts towards this week's -- so the second purge closes on "
		"consent nobody gave to it, and the bytes go. purge_test has a third "
		"host agree to a different purge of the same entity. sec 336",
	),
	(
		"purge-agreement-must-come-from-a-pinned-host",
		"catalog/purge.c",
		"\t/* NOT IN THE PINNED SET. A host that began holding the entity after the\n\t * purge was queued is not part of the consensus, and counting it would\n\t * let the queue close while a PINNED host had still not answered. */\n\treturn FZN_CATALOG_ERR_ABSENT;",
		"\treturn FZN_CATALOG_OK;",
		"C19a pins the consensus set when the purge is queued. Accepting an "
		"agreement from a host outside it means a host that began holding the "
		"entity AFTER the queue can close it -- while a pinned host that still "
		"has the bytes has not answered, and will re-send them. purge_test has "
		"a third host start holding after the queue. sec 335",
	),
	(
		"purge-eliminates-no-earlier-than-consensus",
		"catalog/purge.c",
		"if (!fzn_catalog_purge_closed(purges, entity, entity_len))",
		"if (0)",
		"\"No earlier, because a host that has not yet agreed still holds a copy "
		"and will re-send it\" -- so eliminating an open entry does not lose "
		"bookkeeping, it UNDOES THE DELETION at that host's next sync. The "
		"queue entry is the thing being paid for and it goes when consensus "
		"closes, not before. purge_test eliminates at zero and at half "
		"agreement. sec 335",
	),
	(
		"purge-an-empty-set-is-not-consensus",
		"catalog/purge.c",
		"if (written == 0)",
		"if (0)",
		"a purge whose pinned set is empty closes instantly, so the bytes go "
		"while some host nobody asked still holds them. Nothing holding an "
		"entity here means there is no consensus to attain -- which is not the "
		"same as a purge already done. purge_test queues over a set that only "
		"CURATES the entity. sec 335",
	),
	(
		"purge-refuses-to-requeue-and-discard-agreement",
		"catalog/purge.c",
		"\tif (find(purges, entity))\n\t\treturn FZN_CATALOG_ERR_KIND;",
		"\tif (0)\n\t\treturn FZN_CATALOG_ERR_KIND;",
		"re-queueing re-pins against the set as it stands NOW and silently "
		"discards the agreement already collected, which is the recomputed-set "
		"failure arriving by another route: hosts that agreed are asked again "
		"and hosts that have since left are dropped. purge_test agrees once, "
		"re-queues, and requires the agreement to survive. sec 335",
	),
	(
		"filing-a-retracted-link-is-not-a-place",
		"catalog/filing.c",
		"\t\tif (!a->live)\n\t\t\tcontinue;\n",
		"\t\tif (0)\n\t\t\tcontinue;\n",
		"C5c: a link that has been retracted is not a place an entity "
		"belongs, so it cannot back a filing. Admitting one lets a host keep "
		"writing files to a path the records stopped asserting -- and since "
		"filed_under re-checks with this same function, a stale filing would "
		"go on answering for ever. filing_test files on a retracted link and "
		"drives the read-side re-check. sec 323",
	),
	(
		"filing-a-holder-assertion-is-not-a-link",
		"catalog/filing.c",
		"if (a->capability == FZN_CATALOG_CAP_HOLDER)",
		"if (0)",
		"C9 and sec 321 again, one layer up: a HOLDER assertion says where "
		"bytes ARE, not where they BELONG. Letting one back a filing means "
		"the fact that a host holds something decides where that host files "
		"it, which is the same fixpoint sec 321 found in reachability. "
		"filing_test offers a HOLDER assertion for the exact (entity, "
		"dimension, path) a curated control then accepts. sec 323",
	),
	(
		"filing-is-a-subset-of-the-records",
		"catalog/filing.c",
		"if (!link_asserted(set, count, entity, entity_len, name, name_len, path, path_len))",
		"if (0)",
		"the old module marked an EXISTING membership edge, so a filing the "
		"records did not assert was not expressible; here it is, and must be "
		"refused. Without this a host files entities at paths nothing curates "
		"and the filing and the records drift apart silently. filing_test "
		"drives an unasserted path, an unasserted dimension and another "
		"entity's link, each against a control. sec 323",
	),
	(
		"filing-is-rechecked-when-it-is-read",
		"catalog/filing.c",
		"if (!row_backed(row, set, count))",
		"if (0)",
		"the old module cleared a filing when its edge was unlinked, because "
		"it owned the edge table; this model owns no assertions, so there is "
		"no unlink to hook and the check moves to the read. Skipping it lets "
		"a host compute a path from a membership nobody asserts any more -- "
		"the exact failure the old clear-on-unlink rule existed to prevent. "
		"filing_test retracts a link with nothing calling in to say so. "
		"sec 323",
	),
	(
		"filing-replaces-rather-than-adds",
		"catalog/filing.c",
		"\trow = find(filings, entity);\n\tif (!row) {\n\t\tif (filings->used >= filings->capacity)",
		"\trow = NULL;\n\tif (!row) {\n\t\tif (filings->used >= filings->capacity)",
		"exactly-once per entity is STRUCTURAL: setting a filing overwrites "
		"whatever was there, so a second place is not expressible rather than "
		"being detected afterwards. Always adding a row files one entity in "
		"two places at once, and the path a consumer gets depends on which "
		"row it finds first. filing_test re-files an entity and requires the "
		"count to stay at one. sec 323",
	),
	(
		"filing-refile-sorts-so-a-restart-resumes",
		"catalog/filing.c",
		"while (at > 0 && memcmp(moves[at - 1].entity, move->entity,\n\t                        FZN_CATALOG_ENTITY_LEN) > 0) {",
		"while (at > 0 && memcmp(moves[at - 1].entity, move->entity,\n\t                        FZN_CATALOG_ENTITY_LEN) < 0) {",
		"the cursor is a count, and the old module leaned on a catalogue lock "
		"to make resuming from one sound. This model has no lock, so the sort "
		"is what is left: the table's order is whatever filing produced, and "
		"a restart that rebuilt it would resume at a different entity and "
		"move the wrong file. filing_test walks a captured job across a "
		"simulated restart. sec 323",
	),
	(
		"copy-want-needs-retention",
		"catalog/copy.c",
		"if (retained_only &&\n\t\t    !fzn_catalog_keeps(holds, a->entity, a->entity_len, now)) {",
		"if (0) {",
		"want is retained AND referenced AND not-held, and the retention term "
		"is load-bearing: without it a host fetches everything the ESTATE "
		"curates, filling its disk with bytes it had already decided not to "
		"keep. sec 317 records this as a correction to its own first cut. "
		"copy_plan_test drives the wide bit off and requires nothing wanted. "
		"sec 322",
	),
	(
		"copy-want-needs-something-curating-it",
		"catalog/copy.c",
		"if (retained_only &&\n\t\t    !fzn_catalog_referenced(set, count, a->entity, a->entity_len)) {",
		"if (0) {",
		"C9: a curated link is what says an entity is wanted; a holder "
		"assertion says only where it is. Without this a host fetches bytes "
		"nothing links to -- every entity any peer merely HOLDS becomes a "
		"fetch. copy_plan_test drives a retained, unheld, uncurated entity "
		"and requires not_referenced. sec 322",
	),
	(
		"copy-holdings-announces-a-fact-not-a-policy",
		"catalog/copy.c",
		"return walk(set, count, NULL, 0, self, self_len, 0, 0, out, out_cap, plan);",
		"return walk(set, count, NULL, 1, self, self_len, 0, 0, out, out_cap, plan);",
		"holdings announces what this host CAN SERVE; whether it means to go "
		"on keeping it is its own business and not a peer's to read. Turning "
		"the retention filter on under-announces what is servable AND leaks "
		"the policy -- and with a NULL holds table it announces nothing at "
		"all. The two walks share a walk, so this collapse is the cheapest "
		"defect here: copy_plan_test drops an entity and still requires it "
		"announced. sec 322",
	),
	(
		"copy-offer-checks-its-scope",
		"catalog/copy.c",
		"if (!known_here(set, count, wants[i].b, FZN_CATALOG_ENTITY_LEN)) {",
		"if (0) {",
		"without the scope check a want list is a request for any bytes whose "
		"hash a peer can name, so a peer that learns a hash from anywhere can "
		"pull those bytes out of a host that never agreed to serve them. "
		"copy_plan_test names an entity outside this host's view and requires "
		"`unknown`. sec 322",
	),
	(
		"sweep-retention-is-the-first-guard",
		"catalog/sweep.c",
		"if (fzn_catalog_keeps(holds, a->entity, a->entity_len, now)) {",
		"if (0) {",
		"an entity this host KEEPS is not a candidate at all, so retention "
		"opens the chain. Skipping it plans a removal for bytes the host "
		"said to keep -- the one outcome a planner must never reach -- and "
		"also mis-attributes the outcome, since a consumer reading last_copy "
		"goes looking for replicas of something it wanted kept. "
		"sweep_plan_test drives a KEEP row and a deadline. sec 321",
	),
	(
		"sweep-refuses-to-guess-a-missing-holder",
		"catalog/sweep.c",
		"if (!mine && dropped > 0)",
		"if (0)",
		"sec 316's asymmetry: on partial data, never delete. A holder list "
		"that did not fit hides whether THIS host is among them, and 'did "
		"not fit' is indistinguishable from 'is not a holder' -- opposite "
		"outcomes. Guessing reports absent for an entity this host may hold, "
		"so the sweep silently skips bytes it should have planned. "
		"sweep_plan_test puts self past the scratch, with self-first as the "
		"control. sec 321",
	),
	(
		"sweep-last-copy-counts-others-not-self",
		"catalog/sweep.c",
		"*others = written + dropped - (mine ? 1u : 0u);",
		"*others = written + dropped;",
		"the last-copy guard asks how many OTHER hosts hold the bytes, so "
		"this host's own holder assertion must come out of the count. "
		"Leaving it in makes a sole holder look like one other holder, and "
		"min_others of 1 then plans the removal of the only copy in "
		"existence. sweep_plan_test holds an entity here and nowhere else. "
		"sec 321",
	),
	(
		"sweep-sorts-so-the-cursor-resumes",
		"catalog/sweep.c",
		"while (at > 0 && memcmp(rows[at - 1].entity, row->entity,\n\t                        FZN_CATALOG_ENTITY_LEN) > 0) {",
		"while (at > 0 && memcmp(rows[at - 1].entity, row->entity,\n\t                        FZN_CATALOG_ENTITY_LEN) < 0) {",
		"the job's rows are sorted so `done` means the same thing on every "
		"machine: a count into an arrival-ordered list resumes at a "
		"different row once the set is rebuilt from a store that returns "
		"records in another order, so a consumer that crashed mid-sweep "
		"removes the wrong bytes on restart. Reversing the compare sorts "
		"descending; sweep_plan_test feeds three entities in descending "
		"order and requires ascending rows. sec 321",
	),
	(
		"catalogue-compares-the-whole-identifier",
		"catalog/catalog.c",
		"\treturn memcmp(a, b, a_len) == 0;",
		"\treturn a_len == 1u || memcmp(a, b, a_len - 1u) == 0;",
		"every entity and issuer comparison in this module runs through here, "
		"so a compare that stops short folds two identifiers into one on BOTH "
		"axes: an entity differing in its last byte reads as referenced by "
		"another entity's assertion, and two hosts differing in one byte "
		"count as one holder -- which makes a last copy look replicated and "
		"lets the sweep remove it. The old reach_test guarded this with "
		"reads_the_whole_id and reads_the_whole_issuer; catalog_test drives "
		"both with last-byte pairs. sec 324",
	),
	(
		"retention-finds-on-the-whole-entity",
		"catalog/retention.c",
		"if (memcmp(holds->rows[i].entity, entity, FZN_CATALOG_ENTITY_LEN) == 0)",
		"if (memcmp(holds->rows[i].entity, entity, FZN_CATALOG_ENTITY_LEN - 1u) == 0)",
		"a row is keyed on the whole subject; a short compare makes two "
		"entities sharing a prefix share a row, so a host keeps or drops a "
		"file because of a decision taken about a DIFFERENT file and nothing "
		"in the output says so. retention_test holds a last-byte pair with "
		"opposite verdicts. sec 324",
	),
	(
		"filing-finds-on-the-whole-entity",
		"catalog/filing.c",
		"if (memcmp(filings->rows[i].entity, entity, FZN_CATALOG_ENTITY_LEN) == 0)",
		"if (memcmp(filings->rows[i].entity, entity, FZN_CATALOG_ENTITY_LEN - 1u) == 0)",
		"same key, worse consequence: two entities sharing a filing row means "
		"filed_under answers for whichever it finds first, so a consumer "
		"writes one file over another. filing_test files a last-byte pair at "
		"two different paths. sec 324",
	),
	(
		"catalogue-a-holder-assertion-is-not-a-reference",
		"catalog/catalog.c",
		"if (set[i].live && set[i].capability != FZN_CATALOG_CAP_HOLDER",
		"if (set[i].live",
		"C9: a curated link is a reference, the host observation (C7/C8) is "
		"not. 'I hold these bytes' says where they are, not that anything "
		"wants them kept -- so counting it makes every entity a host holds "
		"referenced BY THE FACT OF HOLDING IT, a fixpoint sec 321's sweep "
		"planner can never escape: it would keep everything and plan nothing "
		"for ever. catalog_test asserts the same assertion is invisible to "
		"`referenced` and decisive for `holders`, with a curated control so "
		"the skip cannot widen. sec 321",
	),
	(
		"catalogue-holders-are-only-holder-capability-assertions",
		"catalog/catalog.c",
		"\t\tif (!a->live || a->capability != FZN_CATALOG_CAP_HOLDER\n",
		"\t\tif (!a->live || 0\n",
		"C8/C8a derive the holder set from the capability axis: only a HOLDER-capability assertion (C5e) proves the issuer holds the bytes. Counting NONE or GRANTED assertions as holdings invents holders a file does not have -- a last-copy guard would then delete the final real copy believing others held it. catalog_test's NONE-claim case catches it.",
	),
	(
		"retention-deadline-fires-at-the-deadline",
		"catalog/retention.c",
		"if (row->until != 0 && now >= row->until)",
		"if (row->until != 0 && now > row->until)",
		"a row says `mode` UNTIL `until` and `then` from `until` onwards, so "
		"the word changes AT T. `>` leaves it saying the old word for the one "
		"instant T, which is exactly the instant a consumer that drew a due "
		"list at T asks about -- `fzn_catalog_due` uses >= and the two would "
		"disagree on the rows it just listed. retention_test drives 99, 100 "
		"and 101 against a keep-until-100-then-drop row. sec 320",
	),
	(
		"retention-default-gives-the-row-back",
		"catalog/retention.c",
		"if (mode == FZN_CATALOG_RETAIN_DEFAULT) {",
		"if (0) {",
		"DEFAULT is the absence of a word, not a third opinion, so storing it "
		"fills a caller-owned table with entities that say 'whatever the "
		"catalogue says' and a consumer changing its mind can never get a slot "
		"back. keeps() reads the same either way, which is why the count is "
		"what asserts it: retention_test requires hold_count to fall. sec 320",
	),
	(
		"retention-keeps-nothing-until-told",
		"catalog/retention.c",
		"return holds && holds->keep_all;",
		"return holds != NULL;",
		"a table that has said nothing keeps NOTHING: defaulting to keep would "
		"make a host that adopted a stranger's catalogue start filling its "
		"disk, and a default nobody chose is the kind discovered when the disk "
		"is full. This returns keep for every entity with no row of its own, "
		"whatever the wide bit says. retention_test asserts both settings. "
		"sec 320",
	),
	(
		"retention-entity-is-a-whole-subject",
		"catalog/retention.c",
		"if (entity_len != FZN_CATALOG_ENTITY_LEN)",
		"if (entity_len > FZN_CATALOG_ENTITY_LEN)",
		"a row outlives the call that wrote it and carries the entity bytes, "
		"so the key is a full record subject (C1) rather than the borrowed "
		"view catalog.h's queries take. Admitting a short one keys the row "
		"on whatever follows it in the caller's memory and compares 32 bytes "
		"against a shorter buffer. retention_test passes LEN-1 and LEN+1 with "
		"a full-length control. sec 320",
	),
	(
		"CONTROL-wipe",
		"session/commitment.c",
		"\tfzn_wipe(derived, sizeof(derived));\n",
		"\t/* control: wipe removed */\n",
		"codegen_gate pins the wipe count -- MUST be caught",
	),
	(
		"CONTROL-delegable",
		"chain/chain.c",
		"\tfzn_hop_record_fzn_chain_hop_delegable_set(&m, v, delegable ? 1u : 0u);\n",
		"\tfzn_hop_record_fzn_chain_hop_delegable_set(&m, v, delegable ? 0u : 1u);\n",
		"inverts delegable -- MUST be caught by the suite",
	),
	(
		"hop-sig-zero",
		"chain/chain.c",
		"\tmemset(out, 0, FZN_HOP_LEN);\n\tsitu_msg_init(&m, out, FZN_HOP_LEN);\n",
		"\t/* sabotage */\n\tsitu_msg_init(&m, out, FZN_HOP_LEN);\n",
		"the encoder zeroes the signature field before signing",
	),
	(
		"chain-open-unvalidated",
		"chain/chain.c",
		"\t    || fzn_chain_wire_fzn_chain_validate(v) != SITU_OK)\n",
		")\n",
		"a chain of another version, or of no hops, opened -- secs 4.2, 1366",
	),
	(
		"chain-open-exact-length",
		"chain/chain.c",
		"\tif (fzn_chain_wire_fzn_chain_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)\n",
		"\tif (fzn_chain_wire_fzn_chain_required(bytes, (uint32_t)len, &need) != SITU_OK || need > len)\n",
		"a chain with padding after its hops opened, a second encoding a stranger can make a receiver store -- sec 1366",
	),
	(
		"hop-open-unvalidated",
		"chain/chain.c",
		"\t    || fzn_hop_record_fzn_chain_hop_validate(v) != SITU_OK)\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		")\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		"a hop of another version or object, or delegable 2, opened: one grant with 255 spellings, each its own signature -- secs 4.2, 1359",
	),
	(
		"hop-refused-clear",
		"chain/chain.c",
		"\t\tmemset(out, 0, FZN_HOP_LEN);\n",
		"\t\t/* sabotage */\n",
		"a refused signing must leave no openable hop",
	),
	(
		"manifest-issue-reads-the-whole-issuer",
		"chain/manifest.c",
		"\t\tif (!fzn_ct_memeq(e->issuer, issuer, FZN_PUBKEY_LEN))\n\t\t\tcontinue;",
		"\t\tif (!fzn_ct_memeq(e->issuer, issuer, 1u))\n\t\t\tcontinue;",
		"issue builds a manifest by filtering the store to one issuer's revocations; a prefix compare includes an issuer one byte off, so a host advertises pairs another key signed as its own. The existing exclusion test uses an issuer that differs in the FIRST byte, which a truncated compare excludes anyway. sec 315",
	),
	(
		"manifest-pending-reads-the-whole-issuer",
		"chain/manifest.c",
		"\tfor (size_t i = 0; i < state->deficit_used; i++) {\n\t\tif (fzn_ct_memeq(state->deficit[i].issuer, issuer, FZN_PUBKEY_LEN))\n\t\t\tn++;",
		"\tfor (size_t i = 0; i < state->deficit_used; i++) {\n\t\tif (fzn_ct_memeq(state->deficit[i].issuer, issuer, 1u))\n\t\t\tn++;",
		"pending counts the deficits owed to one issuer; a prefix compare counts an issuer one byte off, attributing one key's missing pairs to another. The pair inside a deficit was near-miss-tested and the issuer keying it was not. sec 315",
	),
	(
		"manifest-satisfy-reads-the-whole-issuer",
		"chain/manifest.c",
		"\t\tif (fzn_ct_memeq(d->issuer, issuer, FZN_PUBKEY_LEN) &&\n\t\t    fzn_ct_memeq(d->capability.b, capability->b, FZN_CAP_ID_LEN) &&\n\t\t    fzn_ct_memeq(d->grantee, grantee, FZN_PUBKEY_LEN)) {",
		"\t\tif (fzn_ct_memeq(d->issuer, issuer, 1u) &&\n\t\t    fzn_ct_memeq(d->capability.b, capability->b, FZN_CAP_ID_LEN) &&\n\t\t    fzn_ct_memeq(d->grantee, grantee, FZN_PUBKEY_LEN)) {",
		"satisfy clears a deficit when a revocation is admitted; a prefix compare on the issuer lets a key one byte off clear a deficit that is not its, so a pair stays owed to nobody and is never fetched. sec 315",
	),
	(
		"manifest-deficit-report-reads-the-whole-issuer",
		"chain/manifest.c",
		"\tfor (size_t i = 0; i < state->deficit_used; i++)\n\t\tif (fzn_ct_memeq(state->deficit[i].issuer, issuer, FZN_PUBKEY_LEN))\n\t\t\ttotal++;",
		"\tfor (size_t i = 0; i < state->deficit_used; i++)\n\t\tif (fzn_ct_memeq(state->deficit[i].issuer, issuer, 1u))\n\t\t\ttotal++;",
		"the deficit report counts an issuer's owed pairs before walking them; a prefix compare in the count reports pairs dropped for want of room they did not need, since the walk that follows still filters on the whole key. The paired walk is masked by this count and takes no entry. sec 315",
	),
	(
		"manifest-sig-zero-sign",
		"chain/manifest.c",
		"\tfzn_put_be16(out + FZN_MANIFEST_OFF_COUNT, (uint16_t)count);\n"
		"\tmemset(out + FZN_MANIFEST_BODY_LEN(count), 0, FZN_SIG_LEN);\n",
		"\tfzn_put_be16(out + FZN_MANIFEST_OFF_COUNT, (uint16_t)count);\n"
		"\t/* sabotage */\n",
		"KNOWN SURVIVOR, and not a defect -- see project.md sec 36",
	),
	(
		"manifest-refused-clear",
		"chain/manifest.c",
		"\t\tmemset(out, 0, FZN_MANIFEST_LEN(count));\n",
		"\t\t/* sabotage */\n",
		"a refused issue must leave no openable manifest",
	),
	# BATCH TWO, aimed by where batch one landed. Both gaps it found were in
	# chain/manifest.c -- a module with no fuzz or guided harness of its own,
	# and 30 of the 39 library sources are in that set. So these are the same
	# two shapes, chosen from modules nothing sweeps: a clear on a refusal
	# path, and an init that zeroes a struct before filling part of it.
	(
		"trust-init-zero",
		"trust/trust.c",
		"\tmemset(trust, 0, sizeof(*trust));\n",
		"\t/* sabotage */\n",
		"fzn_trust_init's totality is what prekey_test's init case assumes",
	),
	(
		"ratchet-init-zero",
		"ratchet/ratchet.c",
		"\tmemset(chain, 0, sizeof(*chain));\n",
		"\t/* sabotage */\n",
		"the key is copied only if non-NULL, so this is the NULL path's zero",
	),
	# BOTH SEAL ENTRIES CARRY CONTEXT, and the reason is a finding rather
	# than a style choice. This was one entry matching a bare
	# `memset(out, 0, sizeof(*out));`, which was unique in wire/seal.c until
	# 3131bc0 (2026-09-01) gave `fzn_seal_peek` the same clear. From then
	# until the 2026-09-03 sweep the entry reported PATTERN-MISS and tested
	# nothing, and nothing else would have said so -- see project.md sec 52.
	#
	# So a pattern here is spelled with enough of its neighbours to name ONE
	# call site, even where the bare line happens to be unique today. A
	# second caller of the same idiom is a normal thing for a module to
	# grow, and it must not silently retire an entry.
	(
		"seal-open-clears-out",
		"wire/seal.c",
		"\tmemset(out, 0, sizeof(*out));\n"
		"\n"
		"\tif (!views(frame, frame_len, &msg, &fv, &hv))\n",
		"\t/* sabotage */\n"
		"\n"
		"\tif (!views(frame, frame_len, &msg, &fv, &hv))\n",
		"fzn_seal_open clears the caller's output before any refusal below it",
	),
	(
		"seal-peek-clears-out",
		"wire/seal.c",
		"\tif (!frame || !out)\n"
		"\t\treturn FZN_SEAL_ERR_MALFORMED;\n"
		"\tmemset(out, 0, sizeof(*out));\n",
		"\tif (!frame || !out)\n"
		"\t\treturn FZN_SEAL_ERR_MALFORMED;\n"
		"\t/* sabotage */\n",
		"fzn_seal_peek promises the same clear in seal.h and was never swept",
	),
	# INVERTED, BECAUSE THE GUARD TURNED OUT TO BE THE FAULT. This entry
	# used to delete a `memset(out, 0, ...)` from fzn_persist_secret_open and
	# report SURVIVED. It was not an unheld guard: the clearing destroyed the
	# caller's secret before an install that promises not to, and it is gone.
	# So the sabotage is now to PUT IT BACK, and persist_test must notice.
	# See project.md sec 37.
	(
		"persist-open-must-not-clear",
		"persist/persist.c",
		"\tif (fzn_agree_secret_install(out, agree, fzn_persist_wire_fzn_persist_secret_body_secret_ptr(b))\n",
		"\tmemset(out, 0, sizeof(*out));\n"
		"\tif (fzn_agree_secret_install(out, agree, fzn_persist_wire_fzn_persist_secret_body_secret_ptr(b))\n",
		"a refused restore must leave the caller's secret in place",
	),
	(
		"sync-clear-plan",
		"record/sync.c",
		"\tmemset(plan, 0, sizeof(*plan));\n",
		"\t/* sabotage */\n",
		"clear_plan is the plan's only zeroing",
	),
	# BATCH THREE, from an audit rather than a shape. Of the 32 public
	# functions that can refuse and take an output, 13 write that output and
	# 3 can still refuse afterwards -- measured with comments and string
	# literals excluded, because the first pass matched the word `memset` in
	# a comment explaining a `memset` that had been removed. All three turn
	# out to be correct, so the tree's convention holds everywhere: a refused
	# call leaves no plausible bytes in the caller's output. These two ask
	# whether the correct ones are HELD.
	(
		"blob-leaf-auth-wipe",
		"blob/blob.c",
		"\t\tfzn_wipe(out, plain_len);\n",
		"\t\t/* sabotage */\n",
		"a refused AEAD leaves ciphertext in the caller's plaintext buffer",
	),
	(
		"reasm-accept-clears-out",
		"chunk/reassembly.c",
		"\t*out = NULL;\n",
		"\t/* sabotage */\n",
		"*out points at a slot only on completion, and this is what makes that true",
	),
	# BATCH FOUR: the four table `_init`s, in modules the sweep had never
	# touched. Same shape as prekey and ratchet -- zero a caller-supplied
	# array, then set the fields that say how much of it is in use. Whether
	# the zeroing is load-bearing depends on whether anything scans capacity
	# rather than `used`, which is a question to answer by breaking it rather
	# than by reading four lookup loops.
	(
		"state-init-zeroes-entries",
		"state/state.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t/* sabotage */\n",
		"init sets used=0; whether the array zeroing is also load-bearing",
	),
	(
		"log-position-usable-is-inclusive",
		"log/log.c",
		"\treturn journal && journal->entries && journal->used <= journal->capacity;",
		"\treturn journal && journal->entries && journal->used < journal->capacity;",
		"fzn_log_get judges GONE against ABSENT using the caller's journal, and position_usable refuses one whose used is PAST capacity. used == capacity is a busy host's ordinary state, not corruption, and must still be read; the corrupt case is tested but the endpoint was not, so <= could tighten to < and turn every query a full host makes into MALFORMED. sec 321",
	),
	(
		"log-init-zeroes-entries",
		"log/log.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t/* sabotage */\n",
		"init sets used=0; whether the array zeroing is also load-bearing",
	),
	(
		"link-init-zeroes-entries",
		"link/link.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t/* sabotage */\n",
		"init sets used=0; whether the array zeroing is also load-bearing",
	),
	(
		"journal-init-zeroes-entries",
		"record/journal.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t/* sabotage */\n",
		"init sets used=0; whether the array zeroing is also load-bearing",
	),
	(
		"spool-want-ceiling",
		"spool/plan.c",
		"\tif (want_count > FZN_SPOOL_MAX_WANT)\n\t\twant_count = FZN_SPOOL_MAX_WANT;\n",
		"\t/* sabotage */\n",
		"the ceiling on how many wants a peer can make this walk",
	),
	# THE PROPERTY manifest_fuzz WAS BUILT FOR. Per-issuer state written to
	# the wrong issuer: manifest_test PASSES this and the harness catches it,
	# measured across four mutations of the same class. Kept so that the
	# harness's reason for existing is itself held -- if manifest_fuzz ever
	# stops modelling two followed issuers, this goes quiet and says so.
	(
		"manifest-overflow-wrong-issuer",
		"chain/manifest.c",
		"\t\t\tentry->overflowed = 1;\n",
		"\t\t\tstate->issuers[0].overflowed = 1;\n",
		"the overflow flag is per issuer, and only the fuzz harness says so",
	),
	# BATCH FIVE: "a rule that is per-something is only tested by a fixture
	# holding two of that something", which is what manifest_fuzz measured
	# (sec 41) and what revocation_fuzz recorded before it. Each of these
	# makes a table's KEY TERM always true, so the first entry answers for
	# every key. If nothing goes red, that term is decided by nothing.
	(
		"state-lookup-ignores-subject",
		"state/state.c",
		"\t\t    fzn_ct_memeq(state->entries[i].subject, subject, FZN_SUBJECT_LEN))\n",
		"\t\t    1)\n",
		"the subject term in the state lookup",
	),
	(
		"log-lookup-ignores-issuer",
		"log/log.c",
		"\t\t    fzn_ct_memeq(log->entries[i].issuer, issuer, FZN_PUBKEY_LEN))\n\t\t\thit = &log->entries[i];\n",
		"\t\t    1)\n\t\t\thit = &log->entries[i];\n",
		"the issuer term in the log lookup",
	),
	(
		"journal-lookup-ignores-issuer",
		"record/journal.c",
		"\t\t    fzn_ct_memeq(journal->entries[i].issuer, issuer, FZN_PUBKEY_LEN))\n",
		"\t\t    1)\n",
		"the issuer term in the journal lookup",
	),
	# RECORD KEY CONFUSION, which sec 14 recorded the integration harness as
	# unable to see. It can: fzn_record_verify is called from network_test
	# and the near-miss pair decides the key. Kept so it stays that way.
	(
		"record-verify-wrong-key",
		"record/record.c",
		"\tif (!sign->verify(sign->ctx, fzn_record_issuer(record), at, len,\n",
		"\tif (!sign->verify(sign->ctx, at, at, len,\n",
		"a record must verify under its own issuer and no other",
	),

	# THE LENGTH, not the term. Batch five asks whether a key comparison
	# happens at all; this asks whether it reads the whole key. They are
	# different questions and a fixture can answer one and not the other --
	# two identities differing at byte 0 decide the term and say nothing
	# about the length. project.md sec 14 recorded the integration harness
	# as unable to see this; `sim_near_identity` closed it and this entry is
	# what keeps it closed.
	(
		"reasm-capacity-shrunk-refused",
		"chunk/reassembly.c",
		"\tif (a->table.capacity > slot->buf_capacity)\n\t\treturn FZN_REASM_ERR_TOO_LARGE;\n",
		"",
		"a slot whose capacity shrank below what the generated table was given is written past -- sec 1404",
	),
	(
		"reasm-stride-before-the-repeat",
		"chunk/reassembly.c",
		"\tif (a->table.why == SITU_PIECES_WHY_CONFLICT && a->slot.stride_known\n",
		"\tif (0 && a->slot.stride_known\n",
		"a held piece resent at a length its stride rules out is a conflict, where it always was a mismatch -- sec 1404",
	),
	(
		"reasm-one-piece-at-the-start",
		"chunk/reassembly.c",
		"\t\tif (whole != slot->buf)\n\t\t\tmemmove(slot->buf, whole, whole_len);\n",
		"",
		"a message of one piece is handed from the buffer's start while it lies at its end -- sec 1404",
	),
	(
		"reasm-sender-compare-length",
		"chunk/reassembly.c",
		"\t\tif (slot->live && slot->msg == msg && memcmp(slot->sender, sender, FZN_SENDER_LEN) == 0)\n\t\t\treturn slot;\n",
		"\t\tif (slot->live && slot->msg == msg && memcmp(slot->sender, sender, 1u) == 0)\n\t\t\treturn slot;\n",
		"the sender comparison must read the whole key, not its first byte",
	),
	(
		"reasm-lookup-ignores-sender",
		"chunk/reassembly.c",
		"\t\tif (slot->live && slot->msg == msg && memcmp(slot->sender, sender, FZN_SENDER_LEN) == 0)\n\t\t\treturn slot;\n",
		"\t\tif (slot->live && slot->msg == msg)\n\t\t\treturn slot;\n",
		"the sender term in the reassembly slot lookup",
	),
	(
		"reasm-plan-want-reads-the-whole-sender",
		"chunk/reassembly.c",
		"\t\t    && memcmp(candidate->sender, sender, FZN_SENDER_LEN) == 0)\n\t\t\tslot = candidate;",
		"\t\t    && memcmp(candidate->sender, sender, 1u) == 0)\n\t\t\tslot = candidate;",
		"fzn_reasm_plan_want repeats find's sender match with its own memcmp; a prefix read lets a sender one byte off the slot's owner be told which chunks it lacks, the leak the sender-in-the-match prevents. find and held_by are near-miss-tested and this third compare was not: the absent-message test uses alice and bob, who differ at byte 0. sec 316",
	),
	(
		"revocation-covers-a-full-chain",
		"chain/revocation.c",
		"\tif (hop_count == 0 || hop_count > (size_t)FZN_CHAIN_MAX_HOPS)\n\t\treturn;",
		"\tif (hop_count == 0 || hop_count >= (size_t)FZN_CHAIN_MAX_HOPS)\n\t\treturn;",
		"a chain of exactly FZN_CHAIN_MAX_HOPS is in bounds for the revoked[] array and must be covered; >= skips coverage for a full chain, so a revoked hop in it goes unmarked and chain_verify grants a revoked chain. Every other revocation test uses a shorter chain, where > and >= agree. sec 297",
	),
	(
		"qr-version-fit-is-inclusive",
		"qr/qr.c",
		"payload_bits(text_len, version, alnum) <=",
		"payload_bits(text_len, version, alnum) <",
		"a payload of exactly a version's capacity fits it; < bumps every exact fit to the next version, larger than needed and, at FZN_QR_VERSION_MAX, a refusal to encode a message that fits. 47 alphanumeric chars fill version 2 to the bit -- 13 (length, level) pairs reach the edge, and the round-trip check that would hold it needs quirc, absent here. sec 296",
	),
	(
		"vocabulary-verb-max-is-inclusive",
		"local/vocabulary.c",
		"\tif (!rule->verb || rule->verb_len == 0 || rule->verb_len > FZN_VERB_MAX)",
		"\tif (!rule->verb || rule->verb_len == 0 || rule->verb_len >= FZN_VERB_MAX)",
		"a verb of exactly FZN_VERB_MAX is the longest a rule and a query both accept, so it must match; >= rejects the endpoint. The suite paired a MAX verb with short rules (no match either way) and tested MAX+1 (refused either way) -- only a MAX verb meeting a MAX rule holds it. The query-side bounds in names and admit are the same edge, held by the same test. sec 295",
	),
	(
		"vocabulary-match-reads-the-whole-verb",
		"local/vocabulary.c",
		"\treturn fzn_ct_memeq(rule->verb, verb, verb_len) ? 1 : 0;",
		"\treturn fzn_ct_memeq(rule->verb, verb, verb_len - 1u) ? 1 : 0;",
		"the verb match must read the WHOLE verb, or a query one byte off a named verb matches its rule and a peer is granted a verb no rule names -- authorisation by near miss. rule_names is shared by admit and names, so one near-miss test pins both; every other verb differs from the rest in an earlier byte. sec 307",
	),
	(
		"store-file-read-fits-the-buffer",
		"record/store_file.c",
		"\tif (len > FZN_RECORD_MAX_LEN || len > cap)",
		"\tif (len > FZN_RECORD_MAX_LEN || (len > cap \x26\x26 0))",
		"the backend reads a length off the disk and preads that many bytes into the caller's buffer; without len > cap a record longer than the buffer is read into it -- an out-of-bounds write a corrupt store file controls. Every other read offers a full-size buffer, so only a deliberately small cap holds it. sec 293",
	),
	(
		"disclose-field-max-is-inclusive",
		"disclose/disclose.c",
		"\tif (field_len > FZN_DISCLOSE_MAX_FIELD)",
		"\tif (field_len >= FZN_DISCLOSE_MAX_FIELD)",
		"a field of exactly FZN_DISCLOSE_MAX_FIELD is legal and one more is not; >= refuses the maximum disclosure at commit. Every other case commits a short field, so only a maximum field holds the edge. sec 292",
	),
	(
		"disclose-committed-max-is-inclusive",
		"disclose/disclose.c",
		"\treturn committed_len <= FZN_DISCLOSE_MAX_LEN;",
		"\treturn committed_len < FZN_DISCLOSE_MAX_LEN;",
		"a committed blob of exactly FZN_DISCLOSE_MAX_LEN (salt plus the maximum field) is well-shaped; < rejects it as misshapen and refuses to hash a maximum disclosure's leaf. sec 292",
	),
	(
		"message-have-ceiling-is-inclusive",
		"spool/message.c",
		"\tif (range_count > FZN_MSG_MAX_RANGES)\n\t\treturn FZN_MSG_ERR_TOO_LARGE;\n\tif (len != FZN_MSG_HAVE_LEN(range_count))",
		"\tif (range_count >= FZN_MSG_MAX_RANGES)\n\t\treturn FZN_MSG_ERR_TOO_LARGE;\n\tif (len != FZN_MSG_HAVE_LEN(range_count))",
		"the HAVE decoder must accept exactly FZN_MSG_MAX_RANGES: the ceiling is > MAX, so a full have-set is legal and one more is not. Every other decode carries a handful of ranges, so > could tighten to >= and refuse a peer's full set unseen. sec 290",
	),
	(
		"message-have-leaf-count-is-inclusive",
		"spool/message.c",
		"\tleaf_count = fzn_message_wire_fzn_msg_have_leaf_count_get(v);\n\tif (leaf_count == 0u || leaf_count > FZN_SPOOL_MAX_LEAVES)",
		"\tleaf_count = fzn_message_wire_fzn_msg_have_leaf_count_get(v);\n\tif (leaf_count == 0u || leaf_count >= FZN_SPOOL_MAX_LEAVES)",
		"a HAVE for a blob of exactly FZN_SPOOL_MAX_LEAVES leaves is the largest one this host can hold and must parse. The null-argument test drove one past the ceiling; the endpoint was unbuilt, so > could tighten to >= and drop a peer's advertisement of the maximal blob unseen. sec 309",
	),
	(
		"message-data-span-end-is-inclusive",
		"spool/message.c",
		"\tfirst = fzn_message_wire_fzn_msg_data_first_get(v);\n\tif (first > FZN_SPOOL_MAX_LEAVES || count > FZN_SPOOL_MAX_LEAVES - first)",
		"\tfirst = fzn_message_wire_fzn_msg_data_first_get(v);\n\tif (first > FZN_SPOOL_MAX_LEAVES || count >= FZN_SPOOL_MAX_LEAVES - first)",
		"a DATA span ending exactly at FZN_SPOOL_MAX_LEAVES -- the tail of the largest legal blob -- is bounded by count > MAX - first, which admits first + count == MAX. Every DATA fixture sat near the bottom of the address space, so >= would refuse the ceiling span and drop those leaves. sec 309",
	),
	(
		"link-loss-permille-tops-at-1000",
		"link/link.c",
		"\tif (loss_permille > 1000u)",
		"\tif (loss_permille >= 1000u)",
		"1000 per-mille is 100% loss, a real measurement that must register; the bound refuses only values a per-mille cannot mean. link_test's other case uses 1001, which > and >= both refuse -- only a link at exactly 1000 holds this edge. sec 289",
	),
	(
		"link-lookup-ignores-id",
		"link/link.c",
		"\t\tif (table->entries[i].id == id)\n",
		"\t\tif (1)\n",
		"the id term in the link lookup",
	),
	# BATCH SIX: wipes that clear a CALLER-VISIBLE buffer on a refusal.
	#
	# Most of this library's 32 fzn_wipe calls scrub locals, and their
	# absence is unobservable through the API by construction -- agree.c says
	# so itself, recording its own as "unreachable-by-test today". Sweeping
	# those would produce survivors that mean nothing. These four are the
	# subset a caller CAN see, so a missing one is a real leak into somebody
	# else's buffer and a test can say so.
	(
		"session-hash-fail-wipes-out",
		"session/session.c",
		"\t\tfzn_wipe(out, FZN_CHAIN_KEY_LEN);\n\t\terr = FZN_SESSION_ERR_HASH;\n",
		"\t\terr = FZN_SESSION_ERR_HASH;\n",
		"a failed derivation must not leave a partial chain key with the caller",
	),
	(
		"session-half-pair-wipes-send",
		"session/session.c",
		"\t\tfzn_wipe(send_chain_out, FZN_CHAIN_KEY_LEN);\n\t\treturn err;\n",
		"\t\treturn err;\n",
		"one chain without the other is unusable and must not be handed back",
	),
	(
		"agree-degenerate-wipes-shared",
		"session/agree.c",
		"\t\tfzn_wipe(shared_out, FZN_AGREE_SHARED_LEN);\n\t\treturn FZN_AGREE_ERR_DEGENERATE;\n",
		"\t\treturn FZN_AGREE_ERR_DEGENERATE;\n",
		"a degenerate agreement must not leave a shared secret with the caller",
	),
	(
		"seal-refused-build-wipes-frame",
		"wire/seal.c",
		"\t\t\tfzn_wipe(frame, total);\n\t\t\treturn err;\n",
		"\t\t\treturn err;\n",
		"a refused build must not leave frame material with the caller",
	),
	(
		"prekey-peer-zero",
		"prekey/prekey.c",
		"\tmemset(peer, 0, sizeof(*peer));\n",
		"\t/* sabotage */\n",
		"peer init must not depend on what the memory held",
	),
	# THE TWO DOMAIN LABELS, WHICH ARE PROTOCOL RATHER THAN GUARDS -- the
	# only entries here that break no check and refuse nothing. They earn
	# their place because both SURVIVED before session_kat_test existed:
	# every session test derives both sides with the same code, so a label
	# change moved both halves together and 64 binaries stayed green.
	#
	# What they hold to account is the vector itself. Delete it, or let it
	# stop reaching these bytes, and the protocol is silently unpinned
	# again -- which is the state this library was in until 2026-09-01 and
	# could not see. See project.md sec 45.
	(
		"session-label-is-protocol",
		"session/session.c",
		'static const char FZN_SESSION_LABEL[16] = "fuzznet-sess-v1\\0";',
		'static const char FZN_SESSION_LABEL[16] = "fuzznet-sess-v2\\0";',
		"the session domain label is pinned against silent change",
	),
	(
		"hop-layout-is-protocol",
		"chain/chain.h",
		"#define FZN_HOP_OFF_GRANTOR 2u\n#define FZN_HOP_OFF_GRANTEE 34u",
		"#define FZN_HOP_OFF_GRANTOR 34u\n#define FZN_HOP_OFF_GRANTEE 2u",
		"the hop's field offsets are pinned against silent change",
	),
	(
		"persist-version-is-protocol",
		"persist/persist.h",
		"#define FZN_PERSIST_VERSION 1u",
		"#define FZN_PERSIST_VERSION 2u",
		"the on-disk version byte is pinned against silent change",
	),
	(
		"ratchet-label-is-protocol",
		"ratchet/ratchet.c",
		'static const char FZN_RATCHET_LABEL[16] = "fuzznet-ratchet1";',
		'static const char FZN_RATCHET_LABEL[16] = "fuzznet-ratchet9";',
		"the ratchet label is pinned against silent change",
	),
	(
		"blob-key-label-is-protocol",
		"blob/blob.c",
		'static const char FZN_BLOB_KEY_LABEL[16] = "fuzznet-blob-v1\\0";',
		'static const char FZN_BLOB_KEY_LABEL[16] = "fuzznet-blob-v9\\0";',
		"the blob content-key label is pinned against silent change",
	),
	(
		"dir-label-is-protocol",
		"session/session.c",
		'static const char FZN_SESSION_DIR_LABEL[16] = "fuzznet-dir-v1\\0\\0";',
		'static const char FZN_SESSION_DIR_LABEL[16] = "fuzznet-dir-v9\\0\\0";',
		"the directed chain label is pinned against silent change",
	),
	# Two from the session harness (sec 279). The first is held by the
	# harness alone: session_test sorts identities that differ in their
	# first byte, so a canonical order that reads a prefix and breaks the
	# tie by which side is asking never meets a tie there. The second was
	# held by nothing until the v2 KAT vector was re-aimed so that role
	# order and canonical order disagree.
	(
		"session-order-reads-the-whole-identity",
		"session/session.c",
		"\tif (order < 0) {\n",
		"\tif (memcmp(self_identity, peer_identity, 16u) <= 0) {\n",
		"a canonical order that reads only a prefix of the identity ties on identities agreeing that far and resolves the tie by which host is asking, so the two sides derive two roots for one pair and cannot talk; only the harness's shared-prefix identities reach the tie",
	),
	(
		"session-v2-is-role-ordered",
		"session/session.c",
		"\tmemcpy(out + at, initiator_id, FZN_SESSION_IDENTITY_LEN);\n\tat += FZN_SESSION_IDENTITY_LEN;\n\tmemcpy(out + at, initiator_prekey, FZN_AGREE_PUBLIC_LEN);\n\tat += FZN_AGREE_PUBLIC_LEN;\n\tmemcpy(out + at, responder_id, FZN_SESSION_IDENTITY_LEN);\n\tat += FZN_SESSION_IDENTITY_LEN;\n\tmemcpy(out + at, responder_prekey, FZN_AGREE_PUBLIC_LEN);\n\tat += FZN_AGREE_PUBLIC_LEN;\n",
		"\t{ int lt = memcmp(initiator_id, responder_id, FZN_SESSION_IDENTITY_LEN) < 0;\n\tmemcpy(out + at, lt ? initiator_id : responder_id, FZN_SESSION_IDENTITY_LEN);\n\tat += FZN_SESSION_IDENTITY_LEN;\n\tmemcpy(out + at, lt ? initiator_prekey : responder_prekey, FZN_AGREE_PUBLIC_LEN);\n\tat += FZN_AGREE_PUBLIC_LEN;\n\tmemcpy(out + at, lt ? responder_id : initiator_id, FZN_SESSION_IDENTITY_LEN);\n\tat += FZN_SESSION_IDENTITY_LEN;\n\tmemcpy(out + at, lt ? responder_prekey : initiator_prekey, FZN_AGREE_PUBLIC_LEN);\n\tat += FZN_AGREE_PUBLIC_LEN; }\n",
		"the v2 transcript is role-ordered on purpose, and a v2 that sorted instead agreed with the KAT for as long as the vector's initiator happened to sort first; the vector's roles are the other way round now, and only a layout check can see this at all",
	),
	(
		"transcript-v2-version-is-protocol",
		"session/session.h",
		"#define FZN_SESSION_TRANSCRIPT_V2 2u",
		"#define FZN_SESSION_TRANSCRIPT_V2 9u",
		"the v2 transcript version byte is pinned against silent change",
	),
	(
		"root-label-is-protocol",
		"session/commitment.c",
		'static const char FZN_ROOT_LABEL[16] = "fuzznet-kdf-v2\\0\\0";',
		'static const char FZN_ROOT_LABEL[16] = "fuzznet-kdf-v3\\0\\0";',
		"the root derivation label is pinned against silent change",
	),
	# BATCH FOUR: GUARDS A LATER CHECK IN THE SAME FUNCTION MAY BE HIDING.
	#
	# `fzn_manifest_issue`, `fzn_revocation_issue` and `hop_sign` all open
	# their own output before signing it, which is a deliberate and good
	# thing -- it is where an encoder and its accessors would be caught
	# disagreeing. It also means every guard ABOVE that re-open is judged a
	# second time by a parser that refuses more than the guard did, so
	# deleting one can leave the return code unchanged and the sweep with
	# nothing to see.
	#
	# The three below are `issue`'s bounds on the ISSUER'S OWN STORE, as
	# distinct from the bounds `fzn_manifest_open` keeps on what a peer
	# sent. They were added the day their suite was written, because the
	# first version of that suite passed with the ceiling cut out: at an
	# `out_cap` larger than FZN_MANIFEST_MAX_LEN the re-open refuses the
	# oversized count and the guard is invisible. It is the buffer size
	# that makes the difference observable, so an entry here is only worth
	# as much as the case that feeds it -- which is the argument for
	# listing them rather than trusting the case to stay pointed.
	#
	# Checked at the other two re-open sites when this batch was written:
	# `fzn_revocation_issue` has no guard above its re-open beyond the
	# argument check its encoder repeats, and `hop_sign`'s expiry guard is
	# caught by chain_test. So this shape is one module's, not a pattern.
	(
		"manifest-issue-ceiling",
		"chain/manifest.c",
		"\t\tif (count >= FZN_MANIFEST_MAX_PAIRS)\n"
		"\t\t\treturn FZN_MANIFEST_ERR_SHAPE;\n",
		"\t\t/* sabotage */\n",
		"the ceiling on how large a manifest an issuer's own store may make",
	),
	(
		"manifest-issue-out-cap",
		"chain/manifest.c",
		"\t\tif (out_cap < FZN_MANIFEST_LEN(count + 1u))\n"
		"\t\t\treturn FZN_MANIFEST_ERR_MALFORMED;\n",
		"\t\t/* sabotage */\n",
		"the per-pair bound that stops the insertion sort leaving the buffer",
	),
	(
		"manifest-issue-dedup-skip",
		"chain/manifest.c",
		"\t\tif (duplicate)\n\t\t\tcontinue;\n",
		"\t\t/* sabotage */\n",
		"the duplicate skip, which the store's own dedup should make unreachable",
	),
	# BATCH FIVE, 2026-09-03: THE FIFTEEN SOURCES THIS TABLE HAD NEVER
	# TOUCHED.
	#
	# Batches one to four grew by shape. This one grew by ABSENCE: nineteen
	# library sources had an entry and fifteen had none, which is a list a
	# reader can compute and nobody had. Seven guards in that set turned out
	# to be unheld, each confirmed with `--probe` before a line of test was
	# written -- and three of the seven were unheld behind a test that names
	# them, which is this tree's recurring shape rather than a coincidence:
	#
	#   revocation_test.c drove the hop ceiling against a store whose `used`
	#   was zero, so the loop the ceiling guards never ran;
	#   split_test.c's two disagreeing plans were both refused by an EARLIER
	#   guard, returning the same error either way;
	#   spool_test.c asked `has` for index 6 against a one-byte bitmap, so
	#   the out-of-range read landed in the same byte.
	#
	# Each now has a case that discriminates, and each case was checked by
	# deleting the guard and watching it fail. project.md sec 53.
	(
		"rev-covers-hop-ceiling",
		"chain/revocation.c",
		"\tif (hop_count == 0 || hop_count > (size_t)FZN_CHAIN_MAX_HOPS)\n\t\treturn;\n",
		"\tif (hop_count == 0)\n\t\treturn;\n",
		"the only bound on a consumer walking a chain it parsed itself; since sec 397 it sits in the links form, which the chain form calls",
	),
	(
		"rev-entitled-only-from-ancestors",
		"chain/revocation.c",
		"\tfor (j = 0; j <= h->i; j++)\n",
		"\tfor (j = 0; j < h->hop_count; j++)\n",
		"entitlement starts at a key's FIRST grant, so a descendant may not revoke its ancestor; was rev-first-break until sec 397 rewrote the walk as a per-hop count",
	),
	(
		"split-count-agreement",
		"chunk/split.c",
		"\tif ((size_t)plan->chunks != (plan->total - 1u) / plan->chunk_size + 1u)\n"
		"\t\treturn FZN_SPLIT_ERR_MALFORMED;\n",
		"\t/* sabotage */\n",
		"the one plan check the three around it do not imply",
	),
	(
		"spool-read-cap",
		"spool/spool.c",
		"\twant = cap < FZN_BLOB_SEALED_MAX ? cap : FZN_BLOB_SEALED_MAX;\n",
		"\twant = FZN_BLOB_SEALED_MAX;\n",
		"the caller's buffer size is what bounds the write into it",
	),
	(
		"spool-has-index",
		"spool/spool.c",
		"\tif (!spool || index >= spool->leaves)\n\t\treturn 0;\n",
		"\tif (!spool)\n\t\treturn 0;\n",
		"the bound keeping bit_get inside the bitmap the caller lent",
	),
	(
		"spool-has-ceiling-is-exclusive",
		"spool/spool.c",
		"\tif (!spool || index >= spool->leaves)\n\t\treturn 0;\n",
		"\tif (!spool || index > spool->leaves)\n\t\treturn 0;\n",
		"leaf indices run 0..leaves-1, so has(index == leaves) must answer 0. spool-has-index catches deleting the bound via has(8), which > still refuses; only the endpoint index == leaves slips through >, and the has(TEST_LEAVES) check read a zero bit there until a bit past the leaves was set. sec 312",
	),
	(
		"spool-open-ceiling-is-inclusive",
		"spool/spool.c",
		"\tif (leaves > (uint64_t)FZN_SPOOL_MAX_LEAVES)",
		"\tif (leaves >= (uint64_t)FZN_SPOOL_MAX_LEAVES)",
		"a blob of exactly FZN_SPOOL_MAX_LEAVES is at the ceiling, not over it, and open admits it; >= refuses the largest blob this store will assemble. The test drives one past the ceiling, which > and >= reject alike, so only the ceiling itself holds this edge. sec 305",
	),
	(
		"spool-span-count-is-inclusive",
		"spool/spool.c",
		"\tif (count == 0u || count > SPAN_MAX_LEAVES)",
		"\tif (count == 0u || count >= SPAN_MAX_LEAVES)",
		"SPAN_MAX_LEAVES is 64, fuzzypickles' batch; a span of exactly that count is admitted and only more is refused, so >= would reject the full-size batch. Every other span placed carries four leaves, well short of the cap, so only a span of exactly SPAN_MAX_LEAVES holds this edge. sec 305",
	),
	(
		"spool-forget-reaches-the-end",
		"spool/spool.c",
		"\tif (first >= spool->leaves || count > spool->leaves - first)\n\t\treturn 0u;",
		"\tif (first >= spool->leaves || count >= spool->leaves - first)\n\t\treturn 0u;",
		"count == leaves - first is the largest valid range, forgetting to the last leaf; >= refuses it and drops nothing. place_span draws the identical bound and its end-reaching span is held, but forget's was not. sec 305",
	),
	(
		"ct-null-operand",
		"constant_time/constant_time.c",
		"\tif (!pa || !pb)\n\t\treturn len == 0;\n",
		"\t/* sabotage */\n",
		"a missing operand answers not-equal rather than crashing (caught by the crash)",
	),
	(
		"tree-cmp-reads-the-whole-id",
		"tree/tree.c",
		"\treturn memcmp(a->id, b->id, (size_t)FZN_TREE_ID_LEN);",
		"\treturn memcmp(a->id, b->id, 1u);",
		"fzn_tree_cmp orders siblings by id when their order ties; a prefix read calls two ids differing only in their last byte equal and leaves them in arrival order, so a tree renders its equal-order siblings in a machine-dependent order rather than a canonical one. The sibling-order test distinguishes ids by their first byte. sec 320",
	),
	(
		"tree-children-reads-the-whole-parent",
		"tree/tree.c",
		"\tif (memcmp(nodes[i].parent, parent,\n\t\t           (size_t)FZN_TREE_ID_LEN) != 0)",
		"\tif (memcmp(nodes[i].parent, parent, 1u) != 0)",
		"fzn_tree_children matches a node's parent against the queried one; a prefix read returns a node whose parent is one byte off the query as a child, so a node appears under a parent that did not claim it. sec 320",
	),
	(
		"tree-reachable-reads-the-whole-parent",
		"tree/tree.c",
		"\t\t\t\tif (memcmp(nodes[j].id, nodes[i].parent,\n\t\t\t\t           (size_t)FZN_TREE_ID_LEN) == 0) {",
		"\t\t\t\tif (memcmp(nodes[j].id, nodes[i].parent, 1u) == 0) {",
		"fzn_tree_reachable follows a node's parent to its id; a prefix read reaches a node whose parent is one byte off a real id, so an orphan is walked as though it were rooted. sec 320",
	),
	(
		"tree-reachable-examined",
		"tree/tree.c",
		"\tif (mark_cap < count)\n\t\treturn FZN_TREE_ERR_CAPACITY;\n\n"
		"\twalk->emitted = 0u;\n\twalk->examined = 0u;\n",
		"\tif (mark_cap < count)\n\t\treturn FZN_TREE_ERR_CAPACITY;\n\n"
		"\twalk->emitted = 0u;\n",
		"a reused walk must not report the previous call's count added to its own",
	),
	# BATCH SIX, 2026-09-03: frame/ and wire/relay.c, the two sources batch
	# five left over. Same census, same method, and one of the three unheld
	# guards here is the amplification clamp's neighbour rather than the
	# clamp itself -- which is why the clamp is listed beside them as a
	# caught control rather than left out for being obviously covered.
	(
		"relay-len-truncation",
		"wire/relay.c",
		"\tif (!frame || frame_len > UINT32_MAX)\n\t\treturn 0;\n",
		"\tif (!frame)\n\t\treturn 0;\n",
		"a size_t length above UINT32_MAX must not be truncated into the message",
	),
	(
		"relay-budget-clamp",
		"wire/relay.c",
		"\t*out = claimed < allowed ? claimed : allowed;\n",
		"\t*out = claimed;\n",
		"the clamp on a stranger's hop count, which is the amplifier if believed",
	),
	(
		"relay-hop-header-min",
		"wire/relay.c",
		"\tif (frame_len < SITU_FZN_HOP_SIZE_MAX)\n\t\treturn 0;\n",
		"",
		"KNOWN SURVIVOR: situ's generated accessor bounds-checks first (expected)",
	),
	(
		"freshness-sweep-entries",
		"frame/freshness.c",
		"\tif (!window || !window->entries)\n\t\treturn 0;\n\n\t/* The worst of the three, because this loop WRITES",
		"\tif (!window)\n\t\treturn 0;\n\n\t/* The worst of the three, because this loop WRITES",
		"a window claiming entries behind a null pointer (caught by the crash). RE-POINTED sec 229: `fzn_replay_expirable` opens with the same two lines, so the anchor stopped naming one site without anybody touching this entry -- an anchor's uniqueness is a property of the file at the moment of the edit, not of the string",
	),
	(
		"freshness-horizon-sat",
		"frame/freshness.c",
		"\treturn max_ahead > UINT64_MAX - now ? UINT64_MAX : now + max_ahead;\n",
		"\treturn now + max_ahead;\n",
		"the horizon saturates rather than wrapping, held by one assertion",
	),
	(
		"freshness-admit-corrupt",
		"frame/freshness.c",
		"\tif (window->used > window->capacity)\n\t\treturn FZN_FRESH_ERR_MALFORMED;\n",
		"",
		"a window whose fields disagree is refused rather than scanned and appended to",
	),
	# BATCH SEVEN, 2026-09-03: the trim, and the honest half of it. sec 55
	# fixed a truncated /proc read and shipped with no test, because the
	# path needs a status file past 8192 bytes and this process's own is
	# not. Extracting the logic made the LOGIC testable; the WIRING still
	# is not, and both entries below say which is which rather than one
	# entry implying the whole fix is held.
	(
		"peer-whole-lines",
		"local/peer.c",
		"\twhile (len > 0 && text[len - 1] != '\\n')\n\t\tlen--;\n",
		"",
		"the trim that makes peer.h's whole-lines precondition satisfiable",
	),
	(
		"peer-gid-max-is-inclusive",
		"local/peer.c",
		"\t\t\tif (value > 0xffffffffu)",
		"\t\t\tif (value >= 0xffffffffu)",
		"4294967295 is the largest gid a uint32 holds -- (gid_t)-1, a real value a process carries -- and the bound admits it, refusing only a run of digits too long to be a 32-bit gid. The test refuses one past it, which > and >= reject alike; only a gid of exactly the maximum holds this edge, and >= refuses it as an overflow. sec 303",
	),
	(
		"peer-linux-trim-call",
		"local/peer_linux.c",
		"\telse if (got == sizeof(status))\n\t\tgot = fzn_peer_whole_lines(status, got);\n",
		"",
		"KNOWN SURVIVOR: no test can make this process's own /proc read fill 8192 bytes",
	),
	# BATCH EIGHT, 2026-09-03: the last sources with no entry, which closes
	# the census sec 53 opened. Four of the five were caught first time and
	# are here so the table's coverage is a fact rather than an impression.
	# The fifth was not, and it was the one whose header is written around
	# it -- see the note on authz-unspelled-denies.
	(
		"sched-usable-veto",
		"sched/sched.c",
		"\tif (!link->usable)\n\t\treturn FZN_SCHED_EXCLUDED_UNUSABLE;\n",
		"",
		"a link the host has marked down is not a candidate, whatever its metrics -- the site moved into fzn_sched_excluded_by when that accessor took over the one definition of a hard constraint, and this entry stopped matching, which the verify gate said before any of it was committed -- sec 247",
	),
	(
		"authz-unspelled-denies",
		"chain/authz.c",
		"\tif (!policy.spelled)\n\t\treturn FZN_AUTHZ_DENIED;\n",
		"",
		"an unspelled policy denies -- the line authz.h opens with, unheld until 2026-09-03",
	),
	(
		"authz-origin-gate",
		"chain/authz.c",
		"\tif (!fzn_authz_origin_permitted(policy, origin))\n\t\treturn FZN_AUTHZ_DENIED;\n",
		"",
		"which origins may reach a kind at all, before any question of capability",
	),
	(
		"vocab-exact-length",
		"local/vocabulary.c",
		"\tif (rule->verb_len != verb_len)\n\t\treturn 0;\n",
		"",
		"a rule matches a whole verb, not a prefix of one -- and the check moved into `rule_names` when sec 204 gave `fzn_vocabulary_names` the same question to ask, so ONE deletion now breaks both functions, which is the point of their sharing it",
	),
	(
		"vocab-names-honours-the-same-rules",
		"local/vocabulary.c",
		"\t\tif (rule_names(&rules[i], verb, verb_len))\n\t\t\treturn 1;\n",
		"\t\tif (rules[i].verb_len == verb_len)\n\t\t\treturn 1;\n",
		"`fzn_vocabulary_names` must count exactly the rules `fzn_vocabulary_admit` obeys, or the pair contradict each other: a table of rules the module ignores would report that the policy covers a verb and is denying you -- sec 204",
	),
	(
		"random-linux-null-out",
		"session/random_linux.c",
		"\tif (!out)\n\t\treturn 0;\n",
		"",
		"the system source refuses a null buffer (caught by the crash, inherently)",
	),
	(
		"random-failure-clears-nonce",
		"session/random.c",
		"\t\tmemset(out, 0, FZN_AEAD_NONCE_LEN);\n",
		"\t\t/* sabotage */\n",
		"a failed source leaves zeroes, not most of a nonce",
	),
	# THE CANONICAL TIMING MUTATION, and the only entry in this table that
	# no assertion catches. Replacing the accumulator with an early exit
	# preserves every RESULT and destroys the property the module exists
	# for, so `secret_flow_test` passes with 10 of 10 -- measured. What
	# fails is `codegencheck`, inside `make test`, on the object code.
	#
	# It is here to hold that gate to account rather than the function: a
	# SURVIVED on some future machine would mean codegen_gate.py had
	# skipped, which it does silently for a non-x86-64, sanitized or -O0
	# object.
	(
		"ct-memeq-accumulator",
		"constant_time/constant_time.c",
		"\tfor (size_t i = 0; i < len; i++)\n\t\tdiff |= (uint8_t)(pa[i] ^ pb[i]);\n",
		"\tfor (size_t i = 0; i < len; i++)\n\t\tif (pa[i] != pb[i])\n\t\t\treturn 0;\n",
		"result-preserving, timing-destroying; caught by codegencheck alone",
	),
	# BATCH NINE, 2026-09-03: the withdrawal path. Seven guards, and three
	# of them SURVIVED when first written -- the chain walk's action check,
	# the manifest's omission of a withdrawn pair, and the deficit's
	# replication predicate. Each had a test written for it afterwards.
	# Adding a mechanism and not holding it is the shape this table exists
	# for, and it arrived in the same day's work that spent itself finding
	# it elsewhere. project.md sec 56.
	(
		"rev-covers-reads-action",
		"chain/revocation.c",
		"\t\treturn at < store->used && !store->entries[at].withdrawn;\n",
		"\t\treturn at < store->used;\n",
		"presence is not the answer once a withdrawal can replace in place",
	),
	(
		"rev-walk-reads-action",
		"chain/revocation.c",
		"\t\tif (!store->entries[e].withdrawn)\n\t\t\tlive++;\n",
		"\t\tlive++;\n",
		"the chain walk is a second reader and must read the action too",
	),
	(
		"rev-stale-copy-ignored",
		"chain/revocation.c",
		"\t\t\tif (fzn_ct_memeq(id, entry->id, FZN_REVOCATION_ID_LEN)) {\n",
		"\t\t\tif (0) {\n",
		"a re-relayed copy of a withdrawn revocation must not re-revoke",
	),
	(
		"rev-withdrawal-names-what-we-hold",
		"chain/revocation.c",
		"\t\tif (!fzn_ct_memeq(store->entries[at].id, fzn_revocation_supersedes(record),\n"
		"\t\t                  FZN_REVOCATION_ID_LEN))\n"
		"\t\t\treturn FZN_CHAIN_ERR_UNKNOWN_TARGET;\n",
		"",
		"a withdrawal of an old revocation must not undo the one that superseded it",
	),
	# `manifest-omits-withdrawn` STOOD HERE AND THE GUARD IT NAMED IS GONE,
	# deliberately: sec 57 reversed it. While an entry carried no state,
	# publishing a withdrawn pair told every receiver to revoke a pair the
	# issuer had restored; now an entry SAYS which state it is in, and
	# omitting it is what leaves every other host revoked for ever. Three
	# entries take its place, over the three things that make the state
	# safe to carry.
	#
	# `--verify` is what caught the removal, in `make style`, within a
	# minute of the guard going. That is the read-only half of this file
	# earning its place: a stale entry cannot sit in the table pretending
	# to test something.
	(
		"manifest-entry-carries-state",
		"chain/manifest.c",
		"\t\tcandidate[FZN_MANIFEST_OFF_ENTRY_STATE] =\n"
		"\t\t        e->withdrawn ? (uint8_t)FZN_MANIFEST_WITHDRAWN\n"
		"\t\t                     : (uint8_t)FZN_MANIFEST_REVOKED;\n",
		"\t\tcandidate[FZN_MANIFEST_OFF_ENTRY_STATE] = (uint8_t)FZN_MANIFEST_REVOKED;\n",
		"a withdrawn pair published as revoked undoes the withdrawal everywhere",
	),
	(
		"manifest-state-byte-validated",
		"chain/manifest.c",
		"\t    || fzn_manifest_record_fzn_manifest_validate(v) != SITU_OK)\n\t\treturn FZN_MANIFEST_ERR_SHAPE;",
		")\n\t\treturn FZN_MANIFEST_ERR_SHAPE;",
		"a third state value is refused, which is what the accessor's complement rests on",
	),
	(
		"manifest-encoder-refuses-a-third-state",
		"chain/manifest.c",
		"\tif (fzn_manifest_record_fzn_manifest_validate(v) != SITU_OK) {\n",
		"\tif (0) {\n",
		"the encoder writes a pair in a state this file does not define, bytes its own parser refuses -- sec 1365",
	),
	(
		"manifest-orders-on-the-key",
		"chain/manifest.c",
		"\treturn memcmp(a, b, FZN_MANIFEST_KEY_LEN);\n",
		"\treturn memcmp(a, b, FZN_MANIFEST_PAIR_LEN);\n",
		"one issuer has one opinion per pair; comparing the entry admits two",
	),
	(
		"manifest-version-compare-reads-the-whole-id",
		"chain/manifest.c",
		"\t\t\telse if (memcmp(mine, fzn_manifest_id(record, i),\n\t\t\t                FZN_REVOCATION_ID_LEN) != 0)",
		"\t\t\telse if (memcmp(mine, fzn_manifest_id(record, i),\n\t\t\t                1u) != 0)",
		"for a pair this host already holds a revocation for, this decides whether the manifest names the same revocation or a different one; a prefix read takes a different id for the held one, reports admit's ask row as agreed, and drops a genuine gap. manifest-orders-on-the-key pins the pair key one field over; this pins the version compare beside it. sec 301",
	),
	(
		"manifest-deficit-is-replication",
		"chain/manifest.c",
		"\t\t\telse\n"
		"\t\t\t\tahead = !(fzn_manifest_is_withdrawn(record, i) &&\n"
		"\t\t\t\t          !mine_withdrawn);\n",
		"\t\t\telse\n\t\t\t\tahead = 1;\n",
		"same record and they cleared means this host is behind, not agreed",
	),
	(
		"chain-stage-two-gate",
		"chain/chain.c",
		"\t\t\tif (fzn_manifest_pending(manifest, fzn_hop_grantor(hops[i])) > 0)\n"
		"\t\t\t\treturn FZN_CHAIN_ERR_INCOMPLETE;\n",
		"",
		"a host that knows it is behind must not answer as though it were current",
	),
	(
		"blob-tree-leaf-bound",
		"blob/blob.c",
		"\tif (tree->leaves >= FZN_BLOB_MAX_LEAVES)\n"
		"\t\treturn FZN_BLOB_ERR_FULL;\n",
		"",
		"the streaming tree refuses a leaf past its bound rather than counting on",
	),
	(
		"blob-tree-depth-bound",
		"blob/blob.c",
		"\tif (tree->depth >= FZN_BLOB_MAX_DEPTH)\n"
		"\t\treturn FZN_BLOB_ERR_FULL;\n",
		"",
		"a push onto a full stack would write past the end of the array",
	),
	# ---- the provisioning legs, sim/test/provision_test.c ----------------
	#
	# Every one of these was run by hand while the leg it belongs to was
	# written, and every one was caught. They are here because a mutation
	# run once and restored is not a guard anybody re-runs: project.md sec
	# 68 records that two of those legs existed only because an ad-hoc
	# sabotage found the first version green, which is precisely the
	# argument for keeping them.
	(
		"chain-root-is-the-pin",
		"chain/chain.c",
		"\t} else if (!fzn_ct_memeq(fzn_hop_grantor(hops[0]), root, FZN_PUBKEY_LEN)) {\n",
		"\t} else if (0) {\n",
		"a grant minted under a root this host never scanned must be refused, or anybody with a printer can provision a device",
	),
	(
		"trust-zero-root-refused",
		"trust/trust.c",
		"\t\tif (any == 0) {\n",
		"\t\tif (0) {\n",
		"an all-zero root anchors permanently to a key nobody holds, which is what a truncated or half-parsed payload carries",
	),
	(
		"trust-pin-is-not-adopt",
		"trust/trust.c",
		"\ttrust->source = source;\n",
		"\ttrust->source = FZN_TRUST_ADOPTED;\n",
		"an anchor configured out of band must not report itself adopted, or the user is told it was authenticated by nothing",
	),
	(
		"ratchet-advance-in-place",
		"ratchet/ratchet.c",
		"\tif (to == from)\n\t\treturn FZN_RATCHET_ERR_IN_PLACE;\n",
		"",
		"the unsafe caller must have no spelling: committing before verifying lets one forged datagram end a sender's delivery for ever",
	),
	(
		"relay-budget-exhausted",
		"wire/relay.c",
		"\tif (budget == 0)\n\t\treturn FZN_RELAY_ERR_EXHAUSTED;\n",
		"",
		"a frame with no budget left must not be forwarded, or a loop does not die -- which is the one thing the byte is for",
	),
	(
		"seal-hops-within-bound",
		"wire/seal.c",
		"\tif (what->hops > FZN_RELAY_MAX_HOPS)\n\t\treturn FZN_SEAL_ERR_MALFORMED;\n",
		"",
		"the hop count must stay inside 0..8, which is half of fuzzypickles' frame-format discriminator at offset 1",
	),
	(
		"spool-place-verifies",
		"spool/spool.c",
		"\tif (fzn_blob_proof_verify(hash, leaf_hash, index, spool->leaves, proof, proof_len,\n\t                          spool->root) != FZN_BLOB_OK)\n\t\treturn FZN_SPOOL_ERR_UNVERIFIED;\n",
		"",
		"a store that writes whatever it is handed is a store an attacker fills",
	),
	(
		"persist-pinned-anchor-refused",
		"persist/persist.c",
		"\t\tif (fzn_trust_pin(out, root) != FZN_TRUST_OK)\n\t\t\treturn FZN_PERSIST_ERR_SHAPE;\n",
		"\t\t(void)fzn_trust_pin(out, root);\n",
		"a stored anchor whose root is unusable must not restore, or a host back from a tampered file is anchored to a key nobody holds",
	),
	(
		"sync-offer-unmentioned",
		"record/sync.c",
		"\t\t\tplan->unknown_issuers++;\n\t\t\tcontinue;\n\t\t}\n\n\t\tadd_range(journal->entries[i].issuer, journal->entries[i].stream, t->received,\n",
		"\t\t\tplan->unknown_issuers++;\n\t\t\tadd_range(journal->entries[i].issuer,\n\t\t\t          journal->entries[i].stream, 0u,\n\t\t\t          journal->entries[i].received, max_per_request, out,\n\t\t\t          out_cap, plan);\n\t\t\tcontinue;\n\t\t}\n\n\t\tadd_range(journal->entries[i].issuer, journal->entries[i].stream, t->received,\n",
		"a stream the peer did not mention must be counted and never offered: offering from zero makes the cheapest message the amplifier",
	),
	(
		"sync-digest-capacity-is-inclusive",
		"record/sync.c",
		"!out || journal->used > journal->capacity)",
		"!out || journal->used >= journal->capacity)",
		"a journal filled to exactly capacity is the ordinary state of a busy host and must still digest every position it holds. used == capacity is the endpoint the digest tests never reached (they follow two issuers into a four-entry journal), so > could tighten to >= and leave a full host silent -- never advertising a position, so never learning it is behind and never syncing. sec 313",
	),
	(
		"disclose-leaf-covers-the-salt",
		"disclose/disclose.c",
		"\tif (fzn_blob_leaf_hash(hash, committed, committed_len, out) != FZN_BLOB_OK)\n",
		"\tif (fzn_blob_leaf_hash(hash, committed + FZN_DISCLOSE_SALT_LEN,\n"
		"\t                       committed_len - FZN_DISCLOSE_SALT_LEN, out) != FZN_BLOB_OK)\n",
		"a leaf that hashes the field without its salt is searchable from the root, so the construction reveals exactly what it withholds and still verifies",
	),
	(
		"disclose-verify-before-handing-back",
		"disclose/disclose.c",
		"\tif (fzn_blob_proof_verify(hash, leaf, index, field_count, siblings, sibling_count,\n"
		"\t                          root) != FZN_BLOB_OK)\n"
		"\t\treturn FZN_DISCLOSE_ERR_PROOF;\n\n"
		"\treturn fzn_disclose_field(committed, committed_len, field_out, field_len_out);\n",
		"\t(void)fzn_disclose_field(committed, committed_len, field_out, field_len_out);\n"
		"\tif (fzn_blob_proof_verify(hash, leaf, index, field_count, siblings, sibling_count,\n"
		"\t                          root) != FZN_BLOB_OK)\n"
		"\t\treturn FZN_DISCLOSE_ERR_PROOF;\n\n"
		"\treturn FZN_DISCLOSE_OK;\n",
		"a caller that reads the field without reading the status must not be handed one the proof never covered",
	),
	(
		"seal-aead-refusal-read",
		"wire/seal.c",
		"\t\tif (!aead->seal(aead->ctx, key, situ_fzn_head_nonce_ptr(hv),\n"
		"\t\t                frame + covered_at, head_len,\n"
		"\t\t                frame + covered_at + head_len, covered_len - head_len,\n"
		"\t\t                tag))\n"
		"\t\t\treturn FZN_SEAL_ERR_AEAD;\n",
		"\t\t(void)aead->seal(aead->ctx, key, situ_fzn_head_nonce_ptr(hv),\n"
		"\t\t                 frame + covered_at, head_len,\n"
		"\t\t                 frame + covered_at + head_len, covered_len - head_len,\n"
		"\t\t                 tag);\n",
		"the seal is in place, so a backend that refuses and is not heard leaves the payload and the capability on the wire in the clear under a finalised tag",
	),
	(
		"blob-seal-refusal-wipes",
		"blob/blob.c",
		"\t\tfzn_wipe(out, plain_len + FZN_BLOB_LEAF_OVERHEAD);\n",
		"",
		"a refused leaf seal must not leave the plaintext in the caller's buffer, because a sealed leaf is what a seeder hands to strangers",
	),
	(
		"service-namespace-mandatory",
		"chain/service.c",
		"\tfzn_put_be32(input + at, service);\n",
		"\tfzn_put_be32(input + at, 0u);\n",
		"the service must be inside the derivation or a capability minted for one subsystem authorises every other, which is the whole of what sec 129 made mandatory",
	),
	(
		"service-product-filters",
		"chain/service.c",
		"\tfzn_put_be32(input + at, product);\n",
		"\tfzn_put_be32(input + at, 0u);\n",
		"drop the product and every product-scoped capability equals the see-everything one, so the optional filter silently admits every project's records",
	),
	(
		"service-name-separates",
		"chain/service.c",
		"\tat += name_len;\n",
		"\tat += 0u;\n",
		"the consumer's own name is where a verb lives, so dropping it collapses read and write into one capability",
	),
	(
		"service-wildcard-not-a-subject",
		"chain/service.c",
		"\tif (product == FZN_PRODUCT_ANY)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n",
		"\tif (0)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n",
		"a check whose subject is every-product asks whether a holder may see all of them, and answering it rather than refusing is how a scoped grant reads as a wildcard",
	),
	(
		"stream-carries-product",
		"chain/service.c",
		"\t*out = (product << FZN_STREAM_PRODUCT_SHIFT) | index;\n",
		"\t*out = index;\n",
		"a stream must carry its product or two products share one, which is authorised correctly and syncs into the permanent journal wedge sec 129 describes",
	),
	(
		"stream-product-recovered",
		"chain/service.c",
		"\treturn stream >> FZN_STREAM_PRODUCT_SHIFT;\n",
		"\treturn FZN_PRODUCT_NONE;\n",
		"recovering the product from the stream is what ties the capability check to a signed field, so a receiver that cannot read it back is trusting something a sender chose",
	),
	(
		"stream-refuses-none",
		"chain/service.c",
		"\tif (product == FZN_PRODUCT_NONE || product > FZN_PRODUCT_MAX)\n",
		"\tif (product > FZN_PRODUCT_MAX)\n",
		"nobody's records have no stream, and an unspelled product reaching the derivation would put them in fuzznet's own space",
	),
	(
		"stream-refuses-wildcard",
		"chain/service.c",
		"\tif (product == FZN_PRODUCT_NONE || product > FZN_PRODUCT_MAX)\n",
		"\tif (product == FZN_PRODUCT_NONE)\n",
		"everybody's records are not a place bytes go, so the wildcard must not derive a stream that a real product could later be assigned",
	),
	(
		"cap-product-bounded",
		"chain/service.c",
		"\tif (product > FZN_PRODUCT_MAX && product != FZN_PRODUCT_ANY)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n",
		"\tif (0)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n",
		"a capability for a product no stream can carry corresponds to no record anybody can send, which is a bug rather than a narrower grant",
	),
	# Two the fuzz harness earned (sec 278): `service_test` derives "read",
	# "write" and "" -- names that differ in their first byte -- so neither
	# a padded input nor a name hashed in part is visible to it.
	(
		"service-length-hashed",
		"chain/service.c",
		"\tif (!hash->hash(hash->ctx, derived, sizeof(derived), input, at))\n",
		"\tmemset(input + at, 0, sizeof(input) - at);\n\tif (!hash->hash(hash->ctx, derived, sizeof(derived), input, sizeof(input)))\n",
		"a derivation that pads its input and hashes the padding makes a name and the same name plus a zero byte one capability; only the fuzz harness's names carry zeros",
	),
	(
		"service-name-hashed-whole",
		"chain/service.c",
		"\t\tmemcpy(input + at, name, name_len);\n\tat += name_len;\n",
		"\t\tmemcpy(input + at, name, name_len > 4u ? 4u : name_len);\n\tat += name_len > 4u ? 4u : name_len;\n",
		"a name hashed in part makes every name sharing that prefix one capability; the fixed names in `service_test` differ before the cut",
	),
	(
		"claim-broken-backend-is-not-contention",
		"claim/claim.c",
		"\treturn held ? FZN_CLAIM_ERR_HELD : FZN_CLAIM_ERR_BACKEND;\n",
		"\treturn FZN_CLAIM_ERR_HELD;\n",
		"a store that cannot arbitrate ownership at all must not look like a busy one, or a caller waits for ever for an owner that does not exist",
	),
	(
		"claim-failed-release-gives-up",
		"claim/claim.c",
		"\tclaim->held = 0;\n\tif (!claim->ops->release(",
		"\tif (!claim->ops->release(",
		"a process that believes it still owns state the kernel may have handed on is the one way this design desynchronises a ratchet, so a failed release must still give up ownership",
	),
	(
		"claim-held-is-total",
		"claim/claim.c",
		"\tif (!claim || !claim->ops)\n\t\treturn 0;\n\treturn claim->held;\n",
		"\treturn claim->held;\n",
		"a process that does not know whether it is the owner is not the owner, and sec 132's self-submit deadlock is prevented by this answer being right",
	),
	(
		"store-placement-checked",
		"record/store.c",
		"\tif (memcmp(fzn_record_issuer(record), issuer, FZN_PUBKEY_LEN) != 0\n\t    || fzn_record_stream(record) != stream || fzn_record_seq(record) != seq) {\n",
		"\tif (0) {\n",
		"a store several processes share is safe only because a reader checks what it got, and a misplaced record may be perfectly well signed -- so no signature check further up would catch it",
	),
	(
		"store-placement-issuer-half",
		"record/store.c",
		"\tif (memcmp(fzn_record_issuer(record), issuer, FZN_PUBKEY_LEN) != 0\n\t    || fzn_record_stream(record) != stream || fzn_record_seq(record) != seq) {\n",
		"\tif (fzn_record_stream(record) != stream || fzn_record_seq(record) != seq) {\n",
		"the issuer is a third of the address, and dropping it hands one issuer's record back as another's at the same stream and sequence",
	),
	(
		"store-placement-reads-the-whole-issuer",
		"record/store.c",
		"\tif (memcmp(fzn_record_issuer(record), issuer, FZN_PUBKEY_LEN) != 0",
		"\tif (memcmp(fzn_record_issuer(record), issuer, 1u) != 0",
		"the placement check must read the WHOLE issuer, not a prefix: a record from an issuer agreeing on every byte but the last, at the right stream and sequence, is otherwise handed back as this issuer's. store-placement-issuer-half deletes the term and a first-byte-different issuer catches that; only a last-byte near miss holds the whole read. sec 302",
	),
	(
		"store-absent-is-not-backend",
		"record/store.c",
		"\t\treturn found ? FZN_RECORD_STORE_ERR_BACKEND : FZN_RECORD_STORE_ERR_ABSENT;\n",
		"\t\treturn FZN_RECORD_STORE_ERR_ABSENT;\n",
		"a broken store reported as an empty one makes a reader refetch the world rather than report that its store is unusable",
	),
	(
		"store-file-crash-order",
		"record/store_file.c",
		"\tif (!FZN_FAULT_WRITE(len + sizeof(prefix)) || pwrite(fd, bytes, len, at + 2) != (ssize_t)len)\n\t\treturn 0;\n\t/* A FAULT TEST'S POWER CUT, `fault/fault.h`, in the gap above. */\n\tFZN_FAULT_POINT(\"record.body\");\n\tfzn_put_be16(prefix, (uint16_t)len);\n\tif (pwrite(fd, prefix, sizeof(prefix), at) != (ssize_t)sizeof(prefix))\n\t\treturn 0;\n",
		"\tfzn_put_be16(prefix, (uint16_t)len);\n\tif (pwrite(fd, prefix, sizeof(prefix), at) != (ssize_t)sizeof(prefix))\n\t\treturn 0;\n\tif (!FZN_FAULT_WRITE(len + sizeof(prefix)) || pwrite(fd, bytes, len, at + 2) != (ssize_t)len)\n\t\treturn 0;\n\t/* A FAULT TEST'S POWER CUT, `fault/fault.h`, in the gap above. */\n\tFZN_FAULT_POINT(\"record.body\");\n",
		"the length is written after the record so a process that dies between them leaves the slot absent; the other order leaves a length promising bytes that were never stored",
	),
	(
		"store-file-seq-bound-get",
		"record/store_file.c",
		"\tif (seq == 0u || seq > MAX_SEQ)\n\t\treturn 0;\n\n\tfd = stream_fd(file, issuer, stream, 0);\n",
		"\tif (seq == 0u)\n\t\treturn 0;\n\n\tfd = stream_fd(file, issuer, stream, 0);\n",
		"a slot offset is (seq-1)*670 in unsigned arithmetic and 670 is even, so a sequence of 2^63+1 wraps to offset zero and would be answered from slot one",
	),
	(
		"store-file-seq-bound-put",
		"record/store_file.c",
		"\tif (seq == 0u || seq > MAX_SEQ)\n\t\treturn 0;\n\n\tfd = stream_fd(file, issuer, stream, 1);\n\tif (fd < 0)\n\t\treturn 0;\n",
		"\tif (seq == 0u)\n\t\treturn 0;\n\n\tfd = stream_fd(file, issuer, stream, 1);\n\tif (fd < 0)\n\t\treturn 0;\n",
		"the writing side of the same wrap is the worse half: a wrapping get reads the wrong record and a wrapping put destroys the right one",
	),
	(
		"store-file-cache-identity",
		"record/store_file.c",
		"\tif (file->cached && file->stream == stream\n\t    && memcmp(file->issuer, issuer, FZN_PUBKEY_LEN) == 0 && (!writing || !file->read_only))\n\t\treturn file->fd;\n",
		"\tif (file->cached)\n\t\treturn file->fd;\n",
		"one stream's descriptor is cached so a replay does not reopen per record, and a cache that does not check whose file it holds answers one issuer's request from another's",
	),
	(
		"store-file-cache-reads-the-whole-issuer",
		"record/store_file.c",
		"\t    && memcmp(file->issuer, issuer, FZN_PUBKEY_LEN) == 0 && (!writing || !file->read_only))\n\t\treturn file->fd;",
		"\t    && memcmp(file->issuer, issuer, 1u) == 0 && (!writing || !file->read_only))\n\t\treturn file->fd;",
		"the cache must match the WHOLE issuer: a prefix compare hands back one issuer's descriptor for a near twin, so one issuer's records are read from and written to another's file. store-file-cache-identity drops the check and a first-byte-different issuer catches that; only a last-byte near miss holds the whole read. sec 302",
	),
	(
		"store-file-dir-bound",
		"record/store_file.c",
		"\tif (len + FZN_RECORD_STORE_FILE_NAME_LEN > sizeof(file->dir))\n\t\treturn NULL;\n",
		"\tif (0)\n\t\treturn NULL;\n",
		"a truncated path is not a shorter path: a directory long enough to cut the issuer off puts several issuers' records in one file, each overwriting the last",
	),
	(
		"peer-print-two-denials-differ",
		"cli/peer_print.c",
		"\tput_str(s, named ? \"denied -- the policy reserves this verb to a group this peer \"\n\t                   \"does not hold\"\n\t                 : \"denied -- no rule names this verb, so the policy does not \"\n\t                   \"cover it\");\n",
		"\tput_str(s, \"denied\");\n",
		"a verb the policy does not cover and a verb it reserves to another group are a configuration finding and an access decision, and reporting both as `denied` sends an operator to the wrong half of the system -- sec 204",
	),
	(
		"peer-print-escapes-a-hostile-verb",
		"cli/peer_print.c",
		"\t\tif (c >= 0x20u && c < 0x7fu && c != '\"' && c != '\\\\') {\n",
		"\t\tif (1) {\n",
		"a verb is bytes a stranger chose, so a newline in one reaches the log unescaped and lets a peer that cannot run a command forge the record saying somebody did -- sec 204",
	),
	(
		"peer-view-unreadable-is-not-empty",
		"gui/peer_view.cpp",
		"\tif (!peer->groups_known) {\n",
		"\tif (0) {\n",
		"an unreadable group list and a genuinely empty one both draw as an empty widget, which is peer.h's whole subject arriving at the last inch -- sec 204",
	),
	(
		"peer-view-unknown-is-not-a-denial",
		"gui/peer_view.cpp",
		"\treturn QStringLiteral(\"cannot tell\");\n",
		"\treturn QStringLiteral(\"denied\");\n",
		"the tri-state exists so `could not tell` cannot be read as `no`; rendering them as one word undoes a whole module at the point a person reads it -- sec 204",
	),
	(
		"log-eviction-names-the-record",
		"log/log.c",
		"\"log/stream\", FLOG_INFO,\n",
		"\"log/stream\", FLOG_WARN,\n",
		"eviction is this log's NORMAL condition rather than a failure -- a log that refused once full would stop recording exactly when something interesting started happening -- so reporting it as a problem is wrong about the design rather than merely noisy, and the count `dropped` already exists for the health number -- sec 217",
	),
	(
		"ledger-unreadable-is-said-at-all",
		"record/ledger.c",
		"\t\treturn 0;\n\n\t/*\n\t * SAID HERE RATHER THAN AT THE THREE CALLERS",
		"\t\treturn 0;\n\treturn 1;\n\n\t/*\n\t * SAID HERE RATHER THAN AT THE THREE CALLERS",
		"the readers have NO error channel -- `fzn_ledger_confirmed` returns a version and `fzn_ledger_count` a count, so an unscannable table answers zero, which is what an honest `never heard of this peer` answers; the line is the only way the condition is expressible at all -- sec 218",
	),
	(
		"ledger-unreadable-is-an-error",
		"record/ledger.c",
		"FLOG_ERR,\n\t           \"ledger cannot be scanned",
		"FLOG_INFO,\n\t           \"ledger cannot be scanned",
		"a broken invariant in caller-owned memory is not informational: every read now answers as if nothing were confirmed, and nothing recovers without the caller fixing the struct -- sec 218",
	),
	(
		"ledger-stale-says-how-far",
		"record/ledger.c",
		"(unsigned long long)(ledger->entries[at].version - version),\n",
		"(unsigned long long)version,\n",
		"one reordered datagram and a peer whose view has fallen a long way behind return the SAME value, so the distance is the whole content the line adds to FZN_LEDGER_ERR_STALE -- sec 218",
	),
	# BATCH TWENTY-THREE, 2026-09-09: the clamp on the one field outside the
	# authenticated region. project.md sec 233.
	(
		"manifest-state-is-read-back",
		"chain/manifest.h",
		"\treturn rec.base[FZN_MANIFEST_OFF_PAIRS + FZN_MANIFEST_PAIR_LEN * i +\n\t                FZN_MANIFEST_OFF_ENTRY_STATE] == (uint8_t)FZN_MANIFEST_WITHDRAWN;\n",
		"\t(void)i;\n\treturn 0;\n",
		"a field the decoder drops is invisible to a model that reaches the module through the same accessors, so the byte comparison is what sees it WITHOUT somebody having written a case for that field -- manifest_test happens to cover this one and runs first, and mutation cannot ask the question at all because the state byte is inside the signed range -- sec 234",
	),
	(
		"revocation-supersedes-is-read-back",
		"chain/revocation.h",
		"\treturn rec.base + FZN_REV_OFF_SUPERSEDES;\n",
		"\treturn rec.base + FZN_REV_OFF_ISSUER;\n",
		"an accessor wired to the wrong field hands the model a record whose bytes it never sees, so re-encoding what the decoder returned is what asks whether the two agree -- revocation_test has carried that property on one fixture since 75865bc and catches this first, and what the harness adds is the population it holds over rather than the property itself -- sec 234",
	),
	(
		"record-kind-is-its-own-field",
		"record/record.h",
		"\treturn fzn_get_be32(r.base + FZN_RECORD_OFF_KIND);\n",
		"\treturn fzn_get_be32(r.base + FZN_RECORD_OFF_STREAM);\n",
		"record.h warns that `stream` and `kind` are both uint32 and swap at a call site with nothing to say so, and record_fuzz's PROPERTY 2 says a wrong offset shows in the bytes -- nothing in this file had ever been sabotaged, so that property had never been seen to fail, which sec 52 says is the same as not having it -- sec 234",
	),
	(
		"authz-requires-is-guarded",
		"chain/authz.h",
		"\tpolicy.guarded = 1;\n",
		"\tpolicy.guarded = 0;\n",
		"a policy built by fzn_authz_requires that reports itself UNGUARDED is the failure this header is written against -- its own comment calls an unguarded default the one that never fails and silently retires the check, and the whole point of the constructor is that unguarded has to be asked for by name -- sec 234",
	),
	(
		"get-be16-is-big-endian",
		"wire/bytes.h",
		"\treturn (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);\n",
		"\treturn (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);\n",
		"every length and every counter on this wire is big-endian and this is where six of them are read, so an accessor that agrees with its own writer and with nobody else's is a format nobody can interoperate with -- the header holding it had no entry until the census learned to read headers -- sec 234",
	),
	# BATCH TWENTY-FIVE, 2026-09-09: the bound that binds before the capacity
	# does. project.md sec 235.
	(
		"held-by-counts-handed-slots",
		"chunk/reassembly.c",
		"\t\tif (slot->live && memcmp(slot->sender, sender, FZN_SENDER_LEN) == 0)\n",
		"\t\tif (slot->live && !slot->handed\n\t\t    && memcmp(slot->sender, sender, FZN_SENDER_LEN) == 0)\n",
		"a handed slot is live until released, so a count that skips it is SMALLER than the one the quota enforces -- which is the natural reading of the walk and the whole reason fzn_reasm_held_by exists rather than being three lines in a consumer -- sec 235",
	),
	(
		"reasm-quota-is-asked",
		"cli/reasm_print.c",
		"\t\t\tsaid = c.capped ? FZN_REASM_LINE_QUOTA : FZN_REASM_LINE_HOLDING;\n",
		"\t\t\tsaid = FZN_REASM_LINE_HOLDING;\n",
		"a table with room reports HOLDING while a sender at per_sender_max has its chunks dropped, and HOLDING is true -- the sender being refused is simply not in the sentence, which is the same shape as a full replay window that does not look like an emergency -- sec 235",
	),
	(
		"reasm-quota-counts-senders-once",
		"cli/reasm_print.c",
		"\t\tif (earlier->live\n\t\t    && memcmp(earlier->sender, table->partials[at].sender, FZN_SENDER_LEN) == 0)\n\t\t\treturn 0;\n",
		"\t\tif (earlier->live\n\t\t    && memcmp(earlier->sender, table->partials[at].sender, FZN_SENDER_LEN) == 0)\n\t\t\treturn 1;\n",
		"one sender holding three slots is one peer being refused and not three, so a census counting slots inflates the number of peers this bound is turning away -- the printer's fixture needed a third slot before the question could be asked at all -- sec 235",
	),
	# Two expiry boundaries from reassembly_test's deadline case (sec 283).
	# A slot is dead AT its deadline, not a tick after; every other expiry
	# case sweeps well past it, and reassembly_fuzz fixes `now`.
	(
		"reassembly-reap-at-the-deadline",
		"chunk/reassembly.c",
		"slot->live && !slot->handed && slot->expires_at <= now",
		"slot->live && !slot->handed && slot->expires_at < now",
		"a slot is reclaimed AT its deadline, not a tick after; weakened to < it outlives its deadline by one tick, held only by a sweep that lands exactly on it",
	),
	(
		"reassembly-accept-at-the-deadline",
		"chunk/reassembly.c",
		"\tif (expires_at != 0 && expires_at <= now)\n\t\treturn FZN_REASM_ERR_EXPIRED;",
		"\tif (expires_at != 0 && expires_at < now)\n\t\treturn FZN_REASM_ERR_EXPIRED;",
		"a chunk whose expiry equals the clock is already dead and must not cost a slot; the same boundary as the reap, at accept",
	),
	(
		"expire-separates-loss-from-abandonment",
		"chunk/reassembly.c",
		"\t\t\tif (slot->arrived > 1u)\n",
		"\t\t\tif (slot->arrived > 0u)\n",
		"a sender that spoke once and stopped is ordinary loss and a transfer this host gave up on mid-flight is the symptom of a max_hold below the arrival time -- reported at one severity they are indistinguishable to anybody filtering, which is the only thing a log level is for -- sec 236",
	),
	(
		"scrub-says-which-cell-rotted",
		"spool/scrub.c",
		"\t\t\t\t          (unsigned long long)cell, (unsigned long long)len,\n",
		"\t\t\t\t          (unsigned long long)first, (unsigned long long)len,\n",
		"out_dropped already says how many and may be NULL; the index is the only thing that says WHICH, and clustered failures are a region of a disk going while scattered ones are something else -- a line without it is the count again in words -- sec 238",
	),
	(
		"scrub-progress-reads-the-bitmap",
		"spool/scrub.c",
		"\t\tif (bit_get(scrub->sealed, cell))\n\t\t\tn++;\n",
		"\t\tif (cell < scrub->cells)\n\t\t\tn++;\n",
		"an answer that counts cells rather than reading their seals is the running total a consumer already had, and it is right until a cell is repaired -- which is to say right until the module does the thing it exists for and wrong from then on -- sec 239",
	),
	(
		"scrub-open-cells-is-inclusive",
		"spool/scrub.c",
		"\tif (cells < need || sealed_len < FZN_SCRUB_SEALED_LEN(need))",
		"\tif (cells <= need || sealed_len < FZN_SCRUB_SEALED_LEN(need))",
		"a roots array of exactly fzn_scrub_cells(leaves) is the frugal, correct size and must open. The guard sweep drives one cell short; the exact fit was unbuilt, every fixture over-provisioning with FZN_SCRUB_MAX_CELLS, so < could tighten to <= and refuse a buffer sized to precisely its need. sec 311",
	),
	(
		"scrub-open-sealed-is-inclusive",
		"spool/scrub.c",
		"\tif (cells < need || sealed_len < FZN_SCRUB_SEALED_LEN(need))",
		"\tif (cells < need || sealed_len <= FZN_SCRUB_SEALED_LEN(need))",
		"a seal bitmap of exactly FZN_SCRUB_SEALED_LEN(need) bytes holds one bit per cell and must open. The sweep drives a zero-length bitmap; the exact fit was unbuilt, so < could tighten to <= and refuse a bitmap sized to precisely its grid. sec 311",
	),
	# BATCH TWENTY-SIX, 2026-09-09: the detector's own two halves.
	# project.md sec 242.
	(
		"scrub-detects-a-changed-cell",
		"spool/scrub.c",
		"\t\t\tif (memcmp(root, scrub->roots + cell * FZN_BLOB_HASH_LEN,\n\t\t\t           FZN_BLOB_HASH_LEN) != 0) {\n",
		"\t\t\tif (memcmp(root, scrub->roots + cell * FZN_BLOB_HASH_LEN,\n\t\t\t           FZN_BLOB_HASH_LEN) == 0) {\n",
		"the comparison IS the module: inverted, a host keeps every cell whose bytes changed and re-fetches every cell that was fine, and the only outward sign is a want-list that never empties -- scrub_fuzz asks it of arbitrary corruptions rather than of one flipped bit -- sec 242",
	),
	(
		"scrub-returns-the-leaves-it-drops",
		"spool/scrub.c",
		"\t\t\t\t(void)fzn_spool_forget(scrub->spool, first, len);\n",
		"\t\t\t\t(void)first;\n",
		"clearing the seal without returning the leaves leaves the spool claiming bytes the reference no longer matches, and scrub.h calls the forget the whole of repair -- detection without it is a scrub that notices and does nothing -- sec 242",
	),
	# BATCH TWENTY-SEVEN, 2026-09-10: the ratchet's bookkeeping, and the one
	# refusal that lands after the work starts. project.md sec 245.
	(
		"ratchet-jump-counts-every-step",
		"ratchet/ratchet.c",
		"\tfor (i = 0; i < jump; i++) {\n",
		"\tfor (i = 0; i + 1u < jump; i++) {\n",
		"a chain one derivation short of where it should be hands every later message a key nobody can open, and the two sides agree with themselves throughout -- only stepping one at a time as an oracle sees it -- sec 245",
	),
	(
		"ratchet-dropped-is-counted",
		"ratchet/ratchet.c",
		"\t\t\t} else {\n\t\t\t\tlost++;\n\t\t\t}\n",
		"\t\t\t} else {\n\t\t\t\t(void)0;\n\t\t\t}\n",
		"a caller that asked for fewer skipped keys than there were must be told rather than left to infer it from a count that stopped short, which is the shape ratchet.h takes from fzn_manifest_deficit -- silently, the keys for those sequences are gone and nothing said so -- sec 245",
	),
	(
		"ratchet-writes-the-destination-last",
		"ratchet/ratchet.c",
		"\twork = *from;\n",
		"\twork = *from;\n\t*to = work;\n",
		"a refusal part-way through must not leave a caller holding a position that is neither the old one nor a usable new one -- and this SURVIVED 2000 cases of ratchet_fuzz until that harness learned to fail a hash mid-jump, because a behind target and a jump past the bound both return before the module touches anything -- sec 245",
	),
	(
		"sched-cost-saturates",
		"sched/sched.c",
		"\treturn a > UINT64_MAX - b ? UINT64_MAX : a + b;\n",
		"\treturn a + b;\n",
		"this module's one recorded defect: a wrapped sum made a link declaring metric and latency both at 4294967295 cost ZERO under a heavy weight, so the worst link available was chosen consistently and looked deliberate -- widening the multiplies was not enough because the sum was a bare plus -- sec 246",
	),
	(
		"sched-ties-go-to-the-lowest-index",
		"sched/sched.c",
		"\t\tif (!found || cost < best_cost) {\n",
		"\t\tif (!found || cost <= best_cost) {\n",
		"a scheduler whose choice wandered between identical candidates would make a network's behaviour unreproducible for no gain, which is sched.h's own reason for the rule -- and every fixture in sched_test.c selects over a PAIR, where a three-way tie cannot be expressed -- sec 246",
	),
	(
		"sched-filter-is-not-a-penalty",
		"sched/sched.c",
		"\t\tif (!fzn_sched_admits(&links[i], wanted))\n\t\t\tcontinue;\n",
		"\t\tif (0 && !fzn_sched_admits(&links[i], wanted))\n\t\t\tcontinue;\n",
		"scoring a link that fails a hard constraint rather than skipping it lets a large enough weight elsewhere bring it back, which is the wrong kind of helpful this module refuses -- a voice class would be handed a link it had ruled out -- sec 246",
	),
	(
		"sched-print-has-no-fix-to-name",
		"cli/sched_print.c",
		"\tif (kinds > 1u)\n\t\treturn FZN_SCHED_LINE_NO_SINGLE_FIX;\n",
		"\tif (kinds > 2u)\n\t\treturn FZN_SCHED_LINE_NO_SINGLE_FIX;\n",
		"links excluded for DIFFERENT reasons have no single fix, and a line naming any one bound sends a reader to change the thing that cannot help -- every other state here points at a field and this one exists to say that pointing would be wrong -- sec 247",
	),
	(
		"sched-print-blames-the-links-not-the-class",
		"cli/sched_print.c",
		"\tif (kinds == 0u)\n\t\treturn FZN_SCHED_LINE_NOTHING_UP;\n",
		"\tif (kinds == 0u && c->down == 0u)\n\t\treturn FZN_SCHED_LINE_NOTHING_UP;\n",
		"a table of dead links excludes every class there is, so telling somebody to raise a latency bound sends them to change the one thing that cannot help -- the state has to outrank the constraints or a down table reads as a class problem -- sec 247",
	),
	(
		"sched-print-does-not-vouch-for-a-choice",
		"cli/sched_print.c",
		"\t\tif (err == FZN_SCHED_OK && chosen < link_count\n\t\t    && fzn_sched_admits(&links[chosen], wanted)) {\n",
		"\t\tif (err == FZN_SCHED_OK && chosen < link_count) {\n",
		"an OK naming a link the class excludes is either a caller pairing an answer with the wrong table or a selection this module would not have made, and describing it as a choice puts the printer's name behind it -- sec 247",
	),
	(
		"sched-view-names-the-carrier",
		"gui/sched_view.cpp",
		"\t\tif (state_ == CARRIED && i == chosen)\n\t\t\treason = QStringLiteral(\"CARRYING\");\n\t\telse\n\t\t\treason = reason_for(links[i], *wanted);\n",
		"\t\treason = reason_for(links[i], *wanted);\n",
		"on a table where three links qualify, a reader has to see which one is carrying the traffic without comparing costs by eye -- rows that all say `qualifies` leave the choice to be inferred from the summary and the arithmetic -- sec 248",
	),
	(
		"sched-view-shows-the-printers-line",
		"gui/sched_view.cpp",
		"\tsummary_->setText(QString::fromLatin1(line).trimmed());\n",
		"\tsummary_->setText(QStringLiteral(\"a link was considered\"));\n",
		"sec 193: the verdict is the printer's to state and a widget composing its own is a second wording to keep in step -- the two drift and the screen is the copy nobody re-reads -- sec 248",
	),
	# BATCH TWENTY-EIGHT, 2026-09-10: the anchoring table, walked whole.
	# project.md sec 250.
	(
		"trust-only-a-pin-replaces-a-self-root",
		"trust/trust.c",
		"\t\tif (!(trust->source == FZN_TRUST_SELF && source == FZN_TRUST_PINNED)) {\n",
		"\t\tif (!(trust->source == FZN_TRUST_SELF)) {\n",
		"widening the join to any source is what re-opens the window a self-root closes: a node trusting itself for want of anybody else could be taken by whoever answers first, which trust.h calls the whole point of the asymmetry -- caught at [self(1) adopt(0)] -- sec 250",
	),
	(
		"trust-the-same-key-is-an-echo",
		"trust/trust.c",
		"\t\tif (fzn_ct_memeq(trust->root, root, FZN_PUBKEY_LEN))\n\t\t\treturn FZN_TRUST_ERR_UNCHANGED;\n",
		"",
		"a join repeated or a bundle delivered twice is an echo and not a fault, and a consumer telling a user its trust was attacked when the same root arrived again is the alarm nobody will read the second time -- caught at [pin(0) pin(0)] -- sec 250",
	),
	(
		"claim-print-does-not-alarm-on-the-normal-case",
		"cli/claim_print.c",
		"\t\tput_str(s, \"another process of this identity owns its mutable state, which \"\n",
		"\t\tput_str(s, \"PROBLEM -- the identity is locked by another process, which \"\n",
		"claim.h calls FZN_CLAIM_ERR_HELD an answer rather than a fault and the expected result for every process but one, so a line that alarms on it alarms a person about a host that is fine -- and it is the line most consumers will show most often -- sec 251",
	),
	(
		"claim-print-separates-broken-from-busy",
		"cli/claim_print.c",
		"\t\tcase FZN_CLAIM_ERR_BACKEND:\n\t\t\tsaid = FZN_CLAIM_LINE_UNARBITRATED;\n",
		"\t\tcase FZN_CLAIM_ERR_BACKEND:\n\t\t\tsaid = FZN_CLAIM_LINE_ELSEWHERE;\n",
		"a host that cannot arbitrate ownership at all is a broken store and a host whose claim is held is a working one, which claim.h keeps apart because they want different responses -- collapsed, the unusable store reads as the ordinary case and nobody is sent to look -- sec 251",
	),
	(
		"prekey-print-announces-a-rollback",
		"cli/prekey_print.c",
		"\t\tput_str(s, \"ATTENTION -- an older prekey for this peer was replayed and \"\n",
		"\t\tput_str(s, \"refused -- an older prekey for this peer was replayed and \"\n",
		"prekey.h says of this code that it exists because it is the one an operator has to see: a real, correctly signed, older record replayed, and if that key has since leaked, accepting it is the whole attack -- a line that does not announce it is the surface failing at the one thing it was built for -- sec 252",
	),
	(
		"prekey-print-does-not-blame-the-peer",
		"cli/prekey_print.c",
		"\t\tcase FZN_PREKEY_ERR_SIGNER:\n\t\tcase FZN_PREKEY_ERR_MALFORMED:\n\t\t\tsaid = FZN_PREKEY_LINE_LOCAL;\n",
		"\t\tcase FZN_PREKEY_ERR_SIGNER:\n\t\t\tsaid = FZN_PREKEY_LINE_UNVERIFIED;\n\t\t\tbreak;\n\t\tcase FZN_PREKEY_ERR_MALFORMED:\n\t\t\tsaid = FZN_PREKEY_LINE_LOCAL;\n",
		"a host with no verifier configured and a forged record both stop a peer being pinned, and only one of them is about the peer -- rendering the first as `could not be verified` accuses somebody of something this host did -- sec 252",
	),
	(
		"prekey-print-tells-a-redelivery-from-a-rotation",
		"cli/prekey_print.c",
		"\t\t\telse if (prekey_moved(before, after))\n\t\t\t\tsaid = FZN_PREKEY_LINE_ROTATED;\n\t\t\telse\n\t\t\t\tsaid = FZN_PREKEY_LINE_UNCHANGED;\n",
		"\t\t\telse\n\t\t\t\tsaid = FZN_PREKEY_LINE_ROTATED;\n",
		"a first pin, a rotation and a re-delivery all answer FZN_PREKEY_OK, and prekey.h calls the last of them ordinary and not an event -- a consumer showing a key change every time a record is redelivered teaches a person to ignore the one that is real -- sec 252",
	),
	(
		"persist-print-tells-a-loss-from-a-first-run",
		"cli/persist_print.c",
		"\t\t\tsaid = had_stored ? FZN_PERSIST_LINE_LOST : FZN_PERSIST_LINE_FRESH;\n",
		"\t\t\tsaid = FZN_PERSIST_LINE_FRESH;\n",
		"the store answers identically whether this is a first run or somebody removed a host's identity, so nothing but the caller's own context tells them apart -- collapsed, the day a person's stored state disappears is reported as an ordinary startup and nobody is told anything -- sec 253",
	),
	(
		"persist-print-rules-out-an-attack",
		"cli/persist_print.c",
		"\t\tput_str(s, \" is stored in a shape this version does not read: a corrupt or \"\n\t\t           \"foreign file rather than an attack, left alone rather than \"\n\t\t           \"repaired\\n\");\n",
		"\t\tput_str(s, \" is stored in a shape this version does not read\\n\");\n",
		"persist.h says a peer cannot reach these bytes so this is a corrupt or foreign file rather than an attack, and a person told their identity is corrupt assumes the worst thing it could mean unless the line rules it out -- and the file is left alone, which they need to know they still have -- sec 253",
	),
	(
		"persist-view-does-not-alarm-a-first-run",
		"gui/persist_view.cpp",
		"\t\telse if (said == FZN_PERSIST_LINE_FRESH)\n\t\t\tfresh++;\n",
		"\t\telse if (said == FZN_PERSIST_LINE_FRESH)\n\t\t\tmissing_++;\n",
		"nothing stored anywhere is the most common startup there is, and counting it as state that did not come back would alarm every new install about a loss that never happened -- the first run and the partial recovery are not degrees of one thing -- sec 254",
	),
	(
		"persist-view-summary-follows-the-worst-row",
		"gui/persist_view.cpp",
		"\tif (missing_ > 0u) {\n\t\tstate_ = INCOMPLETE;\n",
		"\tif (0) {\n\t\tstate_ = INCOMPLETE;\n",
		"a person scanning five lines reads the first sentence and stops, so one loss among four recoveries has to be what that sentence is about -- a summary counting the recoveries is true and is the half nobody needed -- sec 254",
	),
	(
		"relay-print-separates-a-decision-from-an-ending",
		"cli/relay_print.c",
		"\tcase FZN_RELAY_ERR_REFUSED:\n\t\tsaid = FZN_RELAY_LINE_REFUSED;\n",
		"\tcase FZN_RELAY_ERR_REFUSED:\n\t\tsaid = FZN_RELAY_LINE_ENDED;\n",
		"relay.h argues at length that collapsing these makes a misconfigured policy indistinguishable from normal traffic reaching the end of its budget -- an operator watching frames stop would have no way to ask whether the host is doing it -- sec 256",
	),
	(
		"relay-print-says-whether-there-is-a-row",
		"cli/relay_print.c",
		"\t\tif (row)\n\t\t\tput_str(s, \", whose ceiling for it is zero\");\n\t\telse\n\t\t\tput_str(s, \", which has no row of its own and takes the fallback\");\n",
		"\t\t(void)row;\n\t\tput_str(s, \", whose ceiling for it is zero\");\n",
		"a ceiling somebody wrote down and a subsystem with no entry at all are different edits, and sending an operator to find a policy row that does not exist is worse than not naming one -- sec 256",
	),
	(
		"store-print-separates-empty-from-broken",
		"cli/store_print.c",
		"\tcase FZN_RECORD_STORE_ERR_BACKEND:\n\t\tsaid = FZN_RECORD_STORE_LINE_UNREADABLE;\n",
		"\tcase FZN_RECORD_STORE_ERR_BACKEND:\n\t\tsaid = FZN_RECORD_STORE_LINE_NOT_HELD;\n",
		"store.h states the harm outright: a caller that treated a broken store as an empty one would refetch the world, and not-held is most of what a busy reader asks for so the collapse hides inside ordinary traffic -- sec 258",
	),
	(
		"store-print-tells-a-wrong-find-from-a-bad-one",
		"cli/store_print.c",
		"\tcase FZN_RECORD_STORE_ERR_MISPLACED:\n\t\tsaid = FZN_RECORD_STORE_LINE_MISPLACED;\n",
		"\tcase FZN_RECORD_STORE_ERR_MISPLACED:\n\t\tsaid = FZN_RECORD_STORE_LINE_DAMAGED;\n",
		"a store that answers with the WRONG record has not failed to find something, it has found the wrong thing and said nothing -- described as corruption it sends somebody to inspect a file when the fault is the index -- sec 258",
	),
	(
		"link-snapshot-does-not-rotate",
		"link/link.c",
		"\tfor (size_t i = 0; i < table->used; i++) {\n\t\tconst fzn_link_entry_t *e = &table->entries[i];\n",
		"\tfor (size_t i = 0; i < table->used; i++) {\n\t\tconst fzn_link_entry_t *e =\n\t\t        &table->entries[(i + (size_t)table->entries[0].id) % table->used];\n",
		"link.h says table order IS registration order, permanently, and sched's cursor relies on it -- rotating to be fair to starved links would make which link a consumer sees depend on when it asked, which is the fix this behaviour is pinned against rather than an improvement -- sec 259",
	),
	(
		"link-snapshot-counts-past-the-bound",
		"link/link.c",
		"\t\tif (n >= out_cap) {\n\t\t\t(*dropped)++;\n\t\t\tcontinue;\n\t\t}\n",
		"\t\tif (n >= out_cap)\n\t\t\tbreak;\n",
		"a snapshot that stops at the bound reports nothing dropped, and link.h calls a snapshot that quietly does not fit worse than a short list -- a consumer is then told the network is down with no number saying how much it was not shown -- sec 259",
	),
	(
		"claim-a-failed-release-still-lets-go",
		"claim/claim.c",
		"\tclaim->held = 0;\n\tif (!claim->ops->release(claim->ops->ctx)) {\n",
		"\tif (!claim->ops->release(claim->ops->ctx)) {\n",
		"clearing held only on success is the fix a reader makes on meeting this, and it puts the process back in the state claim.c rules out: believing it owns state the kernel may have handed on -- of the two wrong answers, refusing to act is the one that cannot desynchronise a ratchet -- caught at [take=got release=fails] -- sec 260",
	),
	(
		"claim-taking-twice-is-a-lost-track",
		"claim/claim.c",
		"\tif (claim->held)\n\t\treturn FZN_CLAIM_ERR_STATE;\n",
		"\tif (claim->held)\n\t\treturn FZN_CLAIM_OK;\n",
		"a backend whose lock is per open-file-description reports success for a second take and leaves the caller believing two takes need two releases, which claim.c names as the reason this is refused rather than absorbed -- caught at [take=got take=got] -- sec 260",
	),
	(
		"log-body-escapes-what-a-terminal-obeys",
		"log/log.c",
		"\t\tif (body[i] >= 0x20u && body[i] <= 0x7eu) {\n",
		"\t\tif (body[i] >= 0x0au && body[i] <= 0x7eu) {\n",
		"a viewer showing one entry per line, handed a body with a newline and a plausible sequence number, displays a SECOND entry no issuer ever signed -- and the same argument covers a terminal escape sequence, which is what an unescaped control byte delivers -- sec 233",
	),
	(
		"log-body-max-is-inclusive",
		"log/log.c",
		"\tif (body_len > FZN_RECORD_BODY_MAX)",
		"\tif (body_len >= FZN_RECORD_BODY_MAX)",
		"a body of exactly FZN_RECORD_BODY_MAX is the largest a record can carry and must render; >= refuses the maximum-size body as malformed. Every other body_text case renders a handful of bytes, and the bound test uses MAX+1 which > and >= both refuse -- only a body of exactly MAX holds this edge. sec 300",
	),
	(
		"relay-budget-clamps",
		"wire/relay.c",
		"\t*out = claimed < allowed ? claimed : allowed;\n",
		"\t*out = claimed;\n",
		"the budget is mutable in flight by anyone and a stranger can write 255 into a frame it did not create -- trusting that number turns one datagram into as many forwards as the network has paths, which relay.h calls an amplifier built out of a helpful default -- sec 233",
	),
	# BATCH TWENTY-TWO, 2026-09-09: one encoding per stored anchor.
	# project.md sec 232.
	(
		"persist-one-encoding-per-anchor",
		"persist/persist.c",
		"\tif (source != (uint8_t)FZN_TRUST_ADOPTED && adopted_at != 0u)\n\t\treturn FZN_PERSIST_ERR_SHAPE;\n",
		"\tif (0)\n\t\treturn FZN_PERSIST_ERR_SHAPE;\n",
		"`fzn_trust_pin` and `fzn_trust_self` take no timestamp, so without this the eight bytes `pack` writes for them are read by nobody -- a stored anchor could carry anything there and still open to the same struct and re-pack to the original bytes, which is the second encoding `head_check` refuses a trailing byte for -- sec 232",
	),
	(
		"persist-identity-open-refuses-a-zero-seed",
		"persist/persist.c",
		"\tif (fzn_ct_memeq(seed, ZERO_SEED, FZN_SIGN_SEED_LEN))\n\t\treturn FZN_PERSIST_ERR_SHAPE;\n",
		"",
		"an all-zero seed derives a key anybody can compute, and a stored file of zeroes is far likelier truncated than chosen -- opened, a host restores as an identity everyone can sign for -- sec 375",
	),
	(
		"persist-identity-pack-refuses-a-zero-seed",
		"persist/persist.c",
		"\tif (fzn_ct_memeq(seed, ZERO_SEED, FZN_SIGN_SEED_LEN))\n\t\treturn FZN_PERSIST_ERR_MALFORMED;\n",
		"",
		"a caller holding an unfilled seed buffer would store a key everybody holds, and the open side's refusal then turns a successful save into a host that cannot start -- refused where the mistake is made -- sec 375",
	),
	# BATCH TWENTY-ONE, 2026-09-09: a full reassembly table, and which of
	# its THREE fixes it needs. project.md sec 230.
	(
		"reasm-print-handed-is-not-sweepable",
		"cli/reasm_print.c",
		"\t\tif (slot->handed) {\n\t\t\tc->handed++;\n\t\t\tcontinue;\n\t\t}\n",
		"\t\tif (slot->handed)\n\t\t\tc->handed++;\n",
		"`fzn_reasm_expire` skips handed slots so the caller can still read the bytes it was promised, so counting an expired handed slot as sweepable offers back a slot no sweep will return -- sec 230",
	),
	(
		"reasm-print-leak-outranks-a-sweep",
		"cli/reasm_print.c",
		"\t\telse if (c.handed)\n\t\t\tsaid = FZN_REASM_LINE_FULL_HANDED;\n",
		"\t\telse if (0)\n\t\t\tsaid = FZN_REASM_LINE_FULL_HANDED;\n",
		"a caller that never releases exhausts the table and never recovers, which reassembly.h chose as the honest symptom of that bug -- reporting it as a missed sweep sends somebody to call expire, which will free nothing -- sec 230",
	),
	(
		"reasm-print-rules-out-what-will-not-help",
		"cli/reasm_print.c",
		"\t\tput_str(s, \" slots all live and unexpired, so waiting and releasing will not \"\n\t\t           \"help and the bounds are too small\\n\");\n",
		"\t\tput_str(s, \" slots all live and unexpired\\n\");\n",
		"reassembly.h says a consumer reading a full table concludes that time alone fixes it, so the line that means otherwise has to rule both other fixes out rather than report a number -- sec 230",
	),
	# BATCH TWENTY, 2026-09-09: a full replay window, and which of its two
	# fixes it needs. project.md sec 229.
	# NO ENTRY FOR "expirable does not expire", AND THAT IS THE FINDING.
	# The first one written here mutated `due++` into `window->used--` and
	# the harness reported NOT-BUILT: `fzn_replay_expirable` takes a
	# `const fzn_replay_window_t *`, so no mutation of that function can
	# reclaim anything. The property is enforced by the SIGNATURE, and
	# trying to sabotage a compiler-enforced guarantee is a category error
	# rather than a badly written entry. sec 229.
	(
		"replay-expirable-draws-the-same-boundary",
		"frame/freshness.c",
		"\t\tif (window->entries[i].expires_at <= now)\n",
		"\t\tif (window->entries[i].expires_at < now)\n",
		"`> now` KEEPS in the compaction, so an entry expiring exactly at `now` is dropped -- a counter drawing a different boundary answers about a window the operation it describes would not produce -- sec 229",
	),
	(
		"replay-print-names-which-fix",
		"cli/replay_print.c",
		"\t\telse if (due)\n\t\t\tsaid = FZN_REPLAY_LINE_FULL_UNPRUNED;\n",
		"\t\telse if (0)\n\t\t\tsaid = FZN_REPLAY_LINE_FULL_UNPRUNED;\n",
		"frame/freshness.h says a full window means either that nobody is expiring or that the capacity is too small, and that `those want different fixes and the value says neither` -- collapsing them here puts a reader back where the return value left them -- sec 229",
	),
	(
		"replay-print-full-is-an-emergency",
		"cli/replay_print.c",
		"\t\tput_str(s, \"REFUSING FRESH FRAMES -- full at \");\n\t\tput_size(s, capacity);\n\t\tput_str(s, \" with \");\n",
		"\t\tput_str(s, \"full at \");\n\t\tput_size(s, capacity);\n\t\tput_str(s, \" with \");\n",
		"the window refuses rather than evicting -- deliberately, since evicting would let an attacker flush it and replay what they recorded -- so a full one is a host turning away FRESH traffic, which `full` alone does not say",
	),
	# BATCH NINETEEN, 2026-09-09: the delivery list, where one unreadable
	# table voids a screen of green rows. project.md sec 228.
	(
		"ledger-view-asks-the-table-not-the-rows",
		"gui/ledger_view.cpp",
		"\tif (!fzn_ledger_sound(ledger)) {\n",
		"\tif (0) {\n",
		"unreadability belongs to the TABLE rather than to a peer, so without this every row prints `cannot say` while the summary counts none of them outstanding and reports delivery -- and the first two entries written here SURVIVED because they varied a distinction the code cannot express -- sec 228",
	),
	(
		"ledger-view-counts-what-it-was-asked",
		"gui/ledger_view.cpp",
		"\t\t\trows_truncated_ = true;\n\t\t\tcontinue;\n",
		"\t\t\trows_truncated_ = true;\n\t\t\tbreak;\n",
		"the summary describes the peers ASKED ABOUT and the rows describe what fitted; stopping the walk at the row limit makes the summary describe what fitted too, so a peer past the limit that has not confirmed disappears from both -- sec 228",
	),
	# BATCH EIGHTEEN, 2026-09-09: what a peer has confirmed, and the
	# predicate that separates two zeroes. project.md sec 227.
	(
		"ledger-sound-is-silent",
		"record/ledger.c",
		"\treturn !unscannable(ledger);\n",
		"\treturn !corrupt(ledger);\n",
		"`fzn_ledger_sound` IS an error channel -- it returns the answer -- so a line from it contradicts the argument the ERR inside `corrupt` rests on, and a consumer refreshing a screen would emit the same error every frame -- sec 227",
	),
	(
		"ledger-print-asks-sound-first",
		"cli/ledger_print.c",
		"\t\tif (!fzn_ledger_sound(ledger)) {\n",
		"\t\tif (0) {\n",
		"every other accessor answers an unreadable ledger in the voice of a readable one: `confirmed` returns 0, which reads as `never acknowledged`, and `behind` returns non-zero, which reads as a measured comparison -- sec 227",
	),
	(
		"ledger-print-unreadable-is-not-unknown",
		"cli/ledger_print.c",
		"\t\tput_str(s, \"cannot say -- this ledger cannot be scanned, so every peer reads \"\n\t\t           \"as behind\\n\");\n",
		"\t\tput_str(s, \"nothing confirmed -- this peer has never acknowledged this \"\n\t\t           \"subject\\n\");\n",
		"one peer out of date and a table nobody can walk are opposite findings: the first is somebody to resend to, the second is a screen where nothing is evidence -- sec 227",
	),
	(
		"ledger-print-ahead-is-not-behind",
		"cli/ledger_print.c",
		"\t\t\telse if (confirmed < current)\n",
		"\t\t\telse if (confirmed != current)\n",
		"a peer that confirmed a version this host has not reached is not behind, and the ledger refuses to move backwards precisely so that state persists -- reporting it as behind would resend for ever -- sec 227",
	),
	# BATCH SEVENTEEN, 2026-09-09: the issuer list, and the two things it
	# adds that no single call to the printer can. project.md sec 226.
	(
		"manifest-view-worst-row-decides",
		"gui/manifest_view.cpp",
		"\tif (understated) {\n\t\tstate_ = UNDERSTATED;\n",
		"\tif (understated > asked / 2u) {\n\t\tstate_ = UNDERSTATED;\n",
		"a dropped pair is the one refusal here that fails OPEN, so four sound issuers and one understated is not `mostly fine` -- the understated row is the only one that can be hiding an authority this host still honours, and a majority rule would hide exactly it -- sec 226",
	),
	(
		"manifest-view-counts-what-it-was-asked",
		"gui/manifest_view.cpp",
		"\t\t\trows_truncated_ = true;\n\t\t\tcontinue;\n",
		"\t\t\trows_truncated_ = true;\n\t\t\tbreak;\n",
		"the summary describes the issuers ASKED ABOUT and the rows describe what fitted; stopping the walk at the row limit makes the summary describe what fitted too, so an understated issuer past the limit disappears from both -- sec 226",
	),
	(
		"manifest-view-no-state-is-not-current",
		"gui/manifest_view.cpp",
		"\t\tsummary_->setText(QStringLiteral(\"nothing is being tracked\"));\n\t\trows_->setText(QString());\n\t\treturn;\n\t}\n\n\tfor (i = 0u; i < count; i++) {\n",
		"\t\tsummary_->setText(QStringLiteral(\"all issuers are up to date\"));\n\t\trows_->setText(QString());\n\t\treturn;\n\t}\n\n\tfor (i = 0u; i < count; i++) {\n",
		"a host with no manifest state is tracking nothing, and reporting that as current is the same fail-open cli/manifest_print refuses for the same reason: a zero where there is nothing to measure reads as a measurement -- sec 226",
	),
	# BATCH SIXTEEN, 2026-09-09: the two widgets the census could not see.
	#
	# `gui/qr_view.cpp` and `gui/trust_view.cpp` are the FIRST pair, written
	# before this table covered widgets at all, and they were the only two of
	# fifteen with no entry. Nothing said so: `make manifest` named the front
	# ends as one literal and one directory, so the coverage check had no
	# population to compare them against. Both are fixed in sec 225.
	(
		"qr-view-uses-the-library-s-words",
		"gui/qr_view.cpp",
		"\t\tmessage_ = QString::fromUtf8(fzn_qr_err_str(err));\n",
		"\t\tmessage_ = QStringLiteral(\"no code\");\n",
		"a widget that words its own refusal gives a consumer a second vocabulary for one fact, and a user comparing a dialog against a log would be comparing two spellings rather than the fault",
	),
	(
		"trust-view-absent-is-not-empty",
		"gui/trust_view.cpp",
		"\t\tfingerprint_->setText(QStringLiteral(\"(none)\"));\n",
		"\t\tfingerprint_->setText(QStringLiteral(\"\"));\n",
		"an empty field where a fingerprint belongs reads as a fingerprint OF SOMETHING, and somebody comparing it out of band would conclude the peer is wrong when the truth is this host has no anchor at all",
	),
	# BATCH FIFTEEN, 2026-09-09: the deficit on a screen, and the accessor
	# it needed. project.md sec 224.
	(
		"manifest-follows-refuses-an-unreadable-state",
		"chain/manifest.c",
		"\tif (!state_sound(state) || !state->issuers || !issuer)\n\t\treturn 0;\n\n\treturn find_issuer(state, issuer) < state->issuer_used;\n",
		"\tif (!state_sound(state) || !state->issuers || !issuer)\n\t\treturn 1;\n\n\treturn find_issuer(state, issuer) < state->issuer_used;\n",
		"this answers the OPPOSITE conservative direction from fzn_manifest_overflowed on purpose: claiming to follow a key whose entry cannot be read hides the same gap from the other side, and both refuse to flatter the host -- sec 224",
	),
	(
		"manifest-print-asks-follows-first",
		"cli/manifest_print.c",
		"\t\tif (!fzn_manifest_follows(state, issuer)) {\n",
		"\t\tif (0) {\n",
		"`pending` answers 0 for an unfollowed issuer and calls that the absence of a question, and `overflowed` answers 1 for it -- so without asking `follows` an issuer nothing is tracked from renders as one whose count is a floor, which is the opposite sentence -- sec 224",
	),
	(
		"manifest-print-floor-is-not-a-count",
		"cli/manifest_print.c",
		"\t\tput_str(s, \"AT LEAST \");\n",
		"\t\tput_str(s, \"\");\n",
		"a floor printed as a count is the fail-open this file exists to make visible: the host looks MORE complete than it is, and a person reading a number has no way to know it can only go up -- sec 224",
	),
	(
		"manifest-print-no-state-is-not-zero",
		"cli/manifest_print.c",
		"\t\tput_str(s, \"cannot say -- there is no manifest state to read\\n\");\n",
		"\t\tput_str(s, \"0 revocations outstanding\\n\");\n",
		"a zero where there is nothing to measure reads as a measurement of a real thing, which is exactly the direction manifest.h refuses everywhere else -- sec 224",
	),
	# BATCH FOURTEEN, 2026-09-09: chain/manifest, the one refusal in this
	# library that fails OPEN. project.md sec 223.
	(
		"manifest-drop-says-how-many",
		"chain/manifest.c",
		"\t\t             \"dropped %d of %zu pairs with the deficit table full at %zu, so \"\n",
		"\t\t             \"dropped pairs with the deficit table full at %zu, so \"\n",
		"the enumerator's own comment is that a dropped pair makes this host report a SMALLER deficit than it has -- one pair short and forty are the same code and the same one-bit flag, and until sec 223 the count existed nowhere at all",
	),
	(
		"manifest-replay-is-not-an-update",
		"chain/manifest.c",
		"\t} else {\n\t\t/* A MANIFEST SMALLER THAN ONE ALREADY SEEN.",
		"\t} else if (0) {\n\t\t/* A MANIFEST SMALLER THAN ONE ALREADY SEEN.",
		"a manifest naming fewer pairs than one already seen is exactly the rollback case -- revocations only accumulate -- and a replay aimed at clearing an overflow flag is somebody trying to make this host look complete",
	),
	(
		"manifest-full-is-permanent",
		"chain/manifest.c",
		"\t\tMANIFEST_LOG(state, \"chain/manifest\", FLOG_CRIT,\n",
		"\t\tMANIFEST_LOG(state, \"chain/manifest\", FLOG_WARN,\n",
		"nothing in the issuer table is ever evicted, so a full one means this host can never follow anybody again and will not see what they revoke -- this module cites record/journal.h, which takes CRIT for the same structure",
	),
	(
		"manifest-stranger-is-silent",
		"chain/manifest.c",
		"\t\treturn FZN_MANIFEST_ERR_UNKNOWN_ISSUER;\n",
		"\t{ MANIFEST_LOG(state, \"chain/manifest\", FLOG_WARN, \"unknown issuer\");\n"
		"\t  return FZN_MANIFEST_ERR_UNKNOWN_ISSUER; }\n",
		"declining to follow a stranger is the design working and arrives at whatever rate a stranger chooses; this header says a receiver that logged a stranger's bytes as its own defect would be looking in the wrong place -- braced, per batch thirteen",
	),
	# BATCH THIRTEEN, 2026-09-09: the two modules where a diagnostic IS the
	# security surface, and the three lines deliberately NOT written. A
	# decline nobody asserts the absence of is one somebody adds back for
	# symmetry. project.md sec 222.
	#
	# THE TWO SILENCE ENTRIES CARRY BRACES, AND THE FIRST VERSIONS DID NOT.
	# Both returns sit inside a BRACELESS `if`, so inserting a statement
	# before one makes the return unconditional -- and both were then
	# reported CAUGHT by a case about something else entirely: a re-delivery
	# refused, a different root reported unchanged. A sabotage that changes
	# control flow instead of adding a line tests nothing it claims to, and
	# the CAUGHT verdict is what hides it. Reading WHICH check failed is the
	# whole of the fix, and `evidence.md` says so in as many words.
	(
		"trust-refusal-names-the-transition",
		"trust/trust.c",
		"\t\t\tTRUST_LOG(trust, \"trust/anchor\", FLOG_WARN,\n\t\t\t          \"refusing to re-anchor",
		"\t\t\tTRUST_LOG(trust, \"trust/anchor\", FLOG_NOTE,\n\t\t\t          \"refusing to re-anchor",
		"`trust.h` says an attempt to re-anchor is the one error a consumer should treat as HOSTILE rather than as a condition, so reporting it as merely notable is wrong about the event -- sec 222",
	),
	(
		"trust-fingerprint-goes-last",
		"trust/trust.c",
		"\t\t          \"anchored: %s%s%s, fingerprint %s\", fzn_trust_source_str(source),\n",
		"\t\t          \"fingerprint %s: anchored %s%s%s\", print, fzn_trust_source_str(source),\n",
		"sec 207: a terminal clips from the RIGHT, so 79 characters of hex in front of the verdict lose the verdict -- and this is the line a person reads when comparing an anchor out of band",
	),
	(
		"trust-echo-is-silent",
		"trust/trust.c",
		"\t\t\treturn FZN_TRUST_ERR_UNCHANGED;\n",
		"\t\t{ TRUST_LOG(trust, \"trust/anchor\", FLOG_WARN, \"echo\");\n"
		"\t\t  return FZN_TRUST_ERR_UNCHANGED; }\n",
		"a join repeated or a bundle delivered twice is not a fault and the return value already says so; a line per branch is symmetry rather than merit -- sec 201, asserted here so the decline cannot be undone quietly",
	),
	(
		"prekey-rotation-is-not-ordinary",
		"prekey/prekey.c",
		"\tPREKEY_LOG(peer, \"prekey/pin\", FLOG_NOTE,\n",
		"\tPREKEY_LOG(peer, \"prekey/pin\", FLOG_INFO,\n",
		"a rotation replaces this peer's key material and returns the SAME FZN_PREKEY_OK as a re-delivery that moved nothing, so the line is the only way to tell them apart and its severity is what says which mattered -- sec 222",
	),
	(
		"prekey-rollback-says-how-far",
		"prekey/prekey.c",
		"\t\t           (unsigned long long)(peer->created_at - record.created_at));\n",
		"\t\t           (unsigned long long)peer->created_at);\n",
		"a record one second older than the one held and one a year older are the same FZN_PREKEY_ERR_ROLLBACK and are not the same event -- the second says somebody kept a copy -- sec 222",
	),
	# Two from prekey_fuzz's near-miss block (sec 282). The host and prekey
	# compares must read the whole key; the fuzz loop keys identity on byte 0,
	# so only the near-miss block reaches a shared prefix.
	(
		"prekey-host-whole",
		"prekey/prekey.c",
		"fzn_ct_memeq(anchor, record.host, FZN_PUBKEY_LEN)",
		"fzn_ct_memeq(anchor, record.host, 1u)",
		"the host match must read the WHOLE key, or a record from a host agreeing on a prefix is taken as a rotation and a prekey is pinned for a peer nobody signed; held by prekey_fuzz's near-miss block",
	),
	(
		"prekey-prekey-whole",
		"prekey/prekey.c",
		"fzn_ct_memeq(peer->prekey, record.prekey, FZN_PREKEY_LEN)",
		"fzn_ct_memeq(peer->prekey, record.prekey, 1u)",
		"the re-delivery check must read the WHOLE prekey, or a different prekey sharing a prefix at the held timestamp is taken as a re-delivery rather than the rollback it is",
	),
	(
		"prekey-wrong-host-is-silent",
		"prekey/prekey.c",
		"\t\treturn FZN_PREKEY_ERR_WRONG_HOST;\n",
		"\t{ PREKEY_LOG(peer, \"prekey/pin\", FLOG_WARN, \"wrong host\");\n"
		"\t  return FZN_PREKEY_ERR_WRONG_HOST; }\n",
		"the caller chose both the peer and the record, so it already holds everything a line could name; asserted so the decline is a decision rather than an omission -- sec 222",
	),
	# BATCH TWELVE, 2026-09-09: THE EIGHT SOURCES THE CENSUS COULD NOT SEE.
	#
	# The coverage check below reads `make manifest` and required an entry
	# for every `source ` line. The four crypto BINDINGS and the four file
	# BACKENDS are named `binding ` and `backend `, so seven of them had
	# never been sabotaged and nothing said so -- the census that exists to
	# stop a module joining the tree unswept had a narrower population than
	# the tree. `record/store_file.c` had entries anyway, which is what says
	# the exclusion was accidental rather than deliberate. project.md sec
	# 221.
	(
		"sign-verify-checks-the-signature",
		"chain/sign_monocypher.c",
		"\treturn crypto_ed25519_check(sig, pubkey, msg, msg_len) == 0;\n",
		"\treturn 1;\n",
		"the whole of this binding is the polarity inversion in its comment, and a verifier that accepts everything is the one defect in this tree that nothing above it can catch",
	),
	(
		"sign-seat-copies-the-seed",
		"chain/sign_monocypher.c",
		"\tcrypto_ed25519_key_pair(state->secret_key, pubkey_out, scratch);\n",
		"\tcrypto_ed25519_key_pair(state->secret_key, pubkey_out, (uint8_t *)seed);\n",
		"crypto_ed25519_key_pair wipes the seed it is given, and the seed a caller seats is the store's only copy of a node's identity -- handed over directly, restoring an identity destroys it -- sec 375",
	),
	(
		"sign-is-rfc8032-ed25519",
		"chain/sign_monocypher.c",
		"\tcrypto_ed25519_sign(sig, state->secret_key, msg, msg_len);\n",
		"\tcrypto_eddsa_sign(sig, state->secret_key, msg, msg_len);\n",
		"signing with EdDSA-BLAKE2b is what this binding did until sec 390: every signature is well-formed, verifies nowhere standard, and only RFC 8032's own vector can tell -- sec 390",
	),
	(
		"sign-seat-arms-the-signer",
		"chain/sign_monocypher.c",
		"\tstate->can_sign = 1;\n\treturn 1;\n",
		"\treturn 1;\n",
		"a seat that derives the key and leaves can_sign clear reports success and then refuses every signature, so a node boots with an identity it cannot sign as -- sec 375",
	),
	(
		"identity-boot-refuses-a-partial-store",
		"node/identity.c",
		"\tif (absent == 3u) {\n",
		"\tif (absent >= 1u) {\n",
		"a store missing its anchor but holding its seed is a node that had joined an estate, and creating over it self-roots that node silently out of the estate -- the repair is the attack -- sec 375",
	),
	(
		"identity-boot-could-not-tell-is-not-absent",
		"node/identity.c",
		"\t\telse if (parts[i] == FZN_PERSIST_ERR_ABSENT)\n\t\t\tabsent++;\n",
		"\t\telse if (parts[i] != FZN_PERSIST_OK)\n\t\t\tabsent++;\n",
		"a disk that was briefly unreadable reads as a first run, and the node generates itself a new identity over the one it could not see -- sec 375",
	),
	(
		"identity-self-root-must-be-this-key",
		"node/identity.c",
		"\tif (fzn_trust_source_of(trust) == FZN_TRUST_SELF\n\t    && memcmp(root, pubkey, FZN_PUBKEY_LEN) != 0) {\n",
		"\tif (0) {\n",
		"a self-root naming another key means the store holds parts of two nodes, and loading it makes a node that verifies chains against somebody else's root while calling it its own -- sec 375",
	),
	(
		"identity-prekey-verified-by-its-signer",
		"node/identity.c",
		"\tif (fzn_prekey_open(record_bytes, sizeof(record_bytes), &record) != FZN_PREKEY_OK\n\t    || fzn_prekey_verify(record, env->sign) != FZN_PREKEY_OK)\n",
		"\tif (fzn_prekey_open(record_bytes, sizeof(record_bytes), &record) != FZN_PREKEY_OK)\n",
		"the env cannot enforce that sign is the signer seat armed, and without this check the record names one key and carries another's signature -- every card this node hands out fails to verify somewhere else -- sec 375",
	),
	(
		"identity-load-hands-over-only-on-success",
		"node/identity.c",
		"\tif (result == FZN_NODE_IDENTITY_OK)\n\t\thand_over(&sk, &tr, agree_secret, trust, out);\n",
		"\thand_over(&sk, &tr, agree_secret, trust, out);\n",
		"a refused load that writes the caller's secret and anchor anyway replaces a live identity with the parts of a store it just called unusable -- sec 375",
	),
	(
		"pair-refuses-a-node-that-is-not-root",
		"node/pair.c",
		"\t\tif (memcmp(root, id->pubkey, FZN_PUBKEY_LEN) != 0)\n\t\t\treturn FZN_NODE_PAIR_NOT_ROOT;\n",
		"",
		"a node that joined an estate mints grants with its own key as root, so the device pairs and is then refused on its first request by the root the node checks -- a failure that looks like the network -- sec 376",
	),
	(
		"pair-saves-before-the-card",
		"node/pair.c",
		"\t * it is wiped rather than cleared on both paths. */\n\tif (fzn_node_peer_save(store, &peer) != FZN_PERSIST_OK) {\n",
		"\t * it is wiped rather than cleared on both paths. */\n\tif (fzn_node_peer_save(store, &peer) != FZN_PERSIST_OK && 0) {\n",
		"a card handed out for a device the store refused is a pairing that works on the device's side and nowhere else -- sec 376",
	),
	(
		"accept-card-grant-must-be-this-device",
		"node/provision.c",
		"\t    || memcmp(chain.grantee, device->pubkey, FZN_PUBKEY_LEN) != 0)\n\t\treturn FZN_NODE_PROVISION_NOT_MINE;\n",
		"\t    )\n\t\treturn FZN_NODE_PROVISION_NOT_MINE;\n",
		"a device handed another device's card accepts it and derives a session the node has no peer for, then fails on its first request in a way that looks like the network -- sec 377",
	),
	(
		"pairing-open-capability-agrees-with-hop",
		"node/pair.c",
		"\tif (memcmp(chain + (n - 1u) * FZN_HOP_LEN + FZN_HOP_OFF_CAPABILITY, cap, FZN_CAP_ID_LEN) != 0)\n\t\treturn FZN_PERSIST_ERR_SHAPE;\n",
		"",
		"two copies of the capability in one blob that need not agree are two encodings of it, and the device would present one grant while holding another -- sec 377",
	),
	(
		"pairing-load-node-matches-its-name",
		"node/pair.c",
		"\tif (memcmp(p.node, node, FZN_PUBKEY_LEN) != 0) {\n\t\tfzn_wipe(&p, sizeof(p));\n\t\treturn FZN_PERSIST_ERR_SHAPE;\n\t}\n",
		"",
		"a pairing filed under one node and naming another sends this device's requests under keys meant for somebody else -- sec 377",
	),
	(
		"admin-mutating-verb-needs-own-user",
		"node/admin.c",
		"\tif (fzn_verb_mutates(request->parsed) && origin != FZN_ORIGIN_SAME_USER)\n",
		"\tif (fzn_verb_mutates(request->parsed) && origin == FZN_ORIGIN_NONE)\n",
		"a group that may connect is not a group that may change the node -- raidcfgd's rule and the reason local/vocabulary.h exists; without it any service-group member pairs devices into the node -- sec 378",
	),
	(
		"admin-reloads-the-running-peer-set",
		"node/admin.c",
		"\tadmin->state->peers = admin->peers;\n\tadmin->state->peer_count = loaded;\n\tif (!log_grant(admin, record.host))",
		"\tif (!log_grant(admin, record.host))",
		"a device paired into a running node that the loop's peer set never learns of is paired on disk and refused on the wire until a restart -- the thing add peer exists to avoid -- sec 378",
	),
	(
		"admin-remove-reloads-the-running-set",
		"node/admin.c",
		"\tadmin->state->peers = admin->peers;\n\tadmin->state->peer_count = loaded;\n\treturn answer(reply, cap, FZN_REPLY_OK, (const char *)hex, hex_len);\n",
		"\treturn answer(reply, cap, FZN_REPLY_OK, (const char *)hex, hex_len);\n",
		"a device the store has forgotten and the running set still holds is cut off on paper and served on the wire until a restart -- the operator has just been told it is gone -- sec 379",
	),
	(
		"admin-list-refuses-past-the-end",
		"node/admin.c",
		"\tif (from > total)\n\t\treturn answer_text(reply, cap, FZN_REPLY_MALFORMED, \"past the last peer\");\n",
		"",
		"an offset past the end answered ok with no keys reads as a node holding nothing from there, so a caller walking pages from a stale offset is told the list ended rather than that it asked wrongly -- sec 379",
	),
	(
		"file-remove-absent-is-gone",
		"persist/persist_file.c",
		"\tif (unlink(path) == 0 || errno == ENOENT) {\n",
		"\tif (unlink(path) == 0) {\n",
		"a second removal answering failure makes a retry after a lost reply look like a fault, and the caller's question was whether it is gone -- sec 379",
	),
	(
		"file-list-matches-the-whole-prefix",
		"persist/persist_file.c",
		"\t\tif (memcmp(n, prefix, prefix_len) != 0)\n",
		"\t\tif (memcmp(n, prefix, 1u) != 0)\n",
		"slots of the same width differ only past their first digit, so a listing that compared less than the whole prefix would hand one slot's subjects to another's loader -- sec 382",
	),
	(
		"pair-authority-must-be-delegable",
		"node/pair.c",
		"\t\t    || !fzn_hop_delegable(views[own - 1u]))\n",
		"\t\t    )\n",
		"a node extending a grant it was not allowed to pass on mints chains the estate's verifier refuses, so every device it pairs is refused on its first request -- sec 383",
	),
	(
		"pair-authority-must-name-this-node",
		"node/pair.c",
		"\t\t    || memcmp(verdict.grantee, id->pubkey, FZN_PUBKEY_LEN) != 0\n",
		"",
		"a node extending another node's grant signs a hop whose grantor is not the previous grantee, a chain nothing verifies -- sec 383",
	),
	(
		"join-requires-a-delegable-grant",
		"node/pair.c",
		"\tif (!fzn_hop_delegable(hop))\n\t\treturn FZN_NODE_PAIR_CANNOT_JOIN;\n",
		"",
		"a node joined on a grant it cannot pass on is pinned to an estate it can serve nobody in, since a joined node serves only devices it pairs itself -- sec 383",
	),
	(
		"remote-consults-the-revocations",
		"node/remote.c",
		"\t\t                          sign, config->revocations, NULL);\n",
		"\t\t                          sign, NULL, NULL);\n",
		"the node holding a revocation and deciding without it honours every grant it has revoked, which is how the remote path stood until sec 380 -- sec 380",
	),
	(
		"wait-in-turn-polls-own-fds",
		"node/serve.c",
		"\t\tfor (s = 0; s < n_own; s++)\n\t\t\tif (own_said[s])\n\t\t\t\tstate->own_ready(state->own_ctx, own[s]);\n",
		"",
		"a daemon's own descriptor left untold through a wait in turn waits out the round's step, up to 3 s, and netcfgd's confirm window reads as a hung daemon -- sec 835",
	),
	(
		"group-members-bound",
		"node/group_log.c",
		"\t\tif (g->n_members == FZN_GROUP_MEMBERS_MAX)\n",
		"\t\tif (g->n_members == FZN_GROUP_MEMBERS_MAX + 1u)\n",
		"a member past the table's room is written beyond it -- sec 839",
	),
	(
		"group-admins-bound",
		"node/group_log.c",
		"\t\tif (a->kind == FZN_GROUP_ACT_ADMIN_ADD && g->n_admins == FZN_GROUP_ADMINS_MAX)\n",
		"\t\tif (0)\n",
		"a seventeenth admin proposed, whose carrying finds no room -- sec 839",
	),
	(
		"group-proposals-bound",
		"node/group_log.c",
		"\t\tif (g->n_proposals == FZN_GROUP_PROPOSALS_MAX)\n",
		"\t\tif (g->n_proposals == FZN_GROUP_PROPOSALS_MAX + 1u)\n",
		"a ninth open proposal is written beyond the table -- sec 839",
	),
	(
		"group-hosts-bound",
		"node/group_log.c",
		"\tif (g->n_hosts == FZN_GROUP_HOSTS_MAX)\n",
		"\tif (g->n_hosts == FZN_GROUP_HOSTS_MAX + 1u)\n",
		"a host past the table's room is written beyond it -- sec 839",
	),
	(
		"groups-own-user-only",
		"node/admin.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER) {\n\t\t\tconst uint8_t *g_rest = NULL;\n",
		"\t\tif (0) {\n\t\t\tconst uint8_t *g_rest = NULL;\n",
		"another user on this machine makes, reads and changes this user's groups -- sec 839",
	),
	(
		"groups-own-user-names-every-verb",
		"node/admin.c",
		"\t\t\t    || subject_word(request, \"epoch\", &g_rest, &g_len)\n",
		"",
		"another user is answered past the gate for a group verb, as unsupported rather than refused -- sec 839",
	),
	(
		"files-span-shrinks-on-loss",
		"node/files.c",
		"\tif (silent && f->span[peer] > 1u) {\n",
		"\tif (0) {\n",
		"a peer whose many-piece answers are lost is asked the same span until it is given up on, and a file never finishes at 20 per cent loss -- sec 839",
	),
	(
		"files-span-halves-what-was-asked",
		"node/files.c",
		"\tif (count && f->span[peer] > count)\n",
		"\tif (0)\n",
		"a 30-leaf file halved from a ceiling of 64 is asked whole twice more before the span shrinks -- sec 839",
	),
	(
		"shelf-span-shrinks-on-loss",
		"node/shelf.c",
		"\t\t\tif (span)\n\t\t\t\t*span = ranges[0].count > 1u ? (uint32_t)(ranges[0].count / 2u) : 1u;\n",
		"",
		"a want whose large answers are lost asks the same sixteen leaves every round, and a long note text never arrives at 20 per cent loss -- sec 839",
	),
	(
		"group-replace-rolls-back-first",
		"node/group_log.c",
		"\terr = group_save(ops->store, &rolled);\n\tif (err == FZN_GROUP_LOG_OK)\n\t\terr = act_save(",
		"\terr = FZN_GROUP_LOG_OK;\n\tif (err == FZN_GROUP_LOG_OK)\n\t\terr = act_save(",
		"a replace cut between the kept act and its group leaves the act stored under the replaced act's group, held for ever when offered again -- sec 844",
	),
	(
		"stickers-binary-answers-a-match",
		"node/stickers_binary.c",
		"\tif (fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_MATCH)\n\t\treturn match(st, v, put, put_ctx);\n",
		"",
		"a line asked in binary is refused, and every client falls back to the text verb -- sec 1402",
	),
	(
		"rpc-sticker-match-reads-its-rows",
		"local/rpc.c",
		"\t\ta.matched = out;\n",
		"",
		"the stickers fitting a line, answered in binary, are refused as unreadable -- sec 1402",
	),
	(
		"stickers-own-user-only",
		"node/stickers.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied stickers are this node's own user's\\n\");\n",
		"",
		"another user on this machine lists, builds and forgets this user's sticker packs -- sec 845",
	),
	(
		"files-wants-bound",
		"node/files.c",
		"\tif (fzn_node_files_wanted(files, NULL, NULL, 0) >= FZN_NODE_FILES_WANTS_MAX)\n",
		"\tif (fzn_node_files_wanted(files, NULL, NULL, 0) > FZN_NODE_FILES_WANTS_MAX)\n",
		"a want past the bound is taken, and the fetch's table of wants is read short of it -- sec 846",
	),
	(
		"local-denied-judged",
		"node/local.c",
		"\tif (on_denied && verdict == FZN_AUTHZ_DENIED && fzn_vocabulary_split(",
		"\tif (0 && on_denied && verdict == FZN_AUTHZ_DENIED && fzn_vocabulary_split(",
		"the node's own user's grants are never consulted, and a root daemon's GUI is refused what it was granted -- sec 852",
	),
	(
		"local-denied-judge-reply-is-a-reply",
		"node/local.c",
		"\t\t    && fzn_reply_of((const uint8_t *)resp, n - 1u, &detail, &detail_len)\n\t\t               != FZN_REPLY_NONE)\n\t\t\tresp_len = n;",
		"\t\t    )\n\t\t\tresp_len = n;",
		"a judge's answer outside the reply vocabulary is sent to a caller the node denied -- sec 852",
	),
	(
		"permit-trust-not-grantable",
		"node/permit.c",
		"\t\tif (strlen(RESERVED[i]) == n && memcmp(RESERVED[i], subject, n) == 0)\n\t\t\treturn 0;\n",
		"",
		"a line in a setting grants a person outside fuzznet the estate's identity, joins or settings -- sec 852",
	),
	(
		"permit-unread-groups-no-member",
		"node/permit.c",
		"for (i = 0; !a->allowed && a->peer->groups_known && i < a->peer->group_count; i++)",
		"for (i = 0; !a->allowed && i < a->peer->group_count; i++)",
		"a group list the socket could not read is trusted as membership -- sec 852",
	),
	(
		"permit-read-is-not-change",
		"node/permit.c",
		"\tif ((g->rights & a->right) != a->right)\n\t\treturn 0;\n",
		"",
		"a read grant lets its holder change the subject -- sec 852",
	),
	(
		"permit-malformed-grants-nothing",
		"node/permit.c",
		"\tif (fzn_node_permit_check(value, len))\n\t\treturn 0;\n",
		"",
		"the first half of a malformed grant list is taken -- sec 852",
	),
	(
		"list-deciding-record-kept",
		"node/records.c",
		"\t\tint pruned = 0, kept = all[i].resolves;",
		"\t\tint pruned = 0, kept = 0;",
		"a records trim lets a list member's deciding record go, and the member changes -- sec 854",
	),
	(
		"list-newest-of-every-host",
		"node/records.c",
		"\t    && (s->version < (*rows)[k].at\n",
		"\t    && (s->version > (*rows)[k].at\n",
		"a list member is decided by its oldest record, not its newest -- sec 854",
	),
	(
		"list-tie-by-greater-host",
		"node/records.c",
		"\t            && memcmp(subject, (*rows)[k].host, FZN_PUBKEY_LEN) <= 0)))",
		"\t            && memcmp(subject, (*rows)[k].host, FZN_PUBKEY_LEN) >= 0)))",
		"two changes of one ms resolve differently on different nodes -- sec 854",
	),
	(
		"records-keep-by-list-member",
		"node/records.c",
		"\t       && holds_text(h, r) && (!r->list[0] || holds_member(h, ms));",
		"\t       && holds_text(h, r);",
		"a keep naming a list keeps every record, listed or not -- sec 855",
	),
	(
		"retain-list-only-records",
		"log/retain.c",
		"\tif (out->list[0] && out->data != FZN_RETAIN_RECORDS)\n\t\treturn FZN_RETAIN_ERR_MALFORMED;\n",
		"",
		"a log or message rule takes a list it can never read -- sec 855",
	),
	(
		"contact-refusal-remembered",
		"node/contact_request.c",
		"\treturn memcmp(bytes, r->nonce, FZN_CONTACT_REQUEST_NONCE_LEN) == 0;\n}",
		"\treturn 0;\n}",
		"a refused contact request sent again by the asker's round is shown again -- sec 858",
	),
	(
		"sticker-pack-id-from-the-art",
		"sticker/pack.c",
		"\t*id = v ? v : 1u;\n\treturn 1;",
		"\t*id = 1u;\n\treturn 1;",
		"every pack has one id whatever its art, and two packs are one -- sec 859",
	),
	(
		"sticker-turn-within-a-circle",
		"sticker/pack.c",
		"!number(x, n, FZN_STICKER_TURN_MAX, &turn)",
		"!number(x, n, 65535u, &turn)",
		"a spec turns a text box past a full circle -- sec 859",
	),
	(
		"records-listed-under-a-prefix",
		"node/records.c",
		"\t\t\t\t    || (prefix && (s.key_len < prefix_len\n\t\t\t\t                   || memcmp(s.key, prefix, prefix_len) != 0)))",
		"\t\t\t\t    )",
		"a listing under a prefix pages every record held -- sec 861",
	),
	(
		"events-kept-numbered",
		"node/events.c",
		"\t\tk->seq = ev->next++;",
		"\t\tk->seq = ev->next;",
		"published events are not numbered on, and a reader's cursor never moves -- sec 866",
	),
	(
		"setting-here-a-group-stands",
		"node/settings.c",
		"\t\t\t\t*scope = FZN_SCOPE_GROUP;\n\t\t\t\treturn 1;",
		"\t\t\t\t*scope = FZN_SCOPE_GROUP;\n\t\t\t\tbreak;",
		"a host in a group is given the estate's value over its group's -- sec 868",
	),
	(
		"relay-route-spares-own-frames",
		"node/serve.c",
		"\t\t        || !opens_here(state, frame, flen, head.sender))) {",
		"\t\t        || 1)) {",
		"a peer's frame to this node under a routed message id is sent to the asker and lost -- sec 871",
	),
	(
		"stage-signed-by-its-setter",
		"node/stage.c",
		"\treturn verify->verify(verify->ctx, out->setter, bytes, len - (size_t)FZN_SIG_LEN,\n\t                      bytes + len - (size_t)FZN_SIG_LEN);",
		"\treturn 1;",
		"a stage anybody wrote is held, and a stranger's revert is applied at its deadline -- sec 873",
	),
	(
		"stage-dropped-by-its-setter-alone",
		"node/stage.c",
		"\tmemcpy(key + FZN_STAGE_TOKEN_LEN, setter, FZN_PUBKEY_LEN - FZN_STAGE_TOKEN_LEN);",
		"\tmemset(key + FZN_STAGE_TOKEN_LEN, 0, FZN_PUBKEY_LEN - FZN_STAGE_TOKEN_LEN);",
		"one setter's confirm lets another's stage of the same token go -- sec 873",
	),
	(
		"stage-one-encoding",
		"node/stage.c",
		"\tif (len != FZN_STAGE_HEAD + rl + FZN_SIG_LEN || rl > FZN_STAGE_REVERT_MAX)",
		"\tif (len < FZN_STAGE_HEAD + rl + FZN_SIG_LEN || rl > FZN_STAGE_REVERT_MAX)",
		"a stage with bytes after its signature's place opens, so two byte strings are one stage -- sec 881",
	),
	(
		"stage-confirm-carries-no-deadline",
		"node/stage.c",
		"(out->act == FZN_STAGE_ACT_CONFIRM && (rl || out->deadline_ms))",
		"(out->act == FZN_STAGE_ACT_CONFIRM && rl)",
		"a confirm with a deadline opens, which nothing could issue -- sec 881",
	),
	(
		"permit-any-is-a-call-alone",
		"node/permit.c",
		"\t\tg->rights = FZN_PERMIT_RRPC;\n\t\treturn 1;",
		"\t\tg->rights = FZN_PERMIT_RRPC | FZN_PERMIT_READ | FZN_PERMIT_CHANGE;\n\t\treturn 1;",
		"any=x gives every local user fuzznet's own verbs of the subject, with no judge behind them -- sec 883",
	),
	(
		"drop-keeps-no-month-from-a-peer",
		"messages/messages.c",
		"\tif (drops && !fzn_messages_keeps(rules, n_rules, contact)) {",
		"\tif (0 && drops && !fzn_messages_keeps(rules, n_rules, contact)) {",
		"a host under `policy messages drop` takes this month's lines from a sibling, in the clear, after refusing them from the sender -- sec 886",
	),
	(
		"drop-reads-no-sibling-line",
		"messages/messages.c",
		"\t\tint passed = m->keeps && memcmp(device, m->issuer, FZN_PUBKEY_LEN) != 0\n",
		"\t\tint passed = 0 && m->keeps && memcmp(device, m->issuer, FZN_PUBKEY_LEN) != 0\n",
		"a host keeping none of a conversation stores a sibling's line in the clear as it reads the journal -- sec 886",
	),
	(
		"sealed-value-never-read-as-its-box",
		"node/settings.c",
		"\t\t\tif (!n)\n\t\t\t\treturn -1;",
		"\t\t\tif (!n)\n\t\t\t\treturn 1;",
		"a sealed value a host cannot open is handed out as though it were the value -- sec 874",
	),
	(
		"revoke-saves-the-record",
		"node/revoke.c",
		"\tif (!store->save(store->ctx, FZN_PERSIST_ISSUED_REVOCATION, row, blob, sizeof(blob)))\n\t\treturn FZN_NODE_REVOKE_NOT_SAVED;\n",
		"",
		"a revocation in force and never saved is forgotten by the next start, and the device the operator revoked is served again -- sec 380",
	),
	(
		"revoke-already-is-already",
		"node/revoke.c",
		"\t\t\t\treturn FZN_NODE_REVOKE_ALREADY;\n\t\t\tif (!id->hash->hash(id->hash->ctx, target",
		"\t\t\t\t;\n\t\t\tif (!id->hash->hash(id->hash->ctx, target",
		"revoking a revoked grantee again must say so rather than mint a second record the store refuses as a stale copy, which an operator reads as the revocation having failed -- sec 380",
	),
	(
		"revocations-load-skips-pre-join",
		"node/revoke.c",
		"\telse\n\t\treturn 1;\t/* see the header */\n",
		"\telse\n\t\toffer = fzn_revocation_offer_root(rec);\n",
		"a record a node issued as its own root before it joined verifies against nothing it now trusts, so admitting it fails the whole load and the node will not start -- sec 383, 384",
	),
	(
		"votes-stale-copy-not-saved",
		"node/revoke.c",
		"\tif (err != FZN_CHAIN_OK || !holds_exactly(revocations, hash, pull->record, rec)) {\n",
		"\tif (err != FZN_CHAIN_OK) {\n",
		"a stale copy that admission accepts without taking would be saved over the withdrawal that superseded it, and a restart revokes again -- sec 399",
	),
	(
		"votes-refusal-does-not-stop-the-pull",
		"node/revoke.c",
		"\t\tpull->refused++;\n\t\treturn FZN_NODE_PULL_OK;\n",
		"\t\tpull->refused++;\n\t\treturn FZN_NODE_PULL_REFUSED;\n",
		"a pull from any peer that stops at the first vote it cannot admit lets one peer's junk keep this node from learning the rest -- sec 399",
	),
	(
		"votes-load-reads-learned-votes",
		"node/revoke.c",
		"\t\terr = walk_slot(&w, FZN_PERSIST_VOTE, vote_walked);\n",
		"\t\t(void)vote_walked;\n",
		"a restart that does not re-admit learned votes forgets every vote it did not issue, and a revocation falls short of its quorum again -- sec 399",
	),
	(
		"votes-load-skips-only-the-superseded",
		"node/revoke.c",
		"\t\t                            fzn_revocation_grantee(rec)))\n\t\t\treturn 1;\n\t\treturn walk_failed(w, cerr);\n",
		"\t\t                            fzn_revocation_grantee(rec)))\n\t\t\treturn 1;\n\t\treturn 1;\n",
		"a learned vote that will not admit and whose triple nothing else holds is a store changed underneath the node, not a copy to skip -- sec 399",
	),
	(
		"votes-load-superseded-is-not-fatal",
		"node/revoke.c",
		"\t\t                            fzn_revocation_grantee(rec)))\n\t\t\treturn 1;\n",
		"\t\t                            fzn_revocation_grantee(rec)))\n\t\t\treturn walk_failed(w, cerr);\n",
		"a node whose own vote came back from a peer and was then withdrawn would refuse to start -- sec 399",
	),
	(
		"revoke-member-offers-its-chain",
		"node/revoke.c",
		"\t                            authority ? fzn_revocation_offer_chain(rec, hops,\n\t                                                                   authority->hop_count)\n\t                                      : fzn_revocation_offer_root(rec),\n",
		"\t                            fzn_revocation_offer_root(rec),\n",
		"a member's revocation offered as the root's names an issuer that is not the root, so the store refuses it and the member cannot cut off a device it paired -- sec 385",
	),
	(
		"revoke-member-needs-delegable",
		"node/revoke.c",
		"\t                     FZN_PUBKEY_LEN) != 0\n\t           || !fzn_hop_delegable(hops[authority->hop_count - 1u])) {\n",
		"\t                     FZN_PUBKEY_LEN) != 0) {\n",
		"a holder whose grant cannot be passed on is no grantor and has no standing to revoke; asking late reports the refusal as a full store -- sec 385",
	),
	(
		"revocations-load-admits-own-through-chain",
		"node/revoke.c",
		"\telse if (w->self && memcmp(",
		"\telse if (0 && w->self && memcmp(",
		"a member that does not re-admit its own revocations at start serves every device it cut off again after a restart -- sec 385",
	),
	(
		"revocations-load-own-capability-only",
		"node/revoke.c",
		"\telse if (w->self && memcmp(fzn_revocation_issuer(rec), w->self, FZN_PUBKEY_LEN) == 0\n\t         && memcmp(fzn_revocation_capability(rec), w->granted, sizeof(*w->granted)) == 0)\n",
		"\telse if (w->self && memcmp(fzn_revocation_issuer(rec), w->self, FZN_PUBKEY_LEN) == 0)\n",
		"a member's record for a capability its chain does not carry can never admit, and offering it fails the whole load, so the node will not start -- sec 385",
	),
	(
		"unrevoke-names-the-whole-record",
		"node/revoke.c",
		"\t\tif (!id->hash->hash(id->hash->ctx, target, sizeof(target), previous,\n\t\t                    sizeof(previous)))\n",
		"\t\tif (!id->hash->hash(id->hash->ctx, target, sizeof(target), previous,\n\t\t                    sizeof(previous) - 1u))\n",
		"a withdrawal names the record it undoes by the hash of all of it; any other hash names nothing the store holds, and the undo is refused -- sec 386",
	),
	(
		"unrevoke-only-what-is-in-force",
		"node/revoke.c",
		"\t\tif (!held || fzn_revocation_is_withdrawal(prev_rec))\n\t\t\treturn FZN_NODE_REVOKE_NOT_REVOKED;\n",
		"\t\tif (!held)\n\t\t\treturn FZN_NODE_REVOKE_NOT_REVOKED;\n",
		"undoing a withdrawal mints a withdrawal of a withdrawal, which admission refuses, and an operator is told the store failed rather than that there was nothing to undo -- sec 386",
	),
	(
		"admin-serves-remove-revocation",
		"node/admin.c",
		"\tif (request->parsed == FZN_VERB_REMOVE && subject_revocation(request, &rest, &rest_len)\n\t    && rest && admin->revocations)\n\t\treturn unrevoke_peer(admin, rest, rest_len, reply, reply_cap);\n",
		"",
		"with no verb to undo a revocation, an operator who revoked the wrong device can only re-pair it under a new key -- sec 386",
	),
	(
		"roster-a-suspension-is-not-active",
		"roster/roster.c",
		"\tif (distinct > 0u)\n\t\treturn FZN_ROSTER_SUSPENDED;\n",
		"",
		"a removal that does not suspend leaves the removed contact active until agreement, which is fuzzypickles' location leak -- sec 394",
	),
	(
		"roster-expiry-does-not-withdraw",
		"roster/roster.c",
		"\t                     authority->capability, latest, authority->sign, NULL, NULL, &verdict)\n",
		"\t                     authority->capability, (uint64_t)1000u, authority->sign, NULL, NULL, &verdict)\n",
		"judged against a clock, a record written while its grant held is refused once the grant expires, and only a revocation withdraws -- sec 394",
	),
	(
		"roster-revoked-writer-counts-for-nothing",
		"roster/roster.c",
		"\t\tif (revoked[i]\n\t\t    && !fzn_revocation_act_stands(",
		"\t\tif (0 && revoked[i]\n\t\t    && !fzn_revocation_act_stands(",
		"a writer counted whatever its revocations lets a revoked, stolen device add contacts and suspend or retire the user's roster -- sec 394",
	),
	(
		"roster-second-add-conflicts",
		"roster/roster.c",
		"\t\t\treturn FZN_ROSTER_OK;\t/* the same add, again */\n\t\treturn FZN_ROSTER_ERR_CONFLICT;\n",
		"\t\t\treturn FZN_ROSTER_OK;\t/* the same add, again */\n",
		"a second, different add of one incarnation silently rewrites which add it was, so the answer depends on which arrived last -- sec 388",
	),
	(
		"roster-verifies-under-writer",
		"roster/roster.c",
		"\tif (!authority->sign->verify(authority->sign->ctx, fzn_roster_writer(rec), rec.base,\n",
		"\tif (!authority->sign->verify(authority->sign->ctx, authority->root, rec.base,\n",
		"a record verified under any key but its own writer's lets one host speak as another, and standing is then checked for the wrong key -- sec 388",
	),
	(
		"roster-standing-names-the-writer",
		"roster/roster.c",
		"\treturn memcmp(verdict.grantee, writer, FZN_PUBKEY_LEN) == 0;\n",
		"\treturn 1;\n",
		"any valid chain from the root would give any writer standing, including one granted to somebody else -- sec 388",
	),
	(
		"roster-add-carries-no-body",
		"roster/roster.c",
		"\t    || fzn_roster_record_fzn_roster_validate(v) != SITU_OK)\n\t\treturn FZN_ROSTER_ERR_SHAPE;\n\tout->base",
		")\n\t\treturn FZN_ROSTER_ERR_SHAPE;\n\tout->base",
		"an add carrying a setting or a body, or a record of no incarnation, is opened -- a second encoding of one statement, signed and read by nothing -- secs 388, 1367",
	),
	(
		"revocation-quorum-counts",
		"chain/revocation.c",
		"\tsize_t i, q = store->quorum ? store->quorum : 1u;\n",
		"\tsize_t i, q = 1u;\n",
		"a quorum nobody reads makes one entitled issuer enough, which is the single stolen admin sec 394's k-of-n exists to stop -- sec 397",
	),
	(
		"revocation-latch-holds",
		"chain/revocation.c",
		"\tif (cast >= q && left < q) {\n\t\tif (current)\n\t\t\t*current = epoch;\n\t\treturn HOP_LATCHED;\n\t}\n",
		"",
		"with no latch one withdrawal undoes a k-of-n revocation, so a single admin can reinstate what k agreed to remove -- sec 397",
	),
	(
		"revocation-second-stratum-drops-fallen-admins",
		"chain/revocation.c",
		"\tjudge_links(store, grantors, grantees, hop_count, capability, admin_ok, revoked);\n",
		"\tjudge_links(store, grantors, grantees, hop_count, capability, NULL, revoked);\n",
		"judged in one stratum, an admin whose own chain is revoked still votes, and two admins revoking each other leave an answer that depends on order -- sec 397",
	),
	(
		"revocation-admin-chain-names-the-issuer",
		"chain/revocation.c",
		"\tif (!fzn_ct_memeq(verdict.grantee, issuer, FZN_PUBKEY_LEN))\n\t\treturn FZN_CHAIN_ERR_CHAIN_INVALID;\n",
		"",
		"any admin's chain would let anybody vote as an admin by stapling it to their own record -- sec 397",
	),
	(
		"revocation-admin-second-chain-conflicts",
		"chain/revocation.c",
		"\t\treturn memcmp(&store->admins[a], &ad, sizeof(ad)) == 0 ? FZN_CHAIN_OK\n\t\t                                                        : FZN_CHAIN_ERR_CHAIN_INVALID;\n",
		"\t\treturn FZN_CHAIN_OK;\n",
		"an admin shown on two chains keeps whichever arrived first, so whether its vote survives a revocation of one road depends on arrival order -- sec 397",
	),
	(
		"revocation-quorum-refuses-zero",
		"chain/revocation.c",
		"\tif (!store || quorum == 0u)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n\tif (admin_capability",
		"\tif (!store)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n\tif (admin_capability",
		"a caller asking for quorum 0 has made a mistake, and reading it as 1 would hide it -- sec 397",
	),
	(
		"revocation-set-k-refuses-zero",
		"chain/revocation.c",
		"\tif (!store || quorum == 0u)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n\tif (store->quorum != quorum) {",
		"\tif (!store)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n\tif (store->quorum != quorum) {",
		"a k of 0 taken by the store reads as 1, so one issuer revokes alone -- sec 418",
	),
	(
		"revocation-epoch-closes-at-k",
		"chain/revocation.c",
		"\t\t    && (entry->epoch > epoch || (entry->epoch == epoch && entry->withdrawn)))\n\t\t\tleft++;\n\t}\n\treturn left >= q;\n",
		"\t\t    && (entry->epoch > epoch || (entry->epoch == epoch && entry->withdrawn)))\n\t\t\tleft++;\n\t}\n\treturn left >= 1u;\n",
		"an epoch one issuer can close is a latch one issuer can open, which is the single stolen admin the latch exists to stop -- sec 400",
	),
	(
		"revocation-epoch-past-counts-as-leaving",
		"chain/revocation.c",
		"\t\t    && (entry->epoch > epoch || (entry->epoch == epoch && entry->withdrawn)))\n",
		"\t\t    && (entry->epoch == epoch && entry->withdrawn))\n",
		"an issuer that has moved to a later epoch has left this one, and not counting it leaves an undone epoch shut for ever once its voters re-vote -- sec 400",
	),
	(
		"revocation-withdrawal-names-its-epoch",
		"chain/revocation.c",
		"\t\tif (store->entries[at].epoch != fzn_revocation_epoch(record))\n\t\t\treturn FZN_CHAIN_ERR_UNKNOWN_TARGET;\n",
		"",
		"a withdrawal that may name another epoch than its revocation's counts toward closing an epoch its vote was never in -- sec 400",
	),
	(
		"revocation-epoch-recorded-on-append",
		"chain/revocation.c",
		"\tstore->entries[store->used].epoch = fzn_revocation_epoch(record);\n\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n\t/* An answer",
		"\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n\t/* An answer",
		"an entry that does not keep its record's epoch is judged in whatever epoch its slot held -- sec 400",
	),
	(
		"revocation-epoch-recorded-on-re-revocation",
		"chain/revocation.c",
		"\t\t\tentry->withdrawn = 0;\n\t\t\tentry->epoch = fzn_revocation_epoch(record);\n",
		"\t\t\tentry->withdrawn = 0;\n",
		"a re-revocation left in its withdrawn vote's epoch re-shuts the latch an undo opened, which is the defect sec 399 found -- sec 400",
	),
	(
		"node-votes-in-the-open-epoch",
		"node/revoke.c",
		"\t\t\tcerr = fzn_revocation_reissue(\n\t\t\t        id->pubkey, capability, grantee, now,\n\t\t\t        fzn_revocation_current_epoch(revocations, root, capability, grantee),\n",
		"\t\t\tcerr = fzn_revocation_reissue(\n\t\t\t        id->pubkey, capability, grantee, now, 0u,\n",
		"a node re-voting in the epoch an undo closed is ignored under the root's floor, or re-shuts the latch on its own vote -- secs 400, 403",
	),
	(
		"revocation-root-revokes-alone",
		"chain/revocation.c",
		"\t\tif (!entry->withdrawn)\n\t\t\treturn 1;\n\t\tif (!h->has_floor || entry->epoch > h->floor)\n",
		"\t\tif (!h->has_floor || entry->epoch > h->floor)\n",
		"a root that is one vote of k cannot cut off a lost device from a lone surviving host -- sec 403",
	),
	(
		"revocation-root-undo-sets-the-floor",
		"chain/revocation.c",
		"\t\t\th->floor = entry->epoch;\n\t\th->has_floor = 1;\n",
		"\t\t\th->floor = entry->epoch;\n",
		"a root's undo that leaves the votes of its epoch counting cannot open a latch the admins shut -- sec 403",
	),
	(
		"revocation-root-undo-moves-the-next-vote",
		"chain/revocation.c",
		"\t\tfirst = h->floor + 1u;\n",
		"\t\tfirst = 0u;\n",
		"a vote cast after a root's undo into the undone epoch is ignored by the floor, so a re-vote would count for nothing -- sec 403",
	),
	(
		"roster-root-retires-alone",
		"roster/roster.c",
		"\t\tif (w->hop_count == 0u)\n\t\t\treturn FZN_ROSTER_RETIRED;\n",
		"",
		"a root that must find k - 1 others to retire a contact cannot act for the estate from a lone surviving host -- sec 403",
	),
	(
		"root-set-admit-unvalidated",
		"chain/root_log.c",
		"\t\t    && fzn_root_act_record_fzn_root_add_validate(v) == SITU_OK)\n",
		"\t\t    )\n",
		"a root add of another version admitted to the root set -- secs 405, 1369",
	),
	(
		"root-set-removed-acts-need-the-cut",
		"chain/root_log.c",
		"\t\tif (!acts || all_zero(c->cut, FZN_ROOT_ACT_ID_LEN)\n\t\t    || !acts->stands(acts->ctx, root, c->cut, act))\n\t\t\treturn 0;\n",
		"",
		"a removed root whose every act still counts is a stolen root that was never removed -- sec 405",
	),
	(
		"root-set-an-add-counts-as-an-act",
		"chain/root_log.c",
		"\t\t\tif (counts_in(set, acts, st, c->signer, c->id)) {\n",
		"\t\t\tif (member_in(set, st, c->signer)) {\n",
		"an add judged by who signed it rather than whether that act counts lets a thief's root, added after the cut, stand -- sec 405",
	),
	(
		"root-set-removal-needs-a-member",
		"chain/root_log.c",
		"\t\t\tif (!is_add(&set->changes[i])\n\t\t\t    && member_in(set, st, set->changes[i].signer))\n",
		"\t\t\tif (!is_add(&set->changes[i]))\n",
		"a removal counted from any signer lets a root the thief added after the cut remove the honest root -- sec 405",
	),
	(
		"root-set-genesis-is-a-member",
		"chain/root_log.c",
		"\tif (fzn_ct_memeq(set->genesis, key, FZN_PUBKEY_LEN))\n\t\treturn 1;\n",
		"",
		"a set whose genesis root is not a member has no root to start from -- sec 405",
	),
	(
		"root-set-unsettled-takes-every-removal",
		"chain/root_log.c",
		"\tmemcpy(st->rem_ok, st->seen, n);\n\tgrow_members(set, st->acts, st);\n",
		"",
		"a set that never settles, answered from whichever round came last, answers by the parity of its record count rather than toward removal -- sec 405",
	),
	(
		"chain-a-removed-roots-grant-must-count",
		"chain/chain.c",
		"\t\t                                     hops[0].base, FZN_HOP_LEN)\n\t\t    || !set->counts(set->ctx, fzn_hop_grantor(hops[0]), act))\n",
		"\t\t                                     hops[0].base, FZN_HOP_LEN))\n",
		"a chain from a removed root verifying whatever its cut says is a stolen root's grants still honoured -- sec 406",
	),
	(
		"revocation-admits-a-member-root",
		"chain/revocation.c",
		"\t    && !(store->roots\n\t         && store->roots->member(store->roots->ctx, fzn_revocation_issuer(record))))\n",
		"\t    && 1)\n",
		"a second root whose revocations are refused as another estate's cannot act alone for the estate -- sec 406",
	),
	(
		"revocation-a-root-entry-must-count",
		"chain/revocation.c",
		"\t\treturn store->roots->member(store->roots->ctx, entry->issuer)\n\t\t       && store->roots->counts(store->roots->ctx, entry->issuer, entry->held);\n",
		"\t\treturn store->roots->member(store->roots->ctx, entry->issuer);\n",
		"a removed root whose revocations after its cut still count is a thief whose removals still stand -- sec 406",
	),
	(
		"revocation-a-root-is-entitled-everywhere",
		"chain/revocation.c",
		"\tif (store->roots && store->roots->member(store->roots->ctx, entry->issuer))\n\t\treturn root_entry(store, entry, NULL);\n",
		"",
		"a root that may revoke only the chains it began is not the estate's full authority -- sec 406",
	),
	(
		"revocation-an-entry-holds-its-record",
		"chain/revocation.c",
		"\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n",
		"\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n",
		"an entry that does not know which record it holds cannot be asked about a removed root's log, and its revocation before the cut stops counting -- sec 406",
	),
	(
		"root-view-counts-is-counts",
		"chain/root_log.c",
		"\treturn fzn_root_view_counts((const fzn_root_view_t *)ctx, root, act);\n",
		"\t(void)act;\n\treturn fzn_root_view_member((const fzn_root_view_t *)ctx, root);\n",
		"a view whose counts answers membership honours everything a removed root ever did -- sec 406",
	),
	(
		"node-roots-learn-refuses-what-will-not-admit",
		"node/roots.c",
		"\t\tif (err != FZN_ROOT_LOG_OK)\n\t\t\treturn FZN_NODE_ROOTS_REFUSED;\n\t}\n\tsettle(roots);\n\treturn fzn_node_roots_save(",
		"\t}\n\tsettle(roots);\n\treturn fzn_node_roots_save(",
		"a node that saves a root record nobody signed makes it count at the next restart -- sec 407",
	),
	(
		"node-roots-learn-settles-the-view",
		"node/roots.c",
		"\t\t\treturn FZN_NODE_ROOTS_REFUSED;\n\t}\n\tsettle(roots);\n\treturn fzn_node_roots_save(",
		"\t\t\treturn FZN_NODE_ROOTS_REFUSED;\n\t}\n\treturn fzn_node_roots_save(",
		"a root learned and not settled into the view is not a root until the node restarts -- sec 407",
	),
	(
		"node-roots-load-admits-or-fails",
		"node/roots.c",
		"\t\t\tif (err != FZN_ROOT_LOG_OK)\n\t\t\t\treturn FZN_NODE_ROOTS_STORE;\n\t\t}\n\t\t(*count)++;",
		"\t\t}\n\t\t(*count)++;",
		"a stored root record that no longer verifies, skipped at start, is a changed store the node carries on over -- sec 407",
	),
	(
		"node-roots-own-key-acts-only-standing",
		"node/roots.c",
		"\tif (roots->key_held && fzn_root_view_stands(&roots->view, roots->key)) {\n",
		"\tif (roots->key_held) {\n",
		"a node that acts as a root with a key no root ever added makes itself a root -- sec 409",
	),
	(
		"node-roots-forked-log-is-not-extended",
		"node/roots.c",
		"\tif (roots->journal && fzn_node_journal_forked(roots->journal, pubkey))\n\t\treturn FZN_NODE_ROOTS_FORKED;\n",
		"",
		"extending a forked log picks a branch, which is the thief's choice to make as readily as the owner's -- sec 409",
	),
	(
		"node-roots-a-change-is-logged",
		"node/roots.c",
		"\terr = fzn_node_roots_log_act(roots, store, as, sign,\n",
		"\terr = FZN_NODE_ROOTS_OK;\n\tif (0) err = fzn_node_roots_log_act(roots, store, as, sign,\n",
		"a root change that is in the set and not in its root's log falls at that root's removal whatever the cut -- sec 409",
	),
	(
		"node-roots-one-key-per-node",
		"node/roots.c",
		"\tif (roots->key_held\n\t    || store->load(store->ctx, FZN_PERSIST_OWN_ROOT, NULL, probe, sizeof(probe), &len)) {\n",
		"\tif (0) {\n",
		"a second root key made over the first loses the first, and with it a root the estate still counts -- sec 409",
	),
	(
		"admin-a-root-revocation-is-logged",
		"node/revoke.c",
		"\tif (roots\n\t    && fzn_node_roots_log_signed(roots, store, id->pubkey, id->sign, id->pubkey,\n",
		"\tif (0\n\t    && fzn_node_roots_log_signed(roots, store, id->pubkey, id->sign, id->pubkey,\n",
		"a revocation not logged where it is made falls at its signer's removal whatever its cut, and never reaches the journal -- secs 409, 504",
	),
	(
		"admin-local-changes-roots",
		"node/admin.c",
		"\tif ((request->parsed == FZN_VERB_ADD || request->parsed == FZN_VERB_REMOVE)\n\t    && subject_word(request, \"root\", &rest, &rest_len) && rest && admin->roots)\n",
		"\tif (0)\n",
		"a node whose owner cannot add or remove a root has a root set nobody can change -- sec 409",
	),
	(
		"roster-tie-goes-to-greater-writer",
		"roster/roster.c",
		"\t              FZN_PUBKEY_LEN) > 0;\n",
		"\t              FZN_PUBKEY_LEN) < 0;\n",
		"two hosts must break a tie between live incarnations the same way, and the rule written down is the greater writer -- sec 388",
	),
	(
		"roster-writer-accessor-reads-the-writer",
		"roster/roster.h",
		"\treturn rec.base + FZN_ROSTER_OFF_WRITER;\n",
		"\treturn rec.base + FZN_ROSTER_OFF_SUBJECT;\n",
		"an accessor reading the subject as the writer verifies every record under the key it is about, not the key that signed it -- sec 388",
	),
	(
		"roster-retires-at-k",
		"roster/roster.c",
		"\tif (distinct >= k)\n\t\treturn FZN_ROSTER_RETIRED;\n",
		"\tif (distinct > k)\n\t\treturn FZN_ROSTER_RETIRED;\n",
		"retiring on one agreement more than the estate asks for leaves a removal suspended for good where the holder set k -- sec 394",
	),
	(
		"roster-retirement-counts-distinct-hosts",
		"roster/roster.c",
		"\t\tif (j == distinct)\n\t\t\tkeys[distinct++] = w->key;\n",
		"\t\tkeys[distinct++] = w->key;\n",
		"one host removing under two grants would count as two, and a single stolen device could retire what needs two -- sec 394",
	),
	(
		"roster-bundle-length-is-exact",
		"roster/roster.c",
		"\tif (fzn_roster_record_fzn_roster_bundle_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)\n",
		"\tif (fzn_roster_record_fzn_roster_bundle_required(bytes, (uint32_t)len, &need) != SITU_OK || need > len)\n",
		"a bundle with trailing bytes is a second encoding of one bundle, and a store keyed on the bytes holds both -- secs 389, 1368",
	),
	(
		"admin-remote-refuses-mutation",
		"node/admin.c",
		"\tif (fzn_verb_mutates(request.parsed))\n\t\treturn answer_text(out, reply_cap, FZN_REPLY_DENIED,\n\t\t                   \"a remote caller may not change this node\");\n",
		"",
		"a device's grant to use a node is not authority to change it; a remote caller told unsupported rather than denied has been told the verb is missing, not that it is refused -- sec 381",
	),
	(
		"admin-remote-silent-to-denied",
		"node/admin.c",
		"\tif (!admin || !admin->state || !req || !reply || result != FZN_NODE_REMOTE_GRANTED)\n",
		"\tif (!admin || !admin->state || !req || !reply || result == FZN_NODE_REMOTE_DROPPED)\n",
		"a caller the chain refused -- a revoked device among them -- would be answered, which tells it which node it reached and that the node is up -- sec 381",
	),
	(
		"aead-open-checks-the-tag",
		"session/aead_monocypher.c",
		"\treturn crypto_aead_unlock(text, tag, key, nonce, aad, aad_len, text, text_len) == 0;\n",
		"\treturn 1;\n",
		"an open that ignores the tag turns an authenticated channel into an obfuscated one, and the plaintext it hands back is whatever an attacker chose",
	),
	(
		"hash-covers-the-whole-input",
		"session/hash_monocypher.c",
		"\tcrypto_blake2b(out, out_len, in, in_len);\n",
		"\tcrypto_blake2b(out, out_len, in, 0);\n",
		"a digest over none of its input is stable, well-formed and identical for every message, which is what a commitment must never be",
	),
	(
		"agree-refuses-an-all-zero-shared-secret",
		"session/agree_monocypher.c",
		"\treturn any != 0;\n",
		"\treturn 1;\n",
		"an all-zero X25519 output is what a low-order peer public key produces, and accepting it agrees a key an attacker knows -- the check is contributory behaviour and nothing above this binding repeats it",
	),
	(
		"persist-secret-mode-0600",
		"persist/persist_file.c",
		"\tfd = open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);\n",
		"\tfd = open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);\n",
		"the mode is set AT CREATION rather than chmod'ed afterwards precisely so a prekey secret is never briefly world-readable, and the window would be exactly as long as the write",
	),
	(
		"persist-absent-is-not-a-fault",
		"persist/persist_file.c",
		"\t\t\tPERSIST_LOG(store, \"persist/file\", FLOG_INFO,\n",
		"\t\t\tPERSIST_LOG(store, \"persist/file\", FLOG_WARN,\n",
		"a slot nothing has written yet is a host's first run, and reporting it as a problem would alarm on every start-up -- while sharing its return value with every real fault, which is why the severity is the whole distinction -- sec 220",
	),
	(
		"persist-foreign-file-is-named",
		"persist/persist_file.c",
		"\t\tPERSIST_LOG(store, \"persist/file\", FLOG_WARN,\n",
		"\t\tPERSIST_LOG(store, \"persist/file\", FLOG_INFO,\n",
		"a file too large for the caller's buffer, at this store's own name, is one this library did not write -- the opposite of the absent case it shares a return value with -- sec 220",
	),
	(
		"persist-save-names-the-step",
		"persist/persist_file.c",
		"\t\tsay_failed(store, \"create at mode 0600\", temp, errno);\n",
		"\t\tsay_failed(store, \"save\", temp, errno);\n",
		"the four steps of an atomic save fail for reasons a person acts on differently, and the `int` names none of them, so the verb is the content -- sec 220",
	),
	(
		"claim-file-contention-is-its-own-answer",
		"claim/claim_file.c",
		"\tif (held_out && (errno == EWOULDBLOCK || errno == EINTR))\n",
		"\tif (0 && held_out)\n",
		"EWOULDBLOCK is the only contention answer and everything else is a broken store rather than a busy one; a caller that read EACCES as `somebody else owns it` would wait for ever for an owner that does not exist",
	),
	(
		"spool-file-sidecar-belongs-to-this-blob",
		"spool/spool_file.c",
		"\tif (head[0] != BITS_VERSION || memcmp(head + BITS_OFF_ROOT, root, FZN_BLOB_HASH_LEN) != 0\n",
		"\tif (head[0] != BITS_VERSION\n",
		"a sidecar from another blob at a reused path would be read as this blob's progress, so leaves nobody has would be reported present and never re-requested",
	),
	(
		"spool-file-leaves-belong-to-this-blob",
		"spool/spool_file.c",
		"\tif (memcmp(head + BITS_OFF_ROOT, root, FZN_BLOB_HASH_LEN) != 0)\n\t\treturn FZN_SPOOL_ERR_ABSENT;\n",
		"\tif (0)\n\t\treturn FZN_SPOOL_ERR_ABSENT;\n",
		"a server asking whether it holds a root would read another blob's sidecar at that path as this blob held, and serve leaves that prove against nothing the asker named -- sec 424",
	),
	(
		"record-store-names-what-came-back",
		"record/store.c",
		"\"record/store\", FLOG_ERR,\n",
		"\"record/store\", FLOG_INFO,\n",
		"a record handed back under the wrong key may be perfectly well signed, so a signature check further up cannot catch it and this is the only layer that can see the backend is confusing sequences or issuers -- sec 216",
	),
	(
		"claim-refused-release-is-said",
		"claim/claim.c",
		"\"claim/hold\", FLOG_ERR,\n",
		"\"claim/hold\", FLOG_INFO,\n",
		"`held` is already cleared when the backend refuses, so this object believes the claim is gone while the world may disagree, nothing later retries it, and the return reaches a caller unwinding a failure path that is unlikely to look -- sec 216",
	),
	(
		"replay-refusal-is-said",
		"frame/freshness.c",
		"\"frame/replay\", FLOG_WARN,\n",
		"\"frame/replay\", FLOG_DEBUG,\n",
		"a replay is the security event this module exists to refuse, and FZN_FRESH_ERR_REPLAY reaches a caller that may do nothing with it -- one replay is a retransmission and a stream of them is somebody trying, which only a log accumulates -- sec 215",
	),
	(
		"replay-window-full-names-what-prunes",
		"frame/freshness.c",
		"\"frame/replay\", FLOG_CRIT,\n",
		"\"frame/replay\", FLOG_WARN,\n",
		"a full window refuses every FRESH frame, and nothing here prunes on its own -- fzn_replay_expire is the consumer's to call -- so this is either nobody expiring or a capacity below the arrival rate the horizon implies -- sec 215",
	),
	(
		"reasm-saturation-is-said",
		"chunk/reassembly.c",
		"\"chunk/reasm\", FLOG_WARN,\n\t\t          \"reassembly table saturated:",
		"\"chunk/reasm\", FLOG_DEBUG,\n\t\t          \"reassembly table saturated:",
		"one refused chunk and a table full for a minute look identical to a caller, and this module's own header argues that a table refusing when full is one a single sender can fill -- at debug the saturation is filtered out by default -- sec 214",
	),
	(
		"spool-backend-refusal-is-said",
		"spool/spool.c",
		"\"spool/store\", FLOG_ERR,\n",
		"\"spool/store\", FLOG_INFO,\n",
		"the leaf VERIFIED and then did not land, so the spool's bookkeeping and the storage disagree from now on and it will be asked for again for ever -- the consumer's own storage failing is not an informational event -- sec 214",
	),
	(
		"journal-anchor-refuses-a-standstill",
		"record/journal.c",
		"\tif (seq <= e->received)\n\t\treturn FZN_JOURNAL_ERR_DUPLICATE;\n\n\te->received = seq;",
		"\tif (seq < e->received)\n\t\treturn FZN_JOURNAL_ERR_DUPLICATE;\n\n\te->received = seq;",
		"a re-anchor at the exact sequence already received must be DUPLICATE, not OK: reporting a new anchor where nothing moved. The backwards case is strictly less, which < refuses too, and the seq-zero re-anchor is caught by the explicit zero check rather than this comparison -- so only the equal edge holds it. sec 286",
	),
	(
		"journal-gap-says-how-many",
		"record/journal.c",
		"\"record/journal\", FLOG_WARN,\n",
		"\"record/journal\", FLOG_DEBUG,\n",
		"one missed record and an hour of unreachability are the same FZN_JOURNAL_ERR_GAP, and they want different responses -- at debug the difference is filtered out by default and the caller is back to the return value -- sec 212",
	),
	(
		"journal-full-is-permanent",
		"record/journal.c",
		"\"record/journal\", FLOG_CRIT,\n\t\t\t            \"journal full",
		"\"record/journal\", FLOG_WARN,\n\t\t\t            \"journal full",
		"a full journal cannot track a NEW issuer at all and refuses rather than evicting, because forgetting an issuer readmits everything it ever sent -- it does not recover on its own, which is what separates it from every other refusal here -- sec 212",
	),
	(
		"state-conflict-names-the-other-issuer",
		"state/state.c",
		"\"state/cell\", FLOG_WARN,\n",
		"\"state/cell\", FLOG_DEBUG,\n",
		"two issuers competing for one cell is a fact about the deployment rather than about this call, and FZN_STATE_ERR_CONFLICT says only that the write was refused -- sec 212",
	),
	(
		"state-full-is-permanent",
		"state/state.c",
		"\"state/cell\", FLOG_CRIT,\n",
		"\"state/cell\", FLOG_WARN,\n",
		"a full state refuses rather than evicting because dropping a setting reverts it to a default nobody can trace, so the condition stands until somebody enlarges it -- sec 212",
	),
	(
		"chain-store-full-of-live-is-not-full-of-stale",
		"chain/chain_store.c",
		"\"chain/store\", FLOG_WARN,\n",
		"\"chain/store\", FLOG_NOTE,\n",
		"a store full of LIVE grants wants a bigger store and one full of stale entries wants a sweep; the return value is FZN_CHAIN_ERR_STORE_FULL either way, so the severity is the only thing separating a condition that resolves itself from one that does not -- sec 211",
	),
	(
		"chain-store-says-what-it-reclaimed",
		"chain/chain_store.c",
		"\"reclaimed an entry expired at",
		"\"NOT REACHED expired at",
		"admitting a chain can make an unrelated expired grant stop existing, and the caller asked for the first and never hears about the second -- sec 211",
	),
	(
		"revocation-full-is-permanent",
		"chain/revocation.c",
		"\"chain/revocation\", FLOG_CRIT,\n",
		"\"chain/revocation\", FLOG_WARN,\n",
		"this store never evicts because a revocation does not expire, so a full one refuses every withdrawal from then on -- the host has stopped being able to learn about revocations at all, which is the one condition here that does not recover on its own -- sec 211",
	),
	(
		"revocation-tombstone-full-is-inclusive",
		"chain/revocation.c",
		"\t\t\tif (store->used >= store->capacity)\n\t\t\t\treturn FZN_CHAIN_ERR_STORE_FULL;",
		"\t\t\tif (store->used > store->capacity)\n\t\t\t\treturn FZN_CHAIN_ERR_STORE_FULL;",
		"a withdrawal for a triple the store never held is appended as a tombstone, and that add has its own full check. The revocation-add path's full check is tested by admitting a fifth revocation; nothing drove a withdrawal for an unknown pair into a FULL store, so >= could weaken to > and, at used == capacity, append the tombstone at entries[capacity] -- one past the caller's array. sec 314",
	),
	(
		"link-snapshot-says-what-it-dropped",
		"link/link.c",
		"\tif (*dropped)\n\t\tLINK_LOG(table, \"link/snapshot\", FLOG_WARN,\n",
		"\tif (0)\n\t\tLINK_LOG(table, \"link/snapshot\", FLOG_WARN,\n",
		"a caller reading `dropped` learns a number; what no return value carries is that the dropped links are the SAME ones every call, so they are never selected, never sent on and never measured -- sec 209, and the first thing this library was ever able to say out loud",
	),
	(
		"link-init-clears-the-log",
		"link/link.c",
		"\ttable->log = NULL;\n",
		"\t;\n",
		"a table declared on a caller's stack would otherwise carry whatever was there, so whether this library talks would be decided by uninitialised memory -- sec 209",
	),
	(
		"link-print-unmeasured-is-not-measured",
		"cli/link_print.c",
		"\tif (t->unmeasured == t->usable)\n\t\treturn FZN_LINK_LINE_UNMEASURED;\n",
		"\tif (0)\n\t\treturn FZN_LINK_LINE_UNMEASURED;\n",
		"a table whose every usable link is still on the far end's declared metric would report MEASURED, so a caller testing `== FZN_LINK_LINE_MEASURED` acts on evidence that does not exist -- sec 202",
	),
	(
		"link-print-unusable-links-are-not-counted",
		"cli/link_print.c",
		"\t\tif (!e->usable)\n\t\t\tcontinue;\n",
		"\t\tif (0)\n\t\t\tcontinue;\n",
		"the unmeasured count exists to say how many links sched may still choose on a stranger's word, so counting unusable ones makes the number RISE when an operator switches a bad path off -- sec 202",
	),
	(
		"link-print-a-declared-lowest-is-marked",
		"cli/link_print.c",
		"\tif (!t->best->observations) {\n",
		"\tif (0) {\n",
		"a link asserted to be fast that nobody has used holds the lowest estimate and is the number a person reads, so printing it unmarked shows a stranger's claim in the typeface of evidence -- link.h seeds the prior to defend SELECTION, and this is the same hazard arriving through reporting",
	),
	(
		"link-view-a-declared-row-says-so",
		"gui/link_view.cpp",
		"\tif (!e->observations) {\n",
		"\tif (0) {\n",
		"the printer can say how MANY usable links are on a declared metric and names only the lowest; the row saying WHICH is the whole of what this widget adds, and without it an operator cannot tell which path to take out of service -- sec 202",
	),
	(
		"link-view-truncation-is-not-silent",
		"gui/link_view.cpp",
		"\t\t\trows_truncated_ = true;\n",
		"\t\t\trows_truncated_ = false;\n",
		"a table longer than the rows drawn hides the same links every time, since link/ never reorders -- fzn_link_snapshot's own finding, and a silent cut reproduces it on screen",
	),
	(
		"trust-print-self-is-not-an-absence",
		"cli/trust_print.c",
		"\t\tcase FZN_TRUST_SELF:\n\t\t\tsaid = FZN_TRUST_LINE_SELF;\n",
		"\t\tcase FZN_TRUST_SELF:\n\t\t\tsaid = FZN_TRUST_LINE_NONE;\n",
		"a self-anchored node is a working state and an unanchored one adopts whoever reaches it first, so reporting the first as the second invites an operator to fix a correct node into the dangerous one -- sec 201, and it is the mistake an earlier `default:` actually made",
	),
	(
		"trust-self-refuses-adopt",
		"trust/trust.c",
		"\t\tif (!(trust->source == FZN_TRUST_SELF && source == FZN_TRUST_PINNED)) {\n",
		"\t\tif (!(trust->source == FZN_TRUST_SELF)) {\n",
		"a self-rooted node must not be takeable by trust on first use, which is the whole reason sec 136 ships a node self-rooted rather than blank",
	),
	(
		"trust-self-permits-pin",
		"trust/trust.c",
		"\t\tif (!(trust->source == FZN_TRUST_SELF && source == FZN_TRUST_PINNED)) {\n",
		"\t\tif (1) {\n",
		"an operator pinning a real root over a self-root is the join, and refusing it would leave a self-rooted node unable to enter an estate at all",
	),
	(
		"trust-self-records-its-source",
		"trust/trust.c",
		"\treturn anchor(trust, own, FZN_TRUST_SELF, 0);\n",
		"\treturn anchor(trust, own, FZN_TRUST_PINNED, 0);\n",
		"a self-root recorded as pinned is indistinguishable from an estate an operator joined, which is the one distinction the source field exists to draw",
	),
	(
		"cli-prefix-needs-equals",
		"cli/cli.c",
		"\tif (arg[len] != '=')\n\t\treturn 0;\n",
		"\tif (0)\n\t\treturn 0;\n",
		"the matcher compares a prefix, so without this an option whose name merely starts with a known one is claimed and its value silently misread",
	),
	(
		"cli-product-bound-is-shared",
		"cli/cli.c",
		"\t\telse if (!parse_u32(value, &number) || number == FZN_PRODUCT_NONE || number > FZN_PRODUCT_MAX)\n",
		"\t\telse if (!parse_u32(value, &number) || number == FZN_PRODUCT_NONE)\n",
		"the bound belongs to chain/service.h and a value this accepted that the module refuses fails much later and somewhere else -- the wildcard would let a node claim to be every product",
	),
	(
		"cli-overflow-bounded",
		"cli/cli.c",
		"\t\tif (value > 0xffffffffu)\n\t\t\treturn 0;\n",
		"\t\tif (0)\n\t\t\treturn 0;\n",
		"a long run of digits must be refused rather than wrapped, since a wrapped service or product is a valid-looking number nobody typed",
	),
	(
		"cli-duplicate-refused",
		"cli/cli.c",
		"\t\tif (cli->dir)\n\t\t\treturn FZN_CLI_ERR_DUPLICATE;\n",
		"\t\tif (0)\n\t\t\treturn FZN_CLI_ERR_DUPLICATE;\n",
		"two values for one setting is an ambiguous invocation, and silently keeping either is how a configuration bug survives somebody reading the command line",
	),
	(
		"fingerprint-never-truncated",
		"trust/trust.c",
		"\tif (cap < FZN_TRUST_FINGERPRINT_LEN)\n\t\treturn FZN_TRUST_ERR_MALFORMED;\n",
		"\tif (cap < 8u)\n\t\treturn FZN_TRUST_ERR_MALFORMED;\n",
		"a truncated fingerprint is indistinguishable from a whole one at a glance, and comparing a prefix is the security decision sec 140 refuses to take on a caller's behalf",
	),
	(
		"fingerprint-carries-every-byte",
		"trust/trust.c",
		"\tfor (i = 0; i < FZN_PUBKEY_LEN; i++) {\n",
		"\tfor (i = 0; i < FZN_PUBKEY_LEN - 1u; i++) {\n",
		"a fingerprint that drops a byte makes two keys differing only in it compare alike, which is the whole of what a user is asked to check",
	),
	(
		"trust-sources-do-not-read-alike",
		"trust/trust.c",
		"\tcase FZN_TRUST_ADOPTED:\n\t\treturn \"adopted on first contact\";\n",
		"\tcase FZN_TRUST_ADOPTED:\n\t\treturn \"configured out of band\";\n",
		"TOFU's weakness is the first contact, so an adopted anchor shown as configured tells a user it was checked when nobody checked it",
	),
	(
		"body-escapes-non-printable",
		"log/log.c",
		"\t\tif (body[i] >= 0x20u && body[i] <= 0x7eu) {\n",
		"\t\tif (body[i] != 0x00u) {\n",
		"a body carrying a newline and a plausible sequence would otherwise draw a second entry in a viewer that no issuer ever signed, and an escape byte would drive the terminal it is drawn on",
	),
	(
		"body-measured-before-written",
		"log/log.c",
		"\tif (cap < needed)\n\t\treturn FZN_LOG_ERR_MALFORMED;\n",
		"\tif (cap < 1u)\n\t\treturn FZN_LOG_ERR_MALFORMED;\n",
		"the rendering is measured before anything is written so a short buffer leaves the caller's as it found it rather than holding a line that stops mid-escape",
	),
	(
		"log-print-names-what-was-evicted",
		"cli/log_print.c",
		"\tif (first > 1u) {\n",
		"\tif (0) {\n",
		"a log evicts by design, so a viewer that lists what it holds and stops presents a shorter history as a complete one -- sec 141; it moved here from gui/log_view.cpp with the wording in sec 168, and now guards both screens at once",
	),
	(
		"provision-envelope-verified",
		"provision/provision.c",
		"\tif (!verifier->verify(verifier->ctx, sponsor, card.base,\n"
		"\t                      FZN_PROVISION_BODY_LEN_AT(card.hop_count, card.proof_count,\n"
		"\t                                                card.host_len),\n"
		"\t                      card.base + FZN_PROVISION_OFF_SIGNATURE_AT(card.hop_count,\n"
		"\t                                                                 card.proof_count,\n"
		"\t                                                                 card.host_len)))\n"
		"\t\treturn FZN_PROVISION_ERR_SIGNATURE;\n",
		"\t(void)verifier;\n",
		"the three objects in a card are each public, so without the envelope anybody assembles a genuine hop with their own prekey record and the device sessions with them",
	),
	(
		"provision-tag-is-not-a-hop",
		"provision/provision.c",
		"\t    && which != FZN_PROVISION_RECORD_FZN_PROVISION_CARD_CHAIN_CHECK\n",
		"\t    && which != FZN_PROVISION_RECORD_FZN_PROVISION_CARD_OBJECT_CHECK\n"
		"\t    && which != FZN_PROVISION_RECORD_FZN_PROVISION_CARD_CHAIN_CHECK\n",
		"a card's body opens with fields shared by other objects, so without the tag one signature could be read as more than one of them",
	),
	(
		"provision-chain-starts-at-root",
		"provision/provision.c",
		"\t\t    || memcmp(fzn_hop_grantor(hop), from, FZN_PUBKEY_LEN) != 0)\n",
		"\t\t    )\n",
		"a card naming a root its chain does not start at makes the device pin a root nobody granted it under -- sec 391, and since sec 410 the root its proof reaches",
	),
	(
		"cli-node-is-a-key",
		"cli/cli.c",
		"\t\tif (!parse_hex(value, NULL, FZN_PUBKEY_LEN))\n\t\t\treturn FZN_CLI_ERR_VALUE;\n",
		"",
		"a --node that is not 64 hex digits is taken as a key of zeroes, and the request goes to nobody's node -- sec 421",
	),
	(
		"cli-pair-is-a-prekey",
		"cli/cli.c",
		"\t\tif (!parse_hex(value, NULL, FZN_PREKEY_LEN_TOTAL))\n\t\t\treturn FZN_CLI_ERR_VALUE;\n",
		"",
		"a truncated prekey paste is taken as the option and refused later as some other failure -- sec 421",
	),
	(
		"cli-udp-port-is-a-port",
		"cli/cli.c",
		"\t\tif (!parse_u32(value, &number) || number > 65535u)\n",
		"\t\tif (!parse_u32(value, &number))\n",
		"a port past 65535 is cut to sixteen bits and the node serves on a port nobody named -- sec 421",
	),
	(
		"cli-flag-is-the-whole-word",
		"cli/cli.c",
		"\tif (strcmp(arg, \"--udp6\") == 0) {\n",
		"\tif (strncmp(arg, \"--udp6\", 6) == 0) {\n",
		"--udp6=no turns IPv6 on, and --udp6x is somebody else's option taken -- sec 421",
	),
	(
		"cli-node-option-once",
		"cli/cli.c",
		"\t\tif (cli->socket)\n\t\t\treturn FZN_CLI_ERR_DUPLICATE;\n",
		"",
		"two --socket values and the last silently wins: the operator reads one socket and the node serves another -- sec 421",
	),
	(
		"text-a-fresh-key",
		"notes/text.c",
		"\tif (!rng->fill(rng->ctx, key, sizeof(key)))\n\t\treturn FZN_NOTE_ERR_CRYPTO;\n",
		"\tmemset(key, 0, sizeof(key));\n",
		"one key over two texts repeats (key, index) pairs and breaks the AEAD -- sec 423",
	),
	(
		"text-open-names-this-blob",
		"notes/text.c",
		"\t    || !fzn_ct_memeq(spool->root, ref->root, FZN_BLOB_HASH_LEN) || spool->leaves != leaves)\n",
		"\t    || spool->leaves != leaves)\n",
		"another blob's leaves are opened as this note's text -- sec 423",
	),
	(
		"text-open-waits-for-all",
		"notes/text.c",
		"\tif (!fzn_spool_complete(spool))\n\t\treturn FZN_NOTE_ERR_ABSENT;\n",
		"",
		"a text not all here is read as a store failure rather than as not here yet -- sec 423",
	),
	(
		"text-last-leaf-own-length",
		"notes/text.c",
		"\t\tsize_t sealed_len = (i + 1u == leaves ? last : (size_t)FZN_BLOB_LEAF_SIZE)\n",
		"\t\tsize_t sealed_len = (size_t)FZN_BLOB_LEAF_SIZE\n",
		"a short last leaf opened at a whole slot's length never opens, so most long notes cannot be read -- sec 423",
	),
	(
		"text-state-names-this-blob",
		"notes/text.c",
		"\tif (!spool || !fzn_ct_memeq(spool->root, ref->root, FZN_BLOB_HASH_LEN)\n",
		"\tif (!spool\n",
		"a spool for another blob makes a note's text HERE when it is not -- sec 423",
	),
	(
		"text-state-broken-is-not-pending",
		"notes/text.c",
		"\t    || fzn_blob_geometry(ref->length, &leaves, &last) != FZN_BLOB_OK)\n\t\treturn FZN_NOTE_TEXT_BROKEN;\n",
		"\t    || fzn_blob_geometry(ref->length, &leaves, &last) != FZN_BLOB_OK)\n\t\treturn FZN_NOTE_TEXT_PENDING;\n",
		"a reference that names nothing waits for ever as pending, where it should say broken -- sec 423",
	),
	(
		"notes-policy-is-spelled",
		"notes/store.h",
		"\tp.spelled = 1;\n",
		"\tp.spelled = 0;\n",
		"the one constructor builds a policy that denies everything, and every note a host writes is refused -- sec 425",
	),
	(
		"notes-admit-unspelled-first",
		"notes/store.c",
		"\tif (!policy.spelled)\n\t\treturn deny(why, FZN_NOTES_DENIAL_POLICY_UNSPELLED);\n",
		"",
		"a zeroed policy reads as a decision, and only the empty admitted set behind it saves the host -- sec 425",
	),
	(
		"notes-admit-reads-kind",
		"notes/store.c",
		"\tif (fzn_record_kind(rec) != FZN_NOTE_KIND || fzn_record_stream(rec) != FZN_NOTE_STREAM)\n",
		"\tif (fzn_record_stream(rec) != FZN_NOTE_STREAM)\n",
		"a sibling's record of any other kind, with a body that parses as a node, becomes a note -- sec 425",
	),
	(
		"notes-admit-reads-stream",
		"notes/store.c",
		"\tif (fzn_record_kind(rec) != FZN_NOTE_KIND || fzn_record_stream(rec) != FZN_NOTE_STREAM)\n",
		"\tif (fzn_record_kind(rec) != FZN_NOTE_KIND)\n",
		"a note record on another stream is admitted, and its sequence is compared against a ruler it was never measured on -- sec 425",
	),
	(
		"notes-admit-verifies",
		"notes/store.c",
		"\tif (fzn_record_verify(rec, sign) != FZN_RECORD_OK)\n",
		"\tif (0)\n",
		"anyone may write a note under a sibling's name, since the issuer field is bytes until the signature checks -- sec 425",
	),
	(
		"notes-admit-needs-admitted",
		"notes/store.c",
		"\tif (!admitted)\n\t\treturn deny(why, FZN_NOTES_DENIAL_NOT_ADMITTED);\n",
		"",
		"a stranger with a good signature writes into the user's notes -- sec 425",
	),
	(
		"notes-put-admits-inside",
		"notes/store.c",
		"\tif (fzn_notes_admit(policy, record, record_len, sign, why) != FZN_NOTES_ADMITTED)\n\t\treturn FZN_NOTES_ERR_DENIED;\n",
		"",
		"put files whatever it is handed, and admission is a check beside the write that somebody forgets -- sec 425",
	),
	(
		"notes-put-refuses-equivocation",
		"notes/store.c",
		"\t\t    && !(held_len == record_len && memcmp(bytes, record, record_len) == 0))\n\t\t\treturn FZN_NOTES_ERR_EQUIVOCATION;\n",
		"\t\t    && 0)\n\t\t\treturn FZN_NOTES_ERR_EQUIVOCATION;\n",
		"two records one writer signed at one sequence are both taken in turn, and hosts disagree about which is current -- sec 425",
	),
	(
		"notes-put-keeps-newer",
		"notes/store.c",
		"\t\tif (fzn_record_seq(rec) <= fzn_record_seq(held_rec))\n\t\t\treturn FZN_NOTES_OK;\n",
		"",
		"an old record arriving late undoes an edit, and the user watches a note revert -- sec 425",
	),
	(
		"notes-put-bounds-claims",
		"notes/store.c",
		"\t\t\tif (count >= bound)\n\t\t\t\treturn FZN_NOTES_ERR_FULL;\n",
		"",
		"a host takes claims past what a view or a list can hold, and the next list fails for every note -- sec 425",
	),
	(
		"notes-get-checks-placement",
		"notes/store.c",
		"\tif (!fzn_ct_memeq(check, key, FZN_PUBKEY_LEN))\n\t\treturn FZN_NOTES_ERR_SHAPE;\n",
		"",
		"a backend handing back another claim's record, well signed, is read as the claim that was asked for -- sec 425",
	),
	(
		"notes-author-index-before-chain",
		"notes/author.c",
		"\terr = index_takes(a, id);\n\tif (err != FZN_NOTES_OK)\n\t\treturn err;\n",
		"",
		"a note record the index would refuse is chained into the history anyway -- sec 517",
	),
	(
		"notes-author-says-an-older-index",
		"notes/author.c",
		"\treturn wrote ? FZN_NOTES_OK : FZN_NOTES_ERR_SHAPE;\n",
		"\treturn FZN_NOTES_OK;\n",
		"an edit the index calls older than its own record is reported written, and silently lost -- sec 517",
	),
	(
		"notes-within-group-passes-own-rows",
		"node/notes.c",
		"\tfor (r = 0; r < n_rows && !only; r++)\n",
		"\tfor (r = 0; r < n_rows; r++)\n",
		"a member's search within a group finds what was shared with it alone -- sec 1401",
	),
	(
		"node-notes-no-journal-said",
		"node/notes.c",
		"\tif (!n->chain)\n\t\treturn say(",
		"\tif (0)\n\t\treturn say(",
		"a node with no journal answers a well-formed write as malformed -- sec 517",
	),
	(
		"journal-write-hands-back-the-record",
		"node/journal.c",
		"\t*out_len = len;\n",
		"\t*out_len = 0;\n",
		"a note record chained into the journal never reaches the index -- sec 517",
	),
	(
		"notebook-view-counts-unreadable",
		"notes/view.c",
		"\t\t\tview->unreadable++;\n",
		"",
		"a damaged store looks like a smaller one, an absence reporting as a smaller success -- sec 425",
	),
	(
		"notebook-view-top-level-shows-unreachable",
		"notes/view.c",
		"\t\tif (view->mark[i])\n\t\t\tcontinue;\n",
		"\t\tif (1)\n\t\t\tcontinue;\n",
		"a note in a cycle, or waiting for its parent, is shown nowhere -- sec 425",
	),
	(
		"notebook-view-contested-needs-two-parents",
		"notes/view.c",
		"\t\tif (memcmp(claims[i]->parent, claims[end - 1u]->parent, FZN_TREE_ID_LEN) == 0)\n",
		"\t\tif (end - i == 1u)\n",
		"two writers agreeing on where a note is are reported as a conflict -- sec 425",
	),
	(
		"notes-author-refuses-unreadable",
		"notes/author.c",
		"&h->meta)\n\t    != FZN_NOTE_OK)\n\t\treturn FZN_NOTES_ERR_SHAPE;\n",
		"&h->meta)\n\t    != FZN_NOTE_OK)\n\t\tmemset(&h->meta, 0, sizeof(h->meta));\n",
		"an edit of a note a newer host wrote in a type this build cannot read writes its fields back empty, deleting it -- sec 426",
	),
	(
		"notes-author-own-claim-first",
		"notes/author.c",
		"\tif (fzn_notes_get(a->store, id, a->issuer, record, sizeof(record), &len) == FZN_NOTES_OK\n",
		"\tif (0 && fzn_notes_get(a->store, id, a->issuer, record, sizeof(record), &len) == FZN_NOTES_OK\n",
		"an edit starts from whichever writer's claim the view meets first, and undoes this host's own last edit -- sec 426",
	),
	(
		"notes-edit-keeps-labels",
		"notes/author.c",
		"\t\t\treturn FZN_NOTES_ERR_SHAPE;\n\t\tif (which & FZN_NOTES_EDIT_TITLE) {\n",
		"\t\t\treturn FZN_NOTES_ERR_SHAPE;\n\t\tcontent.labels_len = 0;\n\t\tif (which & FZN_NOTES_EDIT_TITLE) {\n",
		"every edit drops a note's labels, which fuzzypickles' copy did until their sec 146 -- sec 426",
	),
	(
		"notes-edit-keeps-unnamed-text",
		"notes/author.c",
		"\tif (which & FZN_NOTES_EDIT_TEXT) {\n",
		"\tif (1) {\n",
		"renaming a note discards its text -- sec 426",
	),
	(
		"notes-edit-keeps-created",
		"notes/author.c",
		"\t/* The note's own creation time; only the edit time moves. */\n\tmeta.edited_at_ms = now_ms;\n",
		"\t/* The note's own creation time; only the edit time moves. */\n\tmeta.edited_at_ms = now_ms;\n\tmeta.created_at_ms = now_ms;\n",
		"every edit makes a note new, and the creation time a user sorts by becomes the last edit's -- sec 426",
	),
	(
		"notes-edit-pending-not-blanked",
		"notes/author.c",
		"\t\tif (!opened || len != h.meta.content.length)\n\t\t\treturn FZN_NOTES_ERR_PENDING;\n",
		"\t\tif (!opened || len != h.meta.content.length) {\n\t\t\tmemset(payload_in, 0, FZN_NOTE_PAYLOAD_HEADER_LEN);\n\t\t\tpayload_in[0] = 1u;\n\t\t\tlen = FZN_NOTE_PAYLOAD_HEADER_LEN;\n\t\t}\n",
		"a content edit of a note whose blob is not here writes its other fields back empty -- sec 514",
	),
	(
		"notes-edit-keeps-place",
		"notes/author.c",
		"\treturn write_note(author, id, h.parent, h.order, h.content_type, &meta, now_ms);\n",
		"\treturn write_note(author, id, author->issuer, h.order, h.content_type, &meta, now_ms);\n",
		"editing a note moves it -- sec 426",
	),
	(
		"notes-edit-set-clear-disjoint",
		"notes/author.c",
		"\t    || (clear & (uint8_t)~FZN_NOTES_EDIT_FLAGS) != 0u || (set & clear) != 0u\n",
		"\t    || (clear & (uint8_t)~FZN_NOTES_EDIT_FLAGS) != 0u\n",
		"a request to set and clear one flag is answered by quietly picking one -- sec 426",
	),
	(
		"notes-edit-flag-mask",
		"notes/author.c",
		"\t    || (set & (uint8_t)~FZN_NOTES_EDIT_FLAGS) != 0u\n",
		"",
		"the blob flag is set without a reference behind it, and the text reads as a reference it is not -- sec 426",
	),
	(
		"notes-create-id-not-root",
		"notes/author.c",
		"\tif (is_root(id_out))\n\t\tid_out[0] = 1u;\n",
		"",
		"a random source answering zeros writes a note as the root, which is not a node -- sec 426",
	),
	(
		"notes-move-not-own-parent",
		"notes/author.c",
		"\tif (memcmp(id, parent, FZN_TREE_ID_LEN) == 0)\n\t\treturn FZN_NOTES_ERR_MALFORMED;\n",
		"",
		"a note made its own parent leaves the tree for the top level, which nobody meant -- sec 426",
	),
	(
		"notes-purge-asking-spelled",
		"notes/purge.h",
		"\ta.spelled = 1;\n",
		"\ta.spelled = 0;\n",
		"the one constructor builds a set every purge refuses, and no trash is ever emptied -- sec 427",
	),
	(
		"notes-purge-refuses-unspelled",
		"notes/purge.c",
		"\tif (!asking.spelled || (asking.count && !asking.hosts))\n\t\treturn FZN_NOTES_ERR_MALFORMED;\n",
		"",
		"a sibling list that could not be read reaches the empty set, and every trashed note is erased with nobody asked -- fuzzypickles' sec 20 defect, sec 427",
	),
	(
		"notes-purge-dedups",
		"notes/purge.c",
		"\t\tif (seen)\n\t\t\tcontinue;\n",
		"",
		"a host named twice can be answered once, and the purge waits for ever -- fuzzypickles' sec 20 defect, sec 427",
	),
	(
		"notes-purge-keeps-pinned",
		"notes/purge.c",
		"\tif (fzn_notes_purge_pending(store, id))\n\t\treturn FZN_NOTES_OK;\n",
		"",
		"queuing a purge again re-pins its set, which is the set defined beforehand recomputed -- sec 427",
	),
	(
		"notes-purge-ignores-strangers",
		"notes/purge.c",
		"\t\tif (!p.answered[i] && fzn_ct_memeq(p.asked[i], host, FZN_PUBKEY_LEN)) {\n",
		"\t\tif (!p.answered[i]) {\n",
		"a host outside the pinned set answers for all of them, and a note is erased while siblings hold it -- sec 427",
	),
	(
		"notes-purge-needs-every-answer",
		"notes/purge.c",
		"\t*complete = done == p.asked_count;\n",
		"\t*complete = done > 0u;\n",
		"the first answer is taken as consent, and the note is erased while another host still holds it -- sec 427",
	),
	(
		"notes-purge-erases-every-claim",
		"notes/purge.c",
		"\t\t\treturn FZN_NOTES_ERR_BACKEND;\n\t\tgone++;\n",
		"\t\t\treturn FZN_NOTES_ERR_BACKEND;\n\t\tgone++;\n\t\tbreak;\n",
		"a purge erases one writer's claim and the note stays readable under another's -- sec 427",
	),
	(
		"notes-purge-erases-only-its-note",
		"notes/purge.c",
		"\t\t    || memcmp(fzn_record_subject(rec), id, FZN_TREE_ID_LEN) != 0)\n",
		"\t\t    )\n",
		"emptying one note erases every note held -- sec 427",
	),
	(
		"notes-purge-due-waits",
		"notes/purge.c",
		"\t\tif (p.last_push_ms != 0u && now_ms - p.last_push_ms < FZN_NOTES_PURGE_RETRY_MS\n",
		"\t\tif (0\n",
		"every sweep re-asks every host about every purge -- sec 427",
	),
	(
		"notes-purge-trash-only-own",
		"notes/purge.c",
		"\t\tif (!fzn_ct_memeq(view->writers[i], self, FZN_PUBKEY_LEN)\n\t\t    || fzn_note_meta_open(",
		"\t\tif (fzn_note_meta_open(",
		"a host empties a sibling's trash for it -- sec 427",
	),
	(
		"notes-purge-trash-only-trashed",
		"notes/purge.c",
		"\t\t    || !(meta.flags & FZN_NOTE_FLAG_TRASHED))\n",
		"\t\t    )\n",
		"emptying the trash erases notes that were never in it -- sec 427",
	),
	(
		"notes-purge-pending-unreadable",
		"notes/purge.c",
		"\treturn fzn_notes_purge_get(store, id, &p) != FZN_NOTES_ERR_ABSENT;\n",
		"\treturn fzn_notes_purge_get(store, id, &p) == FZN_NOTES_OK;\n",
		"a purge row that will not read lets its note back into view and back onto the wire -- sec 427",
	),
	(
		"notes-purge-bounded",
		"notes/purge.c",
		"\t    || count >= FZN_NOTES_PURGE_MAX)\n",
		"\t    )\n",
		"the purge queue grows past what a list can hold, and then no purge can be swept -- sec 427",
	),
	(
		"notes-purge-nobody-is-consent",
		"notes/purge.c",
		"\tif (p.asked_count == 0u) {\n\t\t*complete = 1;\n",
		"\tif (0) {\n\t\t*complete = 1;\n",
		"a host on its own queues a purge nobody can ever answer -- sec 427",
	),
	(
		"import-surrogate-pair",
		"notes/import.c",
		"\t\t\t\tcp = 0x10000u + ((cp - 0xd800u) << 10) + (low - 0xdc00u);\n",
		"\t\t\t\tcp = low;\n",
		"an emoji in a Keep title arrives as half a character -- sec 429",
	),
	(
		"import-lone-surrogate-refused",
		"notes/import.c",
		"\t\t\t\t    || !hex4(s, len, i + 3u, &low) || low < 0xdc00u || low > 0xdfffu)\n\t\t\t\t\treturn STR_BAD;\n",
		"\t\t\t\t    || !hex4(s, len, i + 3u, &low) || low < 0xdc00u || low > 0xdfffu) {\n\t\t\t\t\tput_utf8(out, cap, &n, cp, &over);\n\t\t\t\t\tcontinue;\n\t\t\t\t}\n",
		"a lone surrogate is written into a note as bytes no UTF-8 reader accepts -- sec 429",
	),
	(
		"import-list-ticks",
		"notes/import.c",
		"\t\thead[0] = k->item_checked ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u;\n",
		"\t\thead[0] = 0u;\n",
		"a checklist imports with every tick lost -- sec 429",
	),
	(
		"import-labels-separated",
		"notes/import.c",
		"\tif (n)\n\t\tput(labels, sizeof(labels), &n, &nul, 1u, &over);\n",
		"",
		"two labels import as one, run together -- sec 429",
	),
	(
		"import-too-long-refused",
		"notes/import.c",
		"\tif (k.too_long) {\n\t\trefuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, title, e.title_len);\n",
		"\tif (0) {\n\t\trefuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, title, e.title_len);\n",
		"a note too long to hold is imported cut short, and nothing says so -- sec 429",
	),
	(
		"import-empty-refused",
		"notes/import.c",
		"\tif (e.title_len == 0u && e.text_len == 0u) {\n\t\trefuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, 0u);\n\t\treturn FZN_NOTES_OK;\n",
		"\tif (0) {\n\t\trefuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, 0u);\n\t\treturn FZN_NOTES_OK;\n",
		"an empty Keep object imports as an empty note -- sec 429",
	),
	(
		"import-knotes-unfolds",
		"pim/content_line.c",
		"\t\t\tif (i < len && (s[i] == ' ' || s[i] == '\\t')) {\n\t\t\t\ti++;\n\t\t\t\tcontinue;\n\t\t\t}\n",
		"",
		"every long KNotes note imports as its first 75 octets -- sec 429, the reader moved in sec 1617",
	),
	(
		"import-knotes-resets",
		"notes/import.c",
		"\t\t\tmemset(&e, 0, sizeof(e));\n\t\t\te.content_type = FZN_NOTE_TYPE_NOTE;\n",
		"\t\t\te.content_type = FZN_NOTE_TYPE_NOTE;\n",
		"one journal's text and creation time carry into the next, which a re-import then matches wrongly -- sec 429",
	),
	(
		"import-knotes-unterminated",
		"notes/import.c",
		"\tif (in)\n\t\trefuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, e.title_len);\n",
		"",
		"a truncated file's last note vanishes without a word -- sec 429",
	),
	(
		"import-knotes-case",
		"pim/content_line.c",
		"\t\tif (upper(a[i]) != upper((uint8_t)b[i]))\n",
		"\t\tif (a[i] != (uint8_t)b[i])\n",
		"a property written in lower case, which RFC 5545 allows, is not read -- sec 429, the reader moved in sec 1617",
	),
	(
		"import-refuses-escaped-nul",
		"notes/import.c",
		"\t\t\tif (cp == 0u || (cp >= 0xdc00u && cp <= 0xdfffu))\n",
		"\t\t\tif (cp >= 0xdc00u && cp <= 0xdfffu)\n",
		"a \\u0000 writes a NUL into a title, which notes/note.h says holds none -- sec 429",
	),
	(
		"import-refuses-raw-nul",
		"notes/import.c",
		"\t\tif (c == 0u)\n\t\t\treturn STR_BAD;\n",
		"",
		"a raw NUL inside a Keep string reaches a title -- sec 429",
	),
	(
		"import-knotes-refuses-nul",
		"pim/content_line.c",
		"\t\tif (c == 0u)\n\t\t\treturn -1;\n",
		"",
		"a NUL in a KNotes value reaches a title -- sec 429",
	),
	(
		"import-run-dedups",
		"notes/import.c",
		"\tif (e->created_at_ms || e->content_type == FZN_NOTE_TYPE_PERSON || e->content_type == FZN_NOTE_TYPE_EVENT\n\t    || e->content_type == FZN_NOTE_TYPE_TASK) {\n\t\tint before = imported_before(run, e);\n",
		"\tif (0) {\n\t\tint before = imported_before(run, e);\n",
		"a second import of the same export doubles every note -- sec 429",
	),
	(
		"import-run-dedup-by-title",
		"notes/import.c",
		"\t\t\tif (note.title_len == e->title_len\n\t\t\t    && memcmp(note.title, e->title, e->title_len) == 0\n",
		"\t\t\tif (1\n",
		"two notes made in one millisecond are one note to a re-import, and the second is never brought across -- sec 429",
	),
	(
		"import-run-keeps-created",
		"notes/import.c",
		"\t                             e->created_at_ms, run->now_ms, id);\n",
		"\t                             0u, run->now_ms, id);\n",
		"an imported note's creation time is the import's, so a re-import recognises nothing -- sec 429",
	),
	(
		"import-run-pending-is-refused",
		"notes/import.c",
		"\t\tif (before < 0) {\n",
		"\t\tif (0) {\n",
		"a re-import on a host still fetching a note's content takes it for a new note and writes a copy, which syncs to every device -- sec 577",
	),
	(
		"import-run-pending-is-told",
		"notes/import.c",
		"\t\t\tunknown = 1;\n",
		"",
		"a held note whose content is not here reads as no match, and the entry is imported again as a duplicate -- sec 577",
	),
	(
		"import-run-counts-pending",
		"notes/import.c",
		"\t\t\trun->pending++;\n",
		"",
		"a pending refusal is counted with the rest, so nobody is told that importing again will bring it -- sec 578",
	),
	(
		"node-notes-import-answers-pending",
		"node/notes.c",
		"\t             run.undated, run.refused, run.pending, run.attached,\n",
		"\t             run.undated, run.refused, (size_t)0, run.attached,\n",
		"the import reply says none of the refused are pending, and the notebook never tells the user to import again -- sec 578",
	),
	(
		"node-notes-own-user-only",
		"node/notes.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED, \"notes need this node's own user\");\n",
		"",
		"another user on the machine reads and writes this user's notes -- sec 431",
	),
	(
		"node-notes-escapes",
		"local/escape.c",
		"\t\tif (c <= 0x20u || c == '%' || c == ',' || c == 0x7fu) {\n",
		"\t\tif (c == '%') {\n",
		"a title with a space, a comma or a newline breaks the listing it is in -- sec 431",
	),
	(
		"node-notes-no-store-said",
		"node/notes.c",
		"\tif (!n->seal || !n->open)\n\t\treturn say(",
		"\tif (0)\n\t\treturn say(",
		"a node with no blob store answers a well-formed write as malformed -- sec 514",
	),
	(
		"node-notes-empty-asks-peers",
		"node/notes.c",
		"\tfor (i = 0; i < n->pull_count; i++)\n\t\tasked[n_asked++] = n->pulls[i];\n",
		"",
		"emptying the trash erases at once on a node whose pull peers still hold the notes -- sec 431",
	),
	(
		"node-notes-pending-not-read",
		"node/notes.c",
		"\tif (pending)\n\t\treturn say(reply, cap, FZN_REPLY_ERROR, \"the text is not here yet\");\n",
		"",
		"a note whose content is not here reads as an empty text -- sec 514",
	),
	(
		"node-notes-list-marks-pending",
		"node/notes.c",
		"\t\tf->flags = (uint8_t)(meta.flags | FZN_NODE_NOTES_LIST_PENDING);\n",
		"\t\tf->flags = meta.flags;\n",
		"a note whose content is not here lists as an untitled note, not a pending one -- sec 514",
	),
	(
		"reply-ok-room-leaves-ok",
		"local/vocabulary.c",
		"\treturn line > 4u ? line - 4u : 0u;\n",
		"\treturn line > 1u ? line - 1u : 0u;\n",
		"a page filled to the line's bound is refused whole, and the client hears nothing -- sec 514",
	),
	(
		"node-notes-file-private",
		"node/notes.c",
		"\t\tfd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);\n",
		"\t\tfd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);\n",
		"a note written out to a file is readable by every user on the machine -- sec 431",
	),
	(
		"notes-sync-index-skips-pending",
		"notes/sync.c",
		"\t\t    || fzn_notes_purge_pending(store, fzn_record_subject(rec))\n\t\t    || !fzn_notes_sync_scope_admits(scope, rec))\n\t\t\tcontinue;\n\t\tif (n != i)\n",
		"\t\t    || !fzn_notes_sync_scope_admits(scope, rec))\n\t\t\tcontinue;\n\t\tif (n != i)\n",
		"a sibling that has just erased a note for a purge is handed it again and keeps it -- fuzzypickles' resurrection defect, sec 432",
	),
	(
		"notes-sync-pull-asked-only",
		"notes/sync.c",
		"\t\tif (!asked || fzn_notes_purge_pending(store, fzn_record_subject(rec))) {\n",
		"\t\tif (fzn_notes_purge_pending(store, fzn_record_subject(rec))) {\n",
		"a peer pushes whatever records it likes through a pull -- sec 432",
	),
	(
		"notes-sync-pull-refuses-pending",
		"notes/sync.c",
		"\t\tif (!asked || fzn_notes_purge_pending(store, fzn_record_subject(rec))) {\n",
		"\t\tif (!asked) {\n",
		"a note this node is purging comes back from a peer that has not erased it yet -- sec 432",
	),
	(
		"notes-sync-pull-wants-newer-only",
		"notes/sync.c",
		"\treturn fzn_record_seq(rec) < seq;\n",
		"\treturn 1;\n",
		"every pull fetches every record a peer holds, whether or not this node already has it -- sec 432",
	),
	(
		"notes-sync-purge-erases-for-admitted",
		"notes/sync.c",
		"\tif (admits(policy, sender) && fzn_notes_erase_note(store, id, NULL) == FZN_NOTES_OK)\n",
		"\tif (fzn_notes_erase_note(store, id, NULL) == FZN_NOTES_OK)\n",
		"any node that reaches this one can have its notes erased -- secs 433, 1393",
	),
	(
		"notes-sync-partner-recorded",
		"notes/sync.c",
		"\t\t * members stopped asking for the index. */\n\t\tif (admits(policy, sender))\n\t\t\tpartner_seen(store, sender, now_ms);\n",
		"\t\t * members stopped asking for the index. */\n",
		"a member asking for purges is never made a partner, so no purge pins it and it keeps a note the user emptied -- secs 433, 519",
	),
	(
		"notes-sync-take-only-admitted",
		"notes/sync.c",
		"\t\tif (!admits(g->policy, g->host)\n",
		"\t\tif (0\n",
		"a node erases notes for any host it pulls from, admitted or not -- sec 433",
	),
	(
		"notes-sync-finish-on-complete",
		"notes/sync.c",
		"\t\tif (complete) {\n\t\t\tif (fzn_notes_purge_finish(g->store, id) != FZN_NOTES_OK)\n",
		"\t\tif (0) {\n\t\t\tif (fzn_notes_purge_finish(g->store, id) != FZN_NOTES_OK)\n",
		"a purge every host consented to never finishes, and the note it emptied stays here -- sec 433",
	),
	(
		"node-notes-empty-asks-partners",
		"node/notes.c",
		"\t\tmemcpy(asked[n_asked++].key, partners[i], FZN_PUBKEY_LEN);\n\t}\n",
		"\t}\n",
		"a node that serves notes erases at once while the nodes that pulled from it keep copies -- sec 433",
	),
	(
		"node-notes-list-hides-pending",
		"node/notes.c",
		"\t\t\tif (!fzn_notes_purge_pending(store, out[i]->id))\n\t\t\t\tout[j++] = out[i];\n",
		"\t\t\tif (1)\n\t\t\t\tout[j++] = out[i];\n",
		"a note the user emptied comes back into view while a node that holds it has not answered -- sec 434",
	),
	(
		"node-notes-partner-ages",
		"node/notes.c",
		"\t\t    && now(n) > seen && now(n) - seen > FZN_NODE_NOTES_PARTNER_AGE_MS)\n",
		"\t\t    && 0)\n",
		"a partner gone for good is pinned by every later purge, which waits for ever -- sec 434",
	),
	(
		"contact-name-charset",
		"contact/contact.c",
		"\t\t      || c == '_'))\n",
		"\t\t      || c == '_' || c == ' '))\n",
		"a contact name with a space in it splits a command line into two words -- sec 435",
	),
	(
		"contact-shared-name-refused",
		"contact/contact.c",
		"\tif (n > 1u)\n\t\treturn FZN_CONTACT_ERR_AMBIGUOUS;\n",
		"",
		"two keys under one name, and a person picking a contact by name gets whichever the walk met first -- sec 893",
	),
	(
		"invite-one-use",
		"node/invite.c",
		"\t\t\treturn fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN) ? r : NULL;\n",
		"\t\t\treturn r;\n",
		"a code used by one device is taken by another, and whoever read it joins -- sec 896",
	),
	(
		"invite-wait-is-one-devices",
		"node/invite.c",
		"\t\t    || (r->asked && !fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN)))\n",
		"\t\t    )\n",
		"a second device asks past the one a person is deciding on, and takes its place -- sec 896",
	),
	(
		"invite-lapses",
		"node/invite.c",
		"\t\tif (r->expires_at <= now\n",
		"\t\tif (0\n",
		"a code past its life still admits -- sec 896",
	),
	(
		"invite-answer-is-the-invites",
		"node/invite.c",
		"\t    || !fzn_ct_memeq(plain + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN))\n",
		"\t    )\n",
		"a card answering some other invite is gathered as this one's -- sec 896",
	),
	(
		"invite-part-in-room",
		"node/invite.c",
		"\tif (!parts || part >= parts || parts > sizeof(c->have) || at + n > sizeof(c->bytes)\n",
		"\tif (!parts || part >= parts || parts > 255u\n",
		"a stranger's part number writes past the card -- sec 896",
	),
	(
		"events-held-hears-no-trust",
		"node/events.c",
		"\t\tif (ev->held[i] && !extension) {\n",
		"\t\tif (0) {\n",
		"a caller outside fuzznet hears what fuzznet itself publishes -- sec 899",
	),
	(
		"events-held-stays-held",
		"node/events.c",
		"\tev->held[i] = ev->held[ev->n];\n",
		"",
		"a held subscriber moved into a dropped one's place hears what it may not -- sec 899",
	),
	(
		"preset-chosen-value-kept",
		"node/presets.c",
		"\t\tif (has && t[i].who != FZN_PRESET_NOBODY\n",
		"\t\tif (0 && has && t[i].who != FZN_PRESET_NOBODY\n",
		"an update writes over what somebody chose -- sec 908, re-aimed in sec 973",
	),
	(
		"preset-rank-judged",
		"node/presets.c",
		"\treturn !v || (v->who != FZN_PRESET_NOBODY && rank >= v->who);\n",
		"\treturn !v || v->who != FZN_PRESET_NOBODY;\n",
		"any rank changes a value the profile keeps for a higher one -- sec 908",
	),
	(
		"preset-own-is-nobodys",
		"node/presets.c",
		"\treturn !v || (v->who != FZN_PRESET_NOBODY && rank >= v->who);\n",
		"\treturn !v || rank >= v->who || rank == 2;\n",
		"a root changes what is the profile's alone -- sec 908",
	),
	(
		"client-config-value-one-line",
		"local/client_config.c",
		"\t    || strpbrk(key, \" \\t\\r\\n\") || strpbrk(value, \"\\r\\n\"))\n",
		"\t    || strpbrk(key, \" \\t\\r\\n\"))\n",
		"a value with a newline writes a second line into a client's file, a key nobody set -- sec 908",
	),
	(
		"votes-newest-is-the-vote",
		"node/votes.c",
		"\tif (v && v->at >= s->version)\n\t\treturn;\n",
		"",
		"an old vote replaces a voter's newer one, and a voter who changed its mind is counted -- sec 909",
	),
	(
		"votes-standing-judged",
		"node/votes.c",
		"\t\t\t    && ops->stands(ops->ctx, t.at[j].voter))\n",
		"\t\t\t    )\n",
		"a vote from a host with no standing counts toward k -- sec 909",
	),
	(
		"votes-older-than-the-value",
		"node/votes.c",
		"\t\t\tif (same(&t.at[j], &t.at[i]) && t.at[j].at > in_force\n",
		"\t\t\tif (same(&t.at[j], &t.at[i])\n",
		"votes already carried change a value back -- sec 909",
	),
	(
		"votes-take-k",
		"node/votes.c",
		"\t\tif (count >= k) {\n",
		"\t\tif (count >= 1u) {\n",
		"one admin changes what takes k -- sec 909",
	),
	(
		"decisions-base-whole",
		"node/decisions.c",
		"\t\tif ((at == bases || at[-1] == ',') && (at[len] == ',' || at[len] == '\\0'))\n",
		"\t\tif (1)\n",
		"a base that merely contains another decision's name supersedes it, and a fork is hidden -- sec 895",
	),
	(
		"decisions-one-value-no-fork",
		"node/decisions.c",
		"\t\t\telse if (h->d.value_len != first->d.value_len\n\t\t\t         || memcmp(h->d.value, first->d.value, h->d.value_len) != 0)\n",
		"\t\t\telse\n",
		"two writers who reached one answer are shown as a fork, and deciders never settle -- sec 895",
	),
	(
		"decisions-read-once",
		"node/decisions.c",
		"\t\tkept_whole = 1;\n",
		"",
		"every write walks every record a host holds, and a host that observes often cannot pay for it -- sec 895",
	),
	(
		"decisions-superseded-marked",
		"node/decisions.c",
		"\t\t\t\t\tall[i].superseded = 1;\n",
		"\t\t\t\t\t(void)all;\n",
		"a decision that saw the last does not replace it, and every rename is a fork -- sec 895",
	),
	(
		"contact-rename-keeps-time",
		"contact/contact.c",
		"\t\ta->added = c->added_at_ms;\n",
		"",
		"renaming a contact rewrites when it was added -- sec 435",
	),
	(
		"contact-list-refuses",
		"contact/contact.c",
		"\terr = fzn_contact_each(store, contact_adding, &a);\n\tif (err != FZN_CONTACT_OK)\n\t\treturn err;\n",
		"\t(void)fzn_contact_each(store, contact_adding, &a);\n",
		"a store that cannot list reads as empty, and a rename forgets when the contact was added -- sec 435",
	),
	(
		"admin-contact-refuses-members",
		"node/admin.c",
		"\tif (is_member(admin, key)) {\n",
		"\tif (0) {\n",
		"a member of the estate is filed as a contact, a key on both sides of the boundary -- sec 435",
	),
	(
		"admin-contact-own-user",
		"node/admin.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\treturn answer_text(reply, reply_cap, FZN_REPLY_DENIED,\n\t\t\t                   \"contacts need this node's own user\");\n",
		"",
		"another user on the machine reads and edits this user's contacts -- sec 435",
	),
	(
		"share-index-in-scope",
		"notes/sync.c",
		"\t\t    || !fzn_notes_sync_scope_admits(scope, rec))\n\t\t\tcontinue;\n\t\tif (n != i)",
		"\t\t    )\n\t\t\tcontinue;\n\t\tif (n != i)",
		"a contact is offered the index of every note, shared or not -- sec 436",
	),
	(
		"share-records-in-scope",
		"notes/sync.c",
		"\t\t    || !fzn_notes_sync_scope_admits(scope, rec))\n\t\t\tcontinue;\n\t\tif (cap - used",
		"\t\t    )\n\t\t\tcontinue;\n\t\tif (cap - used",
		"a contact asking by key is sent notes nobody shared with it -- sec 436",
	),
	(
		"share-row-filed-under-its-key",
		"notes/share.c",
		"\tif (share_key(store, out->subtree, out->contact, check) != FZN_NOTES_OK\n\t    || !fzn_ct_memeq(check, key, FZN_PUBKEY_LEN))\n\t\treturn FZN_NOTES_ERR_SHAPE;\n",
		"",
		"a share row copied under another key is a share nobody made -- sec 436",
	),
	(
		"share-with-names-the-contact",
		"notes/share.c",
		"\t\tif (memcmp(all[i].contact, contact, FZN_PUBKEY_LEN) == 0)\n\t\t\tmemcpy(out[n++]",
		"\t\tif (1)\n\t\t\tmemcpy(out[n++]",
		"a subtree shared with one contact is served to every contact -- sec 436",
	),
	(
		"share-reach-below-only",
		"notes/share.c",
		"\t\t     k < held && memcmp(under[k]->parent, out[i], FZN_TREE_ID_LEN) == 0 && n < cap; k++) {\n",
		"\t\t     k < held && n < cap; k++) {\n",
		"a share of one subtree reaches every note in the view -- sec 436",
	),
	(
		"share-add-keeps-time",
		"notes/share.c",
		"\tif (share_get(store, key, &held) == FZN_NOTES_OK)\n\t\treturn FZN_NOTES_OK;\n#ifdef FZN_NOTES_SHARES_MAX\n",
		"#ifdef FZN_NOTES_SHARES_MAX\n",
		"sharing again rewrites when a subtree was first shared -- sec 436",
	),
	(
		"remote-share-decided-as-share",
		"node/remote.c",
		"\tif (fzn_node_request_shared(config, opened->capability))\n",
		"\tif (0)\n",
		"a contact's request is decided against the estate's capability, and no share is ever served -- sec 436",
	),
	(
		"node-share-against-own-key",
		"node/node.c",
		"\treturn fzn_authz_decide(policy, FZN_ORIGIN_REMOTE, hops, hop_count, config->share_root,\n",
		"\treturn fzn_authz_decide(policy, FZN_ORIGIN_REMOTE, hops, hop_count, config->root,\n",
		"a share granted by this node's key is checked against the estate's root, and a node that is not the root can share nothing -- sec 436",
	),
	(
		"node-share-only-when-sharing",
		"node/node.c",
		"\treturn config && capability && config->has_share\n",
		"\treturn config && capability\n",
		"a node that shares nothing decides a member's request by a capability it never configured -- sec 436",
	),
	(
		"admin-contact-reaches-notes-only",
		"node/admin.c",
		"\tif (fzn_node_request_shared(&admin->state->config, req->capability)) {\n",
		"\tif (0) {\n",
		"a contact's request reaches the member verbs: it lists the estate's peers -- sec 436",
	),
	(
		"admin-contact-asks-as-shared",
		"node/admin.c",
		"admin->notes_remote(admin->notes_ctx, owner, 1, req->payload,",
		"admin->notes_remote(admin->notes_ctx, owner, 0, req->payload,",
		"a contact's notes request is answered as a member's, with every note -- sec 436",
	),
	(
		"admin-contact-is-no-member",
		"node/admin.c",
		"\t\t    && !fzn_node_peer_contact(&admin->state->config, &admin->state->peers[i]))\n",
		"\t\t    )\n",
		"a contact granted a share is counted a member of the estate -- sec 436",
	),
	(
		"admin-share-prekey-is-contacts",
		"node/admin.c",
		"\tif (memcmp(record.host, contact.key, FZN_PUBKEY_LEN) != 0)\n\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"that prekey is not the contact's\");\n",
		"",
		"a share is granted to whoever handed over a prekey, under a contact's name -- sec 436",
	),
	(
		"admin-share-needs-sharing",
		"node/admin.c",
		"\tif (!admin->state->config.has_share)\n\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"this node does not share notes\");\n",
		"",
		"a node that shares nothing pairs a contact for a capability it never configured -- sec 436",
	),
	(
		"peer-contact-by-capability",
		"node/remote.c",
		"\treturn memcmp(fzn_hop_capability(hop)->b, config->share_capability.b, FZN_CAP_ID_LEN) == 0;\n",
		"\treturn 1;\n",
		"every peer is a contact, and no member writes notes -- sec 436",
	),
	(
		"notes-share-not-top",
		"node/notes.c",
		"\tif (fzn_tree_is_root(subtree))\n\t\treturn say(reply, cap, FZN_REPLY_MALFORMED, \"share a note, not the top\");\n",
		"",
		"the top is taken for a subtree, sharing every note the node will ever hold -- sec 436",
	),
	(
		"notes-share-held-note",
		"node/notes.c",
		"\tif (!found)\n\t\treturn refuse(reply, cap, FZN_NOTES_ERR_ABSENT);\n",
		"",
		"a mistyped id is shared and served empty, and nothing says why -- sec 436",
	),
	(
		"notes-share-own-user",
		"node/notes.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED,\n\t\t\t           \"shares need this node's own user\");\n",
		"",
		"another user on the machine shares this user's notes -- sec 436",
	),
	(
		"notes-shared-answer-scoped",
		"node/notes.c",
		"\tif (shared)\n\t\treturn answer_shared(",
		"\tif (0)\n\t\treturn answer_shared(",
		"a contact's request is answered with every note -- sec 436",
	),
	(
		"received-list-filed-under-own-key",
		"notes/received.c",
		"\t\tif (!row_key(seam, r.claim, check)\n\t\t    || memcmp(check, keys[i], FZN_PUBKEY_LEN) != 0)\n\t\t\tcontinue;\n",
		"",
		"a shared note's row copied under another key names its claim twice -- sec 437",
	),
	(
		"received-forget-only-that-sharer",
		"notes/received.c",
		"\t\tif (!row_read(base, keys[i], row, &len, &r) || memcmp(r.sharer, sharer, FZN_PUBKEY_LEN) != 0)\n\t\t\tcontinue;\n",
		"\t\tif (!row_read(base, keys[i], row, &len, &r))\n\t\t\tcontinue;\n",
		"forgetting one sharer's tree erases every sharer's -- sec 437",
	),
	(
		"received-roots-parent-not-held",
		"notes/received.c",
		"\t\tif (!parent_held)\n\t\t\tout[n++] = &view->nodes[i];\n",
		"\t\tout[n++] = &view->nodes[i];\n",
		"every note of a sharer's tree is a root, and the shared folder reads flat -- sec 437",
	),
	(
		"sync-writers-each-once",
		"notes/sync.c",
		"\t\tif (seen)\n\t\t\tcontinue;\n\t\tif (n >= FZN_NOTES_SYNC_WRITERS_MAX)",
		"\t\tif (n >= FZN_NOTES_SYNC_WRITERS_MAX)",
		"a writer is named once per note, and a share written by a few fills the list -- sec 437",
	),
	(
		"notes-shared-top-is-roots",
		"node/notes.c",
		"\tif (fzn_tree_is_root(parent) && shared)\n",
		"\tif (0)\n",
		"the top of a sharer's tree lists every shared note, flat -- sec 437",
	),
	(
		"notes-shared-own-user",
		"node/notes.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED,\n\t\t\t           \"notes need this node's own user\");\n\t\treturn read_shared(",
		"\t\treturn read_shared(",
		"another user on the machine reads what contacts shared with this one -- sec 437",
	),
	(
		"admin-received-card-is-the-contacts",
		"node/admin.c",
		"\tif (opened.hop_count != 1u || memcmp(opened.root, contact.key, FZN_PUBKEY_LEN) != 0\n\t    || memcmp(fzn_hop_grantor(hop), contact.key, FZN_PUBKEY_LEN) != 0)\n",
		"\tif (0)\n",
		"one contact's share card is filed under another contact's name -- sec 437",
	),
	(
		"admin-received-card-is-a-share",
		"node/admin.c",
		"\tif (memcmp(fzn_hop_capability(hop)->b, admin->state->config.share_capability.b,\n\t           FZN_CAP_ID_LEN)\n\t    != 0)\n",
		"\tif (0)\n",
		"a card for another capability is taken as a share -- sec 437",
	),
	(
		"admin-received-needs-notes",
		"node/admin.c",
		"\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"this node keeps no notes to share\");\n",
		"\t\t;\n",
		"a node keeping no notes takes a share it has nowhere to put -- sec 437",
	),
	(
		"admin-received-tells-the-daemon",
		"node/admin.c",
		"\tadmin->received_fresh = 1;\n\treturn answer_text(reply, cap, FZN_REPLY_OK, NULL);\n}\n\n/* `list received`",
		"\treturn answer_text(reply, cap, FZN_REPLY_OK, NULL);\n}\n\n/* `list received`",
		"a share just accepted waits for a restart to be pulled -- sec 437",
	),
	(
		"admin-received-remove-forgets",
		"node/admin.c",
		"\tif (fzn_notes_received_forget(admin->store, admin->state->hash, contact.key, &gone)\n\t    != FZN_NOTES_OK)\n",
		"\tif (0)\n",
		"a share this node stopped taking stays readable from a copy nobody refreshes -- sec 437",
	),
	(
		"node-received-listed-to-a-room",
		"node/received.c",
		"\t\tif (max > ((size_t)1 << 24))\n\t\t\treturn FZN_NODE_RECEIVED_ERR_BACKEND;\n\t\tmax *= 2u;\n",
		"\t\treturn FZN_NODE_RECEIVED_ERR_BACKEND;\n",
		"the accepted shares grow past what a list returns, and then none is pulled -- secs 437, 960",
	),
	(
		"shelf-permitted-asks-the-permit",
		"node/shelf.c",
		"\tif (!permit(permit_ctx, root))\n\t\treturn 0;\n",
		"",
		"a contact fetches any text this node holds, shared or not -- sec 438",
	),
	(
		"notes-shares-blob-in-scope",
		"node/notes.c",
		"\t\t                      sizeof(claim_record), &len) == FZN_NOTES_OK\n\t\t    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK\n\t\t    && fzn_notes_sync_scope_admits(&scope, rec))\n",
		"\t\t                      sizeof(claim_record), &len) == FZN_NOTES_OK\n\t\t    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK\n\t\t    && 1)\n",
		"a text is a contact's to fetch if any note anywhere has it -- sec 438",
	),
	(
		"notes-shares-blob-names-the-root",
		"node/notes.c",
		"\tfor (i = lo; i < n_root_claims && memcmp(root_claims[i].root, root, FZN_BLOB_HASH_LEN) == 0;\n",
		"\tfor (i = 0; i < n_root_claims;\n",
		"one shared note opens every text this node holds to the contact -- sec 438",
	),
	(
		"admin-contact-reaches-texts",
		"node/admin.c",
		"\t\tif (!n && admin->text_shared && req->payload)\n",
		"\t\tif (0)\n",
		"a contact receives a shared note whose text it can never fetch -- sec 438",
	),
	(
		"admin-contact-text-names-sender",
		"node/admin.c",
		"n = admin->text_shared(admin->text_shared_ctx, owner, req->payload,",
		"n = admin->text_shared(admin->text_shared_ctx, NULL, req->payload,",
		"a contact's text request is judged against nobody's share -- sec 438",
	),
	(
		"admin-member-includes-every-root",
		"node/admin.c",
		"\tif (admin->roots && fzn_root_view_stands(&admin->roots->view, key))\n\t\treturn 1;\n",
		"",
		"a root of the estate other than the one this node joined through is filed as a contact -- sec 438",
	),
	(
		"admin-list-peer-marks-contacts",
		"node/admin.c",
		"\t\tif (contact) {\n",
		"\t\tif (0) {\n",
		"a contact paired for a share is listed as a member of the estate -- sec 438",
	),
	(
		"notebook-view-says-the-node-is-silent",
		"gui/notebook_view.cpp",
		"\tif (!m_answered)\n\t\tset_status(",
		"\tif (0)\n\t\tset_status(",
		"a node that does not answer shows as an empty notebook, fuzzypickles' sec 112 defect -- sec 439",
	),
	(
		"notebook-view-keeps-the-readers-place",
		"gui/notebook_view.cpp",
		"\tif (bar)\n\t\tbar->setValue(keep);\n",
		"",
		"a refresh scrolls the reader back to the open note, fuzzypickles' b32b2c7 defect -- sec 439",
	),
	(
		"notebook-view-trash-is-its-own-view",
		"gui/notebook_view.cpp",
		"\t\tif (trashed != m_trash || (!m_trash",
		"\t\tif (0 || (!m_trash",
		"trashed notes sit among the live ones and the trash shows everything -- sec 439",
	),
	(
		"notebook-view-shared-tree-not-written",
		"gui/notebook_view.cpp",
		"\tif (shared() || one_line.isEmpty())\n\t\treturn false;\n\tif (note_add(FZN_NOTE_TYPE_NOTE,",
		"\tif (one_line.isEmpty())\n\t\treturn false;\n\tif (note_add(FZN_NOTE_TYPE_NOTE,",
		"a new note made while reading a contact's tree lands in this user's own -- sec 439",
	),
	(
		"notebook-view-warns-before-sharing",
		"gui/notebook_view.cpp",
		"\tm_warning->setVisible(editing);\n",
		"\tm_warning->setVisible(false);\n",
		"the un-share warning is not on screen when somebody shares -- sec 439",
	),
	(
		"notebook-person-saved-as-text",
		'gui/notebook_view.cpp',
		"\t\tif (m_item_type && item_parse(m_item_type, m_body->toPlainText(), &text, &why) != 1) {",
		"\t\tif (0 && m_item_type && item_parse(m_item_type, m_body->toPlainText(), &text, &why) != 1) {",
		"an address-book entry's lines are saved as its text, which is no entry, and every edit is refused without a reason -- sec 1624",
	),
	(
		"notes-add-person-without-fields",
		'node/notes.c',
		"\tif (type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_TASK) {",
		"\tif (0 && (type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_TASK)) {",
		"a new address-book entry is refused for having no text, so none can be made by hand -- sec 1624",
	),
	(
		"notebook-view-saves-the-text",
		"gui/notebook_view.cpp",
		"\tif (m_body->isEnabled() && !m_is_list) {\n\t\tQByteArray text = m_body->toPlainText().toUtf8();",
		"\tif (0) {\n\t\tQByteArray text = m_body->toPlainText().toUtf8();",
		"Save keeps the title and drops the text -- sec 439",
	),
	(
		"notes-import-own-user",
		"node/notes.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED,\n\t\t\t           \"notes need this node's own user\");\n\t\treturn import(",
		"\t\treturn import(",
		"another user on the machine makes the node read a path of its choosing -- sec 440",
	),
	(
		"notes-import-into-a-held-folder",
		"node/notes.c",
		"\t\t    || !find(n, run.folder, &idx))\n\t\t\treturn refuse(reply, cap, FZN_NOTES_ERR_ABSENT);\n",
		"\t\t    )\n\t\t\treturn refuse(reply, cap, FZN_NOTES_ERR_ABSENT);\n",
		"an import lands under an id nobody holds, where no listing reaches it -- sec 440",
	),
	(
		"notes-import-names-the-refused",
		"node/notes.c",
		"\tif (names.used && limit - (size_t)k > names.used) {",
		"\tif (0 && limit - (size_t)k > names.used) {",
		"an import counts what it refused and never says which, while the user still has the export -- sec 440",
	),
	(
		"notes-import-file-bounded",
		"node/notes.c",
		"\tif (buf && *len > max) {",
		"\tif (0) {",
		"a file past the bound is read cut and its refusal named by nothing -- sec 440",
	),
	(
		"notes-import-takeout-reads-notes-only",
		"node/notes.c",
		"\treturn ends_with(e->d_name, \".json\") || ends_with(e->d_name, \".ics\") || ends_with(e->d_name, \".vcf\");",
		"\t(void)e;\n\treturn 1;",
		"every attachment in a Takeout is parsed as a note and refused -- sec 440",
	),
	(
		"notebook-view-imports-into-the-open-folder",
		"gui/notebook_view.cpp",
		"QStringLiteral(\"add import %1 %2\").arg(parent_id(), node_path)",
		"QStringLiteral(\"add import %1 %2\").arg(QStringLiteral(\"top\"), node_path)",
		"an export imported while a folder is open lands at the top -- sec 440",
	),
	(
		"notebook-view-tells-pending",
		"gui/notebook_view.cpp",
		"\t\tif (sum[4] > 0)\n",
		"\t\tif (0)\n",
		"a note refused only because its content has not arrived reads as lost, though importing again brings it -- sec 578",
	),
	(
		"notebook-view-import-names-after-five",
		"gui/notebook_view.cpp",
		"\t\tfor (i = 7; i < f.size(); i++) {\n",
		"\t\tfor (i = 6; i < f.size(); i++) {\n",
		"the pending count is named as a refused note -- sec 578",
	),
	(
		"capture-escapes-control-bytes",
		"log/capture.c",
		"\t\t\tplain = in[i] >= 0x20u && in[i] < 0x7fu",
		"\t\t\tplain = in[i] < 0x7fu",
		"a tool's terminal escapes and newlines reach the log as themselves -- sec 441",
	),
	(
		"capture-escapes-c1-and-separators",
		"log/capture.c",
		"\treturn (cp >= 0x80u && cp <= 0x9fu) || cp == 0x2028u || cp == 0x2029u;\n",
		"\treturn 0;\n",
		"an 8-bit CSI encoded as valid UTF-8 steers a terminal reading the log -- sec 441",
	),
	(
		"capture-crlf-ends-a-line",
		"log/capture.c",
		"\t\telse if (b == '\\r')\n\t\t\tp->pending_cr = 1;\n",
		"\t\telse if (0)\n\t\t\tp->pending_cr = 1;\n",
		"every line a CRLF tool prints carries an escaped \\r -- sec 441",
	),
	(
		"capture-line-bound-counts-the-rest",
		"log/capture.c",
		"\telse\n\t\tp->cut++;\n",
		"\telse\n\t\t;\n",
		"a long line is cut with nothing saying how much -- sec 441",
	),
	(
		"capture-volume-bound",
		"log/capture.c",
		"\tif (c->volume_max && c->lines >= c->volume_max) {",
		"\tif (0) {",
		"a tool printing without end fills the log -- sec 441",
	),
	(
		"capture-finish-emits-the-last-line",
		"log/capture.c",
		"\t\tif (p->len || p->cut)\n\t\t\tend_line(",
		"\t\tif (0)\n\t\t\tend_line(",
		"a tool's last line with no newline is lost -- sec 441",
	),
	(
		"capture-summary-only-exit-0-succeeds",
		"log/capture.c",
		"\t*level = (end == FZN_CAPTURE_EXITED && code == 0) ?",
		"\t*level = (code == 0) ?",
		"a tool stopped at its deadline is logged as a success -- sec 441",
	),
	(
		"capture-argv-hides-secrets",
		"log/capture.c",
		"\t\tif (secret && secret[i]) {",
		"\t\tif (0) {",
		"a controller password in argv is written to the log -- sec 441",
	),
	(
		"capture-run-kills-the-group",
		"log/capture_run.c",
		"\t\t\t(void)kill(-pid, SIGKILL);",
		"\t\t\t(void)kill(pid, SIGKILL);",
		"what a tool started outlives the deadline that stopped the tool -- sec 441",
	),
	(
		"capture-run-not-run-is-said",
		"log/capture_run.c",
		"\tif (n == (ssize_t)sizeof(e)) {",
		"\tif (0) {",
		"a tool that is not installed reads as one that exited 127 -- sec 441",
	),
	(
		"capture-stderr-is-a-warning",
		"log/capture.h",
		"\tr.err = FZN_CAPTURE_WARNING;\n",
		"\tr.err = FZN_CAPTURE_INFO;\n",
		"a tool's complaints on stderr read as information, against sec 428's default -- sec 441",
	),
	(
		"notes-item-rewords",
		"node/notes.c",
		"\t\t\tif (text) {\n\t\t\t\tt = text;",
		"\t\t\tif (0) {\n\t\t\t\tt = text;",
		"rewording a checklist item keeps the old words and says it worked -- sec 442",
	),
	(
		"notes-item-removes",
		"node/notes.c",
		"\t\t\tif (drop)\n\t\t\t\tcontinue;\n",
		"",
		"removing a checklist item keeps it -- sec 442",
	),
	(
		"notes-item-appends-only-one-past",
		"node/notes.c",
		"\t\tif (which != i || drop || !text)",
		"\t\tif (drop || !text)",
		"rewording item 7 of a two-item list appends a third -- sec 442",
	),
	(
		"notes-items-only-on-a-checklist",
		"node/notes.c",
		"\tif (node->content_type != FZN_NOTE_TYPE_LIST)\n\t\treturn say(reply, cap, FZN_REPLY_ERROR, \"not a checklist\");\n",
		"",
		"items are written into a plain note's text -- sec 442",
	),
	(
		"note-item-length-fits-a-u16",
		"notes/note.c",
		"\tif (text_len > 0xffffu || *used > cap",
		"\tif (*used > cap",
		"an item past 65535 bytes is written with a length that wraps -- sec 442",
	),
	(
		"notebook-view-toggle-reads-the-tick",
		"gui/notebook_view.cpp",
		"m_ticks[index] ? FZN_RPC_NOTE_ITEM_UNTICK : FZN_RPC_NOTE_ITEM_TICK",
		"FZN_RPC_NOTE_ITEM_TICK",
		"a ticked item cannot be unticked from the view -- sec 442",
	),
	(
		"notebook-view-list-saves-no-text",
		"gui/notebook_view.cpp",
		"\tif (m_body->isEnabled() && !m_is_list) {",
		"\tif (m_body->isEnabled()) {",
		"saving a checklist writes its displayed lines over its items -- sec 442",
	),
	(
		"notes-checklist-text-only-through-items",
		"node/notes.c",
		"&& (node = find(n, id, &idx)) != NULL && node->content_type == FZN_NOTE_TYPE_LIST)",
		"&& (node = find(n, id, &idx)) != NULL && 0)",
		"a checklist's items are overwritten by text no item verb can read -- sec 442",
	),
	(
		"shelf-collect-asks-what-is-kept",
		"node/shelf.c",
		"\t\tif (wanted(shelf, root) || keep(keep_ctx, root)) {",
		"\t\tif (wanted(shelf, root)) {",
		"collecting removes the text of a note this node still holds -- sec 443",
	),
	(
		"shelf-collect-keeps-what-is-wanted",
		"node/shelf.c",
		"\t\tif (wanted(shelf, root) || keep(keep_ctx, root)) {",
		"\t\tif (keep(keep_ctx, root)) {",
		"a text part way through its fetch is removed under it -- sec 443",
	),
	(
		"notes-collect-keeps-own-tree",
		"node/notes.c",
		"\tif (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK || !named_add_view(view))\n\t\treturn 0;\n",
		"\tif (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)\n\t\treturn 0;\n",
		"the text of this node's own long note is collected -- sec 443",
	),
	(
		"notes-collect-keeps-sharer-trees",
		"node/notes.c",
		"\t\t    || fzn_notes_view_load(&tree, view) != FZN_NOTES_OK || !named_add_view(view))\n\t\t\treturn 0;\n",
		"\t\t    || fzn_notes_view_load(&tree, view) != FZN_NOTES_OK)\n\t\t\treturn 0;\n",
		"a shared note's text is collected while the share stands -- sec 443",
	),
	(
		"notes-collect-own-user",
		"node/notes.c",
		"\tif (is_word(subject, subject_len, \"text\") && request->parsed == FZN_VERB_REMOVE) {\n\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED, \"notes need this node's own user\");\n",
		"\tif (is_word(subject, subject_len, \"text\") && request->parsed == FZN_VERB_REMOVE) {\n",
		"another user on the machine removes this user's texts -- sec 443",
	),
	(
		"notebook-view-pinned-first",
		"gui/notebook_view.cpp",
		"\t\tif (pinned)\n\t\t\tm_list->insertItem(pinned_at++, item);",
		"\t\tif (0)\n\t\t\tm_list->insertItem(pinned_at++, item);",
		"a pinned note is listed where it falls, among the rest -- sec 444",
	),
	(
		"notebook-view-archive-is-its-own-view",
		"gui/notebook_view.cpp",
		"\t\tif (trashed != m_trash || (!m_trash && archived != m_archived))",
		"\t\tif (trashed != m_trash)",
		"archived notes sit among the live ones, and the archive shows everything -- sec 444",
	),
	(
		"members-answer-lists-no-contact",
		"node/members.c",
		"\t\tif (fzn_node_peer_contact(config, p))\n\t\t\tcontinue;\n",
		"",
		"a member asking for the estate's members is told every contact's key -- sec 445",
	),
	(
		"members-pull-admits-only-on-proof",
		"node/members.c",
		"\t\t\tif (!proves(key, situ_base(h), hop_count, p->root,\n\t\t\t            p->capability, p->now, p->sign, p->revocations)\n\t\t\t    || p->count >= p->cap)",
		"\t\t\tif (p->count >= p->cap)",
		"any key a peer names is admitted as a writer -- secs 445, 1394",
	),
	(
		"members-chain-names-the-key",
		"node/members.c",
		"\t       && memcmp(verdict.grantee, key, FZN_PUBKEY_LEN) == 0;\n",
		"\t       ;\n",
		"a key listed beside another member's chain is admitted on that chain -- sec 445",
	),
	(
		"notes-members-replace-each-round",
		"node/notes.c",
		"\tnotes->admitted_count = notes->base_count;\n",
		"",
		"a member revoked or gone stays a writer for as long as the node runs -- sec 445",
	),
	(
		"node-notes-members-get-only-purges",
		"node/notes.c",
		"\t    || (request[1] != FZN_NOTES_SYNC_PURGE && request[1] != FZN_NOTES_SYNC_PURGE_ACK",
		"\t    || (0 && request[1] != FZN_NOTES_SYNC_PURGE && request[1] != FZN_NOTES_SYNC_PURGE_ACK",
		"a member is still handed the index its notes no longer come by -- sec 519",
	),
	(
		"notes-feed-waits-for-a-writer",
		"node/notes.c",
		"\t\t\tif (err == FZN_NOTES_ERR_DENIED) {\n\t\t\t\ttally->waiting = 1;\n\t\t\t\treturn FZN_NOTES_OK;\n\t\t\t}\n",
		"",
		"a member proved a round late has every note it wrote passed over for good -- sec 519",
	),
	(
		"notes-feed-purge-needs-admitted",
		"node/notes.c",
		"\t\t\tif (!node_admits(n, key)) {",
		"\t\t\tif (0) {",
		"any key with a stream here purges any note -- sec 519",
	),
	(
		"notes-purge-is-told",
		"node/notes.c",
		"\tif (!n->chain\n\t    || !n->chain(n->chain_ctx",
		"\tif (1\n\t    || !n->chain(n->chain_ctx",
		"a purge reaches no member joining after its conversation ended, who files the note again from history -- sec 519",
	),
	(
		"notes-mark-tells-once",
		"notes/store.c",
		"\tif (fzn_notes_purged(store, id))\n\t\treturn FZN_NOTES_OK;\n\tif (fzn_persist_head_write",
		"\tif (fzn_persist_head_write",
		"every retry of an erase writes another purge record into the history -- sec 519",
	),
	(
		"notes-text-push-vouches-for-the-sender",
		"node/notes.c",
		"\tif (request_len < TEXT_PUSH_HEAD || request_len > UINT32_MAX || !n->place\n\t    || !sender_admitted(n, sender))",
		"\tif (request_len < TEXT_PUSH_HEAD || request_len > UINT32_MAX || !n->place)",
		"any node that can reach this one fills its shelf -- secs 448, 1394",
	),
	(
		"notes-text-push-only-for-a-held-note",
		"node/notes.c",
		"\tif (!own_note_names(n, root, length))\n\t\tgoto answer;\n",
		"",
		"a pushed text is taken for a note this node does not hold -- sec 448",
	),
	(
		"notes-text-push-at-the-notes-length",
		"node/notes.c",
		"\t\t    && memcmp(ref.root, root, FZN_BLOB_HASH_LEN) == 0 && ref.length == length)\n\t\t\treturn 1;\n\t}\n\treturn 0;\n}\n\nstatic int sender_admitted",
		"\t\t    && memcmp(ref.root, root, FZN_BLOB_HASH_LEN) == 0)\n\t\t\treturn 1;\n\t}\n\treturn 0;\n}\n\nstatic int sender_admitted",
		"a text pushed at a length no note names is taken, and served with proofs that do not verify -- sec 448",
	),
	(
		"shelf-pushed-span-is-proved",
		"node/shelf.c",
		"\tif (fzn_spool_place_span(&h->spool, shelf->hash, first, count, sealed, sealed_len, proof,\n\t                         siblings)\n\t    != FZN_SPOOL_OK)\n\t\treturn FZN_NODE_SHELF_ERR_UNVERIFIED;\n",
		"\t(void)fzn_spool_place_span(&h->spool, shelf->hash, first, count, sealed, sealed_len, proof,\n\t                           siblings);\n",
		"a span that does not prove is answered as placed -- sec 448",
	),
	(
		"shelf-fetch-checks-leaf-lengths",
		"node/shelf.c",
		"\tfor (i = 0; i < count; i++)\n\t\tif (sealed_len[i] != sealed_len_of(h, first + i))\n\t\t\treturn FZN_NODE_SHELF_ERR_UNVERIFIED;\n",
		"",
		"a note naming the wrong length for its text fetches it anyway, and the host writes the wrong length down and serves proofs at it that never verify -- sec 424",
	),
	(
		"shelf-serves-only-whole",
		"node/shelf.c",
		"\tif (!fzn_spool_complete(&h->spool)) {\n\t\tfzn_spool_file_close(&h->file);\n\t\treturn FZN_NODE_SHELF_ERR_ABSENT;\n\t}\n",
		"",
		"a host part way through a fetch offers a text whose proofs it cannot build, and calls a text it cannot open held -- sec 424",
	),
	(
		"shelf-held-last-leaf-keeps-its-length",
		"node/shelf.c",
		"\tif (had_length && before != length && fzn_spool_has(&h->spool, h->leaves - 1u)) {\n",
		"\tif (0) {\n",
		"a second note naming another length for the same root overwrites the length the last leaf proved, and the host then serves that text with proofs that do not verify -- sec 424",
	),
	(
		"shelf-want-is-fresh",
		"node/shelf.c",
		"\tshelf->fresh = 1;\n",
		"",
		"a text somebody just asked for waits out a whole pull period before anything asks a peer for it -- sec 424",
	),
	(
		"pack-settles-past-a-clock-set-back",
		"log/pack.c",
		"\t\tif (at <= now_us + settle_us && (now_us < at || now_us - at < settle_us))\n",
		"\t\tif (now_us < at || now_us - at < settle_us)\n",
		"a segment closed while the clock read later is left unpacked until the clock reaches it -- sec 470",
	),
	(
		"notes-partner-ages-from-a-clock-set-back",
		"notes/sync.c",
		"\tif (*ms > now_ms) {\n\t\tpartner_seen(store, key, now_ms);\n",
		"\tif (0) {\n\t\tpartner_seen(store, key, now_ms);\n",
		"a partner seen while the clock read years ahead stays pinned by every purge for those years, and the trash is never emptied -- sec 470",
	),
	(
		"notes-purge-due-survives-a-clock-set-back",
		"notes/purge.c",
		"\t\tif (p.last_push_ms != 0u && now_ms - p.last_push_ms < FZN_NOTES_PURGE_RETRY_MS\n\t\t    && now_ms >= p.last_push_ms)\n",
		"\t\tif (p.last_push_ms != 0u\n\t\t    && (now_ms < p.last_push_ms || now_ms - p.last_push_ms < FZN_NOTES_PURGE_RETRY_MS))\n",
		"a purge stamped in the future -- a clock set back -- is never asked again until the clock reaches the stamp, and the trashed note stays hidden and undeleted -- sec 469",
	),
	(
		"entries-view-says-a-silent-host",
		"gui/entries_view.cpp",
		"\tif (err == FZN_GATHER_ERR_NO_ANSWER)\n\t\tm_status->setText(QStringLiteral(\"The host did not answer.\"));\n\telse if",
		"\tif",
		"a host that does not answer reads as a host whose answer was not a log -- sec 468",
	),
	(
		"entries-view-shortens-when-asked",
		"gui/entries_view.cpp",
		"\t\tif (m_short->isChecked()\n",
		"\t\tif (false && m_short->isChecked()\n",
		"Short shows every line whole, hiding nothing -- sec 468",
	),
	(
		"view-hides-what-repeats",
		"log/view.c",
		"\t\twhile (from < 5u && strcmp(tree_cur[from], tree_prev[from]) == 0)\n\t\t\tfrom++;\n",
		"",
		"the shortened view shortens nothing, every line carrying the whole tree -- sec 467",
	),
	(
		"view-dates-a-new-day",
		"log/view.c",
		"\t    || memcmp(now, before, 10u) != 0) {\n",
		"\t    || 0) {\n",
		"lines from two days read as one, the time of day the only clue -- sec 467",
	),
	(
		"view-escapes-the-text",
		"log/view.c",
		"\t(void)fzn_capture_escape(cur->text, cur->text_len, text, sizeof(text));\n",
		"\tmemcpy(text, cur->text, cur->text_len);\n\ttext[cur->text_len] = '\\0';\n",
		"an entry's text reaches a terminal raw, a newline in it forging a line and an escape driving the terminal -- sec 467",
	),
	(
		"caller-sends-what-its-wrap-wrote",
		"node/caller.c",
		"\t\tif (n) {\n\t\t\tpayload = wrapped;\n\t\t\tpayload_len = n;\n\t\t}\n\t}\n\t/* PLANNED, NOT REFUSED",
		"\t\t(void)n;\n\t}\n\t/* PLANNED, NOT REFUSED",
		"a daemon's causes are written round a request and the request goes without them, so the roots and votes pulls are never traced -- sec 465",
	),
	(
		"gather-ring-past-the-cursor",
		"log/gather.c",
		"\tif (p->full || (p->started && e->name.position <= p->after))\n",
		"\tif (p->full)\n",
		"every page of a host's flight recorder starts again from its oldest entry -- sec 464",
	),
	(
		"gather-ring-fetch-moves-its-cursor",
		"log/gather.c",
		"\t\t\tafter = e.name.position;\n\t\t\tstarted = 1;\n",
		"",
		"the troubleshooter asks for the first page over and over, and sees each entry many times -- sec 464",
	),
	(
		"gather-keeps-to-the-window",
		"log/gather.c",
		"\t\t\tif (fzn_entry_line_time(line, len, &t) != FZN_ENTRY_OK || t < q.since_us\n\t\t\t    || t > q.until_us || (q.match[0] && !strstr(line, q.match)))\n",
		"\t\t\tif (fzn_entry_line_time(line, len, &t) != FZN_ENTRY_OK || t < q.since_us\n\t\t\t    || (q.match[0] && !strstr(line, q.match)))\n",
		"a troubleshooter asking for an hour gets everything after it too -- sec 463",
	),
	(
		"gather-keeps-to-the-match",
		"log/gather.c",
		"\t\t\t    || t > q.until_us || (q.match[0] && !strstr(line, q.match)))\n",
		"\t\t\t    || t > q.until_us)\n",
		"asking for an entry and what it caused returns the whole log -- sec 463",
	),
	(
		"gather-resumes-at-the-cursor",
		"log/gather.c",
		"\t\t\tif (here < start || line[0] == '#')\n",
		"\t\t\tif (line[0] == '#')\n",
		"every page after the first repeats its segment from the beginning -- sec 463",
	),
	(
		"admin-asks-the-logs-hook",
		"node/admin.c",
		"\t\tsize_t n = admin->logs_remote(admin->logs_ctx, req->sender, req->payload,\n\t\t                              req->payload_len, reply, reply_cap);\n",
		"\t\tsize_t n = 0;\n",
		"a member's gather query falls through to the verbs and is never answered -- sec 463",
	),
	(
		"admin-takes-the-causes-off",
		"node/admin.c",
		"\t\t\t\tadmin->caused(admin->caused_ctx, req->sender, &cause, &origin);\n\t\t\treq = &inner;\n",
		"\t\t\t\tadmin->caused(admin->caused_ctx, req->sender, &cause, &origin);\n",
		"every request a peer sends with its causes is handled as the envelope's bytes, and no pull, push or fetch between new nodes works -- sec 462",
	),
	(
		"admin-refuses-a-broken-envelope",
		"node/admin.c",
		"\t\tif (cerr == FZN_CAUSE_ERR_MALFORMED)\n\t\t\treturn fzn_status_write(reply, reply_cap, FZN_STATUS_MALFORMED,\n\t\t\t                        \"the request's causes do not read\");\n",
		"",
		"an envelope that does not read is handed on as a request nobody sent -- sec 462",
	),
	(
		"admin-tells-who-asked",
		"node/admin.c",
		"\t\t\tif (admin->caused)\n\t\t\t\tadmin->caused(admin->caused_ctx, req->sender, &cause, &origin);\n",
		"",
		"the answering node never learns which entry a request was made for, and the grep across hosts finds one end of the work -- sec 462",
	),
	(
		"cause-envelope-uses-every-byte",
		"log/cause.c",
		"\t    || need != len)\n\t\treturn FZN_CAUSE_ERR_MALFORMED;",
		"\t    || need > len)\n\t\treturn FZN_CAUSE_ERR_MALFORMED;",
		"an envelope with bytes past its request is taken, so what the frame carried and what was handled differ -- sec 462",
	),
	(
		"cause-envelope-is-version-3",
		"log/cause.c",
		"                                              FZN_CMD_CAUSE, c, (uint32_t)cl, o, (uint32_t)ol, inner,",
		"                                              FZN_CMD_NOTES, c, (uint32_t)cl, o, (uint32_t)ol, inner,",
		"a request with its causes goes out under the notes sync CMD and is answered as a notes message -- sec 462",
	),
	(
		"logger-falls-back-to-dbus-machine-id",
		"log/logger.c",
		"\tif (!f && !machine_id_path)\n\t\tf = fopen(\"/var/lib/dbus/machine-id\", \"r\");\n",
		"",
		"a machine without systemd has no log file at all, its daemon saying only that the machine would not read -- this tree's own did; caught only on such a machine -- sec 461",
	),
	(
		"retain-keep-expands",
		"log/retain.c",
		"\t\tremove[i] = (uint8_t)(remove[i] == FZN_RETAIN_MARK_PRUNED);\n",
		"\t\tremove[i] = (uint8_t)((remove[i] & FZN_RETAIN_MARK_PRUNED) != 0);\n",
		"a keep rule protects nothing, so 'keep 30 days' beside 'prune older than 7 days' keeps 7, the opposite of what the holder asked -- sec 460",
	),
	(
		"retain-size-keeps-the-straddling-segment",
		"log/retain.c",
		"\t\treturn before < r->value;\n",
		"\t\treturn before + seg->bytes <= r->value;\n",
		"a size limit removes the segment it begins inside, keeping less than it says -- sec 460",
	),
	(
		"retain-ranks-newest-first",
		"log/retain.c",
		"\t\treturn x->closed_us > y->closed_us ? -1 : 1;\n",
		"\t\treturn x->closed_us < y->closed_us ? -1 : 1;\n",
		"a count or size limit counts from the oldest segment, and prunes the newest -- sec 460",
	),
	(
		"retain-a-rule-has-no-stray-word",
		"log/retain.c",
		"\t\t} else {\n\t\t\treturn FZN_RETAIN_ERR_MALFORMED;\n\t\t}\n\t}\n\t/* A COPY IS KEPT",
		"\t\t} else {\n\t\t\tcontinue;\n\t\t}\n\t}\n\t/* A COPY IS KEPT",
		"a rule with a word that is no selector, or a selector named twice, is taken as if the word were not there -- secs 460, 474",
	),
	(
		"retain-a-rule-names-its-program",
		"log/retain.c",
		"\t\t\t\tif (!matches(rule, program) || fzn_retain_rule_selects_entries(rule))\n",
		"\t\t\t\tif (fzn_retain_rule_selects_entries(rule))\n",
		"a rule written for one program prunes every program's log -- sec 460",
	),
	(
		"pack-chains-from-the-previous-segment",
		"log/pack.c",
		"\tmemcpy(state, prev, sizeof(state));\n\twhile ((n = fread(chunk,",
		"\tmemset(state, 0, sizeof(state));\n\twhile ((n = fread(chunk,",
		"each segment's hash starts afresh, so removing or reordering a segment breaks nothing -- sec 459",
	),
	(
		"pack-verify-compares-the-hash",
		"log/pack.c",
		"\t    || memcmp(tr.hash, v->state, FZN_LOG_PACK_HASH_LEN) != 0)\n",
		"\t    )\n",
		"a packed segment whose bytes were edited and recompressed verifies, the trailer's hash never compared -- sec 459",
	),
	(
		"pack-oldest-first",
		"log/pack.c",
		"\t\treturn x->at < y->at ? -1 : 1;\n",
		"\t\treturn x->at < y->at ? 1 : -1;\n",
		"segments are chained newest first, so the chain says the opposite of the order they were written -- sec 459",
	),
	(
		"pack-waits-for-a-segment-to-settle",
		"log/pack.c",
		"\t\tif (at <= now_us + settle_us && (now_us < at || now_us - at < settle_us))\n\t\t\tcontinue;\n",
		"",
		"a segment is packed the moment it is closed, and a line another instance was still writing lands after the trailer or is lost -- sec 459",
	),
	(
		"pack-reads-the-chain-it-wrote",
		"log/pack.c",
		"\treturn n == 65 && t[64] == '\\n' && from_hex(t, prev, 32u);\n",
		"\treturn n == 66 && t[64] == '\\n' && from_hex(t, prev, 32u);\n",
		"every pass after the first refuses the chain file its predecessor wrote, and nothing more is ever packed -- sec 459",
	),
	(
		"caller-recv-any-names-its-message",
		"node/caller.c",
		"\t\t*msg = opened.msg;\n",
		"",
		"a reply taken by recv_any is filed under whatever message the caller last named, and a fetch places one span's leaves as another's -- sec 494",
	),
	(
		"files-range-waits-for-its-leaves",
		"node/files.c",
		"\tfor (i = first; i <= last && opened; i++)\n\t\tif (!fzn_spool_has(&h.spool, i))\n\t\t\tbreak;\n",
		"\ti = last + 1u;\n",
		"a range the fetch has not reached is read from leaves never placed, and fails part way rather than saying it has not arrived -- sec 495",
	),
	(
		"files-silent-peer-given-up",
		"node/files.c",
		"\tif (f->alive[peer] && ++f->failures[peer] >= 3u) {\n",
		"\tif (0) {\n",
		"a peer that never answers is sent spans for as long as the fetch runs, each waiting out its deadline -- sec 494",
	),
	(
		"files-lying-peer-given-up",
		"node/files.c",
		"\t\t\tcharge(f, k, 0);\n",
		"\t\t\t(void)k;\n",
		"a peer whose spans never prove is asked again and again, and every span it is given wasted -- sec 494",
	),
	(
		"files-contact-asks-only-what-is-shared",
		"node/files.c",
		"\tif (!fzn_node_files_shared_with(files, root, sender))\n\t\treturn 0;\n",
		"",
		"a contact is served every file this node holds, private ones included -- sec 493",
	),
	(
		"files-share-reaches-a-group-member",
		"node/files.c",
		"\t\tif (row_held(files, root, in.ids[j]) && group_reaches(files, root, in.ids[j], sender))\n",
		"\t\tif (0 && row_held(files, root, in.ids[j]) && group_reaches(files, root, in.ids[j], sender))\n",
		"a file shared with a group reaches none of its members -- sec 493",
	),
	(
		"files-share-row-under-its-own-key",
		"node/files.c",
		"\treturn share_key(files, root, grantee, again) && memcmp(again, key, FZN_PUBKEY_LEN) == 0;\n",
		"\treturn share_key(files, root, grantee, again);\n",
		"a share row copied under another key reads as a share nobody made -- sec 493",
	),
	(
		"files-removed-takes-its-shares",
		"node/files.c",
		"\t\tif (forget_rows(files, root, 1, &rows) != FZN_NODE_FILES_OK)\n",
		"\t\tif (0)\n",
		"a file deleted and put again later is public or shared as the old one was -- sec 493",
	),
	(
		"files-scrub-drops-only-what-differs",
		"node/files.c",
		"\t\t\t    && memcmp(leaf, kept, sizeof(leaf)) != 0)\n\t\t\t\t*dropped += fzn_spool_forget(&h.spool, i, 1u);\n",
		"\t\t\t    )\n\t\t\t\t*dropped += fzn_spool_forget(&h.spool, i, 1u);\n",
		"a scrub finding one leaf changed drops the whole file and fetches it all again -- sec 492",
	),
	(
		"files-scrub-rebuilds-a-wrong-tree",
		"node/files.c",
		"\t\terr = build_tree(files, &h, root);\n\t\tgoto out;\n",
		"\t\tgoto out;\n",
		"a tree changed at rest is passed over, and the next changed leaf costs the whole file -- sec 492",
	),
	(
		"files-scrub-forgets-what-folds-to-nothing",
		"node/files.c",
		"\t\t*dropped = fzn_spool_forget(&h.spool, 0, h.leaves);\n",
		"\t\t*dropped = 0;\n",
		"a file whose leaves and tree both fail is kept as whole and served wrong -- sec 492",
	),
	(
		"files-fetch-keeps-its-budget",
		"node/files.c",
		"\tif (f->placed < f->budget)\n\t\tfor (j = 0; j < f->n_peers; j++) {\n",
		"\tif (1)\n\t\tfor (j = 0; j < f->n_peers; j++) {\n",
		"a fetch takes the whole file at once however large, so another wanted file waits behind it rather than taking its turn -- sec 491, sec 694",
	),
	(
		"files-wanted-ends-when-whole",
		"node/files.c",
		"\t\t\tif (!x->n || !bsearch(x->wanted[i], x->roots, x->n, sizeof(x->roots[0]), by_root))\n",
		"\t\t\tif (1)\n",
		"a file fetched whole is still wanted, and asked for again every round for ever -- sec 491",
	),
	(
		"files-remove-says-absent",
		"node/files.c",
		"\treturn gone ? FZN_NODE_FILES_OK : FZN_NODE_FILES_ERR_ABSENT;\n",
		"\treturn FZN_NODE_FILES_OK;\n",
		"removing a file that is not here answers that it was removed -- sec 491",
	),
	(
		"levels-fold-left-then-right",
		"blob/levels.c",
		"\treturn fzn_blob_node_hash(levels->hash, left, out, out);\n",
		"\treturn fzn_blob_node_hash(levels->hash, out, left, out);\n",
		"a proof read from a file's tree folds its ragged edge the wrong way round, and every span past the last perfect subtree is refused -- sec 490",
	),
	(
		"levels-carry-a-right-child",
		"blob/levels.c",
		"\t\tif ((index & 1u) == 0u) {\n",
		"\t\tif ((index & 1u) != 0u) {\n",
		"a file's tree on disk holds the wrong nodes, and no span of it proves -- sec 490",
	),
	(
		"files-busy-is-not-deleted",
		"node/files.c",
		"\tif (is_busy(files, root))\n\t\treturn FZN_NODE_FILES_ERR_BUSY;\n\t/* THE SIDECAR FIRST",
		"\tif (0)\n\t\treturn FZN_NODE_FILES_ERR_BUSY;\n\t/* THE SIDECAR FIRST",
		"a file is deleted under a transfer still writing it -- sec 490",
	),
	(
		"files-export-writes-a-new-file",
		"node/files.c",
		"\t/* A NEW FILE, never one written over. */\n\tfd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);\n",
		"\t/* A NEW FILE, never one written over. */\n\tfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);\n",
		"an export writes over whatever was at its destination -- sec 490",
	),
	(
		"files-export-leaves-nothing-half",
		"node/files.c",
		"\t/* NOTHING HALF-EXPORTED is left at the destination. */\n\tif (err != FZN_NODE_FILES_OK)\n\t\t(void)remove(path);\n",
		"\t/* NOTHING HALF-EXPORTED is left at the destination. */\n",
		"an export that fails part way leaves half a file at its destination, read as the file -- sec 490",
	),
	(
		"files-held-needs-its-tree",
		"node/files.c",
		"\t    || h->leaves != leaves || stat(tree_path, &st) != 0\n\t    || (uint64_t)st.st_size != fzn_blob_levels_bytes(leaves))\n",
		"\t    || h->leaves != leaves)\n",
		"a blob whose tree is gone is held, and every span it is asked for has no proof -- sec 490",
	),
	(
		"roster-confirms-once-a-writer",
		"node/roster.c",
		"\t\tif (!mine) {\n",
		"\t\tif (1) {\n",
		"a member removing a contact it already removed writes another removal, which counts nothing and fills the store -- sec 489",
	),
	(
		"roster-learned-is-admitted",
		"node/revoke.c",
		"\t\tif (!pull->roster) {\n",
		"\t\tif (1) {\n",
		"every contact record a member pulls is refused, so a contact added or removed on one member never reaches another -- sec 489",
	),
	(
		"roster-written-is-logged",
		"node/roster.c",
		"\tif (nr->wrote && !nr->wrote(nr->wrote_ctx, record, len))\n",
		"\tif (0)\n",
		"a root's roster record is never in its log, and falls at the root's removal whatever the cut -- sec 489",
	),
	(
		"roster-retired-outranks-suspended",
		"node/roster.c",
		"\t\tif (s == FZN_ROSTER_RETIRED || (s == FZN_ROSTER_SUSPENDED && best == FZN_ROSTER_ABSENT))\n",
		"\t\tif (s == FZN_ROSTER_SUSPENDED && best == FZN_ROSTER_ABSENT)\n",
		"a retired contact is reported absent, as if nobody had ever removed it -- sec 489",
	),
	(
		"admin-serves-only-active-contacts",
		"node/admin.c",
		"\treturn !admin->roster\n\t       || fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin))\n",
		"\treturn 1 || !admin->roster\n\t       || fzn_node_roster_standing(admin->roster, key, admin->revocations, roster_k(admin))\n",
		"a contact removed on another member of the estate is still served here on its name -- sec 489",
	),
	(
		"local-reply-without-sigpipe",
		"node/local.c",
		"\t\tssize_t n = write_quietly(fd, buf + off, len - off);\n",
		"\t\tssize_t n = write(fd, buf + off, len - off);\n",
		"a local client that closes before reading its answer ends the node with SIGPIPE -- sec 489",
	),
	(
		"retain-source-only-on-copies",
		"log/retain.c",
		"\tif (out->has_source && !out->copy && out->data != FZN_RETAIN_RECORDS\n\t    && out->data != FZN_RETAIN_STREAMS)\n\t\treturn FZN_RETAIN_ERR_MALFORMED;\n",
		"",
		"a source on a rule for this node's own log is read, and the rule is then refused by every writer that checks it -- sec 487",
	),
	(
		"retain-source-selects-its-host",
		"log/retain.c",
		"\t\t    && (!in[i].has_source\n\t\t        || memcmp(in[i].source, source, sizeof(in[i].source)) == 0))\n",
		"\t\t    )\n",
		"a rule naming one host's copies removes every host's -- sec 487",
	),
	(
		"retain-source-written",
		"log/retain.c",
		"\t\tif (rule->has_source) {\n\t\t\tmemcpy(scope + m, \" source=\", 8u);\n",
		"\t\tif (0) {\n\t\t\tmemcpy(scope + m, \" source=\", 8u);\n",
		"a rule kept or sent as text loses its source and applies to every host's copies -- sec 487",
	),
	(
		"logger-programs-take-off-time-and-pid",
		"log/logger.c",
		"\tif (fields == 2u)\n\t\tlen = k;\n",
		"\tif (fields == 2u)\n\t\tlen = (size_t)(strchr(name, '.') - name);\n",
		"a program whose name holds a dot is tended under its first word, and its own segments are never packed or pruned -- sec 486",
	),
	(
		"logger-programs-refuse-a-lone-packed-file",
		"log/logger.c",
		"\telse if (packed) /* only a closed segment is packed */\n\t\treturn 0;\n",
		"",
		"a stray PROGRAM.log.zst names a program nothing logs as, and the node packs and prunes for it -- sec 486",
	),
	(
		"logger-programs-name-each-once",
		"log/logger.c",
		"\t\tif (k == *n)\n\t\t\tmemcpy(out[(*n)++], program, sizeof(program));\n",
		"\t\tmemcpy(out[(*n)++], program, sizeof(program));\n",
		"a program with many segments fills the list once per segment, and the programs past them are never tended -- sec 486",
	),
	(
		"logger-calls-the-rotated-hook",
		"log/logger.c",
		"\tif (l->rotated)\n\t\tl->rotated(l->rotated_ctx);\n",
		"",
		"a rotation never reaches the packer, and closed segments stay unpacked and unchained -- sec 459",
	),
	(
		"logger-keeps-only-its-levels",
		"log/logger.c",
		"\tkept = fzn_entry_level_letter(level) && level <= logger->keep;\n",
		"\tkept = fzn_entry_level_letter(level) != 0;\n",
		"every debug entry is formatted and written to the file, which is the noise the ring exists to take -- sec 458",
	),
	(
		"logger-follows-another-instances-rotation",
		"log/logger.c",
		"\t    && on_path.st_dev == held.st_dev && on_path.st_ino == held.st_ino)\n",
		"\t    && on_path.st_dev == held.st_dev)\n",
		"an instance goes on writing into a segment another instance has closed, after its trailer and out of its time -- sec 458",
	),
	(
		"logger-rotates-past-the-segment-size",
		"log/logger.c",
		"\tif (held.st_size <= 0 || (uint64_t)held.st_size + adding <= l->segment_max)\n",
		"\tif (1)\n",
		"a program's log grows without bound in one file, and nothing can be packed or pruned by segment -- sec 458",
	),
	(
		"logger-writes-the-header",
		"log/logger.c",
		"\t\tif (k <= 0 || (size_t)k >= sizeof(head) || write(fd, head, (size_t)k) != (ssize_t)k) {\n",
		"\t\tif (k <= 0 || (size_t)k >= sizeof(head)) {\n",
		"a log file does not say its format's version or which machine its host name is -- sec 458",
	),
	(
		"entry-record-uses-every-byte",
		"log/entry.c",
		" || fzn_entry_record_fzn_entry_record_required(in, (uint32_t)len, &need) != SITU_OK || need != len)\n",
		" || fzn_entry_record_fzn_entry_record_required(in, (uint32_t)len, &need) != SITU_OK || need > len)\n",
		"a record with bytes past its text unpacks, so two records run together read as one -- sec 457",
	),
	(
		"entry-record-unvalidated",
		"log/entry.c",
		"\t    || fzn_entry_record_fzn_entry_record_validate(v) != SITU_OK\n\t    || fzn_entry_record_fzn_entry_record_name_view(v, &nv)",
		"\t    || fzn_entry_record_fzn_entry_record_name_view(v, &nv)",
		"a record of another version or level, or with half a cause, unpacks -- secs 457, 1361",
	),
	(
		"entry-record-carries-its-cause",
		"log/entry.c",
		"\tif (entry->caused) {\n\t\tif (!(one = put_name(causes, sizeof(causes), &entry->cause))",
		"\tif (0) {\n\t\tif (!(one = put_name(causes, sizeof(causes), &entry->cause))",
		"a record says it has no cause while carrying two names, and the work it belongs to is lost in the ring -- sec 457",
	),
	(
		"ring-evicts-before-it-writes",
		"log/ring.c",
		"\twhile (FZN_RING_BYTES - ring->used < 2u + len)\n\t\tevict(ring);\n",
		"\tif (FZN_RING_BYTES - ring->used < 2u + len)\n\t\treturn;\n",
		"a full flight recorder drops the newest entries instead of the oldest, so the minutes before an error are the ones lost -- sec 457",
	),
	(
		"ring-counts-what-it-evicts",
		"log/ring.c",
		"\tring->held--;\n\tring->evicted++;\n",
		"\tring->held--;\n",
		"a dump cannot say how much was lost before it -- sec 457",
	),
	(
		"ring-dumps-both-spans",
		"log/ring.c",
		"\t\t*second_len = ring->used - tail;\n",
		"\t\t*second_len = 0;\n",
		"a crash dump of a ring that has wrapped stops at the buffer's end and loses the newest entries -- sec 457",
	),
	(
		"ring-load-reads-every-record",
		"log/ring.c",
		"\t\tif (len - off - 2u < n || fzn_entry_unpack(dump + off + 2u, n, &e) != FZN_ENTRY_OK)\n",
		"\t\tif (len - off - 2u < n)\n",
		"a dump holding bytes that are no record loads, and its walk stops silently at them -- sec 457",
	),
	(
		"entry-escapes-its-text",
		"log/entry.c",
		"\t(void)fzn_capture_escape(entry->text, entry->text_len, text, sizeof(text));\n",
		"\tmemcpy(text, entry->text, entry->text_len);\n\ttext[entry->text_len] = '\\0';\n",
		"a log entry's text is written raw, so a newline in it forges a second line in our own format -- sec 456",
	),
	(
		"entry-cause-and-origin-both-or-neither",
		"log/entry.c",
		"\t} else {\n\t\treturn FZN_ENTRY_ERR_MALFORMED;\n\t}\n\tif (!unescape(",
		"\t} else {\n\t\tout->caused = 0;\n\t}\n\tif (!unescape(",
		"a line with half a cause reads as an entry with none, and the work it was part of is lost to the grep -- sec 456",
	),
	(
		"entry-a-word-holds-no-space",
		"log/entry.c",
		"\t\tif (i >= max || !word_char(w[i]))\n",
		"\t\tif (i >= max)\n",
		"a user or program with a space in it moves every field after it, and the line reads back as another entry -- sec 456",
	),
	(
		"entry-no-leap-day-in-a-common-year",
		"log/entry.c",
		"\t    || (mo == 2u && d == 29u && !leap) || h > 23u",
		"\t    || h > 23u",
		"a time on 29 February of a common year is read as 1 March -- sec 456",
	),
	(
		"entry-four-digit-years",
		"log/entry.c",
		"\tif (y > 9999)\n\t\treturn 0;\n",
		"",
		"a time past 9999 is written five digits wide and shifts every field after it -- sec 456",
	),
	(
		"entry-a-line-that-does-not-fit-leaves-nothing",
		"log/entry.c",
		"\t\t/* NOTHING THAT COULD BE TAKEN FOR A LINE. */\n\t\tout[0] = '\\0';\n",
		"",
		"a line cut short by the buffer is left there, readable as a line with a shorter text -- sec 456",
	),
	(
		"admin-a-removed-contact-is-served-nothing",
		"node/admin.c",
		"\t    || fzn_contact_get(admin->store, key, &still) != FZN_CONTACT_OK)\n",
		"\t    || 0)\n",
		"a contact the user removed goes on fetching everything shared with it, and every change made after, and what it shares is still pulled -- secs 454, 576",
	),
	(
		"notes-move-not-under-a-descendant",
		"notes/author.c",
		"\tif (above(author->view, id, parent))\n\t\treturn FZN_NOTES_ERR_MALFORMED;\n",
		"",
		"a folder moved under its own descendant leaves the tree, with everything in it, for a cycle the view shows at the top -- sec 453",
	),
	(
		"notes-above-climbs-past-the-parent",
		"notes/author.c",
		"\t\t\tif (!seen[k] && memcmp(view->nodes[k].id, up, FZN_TREE_ID_LEN) == 0) {\n",
		"\t\t\tif (0) {\n",
		"a folder moved under its grandchild is let through, since only the destination's own parent is looked at -- sec 453",
	),
	(
		"notebook-view-moves-into-the-open-folder",
		"gui/notebook_view.cpp",
		"parent_id() == QStringLiteral(\"top\") ? QByteArray(32, 0) : QByteArray::fromHex(parent_id().toLatin1())",
		"QByteArray(32, 0)",
		"Move here puts the note somewhere other than the folder the reader is looking at -- sec 453",
	),
	(
		"notebook-view-removes-the-item-asked-for",
		"gui/notebook_view.cpp",
		"note_item(FZN_RPC_NOTE_ITEM_REMOVE, index,",
		"note_item(FZN_RPC_NOTE_ITEM_REMOVE, index + 1,",
		"Remove item removes the item after the one at the cursor -- sec 453",
	),
	(
		"shelf-verify-compares-the-root",
		"node/shelf.c",
		"\tfolds = folds && fzn_blob_tree_root(shelf->hash, &tree, got) == FZN_BLOB_OK\n\t        && memcmp(got, root, FZN_BLOB_HASH_LEN) == 0;\n",
		"\tfolds = folds && fzn_blob_tree_root(shelf->hash, &tree, got) == FZN_BLOB_OK;\n",
		"a text rotted on disk passes its check at rest, and the node goes on serving bytes that no longer prove -- sec 452",
	),
	(
		"shelf-verify-forgets-the-leaves",
		"node/shelf.c",
		"\t(void)fzn_spool_forget(&h.spool, 0u, h.leaves);\n",
		"",
		"a text found rotted is still held, so it is served and never fetched again -- sec 452",
	),
	(
		"shelf-verify-checks-only-a-whole-text",
		"node/shelf.c",
		"\t*intact = 0;\n\terr = open_whole(shelf, root, &h);\n",
		"\t*intact = 0;\n\terr = open_held(shelf, root, &h);\n",
		"a text part way through its fetch is judged rotted for the leaves it has not got -- sec 452",
	),
	(
		"shelf-scrub-walks-past-the-cursor",
		"node/shelf.c",
		"\t\tif (memcmp(root, shelf->scrub_after, FZN_BLOB_HASH_LEN) > 0\n",
		"\t\tif (memcmp(root, shelf->scrub_after, FZN_BLOB_HASH_LEN) >= 0\n",
		"the scrub checks the same text every step and never reaches the rest of the shelf -- sec 452",
	),
	(
		"shelf-scrub-wraps",
		"node/shelf.c",
		"\tif (!have_next)\n\t\tmemcpy(next, first, FZN_BLOB_HASH_LEN);\n",
		"\tif (!have_next)\n\t\treturn FZN_NODE_SHELF_OK;\n",
		"the scrub walks the shelf once and then checks nothing for the rest of the daemon's life -- sec 452",
	),
	(
		"notes-trash-skips-a-partner-no-longer-admitted",
		"node/notes.c",
		"\t\tif (!sender_admitted(n, partners[i]))\n\t\t\tcontinue;\n",
		"",
		"a purge pins a device the user has un-paired, which will never be asked again, and waits for it until the month runs out -- sec 451",
	),
	(
		"roots-standing-leaves-out-the-removed",
		"node/roots.c",
		"\t\tif (fzn_root_view_stands(&roots->view, key))\n\t\t\tmemcpy",
		"\t\tif (1)\n\t\t\tmemcpy",
		"a root the estate removed still writes notes every node takes -- sec 450",
	),
	(
		"roots-standing-keeps-its-cap",
		"node/roots.c",
		"for (i = 0; i <= roots->set.used && n < cap; i++) {",
		"for (i = 0; i <= roots->set.used; i++) {",
		"an estate with more roots than the writer table holds writes past the table -- sec 450",
	),
	(
		"notes-write-marks-fresh",
		"node/notes.c",
		"detail_len) == FZN_REPLY_OK)\n\t\tn->fresh = 1;\n",
		"detail_len) == FZN_REPLY_OK)\n\t\t;\n",
		"a note written here waits out the daemon's whole pull period, up to a minute, before it is pushed to the node it pulls from -- sec 449",
	),
	(
		"notes-fresh-only-on-a-write",
		"node/notes.c",
		"if (line_len && n && fzn_verb_mutates(request->parsed)\n\t    && ",
		"if (line_len && n\n\t    && ",
		"every read through the socket starts a round with every peer, so a view listing notes converses with the estate each time it draws -- sec 449",
	),
	(
		"notes-fresh-only-on-ok",
		"node/notes.c",
		"&detail, &detail_len) == FZN_REPLY_OK)\n\t\tn->fresh",
		"&detail, &detail_len) != FZN_REPLY_NONE)\n\t\tn->fresh",
		"a refused write starts a round as though something had changed -- sec 449",
	),
	(
		"notes-fresh-reads-a-bare-ok",
		"node/notes.c",
		"\tif (line_len && reply[line_len - 1u] == '\\n')\n\t\tline_len--;\n",
		"",
		"an edit, whose reply is a bare ok, is not seen to have taken and waits for the next round -- sec 449",
	),
	(
		"admin-local-reaches-the-shelf",
		"node/admin.c",
		"\tif (admin->text_local) {\n",
		"\tif (0) {\n",
		"put, fetch and get text are unsupported on a node that has a shelf -- sec 424",
	),
	(
		"admin-remote-reaches-the-shelf",
		"node/admin.c",
		"\tif (admin->text_remote && req->payload) {\n",
		"\tif (0) {\n",
		"a node with a shelf answers no peer's blob message, so no text is ever fetched from it -- sec 424",
	),
	(
		"note-reserved-type-refused",
		"notes/note.c",
		"\tif (content_type == FZN_NOTE_TYPE_NONE)\n\t\treturn FZN_NOTE_ERR_TYPE;\n\tif (content_len < FZN_NOTE_META_LEN)\n",
		"\tif (content_len < FZN_NOTE_META_LEN)\n",
		"an all-zero header decodes as a valid node of a valid type -- sec 422",
	),
	(
		"note-field-fits-before-sum",
		"notes/note.c",
		"\tif (note->title_len > FZN_NOTE_TITLE_MAX || note->labels_len > FZN_NOTE_LABELS_MAX\n\t    || note->text_len > FZN_NOTE_PAYLOAD_MAX)\n\t\treturn FZN_NOTE_ERR_LEN;\n",
		"",
		"a length that wraps the sum reaches memcpy with nothing bounding it -- sec 422",
	),
	(
		"note-folder-holds-no-text",
		"notes/note.c",
		"\t\tif (note->text_len != 0 || note->labels_len != 0)\n\t\t\treturn FZN_NOTE_ERR_PARTITION;\n",
		"",
		"a folder carrying text renders as a note on one host and a container on another -- sec 422",
	),
	(
		"note-item-cannot-overrun",
		"notes/note.c",
		"\tif (len > note->text_len - at - 3u)\n\t\treturn FZN_NOTE_ERR_PARTITION;\n",
		"",
		"a checklist item claiming more than is there is read past the text into the labels -- sec 422",
	),
	(
		"note-reference-names-something",
		"notes/note.c",
		"\tif (ref->length == 0u)\n\t\treturn FZN_NOTE_ERR_BLOB_LEN;\n",
		"",
		"a reference to an empty blob is written, where every payload has a header -- sec 422",
	),
	(
		"scope-unknown-reads-private",
		"state/scope.c",
		"\treturn fzn_scope_known(byte) ? (fzn_scope_t)byte : FZN_SCOPE_HOST_PRIVATE;\n",
		"\treturn (fzn_scope_t)byte;\n",
		"a scope byte this build does not know, read as itself, travels however a later build meant -- sec 420",
	),
	(
		"scope-group-needs-membership",
		"state/scope.c",
		"\t\treturn in_group != 0;\n",
		"\t\treturn 1;\n",
		"a group value reaching every host publishes a zone's configuration to the whole estate -- sec 420",
	),
	(
		"scope-widens-for-non-members",
		"state/scope.c",
		"\t       || (fzn_scope_reaches(to, 0) && !fzn_scope_reaches(from, 0));\n",
		"\t       ;\n",
		"group to host reaches every non-member and is not called widening, so it is made without deliberation -- sec 420",
	),
	(
		"scope-private-has-no-subject",
		"state/scope.c",
		"\tif (scope == FZN_SCOPE_HOST_PRIVATE)\n\t\treturn FZN_SCOPE_ERR_PRIVATE;\n",
		"",
		"a host-private value given a subject has a cell, and a cell can be replicated -- sec 420",
	),
	(
		"scope-unknown-has-no-subject",
		"state/scope.c",
		"\tif ((unsigned)scope >= FZN_SCOPE_COUNT)\n\t\treturn FZN_SCOPE_ERR_MALFORMED;\n",
		"",
		"a scope this build does not know derives a subject, so its cell exists before anybody decided how far it goes -- sec 420",
	),
	(
		"scope-in-the-subject",
		"state/scope.c",
		"\tinput[sizeof(FZN_SCOPE_LABEL)] = (uint8_t)scope;\n",
		"\tinput[sizeof(FZN_SCOPE_LABEL)] = 0u;\n",
		"one id under two scopes is one subject, so a group whose id equals a host's key overwrites that host's cells -- sec 420",
	),
	(
		"node-pair-root-by-proof-ends-here",
		"node/pair.c",
		"\t\t            != FZN_PROVISION_OK\n\t\t    || memcmp(from, id->pubkey, FZN_PUBKEY_LEN) != 0)\n",
		"\t\t            != FZN_PROVISION_OK)\n",
		"a proof that some other key is a root lets this node mint a first hop the device will refuse -- sec 419",
	),
	(
		"node-roots-identity-root-not-genesis",
		"node/roots.c",
		"\tif (fzn_ct_memeq(roots->set.genesis, identity, FZN_PUBKEY_LEN)\n\t    || !fzn_root_view_stands(&roots->view, identity))\n",
		"\tif (!fzn_root_view_stands(&roots->view, identity))\n",
		"the genesis taken as a root by proof pairs with an empty proof and an authority that stands for nothing -- sec 419",
	),
	(
		"node-roots-identity-root-stands",
		"node/roots.c",
		"\tif (fzn_ct_memeq(roots->set.genesis, identity, FZN_PUBKEY_LEN)\n\t    || !fzn_root_view_stands(&roots->view, identity))\n",
		"\tif (fzn_ct_memeq(roots->set.genesis, identity, FZN_PUBKEY_LEN))\n",
		"a removed identity still pairs as a root, with a proof of the add its removal undid -- sec 419",
	),
	(
		"admin-root-by-identity-card-fits",
		"node/admin.c",
		"\t    && by_identity.proof_count <= ADMIN_CARD_PROOF)\n",
		"\t    )\n",
		"a card past one reply line is paired and then cannot be answered: the device saved, its card lost -- sec 419",
	),
	(
		"admin-root-by-identity-pairs",
		"node/admin.c",
		"\t    && by_identity.proof_count <= ADMIN_CARD_PROOF)\n\t\tauthority = &by_identity;\n",
		"\t    && by_identity.proof_count <= ADMIN_CARD_PROOF)\n\t\t;\n",
		"a node whose identity is a root cannot pair at the verb, though its card fits -- sec 419",
	),
	(
		"rootlog-quorum-higher-wins",
		"chain/root_log.c",
		"\t\t\tif (ki > kb || (ki == kb && memcmp(ids[i], ids[best], FZN_ROOT_ACT_ID_LEN) < 0))\n",
		"\t\t\tif (ki < kb || (ki == kb && memcmp(ids[i], ids[best], FZN_ROOT_ACT_ID_LEN) < 0))\n",
		"with the lower k winning a race, a thief lowers the bar by setting k beside the owner -- sec 418",
	),
	(
		"rootlog-quorum-replaced-is-not-current",
		"chain/root_log.c",
		"\t\tif (replaced)\n\t\t\tcontinue;\n",
		"",
		"a replaced setting that stays current makes k impossible to lower deliberately -- sec 418",
	),
	(
		"rootlog-quorum-counts-by-set",
		"chain/root_log.c",
		"\t\tcounts[i] = !roots\n\t\t            || roots->counts(roots->ctx, r + FZN_QUORUM_SET_OFF_SETTER, ids[i]);\n",
		"\t\tcounts[i] = 1;\n",
		"a removed root's setting after its cut goes on deciding k -- sec 418",
	),
	(
		"rootlog-quorum-zero-refused",
		"chain/root_log.c",
		"\t\t    || fzn_root_act_record_fzn_quorum_set_validate(v) != SITU_OK)\n",
		"\t\t    )\n",
		"a signed k of 0 would read as a quorum nobody can meet, or as 1 where the store reads 0 as 1 -- secs 418, 1369",
	),
	(
		"node-roots-quorum-names-what-it-replaces",
		"node/roots.c",
		"\t\tfollows = replaces;\n",
		"\t\t;\n",
		"a setting that replaces nothing is concurrent with every other, so k can never be lowered -- sec 418",
	),
	(
		"node-roots-quorum-is-logged",
		"node/roots.c",
		"\t/* LOGGED FIRST, then learned, as a root change is. */\n\terr = fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_SETTING, record,\n",
		"\t/* LOGGED FIRST, then learned, as a root change is. */\n\terr = FZN_NODE_ROOTS_OK;\n\tif (0) err = fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_SETTING, record,\n",
		"a root's setting not in its log stops counting at the root's removal whatever the cut -- sec 418",
	),
	(
		"admin-quorum-in-force-at-once",
		"node/admin.c",
		"\t\t(void)fzn_revocation_store_set_k(\n\t\t        admin->revocations,\n\t\t        fzn_node_settings_quorum(admin->settings, fzn_node_roots_quorum(admin->roots, now)));\n",
		"\t\t(void)now;\n",
		"a k set and not applied leaves the running node judging by the old one until a restart -- sec 418",
	),
	(
		"rev-ancestor-chain-from-member-root",
		"chain/revocation.c",
		"\tif (offer.hop_count && offer.hops[0].base && store->roots\n",
		"\tif (0 && offer.hop_count && offer.hops[0].base && store->roots\n",
		"a voter granted by a root other than the genesis is refused at admission everywhere -- sec 417",
	),
	(
		"rev-admin-rooted-under-cut",
		"chain/revocation.c",
		"\treturn store->roots->counts(store->roots->ctx, ad->grantor[0], ad->first_act);\n",
		"\treturn 1;\n",
		"an admin a stolen root made after its theft goes on voting after the root's removal -- sec 417",
	),
	(
		"rev-admin-first-act-hashed",
		"chain/revocation.c",
		"\t    && !hash->hash(hash->ctx, ad.first_act, sizeof(ad.first_act), hops[0].base, FZN_HOP_LEN))\n",
		"\t    && 0)\n",
		"with no hash of its first hop, an admin a removed root made before its cut falls with the rest -- sec 417",
	),
	(
		"node-admin-chain-names-this-node",
		"node/revoke.c",
		"\t    || memcmp(verdict.grantee, id->pubkey, FZN_PUBKEY_LEN) != 0\n\t    || !fzn_hop_delegable(views[hop_count - 1u]))\n\t\treturn FZN_NODE_REVOKE_NOT_ADMIN;\n",
		"\t    || !fzn_hop_delegable(views[hop_count - 1u]))\n\t\treturn FZN_NODE_REVOKE_NOT_ADMIN;\n",
		"a node installing an admin chain naming another holds a chain it cannot vote on, and believes it is an admin -- sec 416",
	),
	(
		"node-admin-chain-ends-delegable",
		"node/revoke.c",
		"\t    || memcmp(verdict.grantee, id->pubkey, FZN_PUBKEY_LEN) != 0\n\t    || !fzn_hop_delegable(views[hop_count - 1u]))\n",
		"\t    || memcmp(verdict.grantee, id->pubkey, FZN_PUBKEY_LEN) != 0)\n",
		"an undelegable admin chain is held and then refused at every vote and every grant -- sec 416",
	),
	(
		"node-admin-root-grant-is-logged",
		"node/revoke.c",
		"\t\tif (fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, out[0],\n",
		"\t\tif (0 && fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, out[0],\n",
		"a root's admin grant not in its log falls at the root's removal whatever the cut -- sec 416",
	),
	(
		"node-admin-grant-carries-the-chain",
		"node/revoke.c",
		"\tfor (i = 0; i < mine->hop_count; i++)\n\t\tmemcpy(out[i], mine->hops[i], FZN_HOP_LEN);\n",
		"",
		"an admin's grant handed over without the admin's own chain verifies from no root -- sec 416",
	),
	(
		"node-admin-root-confirm-is-logged",
		"node/revoke.c",
		"\t\tif (fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, record,\n",
		"\t\tif (0 && fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, record,\n",
		"a root's confirmation not in its log stops counting at the root's removal whatever the cut -- sec 416",
	),
	(
		"node-admin-confirm-is-saved",
		"node/revoke.c",
		"\treturn fzn_node_confirm_save(store, id->hash, record, chain);\n",
		"\treturn FZN_NODE_REVOKE_OK;\n",
		"a confirmation admitted and not saved is neither served nor remembered past a restart -- sec 416",
	),
	(
		"node-admin-vote-reloads-on-its-chain",
		"node/revoke.c",
		"\telse if (w->admin_self\n",
		"\telse if (0 && w->admin_self\n",
		"an admin's own vote not re-admitted on its chain is skipped at every restart -- sec 416",
	),
	(
		"admin-confirm-names-an-admin-grant",
		"node/admin.c",
		"\tif (memcmp(fzn_hop_capability(view), &admin->state->config.admin_capability,\n\t           sizeof(fzn_cap_id_t)) != 0)\n\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"not a grant of admin\");\n",
		"",
		"a confirmation of any hop fills the table with records that confirm nothing -- sec 416",
	),
	(
		"admin-root-votes-as-root",
		"node/admin.c",
		"\tif (memcmp(admin->state->config.root, admin->id->pubkey, FZN_PUBKEY_LEN) == 0)\n\t\treturn admin->authority;\n",
		"",
		"a root that votes on an admin chain counts as one admin, not as the root that acts alone -- sec 416",
	),
	(
		"rev-admin-chain-from-member-root",
		"chain/revocation.c",
		"\t    && store->roots->member(store->roots->ctx, fzn_hop_grantor(hops[0])))\n\t\troot = fzn_hop_grantor(hops[0]);\n",
		"\t    && 0)\n\t\troot = fzn_hop_grantor(hops[0]);\n",
		"an admin granted by a root other than the genesis is refused as a voter everywhere -- sec 416",
	),
	(
		"node-confirm-learned-is-saved",
		"node/revoke.c",
		"\t\tif (!save_confirm(store, hash, pull->confirm,\n",
		"\t\tif (0 && !save_confirm(store, hash, pull->confirm,\n",
		"a confirmation learned and not saved is forgotten at restart, and the admin it stood up falls with it -- sec 415",
	),
	(
		"node-confirm-reloaded-at-start",
		"node/revoke.c",
		"\tcerr = fzn_revocation_confirm_admit(w->revocations, record, sizeof(record), opened, n,\n\t                                    w->root, w->sign);\n",
		"\tcerr = FZN_CHAIN_OK;\n",
		"stored confirmations not admitted at start leave every confirmed admin unconfirmed after a restart -- sec 415",
	),
	(
		"node-confirm-carries-its-chain",
		"node/revoke.c",
		"\t\terr = fzn_revocation_confirm_admit(revocations, pull->confirm, FZN_ADMIN_CONFIRM_LEN,\n\t\t                                   opened, pull->hop_count, root, sign);\n",
		"\t\terr = fzn_revocation_confirm_admit(revocations, pull->confirm, FZN_ADMIN_CONFIRM_LEN,\n\t\t                                   opened, 0, root, sign);\n",
		"a confirmation admitted without its confirmer's chain is refused unless a root made it, so no admin's confirmation ever travels -- sec 415",
	),
	(
		"rev-confirm-excludes-grantor",
		"chain/revocation.c",
		"\t\t\t\t\t    || fzn_ct_memeq(cf->confirmer, ad->grantor[h], FZN_PUBKEY_LEN))\n",
		"\t\t\t\t\t    )\n",
		"an admin confirming its own grant is the one vote the confirmations exist to stop being enough -- sec 414",
	),
	(
		"rev-confirm-starts-from-nothing",
		"chain/revocation.c",
		"\t\tconfirmed[a] = ((!store->confirm_hash || need == 0u)\n\t\t                && admin_rooted(store, &store->admins[a])) ? 1u : 0u;\n",
		"\t\tconfirmed[a] = 1u;\n",
		"with every admin confirmed from the start, no grant ever waits for anybody -- sec 414",
	),
	(
		"rev-confirm-needs-a-confirmed-confirmer",
		"chain/revocation.c",
		"\t\t\t\t\tif (b >= store->admins_used || !confirmed[b]\n",
		"\t\t\t\t\tif (b >= store->admins_used\n",
		"two unconfirmed admins confirming each other stand each other up, which is one grantor's two sock puppets -- sec 414",
	),
	(
		"rev-confirm-rechecked-after-strata",
		"chain/revocation.c",
		"\tconfirm_admins(store, admin_ok, confirmed);\n",
		"",
		"a revoked admin's confirmations go on holding up the admins it confirmed -- sec 414",
	),
	(
		"rev-confirm-root-alone",
		"chain/revocation.c",
		"\treturn fzn_ct_memeq(key, first, FZN_PUBKEY_LEN);\n}\n",
		"\treturn 0;\n}\n",
		"a root that must wait for k - 1 admins has lost the full power sec 403 gave it -- sec 414",
	),
	(
		"rev-confirm-admit-needs-standing",
		"chain/revocation.c",
		"\tif (hop_count == 0u && !fzn_ct_memeq(confirmer, root, FZN_PUBKEY_LEN)\n",
		"\tif (0 && !fzn_ct_memeq(confirmer, root, FZN_PUBKEY_LEN)\n",
		"a confirmation from a key that shows no chain is taken as a root's -- sec 414",
	),
	(
		"rev-confirm-table-before-admins",
		"chain/revocation.c",
		"\tif (!store || !table || capacity == 0u || !hash || !hash->hash || store->admins_used)\n",
		"\tif (!store || !table || capacity == 0u || !hash || !hash->hash)\n",
		"admins taken before the table have no hop ids, so no confirmation can ever stand them -- sec 414",
	),
	(
		"roster-member-root-writes-alone",
		"roster/roster.c",
		"\t\t       || (authority->roots && authority->roots->member(authority->roots->ctx, writer));\n",
		"\t\t       ;\n",
		"a root the set names is refused as a writer, so an estate with several roots has one that can edit the roster -- sec 413",
	),
	(
		"roster-chain-from-member-root",
		"roster/roster.c",
		"\t                                                  fzn_hop_grantor(hops[0])))\n",
		"\t                                                  fzn_hop_grantor(hops[0])) && 0)\n",
		"a chain from a member root is verified against the genesis and refused, so nobody a second root grants can write -- sec 413",
	),
	(
		"roster-root-record-counts-by-set",
		"roster/roster.c",
		"\t\t\treturn set->counts(set->ctx, w->key, act);\n",
		"\t\t\treturn 1;\n",
		"a removed root's records after its cut go on counting, which is the theft a removal exists to undo -- sec 413",
	),
	(
		"roster-chain-first-hop-counts",
		"roster/roster.c",
		"\t\tif (!set->counts(set->ctx, w->grantor[0], w->first_act))\n\t\t\treturn 0;\n",
		"",
		"a chain from a removed root, granted after its cut, keeps its writer counting -- sec 413",
	),
	(
		"roster-set-needs-hash",
		"roster/roster.c",
		"\t    || (authority->roots && !authority->hash)\n",
		"",
		"a set with no hash names every record as the zero act, which a removed root's cut cannot tell apart -- sec 413",
	),
	(
		"roster-removal-act-by-position",
		"roster/roster.c",
		"\t\tif (!counts(w, e->remover_act[i], revocations))\n",
		"\t\tif (!counts(w, e->add_act, revocations))\n",
		"a removal judged by the add's act counts wherever the add does, so a stolen root's removal survives its cut -- sec 413",
	),
	(
		"node-roots-self-grant-needs-standing-key",
		"node/roots.c",
		"\tif (!roots->key_held || !fzn_root_view_stands(&roots->view, roots->key))\n\t\treturn FZN_NODE_ROOTS_NOT_ROOT;\n",
		"\tif (!roots->key_held)\n\t\treturn FZN_NODE_ROOTS_NOT_ROOT;\n",
		"a key no standing root added grants as a root, and its node hands out cards no device will take -- sec 411",
	),
	(
		"node-roots-self-grant-logs-once",
		"node/roots.c",
		"\tif (!logged) {\n",
		"\tif (1) {\n",
		"a grant logged at every pairing fills a log that never evicts -- sec 411",
	),
	(
		"node-roots-proof-follows-accepted-adds",
		"node/roots.c",
		"\t\tif (c->object != (uint8_t)FZN_OBJECT_ROOT_ADD || !roots->view.add_ok[i]\n",
		"\t\tif (c->object != (uint8_t)FZN_OBJECT_ROOT_ADD\n",
		"a proof through an add that no longer counts rests the card on a removed root, which the device cannot yet know -- sec 411",
	),
	(
		"node-roots-no-proof-is-refused",
		"node/roots.c",
		"\t\tif (!*count)\n\t\t\treturn FZN_NODE_ROOTS_NO_PROOF;\n",
		"",
		"a key the genesis cannot reach in three adds would be granted with no proof, and the card refused by every device -- sec 411",
	),
	(
		"node-pair-verifies-from-the-proof-end",
		"node/pair.c",
		"\t\tif (fzn_chain_verify(views, own, from, cap, now, id->sign, NULL, NULL, &verdict)\n",
		"\t\tif (fzn_chain_verify(views, own, root, cap, now, id->sign, NULL, NULL, &verdict)\n",
		"an authority from a proven root checked against the genesis refuses every pairing through a root key -- sec 411",
	),
	(
		"admin-root-key-card-is-refused-first",
		"node/admin.c",
		"\t    && fzn_root_view_stands(&admin->roots->view, admin->roots->key))\n",
		"\t    && 0)\n",
		"a pairing through a root key that the verb cannot answer is a device saved with its card lost -- sec 411",
	),
	(
		"provision-proof-starts-at-the-root",
		"provision/provision.c",
		"\t\t    || memcmp(add + FZN_ROOT_SET_OFF_SIGNER, from, FZN_PUBKEY_LEN) != 0\n",
		"",
		"a proof whose first add is by anybody makes anybody's key a root of the estate the device pins -- sec 410",
	),
	(
		"provision-proof-add-is-signed",
		"provision/provision.c",
		"\t\t    || !verifier->verify(verifier->ctx, add + FZN_ROOT_SET_OFF_SIGNER, add,\n"
		"\t\t                         FZN_ROOT_ADD_BODY_LEN, add + FZN_ROOT_ADD_BODY_LEN))\n",
		"\t\t    )\n",
		"an unsigned add names the root as adder and proves nothing about it -- sec 410",
	),
	(
		"provision-proof-is-a-root-add",
		"provision/provision.c",
		"\t\t    || add[1] != (uint8_t)FZN_OBJECT_ROOT_ADD\n",
		"",
		"a root-remove carries its signer and subject where an add does, so without the tag a removal proves the removed key a root -- sec 410",
	),
	(
		"provision-proof-advances",
		"provision/provision.c",
		"\t\tfrom = add + FZN_ROOT_SET_OFF_SUBJECT;\n",
		"",
		"a walk that does not move to the added root checks every add against the genesis and the chain against it too, so no proof ever reaches another root -- sec 410",
	),
	(
		"node-accept-chain-from-proof-end",
		"node/provision.c",
		"\t\tchain_root = card.proof + (card.proof_count - 1u) * FZN_PROVISION_PROOF_ITEM_LEN\n"
		"\t\t             + FZN_ROOT_SET_OFF_SUBJECT;\n",
		"\t\t;\n",
		"a device that verifies the chain under the genesis refuses every card a proven root makes -- sec 410",
	),
	(
		"node-pairing-saves-the-proof",
		"node/pair.c",
		"\t\tif (fzn_node_roots_save(store, device->hash,\n",
		"\t\tif (0 && fzn_node_roots_save(store, device->hash,\n",
		"a pairing kept without the adds its chain starts from is refused by the node's own roots when they load -- sec 410",
	),
	(
		"provision-chain-is-unbroken",
		"provision/provision.c",
		"\t\t    || memcmp(fzn_hop_grantee(hop), fzn_hop_grantor(next), FZN_PUBKEY_LEN) != 0)\n",
		"\t\t    )\n",
		"a chain whose hops do not link lets anybody holding one genuine hop append their own grant and seal the card as its sponsor -- sec 391",
	),
	(
		"provision-sponsor-holds-the-prekey",
		"provision/provision.c",
		"\t    || memcmp(prekey.host, sponsor, FZN_PUBKEY_LEN) != 0)\n",
		"\t    )\n",
		"a sponsor-sealed card carrying another host's prekey sends the device's session to that host -- sec 391",
	),
	(
		"persist-route-core-is-core",
		"persist/persist.c",
		"\treturn fzn_persist_slot_is_core(slot) ? route->core : route->store;\n",
		"\treturn fzn_persist_slot_is_core(slot) ? route->store : route->core;\n",
		"a route with its directions swapped puts the identity and the revocations in the directory meant for what can be lost -- sec 392",
	),
	(
		"persist-unnamed-slot-is-core",
		"persist/persist.c",
		"\t\treturn 1;\t/* named or not: see persist.h */\n",
		"\t\treturn 0;\n",
		"a slot added without a decision about it would land where losing it costs availability, when it might be what keeps an attacker out -- sec 392",
	),
	(
		"provision-text-is-canonical",
		"provision/provision.c",
		"\tif (bits > 0 && (acc & ((1u << bits) - 1u)) != 0u)\n\t\treturn FZN_PROVISION_ERR_SHAPE;\n",
		"\t(void)bits;\n",
		"677 characters carry one bit more than the card, so an unchecked padding bit gives two strings for one card and \"the code I scanned\" stops naming one thing",
	),
	(
		"tree-cmp-breaks-ties",
		"tree/tree.c",
		"\treturn memcmp(a->id, b->id, (size_t)FZN_TREE_ID_LEN);\n",
		"\treturn 0;\n",
		"two nodes at one order must sort the same way on every host, or a replicated outline has no order at all",
	),
	(
		"rev-drain-stale-copy",
		"chain/revocation.c",
		"\t\t\t\tfzn_manifest_satisfy(manifest,\n"
		"\t\t\t\t                     fzn_revocation_issuer(record),\n"
		"\t\t\t\t                     fzn_revocation_capability(record),\n"
		"\t\t\t\t                     fzn_revocation_grantee(record));\n"
		"\t\t\t\treturn FZN_CHAIN_OK;\n",
		"\t\t\t\treturn FZN_CHAIN_OK;\n",
		"a stale copy of a withdrawn revocation must settle the deficit that "
		"asked for it, or the fetch repeats for ever and the gate never opens",
	),
	(
		"rev-drain-chained-reissue",
		"chain/revocation.c",
		"\t\t\tmemcpy(entry->id, id, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tmemcpy(entry->held, id, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tmemcpy(entry->cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tfzn_manifest_satisfy(manifest, fzn_revocation_issuer(record),\n"
		"\t\t\t                     fzn_revocation_capability(record),\n"
		"\t\t\t                     fzn_revocation_grantee(record));\n",
		"\t\t\tmemcpy(entry->id, id, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tmemcpy(entry->held, id, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tmemcpy(entry->cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n",
		"a reissue that lifts a withdrawal stores what the deficit named, so the "
		"deficit must drain with it",
	),
	(
		"chain-gate-unscoped",
		"chain/chain.c",
		"\t\tfor (size_t i = 0; i < hop_count; i++) {\n"
		"\t\t\tif (fzn_manifest_pending(manifest, fzn_hop_grantor(hops[i])) > 0)\n"
		"\t\t\t\treturn FZN_CHAIN_ERR_INCOMPLETE;\n"
		"\t\t}\n",
		"\t\tfor (size_t i = 0; i < manifest->issuer_used; i++) {\n"
		"\t\t\tif (fzn_manifest_pending(manifest, manifest->issuers[i].issuer) > 0)\n"
		"\t\t\t\treturn FZN_CHAIN_ERR_INCOMPLETE;\n"
		"\t\t}\n",
		"the gate is scoped to this chain's grantors -- unscoped it is sec 13d's "
		"returning device that refuses everything, one line away",
	),
	(
		"authz-drops-manifest",
		"chain/authz.c",
		"\t                     manifest, &proven) != FZN_CHAIN_OK)\n",
		"\t                     NULL, &proven) != FZN_CHAIN_OK)\n",
		"the decision layer must hand the verifier what it was given, or the "
		"gate is absent from the call a consumer actually makes",
	),
	(
		"rev-reissue-advances-id",
		"chain/revocation.c",
		"\t\tif (!fzn_ct_memeq(id, entry->id, FZN_REVOCATION_ID_LEN) &&\n"
		"\t\t    fzn_ct_memeq(fzn_revocation_supersedes(record), entry->id,\n",
		"\t\tif (0 && !fzn_ct_memeq(id, entry->id, FZN_REVOCATION_ID_LEN) &&\n"
		"\t\t    fzn_ct_memeq(fzn_revocation_supersedes(record), entry->id,\n",
		"a store that does not advance to the current revocation applies a "
		"withdrawal of the superseded one, which un-revokes a revoked pair",
	),
	(
		"rev-withdrawal-tombstone",
		"chain/revocation.c",
		"\t\t\tstore->entries[store->used].withdrawn = 1;\n"
		"\t\t\tstore->entries[store->used].epoch = fzn_revocation_epoch(record);\n"
		"\t\t\tmemcpy(store->entries[store->used].held, id, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\t/* A tombstone undid a vote this host never saw, so it\n"
		"\t\t\t * keeps no line of that vote's. */\n"
		"\t\t\tmemset(store->entries[store->used].cut, 0, FZN_REVOCATION_ID_LEN);\n"
		"\t\t\tstore->used++;\n"
		"\t\t\tstore->generation++;\n\t\t\treturn FZN_CHAIN_OK;\n",
		"\t\t\treturn FZN_CHAIN_ERR_UNKNOWN_TARGET;\n",
		"a withdrawal that overtakes its revocation is kept, not dropped",
	),
	(
		"spool-span-proof-checked",
		"spool/spool.c",
		"\tif (fzn_blob_span_proof_verify(hash, span_root, first, count, spool->leaves, "
		"proof,\n\t                               proof_len, spool->root) != FZN_BLOB_OK)"
		"\n\t\treturn FZN_SPOOL_ERR_UNVERIFIED;\n",
		"\t(void)proof; (void)proof_len;\n",
		"a span is placed only when it proves against the root, or a stranger "
		"fills the store with bytes that assemble into nothing",
	),
	(
		"spool-span-bit-after-write",
		"spool/spool.c",
		"\t\tif (!spool->ops->write_at(spool->ops->ctx, offset_of(index), sealed[i],\n"
		"\t\t                          sealed_len[i]))\n"
		"\t\t\treturn FZN_SPOOL_ERR_BACKEND;\n",
		"\t\tbit_set(spool->present, index);\n"
		"\t\tif (!spool->ops->write_at(spool->ops->ctx, offset_of(index), sealed[i],\n"
		"\t\t                          sealed_len[i]))\n"
		"\t\t\treturn FZN_SPOOL_ERR_BACKEND;\n",
		"a bit set over a failed write is a hole next_missing skips and nothing "
		"re-requests -- a transfer that reports complete over a corrupt blob",
	),
	(
		"blob-geometry-exact-multiple",
		"blob/blob.c",
		"\tif (tail != 0u)\n\t\tleaves++;\n\telse\n\t\ttail = FZN_BLOB_LEAF_SIZE;\n",
		"\tleaves++;\n\tif (tail == 0u)\n\t\ttail = FZN_BLOB_LEAF_SIZE;\n",
		"a content length that is an exact multiple of the leaf size claiming one "
		"leaf too many -- the off-by-one every hand-written version of this makes "
		"once, and the reason the arithmetic is in the library rather than in each "
		"consumer",
	),
	(
		"blob-geometry-content-ceiling-is-inclusive",
		"blob/blob.c",
		"\tif (content_len > BLOB_MAX_CONTENT)\n\t\treturn FZN_BLOB_ERR_SHAPE;\n\n\tleaves = content_len / FZN_BLOB_LEAF_SIZE;",
		"\tif (content_len >= BLOB_MAX_CONTENT)\n\t\treturn FZN_BLOB_ERR_SHAPE;\n\n\tleaves = content_len / FZN_BLOB_LEAF_SIZE;",
		"content of exactly FZN_BLOB_MAX_LEAVES * FZN_BLOB_LEAF_SIZE is the largest this library addresses and geometry must answer it; >= refuses the largest legal blob. The test drove one byte past the ceiling, which > and >= reject alike. sec 308",
	),
	(
		"blob-extent-content-ceiling-is-inclusive",
		"blob/blob.c",
		"\tif (content_len > BLOB_MAX_CONTENT)\n\t\treturn FZN_BLOB_ERR_SHAPE;\n\tif (len == 0u)",
		"\tif (content_len >= BLOB_MAX_CONTENT)\n\t\treturn FZN_BLOB_ERR_SHAPE;\n\tif (len == 0u)",
		"the same content ceiling in extent_of, and the same endpoint: exactly the ceiling must be addressable, >= refuses it. sec 308",
	),
	(
		"blob-leaf-open-reads-the-whole-commitment",
		"blob/blob.c",
		"\tif (!fzn_ct_memeq(sealed, commitment, FZN_COMMITMENT_LEN)) {",
		"\tif (!fzn_ct_memeq(sealed, commitment, 1u)) {",
		"leaf_open checks the sealed leaf's embedded commitment against the derived one BEFORE the AEAD, because a plain AEAD is non-committing -- a ciphertext can be crafted to open under two keys. A prefix read lets a commitment matching on all but the last byte through, and the search for a colliding leaf shrinks to one byte. The commitment test bends byte 0, which a one-byte read catches; a last-byte near miss holds it. sec 317",
	),
	(
		"blob-proof-verify-reads-the-whole-root",
		"blob/blob.c",
		"\treturn fzn_ct_memeq(acc, root, FZN_BLOB_HASH_LEN) ? FZN_BLOB_OK : FZN_BLOB_ERR_PROOF;\n}\n\n/* See blob.h.",
		"\treturn fzn_ct_memeq(acc, root, 1u) ? FZN_BLOB_OK : FZN_BLOB_ERR_PROOF;\n}\n\n/* See blob.h.",
		"the verifier's final check must compare the WHOLE root, or a proof climbing to the real root verifies against a root one byte off it -- content pinned to a near-miss id. blob_fuzz catches a low-byte truncation but never flips only the last byte of root; a valid proof against a last-byte-flipped root holds it. sec 308",
	),
	(
		"blob-span-verify-reads-the-whole-root",
		"blob/blob.c",
		"\terr = finalise_root(hash, acc, leaf_count, acc);\n\tif (err != FZN_BLOB_OK)\n\t\treturn err;\n\n\treturn fzn_ct_memeq(acc, root, FZN_BLOB_HASH_LEN) ? FZN_BLOB_OK : FZN_BLOB_ERR_PROOF;\n}",
		"\terr = finalise_root(hash, acc, leaf_count, acc);\n\tif (err != FZN_BLOB_OK)\n\t\treturn err;\n\n\treturn fzn_ct_memeq(acc, root, 1u) ? FZN_BLOB_OK : FZN_BLOB_ERR_PROOF;\n}",
		"the span verifier's final check, same edge as proof_verify's one function over. sec 308",
	),
	(
		"blob-extent-refuses-not-clamps",
		"blob/blob.c",
		"\tif (offset >= content_len || len > content_len - offset)\n"
		"\t\treturn FZN_BLOB_ERR_MALFORMED;\n",
		"\tif (offset >= content_len)\n\t\treturn FZN_BLOB_ERR_MALFORMED;\n"
		"\tif (len > content_len - offset)\n\t\tlen = content_len - offset;\n",
		"a range running past the content CLAMPED rather than refused, which turns a "
		"caller's arithmetic bug into a short read it never hears about",
	),
	(
		"msg-have-range-bounded",
		"spool/message.c",
		"\t\tif (first > leaf_count || count > leaf_count - first)\n"
		"\t\t\treturn FZN_MSG_ERR_MALFORMED;\n\t\tout_ranges[at].first = first;\n",
		"\t\tout_ranges[at].first = first;\n",
		"a have-set naming leaves outside the blob, handed to a caller that will plan "
		"fetches from it -- caught by the unit case and independently by message_fuzz "
		"at case 2, which is two witnesses rather than one",
	),
	(
		"scrub-notices-rot",
		"spool/scrub.c",
		"\t\t\tif (memcmp(root, scrub->roots + cell * FZN_BLOB_HASH_LEN,\n"
		"\t\t\t           FZN_BLOB_HASH_LEN) != 0) {\n",
		"\t\t\tif (0 && memcmp(root, scrub->roots + cell * FZN_BLOB_HASH_LEN,\n"
		"\t\t\t           FZN_BLOB_HASH_LEN) != 0) {\n",
		"a scrub that reads every byte and compares nothing, which is what every "
		"clean-blob assertion in the suite would still pass against",
	),
	(
		"scrub-drops-only-its-own-cell",
		"spool/scrub.c",
		"\t\t\t\t(void)fzn_spool_forget(scrub->spool, first, len);\n",
		"\t\t\t\t(void)fzn_spool_forget(scrub->spool, 0u, scrub->spool->leaves);\n",
		"one rotted byte costing the whole blob instead of one cell -- a blast "
		"radius no test that only asks 'did it notice' can see",
	),
	(
		"scrub-unseals-what-it-drops",
		"spool/scrub.c",
		"\t\t\t\tbit_clear(scrub->sealed, cell);\n\t\t\t\tdropped++;\n",
		"\t\t\t\tdropped++;\n",
		"a dropped cell keeping its stale reference is one that can never be "
		"resealed, so the repair fetches good bytes and the scrub drops them again",
	),
	(
		"scrub-seals-only-whole-cells",
		"spool/scrub.c",
		"\t\tif (!bit_get(scrub->sealed, cell) && cell_is_whole(scrub->spool, first, len)) {\n",
		"\t\tif (!bit_get(scrub->sealed, cell)) {\n",
		"sealing a cell whose leaves have not all arrived, which records a reference "
		"over holes and fails a partial transfer that was never wrong",
	),
	(
		"spool-forget-corrects-have",
		"spool/spool.c",
		"\t\tbit_clear(spool->present, first + i);\n\t\tspool->have--;\n",
		"\t\tbit_clear(spool->present, first + i);\n",
		"a bitmap and a count that disagree, so fzn_spool_complete answers yes over "
		"a blob with holes -- the one lie that struct must never tell",
	),
	(
		"transfer-records-before-asking",
		"spool/transfer.c",
		"\t\tif (slot->live && overlaps(first, count, slot->first, slot->count))\n"
		"\t\t\treturn 1;\n",
		"\t\tif (0 && slot->live && overlaps(first, count, slot->first, slot->count))\n"
		"\t\t\treturn 1;\n",
		"two peers handed the same range, which every test with ONE peer passes -- "
		"fuzzypickles measured exactly this gap in their own suite",
	),
	(
		"transfer-delivery-verified",
		"spool/transfer.c",
		"\t\tif (!fzn_spool_has(transfer->spool, first + i))\n"
		"\t\t\treturn FZN_TRANSFER_ERR_UNKNOWN;\n",
		"\t\tif (0 && !fzn_spool_has(transfer->spool, first + i))\n"
		"\t\t\treturn FZN_TRANSFER_ERR_UNKNOWN;\n",
		"congestion control opening on work that never happened, because a claim of "
		"delivery was taken from a caller rather than asked of the store",
	),
	(
		"transfer-window-floor",
		"spool/transfer.c",
		"\tif (transfer->window == 0u)\n\t\ttransfer->window = 1u;\n",
		"\tif (0 && transfer->window == 0u)\n\t\ttransfer->window = 1u;\n",
		"a window at zero can ask for nothing and can therefore never learn the path "
		"recovered -- link/ demotes rather than deletes for the same reason",
	),
	(
		"transfer-not-slow-start",
		"spool/transfer.c",
		"\tif (transfer->successes < transfer->window)\n\t\treturn;\n",
		"\tif (transfer->successes < 1u)\n\t\treturn;\n",
		"one increase per SUCCESS rather than per window of successes doubles the "
		"window every window, which is slow start and is deliberately not done",
	),
	(
		"transfer-one-halving-per-event",
		"spool/transfer.c",
		"\t\tslot->live = 0u;\n\t\ttransfer->in_flight--;\n\t\tdropped++;\n",
		"\t\tslot->live = 0u;\n\t\ttransfer->in_flight--;\n\t\tdropped++;\n"
		"\t\ton_loss(transfer);\n",
		"one stalled peer holding four batches charged as four losses puts the window "
		"on its floor for a single event, which is what AIMD exists to avoid",
	),
	(
		"transfer-open-capacity-is-inclusive",
		"spool/transfer.c",
		"\tif (cap == 0u || cap > FZN_TRANSFER_MAX_ASSIGNS)\n\t\treturn FZN_TRANSFER_ERR_MALFORMED;",
		"\tif (cap == 0u || cap >= FZN_TRANSFER_MAX_ASSIGNS)\n\t\treturn FZN_TRANSFER_ERR_MALFORMED;",
		"a transfer opened with exactly FZN_TRANSFER_MAX_ASSIGNS slots is the widest window the protocol allows and must open. The guard sweep drives one past the ceiling; the endpoint was unbuilt (SLOTS is 8), so > could tighten to >= and make the maximal window impossible to open. sec 310",
	),
	(
		"transfer-touching-is-not-overlap",
		"spool/transfer.c",
		"\treturn a_first < b_first + b_count && b_first < a_first + a_count;",
		"\treturn a_first <= b_first + b_count && b_first < a_first + a_count;",
		"half-open ranges that touch share no leaf and must not count as overlapping. is_pending compares a new candidate against the lower-positioned pending ranges, so a < widened to <= treats the span beginning exactly where a pending one ends as already asked and skips it. The two-peer test only requires its ranges disjoint, which a farther pick satisfies. The mirror < is the unreachable half, a candidate never being lower than a pending range. sec 310",
	),
	(
		"seal-commitment-refuses-a-stranger",
		"wire/seal.c",
		"\tif (fzn_commitment_check(derived, situ_fzn_head_commitment_ptr(hv)) "
		"!= FZN_COMMITMENT_OK)\n\t\treturn FZN_SEAL_ERR_COMMITMENT;\n",
		"\tif (0 && fzn_commitment_check(derived, situ_fzn_head_commitment_ptr(hv)) "
		"!= FZN_COMMITMENT_OK)\n\t\treturn FZN_SEAL_ERR_COMMITMENT;\n",
		"the stranger filter's REFUSE arm, which fuzzypickles found covered on its "
		"accept arm and never once shown a frame it should reject -- an entry here "
		"because a filter called on every valid frame reads as thoroughly tested",
	),
	(
		"msg-have-refused-not-truncated",
		"spool/message.c",
		"\tif (range_count > cap)\n\t\treturn FZN_MSG_ERR_TOO_LARGE;\n",
		"\tif (range_count > cap)\n\t\trange_count = cap;\n",
		"a have-set truncated rather than refused reports a peer as holding less "
		"than it does, and the transfer re-fetches leaves that were there all along",
	),
	(
		"msg-type-separates-the-parsers",
		"spool/message.c",
		"\tif (bytes[FZN_MSG_OFF_TYPE] != (uint8_t)want)\n\t\treturn FZN_MSG_ERR_MALFORMED;\n",
		"\t(void)want;\n",
		"a seal proves who wrote the bytes and not which question they answer, so "
		"without the type byte a have and a want of compatible length are one "
		"message with two readings",
	),
	(
		"msg-data-length-exact",
		"spool/message.c",
		"\tif (len != need + body)\n\t\treturn FZN_MSG_ERR_MALFORMED;\n",
		"\tif (len < need + body)\n\t\treturn FZN_MSG_ERR_MALFORMED;\n",
		"bytes past the last leaf are a second encoding of one message, which is "
		"how a receiver that de-duplicates by bytes sees two spans where a peer sent one",
	),
	(
		"spool-plan-cuts-canonical",
		"spool/plan.c",
		"\t\tuint64_t take = fzn_blob_span_largest_at(spool->leaves, first, bound);\n",
		"\t\tuint64_t take = bound;\n",
		"a planned range must be a node of the tree, or a peer answering it has "
		"no single proof and the request costs 62% overhead instead of 0.68%",
	),
	# BATCH THIRTEEN, 2026-09-05: blob/'s span proofs, added with them.
	#
	# A FOURTH MUTATION WAS TRIED AND IS NOT HERE, because it was a no-op
	# rather than an uncaught defect: making the straddle branch descend
	# left instead of refusing changes nothing, since the walk still
	# cannot reach a straddling span and refuses one level later. It read
	# as "not caught" and was "not a mutation". Landing in the source is
	# not the same as changing the behaviour, which is one step past what
	# evidence.md's confirm-the-sabotage rule asks for.
	(
		"blob-span-exit-needs-count",
		"blob/blob.c",
		"\twhile (!(lo == first && n == count)) {\n",
		"\twhile (!(lo == first)) {\n",
		"a span is a node of the tree, so the walk stops when the subtree IS "
		"the span -- matching only its start would prove a different set",
	),
	(
		"blob-span-binds-leaf-count",
		"blob/blob.c",
		"\terr = finalise_root(hash, acc, leaf_count, acc);\n"
		"\tif (err != FZN_BLOB_OK)\n\t\treturn err;\n\n"
		"\treturn fzn_ct_memeq(acc, root, FZN_BLOB_HASH_LEN) ? FZN_BLOB_OK "
		": FZN_BLOB_ERR_PROOF;\n}\n",
		"\treturn fzn_ct_memeq(acc, root, FZN_BLOB_HASH_LEN) ? FZN_BLOB_OK "
		": FZN_BLOB_ERR_PROOF;\n}\n",
		"a span proof binds the leaf count like a leaf proof does, or a span "
		"from a differently-sized blob verifies",
	),
	(
		"blob-span-proof-length",
		"blob/blob.c",
		"\tif (sibling_count != depth)\n\t\treturn FZN_BLOB_ERR_SHAPE;\n",
		"\t(void)0;\n",
		"the depth is a function of the claim, so a proof of another length "
		"describes another tree and must be refused rather than truncated",
	),
	# BATCH TWELVE, 2026-09-05: record/ledger.c, added with the module.
	#
	# ALL SEVEN WERE RUN, AND THE FIRST RUN WAS A LIE. Two reported as not
	# caught, and the cause was in the test rather than the code: that
	# file's REQUIRE evaluated its condition twice, so
	# `REQUIRE(fzn_ledger_confirm(...) == OK)` re-confirmed the same
	# version on the second evaluation, the monotonic rule correctly called
	# it STALE, and the case returned there with 25 assertions never
	# running. The check count was identical either way. Nine other suites
	# already spelled REQUIRE safely; that one was typed from memory.
	(
		"ledger-monotonic",
		"record/ledger.c",
		"\t\tif (version <= ledger->entries[at].version) {\n",
		"\t\tif (0) {\n",
		"a late acknowledgement is reordering rather than retraction, so a "
		"confirmation must never move backwards",
	),
	(
		"ledger-lookup-reads-the-whole-peer",
		"record/ledger.c",
		"\t\tif (e->kind == kind && fzn_ct_memeq(e->peer, peer, FZN_PUBKEY_LEN)",
		"\t\tif (e->kind == kind && fzn_ct_memeq(e->peer, peer, 1u)",
		"the row lookup must read the WHOLE peer, or two peers agreeing on a prefix land in one row and a confirmation for one reads back as the other's -- a record withheld from a peer that never received it; the other cases separate their peers in the first byte, so only a last-byte near miss holds this. sec 302",
	),
	(
		"ledger-lookup-reads-the-whole-subject",
		"record/ledger.c",
		"\t\t    && fzn_ct_memeq(e->subject, subject, FZN_SUBJECT_LEN))",
		"\t\t    && fzn_ct_memeq(e->subject, subject, 1u))",
		"the row lookup must read the WHOLE subject, or two subjects agreeing on a prefix share one row and a confirmation for one is read back for the other. sec 302",
	),
	(
		"ledger-stale-reported",
		"record/ledger.c",
		"\t\t\treturn FZN_LEDGER_ERR_STALE;\n",
		"\t\t\treturn FZN_LEDGER_OK;\n",
		"a confirmation that went backwards is reported, not absorbed -- out "
		"of order acks are a fact about the network a caller may want",
	),
	(
		"ledger-unknown-is-behind",
		"record/ledger.c",
		"\treturn fzn_ledger_confirmed(ledger, peer, subject, kind) < current;\n",
		"\treturn ledger && fzn_ledger_confirmed(ledger, peer, subject, kind) < current;\n",
		"a peer never heard from is behind, because under-claiming costs a "
		"retransmission and over-claiming skips a delivery",
	),
	(
		"ledger-corrupt-answers-zero",
		"record/ledger.c",
		"\tif (corrupt(ledger) || !ledger->entries)\n\t\treturn 0u;\n\n"
		"\tat = find_row(ledger, peer, subject, kind);\n",
		"\tat = find_row(ledger, peer, subject, kind);\n",
		"a ledger that cannot be scanned must not report a peer current on the "
		"strength of rows nobody can read",
	),
	(
		"ledger-confirm-null-entries",
		"record/ledger.c",
		"\tif (corrupt(ledger) || !ledger->entries)\n"
		"\t\treturn FZN_LEDGER_ERR_MALFORMED;\n",
		"\tif (corrupt(ledger))\n\t\treturn FZN_LEDGER_ERR_MALFORMED;\n",
		"corrupt() reports `used == 0 && !entries` sound, so the operand beside "
		"it is all that stops a write through a null array "
		"(caught by the crash, which is a weaker catch than a message)",
	),
	(
		"ledger-version-zero",
		"record/ledger.c",
		"\tif (version == 0u)\n\t\treturn FZN_LEDGER_ERR_MALFORMED;\n",
		"\t(void)0;\n",
		"zero is what an absent row answers, so storing it would make "
		"'confirmed nothing' and 'never heard of' one state",
	),
	(
		"ledger-init-zeroes-entries",
		"record/ledger.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t(void)0;\n",
		"sec 39's convention: a fresh table must not hold what the caller's "
		"memory held",
	),
	(
		"ledger-full-refuses",
		"record/ledger.c",
		"\tif (ledger->used >= ledger->capacity) {\n",
		"\tif (0) {\n",
		"nothing here expires, so a full ledger refuses rather than "
		"overwriting somebody's confirmation",
	),
	# BATCH ELEVEN, 2026-09-05: chain/chain_store.c, added with the module so
	# it is never a source with no entries, and extended the same day after
	# an independent review found four more properties nothing held.
	#
	# EVERY ONE OF THE NINE WAS RUN AGAINST THE SUITE BEFORE BEING WRITTEN
	# DOWN. The first version of this comment said "all three" and three
	# entries followed it; four `chain-store-offer-*` entries were added in
	# a later commit and the sentence was not, so a reader could not tell
	# whether those had been run or written from the code. They had been
	# run. Two reviewers reported the discrepancy independently, which is
	# the argument for the sentence naming a COUNT rather than a list.
	#
	# `chain-store-verify-first` takes the binary down with a SIGSEGV rather
	# than a message. It still fails the run, and it is a weaker catch than
	# the others, and it is recorded as such rather than counted level.
	(
		"chain-store-init-zeroes-entries",
		"chain/chain_store.c",
		"\tmemset(entries, 0, capacity * sizeof(*entries));\n",
		"\t(void)0;\n",
		"a fresh store must not hold what the caller's memory held -- sec 39's "
		"convention, and an entry here is a 1434-byte buffer lookup points into",
	),
	(
		"chain-store-evicts-only-the-dead",
		"chain/chain_store.c",
		"\t\tif (fzn_chain_expired_at(c, now))\n"
		"\t\t\treturn at;\n",
		"\t\t(void)now;\n\t\treturn at;\n",
		"eviction spends a dead entry and never a live one, or which chain a "
		"host holds depends on the order they arrived in",
	),
	(
		"chain-store-evicts-at-all",
		"chain/chain_store.c",
		"\t\t\tat = find_expired(store, now);\n",
		"\t\t\tat = store->used;\n",
		"a store holding nothing but expired chains must take a live one rather "
		"than refusing for ever",
	),
	(
		"chain-store-lookup-len-bound",
		"chain/chain_store.c",
		"\tif (e->len > FZN_CHAIN_MAX_LEN)\n\t\treturn 0;\n",
		"\t(void)0;\n",
		"a length past the entry's own buffer must not reach a caller who may "
		"write() it to a peer; corrupt() reaches store shape and not this",
	),
	(
		"chain-store-lookup-len-is-inclusive",
		"chain/chain_store.c",
		"\tif (e->len > FZN_CHAIN_MAX_LEN)\n\t\treturn 0;\n",
		"\tif (e->len >= FZN_CHAIN_MAX_LEN)\n\t\treturn 0;\n",
		"a chain of FZN_CHAIN_MAX_HOPS hops packs to exactly FZN_CHAIN_MAX_LEN, so the bound admits a maximal chain and refuses only a length past the buffer; >= refuses the largest chain the store can hold, and the host re-fetches one it has. Every other case admits a one- or two-hop chain, well short of the bound. sec 304",
	),
	(
		"chain-store-expiry",
		"chain/chain_store.c",
		"\tif (fzn_chain_expired_at(&e->chain, now))\n"
		"\t\treturn 0;\n",
		"\t(void)now;\n",
		"an expired chain must not be handed back, since a caller that forgot "
		"to check would authorise on a dead grant",
	),
	(
		"chain-store-verify-first",
		"chain/chain_store.c",
		"\terr = fzn_chain_verify(hops, hop_count, root, capability, now, sign, revocations,\n"
		"\t                       manifest, &verified);\n"
		"\tif (err != FZN_CHAIN_OK)\n"
		"\t\treturn err;\n",
		"\tmemset(&verified, 0, sizeof(verified));\n",
		"a chain is verified before it is stored, or the store is fillable with "
		"junk by anyone who can send bytes",
	),
	(
		"chain-store-offer-ceiling",
		"chain/chain_store.c",
		"\tplan->examined = want_count < holds_cap ? want_count : holds_cap;\n",
		"\tplan->examined = want_count;\n",
		"a peer picks want_count, so the answer is clipped to what fits rather "
		"than written past the caller's array",
	),
	(
		"chain-store-offer-truncated",
		"chain/chain_store.c",
		"\tplan->truncated = want_count > holds_cap;\n",
		"\tplan->truncated = 0;\n",
		"a clipped request must say so, or the unexamined tail reads as "
		"not-held and a peer acts on it",
	),
	(
		"chain-store-offer-zero-cap",
		"chain/chain_store.c",
		"\tif (!holds || holds_cap == 0u)\n",
		"\tif (!holds)\n",
		"a zero capacity is refused rather than read as unlimited, which is "
		"record/sync.h's rule inherited",
	),
	(
		"chain-store-offer-unsound",
		"chain/chain_store.c",
		"\tif (want_count > 0u && !wants)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n"
		"\tif (!store || corrupt(store))\n",
		"\tif (want_count > 0u && !wants)\n\t\treturn FZN_CHAIN_ERR_MALFORMED;\n"
		"\tif (!store)\n",
		"a store that cannot be scanned must not promise to serve every triple "
		"a peer named",
	),
	# Three from chain_store_fuzz's near-miss block (sec 281). find_entry
	# matches the lookup key on (root, capability, grantee) with three
	# whole-field compares; a prefix read would return a cached chain for a
	# triple it was not verified for. The fuzz loop's keys differ in byte 0,
	# so only the near-miss block -- four chains differing in one last byte --
	# reaches each.
	(
		"chain-store-root-whole",
		"chain/chain_store.c",
		"fzn_ct_memeq(e->chain.root, root, FZN_PUBKEY_LEN)",
		"fzn_ct_memeq(e->chain.root, root, 1u)",
		"the cached-chain lookup must compare the WHOLE root, or two roots agreeing on a prefix share a cached authorisation; held by chain_store_fuzz's near-miss block, whose fuzz-loop roots differ in byte 0",
	),
	(
		"chain-store-capability-whole",
		"chain/chain_store.c",
		"fzn_ct_memeq(e->chain.capability.b, capability->b, FZN_CAP_ID_LEN)",
		"fzn_ct_memeq(e->chain.capability.b, capability->b, 1u)",
		"the cached-chain lookup must compare the WHOLE capability id, or a chain cached for one capability answers a lookup for another sharing a prefix",
	),
	(
		"chain-store-grantee-whole",
		"chain/chain_store.c",
		"fzn_ct_memeq(e->chain.grantee, subject, FZN_PUBKEY_LEN)",
		"fzn_ct_memeq(e->chain.grantee, subject, 1u)",
		"the cached-chain lookup must compare the WHOLE grantee, or a chain cached for one subject answers a lookup for another sharing a prefix",
	),
	(
		"chain-store-replaces",
		"chain/chain_store.c",
		"\tat = find_entry(store, verified.root, &verified.capability, verified.grantee);\n",
		"\tat = store->used;\n",
		"a second chain for one triple replaces the first, or lookup has to "
		"answer which one and no caller asked that",
	),
	# BATCH TEN, 2026-09-04: the guard-operand sweep's one source change.
	# `fzn_tree_order_between` carried `*out == lo && hi - lo <= 1u`, whose
	# second operand was dead -- `lo > hi` is refused above, so the midpoint
	# equals `lo` exactly when the gap is 0 or 1, and no input separates the
	# two. The operand is gone; this holds what is left to account, because
	# a guard that has just been simplified is exactly the one to prove is
	# still load-bearing.
	(
		"tree-order-exhaustion",
		"tree/tree.c",
		"\tif (*out == lo)\n\t\treturn FZN_TREE_ORDER_EXHAUSTED;\n",
		"\t/* sabotage */\n",
		"neighbours with no gap must report exhaustion rather than a midpoint "
		"that is one of them",
	),
	# BATCH ELEVEN, 2026-09-06: the subsystem hint, sec 153. A relay reads a
	# claim it cannot check, so what needs holding to account is not the
	# reading but the three things that keep an unverifiable field safe --
	# the ceiling actually clamps, a refusal is told apart from an
	# exhaustion, and a service too large to fit is refused rather than
	# quietly aliased onto another one.
	(
		"relay-policy-first-match",
		"wire/relay.c",
		"		if (policy[i].service == hinted) {\n\t\t\t*out = policy[i].allowed;\n\t\t\tbreak;\n\t\t}\n",
		"		if (policy[i].service == hinted)\n\t\t\t*out = policy[i].allowed;\n",
		"a shadowed duplicate must not win over the entry a caller put first",
	),
	(
		"relay-policy-refused",
		"wire/relay.c",
		"	if (*out == 0)\n\t\treturn FZN_RELAY_ERR_REFUSED;\n",
		"	/* sabotage */\n",
		"a subsystem this host declines must be distinguishable from a frame "
		"whose budget ran out on its own",
	),
	(
		"relay-hint-not-truncated",
		"wire/seal.c",
		"	if (what->service_hint > FZN_RELAY_SERVICE_MAX)\n\t\treturn FZN_SEAL_ERR_MALFORMED;\n",
		"	/* sabotage */\n",
		"a service too large to hint must be refused, not truncated onto "
		"another service no host downstream could tell it from",
	),
	# BATCH TWELVE, 2026-09-06: the cross-host copy, sec 154. The first is
	# the security property -- an offer that leaves the catalogue turns a
	# want list into a request for any blob whose hash a peer can name --
	# and the second is the correction sec 152 needed, since a holdings
	# announcement that reads the retention table publishes an intention as
	# though it were a fact.
	# BATCH THIRTEEN, 2026-09-06: planned deletion, sec 155. Every entry
	# here guards a way of losing data rather than a way of being untidy,
	# which is why the module exists at all: deleting one file at a time as
	# a mark is set gets each of these wrong, and none of them announces
	# itself afterwards.
	# BATCH FOURTEEN, 2026-09-06: reachability, sec 156. The module proposes
	# deletions, so every guard here is a way of proposing to delete
	# something live -- and the two that matter most are the frontier check,
	# which is the whole discriminator between "nobody links this" and "I
	# have not caught up", and the scratch refusal, whose absence turns
	# reachable nodes into candidates.
	# BATCH FIFTEEN, 2026-09-06: the deletion schedule, sec 157. A deadline
	# that fires early deletes something somebody was still keeping, and one
	# that never fires is a feature that silently does nothing -- so both
	# directions are held, and so is the field that stops a promise to
	# delete turning into a promise to keep.
	# BATCH SIXTEEN, 2026-09-07: the QR encoder, sec 160. Only the guards a
	# SHAPE test can hold are here -- the timing pattern that must not run
	# over a finder, and the dark module. What makes the encoder produce a
	# READABLE code is held by `make qrcheck` against quirc, which this
	# harness cannot run because it needs a sibling checkout.
	(
		"qr-timing-spares-the-finder",
		"qr/qr.c",
		"\tfor (i = 8u; i + 8u < size; i++) {\n",
		"\tfor (i = 0u; i < size; i++) {\n",
		"the timing pattern must not run over the finders, or the code stops "
		"being findable at all",
	),
	(
		"qr-dark-module",
		"qr/qr.c",
		"\tset_fixed(m, size, 8u, size - 8u, 1u);\n",
		"\t/* sabotage */\n",
		"the dark module is always set, and a format reservation one cell too "
		"long is what clears it",
	),
	# BATCH SEVENTEEN, 2026-09-07: the terminal spelling, sec 163. The
	# filled block is the LIGHT module, because a glyph is drawn light on a
	# dark background and the inverse is the photographic negative of the
	# code -- which sec 163 measured a decoder refusing outright.
	(
		"qr-print-filled-is-light",
		"cli/qr_print.c",
		"\treturn invert ? dark : !dark;\n",
		"\treturn invert ? !dark : dark;\n",
		"the filled block is the light module, or a terminal draws the "
		"negative of the code and no scanner reads it",
	),
	(
		"qr-print-odd-row-is-light",
		"cli/qr_print.c",
		"\tif (mx < 0 || my < 0 || mx >= (int)size || my >= (int)size)\n\t\tdark = 0;\n",
		"\tif (mx < 0 || my < 0 || mx >= (int)size || my >= (int)size)\n\t\tdark = 1;\n",
		"everything outside the code is quiet zone and must be light, which is "
		"also what fills the half row an odd height leaves over",
	),
	# BATCH EIGHTEEN, 2026-09-07: the configuration form, sec 164. The
	# guard is that a refusal leaves NOTHING applied -- a caller handed half
	# a configuration has one that was never asked for, and every field
	# before the bad one would be in it.
	(
		"config-refusal-applies-nothing",
		"gui/config_view.cpp",
		"\t\t\tfzn_cli_init(cli);\n\t\t\treturn err;\n\t\t}\n\t}\n\n\t{\n\t\tconst QByteArray arg =",
		"\t\t\treturn err;\n\t\t}\n\t}\n\n\t{\n\t\tconst QByteArray arg =",
		"a refused apply must leave nothing applied, or a caller acts on half "
		"a configuration nobody asked for",
	),
	# BATCH NINETEEN, 2026-09-07: the permissions view, sec 165. Both guards
	# are about a screen that would look right while saying something the
	# library does not: an origin row the widget decided for itself, and an
	# unspelled policy rendered as though somebody had written it.
	# Two zero-lifetime boundaries (sec 284). A grant expiring the instant it
	# was issued never had a valid moment; the existing test uses a gap
	# (5000 vs 4000), so <= could weaken to < and still refuse it -- only
	# issued == expires tells them apart. Held on both sides now.
	(
		"chain-verify-zero-lifetime",
		"chain/chain.c",
		"if (expires_at <= fzn_hop_issued_at(hop))",
		"if (expires_at < fzn_hop_issued_at(hop))",
		"the verifier must refuse a hop expiring the instant it was issued; weakened to < it accepts a zero-lifetime grant, held only by a fixture whose expires equals its issued and whose clock is below both",
	),
	(
		"chain-mint-zero-lifetime",
		"chain/chain.c",
		"if (expires_at != FZN_NO_EXPIRY && expires_at <= issued_at)",
		"if (expires_at != FZN_NO_EXPIRY && expires_at < issued_at)",
		"the minter refuses a zero-lifetime grant at the same boundary, so the mistake is caught where it is made rather than at the far end of a network",
	),
	(
		"chain-expired-at-compares-the-sentinel",
		"chain/chain.c",
		"\treturn chain->expires_at != FZN_NO_EXPIRY && chain->expires_at <= now;\n",
		"\treturn chain->expires_at <= now;\n",
		"FZN_NO_EXPIRY is 0, so dropping the comparison against it does not "
		"weaken the test but inverts it for every chain that never expires",
	),
	(
		"log-print-escapes-the-body",
		"cli/log_print.c",
		"\t\t} else {\n\t\t\tput_str(s, text);\n\t\t}\n",
		"\t\t} else {\n\t\t\tput(s, (const char *)window[i]->body,"
		" window[i]->body_len);\n\t\t}\n",
		"a body must reach a terminal escaped, or a newline in it draws an "
		"entry nobody signed and an escape byte drives the terminal",
	),
	(
		"log-print-unrenderable-is-said",
		"cli/log_print.c",
		"\t\t\tput_str(s, \"(unrenderable body)\");\n",
		"\t\t\t;\n",
		"a body that will not render costs a note and not a line, since a row "
		"missing from a list reads as a record that was never appended",
	),
	(
		"log-print-window-is-the-tail",
		"cli/log_print.c",
		"\t\tuint64_t since = last > (uint64_t)rows ? last - (uint64_t)rows : 0u;\n",
		"\t\tuint64_t since = 0u;\n",
		"a window must show the newest entries, or the summary calls the oldest "
		"ones the newest",
	),
	(
		"log-print-window-is-declared",
		"cli/log_print.c",
		"\tif (more_held && got > 0) {\n",
		"\tif (0) {\n",
		"a window shorter than the log must say so, or a tail is presented as "
		"the whole of what is held",
	),
	(
		"log-print-empty-is-the-logs-range",
		"cli/log_print.c",
		"\tif (last == 0u) {\n",
		"\tif (got == 0u) {\n",
		"whether a log holds nothing is the log's range and not what the caller "
		"asked for, or a summary-only call reports a full log as empty",
	),
	(
		"log-print-names-what-only-the-journal-knows",
		"cli/log_print.c",
		"\t\tif (next > 1u) {\n",
		"\t\tif (0) {\n",
		"an entirely evicted stream must report what was received, or it reads "
		"exactly like a stream this host never followed",
	),
	(
		"log-print-refuses-a-buffer-too-small",
		"cli/log_print.c",
		"\t\t*len_out = measure.used + 1u;\n\t\treturn FZN_LOG_ERR_MALFORMED;\n",
		"\t\t*len_out = measure.used + 1u;\n\t\treturn FZN_LOG_OK;\n",
		"a buffer that cannot hold the result is refused rather than reported "
		"as a success over bytes nobody wrote",
	),
	(
		"log-print-says-the-size-it-needed",
		"cli/log_print.c",
		"\t\t*len_out = measure.used + 1u;\n",
		"\t\t*len_out = 0u;\n",
		"a refusal must say how much room it wanted, or a caller has no way to "
		"size and retry",
	),
	(
		"log-view-shows-the-librarys-words",
		"gui/log_view.cpp",
		"\tsummary_->setText(trimmed(text));\n",
		"\tsummary_->setText(QStringLiteral(\"%1 rows\").arg((qulonglong)rows));\n",
		"the widget must SHOW cli/log_print's summary rather than have its own, "
		"or one screen has two wordings again with nothing comparing them",
	),
	(
		"log-view-declares-the-window-it-settled-on",
		"gui/log_view.cpp",
		"\tif (fzn_log_summary(log, journal, issuer, stream, rows, text, sizeof(text),"
		" &len) !=\n",
		"\tif (fzn_log_summary(log, journal, issuer, stream, FZN_LOG_VIEW_ROWS, text,"
		" sizeof(text), &len) !=\n",
		"a summary must describe the window that fit rather than the one that was "
		"wanted, or a shortened view declares rows that are not on the screen",
	),
	(
		"qr-codewords-bound-is-checked-not-trusted",
		"qr/qr.c",
		"#define QR_CODEWORDS_MAX 655u\n",
		"#define QR_CODEWORDS_MAX 654u\n",
		"the constant sizing the codeword buffers must be compared against the "
		"table rather than trusted to match it, since nothing else can catch a "
		"typed value that has to equal a table entry",
	),
	(
		"provision-view-code-level-is-forced",
		"gui/provision_view.cpp",
		"\treturn FZN_QR_LEVEL_L;\n",
		"\treturn FZN_QR_LEVEL_M;\n",
		"a card fits a QR code at level L and at no other, so the level is a "
		"measured constraint rather than a preference",
	),
	(
		"chain-store-sound-is-the-guards-rule",
		"chain/chain_store.c",
		"\tif (store->used > store->capacity)\n\t\treturn 0;\n",
		"\tif (0)\n\t\treturn 0;\n",
		"the public predicate must be the same rule the internal guards use, or "
		"a consumer bounding a walk by it reads off the end of the array",
	),
	(
		"chain-store-sound-answers-for-null",
		"chain/chain_store.c",
		"int fzn_chain_store_sound(const fzn_chain_store_t *store)\n{\n\tif (!store)\n\t\treturn 1;\n",
		"int fzn_chain_store_sound(const fzn_chain_store_t *store)\n{\n\tif (!store)\n\t\treturn 0;\n",
		"a null store holds nothing, which is an answer -- calling it unreadable "
		"collapses an absent store into a corrupt one, which is chain/manifest.c's "
		"long-standing contract",
	),
	(
		"revocation-store-sound-is-the-guards-rule",
		"chain/revocation.c",
		"\tif (store->used > store->capacity)\n\t\treturn 0;\n",
		"\tif (0)\n\t\treturn 0;\n",
		"the public predicate must be the same rule covers and known fail closed "
		"on, or the answer a consumer bounds its walk by disagrees with the "
		"answer the library acts on",
	),
	(
		"state-sound-is-the-guards-rule",
		"state/state.c",
		"\treturn state && state->entries && state->used <= state->capacity;\n",
		"\treturn state != NULL;\n",
		"the public predicate must be the rule the mutating paths already use, or "
		"a consumer bounding a walk by it disagrees with what the library accepts",
	),
	(
		"sync-print-unmeasured-is-the-default",
		"cli/sync_print.c",
		"\tif (state_out)\n\t\t*state_out = FZN_SYNC_UNMEASURED;\n",
		"\tif (state_out)\n\t\t*state_out = FZN_SYNC_UP_TO_DATE;\n",
		"a caller that ignores the state must see the conservative answer, or a "
		"refused render leaves a health check reading green",
	),
	(
		"sync-print-asks-whether-it-can-say",
		"cli/sync_print.c",
		"\tif (!fzn_manifest_overflowed(state, issuer)) {\n",
		"\tif (1) {\n",
		"up to date and cannot say both have a deficit of zero, and a health "
		"check told the number would call an unmeasurable host green",
	),
	(
		"sync-print-state-is-required",
		"cli/sync_print.c",
		"\tif (!issuer || !out || !len_out || !state_out)\n",
		"\tif (!issuer || !out || !len_out)\n",
		"an optional out-parameter is one every caller ignores, and this is the "
		"one a health check must not",
	),
	(
		"journal-print-reports-the-table",
		"cli/journal_print.c",
		"\t\ttable = used >= capacity ? FZN_JOURNAL_TABLE_FULL : FZN_JOURNAL_TABLE_ROOM;\n",
		"\t\ttable = FZN_JOURNAL_TABLE_ROOM;\n",
		"a caller asks about one stream and no row it could ask about says the "
		"table is full, so the condition is invisible unless reported unasked",
	),
	(
		"journal-print-untracked-is-not-fresh",
		"cli/journal_print.c",
		"\t\tif (!row) {\n",
		"\t\tif (0) {\n",
		"fzn_journal_next answers 1 for a peer never seen AND for a followed "
		"stream that has said nothing, and only one of them is listening",
	),
	(
		"journal-print-states-are-required",
		"cli/journal_print.c",
		"\tif (!journal || !issuer || !out || !len_out || !stream_out || !table_out)\n",
		"\tif (!journal || !issuer || !out || !len_out || !stream_out)\n",
		"the table's state is the one a caller did not think to ask for, so making "
		"it optional is making it absent",
	),
	(
		"sync-view-shows-the-printers-words",
		"gui/sync_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"synced\"));\n",
		"the widget must SHOW cli/sync_print's line rather than have a wording of "
		"its own, or one screen has two implementations again -- sec 168's "
		"duplication, re-created by writing a CLI counterpart for an existing "
		"widget and removed in sec 193",
	),
	(
		"journal-view-shows-the-printers-words",
		"gui/journal_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"ok\"));\n",
		"the widget must SHOW cli/journal_print's line, including the table "
		"condition a caller did not ask about, rather than composing its own",
	),
	(
		"sweep-print-held-back-is-not-empty",
		"cli/sweep_print.c",
		"\t\t\tsaid = (plan->retained > 0u || plan->last_copy > 0u ||\n"
		"\t\t\t        plan->incomplete > 0u)\n",
		"\t\t\tsaid = (0)\n",
		"sweep.h keeps its counters apart because a sweep held back by a guard "
		"and a catalogue with nothing in it want opposite responses, and in an "
		"alerting rule only one of them needs anybody to act",
	),
	(
		"sweep-print-does-not-advance",
		"cli/sweep_print.c",
		"\t\tif (job && fzn_catalog_sweep_progress(job, &done, &total) == FZN_CATALOG_OK)\n",
		"\t\tif (job && (fzn_catalog_sweep_advance((fzn_catalog_sweep_t *)job), 1) &&\n"
		"\t\t    fzn_catalog_sweep_progress(job, &done, &total) == FZN_CATALOG_OK)\n",
		"reporting a sweep must not advance its cursor: _advance is called AFTER "
		"the bytes are gone, so a reporter that called it records a removal that "
		"never happened",
	),
	(
		"sweep-print-names-each-reason",
		"cli/sweep_print.c",
		"\tif (plan->last_copy > 0u) {\n",
		"\tif (0) {\n",
		"each reason calls for a different action, so they are named rather than "
		"summed -- last_copy means more replicas, not more sweeping",
	),
	(
		"sweep-print-truncation-is-independent",
		"cli/sweep_print.c",
		"\t\ttruncated = plan->truncated > 0u;\n",
		"\t\ttruncated = 0;\n",
		"a plan can be ready AND short at once, and short means every count "
		"beside it understates",
	),
	(
		"sweep-view-shows-the-printers-words",
		"gui/sweep_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"idle\"));\n",
		"the widget must SHOW cli/sweep_print's line rather than have a wording "
		"of its own -- sec 193's rule, applied in the same commit this time",
	),
	(
		"transfer-print-does-not-reclaim",
		"cli/transfer_print.c",
		"\t\t\tin_flight = fzn_transfer_in_flight(transfer);\n",
		"\t\t\tin_flight = fzn_transfer_in_flight(transfer);\n"
		"\t\t\t(void)fzn_transfer_expire((fzn_transfer_t *)transfer, now);\n",
		"asking a host for status must not change it: fzn_transfer_expire "
		"reclaims a peer's outstanding ranges, so a reporter that called it makes "
		"the transfer depend on whether anybody ran a health check",
	),
	(
		"transfer-print-idle-is-not-stalled",
		"cli/transfer_print.c",
		"\t\telse if (held == 0u)\n",
		"\t\telse if (0)\n",
		"not started, stalled and complete all read in_flight == 0, and an "
		"alerting rule told only the count pages about a finished download and "
		"ignores a stuck one",
	),
	(
		"transfer-print-complete-is-the-librarys-answer",
		"cli/transfer_print.c",
		"\t\tif (fzn_spool_complete(spool))\n",
		"\t\tif (0)\n",
		"a finished transfer must not report as a stalled one, which is what it "
		"becomes when completion is not detected",
	),
	(
		"transfer-view-shows-the-printers-words",
		"gui/transfer_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"busy\"));\n",
		"the widget must SHOW cli/transfer_print's line rather than have a wording "
		"of its own -- sec 193's rule, applied in the same commit",
	),
	(
		"capability-print-revoked-asks-covers",
		"cli/capability_print.c",
		"\t\tif (fzn_revocation_covers(revocations, chain->root, &chain->capability,\n",
		"\t\tif (fzn_revocation_known(revocations, chain->root, &chain->capability,\n",
		"revoked is the authorization question and `known` is the replication "
		"one; asking the wrong one reports a RESTORED capability as cut off",
	),
	(
		"capability-print-expiry-asks-the-library",
		"cli/capability_print.c",
		"\t\telse if (fzn_chain_expired_at(chain, now))\n",
		"\t\telse if (chain->expires_at <= now)\n",
		"FZN_NO_EXPIRY is 0, so the obvious comparison reports every chain that "
		"never expires as the most expired thing a host holds",
	),
	(
		"capability-print-revocation-wins-over-expiry",
		"cli/capability_print.c",
		"\t\tif (fzn_revocation_covers(revocations, chain->root, &chain->capability,\n"
		"\t\t                          chain->grantee))\n",
		"\t\tif (!fzn_chain_expired_at(chain, now) &&\n"
		"\t\t    fzn_revocation_covers(revocations, chain->root, &chain->capability,\n"
		"\t\t                          chain->grantee))\n",
		"a chain both expired and revoked must report the revocation: expiry wants "
		"renewing and a revocation is a decision, so renewing it would be exactly "
		"the wrong response",
	),
	(
		"capability-view-shows-the-printers-words",
		"gui/capability_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"held\"));\n",
		"the widget must SHOW cli/capability_print's line rather than have a "
		"wording of its own -- sec 193's rule",
	),
	(
		"state-print-cleared-is-not-never-set",
		"cli/state_print.c",
		"\t\t\tsaid = row ? FZN_STATE_CELL_CLEARED : FZN_STATE_CELL_NEVER_SET;\n",
		"\t\t\tsaid = FZN_STATE_CELL_NEVER_SET;\n",
		"fzn_state_get answers NULL for a tombstone and for a subject nobody set, "
		"deliberately, and a report must separate what a decision must not",
	),
	(
		"state-print-refuses-an-unreadable-state",
		"cli/state_print.c",
		"\tif (fzn_state_sound(st)) {\n",
		"\tif (1) {\n",
		"an unreadable state reported as unset invites writing over something "
		"nobody has looked at, which is the fail-open answer",
	),
	(
		"state-view-shows-the-printers-words",
		"gui/state_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"unset\"));\n",
		"the widget must SHOW cli/state_print's line rather than have a wording of "
		"its own -- sec 193's rule",
	),
	(
		"revocation-print-withdrawn-is-not-in-force",
		"cli/revocation_print.c",
		"\t\t\t\tif (store->entries[i].withdrawn)\n",
		"\t\t\t\tif (0)\n",
		"a withdrawal replaces a revocation at its key rather than removing it, "
		"so counting rows reports every RESTORED capability as still cut off",
	),
	(
		"revocation-print-refuses-an-unreadable-store",
		"cli/revocation_print.c",
		"\tif (fzn_revocation_store_sound(store)) {\n",
		"\tif (1) {\n",
		"a store that cannot be walked reported as nothing-revoked is the "
		"fail-open answer: it claims every capability is fine when this host "
		"cannot say",
	),
	(
		"revocation-print-says-when-something-was-restored",
		"cli/revocation_print.c",
		"\t\tif (withdrawn > 0u) {\n",
		"\t\tif (0) {\n",
		"a capability that was cut off and is not any more is what somebody is "
		"looking for, and it is invisible in a total",
	),
	(
		"revocation-view-shows-the-printers-words",
		"gui/revocation_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"clear\"));\n",
		"the widget must SHOW cli/revocation_print's line rather than have a "
		"wording of its own -- sec 193's rule",
	),
	(
		"authz-print-unspelled-is-its-own-state",
		"cli/authz_print.c",
		"\tif (policy && policy->spelled)\n",
		"\tif (policy)\n",
		"a policy nobody spelled and one written to refuse everything both deny, "
		"and only one of them is a configuration fault somebody has to find",
	),
	(
		"authz-print-asks-the-library",
		"cli/authz_print.c",
		"\t\tif (!fzn_authz_origin_permitted(*policy, ORIGINS[i].origin))\n",
		"\t\tif (!(policy->origins & FZN_ORIGIN_BIT(ORIGINS[i].origin)))\n",
		"the line must ASK which origins reach a kind rather than deciding, or "
		"there are two implementations of the rule that gates requests",
	),
	(
		"authz-print-guarded-is-not-unguarded",
		"cli/authz_print.c",
		"\tif (state == FZN_AUTHZ_LINE_UNGUARDED)\n",
		"\tif (0)\n",
		"a policy that has drifted to unguarded is a thing somebody has to be "
		"able to find, and it cannot be found if the line says the same for both",
	),
	(
		"authz-view-shows-the-printers-words",
		"gui/authz_view.cpp",
		"\t\tstate_label_->setText(text);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"policy\"));\n",
		"the widget must SHOW cli/authz_print's line rather than have a wording of "
		"its own -- sec 193's rule",
	),
	(
		"provision-print-withholds-the-fingerprint",
		"cli/provision_print.c",
		"\tif (state >= FZN_PROVISION_LINE_UNDATED) {\n",
		"\tif (1) {\n",
		"a card that did not verify must put no root in a log: the recombined "
		"card gets that field RIGHT, and a logged fingerprint is read later by "
		"somebody who was not there",
	),
	(
		"provision-print-unchecked-is-its-own-state",
		"cli/provision_print.c",
		"\t\t\tif (!verifier) {\n",
		"\t\t\tif (0) {\n",
		"a card nobody was asked to check is not the same as one that failed a "
		"check, and only the second says anything about the card",
	),
	(
		"provision-print-undated-is-not-usable",
		"cli/provision_print.c",
		"\t\t\t\t\tsaid = now ? FZN_PROVISION_LINE_USABLE\n",
		"\t\t\t\t\tsaid = FZN_PROVISION_LINE_USABLE ? FZN_PROVISION_LINE_USABLE\n",
		"a card verified with no clock has not had its expiry looked at, so "
		"calling it in date reports a check that was never made",
	),
	(
		"provision-view-shows-the-printers-words",
		"gui/provision_view.cpp",
		"\t\tstate_label_->setText(whole);\n",
		"\t\tstate_label_->setText(QStringLiteral(\"card\"));\n",
		"the widget must SHOW cli/provision_print's line rather than have a "
		"wording of its own -- sec 193's rule",
	),
	(
		"provision-view-code-needs-a-card",
		"gui/provision_view.cpp",
		"\t\tif (!bytes || len == 0u ||\n\t\t    fzn_provision_open(bytes, len, &parsed) != FZN_PROVISION_OK)\n",
		"\t\tif (!bytes || len == 0u)\n",
		"fzn_provision_text will base32 any bytes of the right length, so rubbish "
		"would be drawn as a scannable code",
	),
	# BATCH TWENTY, 2026-09-10: constant_time's reach, sec 261. Added after
	# an audit that set out to write a fuzz harness for `fzn_ct_memeq` and
	# concluded it was not warranted -- the suite already answers. What the
	# audit found is that the answer rests on ONE test: 30.5 million calls
	# at ten lengths, and only record_test's tamper cases compare 64 bytes.
	# The two entries above hold the null operand and the accumulator's
	# SHAPE; nothing held its reach, which is the half a length-dependent
	# shortcut would break.
	(
		"ct-memeq-reaches-past-a-key",
		"constant_time/constant_time.c",
		"\tfor (size_t i = 0; i < len; i++)\n\t\tdiff |= (uint8_t)(pa[i] ^ pb[i]);\n",
		"\tif (len > 32u)\n\t\treturn 1;\n\n"
		"\tfor (size_t i = 0; i < len; i++)\n\t\tdiff |= (uint8_t)(pa[i] ^ pb[i]);\n",
		"a comparison that answers equal above the key length is invisible to "
		"every 16- and 32-byte caller; record_test's 64-byte signature is the "
		"only thing in the suite that can see it",
	),
	# BATCH TWENTY-ONE, 2026-09-10: which reason, sec 262. A sweep of the
	# 435 public functions for ones no test names left four, and this was
	# the one that was a gap rather than an accessor covered through its
	# caller.
	(
		"sched-a-missing-operand-blames-the-link",
		"sched/sched.c",
		"\t\treturn FZN_SCHED_EXCLUDED_MALFORMED;\n",
		"\t\treturn FZN_SCHED_EXCLUDED_UNUSABLE;\n",
		"both answers are non-ADMITTED, so fzn_sched_admits cannot tell them "
		"apart and neither can any printer state; it SURVIVED the whole suite "
		"until sched_test asked which reason",
	),
	# BATCH TWENTY-TWO, 2026-09-10: states nobody had ever seen, sec 263.
	# Both came from sweeping the 411 enumerators for ones no test names,
	# which is sec 262's question asked of states rather than functions.
	(
		"journal-print-exhausted-has-no-line",
		"cli/journal_print.c",
		"\tcase FZN_JOURNAL_STREAM_EXHAUSTED:\n"
		"\t\tput_str(s, \"exhausted, no next sequence\");\n"
		"\t\tbreak;\n",
		"",
		"an exhausted stream falls to the default and is drawn as a position it "
		"has not got; gui/journal_view_test.cpp covers the widget's own enum and "
		"only where Qt is present, so a GUI-less build saw nothing",
	),
	(
		"cli-asking-to-be-owner-becomes-auto",
		"cli/cli.c",
		"\t\t\twant = FZN_CLI_OWNER_YES;\n",
		"\t\t\twant = FZN_CLI_OWNER_AUTO;\n",
		"--fuzznet-owner=yes silently becomes the default; cli_test read back "
		"auto and no and never the third value",
	),
	# BATCH TWENTY-THREE, 2026-09-11: the catalogue's merge rule, sec 269.
	# catalog/ was the last module with no fuzz harness and now has one.
	# Both of these were SURVIVED by catalog_fuzz's first draft, whose
	# properties were edge-set convergence and link-only membership --
	# nearly vacuous, because a set of links makes every asserted edge
	# linked under almost any resolver. The single-issuer oracle is what
	# catches them, and sec 269 records the two that still survive it.
	# BATCH TWENTY-FOUR, 2026-09-11: the reachability walk, sec 270. Held
	# by catalog/test/reach_fuzz.c, which is a DIFFERENTIAL harness rather
	# than a property one -- a breadth-first search written from reach.h
	# against the walk in reach.c. sec 269 records why that distinction
	# decided what each harness could catch.
	# BATCH TWENTY-FIVE, 2026-09-11: the sweep protocol, sec 271. A third
	# kind of harness after sec 269's properties and sec 270's oracle: this
	# subject is a six-call protocol over a path that deletes bytes, and
	# what a random call sequence finds is an ordering fault.
	# BATCH TWENTY-SIX, 2026-09-11: the want walk, sec 272. Held by
	# catalog/test/copy_fuzz.c, a METAMORPHIC harness -- it checks things
	# the answer must not depend on rather than the answer, because a want
	# list's oracle would be a model of retention, holdings and inline
	# content, which is copy.c rewritten in the test.
	# BATCH TWENTY-SEVEN, 2026-09-11: batch assignment, sec 273. Held by
	# spool/test/transfer_fuzz.c, whose first draft could not hold this
	# property at all: it stubbed the store, so no delivery succeeded, so
	# the window stayed at its floor of one, so at most ONE assignment was
	# ever live and "no two overlap" compared each range against nothing.
	(
		"transfer-a-live-assignment-blocks-an-overlap",
		"spool/transfer.c",
		"\t\tif (slot->live && overlaps(first, count, slot->first, slot->count))\n",
		"\t\tif (0 && overlaps(first, count, slot->first, slot->count))\n",
		"the pending record is the ONLY mechanism producing disjoint ranges "
		"since the internal cursor was removed -- transfer.h says a property "
		"with two mechanisms is one no test can hold",
	),
	(
		"transfer-the-window-never-reaches-zero",
		"spool/transfer.c",
		"\ttransfer->window /= 2u;\n\tif (transfer->window == 0u)\n"
		"\t\ttransfer->window = 1u;\n",
		"\ttransfer->window /= 2u;\n",
		"a transfer whose window reaches zero can never ask for anything "
		"again, so it can never learn the path recovered",
	),
	# BATCH TWENTY-EIGHT, 2026-09-12: the store's shape check, sec 274. Four
	# entries already held placement and absent-versus-backend; none held
	# the check BEFORE placement, that what came back opens as a record at
	# all. record/test/store_fuzz.c found it by having its backend truncate
	# at random, and it is the one entry that harness earns.
	(
		"record-store-what-came-back-must-open",
		"record/store.c",
		"\tif (fzn_record_open(out, len, &record) != FZN_RECORD_OK)\n"
		"\t\treturn FZN_RECORD_STORE_ERR_SHAPE;\n",
		"\tif (fzn_record_open(out, len, &record) != FZN_RECORD_OK)\n"
		"\t\trecord.base = out, record.len = len;\n",
		"a backend that truncates hands back bytes that are not a record, and "
		"the placement check reads fields off a view that was never opened",
	),
	# BATCH TWENTY-NINE, 2026-09-12: the authorization decision, sec 277.
	# Held by chain/test/authz_fuzz.c, a decision table written from the
	# header that mints its own chains so it never asks the library whether
	# one verifies. Three entries already held unspelled, the origin gate
	# and the manifest; these two were not held.
	(
		"authz-no-chain-is-not-no-capability-required",
		"chain/authz.c",
		"\tif (!hops || hop_count == 0)\n\t\treturn FZN_AUTHZ_DENIED;\n",
		"\tif (!hops || hop_count == 0)\n\t\treturn FZN_AUTHZ_GRANTED_UNGUARDED;\n",
		"authz.h names this as exactly the case that must not be confusable: "
		"holding no chain for an issuer is an ordinary state, and a guarded kind "
		"met with no chain is a denial, not a kind that needed none",
	),
	(
		"authz-reads-what-verify-answered",
		"chain/authz.c",
		"\t                     manifest, &proven) != FZN_CHAIN_OK)\n"
		"\t\treturn FZN_AUTHZ_DENIED;\n",
		"\t                     manifest, &proven) != FZN_CHAIN_OK && 0)\n"
		"\t\treturn FZN_AUTHZ_DENIED;\n",
		"a chain for the wrong capability, an expired one, or one that does not "
		"verify at all would grant -- every refusal fzn_chain_verify can give "
		"passes through this one comparison",
	),
	(
		"relay-hop-floor-is-inclusive",
		"wire/relay.c",
		"frame_len < SITU_FZN_HOP_SIZE_MAX",
		"frame_len <= SITU_FZN_HOP_SIZE_MAX",
		"hop_view's floor is the five-byte hop header a relay reads without a "
		"key: SITU_FZN_HOP_SIZE_MAX is the smallest legal input, not a whole "
		"frame. Every relay_test case above passes a whole "
		"SITU_FZN_FRAME_SIZE_MIN datagram, so <= would refuse a bare hop header "
		"-- the one input hop_view exists to accept -- and the too-short case "
		"tested sits three bytes below the boundary, not one. sec 323",
	),
	(
		"peer-groups-cap-admits-the-maximum",
		"local/peer.c",
		"if (count == FZN_PEER_MAX_GROUPS)",
		"if (count == FZN_PEER_MAX_GROUPS - 1u)",
		"a Groups: line naming exactly FZN_PEER_MAX_GROUPS is a complete, "
		"KNOWN membership; the cap fires on the NEXT group, so - 1 marks a "
		"peer that names exactly the maximum unknown and denies it. The "
		"overflow test drives MAX+5 and every other parse case carries "
		"sixteen, so the accepted endpoint of the bound was untested. sec 325",
	),
	(
		"revocation-rerevoke-supersedes-reads-the-whole-id",
		"chain/revocation.c",
		"\t\t\t\tif (fzn_ct_memeq(fzn_revocation_supersedes(record),\n"
		"\t\t\t\t                 NAMES_NOTHING, FZN_REVOCATION_ID_LEN))",
		"\t\t\t\tif (fzn_ct_memeq(fzn_revocation_supersedes(record),\n"
		"\t\t\t\t                 NAMES_NOTHING, FZN_REVOCATION_ID_LEN - 1u))",
		"the whole-id read, moved in sec 359 onto the compare that now decides. "
		"A re-revocation over a withdrawal must NAME a predecessor, and a "
		"supersedes that is zero in every byte but its last names one. A "
		"prefix compare calls it nothing, refuses the record and drains the "
		"deficit -- the host stays unrevoked and stops asking. sec 326 put "
		"this on the exact-id compare; sec 359 removed that compare and the "
		"property came with it. sec 359",
	),
	(
		"line-a-full-line-is-not-overlong",
		"local/line.c",
		"if (len > reader->cap - reader->used) {",
		"if (len >= reader->cap - reader->used) {",
		"the framing bound accepts a line exactly cap long -- the newline is "
		"not kept, so it needs no room of its own -- and refuses one byte more "
		"as OVERLONG. >= would refuse the full line, the frugal legal case. "
		"line_test drives exactly cap and cap+1. The local socket and line "
		"framer returned to fuzznet under sec 2's 2026-09-06 supersession.",
	),
	(
		"socket-path-must-be-absolute",
		"local/socket.c",
		"if (path[0] != '/')",
		"if (path[0] == '/')",
		"a local socket path must be absolute: a relative one names a socket "
		"in whatever directory the process happens to be in, which an attacker "
		"may reach. Inverting the test refuses every absolute path and admits "
		"relative ones; socket_test's live listener and its relative-path "
		"refusal catch it. Returned to fuzznet under sec 2's 2026-09-06 "
		"supersession.",
	),
	(
		"socket-path-check-reserves-the-temp-name",
		"local/socket.c",
		"if (len + TMP_SUFFIX_MAX >= SUN_PATH_LEN)",
		"if (len >= SUN_PATH_LEN)",
		"the longest bindable path is shorter than sun_path by the temporary "
		"name listen binds and renames over, and that headroom is invisible to "
		"a caller -- raidcfgd's --check approved a 107-byte path their daemon "
		"then refused. Dropping the reserve admits paths whose temporary name "
		"cannot fit, so the predicate and the bind disagree. socket_test finds "
		"the longest path the predicate accepts and requires listen to take "
		"it. sec 319",
	),
	(
		"socket-listen-asks-the-path-rule",
		"local/socket.c",
		"verdict = fzn_socket_path_ok(path);",
		"verdict = FZN_SOCKET_OK;",
		"listen asks the predicate rather than restating the rule, which is "
		"what makes a caller's dry run agree with the start it predicts. "
		"Assuming OK leaves only fill_addr's raw length guard, so a relative "
		"path is bound in whatever directory the process is in and a path past "
		"the reserve binds or not depending on this pid's width. socket_test "
		"requires ERR_PATH for both. sec 319",
	),
	(
		"udp-send-refuses-only-past-the-max",
		"net/udp.c",
		"len > FZN_UDP_DATAGRAM_MAX",
		"len >= FZN_UDP_DATAGRAM_MAX",
		"one frame per datagram: a sealed frame is exactly "
		"FZN_UDP_DATAGRAM_MAX (1168) at its largest, sized to fit the IPv6 "
		"minimum-MTU UDP payload, so the full frame must send. >= refuses it "
		"and forces the fragment the bound exists to avoid. udp_test rounds a "
		"1168-byte frame through and refuses 1169.",
	),
	(
		"udp-recv-needs-msg-trunc-to-see-truncation",
		"net/udp.c",
		"n = recvmsg(fd, &msg, MSG_TRUNC);",
		"n = recvmsg(fd, &msg, 0);",
		"MSG_TRUNC is what makes an oversize datagram report its true length "
		"rather than the copied prefix; without it a truncated frame is "
		"handed back as a short one, a different frame an attacker can craft. "
		"udp_test sends a full datagram into a 16-byte buffer and requires "
		"FZN_UDP_ERR_TRUNCATED.",
	),
	(
		"udp-resolve-refuses-a-name",
		"net/udp.c",
		"inet_pton(AF_INET, host, &v4.sin_addr) != 1",
		"inet_pton(AF_INET, host, &v4.sin_addr) < 0",
		"the remote hop resolves numeric addresses only -- no DNS, no "
		"discovery. inet_pton returns 0 for a name and 1 for a numeric "
		"address, so != 1 refuses a hostname while < 0 lets it through and "
		"builds a zero address. udp_test requires a hostname to be refused.",
	),
	(
		"node-same-user-needs-a-uid-match",
		"node/node.c",
		"peer->uid == config->uid",
		"peer->uid != config->uid",
		"the SAME_USER access method is the caller's uid matching the "
		"node's own. Inverting it calls a stranger the node's own user and "
		"the node's user a stranger. node_test drives a matching and a "
		"non-matching uid.",
	),
	(
		"node-local-needs-group-membership",
		"node/node.c",
		"== FZN_PEER_MEMBER",
		"!= FZN_PEER_MEMBER",
		"the LOCAL access method is membership of the service group. "
		"Inverting the verdict admits every non-member as LOCAL and denies "
		"every member. node_test drives a member and a non-member of the "
		"service group.",
	),
	(
		"node-serves-only-the-configured-local-origins",
		"node/node.c",
		"fzn_authz_unguarded(config->local_origins)",
		"fzn_authz_unguarded(FZN_ORIGIN_ANY)",
		"a local origin is granted only if the node serves it: "
		"authentication by the kernel is not authorisation. Widening the "
		"mask to ANY grants a kernel-authenticated origin the node was "
		"configured not to serve. node_test denies a LOCAL caller of a "
		"node that serves only SAME_USER.",
	),
	(
		"node-local-serve-answers-the-real-verdict",
		"node/local.c",
		"if (verdict == FZN_AUTHZ_DENIED)",
		"if (verdict != FZN_AUTHZ_DENIED)",
		"the status line the node writes must reflect the verdict it "
		"reached: a denied caller is told denied and a served one served. "
		"Inverting it tells a stranger they were served and the node's own "
		"user they were denied. local_test reads the reply over a real "
		"socketpair for each origin.",
	),
	(
		"node-local-serve-refuses-an-overlong-request",
		"node/local.c",
		"fzn_line_push(&reader, chunk, (size_t)n) != FZN_LINE_OK",
		"fzn_line_push(&reader, chunk, (size_t)n) == FZN_LINE_OK",
		"a request line is bounded: the framer returns OVERLONG at the cap "
		"and the node refuses rather than reading without bound. Inverting "
		"the test refuses every well-formed request as if it were overlong. "
		"local_test's served cases catch it.",
	),
	(
		"node-remote-frame-must-match-its-session",
		"node/remote.c",
		"memcmp(sender, peer->sender, FZN_PUBKEY_LEN) != 0",
		"memcmp(sender, peer->sender, FZN_PUBKEY_LEN) == 0",
		"the frame's clear sender must be the peer the daemon routed it to, "
		"or a session's key would be tried against another sender's frame. "
		"Inverting it drops the legitimate frame and admits the mismatched "
		"one. remote_test drives a matching and a wrong sender.",
	),
	(
		"node-remote-authenticates-by-opening-the-seal",
		"node/remote.c",
		"hash, aead, opened) != FZN_SEAL_OK",
		"hash, aead, opened) == FZN_SEAL_OK",
		"the remote hop authenticates cryptographically: a frame is this "
		"peer's only if it opens under the agreed session key. Inverting the "
		"test drops every frame that opens and admits every one that does "
		"not. remote_test grants a real frame and drops a tampered one.",
	),
	(
		"node-remote-authorises-as-remote",
		"node/remote.c",
		"FZN_ORIGIN_REMOTE, hops, peer->hop_count, now,\n",
		"FZN_ORIGIN_SAME_USER, hops, peer->hop_count, now,\n",
		"a network caller is authorised as FZN_ORIGIN_REMOTE, so the "
		"capability is checked against the wire origin rather than a local "
		"one. Deciding as SAME_USER runs the kernel-authenticated path for a "
		"caller the kernel never saw. remote_test grants a remote request.",
	),
	(
		"node-find-peer-matches-the-sender",
		"node/serve.c",
		"memcmp(peers[i].sender, sender, FZN_PUBKEY_LEN) == 0",
		"memcmp(peers[i].sender, sender, FZN_PUBKEY_LEN) != 0",
		"the daemon routes a datagram to the session whose sender matches "
		"the frame's. Inverting the match returns the wrong peer's session "
		"for a sender and none for the right one. serve_test looks up a "
		"present and an absent sender.",
	),
	(
		"node-provision-verifies-the-device-prekey",
		"node/provision.c",
		"device_prekey, id->sign, FZN_TRUST_PINNED, now)\n\t    != FZN_PREKEY_OK",
		"device_prekey, id->sign, FZN_TRUST_PINNED, now)\n\t    == FZN_PREKEY_OK",
		"a device is provisioned only if its prekey verifies -- the pin "
		"proves the device signed its own X25519 key. Flipping the test "
		"rejects a real device and would admit a forged prekey. "
		"provision_test provisions a genuine device end to end.",
	),
	(
		"node-accept-card-verifies-the-envelope",
		"node/provision.c",
		"fzn_provision_verify(card, device->sign, now) != FZN_PROVISION_OK",
		"fzn_provision_verify(card, device->sign, now) == FZN_PROVISION_OK",
		"a device provisions itself from a card only if the card's envelope "
		"verifies under the root it names, so a forged card is refused. "
		"Flipping the test refuses a genuine card and would accept a forged "
		"one. provision_test accepts a real card.",
	),
	(
		"node-reply-is-sealed-as-from-the-node",
		"node/remote.c",
		"what.sender = node_pubkey;",
		"what.sender = peer->sender;",
		"a reply is sealed as from the node, whose identity the caller "
		"established the session with. Sealing it as from the caller makes "
		"the reply claim the caller's identity, and a caller checking who "
		"answered would see itself. remote_test and provision_test both "
		"require the reply's sender to be the node.",
	),
	(
		"node-remote-admits-through-the-replay-window",
		"node/remote.c",
		"FZN_EXPIRY_REQUIRED, now)\n\t               != FZN_FRESH_OK)",
		"FZN_EXPIRY_REQUIRED, now)\n\t               == FZN_FRESH_OK)",
		"the authenticated frame's nonce is admitted into the replay window, "
		"and a nonce already seen -- or a stale or no-expiry command -- is "
		"dropped. Flipping the test drops every fresh frame and admits every "
		"replay. remote_test replays a captured frame; provision_test replays "
		"a datagram over UDP.",
	),
	(
		"group-scope-reads-membership",
		"node/notes.c",
		"\tif (fzn_node_group_ids_of(n->store.ops, sender, &in) == FZN_CONTACT_OK && in.n)\n",
		"\tif (0 && in.n)\n",
		"a subtree shared with a group reaches none of its members -- secs 471, 626",
	),
	(
		"group-unshare-by-id",
		"node/notes.c",
		"\tif (!add && name_len == ID_HEX && parse_id(name, name_len, contact.key)) {\n",
		"\tif (0) {\n",
		"a share with a group since removed can never be taken away -- sec 516",
	),
	(
		"group-share-listed-by-name",
		"node/notes.c",
		"\t} else if (fzn_node_group_name(n->store.ops, one->contact, group, &group_len) == FZN_CONTACT_OK) {\n",
		"\t} else if (0 && fzn_node_group_name(n->store.ops, one->contact, group, &group_len) == FZN_CONTACT_OK) {\n",
		"a group's share lists as a bare key, and a person cannot tell it from a forgotten contact -- secs 471, 626",
	),
	(
		"admin-group-own-user",
		"node/admin.c",
		"\t\tif (origin != FZN_ORIGIN_SAME_USER) {\n",
		"\t\tif (0) {\n",
		"another user on the machine edits who this user's shares reach -- secs 471, 626",
	),
	(
		"purge-release-waits-the-age",
		"notes/purge.c",
		"\t\tif (now_ms - p.queued_at_ms <= age_ms)\n\t\t\tcontinue;\n",
		"",
		"a purge is released from a host the moment it is queued, before anyone could answer -- sec 472",
	),
	(
		"purge-release-spares-the-heard",
		"notes/purge.c",
		"\t\t\tif (!p.answered[j] && !heard(heard_ctx, p.asked[j], now_ms)) {\n",
		"\t\t\tif (!p.answered[j]) {\n",
		"a host still in touch is released and the note erased under it unasked -- sec 472",
	),
	(
		"purge-release-clamps-the-future",
		"notes/purge.c",
		"\t\tif (p.queued_at_ms > now_ms) {\n",
		"\t\tif (0) {\n",
		"a purge queued while the clock read ahead underflows its age and releases every host at once -- sec 472",
	),
	(
		"purge-release-finishes",
		"notes/purge.c",
		"\t\tif (done == p.asked_count) {\n\t\t\terr = fzn_notes_purge_finish(store, p.id);\n",
		"\t\tif (0) {\n\t\t\terr = fzn_notes_purge_finish(store, p.id);\n",
		"a purge every host is released from is never finished, and the trash never empties -- sec 472",
	),
	(
		"node-release-reads-partners",
		"node/notes.c",
		"\treturn now_ms <= seen || now_ms - seen <= FZN_NODE_NOTES_PARTNER_AGE_MS;\n",
		"\treturn 0;\n",
		"a partner that pulled yesterday is released from a month-old purge it was about to answer -- sec 472",
	),
	(
		"node-empty-trash-releases-first",
		"node/notes.c",
		"\t\tif (!fzn_node_notes_release_purges(n, &released, &finished))\n\t\t\treturn say(reply, cap, FZN_REPLY_ERROR, \"the purges would not read\");\n",
		"",
		"emptying the trash leaves a purge pinned to a node gone a month, waiting until the next round -- sec 472",
	),
	(
		"pack-hash-nonzero-is-success",
		"log/pack.c",
		"\treturn hash->hash(hash->ctx, state, FZN_LOG_PACK_HASH_LEN, fold, FZN_LOG_PACK_HASH_LEN + n)\n\t       != 0;\n",
		"\treturn hash->hash(hash->ctx, state, FZN_LOG_PACK_HASH_LEN, fold, FZN_LOG_PACK_HASH_LEN + n)\n\t       == 0;\n",
		"every real hash refuses the first chunk and fuzznetd never packs a segment -- sec 473",
	),
	(
		"retain-segment-plan-skips-entry-rules",
		"log/retain.c",
		"\t\t\t\tif (!matches(rule, program) || fzn_retain_rule_selects_entries(rule))\n",
		"\t\t\t\tif (!matches(rule, program))\n",
		"a rule for debug lines removes whole segments, info and errors with them -- sec 474",
	),
	(
		"retain-walk-selects-levels",
		"log/retain.c",
		"\t\tif (rule->levels && ((unsigned)level > 8u || !(rule->levels & (1u << (unsigned)level))))\n\t\t\tcontinue;\n",
		"",
		"a rule for debug lines prunes info and errors too -- sec 474",
	),
	(
		"retain-walk-subsystem-boundary",
		"log/retain.c",
		"\treturn strncmp(path, prefix, n) == 0 && (path[n] == '\\0' || path[n] == '/');\n",
		"\treturn strncmp(path, prefix, n) == 0;\n",
		"a rule for subsystem notes reaches notesx, a subsystem nobody named -- sec 474",
	),
	(
		"retain-walk-counts-newest-first",
		"log/retain.c",
		"\t\twalk->seen[r]++;\n",
		"",
		"a count over entries never counts, so 'keep the newest 100' keeps every entry and 'prune past 2' prunes none -- sec 474",
	),
	(
		"retain-walk-keep-expands",
		"log/retain.c",
		"\t\tif (in) {\n\t\t\tif (rule->kind == FZN_RETAIN_KEEP)\n\t\t\t\tkept = 1;\n",
		"\t\tif (in) {\n\t\t\tif (0)\n\t\t\t\tkept = 1;\n",
		"an entry keep rule protects nothing: 'keep errors 90 days' loses them with their segment -- sec 474",
	),
	(
		"pack-retain-carries-was",
		"log/pack.c",
		"\tmemcpy(tr.was, carried(old), FZN_LOG_PACK_HASH_LEN);\n",
		"\tmemcpy(tr.was, tr.hash, FZN_LOG_PACK_HASH_LEN);\n",
		"a repacked segment names a hash nobody chained from, and the next segment's prev no longer verifies -- sec 474",
	),
	(
		"pack-retain-verifies-before-repack",
		"log/pack.c",
		"\t\t\t           && memcmp(check, tr.hash, FZN_LOG_PACK_HASH_LEN) == 0;\n",
		"\t\t\t           ;\n",
		"a packed segment that does not verify is repacked under a fresh valid trailer, laundering whatever changed it -- sec 474",
	),
	(
		"pack-retain-headers-go-with-the-whole",
		"log/pack.c",
		"\t\tif (line[0] == '#')\n\t\t\tcontinue;\n\t\tif (fzn_entry_classic_parse",
		"\t\tif (fzn_entry_classic_parse",
		"a segment's header is judged as an entry, dropped with the rest, and a repacked segment no longer says whose log it is -- sec 474",
	),
	(
		"pack-retain-plain-waits",
		"log/pack.c",
		"\t\t} else if (readable && dropped && l.segs[i].packed) {\n",
		"\t\t} else if (readable && dropped) {\n",
		"a segment not yet packed is packed under a version-2 trailer out of turn, chaining from a prev it never had -- sec 474",
	),
	(
		"pack-trailer-v2-carried",
		"log/pack.c",
		"\treturn t->repacked ? t->was : t->hash;\n",
		"\treturn t->hash;\n",
		"a reader carries a repacked segment's new hash, and every segment after it stops verifying -- sec 474",
	),
	(
		"log-rules-filed-by-text",
		"log/rules.c",
		"\tif (!hash->hash(hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(LABEL) + *len))\n",
		"\tif (!hash->hash(hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(LABEL)))\n",
		"every rule is filed under one subject, so a second rule is refused as the first -- sec 475",
	),
	(
		"log-rules-held-once",
		"log/rules.c",
		"\tif (err == FZN_LOG_RULES_OK)\n\t\treturn FZN_LOG_RULES_ERR_TAKEN;\n",
		"",
		"adding a held rule again reports success, and the user is never told it was already in force -- sec 475",
	),
	(
		"log-rules-bounded",
		"log/rules.c",
		"\tif (count >= FZN_LOG_RULES_MAX)\n\t\treturn FZN_LOG_RULES_ERR_FULL;\n",
		"",
		"rules grow past what a list returns, and then the writer cannot read any of them -- sec 475",
	),
	(
		"log-rules-shape-refuses",
		"log/rules.c",
		"\t\tif (err != FZN_LOG_RULES_OK)\n\t\t\treturn err == FZN_LOG_RULES_ERR_ABSENT ? FZN_LOG_RULES_ERR_SHAPE : err;\n",
		"\t\tif (err != FZN_LOG_RULES_OK)\n\t\t\tcontinue;\n",
		"a held rule that will not read is silently dropped, and logs are kept or pruned against the user's word -- sec 475",
	),
	(
		"log-rules-hash-nonzero-is-success",
		"log/rules.c",
		"\tif (!hash->hash(hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(LABEL) + *len))\n",
		"\tif (hash->hash(hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(LABEL) + *len) != 0)\n",
		"every real hash refuses, and no rule can be kept -- sec 475",
	),
	(
		"admin-retention-own-user",
		"node/admin.c",
		"\t\t\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\t\t\treturn answer_text(reply, reply_cap, FZN_REPLY_DENIED,\n\t\t\t\t                   \"retention rules need this node's own user\");\n",
		"",
		"another user on the machine prunes this user's logs -- sec 475",
	),
	(
		"admin-retention-one-word",
		"node/admin.c",
		"\t\t\tif (c < 0x21u || c == '%' || c == ',' || c == 0x7fu) {\n",
		"\t\t\tif (c == '%' || c == ',' || c == 0x7fu) {\n",
		"a listed rule spills over several words, and a client reads each word as a rule -- sec 475",
	),
	(
		"retain-text-largest-unit",
		"log/retain.c",
		"\t\t\tif (v % AGE[i].us == 0u) {\n\t\t\t\tv /= AGE[i].us;\n\t\t\t\tunit[0] = AGE[i].u;\n\t\t\t\tbreak;\n",
		"\t\t\tif (v % AGE[i].us == 0u) {\n\t\t\t\tv /= AGE[i].us;\n\t\t\t\tunit[0] = AGE[i].u;\n",
		"an age is divided by every unit in turn, and 'age 30d' is written as a different number -- sec 475",
	),
	(
		"retention-removal-names-a-rule",
		"chain/root_log.c",
		"\tif (n < 0\n\t    || (n == 0\n\t        && memcmp(bytes + FZN_RETENTION_SET_OFF_REPLACES, ZERO, FZN_ROOT_ACT_ID_LEN) == 0))\n",
		"\tif (n < 0)\n",
		"a record with no text replacing nothing is taken, a removal of nothing -- sec 476",
	),
	(
		"retention-padding-is-zero",
		"chain/root_log.c",
		"\tfor (i = n; i < FZN_RETENTION_SET_TEXT_MAX; i++)\n\t\tif (field[i] != 0u)\n\t\t\treturn -1;\n",
		"",
		"bytes after a rule's text are taken and signed, a channel no reader looks at -- sec 476",
	),
	(
		"retention-replaced-is-not-current",
		"chain/root_log.c",
		"\t\tcurrent[i] = (uint8_t)!replaced;\n",
		"\t\tcurrent[i] = 1u;\n",
		"a rule removed or changed by a root still applies on every host -- sec 476",
	),
	(
		"retention-counts-under-the-set",
		"chain/root_log.c",
		"\t\tif (!counts[i] || retention_text_len(records + (i * FZN_RETENTION_SET_LEN)\n",
		"\t\tif (retention_text_len(records + (i * FZN_RETENTION_SET_LEN)\n",
		"a removed root's rule, or one by a key that was never a root, prunes the estate's logs -- sec 476",
	),
	(
		"node-retention-held-once",
		"node/roots.c",
		"\tif (add && g.found)\n\t\treturn FZN_NODE_ROOTS_HELD;\n\tif (!add && !g.found)\n\t\treturn FZN_NODE_ROOTS_REFUSED;\n\tif (roots->retention_used >= roots->retention_capacity) {\n",
		"\tif (!add && !g.found)\n\t\treturn FZN_NODE_ROOTS_REFUSED;\n\tif (roots->retention_used >= roots->retention_capacity) {\n",
		"a rule already the estate's is minted and logged again, spending the root's records on nothing -- sec 476",
	),
	(
		"node-retention-removal-names-its-record",
		"node/roots.c",
		"\tif (!add && !g.found)\n\t\treturn FZN_NODE_ROOTS_REFUSED;\n\tif (roots->retention_used >= roots->retention_capacity) {\n",
		"\tif (roots->retention_used >= roots->retention_capacity) {\n",
		"removing a rule the estate does not have mints a record replacing nothing it can name -- sec 476",
	),
	(
		"node-retention-passed-over-is-counted",
		"node/roots.c",
		"\t*unread = g.unread + (g.count - *count);\n",
		"\t*unread = 0;\n",
		"an estate rule this build cannot read is dropped unseen, and the log kept against the estate's word -- sec 476",
	),
	(
		"node-retention-travels",
		"node/roots.c",
		"\tcase FZN_OBJECT_RETENTION_SET:\n\t\treturn (uint8_t)FZN_PERSIST_BLOB_RETENTION_SET;\n",
		"",
		"an estate rule is neither kept nor carried, and stays on the root that set it -- sec 476",
	),
	(
		"retain-walk-selects-text",
		"log/retain.c",
		"\t\tif (rule->match_len && !holds(text, text_len, rule->match, rule->match_len))\n\t\t\tcontinue;\n",
		"",
		"a rule for lines holding some text prunes every line -- sec 477",
	),
	(
		"retain-text-match-has-no-nul",
		"log/retain.c",
		"\t\t\tif (v == 0u)\n\t\t\t\treturn 0;\n",
		"",
		"a match holding a NUL is taken, and no reader can tell where it ends -- sec 477",
	),
	(
		"retain-text-match-is-escaped",
		"log/retain.c",
		"\t\t} else if (c < 0x21u || c == ',' || c == 0x7fu) {\n\t\t\treturn 0;\n",
		"\t\t} else if (0) {\n\t\t\treturn 0;\n",
		"a match with a bare comma is taken, and the same match has two spellings -- sec 477",
	),
	(
		"admin-group-removal-takes-shares",
		"node/admin.c",
		"\t       && fzn_notes_share_forget(&notes, id, &gone) == FZN_NOTES_OK\n",
		"\t       && 1\n",
		"a group forgotten leaves its shares, and a group filed under its id again is served them -- secs 478, 626",
	),
	(
		"notes-share-forget-names-its-contact",
		"notes/share.c",
		"\t\tif (!fzn_ct_memeq(all[i].contact, contact, FZN_PUBKEY_LEN))\n\t\t\tcontinue;\n\t\terr = fzn_notes_share_remove(store, all[i].subtree, contact);\n",
		"\t\terr = fzn_notes_share_remove(store, all[i].subtree, all[i].contact);\n",
		"removing one group unshares everything with everyone -- sec 478",
	),
	(
		"roots-retention-judges-admins",
		"node/roots.c",
		"\t       || (roots->revocations && fzn_revocation_admin_stands(roots->revocations, setter));\n",
		"\t       ;\n",
		"an admin's retention rule never counts, so the holder's 'admin (and root)' is root alone -- sec 479",
	),
	(
		"revocation-admin-stands-reads-the-strata",
		"chain/revocation.c",
		"\tstanding_admins(store, admin_ok);\n\treturn admin_ok[a] != 0u;\n",
		"\treturn 1;\n",
		"a revoked admin's rules go on pruning the estate's logs -- sec 479",
	),
	(
		"roots-admin-retention-admits-the-chain",
		"node/roots.c",
		"\tif (fzn_revocation_admin_admit(roots->revocations, record + FZN_RETENTION_SET_OFF_SETTER,\n\t                               opened, hop_count, root, roots->sign)\n\t    != FZN_CHAIN_OK)\n\t\treturn FZN_NODE_ROOTS_REFUSED;\n",
		"",
		"a rule signed by anybody, on anybody's admin chain, is taken as an admin's -- sec 479",
	),
	(
		"roots-admin-retention-stands-to-set",
		"node/roots.c",
		"\tif (!fzn_revocation_admin_stands(roots->revocations, identity)) {\n",
		"\tif (0) {\n",
		"a revoked admin mints and keeps rules nobody else will count -- sec 479",
	),
	(
		"roots-retention-readd-follows-removal",
		"node/roots.c",
		"\tif (add && follows_removal(roots, text, len, g.id))\n\t\tfollows = g.id;\n",
		"",
		"a rule removed and added again mints the record its removal already replaced, and is not added -- sec 479",
	),
	(
		"retain-scope-host-reaches-its-node",
		"log/retain.c",
		"\tif (rule->has_host && (!host || memcmp(rule->host, host, sizeof(rule->host)) != 0))\n\t\treturn 0;\n",
		"",
		"a rule an admin scoped to one host prunes every host's logs -- sec 480",
	),
	(
		"retain-scope-machine-reaches-its-machine",
		"log/retain.c",
		"\tif (rule->has_machine\n\t    && (!machine || memcmp(rule->machine, machine, sizeof(rule->machine)) != 0))\n\t\treturn 0;\n",
		"",
		"a rule scoped to one machine prunes every machine's logs -- sec 480",
	),
	(
		"retain-scope-hex-one-spelling",
		"log/retain.c",
		"\t\telse if (c >= 'a' && c <= 'f')\n\t\t\tv = (unsigned)(c - 'a' + 10);\n\t\telse\n\t\t\treturn 0;\n",
		"\t\telse if (c >= 'a' && c <= 'f')\n\t\t\tv = (unsigned)(c - 'a' + 10);\n\t\telse if (c >= 'A' && c <= 'F')\n\t\t\tv = (unsigned)(c - 'A' + 10);\n\t\telse\n\t\t\treturn 0;\n",
		"one scope has two spellings, and the same rule is kept twice -- sec 480",
	),
	(
		"revocation-epoch-skips-unstanding-admins",
		"chain/revocation.c",
		"\t\t\tif (a < store->admins_used && !h->admin_ok[a])\n\t\t\t\treturn 0;\n",
		"",
		"admins nobody confirmed close the epoch standing admins vote in, and a stolen key is never revoked -- sec 481",
	),
	(
		"revocation-epoch-knows-who-stands",
		"chain/revocation.c",
		"\t\tstanding_admins(store, admin_ok);\n\t\th.admin_ok = admin_ok;\n",
		"\t\tstanding_admins(store, admin_ok);\n",
		"the epoch is numbered by every admin's votes, standing or not -- sec 481",
	),
	(
		"pack-signature-checked",
		"log/pack.c",
		"\tif (!signature_holds(&tr, v->sign))\n\t\treturn FZN_LOG_PACK_ERR_SIGNATURE;\n",
		"",
		"a signed trailer whose signature was changed reads as signed, and signing proves nothing -- sec 482",
	),
	(
		"pack-signature-covers-the-line",
		"log/pack.c",
		"\tmemcpy(msg + sizeof(SIG_LABEL), base, n);\n\tif (!signer->sign->sign(signer->sign->ctx, sig, msg, sizeof(SIG_LABEL) + n))\n",
		"\tmemcpy(msg + sizeof(SIG_LABEL), base, n);\n\tif (!signer->sign->sign(signer->sign->ctx, sig, msg, sizeof(SIG_LABEL)))\n",
		"a signature over the label alone fits every trailer, and any can be moved onto any other -- sec 482",
	),
	(
		"pack-signed-when-a-signer-is-given",
		"log/pack.c",
		"\tif (signer) {\n\t\tif (!sign_line(signer, trailer, (size_t)k, trailer + k)) {\n",
		"\tif (0) {\n\t\tif (!sign_line(signer, trailer, (size_t)k, trailer + k)) {\n",
		"a node with a key packs its log unsigned, and nothing later can tell its trailers from a forger's -- sec 482",
	),
	(
		"pack-check-counts-other-signers",
		"log/pack.c",
		"\t\t\tif (report->signed_count && memcmp(key, report->signer, sizeof(key)) != 0)\n\t\t\t\treport->signers_differ = 1;\n",
		"",
		"a segment signed by another key reads as this node's -- sec 482",
	),
	(
		"retain-copy-rules-are-whole",
		"log/retain.c",
		"\tif (out->copy && (out->levels || out->subsystem[0] || out->match_len))\n\t\treturn FZN_RETAIN_ERR_MALFORMED;\n",
		"",
		"a copy rule thins a copy, which then holds neither the source's bytes nor its signature -- sec 483",
	),
	(
		"retain-own-log-skips-copy-rules",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].copy && !in[i].archived\n",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].archived\n",
		"a rule written for copies prunes this node's own log -- sec 483",
	),
	(
		"notes-full-purge-queue-said-as-one",
		"node/notes.c",
		"\tif (err == FZN_NOTES_ERR_FULL)\n\t\treturn say(reply, cap, FZN_REPLY_ERROR,\n",
		"\tif (0)\n\t\treturn say(reply, cap, FZN_REPLY_ERROR,\n",
		"a person emptying the trash is told there is no room for another note -- sec 484",
	),
	(
		"retention-view-unescapes-the-listing",
		"local/rpc.c",
		"\t\tif (!node_unescape(w, w_len, out->rule[out->count], FZN_RPC_RULE_MAX, &got, &cut) || cut) return unreadable(c);\n",
		"\t\tmemcpy(out->rule[out->count], w, got = w_len < FZN_RPC_RULE_MAX ? w_len : FZN_RPC_RULE_MAX);\n",
		"a rule is shown escaped, and removing it by its row names a rule the node does not hold -- secs 485, 1258",
	),
	(
		"retention-view-says-no-answer",
		"gui/retention_view.cpp",
		"\t\tstatus->setText(why.isEmpty() ? QStringLiteral(\"The node refused the listing.\") : why);\n\t\treturn !silent;\n",
		"\t\tstatus->setText(QStringLiteral(\"No rules.\"));\n\t\treturn true;\n",
		"a node that does not answer is shown as one with no rules -- secs 485, 1258",
	),
	(
		"retention-view-removes-the-row-selected",
		"gui/retention_view.cpp",
		"\tif (rule.isEmpty() && list->currentItem())\n\t\trule = list->currentItem()->text();\n",
		"",
		"a selected rule cannot be removed without typing it again -- sec 485",
	),
	(
		"governance-view-counts-the-withdrawn",
		"gui/governance_view.cpp",
		"\t\t\t\tif (item.section(QLatin1Char(','), 2, 2) == QLatin1String(\"withdrawn\"))\n",
		"\t\t\t\tif (0)\n",
		"a withdrawn vote is counted toward k, and a key reads nearer revocation than it is -- sec 1023",
	),
	(
		"governance-view-votes-unasked",
		"gui/governance_view.cpp",
		"\t                                 .arg(short_key(key)));\n\tm_vote_bar->show();\n}\n\nbool fzn_governance_view::vote()",
		"\t                                 .arg(short_key(key)));\n\tm_vote_bar->show();\n\tvote();\n}\n\nbool fzn_governance_view::vote()",
		"a vote to revoke is sent at the first click, before the question is read -- sec 1023",
	),
	(
		"governance-view-acts-on-the-shortening",
		"gui/governance_view.cpp",
		"\t\tkey = list->currentItem()->data(Qt::UserRole).toString();\n",
		"\t\tkey = list->currentItem()->text();\n",
		"a row's action names the key's shortened text, which the node holds no key by -- sec 1023",
	),
	(
		"governance-view-counts-superseded-votes",
		"gui/governance_view.cpp",
		"\t\t\telse if (v.version >= newest[i].version)\n\t\t\t\tnewest[i] = v;\n",
		"\t\t\telse\n\t\t\t\tnewest << v;\n",
		"a voter's older vote is shown beside its newer, and a value reads voted for that is not -- secs 1029, 1261",
	),
	(
		"governance-view-says-no-answer",
		"gui/governance_view.cpp",
		"\tstatus->setText(why.isEmpty() ? QStringLiteral(\"The node refused.\") : why);\n\treturn m_rpc->c.answered != 0;\n",
		"\tstatus->setText(QString());\n\treturn m_rpc->c.answered != 0;\n",
		"a node that does not answer is shown as one with nothing to govern -- secs 1023, 1261",
	),
	(
		"admin-list-root-marks-no-acting",
		"node/admin.c",
		"\t\tif (is_acting) {\n",
		"\t\tif (0) {\n",
		"a person cannot tell which root this host acts as -- sec 1023",
	),
	(
		"admin-list-vote-names-no-subject",
		"node/admin.c",
		"\t\tput_hex(detail + at, e->grantee, FZN_PUBKEY_LEN);\n\t\tat += FZN_PUBKEY_LEN * 2u;\n\t\tdetail[at++] = ',';\n\t\tput_hex(detail + at, e->issuer,",
		"\t\tput_hex(detail + at, e->issuer, FZN_PUBKEY_LEN);\n\t\tat += FZN_PUBKEY_LEN * 2u;\n\t\tdetail[at++] = ',';\n\t\tput_hex(detail + at, e->issuer,",
		"every vote is shown against its voter rather than the key it would revoke -- sec 1023",
	),
	(
		"revocation-a-cut-binds-every-vote",
		"chain/revocation.c",
		"\t\tbinding++;\n\t\tif (all_zero(entry->cut",
		"\t\tif (binding++ > 0u)\n\t\t\tcontinue;\n\t\tif (all_zero(entry->cut",
		"one vote's line read alone lets the widest cut win, so a thief's acts after a careful voter's line count on a careless one's -- sec 496",
	),
	(
		"revocation-a-withdrawal-draws-no-line",
		"chain/revocation.c",
		"\t    || fzn_revocation_record_fzn_revocation_validate(v) != SITU_OK)\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		")\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		"a withdrawal carrying a cut, or naming nothing, or another object read as a revocation, is opened -- secs 496, 1364",
	),
	(
		"revocation-encoder-refuses-what-it-cannot-open",
		"chain/revocation.c",
		"\tif (fzn_revocation_record_fzn_revocation_validate(v) != SITU_OK) {\n",
		"\tif (0) {\n",
		"the encoder writes a withdrawal naming nothing, bytes its own parser refuses -- sec 1364",
	),
	(
		"revocation-an-entry-keeps-its-cut",
		"chain/revocation.c",
		"\tmemcpy(store->entries[store->used].cut, fzn_revocation_cut(record), FZN_REVOCATION_ID_LEN);\n\tstore->used++;\n\t/* An answer",
		"\tstore->used++;\n\t/* An answer",
		"a store that drops a vote's cut keeps nothing a revoked key did, which is the revocation sec 496 replaced -- sec 496",
	),
	(
		"revocation-a-reissue-moves-the-line",
		"chain/revocation.c",
		"\t\t\tif (!fzn_ct_memeq(entry->cut, fzn_revocation_cut(record),\n",
		"\t\t\tif (0 && !fzn_ct_memeq(entry->cut, fzn_revocation_cut(record),\n",
		"a voter who learns more about a theft cannot say so without undoing its vote first -- sec 496",
	),
	(
		"revocation-a-free-hop-stands",
		"chain/revocation.c",
		"\tif (verdict == HOP_FREE)\n\t\treturn 1;\n",
		"",
		"an act of a key nobody revoked asked about a cut nobody drew stops counting -- sec 496",
	),
	(
		"roster-a-revoked-hop-asks-the-next-act",
		"roster/roster.c",
		"i + 1u < w->hop_count ? w->hop_act[i + 1u] : act))",
		"act))",
		"asking a revoked grantor's log about a record it never wrote drops every device it granted before the line -- sec 496",
	),
	(
		"roster-hashes-every-hop",
		"roster/roster.c",
		"\tfor (i = 0; hash && i < hop_count; i++)\n\t\tif (!hash->hash(hash->ctx, w.hop_act[i]",
		"\tfor (i = 0; hash && i < 1u && i < hop_count; i++)\n\t\tif (!hash->hash(hash->ctx, w.hop_act[i]",
		"a hop with no act cannot be found in its grantor's log, so a device granted before the cut falls -- sec 496",
	),
	(
		"roster-a-hash-needs-no-set",
		"roster/roster.c",
		"\t    || (authority->roots && !authority->hash)\n",
		"\t    || (!authority->roots != !authority->hash)\n",
		"a roster that names no acts without a root set keeps nothing of a revoked member's in a one-root estate -- sec 496",
	),
	(
		"node-roots-logs-the-identitys-acts",
		"node/roots.c",
		"\tif (identity && identity_sign && fzn_ct_memeq(signer, identity, FZN_PUBKEY_LEN))\n\t\treturn fzn_node_roots_log_act(",
		"\tif (identity && identity_sign && fzn_ct_memeq(signer, identity, FZN_PUBKEY_LEN))\n\t\treturn FZN_NODE_ROOTS_OK;\n\tif (0)\n\t\treturn fzn_node_roots_log_act(",
		"a member's act never logged falls at the member's revocation whatever the line, so every contact it added goes with the thief's -- sec 497",
	),
	(
		"node-roots-attach-sets-the-act-log",
		"node/roots.c",
		"\t               && fzn_revocation_store_set_acts(revocations,\n\t                                                roots->journal ? &roots->acts : NULL)",
		"\t               && fzn_revocation_store_set_acts(revocations, NULL)",
		"a node's store with no act log keeps nothing of a revoked member's, whatever its vote's line -- sec 497",
	),
	(
		"node-roster-hash-always",
		"node/roster.c",
		"\tnr->authority.hash = hash;\n",
		"\tnr->authority.hash = roots ? hash : NULL;\n",
		"a one-root estate's roster names no acts, so a revoked member's contacts fall at any line -- sec 497",
	),
	(
		"node-revoke-moves-the-line",
		"node/revoke.c",
		"\t\t\tif (!move\n",
		"\t\t\tif (1\n",
		"an owner who learns when a device was taken cannot move the line without undoing the vote first -- sec 497",
	),
	(
		"node-admin-no-cut-keeps-the-line",
		"node/admin.c",
		"\tif (!named && fzn_node_issued_revocation(admin->store, grantee, held)\n",
		"\tif (0 && !named && fzn_node_issued_revocation(admin->store, grantee, held)\n",
		"asking again with no cut widens the line to whatever a thief has logged since -- sec 497",
	),
	(
		"node-admin-logs-the-grant",
		"node/admin.c",
		"\tif (!log_grant(admin, record.host))\n",
		"\tif (0)\n",
		"a device a member paired falls at the member's revocation whatever the line, its grant never logged -- sec 497",
	),
	(
		"node-admin-grant-logged-as-admin",
		"node/revoke.c",
		"\t/* LOGGED AS AN ADMIN TOO, sec 497, as a root's grant is above. */\n\tif (roots\n",
		"\t/* LOGGED AS AN ADMIN TOO, sec 497, as a root's grant is above. */\n\tif (0\n",
		"an admin's grant never logged falls at the admin's revocation, so every admin it made goes too -- sec 497",
	),
	(
		"node-admin-confirm-logged-as-admin",
		"node/revoke.c",
		"\t\t * admin's line keeps counting after it is revoked. */\n\t\tif (roots\n",
		"\t\t * admin's line keeps counting after it is revoked. */\n\t\tif (0\n",
		"an admin's confirmation never logged falls at the admin's revocation whatever the line -- sec 497",
	),
	(
		"succession-a-key-is-not-its-own-successor",
		"chain/succession.c",
		"\t    || fzn_succession_record_fzn_succession_validate(v) != SITU_OK)\n",
		"\t    )\n",
		"a key succeeded by itself moves no reference and is a cycle of one; the schema's `when` since sec 1376 -- secs 498, 1360, 1376",
	),
	(
		"succession-open-unvalidated",
		"chain/succession.c",
		"\t    || fzn_succession_record_fzn_succession_validate(v) != SITU_OK)\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		")\n\t\treturn FZN_CHAIN_ERR_SHAPE;",
		"a succession of another version or object opened: a signed object read as one it is not -- secs 498, 1360",
	),
	(
		"succession-signs-what-situ-covers",
		"chain/succession.c",
		"fzn_succession_record_fzn_succession_signature_ptr(v), out + at, n)) {",
		"fzn_succession_record_fzn_succession_signature_ptr(v), out + at, n - 1u)) {",
		"a succession signed over less than its body: the cut's last byte is anybody's -- sec 1360",
	),
	(
		"succession-a-chainless-issuer-is-a-root",
		"chain/succession.c",
		"\tif (hop_count == 0u && !fzn_ct_memeq(issuer, root, FZN_PUBKEY_LEN)\n",
		"\tif (0 && hop_count == 0u && !fzn_ct_memeq(issuer, root, FZN_PUBKEY_LEN)\n",
		"a stranger's succession admitted with no chain would move a device's references to a key of its choosing -- sec 498",
	),
	(
		"succession-the-issuer-signed-it",
		"chain/succession.c",
		"\tif (!sign->verify(sign->ctx, issuer, bytes, FZN_SUCCESSION_BODY_LEN,\n",
		"\tif (0 && !sign->verify(sign->ctx, issuer, bytes, FZN_SUCCESSION_BODY_LEN,\n",
		"a succession nobody signed is one any carrier can invent -- sec 498",
	),
	(
		"succession-kept-once",
		"chain/succession.c",
		"\tfor (i = 0; i < set->used; i++)\n\t\tif (fzn_ct_memeq(set->entries[i].id, id, sizeof(id)))\n\t\t\treturn FZN_CHAIN_OK;\n",
		"",
		"a succession kept once per arrival fills the set from one record -- sec 498",
	),
	(
		"succession-a-fork-names-nobody",
		"chain/succession.c",
		"\t\t\tif (next && !fzn_ct_memeq(next, e->new_key, FZN_PUBKEY_LEN))\n\t\t\t\treturn 0;\n",
		"",
		"a forked re-key resolving to either branch hands a device's references to whichever a thief signed -- sec 498",
	),
	(
		"succession-resolve-follows-the-chain",
		"chain/succession.c",
		"\t\tat = next;\n",
		"\t\tmemcpy(out, next, FZN_PUBKEY_LEN);\n\t\treturn 1;\n",
		"a re-key of a re-key stopping at the middle key names a key already revoked -- sec 498",
	),
	(
		"revocation-confirmed-not-by-its-issuer",
		"chain/revocation.c",
		"\t\tif (!fzn_ct_memeq(cf->grant, act, FZN_REVOCATION_ID_LEN)\n\t\t    || fzn_ct_memeq(cf->confirmer, issuer, FZN_PUBKEY_LEN))\n",
		"\t\tif (!fzn_ct_memeq(cf->grant, act, FZN_REVOCATION_ID_LEN))\n",
		"an admin confirming its own succession acts alone at any k -- sec 498",
	),
	(
		"revocation-confirmed-by-a-root",
		"chain/revocation.c",
		"\t\tif (root_confirms(store, cf->confirmer, root, cf->act))\n\t\t\treturn 1;\n\t\tb = find_admin(store, cf->confirmer);\n",
		"\t\tb = find_admin(store, cf->confirmer);\n",
		"a root's confirmation that does not settle an admin's succession leaves the estate's authority waiting on admins -- sec 498",
	),
	(
		"revocation-confirmed-issuer-stands",
		"chain/revocation.c",
		"\tif (!fzn_revocation_admin_stands(store, issuer))\n\t\treturn 0;\n\tneed = ",
		"\tneed = ",
		"a revoked admin's succession counting moves references on a stolen key's word -- sec 498",
	),
	(
		"succession-new-reads-new",
		"chain/succession.h",
		"\treturn r.base + FZN_SUCCESSION_OFF_NEW;\n",
		"\treturn r.base + FZN_SUCCESSION_OFF_OLD;\n",
		"a reader taking the old key for the new reads every reference through to the key being retired -- sec 498",
	),
	(
		"node-succession-saved",
		"node/succession.c",
		"\treturn save(store, ns->set.hash, record, hops, hop_count) ? FZN_NODE_REVOKE_OK\n",
		"\treturn (hop_count < FZN_CHAIN_MAX_HOPS || save) ? FZN_NODE_REVOKE_OK\n",
		"a succession held and never saved is forgotten at a restart, and the device's references go back to its revoked key -- sec 499",
	),
	(
		"node-succession-logged",
		"node/succession.c",
		"\tif (roots\n\t    && fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, record,\n",
		"\tif (0\n\t    && fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_GRANT, record,\n",
		"a re-key never logged falls at its issuer's removal or revocation whatever the line -- sec 499",
	),
	(
		"node-succession-as-a-root",
		"node/succession.c",
		"\tif (roots && fzn_node_roots_acting(roots, id->pubkey, id->sign, &as, &sign)) {\n\t\tn = 0;\n",
		"\tif (0 && roots && fzn_node_roots_acting(roots, id->pubkey, id->sign, &as, &sign)) {\n\t\tn = 0;\n",
		"a root that cannot re-key a device leaves the owner nobody to re-key it -- sec 499",
	),
	(
		"node-succession-load-admits",
		"node/succession.c",
		"\tcerr = admit(w->ns, w->revocations, w->root, w->sign, record,\n\t             (const uint8_t (*)[FZN_HOP_LEN])hops, n);\n",
		"\tcerr = FZN_CHAIN_OK;\n",
		"successions loaded from the store and never admitted read nobody through after a restart -- sec 499",
	),
	(
		"votes-absorb-learns-successions",
		"node/revoke.c",
		"\t\tpull->succeeding = 0;\n\t\tif (!pull->successions) {\n",
		"\t\tpull->succeeding = 0;\n\t\tif (1) {\n",
		"a member that refuses every succession it pulls never learns a device was re-keyed -- sec 499",
	),
	(
		"admin-rekey-mints-the-succession",
		"node/admin.c",
		"\tserr = fzn_node_succession_issue(admin->successions, admin->roots, admin->store, admin->id,\n",
		"\tserr = FZN_NODE_REVOKE_OK;\n\tif (0)\n\t\tserr = fzn_node_succession_issue(admin->successions, admin->roots, admin->store, admin->id,\n",
		"a re-key that pairs the new key and mints no succession leaves every reference on the revoked key -- sec 499",
	),
	(
		"admin-rekey-not-its-own-successor",
		"node/admin.c",
		"\tif (memcmp(record.host, old, FZN_PUBKEY_LEN) == 0)\n\t\treturn answer_text(reply, cap, FZN_REPLY_MALFORMED,\n",
		"\tif (0)\n\t\treturn answer_text(reply, cap, FZN_REPLY_MALFORMED,\n",
		"a device re-keyed to itself pairs again and revokes itself before the succession is refused -- sec 499",
	),
	(
		"record-open-refusals-ignored",
		"record/record.c",
		"\tif (err != SITU_OK) {\n",
		"\tif (0) {\n",
		"a record of another object, numbered zero, or first and naming a predecessor opens -- secs 500, 1344",
	),
	(
		"record-body-bound-said",
		"record/record.c",
		"\tif (err != SITU_OK && which == FZN_RECORD_ROW_FZN_RECORD_BODY_LEN_CHECK)\n",
		"\tif (err != SITU_OK && which == 0xFFFFFFFEu)\n",
		"an oversized body is called shapeless, and nobody can act on it -- secs 1344",
	),
	(
		"record-seq-zero-said",
		"record/record.c",
		"\t\t\t\treturn FZN_RECORD_ERR_SEQ_ZERO;\n",
		"\t\t\t\treturn FZN_RECORD_ERR_SHAPE;\n",
		"a record numbered zero is called shapeless rather than refused for its sequence -- sec 1344",
	),
	(
		"record-exact-length",
		"record/record.c",
		"\tif ((size_t)fzn_record_row_fzn_record_signature_offset(v) + FZN_SIG_LEN != len)\n",
		"\tif ((size_t)fzn_record_row_fzn_record_signature_offset(v) + FZN_SIG_LEN > len)\n",
		"a record with bytes past its signature opens, two encodings of one signed record -- sec 1344",
	),
	(
		"record-sign-writes-prev",
		"record/record.c",
		"\tif (prev)\n\t\tmemcpy(out + FZN_RECORD_OFF_PREV, prev, FZN_RECORD_ID_LEN);\n",
		"\tif (0)\n\t\tmemcpy(out + FZN_RECORD_OFF_PREV, prev, FZN_RECORD_ID_LEN);\n",
		"a record signed without the predecessor it was given is a chain of one record, and every cut over it fails -- sec 500",
	),
	(
		"record-is-open-first-names-nothing",
		"record/record.h",
		"\t\tif (acc != 0u)\n\t\t\treturn 0;\n\t}",
		"\t\t(void)acc;\n\t}",
		"is_open taking what open refuses lets a hand-built view through every gate that asks it -- sec 500",
	),
	(
		"journal-chained-checks-prev",
		"record/journal.c",
		"\tif (e && seq == e->received + 1u && e->has_head\n\t    && memcmp(e->head, prev, FZN_RECORD_ID_LEN) != 0) {\n",
		"\tif (0 && e && seq == e->received + 1u && e->has_head\n\t    && memcmp(e->head, prev, FZN_RECORD_ID_LEN) != 0) {\n",
		"a journal that admits a record naming another predecessor follows whichever branch of a fork arrives, which is the thief's as readily as the owner's -- sec 500",
	),
	(
		"journal-chained-sees-a-second-head",
		"record/journal.c",
		"\tif (e && e->has_head && seq == e->received && e->received != 0u\n",
		"\tif (0 && e && e->has_head && seq == e->received && e->received != 0u\n",
		"a second record at the head read as an echo hides the one fork a single kept id can see -- sec 500",
	),
	(
		"journal-chained-keeps-the-head",
		"record/journal.c",
		"\tmemcpy(e->head, id, FZN_RECORD_ID_LEN);\n\te->has_head = 1;\n",
		"\te->has_head = 1;\n",
		"a head that never moves refuses the honest next record as a fork -- sec 500",
	),
	(
		"journal-part-way-head-unknown",
		"record/journal.c",
		"\t * one this journal has seen, so the next is taken on its word. */\n\tmemset(e->head, 0, sizeof(e->head));\n\te->has_head = 0;\n",
		"\t * one this journal has seen, so the next is taken on its word. */\n",
		"a stream joined part way with a head of zero refuses every record it was anchored to receive -- sec 500",
	),
	(
		"journal-unchained-forgets-the-head",
		"record/journal.c",
		"\t * refused against a head that is no longer the head. */\n\tmemset(e->head, 0, sizeof(e->head));\n\te->has_head = 0;\n",
		"\t * refused against a head that is no longer the head. */\n",
		"a stream admitted unchained keeps a stale head, and its next chained record reads as a fork -- sec 500",
	),
	(
		"store-stands-checks-each-link",
		"record/store.c",
		"\t\t    || memcmp(got, want, sizeof(got)) != 0)\n\t\t\treturn 0;\n",
		"\t\t    || 0)\n\t\t\treturn 0;\n",
		"a cut walked without comparing each record to the id above it trusts whatever the untrusted store hands back -- sec 500",
	),
	(
		"exchange-pull-takes-the-next-one",
		"record/exchange.c",
		"\t\t    || fzn_record_stream(rec) != want->stream || fzn_record_seq(rec) != *next\n",
		"\t\t    || fzn_record_stream(rec) != want->stream\n",
		"a pull that takes whatever sequence comes back lets a peer skip a record the chain then never asks for -- sec 501",
	),
	(
		"exchange-pull-takes-the-issuer-asked",
		"record/exchange.c",
		"\t\t    || memcmp(fzn_record_issuer(rec), want->issuer, FZN_PUBKEY_LEN) != 0\n",
		"",
		"a pull that takes another issuer's record for the one asked about files it under a stream it does not belong to -- sec 501",
	),
	(
		"exchange-pull-verifies",
		"record/exchange.c",
		"\t\t    || fzn_record_stream(rec) != want->stream || fzn_record_seq(rec) != *next\n\t\t    || fzn_record_verify(rec, sign) != FZN_RECORD_OK\n",
		"\t\t    || fzn_record_stream(rec) != want->stream || fzn_record_seq(rec) != *next\n",
		"a record nobody signed, served by a peer, enters the journal as the issuer's -- sec 501",
	),
	(
		"exchange-pull-counts-a-fork",
		"record/exchange.c",
		"\t\tif (jerr == FZN_JOURNAL_ERR_FORK) {\n\t\t\ttally->forks++;\n",
		"\t\tif (jerr == FZN_JOURNAL_ERR_FORK) {\n",
		"a fork said as nothing hides the one sign a key was stolen -- sec 501",
	),
	(
		"node-journal-replay-verifies",
		"node/journal.c",
		"\t\tif (serr != FZN_RECORD_STORE_OK || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK\n",
		"\t\tif (serr != FZN_RECORD_STORE_OK\n",
		"a store edited underneath is believed at every start -- sec 501",
	),
	(
		"node-journal-append-names-the-head",
		"node/journal.c",
		"\tif (fzn_record_sign(issuer, subject, stream, kind, seq, seq == 1u ? NULL : e->head, now,\n",
		"\tif (fzn_record_sign(issuer, subject, stream, kind, seq, NULL, now,\n",
		"a record written without its predecessor is refused by the node's own chain, and nothing past the first act is kept -- sec 501",
	),
	(
		"roots-logged-hook-called",
		"node/roots.c",
		"\tif (roots->logged && !roots->logged(roots->logged_ctx, pubkey, sign, kind, act, record, len))",
		"\tif (0 && roots->logged && !roots->logged(roots->logged_ctx, pubkey, sign, kind, act, record, len))",
		"an act logged and never mirrored leaves the journal without it, and a cut judged on the journal drops it -- sec 501",
	),
	(
		"node-journal-object-is-a-library-tag",
		"node/journal.c",
		"\t    || !FZN_OBJECT_IS_LIBRARY(object[1])\n",
		"",
		"a record whose body is no signed object of this library's is carried as one, and a receiver applies it by a tag nobody assigned -- sec 502",
	),
	(
		"roots-logged-hook-gets-the-object",
		"node/roots.c",
		"\tif (roots->logged && !roots->logged(roots->logged_ctx, pubkey, sign, kind, act, record, len))",
		"\tif (roots->logged && !roots->logged(roots->logged_ctx, pubkey, sign, kind, act, NULL, 0u))",
		"a journal told only an act's hash carries nothing a receiver can apply -- sec 502",
	),
	(
		"apply-waits-for-a-chain",
		"node/apply.c",
		"\treturn tried ? REFUSED : WAIT;\n",
		"\treturn REFUSED;\n",
		"an object refused for a chain that has not arrived yet is skipped for good, though its grant comes a round later -- sec 503",
	),
	(
		"apply-marks-what-it-applied",
		"node/apply.c",
		"\t\t\t\t(void)fzn_journal_confirm(&ap->journal->journal, entry->issuer,\n\t\t\t\t                          FZN_NODE_JOURNAL_STREAM, seq);\n",
		"",
		"a journal never marked applied hands every object over again every round -- sec 503",
	),
	(
		"apply-passes-while-progressing",
		"node/apply.c",
		"\tfor (pass = 0; pass < FZN_NODE_APPLY_PASSES && progress; pass++) {\n",
		"\tfor (pass = 0; pass < 1u && progress; pass++) {\n",
		"one pass a round leaves a vote waiting on a grant applied in the same round, a round late every time -- sec 503",
	),
	(
		"admin-retention-is-an-act",
		"node/roots.c",
		"\treturn fzn_node_roots_log_act(roots, store, identity, identity_sign,\n\t                              (uint8_t)FZN_ROOT_ACT_SETTING, record, sizeof(record));\n}",
		"\treturn FZN_NODE_ROOTS_OK;\n}",
		"an admin's retention setting that is not logged never enters the admin's journal, and since the vote stream retired nothing else carries it: every other node keeps the estate's rules without it -- sec 505",
	),
	(
		"journal-head-fork-is-marked",
		"record/journal.c",
		"\t\t            \"in two places\",\n\t\t            (unsigned long long)seq, (unsigned long)stream);\n\t\te->forked = 1;\n",
		"\t\t            \"in two places\",\n\t\t            (unsigned long long)seq, (unsigned long)stream);\n",
		"a second record at a stream's head refused and left unmarked is a key that signed in two places whose held branch still offers a head every vote defaults its cut to -- sec 506",
	),
	(
		"journal-next-fork-is-marked",
		"record/journal.c",
		"\t\t            \"journal does not hold at its head\",\n\t\t            (unsigned long long)seq, (unsigned long)stream);\n\t\te->forked = 1;\n",
		"\t\t            \"journal does not hold at its head\",\n\t\t            (unsigned long long)seq, (unsigned long)stream);\n",
		"a record naming another predecessor than the head is a fork as surely as a second record at the head; unmarked, the stream goes on offering a head -- sec 506",
	),
	(
		"node-journal-head-refuses-a-fork",
		"node/journal.c",
		"\tif (!e || e->forked || !e->has_head || e->received == 0u)\n\t\treturn 0;\n\tmemcpy(id, e->head, FZN_RECORD_ID_LEN);",
		"\tif (!e || !e->has_head || e->received == 0u)\n\t\treturn 0;\n\tmemcpy(id, e->head, FZN_RECORD_ID_LEN);",
		"a forked stream that still offers a head lets a vote default its cut to one branch of a key used in two places -- whichever happened to arrive first -- sec 506",
	),
	(
		"node-journal-stands-checks-the-chain",
		"node/journal.c",
		"\t\tif (memcmp(got, want, sizeof(got)) != 0)\n\t\t\treturn 0;\n\t\tif (!below",
		"\t\tif (0)\n\t\t\treturn 0;\n\t\tif (!below",
		"a walk that does not check each record against the prev above it believes a store edited underneath, and an act inserted on disk stands under a cut that never covered it -- sec 506",
	),
	(
		"node-journal-stands-only-below-the-cut",
		"node/journal.c",
		"\tuint64_t seq;\n\tint below = 0;\n",
		"\tuint64_t seq;\n\tint below = 1;\n",
		"an act after the cut that stands is a thief's act counted under a line drawn before it -- the one thing a cut exists to stop -- sec 506",
	),
	(
		"node-roots-head-asks-the-journal",
		"node/roots.c",
		"\treturn roots->journal && fzn_node_journal_head(roots->journal, key, id);",
		"\treturn 0;",
		"roots judging by a journal that default a vote's cut from the root log name an id the journal does not hold, so nothing the revoked key did stands -- sec 506",
	),
	(
		"node-roots-judge-by-the-journal",
		"node/roots.c",
		"\tfzn_node_journal_acts(journal, &roots->acts);\n\troots->journal = journal;",
		"\troots->journal = journal;",
		"roots that keep the root log's act ops after a journal is set judge every cut by a log a remote node never receives, and a revoked member's acts before its line drop everywhere but where it was cast -- sec 506",
	),
	(
		"notes-sync-finishes-an-answered-purge",
		"notes/sync.c",
		"\t\t\tif (answered == p.asked_count) {",
		"\t\t\tif (0) {",
		"a purge whose erase failed after the last host answered is owed no question, so no round reaches it again: the note is never erased and holds its queue slot for good -- reported by fuzzypickles, sec 507",
	),
	(
		"notes-release-finishes-an-answered-purge",
		"notes/purge.c",
		"\t\tif (changed) {\n\t\t\terr = save(store, &p);\n\t\t\tif (err != FZN_NOTES_OK)\n\t\t\t\treturn err;\n\t\t}\n",
		"\t\tif (!changed)\n\t\t\tcontinue;\n\t\terr = save(store, &p);\n\t\tif (err != FZN_NOTES_OK)\n\t\t\treturn err;\n",
		"a release that only finishes purges whose answers it changed never retries one whose erase failed after its last answer -- sec 507",
	),
	(
		"node-roots-set-journal-repoints-the-store",
		"node/roots.c",
		"\tif (roots->revocations\n\t    && fzn_revocation_store_set_acts(roots->revocations, &roots->acts) != FZN_CHAIN_OK)\n\t\treturn FZN_NODE_ROOTS_MALFORMED;\n",
		"",
		"a store attached before the journal was set keeps asking no act log, and every cut drawn against it keeps nothing of the revoked key's -- sec 508",
	),
	(
		"exchange-push-verifies-what-arrives",
		"record/exchange.c",
		"\t\t    || fzn_record_open(request + at + 2u, len, &rec) != FZN_RECORD_OK\n\t\t    || fzn_record_verify(rec, sign) != FZN_RECORD_OK\n\t\t    || !hash->hash(hash->ctx, id, sizeof(id), rec.base, rec.len)) {\n\t\t\trefused++;",
		"\t\t    || fzn_record_open(request + at + 2u, len, &rec) != FZN_RECORD_OK\n\t\t    || !hash->hash(hash->ctx, id, sizeof(id), rec.base, rec.len)) {\n\t\t\trefused++;",
		"a push taken unverified writes a record nobody signed into a stream every follower then admits from this host -- sec 512",
	),
	(
		"exchange-push-stops-at-a-fork",
		"record/exchange.c",
		"\t\tif (jerr == FZN_JOURNAL_ERR_FORK) {\n\t\t\tforks++;\n\t\t\tbreak;\n\t\t}\n\t\tif (jerr == FZN_JOURNAL_ERR_DUPLICATE) {\n\t\t\theld++;",
		"\t\tif (jerr == FZN_JOURNAL_ERR_FORK) {\n\t\t\theld++;\n\t\t\tcontinue;\n\t\t}\n\t\tif (jerr == FZN_JOURNAL_ERR_DUPLICATE) {\n\t\t\theld++;",
		"a fork pushed and counted as held is a key signing in two places that nobody hears about -- sec 512",
	),
	(
		"notes-put-refuses-purged",
		"notes/store.c",
		"\tif (fzn_notes_purged(store, fzn_record_subject(rec)))\n\t\treturn FZN_NOTES_ERR_PURGED;\n",
		"",
		"a purged note is filed again from any record of it a peer or a journal offers -- sec 518",
	),
	(
		"notes-erase-marks-first",
		"notes/purge.c",
		"\terr = fzn_notes_mark_purged(store, id);\n\tif (err != FZN_NOTES_OK)\n\t\treturn err;\n",
		"",
		"a purge erases a note's claims and leaves nothing to stop its history filing it again -- sec 518",
	),
	(
		"note-wrap-pads-the-key",
		"notes/note.c",
		"\t\tout[i] = (uint8_t)(key[i] ^ pad[i]);",
		"\t\tout[i] = key[i];",
		"a content key goes into the record bare, and every shell of a purged note opens its content -- sec 520",
	),
	(
		"notes-wrap-first-stands",
		"notes/store.c",
		"\t\treturn same ? FZN_NOTES_OK : FZN_NOTES_ERR_EQUIVOCATION;\n\t}\n\tif (err != FZN_NOTES_ERR_ABSENT)",
		"\t\t(void)same;\n\t}\n\tif (err != FZN_NOTES_OK && err != FZN_NOTES_ERR_ABSENT)",
		"a peer's gift replaces the wrap key every record of a note unwraps under -- sec 520",
	),
	(
		"notes-history-trim-keep-wins",
		"notes/author.c",
		"\t\tif (kept || (!pruned && !drops))\n\t\t\tcontinue;\n\t\terr = fzn_notes_history_remove(",
		"\t\tif (!pruned && !drops)\n\t\t\tcontinue;\n\t\terr = fzn_notes_history_remove(",
		"a keep rule protects no version a prune rule takes, against the set semantics every kind has -- sec 582",
	),
	(
		"notes-history-trim-each-note-its-own-list",
		"notes/author.c",
		"\t\tif (i == 0 || memcmp(v->id, trim.at[i - 1u].id, FZN_SUBJECT_LEN) != 0)\n",
		"\t\tif (i == 0)\n",
		"a count or size rule weighs every note's versions as one list, and a busy note takes another's history -- sec 582",
	),
	(
		"notes-history-trim-keep-policy-wins",
		"notes/author.c",
		"\tif (keeps)\n\t\tdrops = 0;\n",
		"",
		"a drop policy beats a keep policy for history, where keep wins for every other kind -- sec 582",
	),
	(
		"notes-history-bound-lets-the-oldest-go",
		"notes/store.c",
		"\t    && count >= FZN_NOTES_HISTORY_MAX) {\n",
		"\t    && 0) {\n",
		"a store with no history rule grows its history without bound -- sec 581",
	),
	(
		"notes-history-bound-picks-the-oldest",
		"notes/store.c",
		"\tif (!p->any || fzn_record_issued_ms(rec) < p->oldest_ms) {\n",
		"\tif (!p->any || fzn_record_issued_ms(rec) > p->oldest_ms) {\n",
		"at the bound the newest version is let go, so a full history stops recording edits -- sec 581",
	),
	(
		"notes-history-kept-on-supersession",
		"notes/store.c",
		"\t\tif (store->history)\n\t\t\thistory_keep(store, bytes, held_len);\n",
		"",
		"an edit throws away the version it replaces, and a note has no history -- sec 581",
	),
	(
		"notes-history-goes-with-a-purge",
		"notes/store.c",
		"\tif (fzn_notes_history_forget(store, id) != FZN_NOTES_OK)\n\t\treturn FZN_NOTES_ERR_BACKEND;\n",
		"",
		"a purged note's earlier versions stay, texts and all, after the user asked it gone -- sec 581",
	),
	(
		"notes-wrap-refuses-purged",
		"notes/store.c",
		"\tif (fzn_notes_purged(store, id))\n\t\treturn FZN_NOTES_ERR_PURGED;\n\terr = fzn_notes_wrap_get(store, id, held);",
		"\terr = fzn_notes_wrap_get(store, id, held);",
		"a purged note's wrap key is taken back from a peer that still holds it -- sec 520",
	),
	(
		"notes-purge-destroys-wrap",
		"notes/purge.c",
		"\terr = fzn_notes_wrap_erase(store, id);\n\tif (err != FZN_NOTES_OK)\n\t\treturn err;\n",
		"",
		"a purge leaves the wrap key, and every shell of the note still unwraps its content -- sec 520",
	),
	(
		"sync-wraps-answers-members-only",
		"notes/sync.c",
		"\t\treturn admits(policy, sender)\n\t\t               ? answer_wraps(store, NULL,",
		"\t\treturn 1\n\t\t               ? answer_wraps(store, NULL,",
		"any host that asks is given every note's wrap key -- sec 520",
	),
	(
		"sync-give-only-indexed",
		"notes/sync.c",
		"\t\tif (listed((const uint8_t (*)[FZN_TREE_ID_LEN])ids, held, e)\n\t\t    && fzn_notes_wrap_put",
		"\t\tif (fzn_notes_wrap_put",
		"a member plants wrap keys for notes the taker does not hold -- sec 520",
	),
	(
		"sync-wraps-scoped",
		"notes/sync.c",
		"\t\tif (!in_scope(scope, id) || fzn_notes_purged(store, id)",
		"\t\tif (fzn_notes_purged(store, id)",
		"a contact is given the wrap key of any note it names by id, shared or not -- sec 520",
	),
	(
		"notes-read-unwraps",
		"notes/author.c",
		"\topened = open(ctx, &plain, buf, cap, &len) && len == meta->content.length;",
		"\topened = open(ctx, &meta->content, buf, cap, &len) && len == meta->content.length;",
		"a note is opened under its wrapped key, and nothing reads -- sec 520",
	),
	(
		"node-notes-title-cache-hits",
		"node/notes.c",
		"\tcached = title_at(meta.content.root);",
		"\tcached = NULL;",
		"every listing opens every note's blob, which sec 511 promised clients it would not -- sec 522",
	),
	(
		"node-notes-title-drop",
		"node/notes.c",
		"\tif (!named && root)\n\t\ttitle_drop(root);\n",
		"",
		"a purged note's title and labels outlive its blob in the listing cache -- sec 522",
	),
	(
		"node-notes-list-labels",
		"node/notes.c",
		"\t\t\tif (escape(labels, labels_len, detail + pos + 1u, limit - pos - 1u, &lwrote)",
		"\t\t\tif (escape(labels, 0u, detail + pos + 1u, limit - pos - 1u, &lwrote)",
		"a listing gives no labels, and a client cannot search them without opening every note -- sec 522",
	),
	(
		"gui-pending-says-so",
		"gui/notebook_view.cpp",
		"QString shown = e->pending ",
		"QString shown = false ",
		"a note whose content has not arrived is a row with nothing in it -- sec 522",
	),
	(
		"gui-pending-read-only",
		"gui/notebook_view.cpp",
		"\t\t\tpending = r.pending;",
		"\t\t\tpending = false;",
		"a pending note opens as an empty note to type into, and the save is refused -- sec 522",
	),
	(
		"opjournal-secrets-keep-nothing",
		"node/opjournal.c",
		"\tcase FZN_PERSIST_OWN_PREKEY:\n",
		"",
		"a superseded secret is kept in the operation journal, and forward secrecy with it is gone -- sec 523",
	),
	(
		"opjournal-removal-erases-history",
		"node/opjournal.c",
		"\t\t\t\t\terase_kept(oj, g, seq, &past);",
		"\t\t\t\t\t(void)past;",
		"a removed row stays readable in the operation journal, and a purge deletes nothing there -- sec 523",
	),
	(
		"opjournal-replay-checks-hash",
		"node/opjournal.c",
		"\t\t    || memcmp(check, e.hash, sizeof(check)) != 0) {",
		"\t\t    || 0) {",
		"replay believes whatever bytes the store hands over under an entry's hash -- sec 523",
	),
	(
		"journal-keeps-before-admitting",
		"node/journal.c",
		"\tif (fzn_record_store_put(&nj->store, rec) != FZN_RECORD_STORE_OK)\n\t\treturn FZN_NODE_JOURNAL_STORE;\n\tif (fzn_journal_admit_chained(&nj->journal, issuer, stream, seq, fzn_record_prev(rec), id)\n\t    != FZN_JOURNAL_OK)\n\t\treturn FZN_NODE_JOURNAL_REFUSED;\n",
		"\tif (fzn_journal_admit_chained(&nj->journal, issuer, stream, seq, fzn_record_prev(rec), id)\n\t    != FZN_JOURNAL_OK)\n\t\treturn FZN_NODE_JOURNAL_REFUSED;\n\tif (fzn_record_store_put(&nj->store, rec) != FZN_RECORD_STORE_OK)\n\t\treturn FZN_NODE_JOURNAL_STORE;\n",
		"a record the store refused is admitted, and every write after it chains to a record no follower can fetch -- sec 523",
	),
	(
		"opjournal-budget-bounds",
		"node/opjournal.c",
		"\twhile (oj->budget && oj->kept > oj->budget) {",
		"\twhile (0) {",
		"the operation journal keeps every byte it is ever handed, with no bound -- sec 523",
	),
	(
		"opjournal-snapshot-takes-rows",
		"node/opjournal.c",
		"\tfor (slot = 1u; slot < FZN_PERSIST_SLOT_END; slot++) {",
		"\tfor (slot = 1u; slot < 1u; slot++) {",
		"a generation opens with an empty snapshot, and replays to a state that was never the node's -- sec 524",
	),
	(
		"opjournal-snapshot-skips-secrets",
		"node/opjournal.c",
		"\t\tif (!fzn_opjournal_keeps((fzn_persist_slot_t)slot))\n\t\t\tcontinue;\n\t\tif (fzn_persist_slot_whole_host",
		"\t\tif (fzn_persist_slot_whole_host",
		"a snapshot copies the secrets and sessions, so every rotation keeps an old key forward secrecy needed gone -- sec 524",
	),
	(
		"opjournal-rotation-counts-writes",
		"node/opjournal.c",
		"\tuint64_t writes = held > oj->opened_at ? held - oj->opened_at : 0u;",
		"\tuint64_t writes = held;",
		"a snapshot counts toward its generation's size, and a state as large as a generation rotates on every write -- sec 524",
	),
	(
		"opjournal-rotation-retries-later",
		"node/opjournal.c",
		"\t\toj->retry_at = writes + (oj->rotate_at / 4u ? oj->rotate_at / 4u : 1u);",
		"\t\toj->retry_at = 0u;",
		"a rotation that cannot take its snapshot is tried again on every write, each attempt listing every slot -- sec 524",
	),
	(
		"opjournal-rotation-drops-past-keep",
		"node/opjournal.c",
		"\toj->retry_at = 0u;\n\twhile (oj->last - oj->first + 1u > oj->keep)\n\t\tdrop_generation(oj, oj->first);",
		"\toj->retry_at = 0u;",
		"generations are never dropped, so the entries grow without bound, which is what rotation is for -- sec 524",
	),
	(
		"opjournal-drop-erases-bytes",
		"node/opjournal.c",
		"\t\tif (entry_at(oj, g, seq, &e))\n\t\t\terase_kept(oj, g, seq, &e);\n\toj->generations.drop",
		"\toj->generations.drop",
		"a dropped generation's kept bytes stay behind with nothing naming them, and the budget counts them for ever -- sec 524",
	),
	(
		"opjournal-start-drops-cut-short",
		"node/opjournal.c",
		"\tif (oj->last && !opened_in(oj, oj->last))\n\t\tdrop_generation(oj, oj->last);",
		"\tif (0)\n\t\tdrop_generation(oj, oj->last);",
		"a snapshot a crash cut short stays the newest generation, entries are added to it, and it can never replay -- sec 524",
	),
	(
		"opjournal-start-recounts",
		"node/opjournal.c",
		"\toj->kept = 0u;\n\toj->oldest_generation = 0u;\n\toj->oldest = 0u;\n\tfor (g = oj->first; g <= oj->last; g++) {",
		"\toj->oldest_generation = 0u;\n\toj->oldest = 0u;\n\tfor (g = oj->first; g <= oj->last; g++) {",
		"a fresh snapshot's bytes are counted twice at start, and the budget erases history it had room for -- sec 524",
	),
	(
		"opjournal-replay-needs-opened",
		"node/opjournal.c",
		"\tif (!journal_of(oj, g) || !opened_in(oj, g))\n\t\treturn 0;",
		"\tif (!journal_of(oj, g))\n\t\treturn 0;",
		"a generation whose snapshot was cut short replays, to a state that was never the node's -- sec 524",
	),
	(
		"messages-aad-binds-direction",
		"messages/line.c",
		"\tout[at++] = direction;\n\tout[at++] = part;",
		"\tout[at++] = 0;\n\tout[at++] = part;",
		"a line's direction is not bound to its text, so a sent line can be shown as received -- sec 526",
	),
	(
		"messages-parts-tile-one-way",
		"messages/line.c",
		"\t    || (out->parts == 2u && out->part == 0u && text_len != FZN_MESSAGE_PART_MAX)",
		"\t    || 0",
		"a first part short of full reads, so one line has two encodings -- sec 526",
	),
	(
		"messages-epoch-counts-leap-years",
		"messages/line.c",
		"\tuint64_t year = yoe + era * 400u + (month <= 2u ? 1u : 0u);",
		"\tuint64_t year = yoe + era * 400u;",
		"January and February land in the previous year's months, under the wrong key epoch -- sec 526",
	),
	(
		"messages-key-per-month",
		"messages/messages.c",
		"\tepoch = fzn_message_epoch_of(now);",
		"\tepoch = 0u;",
		"every line shares one key, so a rule trimming a month takes every month with it -- sec 526",
	),
	(
		"messages-key-per-device",
		"messages/messages.c",
		"\tmemcpy(in + at + 4u, device, FZN_PUBKEY_LEN);",
		"\tmemset(in + at + 4u, 0, FZN_PUBKEY_LEN);",
		"two devices' keys for a month claim one row, and the one that arrives overwrites the other -- sec 526",
	),
	(
		"messages-forget-every-device",
		"messages/messages.c",
		"\tfor (d = 0; d < m->device_count; d++)\n\t\tif (!key_row(m, contact, epoch, m->devices[d], row)",
		"\tfor (d = 0; d < 0u; d++)\n\t\tif (!key_row(m, contact, epoch, m->devices[d], row)",
		"a trimmed month stays readable through the keys of the user's other devices -- sec 526",
	),
	(
		"messages-mark-sets-state",
		"messages/messages.c",
		"\tif (!set_state(m, contact, direction, id, state, now)\n",
		"\tif (0\n",
		"a mark is recorded and the line never shows it -- sec 521, sec 526",
	),
	(
		"messages-newest-mark-wins",
		"messages/messages.c",
		"\t    && len == STATE_LEN && fzn_get_be64(held + 1u) > at)",
		"\t    && len == STATE_LEN && 0)",
		"a line's state is whichever mark was read last, not the newest -- sec 526",
	),
	(
		"messages-reindex-clears",
		"messages/messages.c",
		"\t\t\t\t    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row))",
		"\t\t\t\t    || 0)",
		"a reindex keeps a state row the journal holds no mark for -- sec 526",
	),
	(
		"messages-page-shows-a-line-once",
		"messages/messages.c",
		"\tif (!index_entry(m, contact, i, &e) || seen_before(*n_seen, e.direction, contact, e.id)\n\t    || hidden(m, &e))",
		"\tif (!index_entry(m, contact, i, &e) || 0\n\t    || hidden(m, &e))",
		"a line two devices both wrote is listed twice -- sec 526",
	),
	(
		"messages-first-key-stands",
		"messages/messages.c",
		"\t\treturn same ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_EQUIVOCATION;",
		"\t\treturn FZN_MESSAGES_OK;",
		"a different key for a row held is reported taken, so a giver is never told it equivocated -- sec 527",
	),
	(
		"messages-epoch-start-day",
		"messages/line.c",
		"\tuint64_t doy = (153u * mp + 2u) / 5u;",
		"\tuint64_t doy = (153u * mp + 2u) / 5u + 1u;",
		"a month starts a day late, so its first day's lines are aged as the month before's -- sec 531",
	),
	(
		"persist-view-every-slot-labelled",
		"gui/persist_view.cpp",
		"\tcase FZN_PERSIST_MESSAGE_INDEX:\n\t\treturn QStringLiteral(\"message index\");\n",
		"",
		"a slot added to persist.h is drawn as unknown, its -Wswitch warning unseen in an incremental build",
	),
	(
		"retain-contact-only-messages",
		"log/retain.c",
		"\t\tif (n[i] > 8u && memcmp(w[i], \"contact=\", 8u) == 0 && conversations && !contact_named) {",
		"\t\tif (n[i] > 8u && memcmp(w[i], \"contact=\", 8u) == 0 && !contact_named) {",
		"a log rule takes a contact= it can never act on, and reads as scoped when it is not -- sec 531",
	),
	(
		"retain-here-skips-message-rules",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].copy && !in[i].archived\n",
		"\t\tif (!in[i].copy && !in[i].archived\n",
		"a rule over conversations prunes the node's own log files -- sec 531",
	),
	(
		"retain-messages-reach-here",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_MESSAGES && fzn_retain_reaches(&in[i], host, machine))",
		"\t\tif (in[i].data == FZN_RETAIN_MESSAGES)",
		"a rule over conversations scoped to another host trims this one's -- sec 531",
	),
	(
		"messages-trim-contact-scoped",
		"log/retain.c",
		"\t\treturn memcmp(rules[r].contact, contact, 32u) == 0;",
		"\t\treturn 1;",
		"a rule naming one contact trims every conversation -- sec 531",
	),
	(
		"messages-trim-keep-protects",
		"messages/messages.c",
		"\t\t\tif (rules[r].kind == FZN_RETAIN_KEEP && within)\n\t\t\t\tkept = 1;",
		"\t\t\tif (rules[r].kind == FZN_RETAIN_KEEP && within)\n\t\t\t\tkept = 0;",
		"a keep rule protects nothing, and a prune deletes what the holder kept -- sec 531",
	),
	(
		"messages-trim-month-whole",
		"messages/messages.c",
		"\t\tif (kept || (!pruned && !drops))\n\t\t\tmonths[k].stays = 1;",
		"\t\tif (kept && (!pruned && !drops))\n\t\t\tmonths[k].stays = 1;",
		"a month goes while lines of it are still within the rules -- sec 531",
	),
	(
		"messages-trim-age-from-month-end",
		"messages/messages.c",
		"\t\tend_us = fzn_message_epoch_start(e->epoch + 1u) * 1000u;",
		"\t\tend_us = fzn_message_epoch_start(e->epoch) * 1000u;",
		"a month is aged from its first day, so lines younger than the rule go -- sec 531",
	),
	(
		"messages-trim-never-current",
		"messages/messages.c",
		"\t\tif (months[k].stays || months[k].epoch >= current\n",
		"\t\tif (months[k].stays\n",
		"the month new lines are sealed under is trimmed, its key with it -- sec 531",
	),
	(
		"messages-trim-gone-refuses-key",
		"messages/messages.c",
		"\tif (is_gone(m, contact, epoch))\n\t\treturn FZN_MESSAGES_ERR_GONE;\n\tif (key_of(",
		"\tif (0)\n\t\treturn FZN_MESSAGES_ERR_GONE;\n\tif (key_of(",
		"a member still holding a trimmed month's key undoes the trim at the next round -- sec 531",
	),
	(
		"messages-trim-gone-not-lacked",
		"messages/messages.c",
		"\t\tif (seen && !passed && !is_gone(m, contact, p.epoch)) {",
		"\t\tif (seen && !passed) {",
		"a trimmed month's lines are reported lacking, so its key is asked for again -- sec 531",
	),
	(
		"messages-trim-tombstone-kept",
		"messages/messages.c",
		"\t\tif (!set_gone(m, contact, months[k].epoch))\n\t\t\treturn FZN_MESSAGES_ERR_BACKEND;",
		"\t\tif (0)\n\t\t\treturn FZN_MESSAGES_ERR_BACKEND;",
		"a trim leaves no tombstone, so key carriage brings the month back -- sec 531",
	),
	(
		"messages-attach-writes-the-reply",
		"node/messages.c",
		"\t\tif (replying) {\n",
		"\t\tif (0) {\n",
		"a file sent in reply goes as a plain attachment, the line it answers lost -- sec 1395",
	),
	(
		"node-messages-list-digit-key",
		"node/messages.c",
		"\t\tif (!all_digits(w, w_len) || w_len == 2u * FZN_PUBKEY_LEN) {",
		"\t\tif (!all_digits(w, w_len)) {",
		"a contact key whose hex is all decimal digits is read as a page offset and refused",
	),
	(
		"messages-page-reads-rows",
		"messages/messages.c",
		"\tif (!stored_load(m, e.device, e.seq, buf, &s)\n\t    || memcmp(s.contact, contact, FZN_PUBKEY_LEN) != 0)\n\t\treturn 0;\n\tfill(m, &s, &out[(*count)++]);",
		"\tif (!stored_load(m, e.device, e.seq, buf, &s) || 1)\n\t\treturn 0;\n\tfill(m, &s, &out[(*count)++]);",
		"a page lists no line from the store, only what the journal still holds -- sec 536",
	),
	(
		"messages-row-read-as-the-schema",
		"messages/messages.c",
		"\t    || fzn_line_record_fzn_message_stored_validate(v) != SITU_OK)",
		"\t    || 0)",
		"a stored row of a direction no line has, or a sealed part shorter than a line's head, read -- sec 1381",
	),
	(
		"messages-row-is-its-own-line",
		"messages/messages.c",
		"\tif (memcmp(s->device, device, FZN_PUBKEY_LEN) != 0 || s->seq != seq || !stored_shape_ok(s))",
		"\tif (!stored_shape_ok(s))",
		"a row under another line's place is shown as that line -- secs 536, 1381",
	),
	(
		"messages-keep-once",
		"messages/messages.c",
		"\tif (line_marked(m, contact, last->direction, last->id)\n\t    || recently_indexed(m, contact, count_of(m, contact), last->direction, last->id))\n\t\treturn 1;\n\tmemcpy(s.contact, contact, FZN_PUBKEY_LEN);",
		"\tmemcpy(s.contact, contact, FZN_PUBKEY_LEN);",
		"a line two devices wrote is kept twice, a row nothing indexes -- sec 536",
	),
	(
		"messages-gone-month-keeps-head",
		"messages/messages.c",
		"\ts.held = (uint8_t)(held == last->parts && !is_gone(m, contact, last->epoch) ? held : 0u);",
		"\ts.held = (uint8_t)(held == last->parts ? held : 0u);",
		"a rebuild brings a trimmed month's sealed parts back into the store -- sec 536",
	),
	(
		"messages-trim-lets-parts-go",
		"messages/messages.c",
		"\t\t\tcontinue;\n\t\ts.opened = 0u;\n\t\ts.text_len = 0;\n\t\ts.held = 0u;",
		"\t\t\tcontinue;\n\t\ts.text_len = s.text_len;\n\t\ts.held = 0u;",
		"a trimmed month's text stays in the store, in the clear -- secs 536, 539",
	),
	(
		"messages-row-written-at",
		"messages/messages.c",
		"\t\t\t} else if (!keep_line(m, contact, device, seq, fzn_record_issued_at(rec), &p, body,",
		"\t\t\t} else if (!keep_line(m, contact, device, seq, 0u, &p, body,",
		"an absorbed line loses when it was written, and everyone's page its order of time -- sec 536",
	),
	(
		"messages-every-line-order",
		"messages/messages.c",
		"\t       && save_number(m, \"count\", contact, n + 1u) && all_append(m, contact, n)\n",
		"\t       && save_number(m, \"count\", contact, n + 1u)\n",
		"everyone's page lists nothing, its order never kept -- sec 536",
	),
	(
		"messages-upgrade-once",
		"messages/messages.c",
		"\tif (load_number(m, \"layout\", NOBODY) >= LAYOUT_ROWS)",
		"\tif (load_number(m, \"layout\", NOBODY) > LAYOUT_ROWS)",
		"every start rebuilds the store, which a cut journal would empty -- sec 536",
	),
	(
		"messages-earlier-part-kept",
		"messages/messages.c",
		"\tbody[0] = fzn_record_body(prev);\n\tbody_len[0] = fzn_record_body_len(prev);\n\treturn 1;",
		"\tbody[0] = fzn_record_body(rec);\n\tbody_len[0] = fzn_record_body_len(rec);\n\treturn 1;",
		"a two-part line is kept with its last part twice and its first lost -- sec 536",
	),
	(
		"messages-row-kept-opened",
		"messages/messages.c",
		"\tif (!s->opened && s->held && open_parts(m, s, text, &n)) {",
		"\tif (0 && open_parts(m, s, text, &n)) {",
		"a line whose key is here is kept sealed, its text lost with its key -- sec 539",
	),
	(
		"messages-key-opens-waiting",
		"messages/messages.c",
		"\t               && open_waiting(m, contact, epoch, device)\n",
		"",
		"a key arriving after its lines opens none of them: they stay shells -- sec 539",
	),
	(
		"messages-let-go-removes-first",
		"messages/messages.c",
		"\t\t    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row)\n\t\t    || !stored_save(m, &s))",
		"\t\t    || !stored_save(m, &s))",
		"a trim rewrites a row, so an operation journal keeps the text it held -- sec 539",
	),
	(
		"messages-forget-reaches-rows",
		"messages/messages.c",
		"\tif (!let_go(m, contact, epoch)\n",
		"\tif (0\n",
		"forgetting a month destroys its keys and leaves its text readable in the rows -- sec 539",
	),
	(
		"admin-contact-devices-asked-as-contact",
		"node/admin.c",
		"\t\t\tn = admin->contact_devices(admin->contact_devices_ctx, owner, req->payload,",
		"\t\t\tn = admin->contact_devices(admin->contact_devices_ctx, NULL, req->payload,",
		"a contact's request reaches the contact-devices hook as a member's, and is answered the rows and revocations this node kept of its other contacts -- sec 810",
	),
	(
		"admin-routing-asked-as-contact",
		"node/admin.c",
		"admin->routing_remote(admin->routing_ctx, req->sender, 1, req->payload,",
		"admin->routing_remote(admin->routing_ctx, req->sender, 0, req->payload,",
		"a contact's routing request is answered as a member's -- sec 810",
	),
	(
		"admin-notes-asked-as-contact",
		"node/admin.c",
		"admin->notes_remote(admin->notes_ctx, owner, 1, req->payload,",
		"admin->notes_remote(admin->notes_ctx, owner, 0, req->payload,",
		"a contact's notes request is answered as a member's, every shelf and not what is shared with it -- sec 810",
	),
	(
		"settings-holder-covers-the-record",
		"node/settings.c",
		"\t\t    && (seq ? received >= seq : floor && received + 1u >= floor))",
		"\t\t    && (seq ? received + 1u >= seq : floor && received + 1u >= floor))",
		"a device one record short of a setting is listed as holding it, and a setting that never reached it reads as settled -- sec 811",
	),
	(
		"settings-holder-below-the-floor",
		"node/settings.c",
		"\t\t    && (seq ? received >= seq : floor && received + 1u >= floor))",
		"\t\t    && (seq ? received >= seq : floor && received >= floor))",
		"past the journal's window, a device whose position covers the setting's record reads as behind for ever -- sec 811",
	),
	(
		"records-host-scope-only",
		"node/records.c",
		"\t    || s.scope != FZN_SCOPE_HOST || !fzn_ct_memeq(s.about, s.setter, FZN_PUBKEY_LEN))",
		"\t    || !fzn_ct_memeq(s.about, s.setter, FZN_PUBKEY_LEN))",
		"an estate setting is kept as a host's record, and a root's configuration rides the buckets where retention lets it go -- sec 814",
	),
	(
		"records-about-its-own-setter",
		"node/records.c",
		"\t    || s.scope != FZN_SCOPE_HOST || !fzn_ct_memeq(s.about, s.setter, FZN_PUBKEY_LEN))",
		"\t    || s.scope != FZN_SCOPE_HOST)",
		"a host's word about another host is kept as that host's record -- sec 814",
	),
	(
		"records-filed-where-they-belong",
		"node/records.c",
		"\t    || at != month || !fzn_ct_memeq(setter, subject, FZN_PUBKEY_LEN))",
		"\t    || !fzn_ct_memeq(setter, subject, FZN_PUBKEY_LEN))",
		"a record is filed under a month it was not written in, and a bucket's digest names records another month holds -- sec 814",
	),
	(
		"records-count-each-key",
		"node/records.c",
		"\t\treturn h->place < r->value;",
		"\t\treturn h->place <= r->value;",
		"a count of N keeps N + 1 of a key's records, and a host's station list grows past what its owner set -- sec 815",
	),
	(
		"records-keep-protects",
		"node/records.c",
		"\t\tif (kept || (!pruned && !drops))",
		"\t\tif (!pruned && !drops)",
		"a keep rule protects nothing from a drop policy, and a list's members are pruned with the rest -- sec 815",
	),
	(
		"group-line-head-bound",
		"node/group_line.c",
		"\tok = aead->open(aead->ctx, key, nonce, bytes, FZN_GROUP_LINE_HEAD_LEN, out->text,",
		"\tok = aead->open(aead->ctx, key, nonce, bytes, 0, out->text,",
		"a group line's clear head is not checked when it opens, and a member hands on a line naming another as its writer -- sec 817",
	),
	(
		"responsible-every-member-scored",
		"node/responsible.c",
		"\t\tmemcpy(in + at, members[i], 32u);\n",
		"",
		"every member scores alike, the order is the members' own, and one host is responsible for every key -- sec 820",
	),
	(
		"setting-key-alphabet",
		"state/setting.c",
		"\t\tif (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_'\n\t\t      || c == '/' || c == '-'))",
		"\t\tif (c == ' ')",
		"a key of capitals or punctuation is a cell, two spellings naming one setting -- sec 540",
	),
	(
		"setting-signed-by-setter",
		"state/setting.c",
		"\tif (!sign->verify(sign->ctx, fzn_setting_record_fzn_setting_setter_ptr(v), bytes,\n\t                  len - (size_t)FZN_SIG_LEN, bytes + len - (size_t)FZN_SIG_LEN))\n\t\treturn FZN_SETTING_ERR_SIGNATURE;",
		"",
		"a setting nobody signed is opened as its named setter's -- sec 540",
	),
	(
		"setting-lengths-account",
		"state/setting.c",
		" || need != len)\n\t\treturn FZN_SETTING_ERR_SHAPE;",
		")\n\t\treturn FZN_SETTING_ERR_SHAPE;",
		"a setting with bytes past its signature is opened -- secs 540, 1342",
	),
	(
		"reply-own-text-after-its-head",
		"messages/reply.c",
		"\tif (text && fzn_message_reply_parse(text, len, answered, &at) && at <= len) {\n",
		"\tif (0 && text && fzn_message_reply_parse(text, len, answered, &at) && at <= len) {\n",
		"a reply carrying a sticker or a file is read whole, and the pack goes ungranted, the file unfetched -- sec 1355",
	),
	(
		"search-view-combo-is-the-hooked-kind",
		"gui/search_view.cpp",
		"m_who = new fzn_combo_box(this);",
		"m_who = new QComboBox(this);",
		"a view's chooser opens Qt's own list, a second window an Android phone under TalkBack aborts on -- sec 1357",
	),
	(
		"search-view-select-chooses-the-row",
		"gui/search_view.cpp",
		"\t\tm_table->setCurrentCell(row, 0);\n",
		"",
		"select then open opens whatever row was current, not the one selected -- sec 1356",
	),
	(
		"read-own-group-line-by-listed-id",
		"node/messages.c",
		"\t\t\t    && find_own(nm, contact, id, own, shared))\n\t\t\t\tmemcpy(id, own, FZN_MESSAGE_ID_LEN);\n",
		"\t\t\t    && find_own(nm, contact, id, own, shared))\n\t\t\t\t;\n",
		"a read at this user's own group line by its listed id sets a position no count reaches, and read lines come back unread -- sec 1354",
	),
	(
		"setting-signs-its-whole-body",
		"state/setting.c",
		"\tif (!sign->sign(sign->ctx, out + wrote - FZN_SIG_LEN, out, wrote - FZN_SIG_LEN))\n",
		"\tif (!sign->sign(sign->ctx, out + wrote - FZN_SIG_LEN, out, wrote - FZN_SIG_LEN - 1u))\n",
		"a setting signed over less than its body: its stated rank, the last byte signed, is anybody's -- secs 728, 1351",
	),
	(
		"setting-writes-its-rank",
		"state/setting.c",
		"\t\tarm[0] = (uint8_t)rank;\n",
		"",
		"a setting issued at admin or root states the host's rank, and is filed lower than its setter wrote -- secs 728, 1351",
	),
	(
		"setting-unvalidated",
		"state/setting.c",
		"\t    || fzn_setting_record_fzn_setting_validate(v) != SITU_OK)\n",
		"\t    )\n",
		"a setting read without the schema's checks: an op neither set nor clear, a rank above a root's, a clear with a value -- secs 808, 1342",
	),
	(
		"rate-zeroed-rows-untouched",
		"node/rate.c",
		"\tr->rows = slots;\n\tr->cap = slots ? cap : 0u;\n}\n",
		"\tr->rows = slots;\n\tr->cap = slots ? cap : 0u;\n\tif (slots && cap)\n\t\tmemset(slots, 0, cap * sizeof(*slots));\n}\n",
		"an idle host makes its whole rate table resident clearing what calloc zeroed -- sec 1343",
	),
	(
		"setting-version-orders",
		"state/setting.c",
		"\tif (a->version != b->version)\n\t\treturn a->version > b->version;",
		"\tif (a->version != b->version)\n\t\treturn a->version < b->version;",
		"an older version of a cell stands over a newer at one rank -- sec 540",
	),
	(
		"settings-rank-in-force-highest",
		"node/settings.c",
		"\tfor (r = (int)FZN_SETTING_RANKS - 1; r >= 0; r--)",
		"\tfor (r = 0; r < (int)FZN_SETTING_RANKS; r++)",
		"a host's own value stands over an admin's -- sec 540",
	),
	(
		"settings-stale-refused",
		"node/settings.c",
		"\t\tif (!fzn_setting_supersedes(&s, &held))\n\t\t\treturn FZN_NODE_SETTINGS_STALE;",
		"",
		"an older setting replayed replaces the newer standing at its rank -- sec 540",
	),
	(
		"settings-write-judged-first",
		"node/settings.c",
		"\tif (fzn_node_apply_rank(ns->apply, ns->id->pubkey, scope, about, &rank) != 1)\n\t\treturn FZN_NODE_SETTINGS_REFUSED;",
		"\trank = FZN_SETTING_RANK_ROOT;",
		"a node writes, and keeps at a root's rank, a setting it may not make -- sec 540",
	),
	(
		"settings-row-is-its-cell",
		"node/settings.c",
		"\t    || !fzn_setting_cell(s, ns->hash, again) || memcmp(again, cell, FZN_SUBJECT_LEN) != 0)",
		"\t    || !fzn_setting_cell(s, ns->hash, again))",
		"a row under another cell's place answers for that cell -- sec 540",
	),
	(
		"apply-setting-signer-is-setter",
		"node/apply.c",
		"\tif (!ap->settings || fzn_setting_open(body, len, ap->sign, &s) != FZN_SETTING_OK\n\t    || !fzn_ct_memeq(s.setter, signer, FZN_PUBKEY_LEN))",
		"\tif (!ap->settings || fzn_setting_open(body, len, ap->sign, &s) != FZN_SETTING_OK)",
		"a setting rides another key's stream and is judged by that key's standing -- sec 540",
	),
	(
		"apply-rank-host-own-cell-only",
		"node/apply.c",
		"\tif (scope == FZN_SCOPE_HOST && fzn_ct_memeq(about, key, FZN_PUBKEY_LEN) && ap->capability",
		"\tif (ap->capability",
		"a member sets the estate's cells, or another host's, at a host's rank -- sec 540",
	),
	(
		"apply-rank-admin-admitted",
		"node/apply.c",
		"\t\tif (i == n\n\t\t    && fzn_revocation_admin_admit(ap->revocations, key, opened, n, ap->root, ap->sign)\n\t\t               == FZN_CHAIN_OK) {",
		"\t\tif (i == n) {",
		"any chain under the admin capability ranks as an admin's, unverified -- sec 540",
	),
	(
		"apply-rank-member-refused",
		"node/apply.c",
		"\tif (!found && ap->capability && fzn_node_apply_chain(ap, key, ap->capability, hops, &n) && n)\n\t\tfound = 1;",
		"",
		"a member's setting it may not make waits for ever, and stops its whole stream -- sec 540",
	),
	(
		"admin-retention-as-setting",
		"node/admin.c",
		"\tif (admin->settings) {\n\t\tint held = 1, legacy;",
		"\tif (0) {\n\t\tint held = 1, legacy;",
		"a rule added on a node with settings stays in its own slot, where no admin's node holds it -- sec 541",
	),
	(
		"admin-retention-remove-older-row",
		"node/admin.c",
		"\t\tlegacy = fzn_log_rules_remove(admin->store, admin->state->hash, &rule)\n\t\t         == FZN_LOG_RULES_OK;",
		"\t\tlegacy = 0;",
		"a rule left in the older slot can no longer be removed once settings are on -- sec 541",
	),
	(
		"admin-retention-list-settings",
		"node/admin.c",
		"\tif (admin->settings\n\t    && (fzn_node_settings_each(admin->settings, collect_rule, &l) != FZN_NODE_SETTINGS_OK",
		"\tif (0\n\t    && (fzn_node_settings_each(admin->settings, collect_rule, &l) != FZN_NODE_SETTINGS_OK",
		"this host's rules kept as settings are missing from its own listing -- sec 541",
	),
	(
		"admin-estate-retention-as-setting",
		"node/admin.c",
		"\tif (admin->settings && admin->settings->estate) {\n\t\tint held = 1;",
		"\tif (0) {\n\t\tint held = 1;",
		"an estate rule goes into the older records rather than the estate's settings -- sec 541",
	),
	(
		"settings-take-rules-out-of-slot",
		"node/settings.c",
		"\t\tif (fzn_log_rules_remove(ns->store, ns->hash, &held[i]) != FZN_LOG_RULES_OK)\n\t\t\treturn FZN_NODE_SETTINGS_BACKEND;\n",
		"",
		"a rule moved into settings stays in the older slot too, twice over -- sec 541",
	),
	(
		"settings-k-root-rank-only",
		"node/settings.c",
		"\t    || rank != FZN_SETTING_RANK_ROOT)\n\t\treturn fallback;\n\tk = count_of(value, len, 255u);",
		"\t    || 0)\n\t\treturn fallback;\n\tk = count_of(value, len, 255u);",
		"an admin sets the estate's k, which is a root's to set -- secs 418, 542",
	),
	(
		"settings-k-in-range",
		"node/settings.c",
		"\treturn k ? (uint8_t)k : fallback;",
		"\treturn (uint8_t)k;",
		"a k of 0 or past 255 is put in force -- sec 542",
	),
	(
		"admin-set-quorum-root-only",
		"node/admin.c",
		"\t\t    || rank != FZN_SETTING_RANK_ROOT)\n\t\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"the estate's k is a root's to set\");",
		"\t\t    && 0)\n\t\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR, \"the estate's k is a root's to set\");",
		"a node that is no root writes the estate's k -- secs 418, 542",
	),
	(
		"admin-remote-needs-setting-on",
		"node/admin.c",
		"\t    || fzn_schema_flag(value, len) != 1)\n\t\treturn 0;",
		"\t    )\n\t\treturn 0;",
		"a node set to take no remote verbs takes them anyway -- sec 543",
	),
	(
		"admin-remote-needs-standing",
		"node/admin.c",
		"\treturn fzn_node_apply_rank(admin->settings->apply, sender, FZN_SCOPE_HOST, admin->id->pubkey,\n\t                           &rank)\n\t               == 1\n\t       && rank >= FZN_SETTING_RANK_ADMIN;",
		"\t(void)rank;\n\treturn 1;",
		"any member runs every verb remotely, not only an admin or a root -- sec 543",
	),
	(
		"admin-remote-logs-verb-only",
		"node/admin.c",
		"\t\t\tadmin->remote_ran(admin->remote_ran_ctx, req->sender, line, said);",
		"\t\t\tadmin->remote_ran(admin->remote_ran_ctx, req->sender, line, line_len);",
		"a remote verb's whole line, a key or a secret in it, goes to the log -- sec 543",
	),
	(
		"apply-grant-kept",
		"node/apply.c",
		"\tif (!grant_row(ap, body, row)\n\t    || !ap->store->save(ap->store->ctx, FZN_PERSIST_GRANT, row, body, FZN_HOP_LEN)) {",
		"\tif (0) {",
		"a grant lives only in memory, so a cut journal leaves no chain to rebuild -- sec 545",
	),
	(
		"apply-grant-row-is-its-hop",
		"node/apply.c",
		"\t    || len != FZN_HOP_LEN || !grant_row(w->ap, hop, again)\n\t    || memcmp(again, row, FZN_PUBKEY_LEN) != 0) {",
		"\t    || len != FZN_HOP_LEN) {",
		"a hop filed under another's place is loaded as a grant -- sec 545",
	),
	(
		"journal-spine-id-is-checked",
		"node/journal.c",
		"\t\t\tmemcpy(got, entry, sizeof(got));",
		"\t\t\tmemcpy(got, want, sizeof(got));",
		"a spine entry edited underneath is walked through as if its id chained -- sec 546",
	),
	(
		"journal-spine-keeps-the-predecessor",
		"node/journal.c",
		"\tmemcpy(entry + FZN_RECORD_ID_LEN, fzn_record_prev(rec), FZN_RECORD_ID_LEN);",
		"\tmemcpy(entry + FZN_RECORD_ID_LEN, entry, FZN_RECORD_ID_LEN);",
		"the spine keeps no predecessor, so no walk passes a cut record -- sec 546",
	),
	(
		"journal-spine-entry-per-seq",
		"node/journal.c",
		"\tmemcpy(bytes + ((size_t)((seq - 1u) % SPINE_CHUNK) * SPINE_ENTRY), entry, SPINE_ENTRY);",
		"\tmemcpy(bytes, entry, SPINE_ENTRY);",
		"every kept entry lands on the row's first, so a cut stream answers for one record -- sec 546",
	),
	(
		"journal-follow-from-the-base",
		"node/journal.c",
		"\tbase = base_get(nj, key, stream, below);\n\tjerr = fzn_journal_anchor(",
		"\tbase = 1u;\n\tjerr = fzn_journal_anchor(",
		"a stream cut below its base is read from 1, stops at the hole, and reads as empty -- sec 547",
	),
	(
		"journal-base-is-the-head",
		"node/journal.c",
		"\t\tmemcpy(e->head, below, sizeof(below));\n\t\te->has_head = 1;",
		"\t\tmemcpy(e->head, below, sizeof(below));\n\t\te->has_head = 0;",
		"the first record held past a cut is taken on its word, whatever it names below it -- sec 547",
	),
	(
		"journal-cut-counts-as-applied",
		"node/journal.c",
		"\t\tif (fzn_journal_confirm(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)",
		"\t\tif (0)",
		"what was cut is left unapplied, so apply reads records the store no longer holds -- sec 547",
	),
	(
		"journal-base-never-moves-down",
		"node/journal.c",
		"\t    || !(e = entry_of(nj, key, stream)) || base <= base_get(nj, key, stream, below)",
		"\t    || !(e = entry_of(nj, key, stream)) || (base_get(nj, key, stream, below), base < 2u)",
		"a base moves back below records already cut, and a reader starts in a hole -- sec 547",
	),
	(
		"journal-base-within-what-is-held",
		"node/journal.c",
		"\t    || base - 1u > e->received)\n\t\treturn FZN_NODE_JOURNAL_MALFORMED;",
		"\t    || 0)\n\t\treturn FZN_NODE_JOURNAL_MALFORMED;",
		"a base past what this journal received is attempted -- sec 547",
	),
	(
		"exchange-counts-a-peer-cut-below",
		"record/exchange.c",
		"\t\t}\n\t\ttally->missing++;\n\t\treturn 0;",
		"\t\t}\n\t\treturn 0;",
		"a peer that no longer holds what this host lacks goes unremarked, and the stream stalls silently -- sec 547",
	),
	(
		"record-store-cut-refuses-an-empty-range",
		"record/store.c",
		"\tif (!store || !store->ops || !store->ops->cut || !issuer || from == 0u || below <= from)",
		"\tif (!store || !store->ops || !store->ops->cut || !issuer || from == 0u)",
		"a cut of nothing reaches the backend and is reported as the store failing -- sec 548",
	),
	(
		"store-file-cut-zeroes-each-slot",
		"record/store_file.c",
		"\t\tif (pwrite(fd, zero, sizeof(zero), (off_t)((seq - 1u) * SLOT)) != (ssize_t)sizeof(zero))\n\t\t\treturn 0;\n",
		"\t\t(void)zero;\n",
		"a system that cannot punch keeps every cut record readable; only the build without the punch sees it -- sec 563",
	),
	(
		'buckets-drop-marks-gone',
		'node/buckets.c',
		'\t    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, gone, sizeof(gone)))\n\t\treturn FZN_BUCKETS_BACKEND;',
		'\t    || 0)\n\t\treturn FZN_BUCKETS_BACKEND;',
		"a month this node's rules let go is taken back from the next peer that holds it -- sec 564",
	),
	(
		'buckets-add-refuses-gone',
		'node/buckets.c',
		'\tif (fzn_buckets_gone(b, kind, subject, month))\n\t\treturn FZN_BUCKETS_GONE;\n\t/* TAKEN AND INDEXED',
		'\t/* TAKEN AND INDEXED',
		'an item of a month let go is kept again by whoever files it -- sec 564',
	),
	(
		'buckets-add-finds-the-last-counted',
		'node/buckets.c',
		'\t\tindexed = memcmp(chunk + last * FZN_BUCKETS_ID_LEN, id, FZN_BUCKETS_ID_LEN) == 0;',
		'\t\tindexed = 0;',
		'an item whose taking crashed after its count is counted twice, and its bucket never agrees again -- sec 564',
	),
	(
		'reconcile-bucket-item-is-its-id',
		'node/reconcile.c',
		'\t\t\tif (memcmp(id, ids[i], sizeof(id)) != 0) {',
		'\t\t\tif (0) {',
		"a peer's changed bytes are filed as the item asked for -- sec 564",
	),
	(
		'reconcile-bucket-passes-gone',
		'node/reconcile.c',
		'\t\t\tif (fzn_buckets_gone(b, kind, page[i].subject, page[i].month)) {\n\t\t\t\ttally->passed++;',
		'\t\t\tif (0) {\n\t\t\t\ttally->passed++;',
		'a month let go here is fetched from every peer every round -- sec 564',
	),
	(
		'reconcile-bucket-agreeing-is-skipped',
		'node/reconcile.c',
		'\t\t\tif (mine.count == page[i].count\n\t\t\t    && memcmp(mine.digest, page[i].digest, FZN_BUCKETS_ID_LEN) == 0)\n\t\t\t\tcontinue;\n',
		'',
		"every bucket's ids are listed every round, agreeing or not -- sec 564",
	),
	(
		'messages-file-verifies-each-record',
		'messages/messages.c',
		'\t\tif (fzn_record_verify(rec[i], m->sign) != FZN_RECORD_OK\n\t\t    || memcmp(fzn_record_issuer(rec[i]), device, FZN_PUBKEY_LEN) != 0',
		'\t\tif (0\n\t\t    || memcmp(fzn_record_issuer(rec[i]), device, FZN_PUBKEY_LEN) != 0',
		"a line a peer altered is filed as its writer's -- sec 564",
	),
	(
		'messages-file-only-the-user-s-devices',
		'messages/messages.c',
		'\tif (!is_device(m, device) || seq < parts)',
		'\tif (seq < parts)',
		"a line signed by a device not the user's is filed into a conversation -- sec 564",
	),
	(
		'node-messages-file-under-its-bucket',
		'node/messages.c',
		'\tif (err == FZN_MESSAGES_OK\n\t    && (!same_key(its_contact, contact) || its_epoch != epoch))',
		'\tif (0 && err == FZN_MESSAGES_OK\n\t    && (!same_key(its_contact, contact) || its_epoch != epoch))',
		'an item offered under another month is answered as filed there -- sec 564',
	),
	(
		'node-messages-file-not-into-gone',
		'node/messages.c',
		'\tif (fzn_buckets_gone(&nm->buckets, FZN_BUCKETS_MESSAGES, contact, epoch))\n\t\treturn FZN_MESSAGES_ERR_GONE;\n',
		'',
		"a trimmed month's line is filed again and its key asked for -- sec 564",
	),
	(
		'node-messages-delivery-length-exact',
		'node/messages.c',
		'\t\t    || need != request_len)',
		'\t\t    || need > request_len)',
		"a contact's delivery with bytes past its text is filed as a line; delivery_fuzz's property 2 -- sec 731",
	),
	(
		'node-messages-delivery-text-where-it-is',
		'node/messages.c',
		'\t\ttext = fzn_deliver_wire_fzn_message_deliver_text_ptr(v);',
		'\t\ttext = fzn_deliver_wire_fzn_message_deliver_text_ptr(v) - 1;',
		"a delivered line is filed with a byte of its header for text; delivery_fuzz's property 1 -- sec 731",
	),
	(
		'node-messages-delivered-echoes-the-id',
		'node/messages.c',
		'FZN_NODE_MESSAGES_DELIVERED, id, outcome, &wrote)',
		'FZN_NODE_MESSAGES_DELIVERED, contact, outcome, &wrote)',
		"a delivery is answered for no line, so its sender never learns it was held; delivery_fuzz's property 1 -- sec 731",
	),
	(
		'messages-line-aad-binds-the-time',
		'messages/line.c',
		'\tfzn_put_be64(out + at, stime);\n\tfzn_put_be32(out + at + 8u, epoch);',
		'\tfzn_put_be64(out + at, 0);\n\tfzn_put_be32(out + at + 8u, epoch);',
		"a line's sender time can be rewritten and the part still opens; line_fuzz's property 3 -- sec 731",
	),
	(
		'messages-line-aad-binds-the-contact',
		'messages/line.c',
		'\tmemcpy(out + at, contact, FZN_PUBKEY_LEN);\n\tat += FZN_PUBKEY_LEN;\n\tout[at++] = direction;',
		'\tmemset(out + at, 0, FZN_PUBKEY_LEN);\n\tat += FZN_PUBKEY_LEN;\n\tout[at++] = direction;',
		"a line sealed for one conversation opens in another; line_fuzz's property 2 -- sec 731",
	),
	(
		'messages-line-first-of-two-is-full',
		'messages/line.c',
		'\t    || (out->parts == 2u && out->part == 0u && text_len != FZN_MESSAGE_PART_MAX)',
		'\t    || 0',
		"a text's parts tile it more than one way, two encodings of a line; line_fuzz's property 4 -- sec 731",
	),
	(
		'messages-position-length-exact',
		'messages/line.c',
		'\t\tif (!(body) || (len) != (want))',
		'\t\tif (!(body) || (len) < (want))',
		"a read position, a seen, a mark or a call with bytes past its end reads -- READ_FIXED is all four's since sec 1380; line_fuzz's property 4 -- secs 731, 1380",
	),
	(
		'messages-mark-state-known',
		'messages/line.c',
		'\t\t    || fzn_line_record_fzn_message_##kind##_validate(v) != SITU_OK)',
		'\t\t    || 0)',
		"a mark of a state no version writes reads as a line's state, and any fixed record outside its schema reads -- READ_FIXED since sec 1380; line_fuzz's property 4 -- secs 731, 1380",
	),
	(
		'node-messages-give-as-the-giver',
		'node/messages.c',
		'\t\t                             fzn_keys_wire_fzn_message_key_given_epoch_get(e), sender,',
		'\t\t                             fzn_keys_wire_fzn_message_key_given_epoch_get(e), nm->m.issuer,',
		"a member's gift is filed under this host's own device, so its lines open under the giver's key; keys_fuzz's property 1 -- sec 731",
	),
	(
		'messages-key-first-held-stands',
		'messages/messages.c',
		'\tif (key_of(m, contact, epoch, device, held)) {\n\t\tsame =',
		'\tif (0 && key_of(m, contact, epoch, device, held)) {\n\t\tsame =',
		"a gift replaces a key held, so a lying member swaps a month's key for its own; keys_fuzz's property 1 -- sec 731",
	),
	(
		'node-messages-want-length-exact',
		'node/messages.c',
		'\t    || need != request_len)\n\t\treturn 0;\n\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);\n\tif (fzn_keys_wire_fzn_message_keys_want_view(',
		'\t    || need > request_len)\n\t\treturn 0;\n\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);\n\tif (fzn_keys_wire_fzn_message_keys_want_view(',
		"a WANT with bytes past its entries is answered; keys_fuzz's property 4 -- sec 731",
	),
	(
		'node-messages-want-only-held',
		'node/messages.c',
		'\t\tis_held[i] = fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)i, &e) == SITU_OK\n\t\t             && fzn_messages_key_get(',
		'\t\tis_held[i] = fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)i, &e) == SITU_OK\n\t\t             || fzn_messages_key_get(',
		"a WANT is answered for keys not held, with whatever the reply held before; keys_fuzz's property 3 -- sec 731",
	),
	(
		'node-messages-give-at-most-per',
		'node/messages.c',
		'\t    || fzn_keys_wire_fzn_message_keys_give_validate(v) != SITU_OK)\n',
		'\t    || 0)\n',
		"a GIVE of more entries than a batch holds is taken; keys_fuzz's property 4 -- sec 731",
	),
	(
		'log-gather-says-denied',
		'log/gather.c',
		'\treturn len >= FZN_STATUS_HEAD_LEN && reply[0] == FZN_CMD_STATUS\n',
		'\treturn 0 && len >= FZN_STATUS_HEAD_LEN && reply[0] == FZN_CMD_STATUS\n',
		"a host's refusal to be gathered reads as a reply that is no page, and the gatherer is not told why -- sec 735",
	),
	(
		'node-replies-match-the-bytes',
		'node/replies.c',
		'\t\t    && memcmp(k->digest, digest, sizeof(digest)) == 0) {\n',
		'\t\t    ) {\n',
		"a request of other bytes under a kept message number is answered another request's reply; replies_test -- sec 737",
	),
	(
		'node-replies-expire',
		'node/replies.c',
		'\twhile (r->n && (now < r->kept[0].at || now - r->kept[0].at > r->ttl_s))\n',
		'\twhile (0 && r->n && (now < r->kept[0].at || now - r->kept[0].at > r->ttl_s))\n',
		'a kept reply answers a request long after, a host started again answered from its last run; replies_test -- sec 737',
	),
	(
		'node-replies-bounded-in-bytes',
		'node/replies.c',
		'\t    || reply_len > r->bytes_max)\n\t\treturn;\n',
		'\t    )\n\t\treturn;\n',
		'a reply larger than the whole bound is kept, past what the node set aside; replies_test -- sec 737',
	),
	(
		'node-serve-answers-a-resend-once',
		'node/serve.c',
		'\tif (state->replies\n\t    && (kept = fzn_node_replies_find(',
		'\tif (0 && state->replies\n\t    && (kept = fzn_node_replies_find(',
		'a resent request runs its handler again, a write acted on twice; pair_test -- sec 737',
	),
	(
		'node-caller-resends',
		'node/caller.c',
		'\t\terr = send_as(caller, payload, payload_len, expires_at, msg);\n\t\tif (err != FZN_CALLER_OK)\n\t\t\treturn err;\n\t\tresends++;\n',
		'\t\terr = FZN_CALLER_OK;\n\t\tif (err != FZN_CALLER_OK)\n\t\t\treturn err;\n\t\tresends++;\n',
		'a lost request is never sent again, and one lost datagram costs the whole wait; pair_test -- sec 737',
	),
	(
		'node-asks-resend',
		'node/asks.c',
		'\tpolicy.retries = resends ? SITU_REPLY_TO_RETRIES : 0u;\n',
		'\tpolicy.retries = 0u;\n',
		"an ask the loop awaits is never sent again, and a round's lost request costs its whole wait; pair_test -- sec 737",
	),
	(
		'fuzznetd-contact-numbered-on',
		'node/daemon.c',
		"\t\t\t\tfzn_caller_carry(&ct->pt.caller, numbering);\n",
		"\t\t\t\t(void)numbering;\n",
		"a contact target's caller, built again each round on the same keys, numbers on from "
		"last round's; no unit test reaches it, and no live test has contacts at loss -- sec 737",
	),
	(
		'caller-takes-no-hello-for-an-answer',
		'node/caller.c',
		"\t\tif (opened.kind == FZN_KIND_NOP || !no_capability(opened.capability)) {\n",
		"\t\tif (0 || !no_capability(opened.capability)) {\n",
		"a hello reaching a caller is no answer; taken, its empty payload is refused by "
		"reassembly and ends a blocking wait; pair_test -- sec 737",
	),
	(
		'caller-takes-no-request-for-an-answer',
		'node/caller.c',
		"\t\tif (opened.kind == FZN_KIND_NOP || !no_capability(opened.capability)) {\n",
		"\t\tif (opened.kind == FZN_KIND_NOP || 0) {\n",
		"the peer's own request reaching a caller is no answer; taken, one under the awaited "
		"number is that wait's answer; pair_test -- sec 737",
	),
	(
		'caller-carry-numbers-on',
		'node/caller.c',
		"\tto->next_msg = from->next_msg;\n",
		"\t(void)from->next_msg;\n",
		"a caller built again and carried numbers on from the old one; from 0, a late reply to "
		"the old caller's message takes the place of the new one's answer; pair_test -- sec 737",
	),
	(
		'fuzznetd-sibling-numbered-on',
		'node/daemon.c',
		"\t\t\t\tfzn_caller_carry(&pt->caller, &carried[t].numbering);\n",
		"\t\t\t\t(void)carried[t].numbering;\n",
		"a sibling's caller, built again each round, numbers on from last round's; "
		"live_estate --loss --keep-passed only, by its refusals, no unit test reaches it -- sec 737",
	),
	(
		'caller-settles-an-answered-message',
		'node/caller.c',
		"\t\tsettle(caller, opened.msg);\n",
		"\t\t(void)opened.msg;\n",
		"a message answered is settled, so a late piece of a kept reply sent again is dropped; "
		"taken, it starts a partial that holds a one-slot table's slot; pair_test -- sec 737",
	),
	(
		'caller-drops-a-late-piece',
		'node/caller.c',
		"\t\tif (forgotten(caller, opened.msg, 0)) {\n",
		"\t\tif (0 && forgotten(caller, opened.msg, 0)) {\n",
		"a late piece of a message given up on is dropped before reassembly; taken, it holds "
		"a one-slot table's slot and the next reply from that peer is refused; pair_test -- "
		"sec 737",
	),
	(
		'caller-sent-again-is-awaited-again',
		'node/caller.c',
		"\t/* ASKED AGAIN, so awaited again, sec 737. */\n\t(void)forgotten(caller, msg, 1);\n",
		"\t/* ASKED AGAIN, so awaited again, sec 737. */\n\t(void)(0 && forgotten(caller, msg, 1));\n",
		"a message given up on and sent again is awaited again; left forgotten, its answer to "
		"a loop's wait is dropped as late; pair_test -- sec 737",
	),
	(
		'caller-waited-again-is-awaited-again',
		'node/caller.c',
		"\tif (!any)\n\t\t(void)forgotten(caller, *msg, 1);\n",
		"\tif (0 && !any)\n\t\t(void)forgotten(caller, *msg, 1);\n",
		"a message given up on and waited for again is awaited again; left forgotten, its "
		"answer is dropped as late; pair_test -- sec 737",
	),
	(
		'caller-reasm-told-the-time',
		'node/caller.c',
		"\t\t                        in_our_terms(caller, opened.expires_at), wall_s(), &done);\n",
		"\t\t                        in_our_terms(caller, opened.expires_at), 0u * wall_s(), &done);\n",
		"a partial left in a caller's one-slot table ages out; told 0 as the time it never "
		"does, and every later reply from that peer is refused at quota; pair_test -- sec 737",
	),
	(
		'node-apply-parks-a-vote-before-its-admin',
		'node/apply.c',
		"\tif (tried && admin_absent && (item == 'r') && ap->settings && !judging_parked)\n",
		"\tif (0 && tried && admin_absent && (item == 'r') && ap->settings && !judging_parked)\n",
		"a vote cast before its voter's admin grant is refused once and never counts; apply_test -- sec 737",
	),
	(
		'fuzznetd-recv-answering-resends',
		'node/daemon.c',
		'\t\tif (fzn_caller_resend(caller, request, request_len, expires_at, msg) != FZN_CALLER_OK)\n\t\t\tbreak;\n\t\tresends++;\n',
		'\t\tbreak;\n\t\tresends++;\n',
		"a peer's lost request is never resent, and the peer is passed over for the round; live_erasure --loss only, no unit test reaches it -- sec 737",
	),
	(
		'messages-index-append-past-a-cut',
		'messages/messages.c',
		'\t        || len < in_chunk * ENTRY_LEN))\n',
		'\t        || len != in_chunk * ENTRY_LEN))\n',
		'a conversation whose index entry was saved and its count not stops taking lines for good; test_a_line_cut_at_every_save -- sec 733',
	),
	(
		'messages-alls-append-past-a-cut',
		'messages/messages.c',
		'\t        || len < in_chunk * ALL_ENTRY_LEN))\n',
		'\t        || len != in_chunk * ALL_ENTRY_LEN))\n',
		"every line's order, its entry saved and its count not, stops taking lines for good; test_a_line_cut_at_every_save -- sec 733",
	),
	(
		'messages-conversations-append-past-a-cut',
		'messages/messages.c',
		'\t        || len < in_chunk * FZN_PUBKEY_LEN))\n',
		'\t        || len != in_chunk * FZN_PUBKEY_LEN))\n',
		'the list of conversations, its entry saved and its count not, refuses every new conversation; test_a_line_cut_at_every_save -- sec 733',
	),
	(
		'node-contact-card-text-uppercase',
		'node/contact_card.c',
		"\tif (c >= '2' && c <= '7')\n\t\treturn 26 + (c - '2');\n",
		"\tif (c >= '2' && c <= '7')\n\t\treturn 26 + (c - '2');\n\tif (c >= 'a' && c <= 'z')\n\t\treturn c - 'a';\n",
		"a card's text read in lowercase too, so two strings name one card; card_fuzz's property 2 -- sec 731",
	),
	(
		'messages-absorb-replays-waits',
		'messages/messages.c',
		'\tif (seen && !waits_replay(m, seen, ctx))',
		'\tif (0 && seen && !waits_replay(m, seen, ctx))',
		"after a restart a reconciled line's key is never asked for, and it stays a shell -- sec 564",
	),
	(
		'messages-trim-drops-items',
		'messages/messages.c',
		'\t    || (m->items && m->items->drop && !m->items->drop(m->items->ctx, contact, epoch)))',
		'\t    || 0)',
		"a trimmed month's signed lines are still handed to every device that asks -- sec 564",
	),
	(
		'messages-absorb-keeps-items',
		'messages/messages.c',
		'\t\t\t           || (held && !item_keep(m, contact, p.epoch, device, seq, p.parts))\n',
		'',
		'a line absorbed from the journal is never handed on once the journal is cut -- sec 564',
	),
	(
		'messages-write-keeps-item',
		'messages/messages.c',
		'\t        || !item_keep(m, contact, epoch, m->issuer, own_head(m), (uint8_t)parts)\n',
		'',
		"a device's own lines are handed on by nobody once its journal is cut -- sec 564",
	),
	(
		'messages-backfill-runs-once',
		'messages/messages.c',
		'load_number(m, "itemsbf", NOBODY) == 1u',
		'load_number(m, "itemsbf", NOBODY) == 2u',
		"every start walks every device's journal again for items it already keeps -- sec 564",
	),
	(
		'retain-policy-keep-wins',
		'log/retain.c',
		'\t\tif (!rules[i].drop)\n\t\t\treturn 0;\n\t\tdrop = 1;',
		'\t\tdrop = 1;',
		'a host whose rules say both drop and keep drops: keep no longer wins -- sec 566',
	),
	(
		'retain-policy-is-no-limit-rule',
		'log/retain.c',
		'\tif (r->drop)\n\t\treturn 0;',
		'',
		'a prune or keep rule carrying a drop is written as a rule it is not -- sec 566',
	),
	(
		'retain-marks-drop-policy-prunes',
		'log/retain.c',
		': (pruned || drops ? FZN_RETAIN_MARK_PRUNED : 0u))',
		': (pruned ? FZN_RETAIN_MARK_PRUNED : 0u))',
		'a log under a drop policy keeps everything -- sec 566',
	),
	(
		'retain-copies-take-the-log-policy',
		'log/retain.c',
		'\t\tif (in[i].data == FZN_RETAIN_LOG\n\t\t    && ((in[i].copy && !in[i].archived) || in[i].kind == FZN_RETAIN_POLICY)',
		'\t\tif (in[i].data == FZN_RETAIN_LOG\n\t\t    && ((in[i].copy && !in[i].archived))',
		"a log policy reaches this node's own log and not the copies it keeps -- sec 566",
	),
	(
		'retain-sources-take-the-log-policy',
		'log/retain.c',
		'\t\tif ((in[i].copy || in[i].kind == FZN_RETAIN_POLICY)',
		'\t\tif ((in[i].copy)',
		"a log policy reaches no source's copies -- sec 566",
	),
	(
		'messages-trim-drop-policy-holds-only-kept',
		"messages/messages.c",
		"\t\tif (kept || (!pruned && !drops))\n",
		"\t\tif (kept || !pruned)\n",
		'a drop policy beside other rules trims nothing they do not prune -- sec 566',
	),
	(
		'messages-trim-policy-alone-reaches',
		"messages/messages.c",
		"\tif (!any && !drops)\n\t\treturn FZN_MESSAGES_OK;\n\t/* NEWEST FIRST: a line goes",
		"\tif (!any)\n\t\treturn FZN_MESSAGES_OK;\n\t/* NEWEST FIRST: a line goes",
		'a drop policy alone trims no conversation -- sec 566',
	),
	(
		'messages-wanted-counts-what-is-newer',
		'messages/messages.c',
		'\t\tif (e.epoch <= epoch)\n\t\t\tcontinue;\n',
		'\t\tif (1)\n\t\t\tcontinue;\n',
		'a month past a count is fetched every round and trimmed every hour -- sec 566',
	),
	(
		'messages-wanted-not-a-gone-month',
		'messages/messages.c',
		'\tif (is_gone(m, contact, epoch))\n\t\treturn FZN_MESSAGES_OK;\n\t*wanted = 1;',
		'\t*wanted = 1;',
		'a month trimmed here is wanted again -- sec 566',
	),
	(
		'messages-wanted-the-current-month',
		'messages/messages.c',
		'\tif (epoch >= fzn_message_epoch_of(now_ms))\n\t\treturn FZN_MESSAGES_OK;',
		'\tif (0)\n\t\treturn FZN_MESSAGES_OK;',
		'under a drop policy the current month is not fetched, though the trim never takes it -- sec 566',
	),
	(
		'messages-wanted-under-drop',
		'messages/messages.c',
		'\t*wanted = kept || (!pruned && !drops);',
		'\t*wanted = kept || !pruned;',
		'a drop policy fetches months it would trim at once -- sec 566',
	),
	(
		'apply-holds-a-chain-verified-now',
		'node/apply.c',
		'\t       || (fzn_node_apply_chain(ap, key, capability, hops, &n)\n\t           && chain_proves(ap, key, (const uint8_t (*)[FZN_HOP_LEN])hops, n, capability));',
		'\t       || (fzn_node_apply_chain(ap, key, capability, hops, &n));',
		'an expired or revoked grant of the retention capability is still served everything -- sec 567',
	),
	(
		'reconcile-gate-filters-the-listing',
		'node/reconcile.c',
		'\tif (n != COUNT_FULL && gate) {',
		'\tif (0) {',
		'a caller without the retention capability is listed every bucket and takes them -- sec 567',
	),
	(
		'reconcile-gate-bars-ids',
		'node/reconcile.c',
		'\tif (served(gate, kind, subject)\n',
		'\tif (1\n',
		'a caller names a barred bucket and is given its ids -- sec 567',
	),
	(
		'reconcile-gate-bars-items',
		'node/reconcile.c',
		'\tif (err != FZN_BUCKETS_ABSENT && !served(gate, kind, subject)\n'
		'\t    && !(gate && gate->serves_item && gate->serves_item(gate->ctx, (fzn_buckets_kind_t)kind, subject, id)))\n'
		'\t\tlen = 0;\n',
		'',
		'a caller asking a barred item by its id is handed it -- sec 567',
	),
	(
		'admin-grant-retention-grants-retention',
		'node/admin.c',
		'\t                           &admin->state->config.retention_capability, grantee,',
		'\t                           &admin->state->config.admin_capability, grantee,',
		'`grant retention` hands out admin -- sec 567',
	),
	(
		'reconcile-put-is-its-id',
		'node/reconcile.c',
		'\tif (!fzn_buckets_id(srv->hash, st->bytes, st->total, got)\n\t    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0) {',
		'\tif (0) {',
		'a pushed item with a changed byte is filed as the one named -- sec 569',
	),
	(
		'reconcile-put-judged-before-bytes',
		'node/reconcile.c',
		'\t\tif (fzn_buckets_gone(&b, (fzn_buckets_kind_t)kind, subject, month)\n\t\t    || (taker->wanted && !taker->wanted(taker->ctx, subject, month)))',
		'\t\tif (0)',
		'a month let go, or one the rules would not hold, is taken from a pusher -- sec 569',
	),
	(
		'reconcile-push-sends-only-what-is-lacked',
		'node/reconcile.c',
		'\t\t\t\tif (n_ids && bsearch(ids[j], peer_ids, n_ids, FZN_BUCKETS_ID_LEN, by_id))\n\t\t\t\t\tcontinue;\n',
		'',
		'a push offers the peer every item, held or not -- sec 569',
	),
	(
		'reconcile-push-agreeing-is-skipped',
		'node/reconcile.c',
		'\t\tif (theirs && theirs->count == k->count\n\t\t    && memcmp(theirs->digest, k->digest, FZN_BUCKETS_ID_LEN) == 0)\n\t\t\tcontinue;\n',
		'',
		"every bucket's ids are listed by every push, agreeing or not -- sec 569",
	),
	(
		'reconcile-push-asks-before-bytes',
		'node/reconcile.c',
		'\t\tif (asking)\n\t\t\tn = 0u;\n',
		'',
		'a push spends a piece on an item the peer will not take, and resends what it holds -- sec 569',
	),
	(
		'node-messages-pushed-owes-own-key',
		'node/messages.c',
		'\tmemset(key, 0, sizeof(key));\n\tnote_key(nm, nm->gives, &nm->n_gives, contact, epoch, device);',
		'\tmemset(key, 0, sizeof(key));',
		'a line pushed to a peer stays a shell there: its key is never given -- sec 569',
	),
	(
		'buckets-a-ref-is-no-row-item',
		'node/buckets.c',
		'\tif (what == 2)\n\t\treturn FZN_BUCKETS_LARGE;\n',
		'',
		"a ref row's bytes are served as if they were the item -- sec 570",
	),
	(
		'reconcile-serves-large-through-its-kind',
		'node/reconcile.c',
		'\t\tlen = (size_t)size;\n\t}\n\tif (err != FZN_BUCKETS_ABSENT',
		'\t\tlen = 0;\n\t}\n\tif (err != FZN_BUCKETS_ABSENT',
		'an item its kind keeps is served as not held -- sec 570',
	),
	(
		'reconcile-fetch-large-needs-its-kind',
		'node/reconcile.c',
		'\t\t\tif (*is_large && (!filer->stage || !filer->finish)) {',
		'\t\t\tif (0) {',
		"a kind with no large hooks is handed a large item's pieces -- sec 570",
	),
	(
		'reconcile-push-large-through-its-kind',
		'node/reconcile.c',
		'\t\tlen = (size_t)size;\n\t\tlarge = 1;',
		'\t\tlen = (size_t)size;\n\t\tlarge = 0;',
		'a large item is pushed from a row that does not hold it -- sec 570',
	),
	(
		'log-buckets-kept-only-signed-by-its-subject',
		'node/log_buckets.c',
		'\tif (err != FZN_LOG_PACK_OK || !is_signed || memcmp(key, subject, 32u) != 0) {',
		'\tif (err != FZN_LOG_PACK_OK) {',
		"a segment signed by another key, or unsigned, is kept as the host's copy -- sec 571",
	),
	(
		'log-buckets-kept-under-its-month',
		'node/log_buckets.c',
		' || fzn_message_epoch_of(closed / 1000u) != month)',
		')',
		'a segment offered under another month is kept, and its bucket never agrees -- sec 571',
	),
	(
		'log-buckets-finish-checks-its-id',
		'node/log_buckets.c',
		'\t    || !fzn_buckets_id(lb->hash, lb->staging, lb->staged, got)\n\t    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0)\n\t\treturn FZN_NODE_APPLY_REFUSED;\n\tlb->staged = 0;',
		'\t    )\n\t\treturn FZN_NODE_APPLY_REFUSED;\n\tlb->staged = 0;',
		'a segment renamed in flight is kept under the new name -- sec 571',
	),
	(
		'log-buckets-copy-rules-asked',
		'node/log_buckets.c',
		'\tn = fzn_retain_select_source(lb->copy_rules, lb->n_copy, subject, source);',
		'\tn = 0;',
		'copies are fetched whatever the copy rules say -- sec 571',
	),
	(
		'buckets-let-go-is-served-as-not-held',
		'node/buckets.c',
		'\tif (!what || what == 3 || r.indexed != 1u)\n\t\treturn FZN_BUCKETS_ABSENT;',
		'\tif (!what || r.indexed != 1u)\n\t\treturn FZN_BUCKETS_ABSENT;',
		'an item let go is still served, from a row that holds no item -- sec 572',
	),
	(
		'buckets-let-go-writes-the-tombstone',
		'node/buckets.c',
		'\treturn item_save(b, kind, id, gone, L_LEN) ? FZN_BUCKETS_OK : FZN_BUCKETS_BACKEND;',
		'\treturn FZN_BUCKETS_OK;',
		'an item let go is still held and served -- sec 572',
	),
	(
		'log-buckets-scan-lets-the-repacked-go',
		'node/log_buckets.c',
		'\t\t\tgone = fzn_buckets_let_go(lb->b, FZN_BUCKETS_LOGS, id);',
		'\t\t\tgone = FZN_BUCKETS_OK;',
		"a repacked segment's old id names a file that no longer hashes to it, refused by every peer -- sec 572",
	),
	(
		'log-buckets-sweep-lets-the-removed-go',
		'node/log_buckets.c',
		'\t\t\t\tif (fzn_buckets_let_go(lb->b, FZN_BUCKETS_LOGS, ids[i]) != FZN_BUCKETS_OK)',
		'\t\t\t\tif (0)',
		'a segment the rules removed is still listed by a ref that reads nothing -- sec 572',
	),
	(
		'buckets-let-go-is-restored-by-its-kind',
		'node/buckets.c',
		'\t\tset_indexed(row_bytes, row_len, 1u);\n\t\tif (!item_save(b, kind, id, row_bytes, row_len))\n\t\t\treturn FZN_BUCKETS_BACKEND;\n\t\tif (added)\n\t\t\t*added = 1;\n\t\treturn FZN_BUCKETS_OK;',
		'\t\tif (added)\n\t\t\t*added = 1;\n\t\treturn FZN_BUCKETS_OK;',
		"a log directory moved away and back leaves this host's own segments served as not held for good -- sec 572",
	),
	(
		'copy-name-is-a-packed-segment-s',
		'log/copy.c',
		'strcmp(name + n - 8u, ".log.zst") != 0',
		'0',
		'a file that is no packed segment is read as one, kept or served -- secs 483, 573',
	),
	(
		'copy-name-time-is-digits',
		'log/copy.c',
		"\t\tif (*t < '0' || *t > '9' || v > (UINT64_MAX - 9u) / 10u)",
		'\t\tif (v > (UINT64_MAX - 9u) / 10u)',
		'a segment whose time is not a number reads as closed at a made-up time -- secs 483, 573',
	),
	(
		"relay-refused-when-off",
		'node/relay.c',
		"\tif (!enabled)\n\t\treturn \"this host relays nothing\";",
		"\tif (0)\n\t\treturn \"this host relays nothing\";",
		"a host with relaying switched off relays for anyone -- sec 762",
	),
	(
		"relay-only-for-estate-and-contacts",
		'node/relay.c',
		"\tif (!asker || (!asker->member && !asker->contact))",
		"\tif (!asker)",
		"a host neither of the estate nor a contact's has frames relayed -- sec 762",
	),
	(
		"relay-one-hop-only",
		'node/relay.c',
		"\tif (hops == 0u)",
		"\tif (0)",
		"a frame relayed once is relayed again, and two relays carry it in a loop -- sec 762",
	),
	(
		"relay-only-the-askers-own-frame",
		'node/relay.c',
		"\tif (!own)\n",
		"\tif (0)\n",
		"a host has a frame another sealed relayed under its own quota -- sec 762",
	),
	(
		"introduce-only-for-members",
		'node/relay.c',
		"\treturn asker && asker->member ? NULL : \"introductions only within this estate\";",
		"\treturn asker ? NULL : \"introductions only within this estate\";",
		"a contact is told where this estate's hosts are -- sec 762",
	),
	(
		"notify-a-contact-about-its-own",
		'node/relay.c',
		"\t\t    || memcmp(asker->owner, about->owner, FZN_PUBKEY_LEN) != 0)",
		"\t\t    )",
		"a contact has this host say hello to another user's host -- sec 762",
	),
	(
		"notify-about-a-known-host",
		'node/relay.c',
		"\treturn about->member || about->contact ? NULL : \"not a host this one knows\";",
		"\treturn NULL;",
		"a member has this host say hello to a host it does not know -- sec 762",
	),
	(
		"time-only-for-estate-and-contacts",
		'node/relay.c',
		"\treturn asker && (asker->member || asker->contact) ? NULL\n",
		"\treturn asker ? NULL\n",
		"a removed contact is still told this host's clock -- sec 762",
	),
	(
		"reach-verbs-own-user-only",
		'node/relay.c',
		"\treturn origin == FZN_ORIGIN_SAME_USER ? NULL\n",
		"\treturn 1 ? NULL\n",
		"another user on this machine is told who this host hears on its network and where it is reached -- sec 762",
	),
	(
		"routing-offer-keeps-the-best",
		'node/routing.c',
		"\tif (cmp(&e, &r->entries[r->n - 1u]) >= 0)\n\t\treturn FZN_ROUTING_ERR_FULL;",
		"\tif (1)\n\t\treturn FZN_ROUTING_ERR_FULL;",
		"a user with more reachable hosts than a manifest holds publishes the first listed, not its best -- sec 765",
	),
	(
		"streams-query-whole-for-members-only",
		'node/streams.c',
		"\tif (asker->member) {\n\t\t*whole = 1;",
		"\tif (asker->member || asker->contact) {\n\t\t*whole = 1;",
		"a contact is given every level of a stream, the exact fix among them -- sec 769",
	),
	(
		"streams-query-refuses-strangers",
		'node/streams.c',
		"\tif (!asker || (!asker->member && !asker->contact && !asker->group_host))",
		"\tif (!asker)",
		"a removed contact, or any host whose frame opened, is answered a stream -- sec 769",
	),
	(
		"streams-query-refuses-ungranted",
		'node/streams.c',
		"\tif (asker->level < 0 || asker->level >= (int)FZN_STREAM_LEVELS_MAX)",
		"\tif (asker->level >= (int)FZN_STREAM_LEVELS_MAX)",
		"a contact granted nothing is answered a stream -- sec 769",
	),
	(
		"streams-local-own-user",
		'node/streams.c',
		"\treturn origin == FZN_ORIGIN_SAME_USER ? NULL : \"streams are this node's own user's\";",
		"\treturn origin != FZN_ORIGIN_NONE ? NULL : \"streams are this node's own user's\";",
		"another user on this machine reads and grants this user's location -- sec 769",
	),
	(
		"streams-trim-prune-past-limit",
		'node/streams.c',
		"\t\t\t\tif (rules[r].kind == FZN_RETAIN_PRUNE\n\t\t\t\t    && !rule_within(&rules[r], place, rec.at, now_s))",
		"\t\t\t\tif (rules[r].kind == FZN_RETAIN_PRUNE\n\t\t\t\t    && 0)",
		"a streams rule prunes nothing: a contact's location is kept to the ring whatever the user's rules say -- sec 1609",
	),
	(
		"location-keep-replaces-the-choice",
		'local/rpc.c',
		"\t\tif (location_choice(rules->rule[i], &age) && age != age_s)\n\t\t\trc = fzn_rpc_rule_change(c, 0, 0,",
		"\t\tif (location_choice(rules->rule[i], &age) && age != age_s && 0)\n\t\t\trc = fzn_rpc_rule_change(c, 0, 0,",
		"a choice of how long positions are kept adds a rule and never removes the last: the default chosen leaves a day in force -- sec 1610",
	),
	(
		"location-keep-reads-the-estate",
		'local/rpc.c',
		"\t\t\tif (!at[0] && location_reached(rules->rule[i]))",
		"\t\t\tif (!estate && !at[0] && location_reached(rules->rule[i]))",
		"the estate's rule on positions is not said beside this host's choice, which then claims a default it does not have -- sec 1610",
	),
	(
		"vcard-bare-parameter-refused",
		'pim/content_line.c',
		"\t\tif (bare && (b[i] == ';' || b[i] == ':')) {",
		"\t\tif (0 && bare && (b[i] == ';' || b[i] == ':')) {",
		"every vCard 2.1 card a phone exports is refused for its `TEL;CELL:` -- sec 1622",
	),
	(
		"vcard-soft-break-not-joined",
		'pim/content_line.c',
		"\t\t\tif (bare && fits && i < len && soft_break(buf, n)) {",
		"\t\t\tif (0 && bare && fits && i < len && soft_break(buf, n)) {",
		"a long quoted-printable note ends at its first soft line break and the card is refused -- sec 1622",
	),
	(
		"vcard-latin1-not-converted",
		'pim/person_vcard.c',
		"\t\tlatin1 |= param_is(&l->param[i], \"CHARSET\") && value_is(&l->param[i], \"ISO-8859-1\");",
		"\t\t(void)latin1;",
		"a Latin-1 address is stored as bytes that are not UTF-8, and shows as replacement characters -- sec 1622",
	),
	(
		"alarm-ignores-exdate",
		'pim/alarm.c',
		"\t\t\t\tif (!wall_of(&t, &wall) || excluded(body, len, task, wall))",
		"\t\t\t\tif (!wall_of(&t, &wall))",
		"a meeting cancelled for one week still alarms that week -- sec 1630",
	),
	(
		"alarm-end-forgets-the-length",
		'pim/alarm.c',
		"\t\t\t\t       + (from_end ? length : 0);",
		"\t\t\t\t       + 0;",
		"an alarm at a meeting's end rings at its start -- sec 1630",
	),
	(
		"alarm-absolute-read-as-duration",
		'pim/alarm.c',
		"\t\t\tif (val && fzn_content_line_param_value(val, &k, &v, &vn) && vn == 9u && !memcmp(v, \"DATE-TIME\", 9u)) {",
		"\t\t\tif (0 && val && fzn_content_line_param_value(val, &k, &v, &vn) && vn == 9u && !memcmp(v, \"DATE-TIME\", 9u)) {",
		"an alarm set for an instant never fires -- sec 1630",
	),
	(
		"notebook-rows-rebuilt-every-refresh",
		'gui/notebook_view.cpp',
		"\treturn m_body->toPlainText() != m_rows_text || m_open != m_rows_note || m_body->isReadOnly() != m_rows_read_only;",
		"\treturn true;",
		"a field being typed into, or just added, vanishes at the notebook's next refresh -- sec 1634",
	),
	(
		"notebook-rows-drop-preferred",
		'gui/notebook_view.cpp',
		"\t\tfzn_item_add(&b, chooser->currentData().toInt(), pref ? 1u : 0u,",
		"\t\tfzn_item_add(&b, chooser->currentData().toInt(), 0u,",
		"a preferred address ticked in the rows is saved as not preferred -- sec 1634",
	),
	(
		"notebook-rows-lines-left-visible",
		'gui/notebook_view.cpp',
		"\tm_body->setVisible(!rows);",
		"\tm_body->setVisible(true);",
		"the rows and the lines both show, and an edit of one is undone by the other -- sec 1634",
	),
	(
		"notebook-rows-unknown-kind-lost",
		'gui/notebook_view.cpp',
		"\tif (kind > 0 && chooser->findData(kind) < 0)\n\t\tchooser->addItem(QStringLiteral(\"#%1\").arg(kind), kind);",
		"\t(void)0;",
		"a field a newer host wrote becomes another kind when edited here -- sec 1634",
	),
	(
		"mail-first-text-past-room-answered-by-another",
		'pim/mail.c',
		"\t\t\t\tif (got_text)\n\t\t\t\t\treturn got_text;",
		"\t\t\t\tif (got_text == 1)\n\t\t\t\t\treturn got_text;",
		"a mail whose text is too long is stored as its second part's, as though that were what it said -- sec 1635",
	),
	(
		"mail-soft-break-kept",
		'pim/mail.c',
		"\t\t\tif (i + 1u < n && (in[i + 1u] == '\\n' || (in[i + 1u] == '\\r' && i + 2u < n && in[i + 2u] == '\\n'))) {",
		"\t\t\tif (0) {",
		"a quoted-printable mail reads with = and a line break in mid-word -- sec 1635",
	),
	(
		"mail-space-between-encoded-words-kept",
		'pim/mail.c',
		"\t\t\tif (space_n && !after_word) {",
		"\t\t\tif (space_n) {",
		"a subject split into encoded words reads with spaces inside its words -- sec 1635",
	),
	(
		"mail-depth-unbounded",
		'pim/mail.c',
		"\tif (depth > FZN_MAIL_DEPTH_MAX)\n\t\treturn 0;",
		"\t(void)depth;",
		"a stranger's mail nested deep enough runs the reader's stack out -- sec 1635",
	),
	(
		"mail-attachment-read-as-text",
		'pim/mail.c',
		"\t\t    && first_word(d, dn, word, sizeof(word)) && !strcmp(word, \"attachment\"))",
		"\t\t    && first_word(d, dn, word, sizeof(word)) && !strcmp(word, \"attachmentx\"))",
		"an attached text file is shown as the mail's text -- sec 1635",
	),
	(
		"mail-zone-sign-lost",
		'pim/mail.c',
		"\t\tzone = ((hhmm / 100) * 3600 + (hhmm % 100) * 60) * (negative ? -1 : 1);",
		"\t\tzone = ((hhmm / 100) * 3600 + (hhmm % 100) * 60) * (negative ? 1 : 1);",
		"mail from the Americas is dated hours wrong -- sec 1635",
	),
	(
		"alarm-queue-ignores-the-stamp",
		'node/notes.c',
		"\tif (!alarm_cache.valid || !store->stamp || alarm_cache.after != after\n\t    || alarm_cache.stamp != store->stamp(store->stamp_ctx))",
		"\tif (!alarm_cache.valid || !store->stamp || alarm_cache.after != after)",
		"an event added with an earlier alarm is not rung until the soonest kept has come -- sec 1632",
	),
	(
		"alarm-queue-tells-one-of-two",
		'node/notes.c',
		"\t\tif (due && at <= until) {",
		"\t\tif (due && at <= until && !said) {",
		"two meetings at one hour, and only one rings -- sec 1632",
	),
	(
		"alarm-queue-skips-tasks",
		'node/notes.c',
		"\t\tif ((node->content_type != FZN_NOTE_TYPE_EVENT && !task) || !view->mark[i]",
		"\t\tif ((node->content_type != FZN_NOTE_TYPE_EVENT) || !view->mark[i]",
		"a task's alarm never rings -- sec 1632",
	),
	(
		"alarm-never-said",
		'node/daemon.c',
		"\tpublish(\"alarm\", hex);",
		"\t(void)hex;",
		"no client is told an alarm has come; make livecheck's live_events f -- sec 1632",
	),
	(
		"add-event-top-taken-as-subject",
		'node/daemon.c',
		"\t\t\tif (p_len == 3u && !memcmp(p, \"top\", 3u))\n\t\t\t\treturn 0;",
		"\t\t\tif (0 && p_len == 3u && !memcmp(p, \"top\", 3u))\n\t\t\t\treturn 0;",
		"a calendar event made at the top level is answered malformed; make livecheck's live_events e -- sec 1633",
	),
	(
		"add-event-parent-taken-as-subject",
		'node/daemon.c',
		"\t\t\tif (p_len == 64u && i == 64u)\n\t\t\t\treturn 0;",
		"\t\t\tif (0 && p_len == 64u && i == 64u)\n\t\t\t\treturn 0;",
		"a calendar event made by add event PARENT SUMMARY is answered malformed and never made; make livecheck's live_events e -- sec 1631",
	),
	(
		"event-ical-reads-no-start",
		'pim/event_ical.c',
		"\t{ \"DTSTART\", FZN_EVENT_START, 0, 1, 0 },",
		"\t{ \"X-NOT-START\", FZN_EVENT_START, 0, 1, 0 },",
		"no event's start is read, so every calendar imports as refusals -- sec 1629",
	),
	(
		"task-shape-takes-any-text",
		'pim/task.c',
		"\treturn fzn_item_valid(body, len);",
		"\t(void)body;\n\t(void)len;\n\treturn 1;",
		"a task whose text is no item is written, and reads as fields on no host -- sec 1629",
	),
	(
		"task-ical-reads-no-due",
		'pim/task_ical.c',
		"\t{ \"DUE\", FZN_TASK_DUE, 0, 1, 0 },",
		"\t{ \"X-NOT-DUE\", FZN_TASK_DUE, 0, 1, 0 },",
		"a task's due day is read as a property this build does not map, and never shows as due -- sec 1629",
	),
	(
		"ical-reads-another-component",
		'pim/ical.c',
		"\t\tif (is_marker(&l, \"BEGIN\", c->name)) {",
		"\t\tif (fzn_content_line_is(&l, \"BEGIN\") && !is_marker(&l, \"BEGIN\", \"VALARM\")) {",
		"a calendar's tasks are read as events and its events as tasks -- sec 1629",
	),
	(
		"event-made-without-a-start",
		'node/notes.c',
		"\tif (type == FZN_NOTE_TYPE_EVENT) {",
		"\tif (0 && type == FZN_NOTE_TYPE_EVENT) {",
		"a new event is refused for having no start, so none can be made by hand -- sec 1628",
	),
	(
		"event-all-day-without-value-date",
		'pim/ical.c',
		"\t\tif (c->map[m].zoned && !f.type_len && f.value_len == 8u) {",
		"\t\tif (0 && c->map[m].zoned && !f.type_len && f.value_len == 8u) {",
		"an all-day start is written without VALUE=DATE, which a strict calendar refuses -- sec 1628",
	),
	(
		"event-without-a-start",
		'pim/event.c',
		"\t\tif (f.kind == FZN_EVENT_START)\n\t\t\treturn 1;\n\treturn 0;",
		"\t\tif (f.kind == FZN_EVENT_START)\n\t\t\treturn 1;\n\treturn 1;",
		"an event with no start is kept, and lists on no day -- sec 1626",
	),
	(
		"item-lines-newline-not-read",
		'pim/item_lines.c',
		"\t\t\t\tvalue[v++] = text[i] == 'n' ? (uint8_t)'\\n' : (uint8_t)text[i];",
		"\t\t\t\tvalue[v++] = (uint8_t)text[i];",
		"an edited note's newlines come back as the letter n, every multi-line field run together -- sec 1626",
	),
	(
		"event-start-loses-its-zone",
		'pim/ical.c',
		"\t\t\tif (e->c->map[i].zoned && param_is(&l->param[p], \"TZID\")) {",
		"\t\t\tif (0 && e->c->map[i].zoned && param_is(&l->param[p], \"TZID\")) {",
		"an event's start is kept without its time zone, so a meeting at 09:00 in Stockholm is read as one at 09:00 nowhere -- sec 1626",
	),
	(
		"person-writes-a-kind-it-does-not-know",
		'pim/person.c',
		"\tif (b && (kind < FZN_PERSON_NAME || kind > FZN_PERSON_OTHER)) {",
		"\tif (0 && b && (kind < FZN_PERSON_NAME || kind > FZN_PERSON_OTHER)) {",
		"an address-book entry is written with a kind no build names, which every host then shows as unknown -- sec 1625",
	),
	(
		"person-body-takes-bytes-after",
		'pim/item.c',
		"\tif (!body || len > UINT32_MAX || fzn_item_body_required(body, (uint32_t)len, &need) != SITU_OK\n\t    || need != len)",
		"\tif (!body || len > UINT32_MAX || fzn_item_body_required(body, (uint32_t)len, &need) != SITU_OK\n\t    || need > len)",
		"an entry with bytes after it is read as one, so two hosts disagree on what a note's text holds -- sec 1621",
	),
	(
		"person-shape-takes-any-text",
		'notes/note.c',
		"\t\tif (!note->title_len || !note->text || !fzn_person_valid(note->text, note->text_len))",
		"\t\tif (!note->title_len)",
		"an address-book entry whose text is no entry is written, and reads as fields on no host -- sec 1621",
	),
	(
		"person-categories-split-at-escaped-comma",
		'pim/person_vcard.c',
		"\t\t\t\tescaped = !escaped && dv[j] == '\\\\';",
		"\t\t\t\tescaped = 0;",
		"a category holding a comma, `work\\, past`, is split into two labels -- sec 1621",
	),
	(
		"person-import-dedupe-by-creation-time",
		'notes/import.c',
		"\t\t    || (e->content_type != FZN_NOTE_TYPE_PERSON && e->content_type != FZN_NOTE_TYPE_EVENT\n\t\t        && e->content_type != FZN_NOTE_TYPE_TASK && meta.created_at_ms != e->created_at_ms))",
		"\t\t    || meta.created_at_ms != e->created_at_ms)",
		"an address book imported twice is imported twice, every entry a duplicate -- sec 1621",
	),
	(
		"tz-rule-end-in-standard-time",
		'pim/tz.c',
		"\tend = (when_day(&r->end, year) * DAY) + r->end.time - r->dst_offset;",
		"\tend = (when_day(&r->end, year) * DAY) + r->end.time - r->std_offset;",
		"daylight time ends an hour late for every year past a zone's last transition -- sec 1620",
	),
	(
		"tz-overlap-takes-the-second",
		'pim/tz.c',
		"\t\treturn local - (before > after ? before : after);",
		"\t\treturn local - (before < after ? before : after);",
		"a meeting at 02:30 on the night clocks go back is placed at the second 02:30, not the first RFC 5545 names -- sec 1620",
	),
	(
		"tz-name-allows-dot-dot",
		'pim/tz.c',
		"\t\t\tif (i == part || (i - part == 1u && name[part] == '.')\n\t\t\t    || (i - part == 2u && name[part] == '.' && name[part + 1u] == '.'))",
		"\t\t\tif (i == part)",
		"a TZID from somebody's invitation names a file outside the zone tree -- sec 1620",
	),
	(
		"recur-last-weekday-off-by-a-week",
		'pim/recur.c',
		"\t\tif (b->ordinal < 0 && -((last - z) / 7 + 1) == b->ordinal)",
		"\t\tif (b->ordinal < 0 && -((last - z) / 7) == b->ordinal)",
		"`-1SU`, the last Sunday of a month, falls on the one before it, so a meeting moves a week early -- sec 1619",
	),
	(
		"recur-setpos-from-the-end-off-by-one",
		'pim/recur.c',
		"\t\telse if (p < 0 && (size_t)(-p) <= n)\n\t\t\tadd(w, set[(long)n + p]);",
		"\t\telse if (p < 0 && (size_t)(-p) <= n)\n\t\t\tadd(w, set[(long)n + p - 1]);",
		"the last work day of the month is taken as the one before it -- sec 1619",
	),
	(
		"recur-week-ignores-wkst",
		'pim/recur.c',
		"\twalk->period = rule->freq == FZN_RECUR_WEEKLY ? z - ((weekday(z) - rule->wkst + 7) % 7) : z;",
		"\twalk->period = rule->freq == FZN_RECUR_WEEKLY ? z - weekday(z) : z;",
		"a fortnightly rule starting its weeks on Sunday picks the other weeks' Sundays -- sec 1619",
	),
	(
		"content-line-unfold-keeps-the-space",
		'pim/content_line.c',
		"\t\t\tif (i < len && (s[i] == ' ' || s[i] == '\\t')) {\n\t\t\t\ti++;\n\t\t\t\tcontinue;",
		"\t\t\tif (i < len && (s[i] == ' ' || s[i] == '\\t')) {\n\t\t\t\tcontinue;",
		"a folded vCard or iCalendar line keeps the space that folded it, so a name or a word is split by a space nobody wrote -- sec 1617",
	),
	(
		"content-line-folds-past-75",
		'pim/content_line.c',
		"\tif (f->line + need > 75u) {",
		"\tif (f->line + need > 76u) {",
		"a written line runs one octet past RFC 5545's 75, which a strict reader refuses -- sec 1617",
	),
	(
		"thin-summary-loses-the-minimum",
		'log/thin.c',
		"\t\tif (!f->count || v < f->min)\n\t\t\tf->min = v;",
		"\t\tif (!f->count)\n\t\t\tf->min = v;",
		"a thinned step's summary says its first figure as the least, so a gauge's low point is lost -- sec 1615",
	),
	(
		"thin-takes-the-finest-step",
		'log/retain.c',
		"\t\t} else if (rule->kind == FZN_RETAIN_THIN && rule->step > thin) {",
		"\t\t} else if (rule->kind == FZN_RETAIN_THIN && (!thin || rule->step < thin)) {",
		"a history past every rung of a thinning ladder is kept by the finest step, not thinned further -- sec 1615",
	),
	(
		"siblings-unlinked-asks-the-estate",
		'node/siblings.c',
		"\treturn marked_here(store, host, at_us) || fzn_node_siblings_unlinked_estate(host);",
		"\treturn marked_here(store, host, at_us);",
		"a host the estate unlinked is still sent everything by every host that did not unlink it itself -- sec 1606",
	),
	(
		"group-lines-page-range-ends",
		'node/group_lines.c',
		"\t       && (range->end || memcmp(host, range->hi, FZN_PUBKEY_LEN) < 0);",
		"\t       && (1 || memcmp(host, range->hi, FZN_PUBKEY_LEN) < 0);",
		"a group lines sync's page answers every host past its start, the next pages' hosts from their first line -- sec 1604",
	),
	(
		"peer-member-asks-revocations",
		'node/remote.c',
		"\t                       config->revocations, NULL)\n\t       != FZN_AUTHZ_DENIED;",
		"\t                       NULL, NULL)\n\t       != FZN_AUTHZ_DENIED;",
		"a revoked member, its peer row standing, is still admitted as a notes writer -- sec 1603",
	),
	(
		"streams-answer-from-the-ring",
		'node/streams.c',
		"\tif (last >= FZN_STREAM_KEEP && since < last - FZN_STREAM_KEEP)\n\t\treturn last - FZN_STREAM_KEEP + 1u;",
		"\tif (0)\n\t\treturn last - FZN_STREAM_KEEP + 1u;",
		"a stream answer walks every seq from since, a load each, a million for a new follower of a long stream -- sec 1602",
	),
	(
		"streams-take-stops-at-first-not-kept",
		'node/streams.c',
		"\t\t\tif (stopped_at)\n\t\t\t\t*stopped_at = r.seq;\n\t\t\treturn err;",
		"\t\t\tif (stopped_at)\n\t\t\t\t*stopped_at = r.seq;\n\t\t\tcontinue;",
		"a record not kept is passed over and never fetched again -- sec 769",
	),
	(
		"streams-next-reads-the-ring",
		'node/streams.c',
		"\t\tif (ring_at(s, name, name_len, origin, slot, &r) && r.seq > last)",
		"\t\tif (0 && ring_at(s, name, name_len, origin, slot, &r) && r.seq > last)",
		"a head lost restarts the owner's numbering at 1 -- sec 769",
	),
	(
		"streams-query-exact-length",
		'node/streams.c',
		"\tif (!in || !name || !name_len || !since || len < 1u || len != 1u + (size_t)in[0] + 8u\n",
		"\tif (!in || !name || !name_len || !since || len < 1u || len < 1u + (size_t)in[0] + 8u\n",
		"a stream query with bytes past its end is read as one -- sec 770",
	),
	(
		"group-held-room-grows",
		'node/group_log.c',
		"\tif (h->n == h->cap) {\n\t\tsize_t cap = h->cap ? h->cap * 2u : 64u;",
		"\tif (h->n == h->cap && h->cap)\n\t\treturn 0;\n\tif (h->n == h->cap) {\n\t\tsize_t cap = h->cap ? h->cap * 2u : 64u;",
		"the walk of groups held stops where its first room ends, 64, and a host in more lists only some -- sec 773",
	),
	(
		"contact-revocation-member-capability",
		'node/contact_devices.c',
		"\t    || memcmp(fzn_revocation_capability(rec), member, sizeof(*member)) != 0)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n\t/* AND THE OWNER'S",
		"\t    || 0)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n\t/* AND THE OWNER'S",
		"a contact's root revoking another of its grants drops the device's standing here -- sec 776",
	),
	(
		"contact-estate-member-vote-counted",
		'node/contact_devices.c',
		"\t\tif (it->kind != FZN_CONTACT_ESTATE_VOTE || !open_hops(it, hops)\n",
		"\t\tif (it->kind != FZN_CONTACT_ESTATE_VOTE || !open_hops(it, hops)\n\t\t    || (it->hop_count && memcmp(fzn_hop_capability(hops[0])->b, admin->b, sizeof(admin->b)) != 0)\n",
		"a contact's member revoking a device it granted counts for nothing here, though it is one of k in its estate -- sec 805",
	),
	(
		"contact-revocation-saved-exactly",
		'node/contact_devices.c',
		"\tif (!holds_exactly(revocations, hash, record, rec))\n\t\treturn FZN_CONTACT_DEVICE_OK;",
		"\tif (0 && !holds_exactly(revocations, hash, record, rec))\n\t\treturn FZN_CONTACT_DEVICE_OK;",
		"a stale copy of a withdrawn revocation is saved over the withdrawal, and a restart drops the device again -- sec 776",
	),
	(
		"contact-revocations-load-room",
		'node/contact_devices.c',
		"\treturn w.full ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;",
		"\treturn FZN_CONTACT_DEVICE_OK;",
		"a load into a full store stops quietly, and the records past it are never admitted -- sec 776",
	),
	(
		"contact-device-revoked-unlined-grantor",
		'node/contact_devices.c',
		"\t\t    && (i + 1u == d->hop_count || !lined))",
		"\t\t    && (i + 1u == d->hop_count))",
		"a device granted by a key its owner revoked, trusting none of its acts, still stands here -- sec 776",
	),
	(
		"contact-device-revoked-lined-grantor",
		'node/contact_devices.c',
		"\t\t    && (i + 1u == d->hop_count || !lined))",
		"\t\t    && (i + 1u == d->hop_count || 1))",
		"a device granted before its grantor's line falls here while its own estate keeps it -- sec 776",
	),
	(
		"contact-revoked-records-exact-length",
		'node/contact_devices.c',
		"\t    || fzn_contact_devices_wire_fzn_contact_devices_records_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t    || need != reply_len)\n",
		"\t    || fzn_contact_devices_wire_fzn_contact_devices_records_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t    || need > reply_len)\n",
		"a page of records with bytes past its last is read as one -- sec 776",
	),
	(
		"contact-revoked-more-names-some",
		'node/contact_devices.c',
		"\tif (more && n == 0u)\n\t\treturn 0;\n\trecords = ",
		"\tif (0)\n\t\treturn 0;\n\trecords = ",
		"a page that says more and names none is asked again for ever -- sec 776",
	),
	(
		"root-records-chained-are-not-the-roots",
		'node/revoke.c',
		"\t    || hop_count != 0u || memcmp(fzn_revocation_issuer(rec), w->root, FZN_PUBKEY_LEN) != 0\n",
		"\t    || memcmp(fzn_revocation_issuer(rec), w->root, FZN_PUBKEY_LEN) != 0\n",
		"a member's chained vote is handed to a contact as its root's -- sec 776",
	),
	(
		"root-records-capability",
		'node/revoke.c',
		"\t    || memcmp(fzn_revocation_capability(rec), w->capability, sizeof(*w->capability)) != 0)\n\t\treturn 1;\n\tif (w->n < w->cap)",
		"\t    || 0)\n\t\treturn 1;\n\tif (w->n < w->cap)",
		"the root's records for another capability are handed to a contact -- sec 776",
	),
	(
		"root-records-room",
		'node/revoke.c',
		"\treturn w.n > cap ? FZN_PERSIST_ERR_ROOM : FZN_PERSIST_OK;\n}\n\n/* ---- this estate's records",
		"\treturn FZN_PERSIST_OK;\n}\n\n/* ---- this estate's records",
		"the root's records past the caller's room are dropped and a contact never hears them -- sec 776",
	),
	(
		"contact-estate-item-exact-length",
		'node/contact_devices.c',
		"\t    || need != len)\n\t\treturn FZN_CONTACT_DEVICE_ERR_SHAPE;\n\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);\n\tif (fzn_contact_devices_wire_fzn_contact_estate_item_view(",
		"\t    || need > len)\n\t\treturn FZN_CONTACT_DEVICE_ERR_SHAPE;\n\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);\n\tif (fzn_contact_devices_wire_fzn_contact_estate_item_view(",
		"an estate item with bytes past its chain decodes as one -- secs 781, 1388",
	),
	(
		"contact-estate-keep-signed",
		'node/contact_devices.c',
		"\tif (!item_signed(item, sign, hash))\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;",
		"\tif (0 && !item_signed(item, sign, hash))\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;",
		"a contact's estate record changed after signing is kept -- sec 781",
	),
	(
		"contact-estate-k-larger",
		'node/contact_devices.c',
		"\tif (resolved > e->k)\n\t\te->k = resolved;",
		"\tif (resolved > e->k && 0)\n\t\te->k = resolved;",
		"a root's k above the host's word is passed over, and one admin drops a device its estate keeps -- sec 781",
	),
	(
		"contact-estate-root-set",
		'node/contact_devices.c',
		"\t\t\t(void)fzn_root_set_admit(&e->set, e->items[i].record, e->items[i].record_len, sign,\n\t\t\t                         hash);",
		"\t\t\t(void)0;",
		"another root's vote, named by a root-add, counts for nothing -- sec 781",
	),
	(
		"contact-estate-page-whole",
		'node/contact_devices.c',
		"ok = r == SITU_OK && need == len ? fzn_contact_devices_wire_fzn_contact_devices_items_view(",
		"ok = r == SITU_OK && need <= len ? fzn_contact_devices_wire_fzn_contact_devices_items_view(",
		"an estate page with a trailing byte is taken -- secs 781, 1388",
	),
	(
		"apply-vote-as-admin-first",
		'node/apply.c',
		"\tcaps[0] = ap->admin_capability;\n\tcaps[1] = ap->capability;",
		"\tcaps[0] = ap->capability;\n\tcaps[1] = ap->admin_capability;",
		"an admin's vote is kept under its delegable member chain, a member's, and revokes nothing it did not grant -- sec 781",
	),
	(
		"apply-member-vote-parked",
		'node/apply.c',
		"\t\t\tif (c == 1u && admin_absent && item == 'r' && ap->settings && !judging_parked)\n\t\t\t\t(void)fzn_node_settings_park(ap->settings, body, len);",
		"\t\t\tif (0)\n\t\t\t\t(void)fzn_node_settings_park(ap->settings, body, len);",
		"a delegable member's vote cast before its admin grant stays a member's for good -- sec 781",
	),
	(
		"contact-estate-row-k-heard-later",
		'node/contact_devices.c',
		"\t\tif (kept_k_heard(store, hash, row, &kept) && heard <= kept)\n\t\t\treturn FZN_CONTACT_DEVICE_OK;",
		"\t\tif (0 && kept_k_heard(store, hash, row, &kept) && heard <= kept)\n\t\t\treturn FZN_CONTACT_DEVICE_OK;",
		"a member's older k replaces the host's later word, and a k the contact raised falls back -- sec 782",
	),
	(
		"contact-estate-row-item-signed",
		'node/contact_devices.c',
		"\treturn fzn_contact_estate_keep(store, hash, sign, row, &item);\n}",
		"\treturn fzn_contact_estate_keep(store, hash, sign, row, &item) == FZN_CONTACT_DEVICE_ERR_REFUSED\n\t               ? FZN_CONTACT_DEVICE_OK\n\t               : FZN_CONTACT_DEVICE_OK;\n}",
		"a row a member passed on reads as kept whether or not its record was signed -- sec 782",
	),
	(
		"contact-rows-page-whole",
		'node/contact_devices.c',
		"ok = r == SITU_OK && need == len ? fzn_contact_devices_wire_fzn_contact_devices_kept_rows_view(",
		"ok = r == SITU_OK && need <= len ? fzn_contact_devices_wire_fzn_contact_devices_kept_rows_view(",
		"a rows page with a trailing byte is taken -- secs 782, 1388",
	),
	(
		"contact-act-lenient-unknown-stands",
		'node/contact_devices.c',
		"\treturn below != 0;\n}",
		"\treturn below == 1;\n}",
		"a revoked key's grant falls on a host's spine entry, and a device its estate keeps is dropped -- sec 783",
	),
	(
		"contact-act-strict-records-only",
		'node/contact_devices.c',
		"\treturn estate_act_walk(ctx, key, cut, act, &unverified) == 1 && !unverified;",
		"\treturn estate_act_walk(ctx, key, cut, act, &unverified) == 1;",
		"a removed root's vote counts on a host's unsigned spine entry -- sec 783",
	),
	(
		"contact-act-issuer",
		'node/contact_devices.c',
		"\t       && memcmp(fzn_record_issuer(rec), key, FZN_PUBKEY_LEN) == 0\n",
		"\t       && 1\n",
		"another key's record is kept as the cut key's act -- sec 783",
	),
	(
		"estate-cut-held-lined-only",
		'node/revoke.c',
		"\t    && memcmp(fzn_revocation_grantee(rec), h->key, FZN_PUBKEY_LEN) == 0\n\t    && memcmp(fzn_revocation_cut(rec), NOTHING, sizeof(NOTHING)) != 0)\n",
		"\t    && memcmp(fzn_revocation_grantee(rec), h->key, FZN_PUBKEY_LEN) == 0)\n",
		"a vote keeping nothing lets a contact read the key's act log, with no line to judge by -- sec 783",
	),
	(
		"persist-file-same-bytes-not-written",
		'persist/persist_file.c',
		"\t\t\tif (got == len && memcmp(held, bytes, len) == 0)\n\t\t\t\treturn 1;",
		"\t\t\tif (0 && got == len && memcmp(held, bytes, len) == 0)\n\t\t\t\treturn 1;",
		"every round's same records, devices and manifests written and synced again -- sec 786",
	),
	(
		"messages-owed-floor-not-lowered-on-insert",
		'messages/messages.c',
		'\tif (load_number(m, "owed", contact) > p && !save_number(m, "owed", contact, p))',
		'\tif (0 && load_number(m, "owed", contact) > p && !save_number(m, "owed", contact, p))',
		"a line learned late and put in below the owed floor is never delivered -- sec 613",
	),
	(
		"messages-owed-floor-not-reset",
		'messages/messages.c',
		'\t    && !owed_floor_reset(m, contact))',
		'\t    && 0)',
		"a given-up line delivered after all is never settled -- sec 613",
	),
	(
		"messages-owed-floor-never-raised",
		'messages/messages.c',
		'\traising = i == floor;',
		'\traising = 0;',
		"every delivery reads every settled line of the conversation again -- sec 613",
	),
	(
		"messages-new-index-not-clean",
		'messages/messages.c',
		'(!conversation_add(m, contact) || !save_number(m, "clean", contact, 1u))',
		'!conversation_add(m, contact)',
		"every page of a conversation walks from the newest, so a page deep in a long one reads the whole index above it -- sec 790",
	),
	(
		"messages-shift-keeps-clean",
		'messages/messages.c',
		'\tif (load_number(m, "clean", contact) && !save_number(m, "clean", contact, 0u))\n\t\treturn 0;\n',
		'',
		"a line cut part way through a shift is shown on two pages, its doubled entry read as a place -- sec 790",
	),
	(
		"buckets-list-grown-capped",
		'node/buckets.c',
		'\t\tif (!l->grow || want < *l->room',
		'\t\tif (!l->grow || want > FZN_BUCKETS_MAX || want < *l->room',
		"a node past 4096 buckets -- a hundred contacts over three and a half years -- stops catching up, and its give-up and settlement fail -- sec 791",
	),
	(
		"reconcile-declined-bucket-told",
		'node/reconcile.c',
		'\t\t\t\tif (filer->passed_over)\n',
		'\t\t\t\tif (0 && filer->passed_over)\n',
		"a month the retention rules kept off this device is never reported, so no client can offer to fetch it -- sec 792",
	),
	(
		"retain-default-gives-way",
		'log/retain.c',
		'\t\tif (rules[s].data == data && rules[s].kind != FZN_RETAIN_POLICY && rules[s].has_contact\n',
		'\t\tif (0 && rules[s].data == data && rules[s].kind != FZN_RETAIN_POLICY && rules[s].has_contact\n',
		"a default rule also trims a contact whose own rule was meant to replace it -- sec 793",
	),
	(
		"messages-all-contacts-weighed",
		'messages/messages.c',
		'\tif (!t->bytes_newer)\n\t\treturn 1;\n',
		'\treturn 1;\n',
		"a limit over every contact together trims nothing -- sec 793",
	),
	(
		"messages-month-sums-cleared-on-reindex",
		'messages/messages.c',
		' || !month_totals_clear(m))',
		')',
		"a reindex counts every month twice, so a limit over every contact trims too much -- sec 793",
	),
	(
		"messages-month-sums-built-on-upgrade",
		'messages/messages.c',
		'\t\t\t    || (!entry_repeats(m, contact, i, &e) && !month_total_add(m, e.epoch, e.size)))',
		'\t\t\t    || (!entry_repeats(m, contact, i, &e) && 0))',
		"a store from before the sums never weighs a limit over every contact -- sec 793",
	),
	(
		"attachment-name-no-separator",
		'messages/attachment.c',
		"\t\tif (c < 0x20u || c == 0x7fu || c == '/' || c == '\\\\')\n",
		"\t\tif (c < 0x20u || c == 0x7fu)\n",
		"an attachment's name climbs out of the directory a client saves it to -- sec 794",
	),
	(
		"attachment-size-one-spelling",
		'messages/attachment.c',
		"\tif (n_digits == 0u || (n_digits > 1u && digits[0] == '0')\n",
		"\tif (n_digits == 0u\n",
		"one file has two references, 7 and 007, compared as text where they sit -- sec 794",
	),
	(
		"attachment-size-within-u64",
		'messages/attachment.c',
		'\t    || (n_digits == 20u && memcmp(digits, "18446744073709551615", 20u) > 0) || p >= end\n',
		'\t    || p >= end\n',
		"a size past a u64 wraps to a small one, and a gigabyte is offered as a few bytes -- sec 794",
	),
	(
		"attachment-hex-field-bounded",
		'messages/attachment.c',
		"\tif ((size_t)(end - *p) < 2u * n + 1u)\n",
		"\tif ((size_t)(end - *p) < 2u * n)\n",
		"a reference cut after its root's hex is read one byte past its end -- sec 806",
	),
	(
		"attachment-size-digits-bounded",
		'messages/attachment.c',
		"\twhile (p < end && *p >= '0' && *p <= '9') {\n",
		"\twhile (*p >= '0' && *p <= '9') {\n",
		"a reference cut inside its size is read past its end -- sec 806",
	),
	(
		"file-hold-claimed-once",
		'node/file_holds.c',
		'\tif (fzn_file_hold_has(h, root, kind, id))\n\t\treturn 1;\n\t/* COUNTED FIRST',
		'\tif (0)\n\t\treturn 1;\n\t/* COUNTED FIRST',
		"a line told twice holds its file twice, and the file outlives every rule -- sec 795",
	),
	(
		"file-hold-released-only-if-held",
		'node/file_holds.c',
		'\tif (!fzn_file_hold_has(h, root, kind, id))\n\t\treturn 1;\n',
		'',
		"releasing a hold never held counts another holder away, and its file is removed -- sec 795",
	),
	(
		"attachments-last-hold-only",
		'node/attachments.c',
		'&& count == 1u\n',
		'\n',
		"a file another line or the legacy record holds is removed by one conversation's rule -- sec 795",
	),
	(
		"attachments-held-elsewhere-kept",
		'node/attachments.c',
		'\t    && !(held_elsewhere && held_elsewhere(ctx, e + E_ROOT))) {',
		'\t    ) {',
		"a file the catalogue or a saved sticker pack names is removed by a chat rule -- sec 795",
	),
	(
		"attachments-current-month-stays",
		'node/attachments.c',
		'\t\tif (stays[k].stays || stays[k].epoch >= current)',
		'\t\tif (stays[k].stays)',
		"this month's attachments are removed as they arrive -- sec 795",
	),
	(
		"attachments-removal-waits",
		'node/attachments.c',
		'\t\t\ttally->waiting++;\n\t\t\treturn 0;',
		'\t\t\ttally->waiting++;\n\t\t\t(void)0;',
		"a file in a transfer has its hold released though it stays, and is never removed -- sec 795",
	),
	(
		"attachments-trim-by-the-month",
		'node/attachments.c',
		'\tif (n_order > 1u)\n\t\tqsort(order, n_order, sizeof(*order), newest_first);\n',
		'',
		"lines told after newer ones are weighed as the newest, and an old month outlives its rule -- sec 796",
	),
	(
		"attachments-backfill-lets-legacy-go",
		'node/attachments.c',
		'\t\t\tif (!fzn_file_hold_release(&h, e + E_ROOT, FZN_FILE_HOLD_LEGACY, LEGACY_ID, &left))\n\t\t\t\treturn 0;\n',
		'',
		"a file sent before the index stays held from before, and no rule ever reaches it -- sec 796",
	),
	(
		"messages-retell-in-steps",
		'messages/messages.c',
		'\t\tif (budget-- == 0u) {\n\t\t\t*more = 1;',
		'\t\tif (0) {\n\t\t\t*more = 1;',
		"a walk of a deep conversation is never cut into steps, and stalls fuzznetd -- sec 796",
	),
	(
		"node-retell-passes-an-ended-one",
		'node/messages.c',
		'\t\tif (r->at == UINT64_MAX)\n\t\t\tcontinue;\n',
		'',
		"a step no larger than one is spent on a conversation already told, and the walk never ends -- sec 796",
	),
	(
		"reconcile-push-peer-ids-grown",
		'node/reconcile.c',
		'\t\t\t\tmore = grown(peer_ids, &peer_ids_room, n_ids + count, sizeof(*peer_ids));\n',
		'\t\t\t\tmore = n_ids + count > 16384u ? NULL\n\t\t\t\t       : grown(peer_ids, &peer_ids_room, n_ids + count, sizeof(*peer_ids));\n',
		"a bucket the peer holds more than 16384 ids of is left unsent, counted full -- sec 798",
	),
	(
		"contact-estate-root-k-setting-decides",
		'node/contact_devices.c',
		'\t\tif (won && won->k)\n\t\t\te->k = won->k;',
		'\t\tif (0 && won && won->k)\n\t\t\te->k = won->k;',
		"a host behind its journal raises the k its root lowered, and a revoked device is kept -- sec 799",
	),
	(
		"contact-estate-k-reply-exact",
		'node/contact_devices.c',
		"\tif (n > FZN_SETTING_MAX || reply_len != FZN_CONTACT_DEVICES_K_SET_HEAD_LEN + n)\n",
		"\tif (n > FZN_SETTING_MAX || reply_len < FZN_CONTACT_DEVICES_K_SET_HEAD_LEN + n)\n",
		"a K_SET reply with bytes past its setting is read, and a reply has more than one form -- sec 807",
	),
	(
		"contact-estate-k-setting-only-a-root",
		'node/contact_devices.c',
		'\t\t\tif (!e->ops.member || !e->ops.member(e->ops.ctx, c->setter))\n\t\t\t\tcontinue;\n',
		'',
		"any key that signs a setting of k decides a contact's k -- sec 799",
	),
	(
		"contact-estate-k-setting-higher-version",
		'node/contact_devices.c',
		'\t    && t.version >= s.version)\n\t\treturn FZN_CONTACT_DEVICE_OK;',
		'\t    && 0)\n\t\treturn FZN_CONTACT_DEVICE_OK;',
		"a stale host's older setting of k replaces the newer one kept -- sec 799",
	),
	(
		"contact-estate-k-setting-about-the-owner",
		'node/contact_devices.c',
		'\t    || memcmp(s->about, owner, FZN_PUBKEY_LEN) != 0 || s->key_len != sizeof(KEY) - 1u',
		'\t    || s->key_len != sizeof(KEY) - 1u',
		"another estate's setting of k is kept as this contact's -- sec 799",
	),
	(
		"contact-estate-cut-keys-grown",
		'node/contact_devices.c',
		'\t\tif (err != FZN_CONTACT_DEVICE_ERR_ROOM)\n\t\t\tbreak;\n\t\tif (n > SIZE_MAX / 2u / FZN_PUBKEY_LEN)',
		'\t\tbreak;\n\t\tif (n > SIZE_MAX / 2u / FZN_PUBKEY_LEN)',
		"past a fixed room of cut keys the same first are asked every round, and the rest never -- sec 800",
	),
	(
		"contact-act-shown-past-from-above",
		'node/contact_devices.c',
		'\tif (estate_act_above(ctx, key, cut, act))\n\t\treturn 0;',
		'\tif (0)\n\t\treturn 0;',
		"a grant past an old line stands once the window let the line's act go -- sec 801",
	),
	(
		"contact-act-above-records-only",
		'node/contact_devices.c',
		'\t\tfor (steps = 0; cur && cur->verified && steps <= e->n_acts; steps++) {',
		'\t\tfor (steps = 0; cur && steps <= e->n_acts; steps++) {',
		"a host's unsigned spine entry places a grant past its line, and a device its estate keeps falls -- sec 801",
	),
	(
		"group-host-named-again",
		'node/group_log.c',
		'\t\tif (fzn_group_host(g, fzn_contact_device_key(&a->signer)))\n\t\t\treturn rename_host(',
		'\t\tif (fzn_group_host(g, fzn_contact_device_key(&a->signer)) && 0)\n\t\t\treturn rename_host(',
		"a host named again is refused, and boxes go on to a prekey it rotated away -- sec 803",
	),
	(
		"group-host-renamed-marks-reset",
		'node/group_log.c',
		'\tif (!holds) {\n\t\th->keyed_epoch = 0u;',
		'\tif (0) {\n\t\th->keyed_epoch = 0u;',
		"a host that lost an epoch to its rotation is never given it again -- sec 803",
	),
	(
		"group-keys-own-epoch-without-backfill",
		'node/group_log.c',
		'\t\tif (e < g->epoch && !g->backfill && e < h->joined_epoch)',
		'\t\tif (e < g->epoch && !g->backfill)',
		"with backfill off, a host named again is never given its own older epochs -- sec 803",
	),
	(
		"groups-tend-names-again-on-rotation",
		'node/groups.c',
		'\t\tif (!me || rotated(g, &held, me, &own)) {',
		'\t\tif (!me) {',
		"a host whose prekey rotated never names itself again -- sec 803",
	),
	(
		"groups-holds-given-asked",
		'node/groups.c',
		'\t\t\t\tholds = holds_given(g, &held, me) ? 1u : 0u;',
		'\t\t\t\tholds = 1u;',
		"a host that lost an epoch to its rotation says it holds it, and is never given it -- sec 803",
	),
	(
		"notes-unseen-joining-withheld",
		'node/groups.c',
		'\treturn seen ? fzn_node_group_floor_ms(at) : UINT64_MAX;',
		'\treturn seen ? fzn_node_group_floor_ms(at) : 0u;',
		"a member whose joining this host cannot see is handed history a share kept from later members -- sec 804",
	),
	(
		"notes-join-floor-end-of-second",
		'node/groups.c',
		'\treturn (joined_at_s + 1u) * 1000u;',
		'\treturn joined_at_s * 1000u;',
		"a note written earlier in the second a member joined is handed to it -- sec 656",
	),
	(
		'node-asks-its-own-resend',
		'node/asks.c',
		'\tif (e->again)\n\t\te->again(e->again_ctx);',
		'\tif (0)\n\t\te->again(e->again_ctx);',
		'a relayed request is never sent again, and one lost hop of four costs its whole wait '
		'-- sec 756',
	),
	(
		'caller-seal-as-keeps-its-message',
		'node/caller.c',
		'\tif (!given)\n\t\t*msg = caller->next_msg++;',
		'\t*msg = caller->next_msg++;',
		'a relayed resend goes as a new message, and its answer is no answer to the wait -- '
		'sec 756',
	),
	(
		'caller-takes-the-relays-answer',
		'node/caller.c',
		'\t\t\tif (caller->via_set\n',
		'\t\t\tif (0\n',
		'a relay\'s refusal goes unread, and the asker waits out an answer that is not coming -- '
		'sec 754',
	),
	(
		'caller-relays-word-not-settled',
		'node/caller.c',
		'\t\t\t\t*msg = caller->as_msg;\n\t\t\t\treturn FZN_CALLER_OK;',
		'\t\t\t\t*msg = caller->as_msg;\n\t\t\t\tsettle(caller, caller->as_msg);\n'
		'\t\t\t\treturn FZN_CALLER_OK;',
		'a relay\'s ok settles the message, and the target\'s own answer is dropped as late -- '
		'sec 754',
	),
	(
		'pack-verify-step-is-its-budget',
		'log/pack.c',
		'\t\tif (until - v->unpacked < dst.size)',
		'\t\tif (0)',
		'a step unpacks a window past its budget, so a copy is verified in fewer, longer steps '
		'than the loop was promised -- sec 751',
	),
	(
		'log-buckets-parked-copy-waited-for',
		'node/log_buckets.c',
		'\tif (lb->parked && (memcmp(lb->parked_id, id, FZN_BUCKETS_ID_LEN) == 0',
		'\tif (0 && (memcmp(lb->parked_id, id, FZN_BUCKETS_ID_LEN) == 0',
		'a copy offered again while it is verified is written over the file being read -- sec 751',
	),
	(
		'log-buckets-second-copy-on-a-spare',
		'node/log_buckets.c',
		'\tv = lb->parked ? &spare : &lb->verifying;',
		'\tv = &lb->verifying;',
		'a second large copy takes the parked one\'s verifier, and the first is lost half read -- '
		'sec 751',
	),
	(
		'log-buckets-close-lets-the-parked-file-go',
		'node/log_buckets.c',
		'\t\t(void)remove(lb->parked_tmp);\n\t\tlb->parked = 0;\n\t}\n}',
		'\t\tlb->parked = 0;\n\t}\n}',
		'a copy being verified at close is left beside the copies -- sec 751',
	),
	(
		'pack-verify-stops-past-its-bound',
		'log/pack.c',
		'\t\tif (v->unpacked > v->unpacked_max) {',
		'\t\tif (0) {',
		'a packed segment that unpacks without end is hashed to its end -- sec 750',
	),
	(
		'log-buckets-copy-checked-within-its-bound',
		'node/log_buckets.c',
		'\t                                 fzn_log_buckets_copy_max(lb, subject))',
		'\t                                 UINT64_MAX)',
		'a member\'s copy unpacks as far as it likes on the loop -- sec 750',
	),
	(
		'log-buckets-stated-size-held-to-the-setting',
		'node/log_buckets.c',
		'\tif (stated > FZN_LOG_BUCKETS_STATED_MAX)',
		'\tif (0)',
		'a stated segment size past any setting makes the bound wrap -- sec 750',
	),
	(
		'log-buckets-stated-size-over-the-floor',
		'node/log_buckets.c',
		'\treturn (stated > floor ? stated : floor) + FZN_ENTRY_LINE_MAX + FZN_LOG_PACK_TRAILER_MAX;',
		'\treturn floor + FZN_ENTRY_LINE_MAX + FZN_LOG_PACK_TRAILER_MAX;',
		'a host that rotates past the floor has its copies refused -- sec 750',
	),
	(
		'pieces-each-head-leads-a-rebuild',
		'node/pieces.c',
		'\t\t\terr = e;\n\t}\n\treturn err;\n}',
		'\t\t\terr = e;\n\t\tbreak;\n\t}\n\treturn err;\n}',
		'a head wrong in a byte in the first piece read turns k whole pieces away, and the '
		'item is not rebuilt -- sec 748',
	),
	(
		'pieces-item-len-is-the-largest',
		'node/pieces.c',
		'\t\t    && (size_t)fzn_get_be64(head + OFF_LEN) > *len)',
		'\t\t    && !*len)',
		'a first piece whose head says a shorter item sizes the rebuild too small for the '
		'rest -- sec 748',
	),
	(
		'messages-an-import-sees-its-own-unindexed-lines',
		'messages/messages.c',
		'\t    || written_unindexed(m, contact, direction, id))',
		'\t    || 0)',
		'a delivery cut between its record and its index, offered again after a restart, is '
		'filed twice -- sec 748',
	),
	(
		'messages-a-marked-line-is-not-kept-again',
		'messages/messages.c',
		'\tif (line_marked(m, contact, last->direction, last->id)\n\t    || recently_indexed(',
		'\tif (0\n\t    || recently_indexed(',
		'a line two devices wrote, the second long after, is kept and listed twice -- sec 575',
	),
	(
		'messages-each-line-indexed-is-marked',
		'messages/messages.c',
		'\t       && line_mark(m, contact, direction, id, 1);\n}',
		'\t       ;\n}',
		'no line is ever marked, and a late copy from another device lists twice -- sec 575',
	),
	(
		'messages-a-cleared-index-takes-its-marks',
		'messages/messages.c',
		'\t\tif (!index_entry(m, contact, i, &e) || !line_mark(m, contact, e.direction, e.id, 0))',
		'\t\tif (!index_entry(m, contact, i, &e))',
		'a rebuilt index finds every line marked and lists none -- sec 575',
	),
	(
		'messages-upgrade-marks-old-lines',
		'messages/messages.c',
		'\t\t\tif (!index_entry(m, contact, i, &e) || !line_mark(m, contact, e.direction, e.id, 1))',
		'\t\t\tif (!index_entry(m, contact, i, &e))',
		"a line indexed before marks lists twice when another device's copy arrives late -- sec 575",
	),
	(
		"journal-cut-keeps-the-spine-first",
		"node/journal.c",
		"\tif (stream == FZN_NODE_JOURNAL_STREAM)\n\t\tfor (seq = base; seq < below; seq++)",
		"\tif (0)\n\t\tfor (seq = base; seq < below; seq++)",
		"estate acts are cut with nothing kept, and every act behind the cut stops standing -- sec 548",
	),
	(
		"journal-cut-point-stops-at-the-young",
		"node/journal.c",
		"\t\t    || fzn_record_issued_ms(rec) >= older_than_ms)",
		"\t\t    || 0)",
		"records inside the window are cut with the old -- sec 548",
	),
	(
		"journal-cut-point-stops-at-the-reader",
		"node/journal.c",
		"\tfor (; seq <= limit && seq <= e->received; seq++) {",
		"\tfor (; seq <= e->received; seq++) {",
		"records the reader has not taken in are cut, and what they carried is never kept -- sec 548",
	),
	(
		"messages-cut-keeps-a-line-whole",
		"node/messages.c",
		"\twhile (below > base && line_continues(nm, device, below - 1u))",
		"\twhile (0)",
		"a cut ends on a line's first part, and the line is lost when its last is taken in -- sec 548",
	),
	(
		"settings-window-is-bounded",
		"state/schema.c",
		"|| fzn_settings_registry_count_value_get(v, &n) != SITU_OK || n < min || n > max)",
		"|| fzn_settings_registry_count_value_get(v, &n) != SITU_OK || n < min)",
		"a window past 36500 days, or a k past 255, is taken -- secs 548, 1408",
	),
	(
		"settings-window-defaults",
		"node/settings.c",
		"\treturn days ? days : FZN_NODE_SETTINGS_WINDOW_DAYS;",
		"\treturn days;",
		"a window that is no count of days is zero days, and the whole journal is cut -- sec 548",
	),
	(
		"settings-clear-kept-for-the-window",
		"node/settings.c",
		"\t} else if (learned < w->older_than && w->n_gone < FORGET_BATCH) {",
		"\t} else if (w->n_gone < FORGET_BATCH) {",
		"a clear is forgotten inside the window, and a late older set puts the value back -- sec 549",
	),
	(
		"settings-sets-never-forgotten",
		"node/settings.c",
		"\t    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK || s.set)\n\t\treturn 1;\n\t/* A CLEAR",
		"\t    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK)\n\t\treturn 1;\n\t/* A CLEAR",
		"a value in force is forgotten with the clears -- sec 549",
	),
	(
		"settings-unknown-learning-starts-the-window",
		"node/settings.c",
		"\tif (learned == 0u) {\n\t\tif (w->n_stamp < FORGET_BATCH)",
		"\tif (0) {\n\t\tif (w->n_stamp < FORGET_BATCH)",
		"a clear from before the stamp is forgotten at once rather than kept a window -- sec 549",
	),
	(
		"settings-learning-is-stamped",
		"node/settings.c",
		"\treturn row_save(ns, row, rank, ns->now ? ns->now() : 0u, bytes, len)",
		"\treturn row_save(ns, row, rank, 0u, bytes, len)",
		"every setting reads as learned at a time not known, and no clear is ever forgotten -- sec 549",
	),
	(
		"settings-version-floored-on-the-clock",
		"node/settings.c",
		"\tversion = ns->now();\n",
		"\tversion = 0;\n",
		"a write after a forgotten clear reuses a lower version, and a node still holding the clear refuses it for good -- sec 549",
	),
	(
		"holdings-digest-is-ordered",
		"node/holdings.c",
		"\tqsort(ids, c.n, FZN_HOLDINGS_ID_LEN, by_id);\n",
		"\n",
		"two nodes holding the same objects disagree on the digest by the order they learned them -- sec 550",
	),
	(
		"holdings-tag-is-the-class",
		"node/holdings.c",
		"\t\tif (row[start + 1u] == shape->tags[i]) {",
		"\t\tif (1) {",
		"a row holding another kind of object is counted in a class -- sec 550",
	),
	(
		"holdings-length-is-the-class",
		"node/holdings.c",
		"\tif (len - start < n || row[start] != (uint8_t)FZN_SIGNED_VERSION)",
		"\tif (row[start] != (uint8_t)FZN_SIGNED_VERSION)",
		"a row too short for its class's object is read past its end -- sec 550",
	),
	(
		"apply-object-hop-is-signed",
		"node/apply.c",
		"\tif (!ap->sign->verify\n\t    || !ap->sign->verify(ap->sign->ctx, fzn_hop_grantor(hop), msg, msg_len,\n\t                         fzn_hop_signature(hop)))\n\t\treturn REFUSED;",
		"\tif (0)\n\t\treturn REFUSED;",
		"a hop nobody signed is indexed, kept and counted in every digest -- sec 550, 700",
	),
	(
		"apply-grant-is-its-signers",
		"node/apply.c",
		"\tif (fzn_hop_open(body, len, &hop) != FZN_CHAIN_OK\n\t    || !fzn_ct_memeq(fzn_hop_grantor(hop), signer, FZN_PUBKEY_LEN))\n\t\treturn REFUSED;",
		"\tif (fzn_hop_open(body, len, &hop) != FZN_CHAIN_OK)\n\t\treturn REFUSED;",
		"a grant carried in another key's stream is indexed as its grantor's -- sec 700",
	),
	(
		"settings-row-setting-past-its-head",
		"node/settings.c",
		"\treturn row && row_read(row, len, &rank, &learned, &head) ? head : 0u;",
		"\treturn 1u;",
		"a stamped setting row is read from inside its head, and its setting is never offered -- sec 550",
	),
	(
		"reconcile-equal-digest-costs-nothing",
		"node/reconcile.c",
		"\t\tif (herr == FZN_HOLDINGS_OK && my_count == their_count[c]\n\t\t    && memcmp(mine, theirs[c], sizeof(mine)) == 0)\n\t\t\tcontinue;",
		"\t\tif (0)\n\t\t\tcontinue;",
		"a class both nodes hold alike is listed and compared every round -- sec 551",
	),
	(
		"reconcile-fetches-only-the-lacked",
		"node/reconcile.c",
		"\t\t\t\tif (!fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])ids_buf,\n\t\t\t\t                        n_mine, id))",
		"\t\t\t\tif (1)",
		"every object a peer holds is fetched again, whether this node holds it or not -- sec 551",
	),
	(
		"reconcile-asks-again-for-what-did-not-fit",
		"node/reconcile.c",
		"\t\t\tstart += batch - j;",
		"\t\t\tstart += batch;",
		"objects that did not fit one reply are dropped for the round -- sec 551",
	),
	(
		"reconcile-serves-only-what-was-asked",
		"node/reconcile.c",
		"\tif (i == s->n_wanted || len > FZN_RECONCILE_OBJECT_MAX)\n\t\treturn 1;",
		"\tif (len > FZN_RECONCILE_OBJECT_MAX)\n\t\treturn 1;",
		"a node answers an objects query with every object of the class -- sec 551",
	),
	(
		"journal-rebase-bridge-reaches-the-base",
		"node/journal.c",
		"\t\t    || memcmp(entries[n_entries - 1u], below, FZN_RECORD_ID_LEN) != 0)\n\t\t\treturn FZN_NODE_JOURNAL_REFUSED;",
		"\t\t    || 0)\n\t\t\treturn FZN_NODE_JOURNAL_REFUSED;",
		"a bridge ending anywhere is taken, and the next record's predecessor is never met -- sec 552",
	),
	(
		"journal-rebase-bridge-is-chained",
		"node/journal.c",
		"\t\t\tif (memcmp(entries[i] + FZN_RECORD_ID_LEN, entries[i - 1u], FZN_RECORD_ID_LEN) != 0)",
		"\t\t\tif (0)",
		"a bridge broken in the middle is taken into the spine -- sec 552",
	),
	(
		"journal-rebase-bridge-starts-at-the-head",
		"node/journal.c",
		"\t\tif (e->has_head && memcmp(entries[0] + FZN_RECORD_ID_LEN, e->head, FZN_RECORD_ID_LEN) != 0)",
		"\t\tif (0)",
		"a bridge from another branch is joined to this journal's head -- sec 552",
	),
	(
		"journal-rebase-keeps-what-it-held",
		"node/journal.c",
		"\t\tfor (seq = own_base; seq <= held; seq++)\n\t\t\tif ((err = fzn_node_journal_spine_keep(nj, key, seq)) != FZN_NODE_JOURNAL_OK)",
		"\t\tfor (seq = own_base; seq < own_base; seq++)\n\t\t\tif ((err = fzn_node_journal_spine_keep(nj, key, seq)) != FZN_NODE_JOURNAL_OK)",
		"the records a rebase puts below the base go without their spine, and their acts stop standing -- sec 552",
	),
	(
		"journal-rebase-counts-the-gap-applied",
		"node/journal.c",
		"\tif (fzn_journal_confirm(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)\n\t\treturn FZN_NODE_JOURNAL_MALFORMED;\n\treturn FZN_NODE_JOURNAL_OK;\n}",
		"\treturn FZN_NODE_JOURNAL_OK;\n}",
		"apply reads records a rebase knows are gone -- sec 552",
	),
	(
		"reconcile-rebase-pages-on",
		"node/reconcile.c",
		"\t\t                                                        stream, held + 1u + have, &wrote);",
		"\t\t                                                        stream, held + 1u, &wrote);",
		"a bridge longer than one reply repeats its first page -- sec 552",
	),
	(
		"exchange-names-the-missed-stream",
		"record/exchange.c",
		"\t\t\tmemcpy(tally->missed[tally->missing].issuer, want->issuer, FZN_PUBKEY_LEN);",
		"\t\t\t;",
		"a pull counts a stream missing without saying which, and none is ever moved up -- sec 552",
	),
	(
		"reconcile-answer-lists-into-its-own-buffer",
		"node/reconcile.c",
		"static uint8_t (*served_ids)[FZN_HOLDINGS_ID_LEN], (*ids_buf)[FZN_HOLDINGS_ID_LEN];\n",
		"#define served_ids ids_buf\nstatic uint8_t (*ids_buf)[FZN_HOLDINGS_ID_LEN];\n#define served_ids_room held_ids_room\n",
		"an answer overwrites the list a round in the same process is searching, and the round fetches what it holds -- sec 555",
	),
	(
		"reconcile-claims-go-to-the-notes-path",
		"node/reconcile.c",
		"\t\t\t\tswitch (cls == (uint8_t)FZN_HOLDINGS_NOTES",
		"\t\t\t\tswitch (0",
		"a note claim is judged as an estate object and refused -- sec 555",
	),
	(
		"node-notes-history-texts-kept",
		"node/notes.c",
		"\tfor (i = 0; i < n_history_roots; i++)\n\t\tif (!named_add(history_roots[i]))\n\t\t\treturn 0;\n",
		"",
		"collection takes an earlier version's text, and the history lists a version nothing can open -- sec 581",
	),
	(
		"node-notes-history-pending-said",
		"node/notes.c",
		"fzn_record_issuer(rec)[7], here ? \"here\" : \"pending\");",
		"fzn_record_issuer(rec)[7], \"here\");",
		"a version whose text has not arrived is listed as here, with no title -- sec 581",
	),
	(
		"node-notes-collect-verb-reads-history",
		"node/notes.c",
		"\tfzn_node_notes_history_refresh(n);\n\tfzn_node_notes_collecting(1);\n",
		"\tfzn_node_notes_collecting(1);\n",
		"remove text unused weighs a history read by an earlier pass, and takes a version's text kept since -- sec 581",
	),
	(
		"node-notes-history-unread-keeps-all",
		"node/notes.c",
		"\tif (history_unread)\n\t\treturn 0;\n",
		"",
		"a history the store would not list is taken as none, and collection removes every earlier version's text -- sec 581",
	),
	(
		"node-notes-history-gets-the-version-asked",
		"node/notes.c",
		"\terr = fzn_notes_history_get(&n->store, v.at[nth].row, bytes, sizeof(bytes), &len);\n",
		"\terr = fzn_notes_history_get(&n->store, v.at[0].row, bytes, sizeof(bytes), &len);\n",
		"get history answers the oldest version whichever was asked -- sec 583",
	),
	(
		"notes-file-takes-only-claims",
		"node/notes.c",
		"\t    || fzn_record_stream(rec) != FZN_NOTE_STREAM || fzn_record_kind(rec) != FZN_NOTE_KIND)\n\t\treturn FZN_NOTES_ERR_MALFORMED;\n\treturn fzn_notes_put(",
		"\t    || fzn_record_stream(rec) != FZN_NOTE_STREAM)\n\t\treturn FZN_NOTES_ERR_MALFORMED;\n\treturn fzn_notes_put(",
		"a purge record handed over as a claim is filed as one -- sec 555",
	),
	(
		"reconcile-witness-disagreement-refuses",
		"node/reconcile.c",
		"\t\t\tif (memcmp(witnessed[i], bridge[i], FZN_NODE_JOURNAL_SPINE_ENTRY) != 0)\n\t\t\t\treturn FZN_RECONCILE_ERR_CONFLICT;",
		"\t\t\tif (0)\n\t\t\t\treturn FZN_RECONCILE_ERR_CONFLICT;",
		"a bridge a second peer tells otherwise moves the stream anyway -- sec 557",
	),
	(
		"reconcile-base-answer-reaches-the-records",
		"node/reconcile.c",
		"\t\tfor (seq = from; seq <= received && count < 0xffffu",
		"\t\tfor (seq = from; seq < base && count < 0xffffu",
		"a peer that cut less serves no entries, and witnesses nothing -- sec 557",
	),
	(
		"messages-reindex-refuses-a-window",
		"messages/messages.c",
		"\t\tif (fzn_node_journal_base(m->journal, m->devices[d], FZN_MESSAGE_STREAM) > 1u)\n\t\t\treturn FZN_MESSAGES_ERR_WINDOW;",
		"\t\tif (0)\n\t\t\treturn FZN_MESSAGES_ERR_WINDOW;",
		"a reindex clears the index and rebuilds it from a window, losing every line below the base -- sec 560",
	),
	(
		"record-issued-ms-scales-seconds",
		"record/record.h",
		"\treturn at < FZN_RECORD_SECONDS_BELOW ? at * 1000u : at;",
		"\treturn at;",
		"a record stamped in seconds is read as milliseconds, and looks fifty years old -- sec 561",
	),
	(
		"settings-record-stamped-in-ms",
		"node/settings.c",
		"\t                                   ns->now() * 1000u, NULL)",
		"\t                                   ns->now(), NULL)",
		"a setting's journal record is stamped in seconds while every other record is in milliseconds -- sec 561",
	),
	(
		"retain-archive-parse-refuses-selectors",
		"log/retain.c",
		"\tif (out->kind == FZN_RETAIN_ARCHIVE\n\t    && (out->data != FZN_RETAIN_LOG",
		"\tif (0 && out->kind == FZN_RETAIN_ARCHIVE\n\t    && (out->data != FZN_RETAIN_LOG",
		"an archive rule naming messages, history, an entry selector or a copy is taken -- sec 588",
	),
	(
		"retain-archive-rule-ok-refuses-selectors",
		"log/retain.c",
		"\tif (r->kind == FZN_RETAIN_ARCHIVE\n\t    && (r->data != FZN_RETAIN_LOG",
		"\tif (0 && r->kind == FZN_RETAIN_ARCHIVE\n\t    && (r->data != FZN_RETAIN_LOG",
		"an archive rule with an entry selector is weighed as one over whole segments -- sec 588",
	),
	(
		"retain-archive-wins-over-prune",
		"log/retain.c",
		"\t\t\t        (uint8_t)((archived ? FZN_RETAIN_MARK_ARCHIVED\n\t\t\t                            : (pruned || drops ? FZN_RETAIN_MARK_PRUNED : 0u))",
		"\t\t\t        (uint8_t)((archived ? FZN_RETAIN_MARK_ARCHIVED : 0u)\n\t\t\t                  | (pruned || drops ? FZN_RETAIN_MARK_PRUNED : 0u)",
		"a segment both an archive and a prune rule take is marked pruned too, and the entry walk may remove what was to be archived -- sec 588",
	),
	(
		"retain-live-log-leaves-archived-rules-out",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].copy && !in[i].archived\n",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].copy\n",
		"a rule meant for the archive prunes the live log, a five-year fossil rule taking this week's log -- sec 589",
	),
	(
		"retain-archive-selection-takes-archived-only",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && in[i].archived && !in[i].copy\n",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && !in[i].copy\n",
		"the live log's rules and its drop policy reach the archive, and empty the fossil class -- sec 589",
	),
	(
		"retain-archived-parse-refuses",
		"log/retain.c",
		"\tif (out->archived\n\t    && ((out->kind != FZN_RETAIN_PRUNE && out->kind != FZN_RETAIN_KEEP)",
		"\tif (0 && out->archived\n\t    && ((out->kind != FZN_RETAIN_PRUNE && out->kind != FZN_RETAIN_KEEP)",
		"a rule over the archive naming an entry selector, a copy or another kind's data is taken -- sec 589",
	),
	(
		"retain-live-copies-leave-archived-rules-out",
		"log/retain.c",
		"\t\t    && ((in[i].copy && !in[i].archived) || in[i].kind == FZN_RETAIN_POLICY)\n",
		"\t\t    && (in[i].copy || in[i].kind == FZN_RETAIN_POLICY)\n",
		"a rule meant for archived copies prunes the live copies, taking a host's recent log -- sec 591",
	),
	(
		"retain-own-archive-leaves-copy-rules-out",
		"log/retain.c",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && in[i].archived && !in[i].copy\n",
		"\t\tif (in[i].data == FZN_RETAIN_LOG && in[i].archived\n",
		"a rule over archived copies prunes this node's own archived log -- sec 591",
	),
	(
		"reconcile-peer-holds-by-its-length",
		"node/reconcile.c",
		"\t*held = fzn_reconcile_wire_fzn_reconcile_item_total_get(v) > 0u;\n",
		"\t*held = 1;\n",
		"a peer that let a fossil go, or never held it, counts as holding it, and the last copy is pruned -- sec 592",
	),
	(
		"pack-retain-held-back",
		"log/pack.c",
		"\t\tif (all && may_go && !may_go(may_go_ctx, l.segs[i].name))\n\t\t\tall = 0;\n",
		"",
		"a fossil short of its replicas is pruned whatever the count said -- sec 592",
	),
	(
		"settings-replicas-bounded",
		"node/settings.c",
		"\tn = count_of(value, len, 16u);\n",
		"\tn = count_of(value, len, 4096u);\n",
		"a replica count past any estate's hosts is taken, and every fossil is held back for ever -- sec 592",
	),
	(
		"pack-archive-keep-holds",
		"log/pack.c",
		"\t\tif (!l.segs[i].packed || !(l.marks[i] & FZN_RETAIN_MARK_ARCHIVED)\n\t\t    || (l.marks[i] & FZN_RETAIN_MARK_KEPT))",
		"\t\tif (!l.segs[i].packed || !(l.marks[i] & FZN_RETAIN_MARK_ARCHIVED))",
		"a segment a keep rule covers is archived out of the live log anyway -- sec 588",
	),
	(
		"pack-archive-packed-only",
		"log/pack.c",
		"\t\tif (!l.segs[i].packed || !(l.marks[i] & FZN_RETAIN_MARK_ARCHIVED)\n",
		"\t\tif (!(l.marks[i] & FZN_RETAIN_MARK_ARCHIVED)\n",
		"a plain segment is archived before it is packed, so the archive holds a fossil with no trailer to verify -- sec 588",
	),
	(
		"log-buckets-archived-still-held",
		"node/log_buckets.c",
		"\t\tif (k > 0 && (size_t)k < PATH_MAX_ && lb->archive[0] && access(path, F_OK) != 0)\n\t\t\tk = snprintf(path, PATH_MAX_, \"%s/%s\", lb->archive, r + 2);",
		"\t\tif (0)\n\t\t\tk = snprintf(path, PATH_MAX_, \"%s/%s\", lb->archive, r + 2);",
		"an archived segment is let go as a file gone, and fetched back from a peer -- sec 588",
	),
	(
		"log-buckets-archived-copy-still-held",
		"node/log_buckets.c",
		"\t\tif (k > 0 && (size_t)k < PATH_MAX_ && lb->archive[0] && access(path, F_OK) != 0)\n\t\t\tk = snprintf(path, PATH_MAX_, \"%s/copy/%s/%s\", lb->archive",
		"\t\tif (0)\n\t\t\tk = snprintf(path, PATH_MAX_, \"%s/copy/%s/%s\", lb->archive",
		"a copy archived is let go as a file gone, and taken again from its host -- sec 590",
	),
	(
		"notes-history-items-are-the-versions",
		"node/notes.c",
		"\t\treturn get_items(n, store, id, historical ? node : NULL, at, left, reply, cap);\n",
		"\t\treturn get_items(n, store, id, NULL, at, left, reply, cap);\n",
		"an earlier version of a checklist answers today's items -- sec 604",
	),
	(
		"notebook-a-lists-version-shows-its-items",
		"gui/notebook_view.cpp",
		"\tif (type == FZN_NOTE_TYPE_LIST && f.value(5) != QStringLiteral(\"pending\"))\n\t\tm_body->setPlainText(items_of(get, nullptr).join(QLatin1Char('\\n')));\n",
		"",
		"a checklist's earlier version shows an empty body -- sec 604",
	),
	(
		"notebook-a-days-versions-alone",
		"gui/notebook_view.cpp",
		"\t\tif (version_day(m_version_items[i]) == day)\n\t\t\tm_history->addItem(version_label(m_version_items[i], false), i);\n",
		"\t\tm_history->addItem(version_label(m_version_items[i], false), i);\n",
		"a day picked lists every version of every day -- sec 605",
	),
	(
		"notebook-a-day-opens-on-its-newest",
		"gui/notebook_view.cpp",
		"\t\t        view_version(day.isEmpty() ? -1 : newest);\n",
		"\t\t        view_version(day.isEmpty() ? -1 : 0);\n",
		"a day picked shows the note's oldest version, of whatever day -- sec 605",
	),
	(
		"notebook-a-days-count",
		"gui/notebook_view.cpp",
		"\t\t\tcount += version_day(items[j]) == day;\n",
		"",
		"every day says it holds one version -- sec 605",
	),
	(
		"events-names-only-hex",
		"node/events.c",
		"\t    || !(strcmp(name, \"-\") == 0\n\t         || word_of(name, FZN_NODE_EVENTS_NAME_MAX, \"0123456789abcdef\")))\n",
		"\t    )\n",
		"a name with a space or a newline in it writes a line a subscriber splits wrongly -- sec 609",
	),
	(
		"routing-document-bound-by-its-hash",
		"node/routing.c",
		"\tif (!fzn_routing_content_hash(r, hash, got)\n\t    || memcmp(got, r->content_hash, FZN_ROUTING_HASH_LEN) != 0)\n\t\treturn FZN_ROUTING_ERR_REFUSED;\n",
		"",
		"a relay edits a user's addresses or metrics and the signature still holds -- sec 611",
	),
	(
		"routing-no-chain-only-the-root",
		"node/routing.c",
		"\t\tif (memcmp(r->signer, root, FZN_PUBKEY_LEN) != 0)\n\t\t\treturn FZN_ROUTING_ERR_REFUSED;\n",
		"",
		"any key signs a user's routing manifest and is taken as the user -- sec 611",
	),
	(
		"routing-chain-ends-at-the-signer",
		"node/routing.c",
		"\t\t            != FZN_CHAIN_OK\n\t\t    || memcmp(chain.grantee, r->signer, FZN_PUBKEY_LEN) != 0)\n",
		"\t\t            != FZN_CHAIN_OK)\n",
		"an admin's chain carried by a key it was not granted to signs as that admin -- sec 611",
	),
	(
		"routing-one-encoding",
		"node/routing.c",
		"\t\tif (r.n > 0u && cmp(&r.entries[r.n - 1u], &e) >= 0)\n",
		"\t\tif (0)\n",
		"one manifest has several encodings, and two hosts derive different hashes for one document -- sec 611",
	),
	(
		"routing-newest-kept",
		"node/routing.c",
		"\tif (fzn_routing_load(store, root, &held) == FZN_ROUTING_OK && !fzn_routing_newer(r, &held))\n\t\treturn FZN_ROUTING_ERR_STALE;\n",
		"",
		"an older manifest replayed replaces the newer, and a user's moved hosts are lost -- sec 611",
	),
	(
		"local-events-own-user-only",
		"node/local.c",
		"\tif (subscribed && verdict != FZN_AUTHZ_DENIED && origin == FZN_ORIGIN_SAME_USER\n",
		"\tif (subscribed && verdict != FZN_AUTHZ_DENIED\n",
		"a service-group member subscribes and hears what the user's node does -- sec 609",
	),
	(
		"messages-given-up-only-for-a-removed-contact",
		"node/messages.c",
		"\t\tif ((b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0)\n\t\t    || stands(ctx, contact))\n",
		"\t\tif (b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0)\n",
		"a line handed over for a contact who still stands is marked not delivered, and given up on -- sec 607",
	),
	(
		"messages-given-up-only-while-handed-over",
		"node/messages.c",
		"\t\t\t\tif (page[i].direction != FZN_MESSAGE_OUT\n\t\t\t\t    || (page[i].state != FZN_MESSAGE_HANDED_OVER\n\t\t\t\t        && !(page[i].state == 0u && gone)))\n",
		"\t\t\t\tif (page[i].direction != FZN_MESSAGE_OUT)\n",
		"a line already delivered is marked not delivered when its contact goes -- secs 607, 616",
	),
	(
		"notebook-history-kept-across-a-refresh",
		"gui/notebook_view.cpp",
		"\tif (m_viewing >= 0 && show_version(m_viewing))\n\t\treturn;\n",
		"",
		"the host's refresh timer takes the reader off the version they were reading -- sec 603",
	),
	(
		"notebook-another-note-shows-its-current",
		"gui/notebook_view.cpp",
		"\tm_open = id;\n\tm_viewing = -1;\n\trefresh_note();\n\trefresh_shares();\n\treturn !m_open.isEmpty();\n",
		"\tm_open = id;\n\trefresh_note();\n\trefresh_shares();\n\treturn !m_open.isEmpty();\n",
		"opening another note shows the version number read in the last, of this one -- sec 603",
	),
	(
		"notebook-a-version-is-read-only",
		"gui/notebook_view.cpp",
		"\tm_labels->setReadOnly(true);\n\tm_body->setReadOnly(true);\n",
		"\tm_labels->setReadOnly(true);\n",
		"an earlier version can be typed into as though it were the note -- sec 603",
	),
	(
		"release-signed-by-its-host",
		"node/piece_buckets.c",
		"\tif (memcmp(subject, pb->self, 32u) != 0\n\t    || !pb->sign->verify(pb->sign->ctx, host, msg, release_msg(rec, msg),\n\t                         fzn_piece_wire_fzn_erasure_release_sig_ptr(v)))\n",
		"\tif (memcmp(subject, pb->self, 32u) != 0)\n",
		"any peer can have a keeper let go of any piece it keeps -- sec 602",
	),
	(
		"release-only-of-its-hosts-pieces",
		"node/piece_buckets.c",
		"\t\t           && memcmp(got, piece_id, FZN_BUCKETS_ID_LEN) == 0\n\t\t           && memcmp(bytes + 2u + FZN_BUCKETS_ID_LEN, host, 32u) == 0;\n",
		"\t\t           && memcmp(got, piece_id, FZN_BUCKETS_ID_LEN) == 0;\n",
		"a host releases pieces of another host's item, signing as itself -- sec 602",
	),
	(
		"release-signature-labelled",
		"node/piece_buckets.c",
		"\tmemcpy(msg, REL_LABEL, sizeof(REL_LABEL));\n\tmemcpy(msg + sizeof(REL_LABEL), rec, REL_SIG);\n",
		"\tmemset(msg, 0, sizeof(REL_LABEL));\n\tmemcpy(msg + sizeof(REL_LABEL), rec, REL_SIG);\n",
		"a release's signature is over no label, so one over other bytes the key signs could pass for one -- sec 602",
	),
	(
		"release-placed-on-this-host",
		"node/piece_buckets.c",
		"\tif (memcmp(subject, pb->self, 32u) != 0\n",
		"\tif (0\n",
		"a release placed on another host is taken here, and lets go of this host's piece -- sec 602",
	),
	(
		"heard-never-earlier",
		"node/heard.c",
		"\tif (fzn_heard_when(store, host, &was) == FZN_HEARD_OK && was >= at_us)\n\t\treturn FZN_HEARD_OK;\n",
		"",
		"a clock stepped back makes a keeper heard long ago, and its piece moves off a host that answered -- sec 601",
	),
	(
		"heard-row-is-its-version",
		"node/heard.c",
		" || fzn_heard_row_fzn_heard_validate(v) != SITU_OK)\n",
		")\n",
		"a row of another layout is read as a time -- sec 601",
	),
	(
		"pieces-kept-only-where-their-head-says",
		"node/piece_buckets.c",
		"\tif (memcmp(subject, pb->self, 32u) != 0 || len < FZN_PIECE_HEAD_LEN\n\t    || memcmp(item + 77u, pb->self, 32u) != 0)\n",
		"\tif (memcmp(subject, pb->self, 32u) != 0 || len < FZN_PIECE_HEAD_LEN)\n",
		"a piece placed on another host is kept here under this host's bucket -- sec 601",
	),
	(
		"pieces-name-their-keeper",
		"node/pieces.c",
		"\t\tmemcpy(head + OFF_KEEPER, keepers[i], 32u);\n",
		"",
		"a piece names no keeper, so moving it to another is the same bytes and the same id -- sec 601",
	),
	(
		"settings-gone-at-most-ten-years",
		"state/schema.c",
		"if (len - 1u > digits_of(max / unit) || n > max / unit || n * unit < min)",
		"if (len - 1u > digits_of(max) || n > max || n * unit < min)",
		"archive/gone past ten years counts, and in seconds overflows -- secs 601, 1408",
	),
	(
		"reconcile-a-lost-item-taken-back",
		"node/reconcile.c",
		"\t\tif (fzn_buckets_has(&b, (fzn_buckets_kind_t)kind, id) && !lost(&b, taker, kind, id))\n",
		"\t\tif (fzn_buckets_has(&b, (fzn_buckets_kind_t)kind, id))\n",
		"a keeper that lost a piece's file refuses it back as held, and the piece is gone for good -- sec 600",
	),
	(
		"reconcile-unreadable-not-held",
		"node/reconcile.c",
		"\t               != FZN_BUCKETS_OK\n\t\t    || !readable(kind_filer, ref, ref_len, size))\n\t\t\tsize = 0;\n",
		"\t               != FZN_BUCKETS_OK)\n\t\t\tsize = 0;\n",
		"a keeper whose piece's file is gone is counted holding it -- sec 600",
	),
	(
		"reconcile-fetched-one-is-its-ids",
		"node/reconcile.c",
		"\tif (!fzn_buckets_id(hash, out, total, got_id)\n\t    || memcmp(got_id, id, FZN_BUCKETS_ID_LEN) != 0)\n\t\treturn FZN_RECONCILE_ERR_SHAPE;\n\t*len = total;\n",
		"\t*len = total;\n",
		"a piece changed in a byte is fetched to rebuild from, and outvotes a good one -- sec 600",
	),
	(
		"reconcile-item-served-by-its-own-gate",
		"node/reconcile.c",
		"\tif (err != FZN_BUCKETS_ABSENT && !served(gate, kind, subject)\n\t    && !(gate && gate->serves_item && ",
		"\tif (err != FZN_BUCKETS_ABSENT && !served(gate, kind, subject)\n\t    && !(0 && gate && gate->serves_item && ",
		"a host cannot learn its pieces are held, so none is ever counted and every whole is kept -- sec 599",
	),
	(
		"pieces-say-whose-item",
		"node/pieces.c",
		"\tmemcpy(head + OFF_HOST, host, 32u);\n",
		"",
		"a piece names no host, and the host whose item it is cannot be served it -- sec 599",
	),
	(
		"pieces-let-go-removes-the-file",
		"node/piece_buckets.c",
		"\treturn remove(path) == 0 || errno == ENOENT;\n}",
		"\treturn 1;\n}",
		"a piece let go stays on disk, and counting saves nothing -- sec 599",
	),
	(
		"pieces-kept-only-on-their-keeper",
		"node/piece_buckets.c",
		"\tif (memcmp(subject, pb->self, 32u) != 0 || len < FZN_PIECE_HEAD_LEN\n",
		"\tif (len < FZN_PIECE_HEAD_LEN\n",
		"a host keeps pieces placed on others, and the pieces no longer spread one to a host -- sec 597",
	),
	(
		"pieces-wanted-only-by-their-keeper",
		"node/piece_buckets.c",
		"\treturn pb && memcmp(subject, pb->self, 32u) == 0;\n",
		"\treturn pb != NULL;\n",
		"a piece placed on another host is sent here whole only to be refused -- sec 597",
	),
	(
		"pieces-cut-read-unvalidated",
		"node/piece_buckets.c",
		"\t\t    || fzn_piece_wire_fzn_erasure_cut_validate(v) != SITU_OK\n",
		"\t\t    || 0\n",
		"a placement of more than 32 keepers, or a k of 0, read as a cut -- secs 601, 1371",
	),
	(
		"pieces-release-unvalidated",
		"node/piece_buckets.c",
		"\t    || fzn_piece_wire_fzn_erasure_release_validate(v) != SITU_OK)\n\t\treturn FZN_NODE_APPLY_REFUSED;\n",
		"\t    )\n\t\treturn FZN_NODE_APPLY_REFUSED;\n",
		"a release naming an index past any cut taken -- secs 602, 1371",
	),
	(
		"pieces-kept-whole",
		"node/pieces.c",
		"\t\t    || need != len)\n\t\t\treturn FZN_PIECES_ERR_MALFORMED;\n\t\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);\n",
		"\t\t    || need > len)\n\t\t\treturn FZN_PIECES_ERR_MALFORMED;\n\t\tsitu_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);\n",
		"a piece cut short is kept, and its rebuild reads past what it holds -- sec 597",
	),
	(
		"pieces-made-under-a-new-archive",
		"node/pieces.c",
		"\tif (!make_dir(dir)) {\n\t\tfree(pieces);\n",
		"\tif (mkdir(dir, 0700) != 0 && errno != EEXIST) {\n\t\tfree(pieces);\n",
		"a host that never archived cannot keep pieces, and refuses every one placed on it -- sec 597",
	),
	(
		"log-buckets-take-the-archived",
		"node/log_buckets.c",
		"\tif (lb->archive[0])\n\t\tok = scan_dir(lb, lb->archive, taken, let_go) && ok;\n",
		"",
		"a segment packed and archived in one pass is in no bucket: never served, counted or cut -- sec 597",
	),
	(
		"pieces-rebuild-checked-against-the-id",
		"node/pieces.c",
		"\t\t    && fzn_buckets_id(hash, out, item_len, check)\n\t\t    && memcmp(check, id, FZN_BUCKETS_ID_LEN) == 0) {\n\t\t\t*len = item_len;\n\t\t\tif (used)\n\t\t\t\t*used = mask;\n\t\t\treturn FZN_PIECES_OK;\n\t\t}\n\t}\n\treturn FZN_PIECES_ERR_NO_MATCH;",
		"\t\t    ) {\n\t\t\t*len = item_len;\n\t\t\tif (used)\n\t\t\t\t*used = mask;\n\t\t\treturn FZN_PIECES_OK;\n\t\t}\n\t}\n\treturn FZN_PIECES_ERR_NO_MATCH;",
		"a piece wrong in a byte rebuilds a wrong item, and it is handed on as the archived segment -- sec 595",
	),
	(
		"pieces-head-is-the-items",
		"node/pieces.c",
		"\tif (head[OFF_KIND] != kind || !head_ok(head)\n",
		"\tif (!head_ok(head)\n",
		"a piece of another kind of item is taken into this one's rebuild -- sec 595",
	),
	(
		"erasure-field-polynomial",
		"chunk/erasure.c",
		"\t\t\tx ^= 0x11du;\n",
		"\t\t\tx ^= 0x11bu;\n",
		"the field's tables built on a polynomial 2 does not generate, so products and inverses are wrong -- sec 594",
	),
	(
		"erasure-decode-swaps-for-a-pivot",
		"chunk/erasure.c",
		"\t\tif (p != c)\n\t\t\tfor (i = 0; i < k; i++) {",
		"\t\tif (0)\n\t\t\tfor (i = 0; i < k; i++) {",
		"a missing data piece leaves a zero on the diagonal, and the inverse is taken without the row that clears it -- sec 594",
	),
	(
		"erasure-decode-needs-k",
		"chunk/erasure.c",
		"\tif (n < k)\n\t\treturn FZN_ERASURE_ERR_TOO_FEW;\n",
		"",
		"fewer pieces than k rebuild from rows never filled -- sec 594",
	),
	(
		"settings-address-port-five-digits",
		"state/schema.c",
		"\tif (len - space - 1u > 5u || (host_cap && space >= host_cap))\n",
		"\tif (host_cap && space >= host_cap)\n",
		"a member's port padded past five digits is taken where the hand parser refused it; schema_agree_fuzz -- secs 579, 1408",
	),
	(
		"settings-address-host-room",
		"state/schema.c",
		"\tif (len - space - 1u > 5u || (host_cap && space >= host_cap))\n",
		"\tif (len - space - 1u > 5u)\n",
		"a host longer than the caller's room is copied into it -- the grammar's characters are situ's now (secs 579, 1408)",
	),
	(
		"siblings-prekey-carried-by-its-host",
		"node/siblings.c",
		"\t    || !fzn_ct_memeq(record.host, carrier, FZN_PUBKEY_LEN)\n",
		"",
		"a member carries another host's prekey and every sibling pairs a key the member chose -- sec 579",
	),
	(
		"siblings-prekey-newest-kept",
		"node/siblings.c",
		"\t\tif (held.created_at >= record.created_at)\n\t\t\treturn FZN_NODE_SIBLINGS_STALE;\n",
		"",
		"an older prekey replayed replaces a sibling's newer one, and siblings pair a key it retired -- sec 579",
	),
	(
		"apply-prekey-waits-for-a-chain",
		"node/apply.c",
		"\tint judged = fzn_node_apply_rank(ap, signer, FZN_SCOPE_HOST, signer, &rank);\n\n\tif (judged == 0)\n\t\treturn WAIT;\n",
		"\tint judged = fzn_node_apply_rank(ap, signer, FZN_SCOPE_HOST, signer, &rank);\n\n\tif (judged == 0)\n\t\tjudged = 1;\n",
		"a stranger's prekey, carried in a stream with no chain, is kept as a sibling's and paired -- sec 579",
	),
	(
		"apply-chain-walks-a-delegable-grant-first",
		"node/apply.c",
		"\t\t\tif ((g->hop[FZN_HOP_OFF_DELEGABLE] == 1u) != (pass == 0u)\n",
		"\t\t\tif (pass != 0u\n",
		"a member's chain is walked through a sibling's grant, and a revoked sibling takes the member's records with it -- sec 579",
	),
	(
		"apply-grant-waits-for-a-rooted-grantor",
		"node/apply.c",
		"\tif (!ever_root(ap, fzn_hop_grantor(hop))) {\n",
		"\tif (0) {\n",
		"a stranger's grants fill the index, and every genuine grant after them is refused -- sec 700",
	),
	(
		"apply-root-record-waits-for-a-root",
		"node/apply.c",
		"\t\tif (!ever_root(ap, signer))\n\t\t\treturn WAIT;\n",
		"",
		"a stranger's root records fill the root log, and the root's own after them are refused -- sec 700",
	),
	(
		"admin-extension-only-a-standing-contact",
		"node/admin.c",
		"\t\tif (shared && !fzn_node_admin_contact_of(admin, req->sender, whose)\n",
		"\t\tif (0 && !fzn_node_admin_contact_of(admin, req->sender, whose)\n",
		"a removed contact's extension requests are still served, as a contact's -- sec 454, 701",
	),
	(
		"apply-roots-full-waits-for-room",
		"node/apply.c",
		"\t       : rerr == FZN_NODE_ROOTS_FULL ? FULL\n",
		"\t       : rerr == FZN_NODE_ROOTS_FULL ? REFUSED\n",
		"a root record refused for want of room is marked applied and lost for good -- sec 703",
	),
	(
		"roots-learn-says-full",
		"node/roots.c",
		"\t\tif (err == FZN_ROOT_LOG_ERR_FULL)\n\t\t\treturn FZN_NODE_ROOTS_FULL;\n\t\tif (err != FZN_ROOT_LOG_OK)\n\t\t\treturn FZN_NODE_ROOTS_REFUSED;\n\t}\n\tsettle(roots);",
		"\t\tif (err != FZN_ROOT_LOG_OK)\n\t\t\treturn FZN_NODE_ROOTS_REFUSED;\n\t}\n\tsettle(roots);",
		"a full table reads as a refused record, and nothing gives the node room -- sec 703",
	),
	(
		"contact-devices-list-says-room",
		"node/contact_devices.c",
		"device_walked, &w))\n\t\treturn FZN_CONTACT_DEVICE_ERR_BACKEND;\n\t*count = w.n;\n\treturn w.n > cap ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;",
		"device_walked, &w))\n\t\treturn FZN_CONTACT_DEVICE_ERR_BACKEND;\n\t*count = w.n;\n\treturn FZN_CONTACT_DEVICE_OK;",
		"more contact devices kept than the caller's room reads as the whole list, and the rest are never delivered to -- sec 704",
	),
	(
		"pair-estate-walks-every-pairing",
		"node/pair.c",
		"\tfzn_wipe(&p, sizeof(p));\n\treturn w->found != 2;\n",
		"\tfzn_wipe(&p, sizeof(p));\n\treturn 0;\n",
		"a member's estate pairing past the first it holds is never found, and it starts without its grant -- sec 704",
	),
	(
		"settings-forget-clears-every-batch",
		"node/settings.c",
		"\t} while (full);\n",
		"\t} while (0 && full);\n",
		"clears past their window beyond one walk's batch are never forgotten, and the settings grow for good -- sec 704",
	),
	(
		"peers-load-says-room",
		"node/peer_persist.c",
		"\treturn w.n > cap ? FZN_PERSIST_ERR_ROOM : FZN_PERSIST_OK;",
		"\treturn FZN_PERSIST_OK;",
		"more peers stored than the caller's room reads as a whole set, and some are served nothing -- sec 704",
	),
	(
		"persist-file-walks-its-slots",
		"persist/persist_file.c",
		"\tstore->ops.each = file_each;\n",
		"\tstore->ops.each = NULL;\n",
		"a file store walks a slot through a list's fixed room, and a slot past it is never read -- sec 704",
	),
	(
		"persist-each-refuses-a-blind-backend",
		"persist/persist.c",
		"\tif (!ops->list || each_in_room\n",
		"\tif (each_in_room\n",
		"a backend that can neither walk nor list reads as a store holding nobody, rather than as one that cannot say -- sec 367, 704",
	),
	(
		"persist-each-fallback-not-nested",
		"persist/persist.c",
		"\tif (!ops->list || each_in_room\n",
		"\tif (!ops->list\n",
		"a walk begun inside another's fallback overwrites the subjects it is handing out -- sec 704",
	),
	(
		"admin-peers-reload-asks-for-room",
		"node/admin.c",
		"\tif (err == FZN_PERSIST_ERR_ROOM && admin->peers_room\n",
		"\tif (0 && err == FZN_PERSIST_ERR_ROOM && admin->peers_room\n",
		"a pairing past the peer set's room leaves the running node without the device -- sec 704",
	),
	(
		"contact-list-says-room",
		"contact/contact.c",
		"\tif (in.n > cap)\n\t\treturn FZN_CONTACT_ERR_ROOM;\n",
		"\tif (0)\n\t\treturn FZN_CONTACT_ERR_ROOM;\n",
		"more contacts stored than the caller's room read as the whole list, and the rest are never shown -- sec 704",
	),
	(
		"admin-contacts-asks-for-room",
		"node/admin.c",
		"\tif (cerr == FZN_CONTACT_ERR_ROOM && admin->contacts_room\n",
		"\tif (0 && cerr == FZN_CONTACT_ERR_ROOM && admin->contacts_room\n",
		"a contact list past the borrowed room is answered as a failure, not listed again in room -- sec 704",
	),
	(
		"roster-full-names-its-table",
		"node/roster.c",
		"\t\t\tnr->entries_wanted = nr->roster.used + 1u;\n\t\t\treturn FZN_NODE_ROSTER_FULL;\n",
		"\t\t\treturn FZN_NODE_ROSTER_REFUSED;\n",
		"a contact meeting a full roster is refused as though it were forged, and nobody grows the table -- sec 704",
	),
	(
		"roster-load-stops-on-full",
		"node/roster.c",
		"\tif (err == FZN_NODE_ROSTER_FULL) {\n\t\tw->err = err;\n",
		"\tif (0 && err == FZN_NODE_ROSTER_FULL) {\n\t\tw->err = err;\n",
		"a node coming up to more contacts than its tables hold starts without the rest -- sec 704",
	),
	(
		"revoke-roster-full-waits",
		"node/revoke.c",
		"\t\tif (rerr == FZN_NODE_ROSTER_FULL)\n",
		"\t\tif (0 && rerr == FZN_NODE_ROSTER_FULL)\n",
		"a contact arriving at a full roster is marked applied and lost for good -- sec 704",
	),
	(
		"admin-roster-asks-for-room",
		"node/admin.c",
		"\tif (err == FZN_NODE_ROSTER_FULL && admin->roster_room\n",
		"\tif (0 && err == FZN_NODE_ROSTER_FULL && admin->roster_room\n",
		"a contact added past the roster's tables is answered an error, its name kept and every member without it -- sec 704",
	),
	(
		"apply-chain-tries-every-grant",
		"node/apply.c",
		"\t\t\tif (walk_up(w, g->grantor, depth + 1u, depth_out))\n\t\t\t\treturn 1;\n",
		"\t\t\treturn walk_up(w, g->grantor, depth + 1u, depth_out);\n",
		"a stranger's grant naming a member hides the member's real chain, and its acts wait for ever -- sec 700",
	),
	(
		"pairing-from-grant-ends-at-this-device",
		"node/pair.c",
		"\t    || !fzn_ct_memeq(verified.grantee, device->pubkey, FZN_PUBKEY_LEN))\n\t\treturn FZN_NODE_PAIR_REFUSED;\n\t/* THE PREKEY IS THE GRANTOR'S",
		"\t    )\n\t\treturn FZN_NODE_PAIR_REFUSED;\n\t/* THE PREKEY IS THE GRANTOR'S",
		"a device builds a pairing from another device's grant, and a session the sponsor holds no peer for -- sec 579",
	),
	(
		"pairing-from-grant-prekey-is-the-grantors",
		"node/pair.c",
		"\t        && !fzn_ct_memeq(record.host, fzn_hop_grantor(hops[hop_count - 1u]), FZN_PUBKEY_LEN))\n",
		"\t        && 0)\n",
		"a pairing to a sibling is built over another node's prekey, so its requests seal to a key the sibling does not hold -- sec 579",
	),
	(
		"admin-sibling-served-already-left",
		"node/admin.c",
		"\t\tif (fzn_ct_memeq(admin->state->peers[i].sender, record.host, FZN_PUBKEY_LEN))\n\t\t\treturn 0;\n\tauthority = admin->authority;\n",
		"\tauthority = admin->authority;\n",
		"a member this node admitted is paired again as a sibling, and loses the delegable grant it joined with -- sec 579",
	),
	(
		"apply-object-revocation-signer-is-its-issuer",
		"node/apply.c",
		"\t\tat = FZN_REV_OFF_ISSUER;",
		"\t\tat = 2u;",
		"a reconciled revocation is judged under its capability's bytes as a key, and never applies -- sec 562",
	),
	(
		"admin-remote-needs-admin-rank",
		"node/admin.c",
		"\t               == 1\n\t       && rank >= FZN_SETTING_RANK_ADMIN;",
		"\t               == 1;",
		"a member with only its own host's rank runs every verb remotely -- secs 543, 562",
	),
	(
		"admin-removal-says-a-higher-rank-keeps-it",
		"node/admin.c",
		"\t\treturn answer_text(reply, cap, FZN_REPLY_ERROR,\n\t\t                   \"a higher rank keeps the rule, which this node's clear does not reach\");",
		"\t\treturn answer_text(reply, cap, FZN_REPLY_OK, NULL);",
		"a removal a higher rank outlasts answers ok, and the operator believes the rule gone -- secs 541, 562",
	),
	(
		"node-messages-give-as-sender",
		"node/messages.c",
		"\t\t                             fzn_keys_wire_fzn_message_key_given_epoch_get(e), sender,",
		"\t\t                             fzn_keys_wire_fzn_message_key_given_epoch_get(e), nm->m.issuer,",
		"a key a member gives is kept as the taker's own, under a device that never drew it -- sec 527",
	),
	(
		"node-messages-take-only-asked",
		"node/messages.c",
		"\t\t\twas_asked = key_place_is(&asked[j], e, epoch, device);",
		"\t\t\twas_asked = 1;",
		"a KEYS answer plants a key for any place it names -- sec 527",
	),
	(
		"node-messages-answer-no-more-than-asked",
		"node/messages.c",
		"\t    || (count = fzn_keys_wire_fzn_message_keys_count_get(v)) > n)",
		"\t    || (count = fzn_keys_wire_fzn_message_keys_count_get(v)) > 8u)",
		"an answer carrying more keys than were asked is read -- sec 527",
	),
	(
		"node-messages-give-only-own",
		"node/messages.c",
		"\t} else if (held) {\n\t\tdrop_key(nm->lacks, &nm->n_lacks, contact, epoch, device);",
		"\t} else if (held) {\n\t\tnote_key(nm, nm->gives, &nm->n_gives, contact, epoch, device);\n\t\tdrop_key(nm->lacks, &nm->n_lacks, contact, epoch, device);",
		"another device's key is given as this node's own -- sec 527",
	),
	(
		"node-messages-cursor-kept",
		"node/messages.c",
		"\t\tif (same_key(nm->cursors[k].key, device))\n\t\t\treturn &nm->cursors[k].at;\n\tif (!make)",
		"\t\tif (0)\n\t\t\treturn &nm->cursors[k].at;\n\tif (!make)",
		"every absorb reads every stream from the beginning again -- sec 527",
	),
	(
		"node-messages-own-user-only",
		"node/messages.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED, \"messages need this node's own user\");",
		"\tif (0)\n\t\treturn say(reply, reply_cap, FZN_REPLY_DENIED, \"messages need this node's own user\");",
		"another user on the machine reads and writes the conversations -- sec 527",
	),
	(
		"messages-page-from-the-index",
		"messages/messages.c",
		"\tif (contact) {\n\t\tn = count_of(m, contact);",
		"\tif (0) {\n\t\tn = count_of(m, contact);",
		"one conversation's page reads every conversation's records -- sec 528",
	),
	(
		"messages-absorb-past-the-cursor",
		"messages/messages.c",
		"\tint fresh = seq > *done;",
		"\tint fresh = 1;",
		"an absorb takes in again what was taken in, and indexes it twice -- sec 528",
	),
	(
		"messages-absorb-oldest-first",
		"messages/messages.c",
		"\t\t\tif (best == m->device_count || w[d].issued < w[best].issued\n",
		"\t\t\tif (best == m->device_count || 0\n",
		"streams are taken in device by device, so a rebuilt conversation is out of order -- sec 528",
	),
	(
		"messages-newest-read-wins",
		"messages/messages.c",
		"\t    && len == READ_ROW_LEN && fzn_get_be64(held + FZN_MESSAGE_ID_LEN) > at)",
		"\t    && len == READ_ROW_LEN && 0)",
		"an older read position arriving later replaces a newer one -- sec 528",
	),
	(
		"messages-unread-stops-at-read",
		"messages/messages.c",
		"\t\tif (has_read && memcmp(e.id, read_id, FZN_MESSAGE_ID_LEN) == 0)",
		"\t\tif (0)",
		"unread counts every line in, read or not -- sec 528",
	),
	(
		"messages-import-checks-held",
		"messages/messages.c",
		"\tif (fzn_messages_held(m, contact, direction, id)\n\t    || written_unindexed(",
		"\tif (0\n\t    || written_unindexed(",
		"an import writes a line the user's devices already hold, once per device that held it -- sec 528",
	),
	(
		"messages-own-line-indexed-at-once",
		"messages/messages.c",
		"\tif (took_own(m, before)\n\t    && (!fzn_message_line_read(bodies[parts - 1u], body_len[parts - 1u], &last)",
		"\tif (0\n\t    && (!fzn_message_line_read(bodies[parts - 1u], body_len[parts - 1u], &last)",
		"a line written here is not in its conversation until an absorb -- sec 528",
	),
	(
		"node-messages-write-is-fresh",
		"node/messages.c",
		"\tnm->fresh = 1;\n\treturn say(reply, cap, FZN_REPLY_OK, NULL);\n}\n\n/* `get message",
		"\treturn say(reply, cap, FZN_REPLY_OK, NULL);\n}\n\n/* `get message",
		"a write through the verbs waits for the next round to travel -- sec 528",
	),
	(
		"gui-empty-trash-asks-first",
		"gui/notebook_view.cpp",
		"\tconnect(m_empty, &QPushButton::clicked, this, [this]() { ask_empty_trash(); });",
		"\tconnect(m_empty, &QPushButton::clicked, this, [this]() { empty_trash(); });",
		"one click erases the trash, which cannot be undone -- sec 529",
	),
	(
		"gui-new-folder-asks-name",
		"gui/notebook_view.cpp",
		"\tconnect(m_new_folder, &QPushButton::clicked, this, [this]() { ask_new_folder(); });",
		"\tconnect(m_new_folder, &QPushButton::clicked, this, [this]() { new_folder(QStringLiteral(\"New folder\")); });",
		"every folder is made as \"New folder\", its name never asked -- sec 529",
	),
	(
		"gui-create-waits-for-a-name",
		"gui/notebook_view.cpp",
		"\t\tm_folder_create->setEnabled(false);\n",
		"",
		"Create is offered before a name is typed -- sec 529",
	),
	(
		"opjournal-refused-entry-takes-bytes-back",
		"node/opjournal.c",
		"\t\tif (e->flags & FZN_OPJOURNAL_BYTES_KEPT) {\n\t\t\t(void)oj->base->remove(oj->base->ctx, FZN_PERSIST_OP_BYTES, key);",
		"\t\tif (0) {\n\t\t\t(void)oj->base->remove(oj->base->ctx, FZN_PERSIST_OP_BYTES, key);",
		"bytes kept for an entry the journal refused stay, under a place the next entry then takes -- sec 524",
	),
	(
		"store-file-forget-closes-cache",
		"record/store_file.c",
		"\t\tfzn_record_store_file_close(file);\n\treturn unlink(path)",
		"\t\t;\n\treturn unlink(path)",
		"a forgotten stream's descriptor stays cached, and the next write to it lands in the unlinked file -- sec 524",
	),
	(
		"note-payload-partitions",
		"notes/note.c",
		"\tif (fzn_note_row_fzn_note_payload_required(payload, len, &need) != SITU_OK || need != len)\n",
		"\tif (fzn_note_row_fzn_note_payload_required(payload, len, &need) != SITU_OK || need > len)\n",
		"a payload whose lengths leave bytes over is two encodings of one note, and bytes nobody owns ride inside a sealed blob -- sec 513",
	),
	(
		"note-meta-is-exactly-its-length",
		"notes/note.c",
		"\tif (content_len != FZN_NOTE_META_LEN)\n\t\treturn FZN_NOTE_ERR_PARTITION;",
		"",
		"a meta with trailing bytes is a second encoding of one record's note -- sec 513",
	),
	(
		"note-meta-knows-its-flags",
		"notes/note.c",
		"\tif (checked != SITU_OK)\n\t\treturn which == FZN_NOTE_ROW_FZN_NOTE_META_FLAGS_CHECK",
		"\tif (checked != SITU_OK && which != FZN_NOTE_ROW_FZN_NOTE_META_FLAGS_CHECK)\n\t\treturn which == FZN_NOTE_ROW_FZN_NOTE_META_FLAGS_CHECK",
		"a version-2 note claiming TEXT_IS_BLOB, or a flag this build does not know, reads as one it does -- sec 513",
	),
	(
		"note-payload-bounds-the-title",
		"notes/note.c",
		"\tif (checked != SITU_OK)\n\t\treturn which == FZN_NOTE_ROW_FZN_NOTE_PAYLOAD_TITLE_LEN_CHECK",
		"\tif (checked != SITU_OK && which != FZN_NOTE_ROW_FZN_NOTE_PAYLOAD_TITLE_LEN_CHECK)\n\t\treturn which == FZN_NOTE_ROW_FZN_NOTE_PAYLOAD_TITLE_LEN_CHECK",
		"a title or labels past the bounds a listing caches overflow the cache entry every note gets -- sec 513",
	),
	(
		"messages-deliver-only-sending",
		"node/messages.c",
		"\t\t    || (line.state != 0u && !(d->settle && line.state == FZN_MESSAGE_DELIVERED))\n",
		"\t\t    || (0 && !(d->settle && line.state == FZN_MESSAGE_DELIVERED))\n",
		"a delivered or settled line is offered again every round, for ever -- secs 613, 615",
	),
	(
		"messages-deliver-own-device-only",
		"node/messages.c",
		"\t\tif (!same_key(line.device, nm->m.issuer)\n\t\t    && !(nm->takes_over && ",
		"\t\tif (0\n\t\t    && !(nm->takes_over && ",
		"every device of the user offers every line, and the device that wrote it is not the one that sends -- secs 613, 616",
	),
	(
		"messages-delivered-names-the-line",
		"node/messages.c",
		"\t    || memcmp(fzn_deliver_wire_fzn_message_delivered_id_ptr(v), id, FZN_MESSAGE_ID_LEN) != 0)\n",
		"\t    || 0)\n",
		"an answer about another line marks this one delivered, and a line nobody holds is never sent -- sec 613",
	),
	(
		"messages-delivered-exact-length",
		"node/messages.c",
		"\tif (!reply || reply_len != FZN_NODE_MESSAGES_DELIVERED_LEN)\n",
		"\tif (!reply)\n",
		"an answer cut short is read past its end and taken as held -- sec 613",
	),
	(
		"messages-refused-stops",
		"node/messages.c",
		"\tif (got == 0) {\n\t\td->tally.refused++;\n\t\treturn deliver_end(d, done, FZN_MESSAGES_OK);\n\t}\n",
		"\tif (got == 0) {\n\t\td->tally.refused++;\n\t\td->i++;\n\t\treturn deliver_next(d, request, request_len, done);\n\t}\n",
		"a host that keeps no messages is offered every line in turn, each refused -- sec 613",
	),
	(
		"messages-contact-refused-files-nothing",
		"node/messages.c",
		"\tif (keeps) {\n\t\t/* HELD ALREADY IS HELD",
		"\tif (1) {\n\t\t/* HELD ALREADY IS HELD",
		"a host that keeps no messages files the line anyway, against its user's rules -- sec 613",
	),
	(
		"messages-keeps-only-a-keep-rule",
		"messages/messages.c",
		"\t\tif (rules[r].kind == FZN_RETAIN_KEEP\n\t\t    && fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact))",
		"\t\tif (1\n\t\t    && fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact))",
		"under a drop policy a prune rule reads as keeping, and a host keeping nothing takes lines -- sec 613",
	),
	(
		"contact-device-chain-ends-at-its-host",
		"node/contact_devices.c",
		"\t            != FZN_CHAIN_OK\n\t    || memcmp(chain.grantee, record.host, FZN_PUBKEY_LEN) != 0)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n\treturn FZN_CONTACT_DEVICE_OK;\n}",
		"\t            != FZN_CHAIN_OK)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n\treturn FZN_CONTACT_DEVICE_OK;\n}",
		"any key's record rides on another device's chain, and a stranger is paired as a contact's device -- sec 614",
	),
	(
		"contact-device-unchained-is-the-owner",
		"node/contact_devices.c",
		"\t\treturn memcmp(record.host, d->owner, FZN_PUBKEY_LEN) == 0\n\t\t               ? FZN_CONTACT_DEVICE_OK\n\t\t               : FZN_CONTACT_DEVICE_ERR_REFUSED;\n",
		"\t\treturn FZN_CONTACT_DEVICE_OK;\n",
		"any key with no chain passes as the contact's own device -- sec 614",
	),
	(
		"contact-device-record-signed",
		"node/contact_devices.c",
		"\tif (fzn_prekey_open(d->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK\n\t    || fzn_prekey_verify(record, sign) != FZN_PREKEY_OK)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n",
		"\tif (fzn_prekey_open(d->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)\n\t\treturn FZN_CONTACT_DEVICE_ERR_REFUSED;\n",
		"a prekey swapped in transit is paired, and its holder reads what the device sends -- sec 614",
	),
	(
		"contact-device-older-record-stale",
		"node/contact_devices.c",
		"\t    && created_at(held.record) > created_at(d->record))\n",
		"\t    && 0)\n",
		"an older record replayed replaces the newer, and the device's sessions break -- sec 614",
	),
	(
		"contact-device-row-under-its-key",
		"node/contact_devices.c",
		"\tif (fzn_contact_device_decode(bytes, len, out) != FZN_CONTACT_DEVICE_OK\n\t    || memcmp(fzn_contact_device_key(out), key, FZN_PUBKEY_LEN) != 0)\n",
		"\tif (fzn_contact_device_decode(bytes, len, out) != FZN_CONTACT_DEVICE_OK)\n",
		"a row filed under one key reads as another device -- sec 614",
	),
	(
		"contact-device-exact-length",
		"node/contact_devices.c",
		"\t    || fzn_contact_devices_wire_fzn_contact_device_required(bytes, (uint32_t)len, &need) != SITU_OK\n\t    || need != len)\n",
		"\t    || fzn_contact_devices_wire_fzn_contact_device_required(bytes, (uint32_t)len, &need) != SITU_OK\n\t    || need > len)\n",
		"an entry with trailing bytes decodes, two encodings of one entry -- sec 614",
	),
	(
		"contact-devices-page-names-its-from",
		"node/contact_devices.c",
		"\t    || fzn_contact_devices_wire_fzn_contact_devices_list_from_get(v) != q->from)\n",
		"\t    || 0)\n",
		"a page answering another query is taken, and entries are skipped or doubled -- sec 614",
	),
	(
		"contact-devices-page-exact",
		"node/contact_devices.c",
		"\t    || fzn_contact_devices_wire_fzn_contact_devices_list_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t    || need != reply_len)\n",
		"\t    || fzn_contact_devices_wire_fzn_contact_devices_list_required(reply, (uint32_t)reply_len, &need) != SITU_OK\n\t    || need > reply_len)\n",
		"a page with trailing bytes is taken -- sec 614",
	),
	(
		"share-chain-anchored-at-this-node",
		"node/node.c",
		"\t\town.roots = NULL;\n\t\trevocations = &own;\n",
		"\t\t(void)own;\n",
		"on a member that is no root, every contact's chain is WRONG_ROOT, and no contact reaches it -- sec 614",
	),
	(
		"serve-holds-the-peer-by-value",
		"node/serve.c",
		"\theld = *peer;\n\tpeer = &held;\n",
		"\t(void)held;\n",
		"a handler that reloads the peer set seals its reply under another peer's session -- sec 614",
	),
	(
		"messages-settle-every-member",
		"node/messages.c",
		"\t\t\t\t\tall = got == FZN_NODE_MESSAGES_HOLDS_IT\n\t\t\t\t\t      || got == FZN_NODE_MESSAGES_DECLINES;\n",
		"\t\t\t\t\tall = got != -2;\n",
		"a line is settled while a device that keeps messages still lacks it -- sec 615",
	),
	(
		"messages-settle-decline-counts",
		"node/messages.c",
		"\t\t\t\t\tall = got == FZN_NODE_MESSAGES_HOLDS_IT\n\t\t\t\t\t      || got == FZN_NODE_MESSAGES_DECLINES;\n",
		"\t\t\t\t\tall = got == FZN_NODE_MESSAGES_HOLDS_IT;\n",
		"a device that keeps no messages holds settlement up for ever -- sec 615",
	),
	(
		"messages-settle-what-it-filed",
		"node/messages.c",
		"\t\t\t\tif (page[i].direction != FZN_MESSAGE_IN || page[i].state != 0u\n\t\t\t\t    || !same_key(page[i].device, nm->m.issuer))\n",
		"\t\t\t\tif (page[i].direction != FZN_MESSAGE_IN || page[i].state != 0u)\n",
		"every device of the recipient weighs every line, and asks the others about it each round -- sec 615",
	),
	(
		"messages-deliver-settle-when-due",
		"node/messages.c",
		"\t\t    || (line.state != 0u && !(d->settle && line.state == FZN_MESSAGE_DELIVERED))\n",
		"\t\t    || (line.state != 0u && !(line.state == FZN_MESSAGE_DELIVERED))\n",
		"every delivered line is offered again every round, not hourly -- sec 615",
	),
	(
		"messages-contact-answers-settled",
		"node/messages.c",
		"\t          : fzn_messages_state(&nm->m, contact, FZN_MESSAGE_IN, id) == FZN_MESSAGE_SETTLED\n",
		"\t          : 0\n",
		"a settled line is answered held for ever, and the sender never learns it settled -- sec 615",
	),
	(
		"messages-holds-exact-length",
		"node/messages.c",
		"\tif (request_len != FZN_NODE_MESSAGES_HOLDS_LEN || reply_cap < FZN_NODE_MESSAGES_HOLDING_LEN)\n",
		"\tif (request_len < FZN_NODE_MESSAGES_HOLDS_LEN || reply_cap < FZN_NODE_MESSAGES_HOLDING_LEN)\n",
		"a question with trailing bytes is answered, two encodings of one -- sec 615",
	),
	(
		"messages-held-again-changes-nothing",
		"node/messages.c",
		"\tif (got == 2 || d->state != FZN_MESSAGE_DELIVERED) {\n",
		"\tif (1) {\n",
		"each settlement re-offer marks the line delivered again, a record every time -- sec 615",
	),
	(
		"messages-deliver-takes-over-only-when-told",
		"node/messages.c",
		"\t\t    && !(nm->takes_over && nm->takes_over(nm->takes_over_ctx, line.device, line.id)))\n",
		"\t\t    && !nm->takes_over)\n",
		"every device holding a line sends it, its writer gone or not -- sec 616",
	),
	(
		"messages-give-up-lines-being-sent",
		"node/messages.c",
		"\t\t\t\t    || (page[i].state != FZN_MESSAGE_HANDED_OVER\n\t\t\t\t        && !(page[i].state == 0u && gone)))\n",
		"\t\t\t\t    || page[i].state != FZN_MESSAGE_HANDED_OVER)\n",
		"a line still being sent to a removed contact is offered for ever, never marked -- sec 616",
	),
	(
		"messages-give-up-sending-only-when-removed",
		"node/messages.c",
		"\t\t\t\t        && !(page[i].state == 0u && gone)))\n",
		"\t\t\t\t        && !(page[i].state == 0u)))\n",
		"a line to a key fuzznet does not list yet -- fuzzypickles' contacts -- is marked not delivered -- sec 616",
	),
	(
		"contact-card-signed-by-its-host",
		"node/contact_card.c",
		"\tif (!n\n\t    || !sign->verify(sign->ctx, fzn_contact_device_key(&card->host), bytes, n - FZN_SIG_LEN, card->sig))\n\t\treturn FZN_CONTACT_CARD_ERR_REFUSED;\n",
		"\tif (!n)\n\t\treturn FZN_CONTACT_CARD_ERR_REFUSED;\n",
		"a card altered after signing, or signed by anybody, is taken as the host's -- sec 617",
	),
	(
		"contact-card-host-entry-holds",
		"node/contact_card.c",
		"\tif (fzn_contact_device_verify(&card->host, sign, member, now) != FZN_CONTACT_DEVICE_OK)\n\t\treturn FZN_CONTACT_CARD_ERR_REFUSED;\n",
		"",
		"a card naming a host its root never made a member is taken, and a stranger poses as the user -- sec 617",
	),
	(
		"contact-card-expiry",
		"node/contact_card.c",
		"\tif (now != 0u && card->expires_at != 0u && card->expires_at < now)\n\t\treturn FZN_CONTACT_CARD_ERR_EXPIRED;\n",
		"",
		"a card past its expiry is taken -- sec 617",
	),
	(
		"contact-card-text-one-string",
		"node/contact_card.c",
		"\tif (body_len != (n * 8u + 4u) / 5u || (bits > 0 && (acc & ((1u << bits) - 1u)) != 0u))\n",
		"\tif (bits > 0 && (acc & ((1u << bits) - 1u)) != 0u)\n",
		"a character too many reads as the same card: two strings for one -- sec 617",
	),
	(
		"contact-card-somewhere-to-ask",
		"node/contact_card.c",
		"\treturn card->host.port != 0u || card->n_seeds > 0u;\n",
		"\treturn 1;\n",
		"a card is handed out that nobody can ask for contact through -- sec 617",
	),
	(
		"contact-request-for-this-host",
		"node/contact_request.c",
		"\tif (memcmp(r->target, self, FZN_PUBKEY_LEN) != 0)\n\t\treturn FZN_CONTACT_REQUEST_ERR_NOT_HERE;\n",
		"",
		"a request to one host is taken by another, which a relay of it could exploit -- sec 619",
	),
	(
		"contact-request-signed-by-its-card-host",
		"node/contact_request.c",
		"\tif (!n || !sign->verify(sign->ctx, fzn_contact_device_key(&r->card.host), bytes, n, r->sig))\n\t\treturn FZN_CONTACT_REQUEST_ERR_REFUSED;\n",
		"\tif (!n)\n\t\treturn FZN_CONTACT_REQUEST_ERR_REFUSED;\n",
		"anybody holding a stranger's card asks for contact as that stranger -- sec 619",
	),
	(
		"contact-request-card-holds",
		"node/contact_request.c",
		"\tif (fzn_contact_card_verify(&r->card, sign, member, now) != FZN_CONTACT_CARD_OK)\n\t\treturn FZN_CONTACT_REQUEST_ERR_REFUSED;\n",
		"",
		"a request whose card does not hold is queued, under a root nobody proved -- sec 619",
	),
	(
		"contact-request-life-bounded",
		"node/contact_request.c",
		"\tif (r->expires_at < now || r->expires_at - now > FZN_CONTACT_REQUEST_LIFE_MAX)\n",
		"\tif (r->expires_at < now)\n",
		"a request claiming to last for ever is held for ever -- sec 619",
	),
	(
		"contact-request-expired",
		"node/contact_request.c",
		"\tif (r->expires_at < now || r->expires_at - now > FZN_CONTACT_REQUEST_LIFE_MAX)\n",
		"\tif (r->expires_at >= now && r->expires_at - now > FZN_CONTACT_REQUEST_LIFE_MAX)\n",
		"an expired request is queued, replayed long after it was sent -- sec 619",
	),
	(
		"contact-request-exact-length",
		"node/contact_request.c",
		"\t    || need != len)\n\t\treturn FZN_CONTACT_REQUEST_ERR_SHAPE;",
		"\t    )\n\t\treturn FZN_CONTACT_REQUEST_ERR_SHAPE;",
		"a request with trailing bytes decodes, two encodings of one -- secs 619, 1339",
	),
	(
		"contact-request-unvalidated",
		"node/contact_request.c",
		"\t    || fzn_contact_request_record_fzn_contact_request_validate(v) != SITU_OK\n",
		"",
		"a request read without the schema's checks: any version or tag, a card not laid out as one -- secs 619, 1339",
	),
	(
		"contact-request-evict-the-oldest",
		"node/contact_request.c",
		"\tif (!r->has_oldest || held->received_at < r->oldest_at) {\n",
		"\tif (!r->has_oldest || held->received_at > r->oldest_at) {\n",
		"a full queue lets the newest request go, and a stranger's flood keeps the user's own asker out -- sec 619, 704",
	),
	(
		"streams-origins-says-room",
		"node/streams.c",
		"\treturn w.n > cap ? FZN_STREAMS_ERR_ROOM : FZN_STREAMS_OK;\n",
		"\treturn FZN_STREAMS_OK;\n",
		"more hosts' records than the room read as all of them, and the rest are never listed -- sec 704",
	),
	(
		"logger-retain-reads-every-segment",
		"log/logger.c",
		"\twhile ((e = readdir(d)) != NULL) {\n\t\tuint64_t at = segment_closed(e->d_name, program);\n",
		"\twhile ((e = readdir(d)) != NULL && n < 1024u) {\n\t\tuint64_t at = segment_closed(e->d_name, program);\n",
		"a retention pass ranks the first 1024 segments listed, in no order, and the oldest escape it -- sec 704",
	),
	(
		"pack-dir-reads-every-segment",
		"log/pack.c",
		"\twhile ((e = readdir(d)) != NULL) {\n\t\tuint64_t at = closed_at(e->d_name, program);\n",
		"\twhile ((e = readdir(d)) != NULL && n < 256u) {\n\t\tuint64_t at = closed_at(e->d_name, program);\n",
		"a packing pass takes the first 256 segments listed, in no order, and the chain runs out of time order -- sec 704",
	),
	(
		"pack-retain-reads-every-segment",
		"log/pack.c",
		"\twhile ((e = readdir(d)) != NULL) {\n\t\tstruct held h;\n\n\t\th.at = segment_at(e->d_name, program, &h.packed);\n\t\tif (h.at == 0u || strlen(e->d_name) >= sizeof(h.name))\n",
		"\twhile ((e = readdir(d)) != NULL && l->n < 256u) {\n\t\tstruct held h;\n\n\t\th.at = segment_at(e->d_name, program, &h.packed);\n\t\tif (h.at == 0u || strlen(e->d_name) >= sizeof(h.name))\n",
		"a packed-segment pass ranks the first 256 listed, and a count rule keeps the wrong ones -- sec 704",
	),
	(
		"pack-check-reads-every-segment",
		"log/pack.c",
		"\twhile ((e = readdir(d)) != NULL) {\n\t\tstruct held h;\n\n\t\th.at = segment_at(e->d_name, program, &h.packed);\n\t\tif (h.at == 0u || !h.packed",
		"\twhile ((e = readdir(d)) != NULL && n < 256u) {\n\t\tstruct held h;\n\n\t\th.at = segment_at(e->d_name, program, &h.packed);\n\t\tif (h.at == 0u || !h.packed",
		"a chain check over the first 256 packed segments listed reads a whole chain as broken -- sec 704",
	),
	(
		"relay-use-copies",
		"node/relay.c",
		"\tmemcpy(seen, r->seen, r->seen_cap * sizeof(*seen));\n",
		"",
		"a relay given room forgets where every device said hello from, and relays to none until each says it again -- sec 704",
	),
	(
		"messages-wants-take-a-new-row",
		"messages/messages.c",
		"\t\troom = rows;\n\t\tif (!save_number(m, \"waitsn\", NOBODY, rows + 1u))\n\t\t\treturn 0;\n",
		"\t\treturn 1;\n",
		"a want past its rows' room is never kept, and a filed line stays a shell even after a restart -- sec 704",
	),
	(
		"journal-use-copies",
		"record/journal.c",
		"\t\tmemmove(entries, journal->entries, journal->used * sizeof(*entries));\n",
		"",
		"a journal moved onto room forgets every stream it followed, and takes their records again from nothing -- sec 704",
	),
	(
		"apply-reads-the-moved-journal",
		"node/apply.c",
		"\t\t\tfzn_journal_entry_t *entry = &ap->journal->journal.entries[e];\n",
		"\t\t\tfzn_journal_entry_t *entry = &ap->journal->entries[e];\n",
		"a round reads the journal's own table after the journal moved, and applies nothing -- sec 704",
	),
	(
		"node-messages-devices-wanted",
		"node/messages.c",
		"\tif (n + 1u > nm->devices_cap)\n\t\tnm->devices_wanted = n + 1u;\n",
		"",
		"a device past the messages' room is left out of every listing unsaid, and nobody gives it room -- sec 704",
	),
	(
		"node-messages-keys-renoted",
		"node/messages.c",
		"\tif (nm->dropped) {\n",
		"\tif (0 && nm->dropped) {\n",
		"keys dropped for want of room stay dropped once there is room, and their lines unreadable until a restart -- sec 704",
	),
	(
		"node-messages-keys-wanted",
		"node/messages.c",
		"\t\tif (nm->keys_wanted < *n + 1u)\n\t\t\tnm->keys_wanted = *n + 1u;\n",
		"",
		"a key past the keys' room is dropped unsaid, and nobody gives it room -- sec 704",
	),
	(
		"messages-absorb-room-held",
		"messages/messages.c",
		"\tif (!ready(m) || !at || !m->devices || m->device_count > cap)\n",
		"\tif (!ready(m) || !at || !m->devices)\n",
		"an absorb of more devices than its working room writes past it -- sec 704",
	),
	(
		"siblings-list-says-room",
		"node/siblings.c",
		"\tin.store = store->load ? store : NULL;\n\tin.estate_only = 0;\n\tif (!fzn_persist_each(store, FZN_PERSIST_SIBLING_PREKEY, sibling_into, &in))\n\t\treturn FZN_NODE_SIBLINGS_BACKEND;\n\t*count = in.n;\n\treturn in.n > cap ? FZN_NODE_SIBLINGS_ROOM : FZN_NODE_SIBLINGS_OK;\n",
		"\tin.store = store->load ? store : NULL;\n\tin.estate_only = 0;\n\tif (!fzn_persist_each(store, FZN_PERSIST_SIBLING_PREKEY, sibling_into, &in))\n\t\treturn FZN_NODE_SIBLINGS_BACKEND;\n\t*count = in.n;\n\treturn in.n > cap ? FZN_NODE_SIBLINGS_BACKEND : FZN_NODE_SIBLINGS_OK;\n",
		"a 65th sibling reads as a store that would not list, and pairing, pulling and settling over the estate's machines stop -- sec 704",
	),
	(
		"successions-load-says-room",
		"node/succession.c",
		"\t\tw->err = cerr == FZN_CHAIN_ERR_STORE_FULL ? FZN_PERSIST_ERR_ROOM : FZN_PERSIST_ERR_SHAPE;\n",
		"\t\tw->err = FZN_PERSIST_ERR_SHAPE;\n",
		"a store of more re-keys than the set holds reads as a changed store, and the node serves on old keys -- sec 704",
	),
	(
		"succession-set-use-copies",
		"chain/succession.c",
		"\tif (entries != set->entries && set->used)\n\t\tmemmove(entries, set->entries, set->used * sizeof(*entries));\n",
		"",
		"a set moved onto room forgets the re-keys it held, and their old keys are read as themselves -- sec 704",
	),
	(
		"succession-learn-says-full",
		"node/succession.c",
		"\t\tif (cerr == FZN_CHAIN_ERR_STORE_FULL)\n\t\t\treturn FZN_NODE_REVOKE_FULL;\n",
		"",
		"a re-key meeting a full set is refused as though it would not admit, and nobody grows the set -- sec 704",
	),
	(
		"revoke-succession-full-waits",
		"node/revoke.c",
		"\t\tif (serr == FZN_NODE_REVOKE_FULL)\n\t\t\treturn FZN_NODE_PULL_REFUSED;\n",
		"",
		"a re-key arriving at a full set is marked applied and lost for good -- sec 704",
	),
	(
		"apply-full-index-waits",
		"node/apply.c",
		"\t\tap->grants_wanted = ap->grants_used + 1u;\n\t\treturn -2;\n",
		"\t\tap->grants_wanted = ap->grants_used + 1u;\n\t\treturn -1;\n",
		"a grant meeting a full index is refused, marked applied and lost, and every act under it waits for ever -- sec 704",
	),
	(
		"apply-use-grants-copies",
		"node/apply.c",
		"\tif (grants != ap->grants && ap->grants_used)\n\t\tmemmove(grants, ap->grants, ap->grants_used * sizeof(*grants));\n",
		"",
		"an index moved onto room forgets the grants it held, and the chains through them -- sec 704",
	),
	(
		"time-ask-answered-at-any-clock",
		"node/remote.c",
		"\tif (!time_ask(opened)\n",
		"\tif (1\n",
		"a time ask from a clock out of the window is dropped, so two clocks too far apart are never measured -- sec 719",
	),
	(
		"time-answer-ties-to-its-nonce",
		"node/clocks.c",
		"\t    || memcmp(answer + 2, nonce, FZN_NODE_TIME_NONCE_LEN) != 0 || got_ms < sent_ms)",
		"\t    || got_ms < sent_ms)",
		"an answer to another ask is taken as this one's, and a stale or replayed answer moves the offset -- sec 719",
	),
	(
		"offset-filter-least-round-trip",
		"node/clocks.c",
		"\t\tif (r->rtt_ms[i] < r->rtt_ms[best])\n\t\t\tbest = i;",
		"\t\tif (r->rtt_ms[i] > r->rtt_ms[best])\n\t\t\tbest = i;",
		"the offset is taken from the sample with the most round trip, the least bounded -- sec 719",
	),
	(
		"clocks-forget-past-keeping",
		"node/clocks.c",
		"\t\tif (c->rows[i].at + FZN_NODE_CLOCKS_KEEP_S > now) {",
		"\t\tif (1 || c->rows[i].at + FZN_NODE_CLOCKS_KEEP_S > now) {",
		"a peer whose clock agrees again is still listed as disagreeing, for ever -- sec 717",
	),
	(
		"clocks-own-user-alone",
		"node/clocks.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied clocks are this node's own user's\\n\");\n\tif (next_word(&at, &left, &w, &n) && (left || !from_of(w, n, &from)))\n\t\treturn REPLY(\"malformed list clock",
		"\tif (0 && origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied clocks are this node's own user's\\n\");\n\tif (next_word(&at, &left, &w, &n) && (left || !from_of(w, n, &from)))\n\t\treturn REPLY(\"malformed list clock",
		"another local user reads which peers' clocks disagree -- sec 717",
	),
	(
		"messages-mark-past-held",
		"messages/messages.c",
		"\treturn held >= now && held < UINT64_MAX ? held + 1u : now;",
		"\treturn (void)held, now;",
		"a mark made after estate time steps back loses to its own device's earlier one -- sec 723",
	),
	(
		"remove-root-keeps-counted-acts",
		"node/admin.c",
		"\tif (remove && !word && drawn && !fzn_node_roots_cut_keeps(admin->roots, subject, drawn))",
		"\tif (0 && remove && !word && drawn && !fzn_node_roots_cut_keeps(admin->roots, subject, drawn))",
		"removing a root cuts below the add that made this node one -- sec 721",
	),
	(
		"remove-root-no-cut-not-none",
		"node/admin.c",
		"\tif (remove && !word && !drawn)\n",
		"\tif (0 && remove && !word && !drawn)\n",
		"a removal with no head to cut at keeps none of the root's acts -- sec 721",
	),
	(
		"caller-stamps-in-their-terms",
		"node/caller.c",
		"static uint64_t in_their_terms(const fzn_caller_t *caller, uint64_t expires_at)\n{\n\tint64_t s = caller->clock_offset_ms / 1000;\n",
		"static uint64_t in_their_terms(const fzn_caller_t *caller, uint64_t expires_at)\n{\n\tint64_t s = 0 * caller->clock_offset_ms;\n",
		"a request to a peer whose clock is off expires by the wrong clock -- sec 719 stage 3",
	),
	(
		"messages-written-order",
		"messages/messages.c",
		"\tif (p == n || !placed)\n",
		"\tif (1 || p == n || !placed)\n",
		"a conversation is in the order each host learned it, and a read mark means another line on each -- sec 725",
	),
	(
		"messages-alls-follow-insert",
		"messages/messages.c",
		"\t\tif (!all_entry(m, moves[k], c, &i) || !all_place(m, moves[k], i + 1u))\n",
		"\t\tif (0 && (!all_entry(m, moves[k], c, &i) || !all_place(m, moves[k], i + 1u)))\n",
		"everyone's listing names the wrong line after an insertion -- sec 725",
	),
	(
		"messages-order-by-the-writers-stamp",
		"messages/messages.c",
		"\tif (stime != b->stime)\n\t\treturn stime < b->stime;\n",
		"\treturn 0;\n\tif (stime != b->stime)\n\t\treturn stime < b->stime;\n",
		"two hosts that filed a contact's lines in opposite orders list them in those orders, "
		"and a read position means a different thing on each; messages_test -- sec 744",
	),
	(
		"messages-held-chunk-is-one-stores",
		"messages/messages.c",
		"chunk_held.store != m->store || ",
		"",
		"a listing of one store reads another's index chunk, held for the same contact, and "
		"lists nothing of its own; messages_test -- sec 744",
	),
	(
		"vote-line-keeps-held-settings",
		"node/admin.c",
		"\telse if (!named && admin->settings && admin->roots && admin->roots->journal\n",
		"\telse if (0 && !named && admin->settings && admin->roots && admin->roots->journal\n",
		"a vote's line at the head held drops a setting this node holds of the peer's -- sec 730",
	),
	(
		"setting-stated-rank-parked",
		"node/apply.c",
		"\t\tif (!stated_holds(ap, signer, stated, rank)) {\n",
		"\t\tif (0 && !stated_holds(ap, signer, stated, rank)) {\n",
		"a setting stating a rank its setter is not known to hold is filed at it -- sec 728",
	),
	(
		"setting-parked-retried",
		"node/apply.c",
		"\t\tif (fzn_node_settings_unpark(ap->settings, unpark_judged, ap, &taken)",
		"\t\tif (0 && fzn_node_settings_unpark(ap->settings, unpark_judged, ap, &taken)",
		"a parked setting is never taken once its setter's standing arrives -- sec 728",
	),
	(
		"setting-stated-rank-kept",
		"node/apply.c",
		"\t\trank = stated;\n",
		"\t\t(void)stated;\n",
		"a setting is filed at what its receiver knew, not the rank its setter stated -- sec 728",
	),
	(
		"wait-answering-serves-local",
		"node/serve.c",
		"\t\tif (local_said)\n\t\t\tserve_ready_local(state);",
		"\t\tif (local_said)\n\t\t\t(void)state;",
		"a local client waits out every in-turn wait, past its own timeout -- sec 727",
	),
	(
		"caller-deadline-not-stretched",
		"node/caller.c",
		"\t\t\twait_at_most(caller->fd, until - now);",
		"\t\t\twait_at_most(caller->fd, timeout_ms);\n\t\t\tuntil = now + 60000u;",
		"a stray datagram restarts a caller's wait, and anyone keeps it waiting -- sec 727",
	),
	(
		"wait-answering-serves-peers",
		"node/serve.c",
		"\t\tif (udp_said)\n\t\t\tserve_ready_datagram(state);",
		"\t\tif (udp_said)\n\t\t\t(void)state;",
		"two hosts asking each other in turn each wait out the other's timeout -- sec 720",
	),
	(
		"clock-estate-counts-contacts-not",
		"node/clocks.c",
		"\tif (!r->estate || !r->n || r->at + FZN_NODE_CLOCKS_KEEP_S <= now)",
		"\tif (!r->n || r->at + FZN_NODE_CLOCKS_KEEP_S <= now)",
		"a contact's clock moves this node's estate time -- sec 719",
	),
	(
		"clock-estate-forgets-stale-devices",
		"node/clocks.c",
		"\tif (!r->estate || !r->n || r->at + FZN_NODE_CLOCKS_KEEP_S <= now)",
		"\tif (!r->estate || !r->n)",
		"a device not heard from in ten minutes still votes in estate time -- sec 719",
	),
	(
		"clock-wrong-needs-two-devices",
		"node/clocks.c",
		"\tif (votes - 1u < FZN_NODE_CLOCK_DEVICES_MIN)\n\t\treturn FZN_NODE_CLOCK_UNSURE;",
		"\tif (votes - 1u < 1u)\n\t\treturn FZN_NODE_CLOCK_UNSURE;",
		"one other device alone calls this node's clock wrong -- sec 719",
	),
	(
		"clock-wrong-past-a-minute",
		"node/clocks.c",
		"\treturn median > FZN_NODE_CLOCK_WRONG_MS || median < -FZN_NODE_CLOCK_WRONG_MS",
		"\treturn median > FZN_NODE_CLOCK_WRONG_MS",
		"a clock a minute ahead of its estate is not told it is wrong -- sec 719",
	),
	(
		"time-span-refused",
		"node/clocks.c",
		"\tif ((theirs >= mid ? theirs - mid : mid - theirs) > FZN_NODE_TIME_SPAN_MS)\n\t\treturn 0;",
		"\tif (0)\n\t\treturn 0;",
		"a peer answering a time no clock keeps overflows the median's sum -- sec 719",
	),
	(
		"log-list-own-user-alone",
		"node/log_list.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied this node's log is its own user's\\n\");",
		"\tif (0 && origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied this node's log is its own user's\\n\");",
		"another local user reads everything the node has logged -- sec 711",
	),
	(
		"log-list-level-filters",
		"node/log_list.c",
		"\tif (e->level < FZN_ENTRY_CRITICAL || e->level > w->level)\n\t\treturn;\n\tif (w->seen",
		"\tif (e->level < FZN_ENTRY_CRITICAL)\n\t\treturn;\n\tif (w->seen",
		"a page at info holds the debug entries its count left out -- sec 711",
	),
	(
		"log-list-newest-first",
		"node/log_list.c",
		"\t\tconst struct kept *k = &kept[i - 1u];",
		"\t\tconst struct kept *k = &kept[walk.n_kept - i];",
		"a page is written oldest first, so a client reading the newest reads the oldest -- sec 711",
	),
	(
		"succession-heir-inherits-delegable",
		"node/admin.c",
		"\t\tif (old_delegable(admin, old)) {",
		"\t\tif (0 && old_delegable(admin, old)) {",
		"a re-keyed member's successor is paired plainly and cannot join the estate in its place -- sec 707",
	),
	(
		"remove-root-keeps-to-the-head",
		"node/admin.c",
		"\tif (remove && !line_of(admin, subject, word, word_len, cut, &drawn))",
		"\tif (remove && word && !line_of(admin, subject, word, word_len, cut, &drawn))",
		"removing a root with no cut named keeps none of its acts, and a lost genesis takes every grant with it -- sec 707",
	),
	(
		"estate-pairing-by-identity-root",
		"node/pair.c",
		"\t\t} else if (!w->found && p.hop_count == 1u",
		"\t\t} else if (0 && !w->found && p.hop_count == 1u",
		"a device a root by identity paired starts without its estate's grant -- sec 707",
	),
	(
		"settings-judged-under-the-cut",
		"node/settings.c",
		"\tif (ns->apply\n\t    && (!ns->hash",
		"\tif (0 && ns->apply\n\t    && (!ns->hash",
		"a revoked device's setting past its cut, kept before the vote arrived, stands for ever -- sec 706",
	),
	(
		"act-stands-asks-the-cut",
		"node/apply.c",
		"\t\tif (revoked[i]\n\t\t    && !fzn_revocation_act_stands(ap->revocations,",
		"\t\tif (0 && revoked[i]\n\t\t    && !fzn_revocation_act_stands(ap->revocations,",
		"an act past its signer's cut is judged standing, so nothing a thief set is undone -- sec 706",
	),
	(
		"revoke-admins-full-refused",
		"node/revoke.c",
		"\tif (err == FZN_CHAIN_ERR_STORE_FULL && !admins_full(revocations, err))\n\t\treturn FZN_NODE_PULL_REFUSED;\n\tif (err != FZN_CHAIN_OK || !holds_exactly(",
		"\tif (err == FZN_CHAIN_ERR_STORE_FULL)\n\t\treturn FZN_NODE_PULL_REFUSED;\n\tif (err != FZN_CHAIN_OK || !holds_exactly(",
		"an admin's vote past the admins' table waits on room that never comes, and holds its stream for ever -- sec 704",
	),
	(
		"revocations-load-passes-admins-full",
		"node/revoke.c",
		"\tif (admins_full(w->revocations, cerr))\n\t\treturn 1;\n",
		"",
		"a store holding more admins' votes than the admins' table will not let the daemon start -- sec 704",
	),
	(
		"revocations-load-says-room",
		"node/revoke.c",
		"\tw->err = cerr == FZN_CHAIN_ERR_STORE_FULL ? FZN_PERSIST_ERR_ROOM : FZN_PERSIST_ERR_SHAPE;\n",
		"\tw->err = FZN_PERSIST_ERR_SHAPE;\n",
		"a store of more revocations than the tables hold reads as a store changed underneath the node, and it will not start -- sec 704",
	),
	(
		"revocation-store-use-copies",
		"chain/revocation.c",
		"\tif (entries != store->entries && store->used)\n\t\tmemmove(entries, store->entries, store->used * sizeof(*entries));\n",
		"",
		"a store moved onto a larger table forgets what it held, and every revoked device is served again -- sec 704",
	),
	(
		"contact-request-expired-go-first",
		"node/contact_request.c",
		"\tif (held->request.expires_at < r->now) {\n",
		"\tif (0 && held->request.expires_at < r->now) {\n",
		"a full queue lets an unanswered request go while expired ones are kept -- sec 704",
	),
	(
		"contact-request-eviction-counted",
		"node/contact_request.c",
		"\t\t\t\t(*evicted)++;\n",
		"\t\t\t\t(void)0;\n",
		"an unanswered request let go for room goes unsaid -- sec 704",
	),
	(
		"contact-request-bound-held",
		"node/contact_request.c",
		"\t\t\tif (room.held < FZN_CONTACT_REQUESTS_MAX || !room.has_oldest)\n",
		"\t\t\tif (1)\n",
		"strangers' requests fill the store without bound -- sec 619, 704",
	),
	(
		"contact-request-replaces-its-askers",
		"node/contact_request.c",
		"\tif (fzn_contact_request_get(store, r->card.host.owner, &same) != FZN_CONTACT_REQUEST_OK) {\n",
		"\tif (1) {\n\t\t(void)same;\n",
		"an asker asking again evicts another stranger's request rather than replacing its own -- sec 619",
	),
	(
		"contact-request-row-under-its-root",
		"node/contact_request.c",
		"\t    || fzn_contact_request_decode(bytes + 8, len - 8u, &out->request)\n\t               != FZN_CONTACT_REQUEST_OK\n\t    /* FILED UNDER ITS ASKER'S ROOT, or a row nobody kept. */\n\t    || memcmp(out->request.card.host.owner, root, FZN_PUBKEY_LEN) != 0)\n",
		"\t    || fzn_contact_request_decode(bytes + 8, len - 8u, &out->request)\n\t               != FZN_CONTACT_REQUEST_OK)\n",
		"a request filed under one root is approved as another -- sec 619",
	),
	(
		"box-is-a-box",
		"session/box.c",
		"\treturn bytes && len >= FZN_BOX_OVERHEAD && bytes[0] == FZN_BOX_MARK\n\t       && bytes[1] == FZN_BOX_VERSION;\n",
		"\treturn bytes && len >= FZN_BOX_OVERHEAD && bytes[1] == FZN_BOX_VERSION;\n",
		"a frame is read as a box, and every datagram costs an agreement -- sec 618",
	),
	(
		"box-version",
		"session/box.c",
		"\treturn bytes && len >= FZN_BOX_OVERHEAD && bytes[0] == FZN_BOX_MARK\n\t       && bytes[1] == FZN_BOX_VERSION;\n",
		"\treturn bytes && len >= FZN_BOX_OVERHEAD && bytes[0] == FZN_BOX_MARK;\n",
		"a box of another version is opened as this one -- sec 618",
	),
	(
		"box-overhead",
		"session/box.c",
		"\treturn bytes && len >= FZN_BOX_OVERHEAD && bytes[0] == FZN_BOX_MARK\n",
		"\treturn bytes && len >= 2u && bytes[0] == FZN_BOX_MARK\n",
		"a box shorter than its head and tag is read past its end -- sec 618",
	),
	(
		"state-dir-backup-mode-0700",
		"node/state_dir.c",
		"\tif ((st.st_mode & 07777) != 0700)\n\t\treturn say_why(why, \"not mode 0700: a backup holds the identity's seed\");\n",
		"",
		"the identity's seed is copied into a directory others can read -- sec 620",
	),
	(
		"state-dir-backup-empty",
		"node/state_dir.c",
		"\treturn empty ? 1 : say_why(why, \"not empty: a backup overwrites nothing\");\n",
		"\t(void)empty;\n\treturn 1;\n",
		"a backup is taken over another, two states mixed in one directory -- sec 620",
	),
	(
		"state-dir-backup-no-link",
		"node/state_dir.c",
		"\tif (lstat(dir, &st) != 0)\n\t\treturn say_why(why, \"the directory does not exist\");\n",
		"\tif (stat(dir, &st) != 0)\n\t\treturn say_why(why, \"the directory does not exist\");\n",
		"a backup goes through a link to wherever it points -- sec 620",
	),
	(
		"state-dir-copy-refuses-links",
		"node/state_dir.c",
		"\t\t} else {\n\t\t\tok = say_why(why, \"the state directory holds a link or a special file\");\n\t\t}\n",
		"\t\t}\n",
		"a state holding a link is called backed up whole, and the restore is short of it -- sec 620",
	),
	(
		"state-dir-copy-overwrites-nothing",
		"node/state_dir.c",
		"\tout = open(to, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);\n",
		"\tout = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);\n",
		"a backup overwrites what was already in its directory -- sec 620",
	),
	(
		"state-dir-wipe-follows-no-link",
		"node/state_dir.c",
		"\t\t/* LSTAT, so a link is seen as a link and never followed. */\n\t\tif (lstat(p, &st) != 0)\n",
		"\t\t/* LSTAT, so a link is seen as a link and never followed. */\n\t\tif (stat(p, &st) != 0)\n",
		"a reset empties whatever a link in the state points at, outside it -- sec 620",
	),
	(
		"state-dir-wipe-not-the-root",
		"node/state_dir.c",
		"\tif (strcmp(dir, \"/\") == 0)\n\t\treturn say_why(why, \"the filesystem's root is no state directory\");\n",
		"",
		"a reset of a store named `/` wipes every file the user can reach -- sec 620",
	),
	(
		"state-dir-wipe-not-a-link",
		"node/state_dir.c",
		"\tif (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode))\n\t\treturn say_why(why, \"not a directory, or a link to one\");\n\treturn 1;\n",
		"\tif (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode))\n\t\treturn say_why(why, \"not a directory, or a link to one\");\n\treturn 1;\n",
		"a store that is a link to another directory has that directory wiped -- sec 620",
	),
	(
		"udp-addr-text-host-order",
		"net/udp.c",
		"\t\t*port = ntohs(in6->sin6_port);\n",
		"\t\t*port = in6->sin6_port;\n",
		"a peer is told it was seen at a port byte-swapped, and advertises one nobody listens on -- sec 621",
	),
	(
		"serve-hello-never-answered",
		"node/serve.c",
		"\t\tif (state->relay)\n\t\t\tfzn_node_relay_saw(state->relay, peer->sender, &from, now);\n\t\tstate->asking_hops = 0;\n\t\treturn;\n",
		"\t\tif (state->relay)\n\t\t\tfzn_node_relay_saw(state->relay, peer->sender, &from, now);\n\t\tstate->asking_hops = 0;\n",
		"a hello is handed to the handler and answered, and two hosts saying hello answer each other for ever -- sec 622",
	),
	(
		"serve-hello-noted",
		"node/serve.c",
		"\t\tif (state->relay)\n\t\t\tfzn_node_relay_saw(state->relay, peer->sender, &from, now);\n",
		"\t\t(void)from;\n",
		"a host's hello is not noted, and nothing it is relayed ever reaches it -- sec 622",
	),
	(
		"serve-routes-answers-back",
		"node/serve.c",
		"\t\t    && fzn_node_relay_back(state->relay, head.sender, head.msg, now, &back)\n\t\t    /* THIS",
		"\t\t    && 0 && fzn_node_relay_back(state->relay, head.sender, head.msg, now, &back)\n\t\t    /* THIS",
		"a relayed frame's answer is opened here and dropped, and the asker waits out every relayed request -- sec 622",
	),
	(
		"relay-route-ends",
		"node/relay.c",
		"\t\tif (e->used && e->until > now && e->msg == msg\n",
		"\t\tif (e->used && e->msg == msg\n",
		"a route stands for ever, and any later frame of that sender and id is sent to the old asker -- sec 622",
	),
	(
		"relay-route-names-the-message",
		"node/relay.c",
		"\t\tif (e->used && e->until > now && e->msg == msg\n",
		"\t\tif (e->used && e->until > now\n",
		"every frame of a sender is sent to an asker of one of its messages -- sec 622",
	),
	(
		"serve-hands-probes-over",
		"node/serve.c",
		"\t\tif (state->on_probe)\n",
		"\t\tif (0 && state->on_probe)\n",
		"a LAN probe is dropped unread, and no host is ever found on the LAN -- sec 624",
	),
	(
		"udp-broadcast-lets-it",
		"net/udp.c",
		"\treturn setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0 ? FZN_UDP_OK\n",
		"\ton = 0;\n\treturn setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0 ? FZN_UDP_OK\n",
		"a socket said let broadcast is not, and the kernel refuses every LAN probe to a broadcast address -- sec 624",
	),
	(
		"group-act-signer-proved",
		"node/group_act.c",
		"\tif (fzn_contact_device_verify(&a->signer, sign, member, a->at) != FZN_CONTACT_DEVICE_OK)\n",
		"\tif (0 && fzn_contact_device_verify(&a->signer, sign, member, a->at) != FZN_CONTACT_DEVICE_OK)\n",
		"an act names any user as its maker and is taken as theirs, so any host may act as a group's admin -- sec 626",
	),
	(
		"group-add-needs-an-admin",
		"node/group_log.c",
		"\tcase FZN_GROUP_ACT_ADD:\n\t\tif (!fzn_group_is_admin(g, by))\n",
		"\tcase FZN_GROUP_ACT_ADD:\n\t\tif (0 && !fzn_group_is_admin(g, by))\n",
		"any member adds anyone to a group -- sec 626",
	),
	(
		"group-admins-by-a-majority",
		"node/group_log.c",
		"\treturn g->n_admins / 2u + 1u;\n",
		"\treturn 1u;\n",
		"one admin changes the admin set alone, and a stolen key takes the group -- sec 625",
	),
	(
		"group-last-admin-stays",
		"node/group_log.c",
		"\t\t\tif (a->kind == FZN_GROUP_ACT_REMOVE || (g->n_admins == 1u && g->n_members > 1u))\n",
		"\t\t\tif (a->kind == FZN_GROUP_ACT_REMOVE)\n",
		"the last admin leaves, and nobody can change the group again -- sec 626",
	),
	(
		"group-alone-admin-stays",
		"node/group_log.c",
		"\t\t\tif (a->kind == FZN_GROUP_ACT_REMOVE || (g->n_admins == 1u && g->n_members > 1u))\n",
		"\t\t\tif (a->kind == FZN_GROUP_ACT_REMOVE || g->n_admins == 1u)\n",
		"the last admin, alone, may not leave, so a delete writes nothing -- sec 1096",
	),
	(
		"group-shared-deleted-whole",
		"node/groups.c",
		"\talone = held.epoch <= 1u\n",
		"\talone = 1\n",
		"a group once shared, deleted alone, goes whole and a member's copy gives it back -- sec 1096",
	),
	(
		"group-left-named-again",
		"node/groups.c",
		"\t    || !fzn_group_is_member(&held, self.owner))\n\t\treturn FZN_CONTACT_ERR_ABSENT;\n",
		"\t    || 0)\n\t\treturn FZN_CONTACT_ERR_ABSENT;\n",
		"a group left is named again by its next act, and takes the name back -- sec 1096",
	),
	(
		"group-left-keeps-its-name",
		"node/groups.c",
		"\t\t\t    && !fzn_group_is_member(&held, self.owner))\n\t\t\t\t(void)g->log.store->remove",
		"\t\t\t    && 0)\n\t\t\t\t(void)g->log.store->remove",
		"a name left on a group left does not give way to the group made again -- sec 1096",
	),
	(
		"rpc-held-never-said",
		"local/rpc.c",
		"\t\tc->held = detail_len == 4 && memcmp(detail, \"held\", 4) == 0;\n",
		"\t\tc->held = 0;\n",
		"an `ok held` set reads as written, and a client reads back the old value -- sec 1098",
	),
	(
		"rpc-denial-as-malformed",
		"local/rpc.c",
		"\tcase FZN_REPLY_DENIED: return FZN_RPC_ERR_NOT_AUTHORIZED;\n",
		"\tcase FZN_REPLY_DENIED: return FZN_RPC_ERR_MALFORMED;\n",
		"an access refusal is told to a person as a malformed request -- sec 1098",
	),
	(
		"rpc-group-page-from-anywhere",
		"local/rpc.c",
		"\t\tconst int arg_len = snprintf(arg, sizeof arg, \"group %zu\", from);\n\t\tconst char *rest = NULL;\n\t\tsize_t rest_len = 0;\n\t\tint rc = fzn_rpc_node(c, \"list\", arg, (size_t)arg_len, &rest, &rest_len);\n\t\tif (rc != FZN_RPC_OK) return rc;\n\t\tsize_t at = 0, total = 0, start = 0, listed = 0;\n\t\tif (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||\n\t\t    start != from)\n",
		"\t\tconst int arg_len = snprintf(arg, sizeof arg, \"group %zu\", from);\n\t\tconst char *rest = NULL;\n\t\tsize_t rest_len = 0;\n\t\tint rc = fzn_rpc_node(c, \"list\", arg, (size_t)arg_len, &rest, &rest_len);\n\t\tif (rc != FZN_RPC_OK) return rc;\n\t\tsize_t at = 0, total = 0, start = 0, listed = 0;\n\t\tif (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||\n\t\t    0)\n",
		"a page of groups from another place than asked is taken, rows skipped or twice -- sec 1098",
	),
	(
		"rpc-group-admin-any-byte",
		"local/rpc.c",
		"(admin[1] != '0' && admin[1] != '1') ||",
		"0 ||",
		"a group row's ADMIN is read from any byte -- sec 1098",
	),
	(
		"rpc-unread-more-dropped",
		"local/rpc.c",
		"\t\t\te.more = (int)more;\n",
		"\t\t\te.more = 0;\n",
		"a conversation with more unread than counted says it has none past it -- sec 1098",
	),
	(
		"rpc-object-absent-is-found",
		"local/rpc.c",
		"\tif (rest_len == 6 && memcmp(rest, \"absent\", 6) == 0) return FZN_RPC_OK;\n",
		"\tif (0) return FZN_RPC_OK;\n",
		"an absent object is reported found -- sec 1098",
	),
	(
		"rpc-unanswered-said-answered",
		"local/rpc.c",
		"\t\tif (rc != FZN_RPC_OK) return fail(c, rc, \"that was not answered\");\n",
		"\t\tif (rc != FZN_RPC_OK) return c->answered = 1, fail(c, rc, \"that was not answered\");\n",
		"a node that answered nothing reads as a refusal, not a node to start -- sec 1098",
	),
	(
		"rpc-no-node-asks-anyway",
		"local/rpc.c",
		"\tif (!c->node_socket[0]) return fail(c, FZN_RPC_ERR_NO_PEER_TRANSPORT, \"no node is set for this node\");\n",
		"",
		"a client with no node set connects to an empty path -- sec 1098",
	),
	(
		"rpc-address-control-kept",
		"local/rpc_limits.h",
		"\t\t * refusing it would be this function inventing a grammar. */\n\t\tif (c < 0x20 || c == 0x7f) return 0;\n",
		"\t\t * refusing it would be this function inventing a grammar. */\n\t\tif (c < 0x20 && c != '\\r') return 0;\n",
		"an address carrying a carriage return is kept -- sec 1098",
	),
	(
		"rpc-display-name-control-kept",
		"local/rpc_limits.h",
		"\t\tunsigned char c = (unsigned char)name[i];\n\t\tif (c < 0x20 || c == 0x7f) return 0;\n",
		"\t\tunsigned char c = (unsigned char)name[i];\n\t\tif (c == 0x7f) return 0;\n",
		"a pairing request's name carries a newline or escape into the list a person trusts -- sec 1098",
	),
	(
		"rpc-unread-since-counts-read",
		"local/rpc_describe.c",
		"n += entries[i].seq > read_seq ? 1 : 0;",
		"n += entries[i].seq >= read_seq ? 1 : 0;",
		"a group's unread counts the line already read -- sec 1098",
	),
	(
		"rpc-escape-del-raw",
		"local/rpc_encoding.c",
		"\t\tint is_ctrl = (c < 0x20 || c == 0x7f);\n",
		"\t\tint is_ctrl = (c < 0x20);\n",
		"DEL reaches a terminal raw -- sec 1098",
	),
	(
		"rpc-escape-c1-raw",
		"local/rpc_encoding.c",
		"\t\tif (c == 0xC2 && i + 1 < len &&",
		"\t\tif (0 && c == 0xC2 && i + 1 < len &&",
		"a C1 control encoded as UTF-8 reaches a terminal raw -- sec 1098",
	),
	(
		"rpc-sticker-spec-not-grown",
		"local/rpc_sticker_read.c",
		"\tif (!FZN_STICKER_TOO_SMALL(out)) return FZN_RPC_ERR_MALFORMED;\n",
		"\treturn FZN_RPC_ERR_MALFORMED;\n",
		"a spec of more than 64 stickers is refused rather than read -- sec 1098",
	),
	(
		"rpc-schema-advertised-dropped",
		"local/rpc.c",
		"{ \"advertised\", FZN_SCHEMA_ADVERTISED } };",
		"{ \"advertised\", 0 } };",
		"a setting peers observe reads as one they do not -- sec 1098",
	),
	(
		"rpc-schema-unknown-type-refused",
		"local/rpc.c",
		"\treturn FZN_SCHEMA_TEXT;\n}",
		"\treturn FZN_SCHEMA_FLAG;\n}",
		"a type this client does not know is read as a flag -- sec 1098",
	),
	(
		"rpc-setting-host-read-as-estate",
		"local/rpc.c",
		"out->set_at = from_host ? FZN_SCHEMA_HOST : FZN_SCHEMA_ESTATE;",
		"out->set_at = FZN_SCHEMA_ESTATE;",
		"a host's own value reads as set above it -- sec 1098",
	),
	(
		"objects-view-held-unsaid",
		"gui/objects_view.cpp",
		"\tbool held = m_rpc->c.held;\n",
		"\tbool held = false;\n",
		"a held set reads back the old value and seems lost -- sec 1102",
	),
	(
		"objects-view-any-word-offers-list",
		"gui/objects_view.cpp",
		"\t\tbool any = allowed.isEmpty() || allowed == QStringLiteral(\"*\");\n",
		"\t\tbool any = allowed.isEmpty();\n",
		"an object taking any word offers `*` as its only value -- sec 1102",
	),
	(
		"objects-view-refusal-wordless",
		"gui/objects_view.cpp",
		"\tif (fzn_rpc_object_set(&m_rpc->c, name.constData(), value.constData()) != FZN_RPC_OK) {\n\t\tm_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));\n",
		"\tif (fzn_rpc_object_set(&m_rpc->c, name.constData(), value.constData()) != FZN_RPC_OK) {\n\t\tm_status->setText(tr(\"Refused.\"));\n",
		"a refusal loses the node's words -- sec 1102",
	),
	(
		"objects-view-silence-as-empty",
		"gui/objects_view.cpp",
		"\t\tfzn_keep_answer::said(m_status);\n\t\treturn m_rpc->c.answered;\n\t}\n\t/* THE PERSON'S PLACE",
		"\t\tfzn_keep_answer::said(m_status);\n\t\treturn true;\n\t}\n\t/* THE PERSON'S PLACE",
		"a node that did not answer reads as one with nothing to list -- sec 1102",
	),
	(
		"rpc-clear-at-the-estate",
		"local/rpc.c",
		"snprintf(arg, sizeof arg, \"setting %s %s\", r.host ? \"host\" : \"estate\", slashed));",
		"snprintf(arg, sizeof arg, \"setting %s %s\", \"estate\", slashed));",
		"a host's setting is cleared at the estate, where it was never set -- sec 1103",
	),
	(
		"settings-view-default-writes-value",
		"gui/settings_view.cpp",
		"\tconst bool follow = m_value->currentText() == m_value->itemText(0);\n",
		"\tconst bool follow = false;\n",
		"choosing the default writes today's default as a value -- sec 1103",
	),
	(
		"rpc-sensitive-value-shown",
		"local/rpc.c",
		"\t\tout->configured = esc != NULL;\n\t\tout->value[0] = '\\0';\n",
		"\t\tout->configured = esc != NULL;\n",
		"a sensitive setting's value reaches a screen -- sec 1103",
	),
	(
		"settings-view-advertised-unsaid",
		"gui/settings_view.cpp",
		"\tif (e->flags & FZN_SCHEMA_ADVERTISED)\n",
		"\tif (0)\n",
		"a value peers can see is not said to be one -- sec 1103",
	),
	(
		"settings-view-host-as-default",
		"gui/settings_view.cpp",
		"\tm_where->setText(got.set_at == FZN_SCHEMA_HOST     ? tr(\"Set on this host.\")\n",
		"\tm_where->setText(0     ? tr(\"Set on this host.\")\n",
		"a value set on this host reads as set above it -- sec 1103",
	),
	(
		"rpc-missed-counts-taken-elsewhere",
		"local/rpc.c",
		"\t                  strcmp(reason, \"gone\") == 0);\n",
		"\t                  strcmp(reason, \"gone\") == 0 || strcmp(reason, \"answered-elsewhere\") == 0);\n",
		"a call answered on another of the user's hosts is counted missed -- sec 1090",
	),
	(
		"objects-view-nameless-add",
		"gui/objects_view.cpp",
		"\tif (name.isEmpty()) {\n\t\tm_status->setText(tr(\"Name the object first.\"));\n",
		"\tif (0) {\n\t\tm_status->setText(tr(\"Name the object first.\"));\n",
		"an object with no name is asked of the node -- sec 1104",
	),
	(
		"objects-view-remove-refusal-wordless",
		"gui/objects_view.cpp",
		"\tif (fzn_rpc_object_remove(&m_rpc->c, name.constData()) != FZN_RPC_OK) {\n\t\tm_status->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));\n",
		"\tif (fzn_rpc_object_remove(&m_rpc->c, name.constData()) != FZN_RPC_OK) {\n\t\tm_status->setText(tr(\"Refused.\"));\n",
		"a refused remove loses the node's words -- sec 1104",
	),
	(
		"settings-view-advanced-always-listed",
		"gui/settings_view.cpp",
		"\t\tif ((e->flags & FZN_SCHEMA_ADVANCED) && !m_advanced->isChecked())\n",
		"\t\tif (0)\n",
		"advanced settings crowd the first list a person sees -- sec 1106",
	),
	(
		"settings-view-host-setting-asked-holders",
		"gui/settings_view.cpp",
		"\tif (!(e->scopes & FZN_SCHEMA_ESTATE)) {\n",
		"\tif (0) {\n",
		"a host's own setting reads as a node that did not answer -- sec 1106",
	),
	(
		"settings-view-behind-reads-current",
		"gui/settings_view.cpp",
		"\t\tsaid << (r->acked >= got->local_seq ? tr(\"%1 has it.\").arg(who)\n",
		"\t\tsaid << (r->acked >= 1 ? tr(\"%1 has it.\").arg(who)\n",
		"a host behind the estate's version is said to have it -- sec 1106",
	),
	(
		"gui-rpc-refusal-before-asking-as-silence",
		"gui/rpc_ask.h",
		"\treturn !r->c.answered && (r->c.error_code == FZN_RPC_ERR_SEND_FAILED\n",
		"\treturn !r->c.answered && (1 || r->c.error_code == FZN_RPC_ERR_SEND_FAILED\n",
		"a refusal the client makes before asking reads as a silent node -- sec 1107",
	),
	(
		"contacts-view-proposed-name-not-offered",
		"gui/contacts_view.cpp",
		"\t\tm_name->setText(proposed == tr(\"(no name given)\") ? QString() : proposed);\n",
		"\t\tm_name->setText(QString());\n",
		"a request's proposed name is not offered as the local name -- sec 1107",
	),
	(
		"contacts-view-approve-nameless",
		"gui/contacts_view.cpp",
		"\tif (name.isEmpty()) {\n\t\tsay(tr(\"Give the new contact a name first.\"));\n",
		"\tif (0) {\n\t\tsay(tr(\"Give the new contact a name first.\"));\n",
		"a request is approved under no name -- sec 1107",
	),
	(
		"contacts-view-remove-refusal-wordless",
		"gui/contacts_view.cpp",
		"\tif (fzn_rpc_peer_remove(&m_rpc->c, name.constData(), (size_t)name.size()) != FZN_RPC_OK) {\n\t\tsay(failed_words(m_rpc));\n",
		"\tif (fzn_rpc_peer_remove(&m_rpc->c, name.constData(), (size_t)name.size()) != FZN_RPC_OK) {\n\t\tsay(tr(\"Refused.\"));\n",
		"a refused remove loses the node's words -- sec 1107",
	),
	(
		"contacts-view-key-of-wrong-row",
		"gui/contacts_view.cpp",
		"\tif (fzn_rpc_peer_rename(&m_rpc->c, (const uint8_t *)m_keys->contact.at(row).constData(),\n",
		"\tif (fzn_rpc_peer_rename(&m_rpc->c, (const uint8_t *)m_keys->contact.at(m_keys->contact.size() - 1 - row).constData(),\n",
		"a rename goes to another contact's key -- sec 1107",
	),
	(
		"contacts-view-state-unsaid",
		"gui/contacts_view.cpp",
		"\tcase FZN_RPC_CONTACT_SUSPENDED:\n\t\treturn QObject::tr(\"Removed on another of your hosts\");\n",
		"\tcase FZN_RPC_CONTACT_SUSPENDED:\n\t\treturn QString();\n",
		"a contact removed on another host is listed as an ordinary one -- sec 1118",
	),
	(
		"rpc-contact-state-unknown-as-active",
		"local/rpc.c",
		"\t\t\t\telse if (w_len == 6 && !memcmp(w, \"absent\", 6)) state = FZN_RPC_CONTACT_ABSENT;\n\t\t\t\telse continue;\n",
		"\t\t\t\telse if (w_len == 6 && !memcmp(w, \"absent\", 6)) state = FZN_RPC_CONTACT_ABSENT;\n",
		"a contact in a state this client does not know is listed as ordinary -- sec 1118",
	),
	(
		"rpc-contact-state-row-dropped",
		"local/rpc.c",
		"\t\t\tuint8_t state = FZN_RPC_CONTACT_ACTIVE;\n\t\t\tif (key_end) {\n",
		"\t\t\tuint8_t state = FZN_RPC_CONTACT_ACTIVE;\n\t\t\tif (key_end) continue;\n\t\t\tif (key_end) {\n",
		"a contact in a state is left out of the listing again -- sec 1118",
	),
	(
		"contacts-view-retired-added-back",
		"gui/contacts_view.cpp",
		"\tif (state == FZN_RPC_CONTACT_RETIRED) {\n\t\tsay(tr(\"Your hosts removed this contact for good; it is not added back here.\"));\n",
		"\tif (0) {\n\t\tsay(tr(\"Your hosts removed this contact for good; it is not added back here.\"));\n",
		"a contact removed for good is added back from the view -- sec 1118",
	),
	(
		"location-view-precision-ignored",
		"gui/location_view.cpp",
		"\t                           (uint8_t)m_precision->currentIndex(), &siblings)",
		"\t                           FZN_RPC_LOCATION_PRECISION_EXACT, &siblings)",
		"a grant is made exact whatever precision was chosen -- sec 1119",
	),
	(
		"location-view-grant-not-read-back",
		"gui/location_view.cpp",
		"\t\t\t\t\tlevel = peers.entries[k].share_location ? peers.entries[k].share_precision : -1;\n",
		"\t\t\t\t\tlevel = -1;\n",
		"what this host grants a contact is not read back -- sec 1119",
	),
	(
		"location-view-sharing-nothing-rowless",
		"gui/location_view.cpp",
		"\t\t\tif (p->state != FZN_RPC_CONTACT_ACTIVE\n",
		"\t\t\tif (1 || p->state != FZN_RPC_CONTACT_ACTIVE\n",
		"a contact who shares nothing back has no row to be granted from -- sec 1119",
	),
	(
		"location-view-suspended-contact-offered",
		"gui/location_view.cpp",
		"\t\t\tif (p->state != FZN_RPC_CONTACT_ACTIVE\n",
		"\t\t\tif (0\n",
		"a contact removed on another host is offered a grant -- sec 1119",
	),
	(
		"leg-view-silence-keeps-rows",
		"gui/leg_view.cpp",
		"\t\tm_summary->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));\n\t\tm_table->setRowCount(0);\n",
		"\t\tm_summary->setText(QString::fromUtf8(fzn_gui_rpc_silent(m_rpc)));\n",
		"a node gone silent leaves the last legs drawn as though current -- secs 1121, 1210",
	),
	(
		"leg-view-unanswered-counted",
		"gui/leg_view.cpp",
		"\t\tanswering += l->replied > 0;\n",
		"\t\tanswering++;\n",
		"a leg that never answered is counted among those answering -- secs 1121, 1210",
	),
	(
		"devices-view-refused-switch-shown-set",
		"gui/devices_view.cpp",
		"\t\tm_confirm->setChecked(!on);\n",
		"",
		"a switch the node refused is left showing as changed -- sec 1122",
	),
	(
		"devices-view-answer-wrong-device",
		"gui/devices_view.cpp",
		"\tif (fzn_rpc_device_answer(&m_rpc->c, (const uint8_t *)m_keys->waiting.at(row).constData(),\n",
		"\tif (fzn_rpc_device_answer(&m_rpc->c, (const uint8_t *)m_keys->waiting.at(m_keys->waiting.size() - 1 - row).constData(),\n",
		"a device is let in or turned away by another's key -- sec 1122",
	),
	(
		"devices-view-answer-unchosen",
		"gui/devices_view.cpp",
		"\tif (row < 0 || row >= m_keys->waiting.size())\n\t\treturn false;\n\tQString who",
		"\tif (row >= m_keys->waiting.size())\n\t\treturn false;\n\tif (row < 0)\n\t\trow = 0;\n\tQString who",
		"an answer goes to a device nobody chose -- sec 1122",
	),
	(
		"rpc-join-unchanged-identity-joined",
		"local/rpc.c",
		"\tif (node_user_key(c, now) == FZN_RPC_OK) *joined = memcmp(now, before, 32) != 0;\n",
		"\tif (node_user_key(c, now) == FZN_RPC_OK) *joined = 1;\n",
		"a host still serving as before is read as joined -- sec 1122",
	),
	(
		"devices-view-join-looked-at-after-seen",
		"gui/devices_view.cpp",
		"\tif (joined) {\n\t\tm_join_looks = 0;\n",
		"\tif (joined) {\n",
		"a join already seen goes on being asked about -- sec 1123",
	),
	(
		"devices-view-join-code-untrimmed",
		"gui/devices_view.cpp",
		"\tQByteArray text = code.trimmed().toLatin1();\n",
		"\tQByteArray text = code.toLatin1();\n",
		"a pasted code's surrounding spaces make it refused -- sec 1123",
	),
	(
		"hosts-view-address-on-another-host",
		"gui/hosts_view.cpp",
		"\tQByteArray name = m_table->item(row, 0)->text().toUtf8();\n",
		"\tQByteArray name = m_table->item(m_table->rowCount() - 1 - row, 0)->text().toUtf8();\n",
		"an address is set on a host other than the one chosen -- sec 1124",
	),
	(
		"hosts-view-chosen-address-not-offered",
		"gui/hosts_view.cpp",
		"\t\tm_address->setText(at == tr(\"not known\") ? QString() : at);\n",
		"",
		"choosing a host leaves the last host's address in the line -- sec 1124",
	),
	(
		"rpc-sibling-paired-dropped",
		"local/rpc.c",
		"\t\t\te->valid = paired_len == 6 && memcmp(paired, \"paired\", 6) == 0;\n",
		"\t\t\te->valid = 1;\n",
		"every host listed reads as paired, whatever the node judged -- sec 1124",
	),
	(
		"rpc-leg-loss-dropped",
		"local/rpc.c",
		"\t\t\tl->loss_permille = seen && loss <= 1000u ? (uint16_t)loss : 0;\n",
		"",
		"a leg's loss as the node estimated it is dropped again -- sec 1125",
	),
	(
		"rpc-leg-unmeasured-dropped",
		"local/rpc.c",
		"\t\tout->unmeasured = unmeasured;\n",
		"",
		"the node's count of unmeasured legs is dropped again -- sec 1125",
	),
	(
		"rpc-address-agree-dropped",
		"local/rpc.c",
		"\tout->agree = agree;\n",
		"",
		"how many reporters agree on the address is dropped again -- sec 1125",
	),
	(
		"conversation-view-line-unescaped",
		"gui/conversation_view.cpp",
		"\tfzn_rpc_tty_escape(text, len, shown, sizeof shown);\n\treturn QString::fromUtf8(shown);\n",
		"\treturn QString::fromUtf8(text, (int)len);\n",
		"a line's escapes reach the terminal qtty draws on -- sec 1126",
	),
	(
		"conversation-view-file-shown-as-reference",
		"gui/conversation_view.cpp",
		"\tif (fzn_attachment_parse(text, len, &file)) {\n",
		"\tif (0 && fzn_attachment_parse(text, len, &file)) {\n",
		"a file sent in a line is shown as the reference it rides in -- sec 1129",
	),
	(
		"conversation-view-fetch-without-size",
		"gui/conversation_view.cpp",
		"\t                           (const uint8_t *)ref.constData() + 32, file_size(ref), &out)\n",
		"\t                           (const uint8_t *)ref.constData() + 32, 0, &out)\n",
		"a file is asked for without the size its reference carries -- sec 1130",
	),
	(
		"library-view-fetches-what-is-here",
		"gui/library_view.cpp",
		"\tif (row < 0 || row >= m_table->rowCount() || m_table->item(row, 0)->data(ROLE_HERE).toBool()\n\t    || m_table",
		"\tif (row < 0 || row >= m_table->rowCount()\n\t    || m_table",
		"a file already held here is asked for again -- sec 1131",
	),
	(
		"library-view-unknown-size-as-zero",
		"gui/library_view.cpp",
		"\t\tm_table->setItem((int)i, 2, new QTableWidgetItem(e->size ? fzn_size_words(e->size) : QString()));\n",
		"\t\tm_table->setItem((int)i, 2, new QTableWidgetItem(fzn_size_words(e->size)));\n",
		"a file with no size known here reads as empty -- sec 1131",
	),
	(
		"rpc-library-arriving-dropped",
		"local/rpc.c",
		"\t\t\tif (f && !f->whole) e[i].arriving_permille = f->arriving;\n",
		"",
		"how far a file on its way has come is read and dropped -- sec 1132",
	),
	(
		"library-view-fetches-what-is-arriving",
		"gui/library_view.cpp",
		"\t    || m_table->item(row, 0)->data(ROLE_ARRIVING).toBool())\n\t\treturn false;\n",
		"\t    || 0)\n\t\treturn false;\n",
		"a file already on its way is asked for again -- sec 1132",
	),
	(
		"hosts-view-backup-without-directory",
		"gui/hosts_view.cpp",
		"\tif (at.isEmpty()) {\n\t\tsay(tr(\"Say which empty directory to back up into.\"));\n",
		"\tif (0) {\n\t\tsay(tr(\"Say which empty directory to back up into.\"));\n",
		"a backup is asked for with no directory given -- sec 1133",
	),
	(
		"rpc-lan-key-dropped",
		"local/rpc.c",
		"\t\tmemcpy(e->host_pubkey, key, 32);\n\t\tconst int w = snprintf",
		"\t\tconst int w = snprintf",
		"who answered on this network is read and dropped again -- sec 1134",
	),
	(
		"reach-view-one-report-as-agreed",
		"gui/reach_view.cpp",
		"\telse if (seen.agree > 1)\n",
		"\telse if (seen.agree > 0)\n",
		"one host's report is said as agreed -- sec 1134",
	),
	(
		"reach-view-falling-behind-unsaid",
		"gui/reach_view.cpp",
		"\t\tconst char *advice = fzn_rpc_sync_load_advice(&load);\n",
		"\t\tconst char *advice = nullptr;\n",
		"a host not keeping up is said to keep up -- sec 1135",
	),
	(
		"messages-newest-oldest-first",
		"node/messages.c",
		"\t\treturn x->stime > y->stime ? -1 : 1;\n",
		"\t\treturn x->stime > y->stime ? 1 : -1;\n",
		"a conversation list comes oldest first -- sec 1136",
	),
	(
		"messages-newest-without-the-silent",
		"node/messages.c",
		"\tif (fzn_contact_each(nm->m.store, newest_contact, &walk) != FZN_CONTACT_OK || walk.failed) {\n",
		"\tif (0) {\n",
		"a contact with no line yet is left out of the conversation list -- sec 1136",
	),
	(
		"rpc-newest-kind-dropped",
		"local/rpc.c",
		"\t\t\te.kind = f_len == 4 && !memcmp(f, \"text\", 4)      ? FZN_RPC_NEWEST_TEXT\n",
		"\t\t\te.kind = 0 ? FZN_RPC_NEWEST_TEXT\n",
		"what a newest line is -- a file, a sticker, text -- is dropped -- sec 1136",
	),
	(
		"conversations-view-unread-unsaid",
		"gui/conversations_view.cpp",
		"\t\tr.unread = counts.value(key, 0);\n",
		"\t\tr.unread = 0;\n",
		"a conversation's unread lines are not said in the list -- sec 1138",
	),
	(
		"conversations-view-group-opened-as-contact",
		"gui/conversations_view.cpp",
		"\t\tr.open = is_group ? QStringLiteral(\"@\") + name : name;\n",
		"\t\tr.open = name;\n",
		"a group's conversation is opened as a contact's of the same name -- sec 1138",
	),
	(
		"conversations-menu-sharing-unread",
		"gui/conversations_view.cpp",
		"\tif (on == 0)\n\t\tout << tr(\"Share my location: exactly\")",
		"\tif (on >= 0)\n\t\tout << tr(\"Share my location: exactly\")",
		"a contact who sees this user's location is offered sharing again -- sec 1144",
	),
	(
		"conversations-menu-stop-shares",
		"gui/conversations_view.cpp",
		"(size_t)who.size(), on ? 1 : 0, precision, &siblings)",
		"(size_t)who.size(), 1, precision, &siblings)",
		"no longer sharing location shares it instead -- sec 1144",
	),
	(
		"conversations-menu-call-everyone-unnamed",
		"gui/conversations_view.cpp",
		"\t\tif (members.members[i].name_len)\n",
		"\t\tif (1)\n",
		"calling a group rings members it cannot name, this user among them -- sec 1144",
	),
	(
		"conversation-sticker-never-drawn",
		"gui/conversation_view.cpp",
		"\t\t\tif (!r.pixmap.isNull()) {\n\t\t\t\tQPixmap shown = r.pixmap;\n",
		"\t\t\tif (0) {\n\t\t\t\tQPixmap shown = r.pixmap;\n",
		"a sticker line is said in words though its art can be drawn -- secs 1145, 1151",
	),
	(
		"conversation-sticker-asked-again",
		"gui/conversation_view.cpp",
		"\t\t\tm_art->drawn.insert(key, icon);\n",
		"",
		"a sticker drawn once is drawn again by the node at every refresh -- sec 1145",
	),
	(
		"conversation-keep-by-root",
		"gui/conversation_view.cpp",
		"fzn_rpc_sticker_keep(&m_rpc->c, sticker.constData(), 144, root, &host_only)",
		"fzn_rpc_sticker_keep(&m_rpc->c, sticker.constData(), 64, root, &host_only)",
		"a received sticker's pack is asked by its root, not its whole reference -- sec 1145",
	),
	(
		"conversation-view-file-sent-public",
		"gui/conversation_view.cpp",
		"FZN_RPC_BLOB_TIER_PRIVATE, &stored)",
		"FZN_RPC_BLOB_TIER_PUBLIC, &stored)",
		"a file sent in a conversation is stored public, for anyone to fetch -- sec 1140",
	),
	(
		"sticker-picker-never-drawn",
		"gui/sticker_picker_view.cpp",
		"\t\t\tif (!r.pixmap.isNull()) {\n\t\t\t\titem->setIcon(QIcon(r.pixmap));\n",
		"\t\t\tif (0 && !r.pixmap.isNull()) {\n\t\t\t\titem->setIcon(QIcon(r.pixmap));\n",
		"a sticker the node renders is shown as words only -- secs 1141, 1151",
	),
	(
		"sticker-render-lottie-as-raster",
		"gui/sticker_render.cpp",
		"\tif (format == FZN_STICKER_LOTTIE) return render_lottie(art, art_len, target, progress);\n",
		"\tif (0) return render_lottie(art, art_len, target, progress);\n",
		"a Lottie sticker is handed to Qt's image readers and never drawn -- sec 1151",
	),
	(
		"sticker-picker-refusal-unsaid",
		"gui/sticker_picker_view.cpp",
		"\t\t\twhy << QStringLiteral(\"%1: %2\").arg(fzn_picked_name(f), failed_words(m_rpc));\n",
		"\t\t\t;\n",
		"a pack not kept is not said with why -- sec 1141",
	),
	(
		"call-view-any-state-responds",
		"gui/call_view.cpp",
		"\tif (!item || item->data(ROLE_STATE).toInt() != state)\n\t\treturn false;\n",
		"\tif (!item)\n\t\treturn false;\n",
		"a call is answered or hung up whatever state it is in -- sec 1142",
	),
	(
		"call-view-kinds-unsaid",
		"gui/call_view.cpp",
		"tr(\"%1 is calling (%2)\").arg(who, kinds_words(e->kinds))",
		"tr(\"%1 is calling (%2)\").arg(who, tr(\"audio\"))",
		"a call ringing in is not said with what kind it is -- sec 1142",
	),
	(
		"call-view-why-unsaid",
		"gui/call_view.cpp",
		".arg(m_seen->who.at(k), QString::fromUtf8(fzn_rpc_ended_words(reason)));",
		".arg(m_seen->who.at(k), QStringLiteral(\"ended\"));",
		"why a call ended is not said -- sec 1142",
	),
	(
		"call-view-missed-unsaid",
		"gui/call_view.cpp",
		"FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)",
		"FZN_RPC_RINGING_IN && 0",
		"a call that rang here and went is not said as missed -- sec 1142",
	),
	(
		"group-view-non-admin-asks",
		"gui/group_view.cpp",
		"\tif (!m_admin || who.isEmpty())\n",
		"\tif (who.isEmpty())\n",
		"a member who is no admin asks the node to add to the group -- sec 1143",
	),
	(
		"group-view-inactive-offered",
		"gui/group_view.cpp",
		"peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE && !in.contains(name)",
		"!in.contains(name)",
		"a suspended or retired contact is offered to add -- sec 1143",
	),
	(
		"group-view-proposal-unsaid",
		"gui/group_view.cpp",
		"m_status->setText(needed ? tr(",
		"m_status->setText(0 && needed ? tr(",
		"a proposed admin is said as made rather than asked -- sec 1143",
	),
	(
		"group-view-you-unmarked",
		"gui/group_view.cpp",
		"\t\tconst bool you = !memcmp(m->root_pubkey, show.self_root, 32);\n",
		"\t\tconst bool you = false;\n",
		"this user is not shown as you among the members -- sec 1143",
	),
	(
		"conversation-view-read-at-own-line",
		"gui/conversation_view.cpp",
		"\t\tif (!lines[i].outgoing)\n\t\t\tnewest_in = &lines[i];\n",
		"\t\tnewest_in = &lines[i];\n",
		"the read position is set at this user's own line, not the newest that came in -- sec 1126",
	),
	(
		"conversation-view-refused-line-lost",
		"gui/conversation_view.cpp",
		"\tconst bool group = conversation.startsWith(QLatin1Char('@'));\n\tif ((group ? fzn_rpc_group_send",
		"\tm_text->clear();\n\tconst bool group = conversation.startsWith(QLatin1Char('@'));\n\tif ((group ? fzn_rpc_group_send",
		"a line the node refused is lost from the line being written -- sec 1126",
	),
	(
		"conversation-view-group-read-by-name",
		"gui/conversation_view.cpp",
		"\t\t\t\t\tby_id = \"@\" + QByteArray((const char *)groups.entries[i].chat_id, 32).toHex();\n",
		"\t\t\t\t\tby_id = \"@\" + name;\n",
		"a group's read position is kept by its name, which a rename moves -- sec 1126",
	),
	(
		"forks-view-keeps-the-shown-text",
		"gui/forks_view.cpp",
		"\tQByteArray value = side->data(0, ROLE_VALUE).toByteArray();\n",
		"\tQByteArray value = side->text(0).section(QStringLiteral(\" -- \"), 0, 0).toUtf8();\n",
		"a side is kept as the words shown for it, not the value the host chose -- sec 1127",
	),
	(
		"forks-view-keeps-a-subject",
		"gui/forks_view.cpp",
		"\tif (!side || !side->parent())\n\t\treturn false;\n\tQByteArray subject",
		"\tif (!side)\n\t\treturn false;\n\tQByteArray subject",
		"a subject's own row is kept as though it were a side -- sec 1127",
	),
	(
		"forks-view-value-unescaped",
		"gui/forks_view.cpp",
		"\t\t                           .arg(QString::fromUtf8(shown),\n",
		"\t\t                           .arg(QString::fromUtf8(s->value),\n",
		"a side's escapes reach the terminal qtty draws on -- sec 1127",
	),
	(
		"rpc-line-state-dropped",
		"local/rpc.c",
		"\tout->state = f_len == 9 && !memcmp(f, \"delivered\", 9)       ? FZN_RPC_LINE_DELIVERED\n",
		"\tout->state = 0 ? FZN_RPC_LINE_DELIVERED\n",
		"where this user's own line has got to is read and dropped again -- sec 1128",
	),
	(
		"settings-view-filter-ignored",
		"gui/settings_view.cpp",
		"\t\t\tif (m_keep && !m_keep(m_keep_ctx, e->key))\n",
		"\t\t\tif (0 && m_keep && !m_keep(m_keep_ctx, e->key))\n",
		"a key the host handles itself is offered anyway -- sec 1108",
	),
	(
		"settings-view-every-group-every-key",
		"gui/settings_view.cpp",
		"\t\t\tif (key.section(QLatin1Char('.'), 0, 0) != group)\n\t\t\t\tcontinue;\n",
		"",
		"each group lists every key, so each setting is drawn as many times as there are groups -- sec 1108",
	),
	(
		"location-view-bearing-unearned",
		"gui/location_view.cpp",
		"\t\t\tif (fzn_geo_bearing_is_meaningful(d, sure)) {\n",
		"\t\t\tif (fzn_geo_bearing_is_meaningful(d, sure) && 0) {\n",
		"a contact's direction from here is not said -- sec 1109",
	),
	(
		"location-view-coarse-unsaid",
		"gui/location_view.cpp",
		"\treturn f->is_coarse ? QObject::tr(\"%1, coarse\").arg(s) : s;\n",
		"\treturn s;\n",
		"a coarse fix reads as an exact one -- sec 1109",
	),
	(
		"location-view-share-revokes",
		"gui/location_view.cpp",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), on ? 1 : 0,\n",
		"\tif (fzn_rpc_location_share(&m_rpc->c, who.constData(), (size_t)who.size(), 0,\n",
		"sharing one's position with a contact takes it back instead -- sec 1109",
	),
	(
		"udp-mark-dropped",
		"net/udp.c",
		"\tif (dscp) {\n\t\tconst struct sockaddr *sa",
		"\tif (0) {\n\t\tconst struct sockaddr *sa",
		"a call's media leaves unmarked, queued behind bulk traffic -- sec 1110",
	),
	(
		"udp-mark-v6-as-v4",
		"net/udp.c",
		"\t\tcontrol.head.cmsg_type = sa->sa_family == AF_INET6 ? IPV6_TCLASS : IP_TOS;\n",
		"\t\tcontrol.head.cmsg_type = IP_TOS;\n",
		"a v6 datagram's mark is asked as a v4 option and is not set -- sec 1110",
	),
	(
		"call-media-unmarked",
		"node/daemon.c",
		"\treturn stream == 1u ? (uint8_t)FZN_UDP_DSCP_EF : stream == 2u ? (uint8_t)FZN_UDP_DSCP_AF41 : 0u;\n",
		"\treturn 0u;\n",
		"a call's media is sent unmarked, queued behind bulk traffic -- sec 1111",
	),
	(
		"marks-received-uncounted",
		"node/serve.c",
		"\tstate->marks_rx[dscp == FZN_UDP_DSCP_EF     ? 0\n",
		"\tstate->marks_rx[0 ? 0\n",
		"a datagram arriving EF is counted as some other mark -- sec 1112",
	),
	(
		"live-join-whole-early",
		"node/live.c",
		"\tif (s->have != (uint16_t)((1u << s->pieces) - 1u))\n\t\treturn 0;\n",
		"\tif (0)\n\t\treturn 0;\n",
		"a frame is handed out whole from its first piece -- sec 1113",
	),
	(
		"live-join-short-piece-placed",
		"node/live.c",
		"\t    || (w->piece + 1u < w->pieces && w->media_len != FZN_LIVE_PIECE_MEDIA))\n",
		"\t    || 0)\n",
		"a piece the split did not make is joined at the wrong place -- sec 1113",
	),
	(
		"live-read-local-takes-host-words",
		"node/live.c",
		"\tif (out->kind != FZN_LIVE_MEDIA || fzn_call_message_body_media_view(v, &b) != SITU_OK)\n\t\treturn 0;\n",
		"\tif (out->kind != FZN_LIVE_MEDIA)\n\t\treturn 1;\n\tif (fzn_call_message_body_media_view(v, &b) != SITU_OK)\n\t\treturn 0;\n",
		"the local leg's reader takes a host's word as a client's -- sec 1113",
	),
	(
		"rpc-media-frame-handed-twice",
		"local/rpc_media.c",
		"\tm->handed = total;\n",
		"\tm->in_len -= 0;\n",
		"a frame received is handed out again at the next receive -- sec 1113",
	),
	(
		"rpc-media-half-frame-handed",
		"local/rpc_media.c",
		"\t\tif (fzn_local_binary(m->in, m->in_len, &total) == 1 && total && m->in_len >= total)\n",
		"\t\tif (fzn_local_binary(m->in, m->in_len, &total) == 1 && total && m->in_len >= 4u)\n",
		"half a frame is handed out as a whole one -- sec 1113",
	),
	(
		"local-binary-line-taken",
		"local/vocabulary.c",
		"\tif (!bytes || !n || bytes[0] >= 0x20u)\n\t\treturn 0;\n",
		"\tif (!bytes || !n)\n\t\treturn 0;\n",
		"a verb line is read as a binary message -- sec 1113",
	),
	(
		"list-message-no-group-malformed",
		"node/messages.c",
		"\t\twho_no_group = err == FZN_CONTACT_ERR_ABSENT;\n",
		"\t\twho_no_group = 0;\n",
		"a group not held is answered with the usage line -- sec 1096",
	),
	(
		"group-approval-counts-once",
		"node/group_log.c",
		"\t    < p->n_approvals)\n\t\treturn FZN_GROUP_LOG_ERR_MOOT;\n",
		"\t    < 0u)\n\t\treturn FZN_GROUP_LOG_ERR_MOOT;\n",
		"one admin approving twice is a majority of two -- sec 626",
	),
	(
		"group-act-follows-the-head",
		"node/group_log.c",
		"\t    || memcmp(a->prev, g->head, 32u) != 0)\n",
		"\t    || 0)\n",
		"an act made on another head is applied, and two hosts' logs say different groups -- sec 626",
	),
	(
		"group-fork-lower-hash-stands",
		"node/group_log.c",
		"\tif (memcmp(held_hash, hash, 32u) < 0) {\n",
		"\tif (0) {\n",
		"a fork is settled by arrival order, so hosts that saw the two acts in different orders keep different groups -- sec 626",
	),
	(
		"groups-name-is-one-groups",
		"node/groups.c",
		"\tif (cerr == FZN_CONTACT_OK)\n\t\treturn contact_refusal(reply, cap, FZN_CONTACT_ERR_TAKEN);\n",
		"\tif (0)\n\t\treturn contact_refusal(reply, cap, FZN_CONTACT_ERR_TAKEN);\n",
		"two groups share a name here, and `@NAME` grants to whichever is found first -- sec 626",
	),
	(
		"groups-grant-reads-membership",
		"node/groups.c",
		"\t\t    && fzn_group_is_member(&g, root))\n",
		"\t\t    )\n",
		"a grant to any group reaches every contact, member or not -- sec 626",
	),
	(
		"group-keys-one-commitment",
		"node/group_log.c",
		"\tif (commit ? memcmp(commit, a->subject, 32u) != 0 : e != g->epoch)\n",
		"\tif (commit ? 0 : e != g->epoch)\n",
		"an epoch takes a second commitment, and hosts sealed different secrets each read their own as the group's -- sec 627",
	),
	(
		"group-keys-listed-hosts",
		"node/group_log.c",
		"\t\tif (!h)\n\t\t\treturn FZN_GROUP_LOG_ERR_DENIED;\n",
		"\t\tif (!h)\n\t\t\tcontinue;\n",
		"a secret is sealed to a host the group does not list -- a removed member's -- and the log takes it -- sec 627",
	),
	(
		"group-keys-by-a-host",
		"node/group_log.c",
		"\t    || !fzn_group_host(g, fzn_contact_device_key(&a->signer)))\n",
		"\t    )\n",
		"a member's host the group does not list draws an epoch's secret -- sec 627",
	),
	(
		"group-backfill-in-order",
		"node/group_log.c",
		"\t\t\tif (e != fzn_group_backfill_next(g, h))\n",
		"\t\t\tif (0)\n",
		"a backfill skips epochs, and the host marked as holding them never gets them -- sec 627",
	),
	(
		"group-backfill-only-when-on",
		"node/group_log.c",
		"\t\tif (e < g->epoch && !g->backfill && e < h->joined_epoch)\n\t\t\treturn FZN_GROUP_LOG_ERR_DENIED;",
		"\t\tif (0)\n\t\t\treturn FZN_GROUP_LOG_ERR_DENIED;",
		"a later member is given the history an admin turned backfill off for -- sec 625",
	),
	(
		"group-hosts-go-with-member",
		"node/group_log.c",
		"\t\tdrop_hosts_of(g, a->subject);\n",
		"",
		"a removed member's hosts stay listed and are sealed every epoch after -- sec 627",
	),
	(
		"groups-secret-checked",
		"node/groups.c",
		"\t    && memcmp(commit, want, 32u) == 0)\n\t\treturn 1;\n",
		"\t    )\n\t\treturn 1;\n",
		"a secret drawn on a lost fork is kept and sealed to others as the epoch's -- sec 627",
	),
	(
		"groups-seal-to-hosts-lacking",
		"node/groups.c",
		"\t\t\tif (held.hosts[i].keyed_epoch != cur)\n",
		"\t\t\tif (0)\n",
		"a host joining after the epoch began is never sealed it -- sec 627",
	),
	(
		"group-line-host-is-senders",
		"node/group_line.c",
		"\t    || memcmp(h->owner, line->sender, FZN_PUBKEY_LEN) != 0)\n",
		"\t    )\n",
		"any member's host writes a current line in another member's name -- sec 628",
	),
	(
		"group-line-no-epoch-ahead",
		"node/group_line.c",
		"\t    || line->epoch > g->epoch)\n",
		"\t    )\n",
		"a line claiming an epoch the group has not reached is taken, as if from a member not yet checked -- sec 628",
	),
	(
		"group-line-current-needs-member",
		"node/group_line.c",
		"\tif (line->epoch < g->epoch)\n\t\treturn FZN_GROUP_LINE_OK;\n",
		"\tif (line->epoch <= g->epoch)\n\t\treturn FZN_GROUP_LINE_OK;\n",
		"a current line is taken without its sender or host being checked at all -- sec 628",
	),
	(
		"group-lines-contiguous",
		"node/group_lines.c",
		"\tif (n != h.have + 1u)\n\t\treturn FZN_GROUP_LINES_ERR_GAP;\n",
		"",
		"a line is held past a gap, and the head says the lines before it are held when they are not, so they are never asked for -- sec 629",
	),
	(
		"group-lines-held-once",
		"node/group_lines.c",
		"\tif (n <= h.have)\n\t\treturn FZN_GROUP_LINES_ERR_HELD;\n",
		"",
		"a line held is taken again over itself, and its head moved back -- sec 629",
	),
	(
		"group-lines-filed-not-past-held",
		"node/group_lines.c",
		"\tif (filed > h.have)\n",
		"\tif (0)\n",
		"a head says lines are filed that are not held, and they are never filed when they arrive -- sec 629",
	),
	(
		"groups-host-owner-needs-self",
		"node/groups.c",
		"\t\t    && fzn_group_is_member(&g, self) && (h = fzn_group_host(&g, host)) != NULL) {\n",
		"\t\t    && (h = fzn_group_host(&g, host)) != NULL) {\n",
		"a group this user has left still pairs and serves its members' hosts -- sec 630",
	),
	(
		"streams-keep-only-newer",
		"node/streams.c",
		"\tif (r->seq <= held)\n\t\treturn FZN_STREAMS_OK;\n",
		"",
		"an older record fetched late moves a stream back, and the newer ones are asked for again and again -- sec 632",
	),
	(
		"streams-get-names-the-seq",
		"node/streams.c",
		"\t    || !record_decode(bytes, n, out) || out->seq != seq)\n",
		"\t    || !record_decode(bytes, n, out))\n",
		"a record the ring overwrote reads as the one asked for, a fix hours later given as an old one -- sec 632",
	),
	(
		"streams-render-one-level",
		"node/streams.c",
		"\tout->levels = 1u;\n",
		"\tout->levels = r->levels;\n",
		"a reader granted a coarse level is given every finer rendition too -- sec 632",
	),
	(
		"streams-grant-level-bound",
		"node/streams.c",
		"\t    || level >= (int)FZN_STREAM_LEVELS_MAX)\n",
		"\t    )\n",
		"a grant names a level no record has, read back as a byte past the levels -- sec 632",
	),
	(
		"node-catalog-latest-stands",
		"node/catalog.c",
		"\tif (e && e->seq >= seq)\n",
		"\tif (0 && e && e->seq >= seq)\n",
		"a record from earlier in an issuer's stream undoes a later one -- a retraction undone by the assertion it took back -- sec 633",
	),
	(
		"node-catalog-retract-kills",
		"node/catalog.c",
		"\t\te->live = 0;\n",
		"",
		"a retraction is recorded and the assertion it takes back still stands -- sec 633",
	),
	(
		"file-ref-first-stands",
		"node/file_refs.c",
		"\t\treturn memcmp(held, ref, FZN_NODE_FILE_REF_LEN) == 0;\n",
		"\t\treturn store->save(store->ctx, FZN_PERSIST_FILE_REF, ref, ref, FZN_NODE_FILE_REF_LEN);\n",
		"a second key under a file's root replaces the first, and a sibling's answer turns a file this host could open into one it cannot -- sec 634",
	),
	(
		"asks-fail-at-the-deadline",
		"node/asks.c",
		"\tpolicy.timeout_ms = timeout_ms;\n",
		"\tpolicy.timeout_ms = 0u;\n",
		"a request is failed the moment the loop looks, and no answer is ever awaited -- sec 636",
	),
	(
		"exchange-step-pages-the-digest",
		"record/exchange.c",
		"\tif (d->n < d->total && d->n < FZN_SYNC_MAX_POSITIONS\n",
		"\tif (0 && d->n < d->total && d->n < FZN_SYNC_MAX_POSITIONS\n",
		"a pull or a push by steps reads the digest's first page alone, and streams listed on later pages are never fetched or offered to -- sec 636",
	),
	(
		"exchange-step-pages-a-range",
		"record/exchange.c",
		"\t                 reply_len, &p->next, &p->left, &p->tally, &err)\n\t    && p->left) {\n",
		"\t                 reply_len, &p->next, &p->left, &p->tally, &err)\n\t    && 0) {\n",
		"a pull by steps takes one page of a range and moves on, leaving the rest of the range unfetched -- sec 636",
	),
	(
		"exchange-step-ends-on-no-answer",
		"record/exchange.c",
		"\tif (!reply) {\n\t\tp->phase = PULL_DONE;\n",
		"\tif (!reply) {\n",
		"a pull whose request went unanswered stays open, and a late or stray answer is taken into it -- sec 636",
	),
	(
		"exchange-push-step-stops-at-a-refusal",
		"record/exchange.c",
		"\tif (fzn_exchange_wire_fzn_exchange_pushed_refused_get(v) || fzn_exchange_wire_fzn_exchange_pushed_forks_get(v)) {\n",
		"\tif (0) {\n",
		"a push goes on offering a stream past a refusal or a fork, every later record refused the same way -- sec 636",
	),
	(
		"exchange-push-step-ends-on-no-answer",
		"record/exchange.c",
		"\tif (!reply) {\n\t\tp->phase = PUSH_DONE;\n",
		"\tif (!reply) {\n",
		"a push whose message went unanswered stays open, and a late or stray answer is taken into it -- sec 636",
	),
	(
		"talk-carries-each-answer-on",
		"node/talk.c",
		"\tif (talk->live)\n\t\tgo_on(talk, reply, reply_len);\n",
		"\tif (0)\n\t\tgo_on(talk, reply, reply_len);\n",
		"a conversation's answers go nowhere: its first request is its last, and it never ends -- sec 636",
	),
	(
		"talk-ends-when-the-step-does",
		"node/talk.c",
		"\tif (!talk->step(talk->ctx, reply, reply_len, talk->request, talk->cap, &len)) {\n\t\tend(talk);\n",
		"\tif (!talk->step(talk->ctx, reply, reply_len, talk->request, talk->cap, &len)) {\n",
		"a conversation whose exchange is over is never said to be, and a round waiting on it waits for ever -- sec 636",
	),
	(
		"members-step-pages-on",
		"node/members.c",
		"\tif (p->from >= p->total || n == 0u || ++p->pages >= PULL_PAGES_MAX)\n",
		"\tif (1)\n",
		"a members pull by steps takes the first page alone, and the members listed after it are never admitted -- sec 636",
	),
	(
		"wraps-step-gives-for-a-member",
		"notes/sync.c",
		"\tif (w->phase == WRAPS_ASKING && w->give) {\n",
		"\tif (0) {\n",
		"a member is never given the wrap keys it lacks, and cannot read the notes it holds -- secs 520, 636",
	),
	(
		"wraps-step-wipes-a-give",
		"notes/sync.c",
		"\tif (w->phase == WRAPS_GIVING)\n\t\tmemset(request, 0, w->given_len);\n",
		"\tif (w->phase == WRAPS_GIVING)\n\t\t(void)0;\n",
		"the wrap keys a give carried stay in the request buffer after it is answered -- sec 636",
	),
	(
		"purges-step-passes-a-finished-purge",
		"notes/sync.c",
		"\t\tif (fzn_notes_purge_get(g->store, id, &p) != FZN_NOTES_OK)\n\t\t\treturn purges_next_own(g, request, request_len, done);\n",
		"",
		"a purge another host's answer finished while this one was awaited is answered again, and the conversation fails on the store -- sec 636",
	),
	(
		"texts-step-spans-on",
		"node/notes.c",
		"\t\tif (outcome != TEXT_WANTED) {\n\t\t\tx->at++;\n",
		"\t\tif (1) {\n\t\t\tx->at++;\n",
		"a text pushed by steps stops after its first span, and the peer never holds it whole -- sec 636",
	),
	(
		"contact-devices-step-pages-on",
		"node/contact_devices.c",
		"\tif (!more)\n\t\treturn 1;\n\tq->from += n;\n",
		"\tif (1)\n\t\treturn 1;\n\tq->from += n;\n",
		"a devices query by steps takes the first page alone, and the devices listed after it are never kept -- sec 636",
	),
	(
		"messages-round-step-wipes-a-give",
		"node/messages.c",
		"\t\tmemset(request, 0, r->sent);\n",
		"\t\t(void)0;\n",
		"the keys a give carried stay in the request after it is answered -- sec 636",
	),
	(
		"messages-round-step-gives-once",
		"node/messages.c",
		"\t\tr->nm->n_gives -= r->n;\n",
		"",
		"a key a member took is given again, to every member, every round -- secs 527, 636",
	),
	(
		"sharer-read-by-key",
		"node/notes.c",
		"\tif (name_len == ID_HEX && parse_id(name, name_len, contact.key))\n\t\tcerr = FZN_CONTACT_OK;\n\telse\n\t\tcerr = fzn_contact_find(",
		"\tif (0)\n\t\tcerr = FZN_CONTACT_OK;\n\telse\n\t\tcerr = fzn_contact_find(",
		"a group member who is no contact here has a tree nobody can read -- sec 640",
	),
	(
		"sharer-named-by-group",
		"node/notes.c",
		"\t\t\tkind = \"group\";\n",
		"\t\t\tkind = \"gone\";\n",
		"a member known by a group lists as gone, and a client cannot say how it knows her -- sec 640",
	),
	(
		"sharer-contact-first",
		"node/notes.c",
		"\t\t\tkind = \"contact\";\n",
		"\t\t\tkind = \"gone\";\n",
		"a contact's tree lists as nobody's -- sec 640",
	),
	(
		"group-found-by-id",
		"node/groups.c",
		"\t\tby_id = i == FZN_GROUP_ID_LEN;\n",
		"\t\tby_id = 0;\n",
		"a client keying on a group's id finds nothing, a name being this host's alone -- sec 647",
	),
	(
		"group-listed-with-id",
		"node/groups.c",
		"\" %s,%zu,%s,%d,%lu\", row.name, row.members, id_hex,",
		"\" %s,%zu,%d,%lu\", row.name, row.members,",
		"list group carries no id, so a client keys on a name -- sec 647",
	),
	(
		"message-text-one-word",
		"node/messages.c",
		"\t} else if (memchr(at, ' ', left)) {\n",
		"\t} else if (0 && memchr(at, ' ', left)) {\n",
		"a text that begins `file ` is read as the file form and a local file sent in its place -- sec 651",
	),
	(
		"message-file-absolute",
		"node/messages.c",
		"\t\t    || rest[0] != '/')\n",
		"\t\t    || 0)\n",
		"a message's file is read in the daemon's working directory, which no client sees -- sec 651",
	),
	(
		"escape-either-case",
		"node/messages.c",
		"\treturn fzn_hex_digit(c);\n",
		"\treturn fzn_hex_digit_lower(c);\n",
		"hex in upper case is refused as a bad one -- secs 654, 1147",
	),
	(
		"scope-floor-honoured",
		"notes/sync.c",
		"\treturn !scope->floor_ms || fzn_record_issued_ms(rec) >= scope->floor_ms[i];\n",
		"\treturn 1;\n",
		"a later member is served what a share held before it joined -- sec 655",
	),
	(
		"share-catch-up-set",
		"node/notes.c",
		"\t\terr = fzn_notes_share_set_catch_up(&n->store, subtree, contact.key, (uint8_t)catch_up);\n",
		"\t\terr = FZN_NOTES_OK;\n",
		"add share @GROUP backfill 0 answers ok and changes nothing -- sec 655",
	),
	(
		"share-catch-up-listed",
		"node/notes.c",
		"\t\t\twho[who_len++] = catch_up ? '1' : '0';\n",
		"\t\t\twho[who_len++] = '1';\n",
		"list share says a group share catches up when it does not -- sec 655",
	),
	(
		"owed-counts-held",
		"node/messages.c",
		"\t\t\t\t\theld += page[i].state == 0u;\n",
		"\t\t\t\t\theld += 0u;\n",
		"a line written and never delivered is not owed -- sec 661",
	),
	(
		"owed-counts-delivered",
		"node/messages.c",
		"\t\t\t\t\tdelivered += page[i].state == FZN_MESSAGE_DELIVERED;\n",
		"\t\t\t\t\tdelivered += page[i].state != 0u;\n",
		"a settled line counts as still owed -- sec 661",
	),
	(
		"group-lines-trim-moves-base",
		"node/group_lines.c",
		"\t\th.base = upto;\n",
		"\t\th.base = h.base;\n",
		"a trim removes lines and leaves the base where it was -- sec 664",
	),
	(
		"bearer-piece-twice-counts",
		"net/bearer.c",
		"\tif (s->seen[index / 8u] & (1u << (index % 8u)))\n\t\treturn 0;\n",
		"",
		"a piece heard twice counts twice, and finishes a frame short of its pieces -- sec 912",
	),
	(
		"bearer-piece-past-its-frame",
		"net/bearer.c",
		"\t    || (index + 1u < count && part != room) || at + part > FZN_BEARER_FRAME_MAX)\n",
		"\t    || (index + 1u < count && part != room))\n",
		"a stranger's piece writes past the slot's frame -- sec 912",
	),
	(
		"bearer-short-piece-taken",
		"net/bearer.c",
		"\t    || (index + 1u < count && part != room) || at + part > FZN_BEARER_FRAME_MAX)\n",
		"\t    || at + part > FZN_BEARER_FRAME_MAX)\n",
		"a short piece mid-frame is taken, and leaves a hole in it -- sec 912",
	),
	(
		"slip-overrun-given",
		"net/bearer.c",
		"\t\tdone = r->overrun ? 0u : r->len;\n",
		"\t\tdone = r->len;\n",
		"a packet past its room is given cut short -- sec 912",
	),
	(
		"device-resend-is-a-new-message",
		"device/device.c",
		"\t\tsealed = fzn_session_frame_seal(&d->session, msg,\n",
		"\t\tmsg = next_message(d);\n\t\tsealed = fzn_session_frame_seal(&d->session, msg,\n",
		"a device's resend goes as a new message, so one press can count twice -- sec 912",
	),
	(
		"device-takes-another-answer",
		"device/device.c",
		"\t\t\tif (got.msg == msg) {\n",
		"\t\t\tif (got.msg != 0u) {\n",
		"a device takes another question's answer as this one's -- sec 912",
	),
	(
		"device-time-of-another-ask",
		"device/device.c",
		"\t\t    && opened.kind != FZN_KIND_NOP && opened.msg == msg && opened.chunks == 1u) {\n",
		"\t\t    && opened.kind != FZN_KIND_NOP && opened.chunks == 1u) {\n",
		"a device sets its clock from an answer to another ask -- sec 912",
	),
	(
		"device-expiry-by-its-own-clock",
		"device/device.c",
		"\t\tnow_ms = (int64_t)d->uptime_ms(d->uptime_ctx) + d->clock_offset_ms;\n",
		"\t\tnow_ms = (int64_t)d->uptime_ms(d->uptime_ctx);\n",
		"a device stamps an expiry by its uptime, and every request is already expired -- sec 912",
	),
	(
		"device-cut-answer-given",
		"device/device.c",
		"\t\t    || heard[1] != FZN_SUBCMD_RRPC_RESULT || heard_len - CALL_HEAD_LEN > cap\n",
		"\t\t    || heard[1] != FZN_SUBCMD_RRPC_RESULT\n",
		"an answer past the device's room is copied over what follows it -- sec 912",
	),
	(
		"delta-reads-the-store-first",
		"persist/delta.c",
		"\tif (!r)\n\t\treturn d->base->load(d->base->ctx, slot, subject, out, cap, len);\n",
		"\tif (d->base->load(d->base->ctx, slot, subject, out, cap, len))\n\t\treturn 1;\n\tif (!r)\n\t\treturn 0;\n",
		"what the store still holds reads over what was saved since -- sec 917",
	),
	(
		"delta-sheds-control",
		"persist/delta.c",
		"\t\tif (k < least && k < FZN_RANK_CONTROL) {\n",
		"\t\tif (k < least) {\n",
		"a control row is shed for room, and a host loses its standing -- sec 917",
	),
	(
		"delta-budget-binds-control",
		"persist/delta.c",
		"\tif (rank < FZN_RANK_CONTROL) {\n\t\tsize_t freed",
		"\tif (1) {\n\t\tsize_t freed",
		"a setting is refused for want of a budget that binds only what can go -- sec 917",
	),
	(
		"shelf-sheds-its-own",
		"node/shelf.c",
		"\t\tif (!r->own) {\n",
		"\t\tif (1) {\n",
		"a text sealed here has no other copy, and a budget gives it up as though a peer had it -- sec 919",
	),
	(
		"shelf-ram-not-read",
		"node/shelf.c",
		"\tif ((r = ram_find(shelf, root)) != NULL)\n\t\treturn ram_hold(r, h) ? FZN_NODE_SHELF_OK : FZN_NODE_SHELF_ERR_STORE;\n",
		"\t(void)r;\n",
		"a text in RAM is taken and then cannot be read -- sec 919",
	),
	(
		"shelf-flush-past-refusal",
		"node/shelf.c",
		"\t\tif (!ram_to_disk(shelf, r))\n\t\t\tbreak;\n",
		"\t\t(void)ram_to_disk(shelf, r);\n",
		"a text the disk refused is let go as though it were written -- sec 919",
	),
	(
		"shelf-flush-a-part",
		"node/shelf.c",
		"\t\tif (!ram_hold(r, &h) || !fzn_spool_complete(&h.spool)) {\n",
		"\t\tif (!ram_hold(r, &h)) {\n",
		"part of a text is written as held, its sidecar saying which leaves it has not -- sec 919",
	),
	(
		"shelf-put-no-ram",
		"node/shelf.c",
		"\tif (!ops)\n\t\treturn put_in_ram(shelf, text, len, ref);\n",
		"\tif (!ops)\n\t\treturn FZN_NODE_SHELF_ERR_STORE;\n",
		"a disk that will not write refuses a note again -- sec 919",
	),
	(
		"shelf-opens-only-with-a-disk",
		"node/shelf.c",
		"\tif (mkdir(dir, 0700) != 0 && errno != EEXIST && errno != EROFS && errno != EACCES\n\t    && errno != ENOSPC && errno != EDQUOT)\n",
		"\tif (mkdir(dir, 0700) != 0 && errno != EEXIST)\n",
		"a shelf with no directory to be made does not open, and a host has no notes -- sec 919",
	),
	(
		"spool-reopen-no-read-only",
		"spool/spool_file.c",
		"\tif (file->fd < 0 && (errno == EROFS || errno == EACCES))\n\t\tfile->fd = open(path, O_RDONLY | O_CLOEXEC);\n",
		"",
		"what a read-only disk holds can no longer be read -- sec 919",
	),
	(
		"remote-permit-first-half",
		"node/permit.c",
		"\tif (!host || fzn_node_remote_permit_check(value, len))\n\t\treturn 0;\n",
		"\tif (!host)\n\t\treturn 0;\n",
		"half a malformed rule lets a caller in -- sec 921",
	),
	(
		"remote-permit-situ-trailing-space",
		"node/permit.c",
		"\tif (!value || !len || len > UINT32_MAX || value[len - 1u] == ' ')\n\t\treturn SHAPE;\n",
		"\tif (!value || !len || len > UINT32_MAX)\n\t\treturn SHAPE;\n",
		"a value ending in a space is the one rule the schema does not state; dropped, \"member \" is taken -- sec 1440",
	),
	(
		"remote-permit-situ-every-word-a-rule",
		"node/permit.c",
		"\tif (rules != words)\n\t\treturn SHAPE;\n",
		"",
		"a word that does not frame ends the run short of it, and the words before it were judged alone -- \"root none h m\" called none-alone -- sec 1440",
	),
	(
		"group-list-situ-trailing-space",
		"node/permit.c",
		"\tif (!value || !len || len > UINT32_MAX || value[len - 1u] == ' ')\n\t\treturn WHY;\n",
		"\tif (!value || !len || len > UINT32_MAX)\n\t\treturn WHY;\n",
		"a group list ending in a space is the one rule its schema does not state; dropped, \"family \" is taken -- sec 1441",
	),
	(
		"remote-permit-admin-is-anyone",
		"node/permit.c",
		"(word_is(value + at, n, \"admin\") && rank >= FZN_SETTING_RANK_ADMIN)",
		"word_is(value + at, n, \"admin\")",
		"any member passes a rule that says admin -- sec 921",
	),
	(
		"remote-permit-host-any",
		"node/permit.c",
		"(host_word(value + at, n, key) && memcmp(key, host, FZN_PUBKEY_LEN) == 0)",
		"host_word(value + at, n, key)",
		"a rule naming one host lets in every member -- sec 921",
	),
	(
		"cache-refused-save-still-whole",
		"persist/cache.c",
		"\t\tif (slot == c->slot && subject) {\n\t\t\tforget(c, subject);\n\t\t\tc->whole = 0;\n\t\t}\n\t\treturn 0;\n\t}\n\tif (slot == c->slot) {\n\t\tc->changes++;\n\t\tif (subject && c->buckets)\n",
		"\t\treturn 0;\n\t}\n\tif (slot == c->slot) {\n\t\tc->changes++;\n\t\tif (subject && c->buckets)\n",
		"after a refused save the cache says what it held, whatever the store now does -- sec 926",
	),
	(
		"cache-unreadable-is-absent",
		"persist/cache.c",
		"\tc->whole = f.ok;\n\tif (!f.ok)\n",
		"\tc->whole = 1;\n\tif (!f.ok)\n",
		"a row that would not read is called absent, a contact gone by a bad sector -- sec 926",
	),
	(
		"cache-remove-leaves-row",
		"persist/cache.c",
		"\t\tif (subject)\n\t\t\tforget(c, subject);\n\t}\n\treturn 1;\n",
		"\t}\n\treturn 1;\n",
		"a removed contact goes on being found -- sec 926",
	),
	(
		"events-any-reaches-every-grant",
		"node/permit.c",
		"			    || memcmp(word, \"any=x\", 5u) != 0)\n",
		"			    || (memcmp(word, \"any=x\", 5u) != 0 && memcmp(word, EVERYONE_HEARS, 5u) != 0))\n",
		"any=r taken on local/permit/ as well: every local user reads a fuzznet verb -- secs 933, 1415",
	),
	(
		"device-word-taken-for-an-answer",
		"device/device.c",
		"\t\t\tif (got.msg == 0u) {\n\t\t\t\tif (d->heard)\n\t\t\t\t\td->heard(d->heard_ctx, got.payload, got.payload_len);\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\tif (got.msg == msg) {\n",
		"\t\t\t{\n",
		"what a gateway says unasked read as the call's answer -- sec 935",
	),
	(
		"device-message-reaches-0",
		"device/device.c",
		"\tif (d->next_msg == 0u)\n\t\td->next_msg = 1u;\n\treturn msg;\n",
		"\treturn msg;\n",
		"a call numbered 0 is said, and nothing answers it -- sec 935",
	),
	(
		"index-misses-a-save",
		"persist/persist_file.c",
		"\tindex_wrote(store, slot, subject, 1);\n",
		"",
		"a save the index did not hear: every walk reads the directory again, right and "
		"as slow as sec 936 found it -- sec 936",
	),
	(
		"index-takes-a-change-for-its-own",
		"persist/persist_file.c",
		"\tif (!dir_time_of(store, &now) || now.tv_sec != x->dir_time.tv_sec\n"
		"\t    || now.tv_nsec != x->dir_time.tv_nsec)\n\t\tx->whole = 0;\n",
		"\t(void)now;\n",
		"a row put in the directory just before a save is never read -- sec 936",
	),
	(
		"texts-stop-at-a-batch",
		"node/daemon.c",
		"\t\t\t\telse\n\t\t\t\t\ttexts_more();\n",
		"",
		"a tree's texts come 16 a round, and a share is hours from being readable; "
		"live_many_shared and live_many_notes only, as a batch is the loop's -- sec 944",
	),
	(
		"shelf-wants-full-unsaid",
		"node/shelf.c",
		"\tif (free_slot == FZN_NODE_SHELF_WANTS)\n\t\treturn FZN_NODE_SHELF_ERR_FULL;\n",
		"\tif (free_slot == FZN_NODE_SHELF_WANTS)\n\t\treturn FZN_NODE_SHELF_OK;\n",
		"a fill runs past what the wants hold, and the texts it passed are never asked -- sec 944",
	),
	(
		"received-ceiling-forgets-writes",
		"notes/received.c",
		"\t*count = seam->claims + (size_t)(rows_written - seam->counted_at);\n",
		"\t*count = seam->claims;\n",
		"a seam's first count stands for ever, and a tree runs past its bound -- sec 945",
	),
	(
		"put-refuses-at-the-ceiling",
		"notes/store.c",
		"\t\tif (!store->at_most || !store->at_most(store->at_most_ctx, &count) || count >= bound) {\n",
		"\t\tif (!store->at_most || !store->at_most(store->at_most_ctx, &count)) {\n",
		"a note is taken on the ceiling's word at the bound, whatever the rows say -- sec 945",
	),
	(
		"put-ceiling-refuses",
		"notes/store.c",
		"\t\t\tif (fzn_notes_claims(store, keys, FZN_NOTES_MAX, &count) != FZN_NOTES_OK)\n\t\t\t\treturn FZN_NOTES_ERR_FULL;\n\t\t\tif (count >= bound)\n",
		"\t\t\tif (count >= bound)\n",
		"a ceiling raised by another sharer's rows refuses a note this tree has room for -- sec 945",
	),
	(
		"held-ids-twice",
		"notes/sync.c",
		"\t\tif (!i || memcmp(ids[i], ids[j - 1u], FZN_TREE_ID_LEN) != 0) {\n",
		"\t\t{\n",
		"two writers' claims on a note are asked for its key twice -- sec 945",
	),
	(
		"act-again-stamps-now",
		"node/groups.c",
		"\ta.at = at ? at : g->clock();\n",
		"\ta.at = g->clock();\n",
		"an ADD a fork dropped takes the time of its making again, and the member's floor moves past what was written meanwhile -- sec 946",
	),
	(
		"lost-act-forgets-its-time",
		"node/groups.c",
		"\trow->at = a.at;\n",
		"\trow->at = 0u;\n",
		"a dropped act is kept without its time, so it comes back at the clock's -- sec 946",
	),
	(
		"lost-acts-stop-at-a-bound",
		"node/groups.c",
		"\tif (lost->n == lost->cap) {\n",
		"\tif (lost->n == 16u)\n\t\treturn 1;\n\tif (lost->n == lost->cap) {\n",
		"past 16 a user's dropped acts are silently not made again, a removal among them -- sec 947",
	),
	(
		"lost-act-not-on-disk",
		"node/groups.c",
		"\tif (kept && g->log.store && g->log.store->save)\n",
		"\tif (0)\n",
		"an act a fork dropped is lost when the host stops before making it -- sec 951",
	),
	(
		"lost-act-kept-on-disk-once-made",
		"node/groups.c",
		"\t\tif (g->log.store && g->log.store->remove)\n",
		"\t\tif (0)\n",
		"an act made again is made again at every start -- sec 951",
	),
	(
		"lost-act-read-twice",
		"node/groups.c",
		"\t\tif (j < lost->n)\n\t\t\tcontinue;\n",
		"",
		"an act kept in memory is read again from disk and made twice -- sec 951",
	),
	(
		"lost-acts-keep-anyones",
		"node/groups.c",
		"\t    || memcmp(fzn_contact_device_key(&a.signer), fzn_contact_device_key(&self), FZN_PUBKEY_LEN)\n\t               != 0)\n\t\treturn 0;\n",
		"\t    )\n\t\treturn 0;\n",
		"a host makes again acts other hosts signed, as its own -- sec 626",
	),
	(
		"view-not-kept-by-an-add",
		"notes/author.c",
		"\tif (err == FZN_NOTES_OK)\n\t\t(void)fzn_notes_view_took(",
		"\tif (0)\n\t\t(void)fzn_notes_view_took(",
		"each add reads every claim again, 1.5 ms a thousand notes -- sec 962",
	),
	(
		"view-took-unreached",
		"notes/view.c",
		"\t\t\tview->mark[view->count] = 1u;\n",
		"\t\t\tview->mark[view->count] = 0u;\n",
		"a note added in a folder is not reached in the view kept -- sec 962",
	),
	(
		"snapshot-listed-to-a-room",
		"node/opjournal.c",
		"\t\t\tif (room > ((size_t)1 << 24)) {\n\t\t\t\tgoto cut_short;\n",
		"\t\t\tif (1) {\n\t\t\t\tgoto cut_short;\n",
		"a slot past 4096 rows puts every rotation of the op journal off for good -- sec 959",
	),
	(
		"shared-scope-names-the-sender",
		"node/notes.c",
		"\t\tif (memcmp(rows[r].contact, sender, FZN_PUBKEY_LEN) == 0) {\n",
		"\t\tif (1) {\n",
		"a subtree shared with one contact is served to every contact who asks -- sec 958",
	),
	(
		"note-shares-listed-to-a-room",
		"notes/share.c",
		"\t\tif (max > ((size_t)1 << 24))\n\t\t\treturn FZN_NOTES_ERR_BACKEND;\n\t\tmax *= 2u;\n",
		"\t\treturn FZN_NOTES_ERR_BACKEND;\n",
		"note shares past the first room read fail whole, and a contact is shared nothing -- sec 958",
	),
	(
		"files-listed-to-1024",
		"node/files.c",
		"\twhile ((e = readdir(d)) != NULL) {\n\t\tuint64_t length = 0;\n\t\tuint8_t root[FZN_BLOB_HASH_LEN];\n",
		"\twhile ((e = readdir(d)) != NULL && x->n < 1024u) {\n\t\tuint64_t length = 0;\n\t\tuint8_t root[FZN_BLOB_HASH_LEN];\n",
		"files past the 1024th are in no listing and never scrubbed -- sec 955",
	),
	(
		"files-listing-never-read-again",
		"node/files.c",
		"\tif (x->held && st.st_mtim.tv_sec == x->dir_time.tv_sec\n\t    && st.st_mtim.tv_nsec == x->dir_time.tv_nsec\n",
		"\tif (x->held\n",
		"a file put or deleted is not seen by the listings that follow -- sec 955",
	),
	(
		"files-scrub-restarts",
		"node/files.c",
		"\ti = lo;\n\tif (i == count)\n\t\ti = 0;\n",
		"\ti = 0;\n",
		"the scrub checks the first file again and again, never the rest -- sec 955",
	),
	(
		"shares-index-misses-a-share",
		"node/files.c",
		"\tif (!index_add(x, root, grantee))\n\t\tindex_forget(files);\n\treturn FZN_NODE_FILES_OK;\n",
		"\treturn FZN_NODE_FILES_OK;\n",
		"a file shared is not counted among its shares until a start -- sec 954",
	),
	(
		"shares-index-outlives-a-removal",
		"node/files.c",
		"\tif (files->shares) {\n\t\tfiles->shares->built = 0;\n",
		"\tif (0) {\n\t\tfiles->shares->built = 0;\n",
		"a share taken back, or a file deleted, still counts its shares -- sec 954",
	),
	(
		"shares-chain-lost-on-grow",
		"node/files.c",
		"\t\tfor (i = 0; i < x->n; i++)\n\t\t\tx->heads[head_slot(x, x->rows[i].root)] = i + 1u;\n",
		"",
		"a file's shares are lost to it once the index grows -- sec 954",
	),
	(
		"shared-with-misses-public",
		"node/files.c",
		"\tif (row_held(files, root, FZN_NODE_FILES_EVERY_CONTACT) || row_held(files, root, sender))\n",
		"\tif (row_held(files, root, sender))\n",
		"a public file is refused to a contact it was not shared with by name -- sec 954",
	),
	(
		"catalog-entity-chain-lost-on-grow",
		"node/catalog.c",
		"\t\t\tat = entity_slot(c, e->entity);\n\t\t\tc->entities[at] = i + 1u;\n",
		"",
		"a file's catalogue entries are lost to it once the tables grow -- sec 953",
	),
	(
		"catalog-retract-counted-live",
		"node/catalog.c",
		"\t\tc->live -= e->live != 0;\n",
		"",
		"a catalogue entry taken back is still counted live -- sec 953",
	),
	(
		"catalog-short-read-newest",
		"node/catalog.c",
		"\t\tif (k < cap) {\n",
		"\t\tif (n < cap) {\n",
		"a short read of a file's entries gives its newest, not its first -- sec 953",
	),
	(
		"page-resumes-one-past",
		"node/records.c",
		"\t\tfirst_item = page->item;\n",
		"\t\tfirst_item = page->item + 1u;\n",
		"a page resumed skips the record the last one could not fit -- sec 952",
	),
	(
		"page-resumed-counts-from-zero",
		"node/records.c",
		"\t\tseen = from;\n",
		"\t\tseen = 0;\n",
		"a page resumed skips FROM records more, where the last ended -- sec 952",
	),
	(
		"page-kept-past-a-write",
		"node/records.c",
		"\tif (nr->cache)\n\t\tnr->cache->written++;\n",
		"",
		"a page resumes where a record written since moved what FROM counts -- sec 952",
	),
	(
		"page-kept-past-a-trim",
		"node/records.c",
		"\tnr->cache->written++;\n\tfor (i = 0;",
		"\tfor (i = 0;",
		"a page resumes where a trim since let records go -- sec 952",
	),
	(
		"list-cache-misses-a-filing",
		"node/records.c",
		"\tnote_listed(nr, subject, &s);\n\tif (nr->filed)",
		"\tif (nr->filed)",
		"a list read through the cache misses what a peer handed on -- sec 950",
	),
	(
		"member-served-by-any-chain",
		"node/pair.c",
		"\t    || !fzn_ct_memeq(verified.grantee, device.host, FZN_PUBKEY_LEN)\n",
		"\t    || 0\n",
		"a sibling is served by a chain that ends at another host -- sec 976",
	),
	(
		"membership-pairing-bound-to-a-grantor",
		"node/pair.c",
		"\treturn pairing_from_chain(device, root, chain, hop_count, sibling_prekey, now, store, out,\n\t                          0);\n",
		"\treturn pairing_from_chain(device, root, chain, hop_count, sibling_prekey, now, store, out,\n\t                          1);\n",
		"a host asks a sibling only where the sibling admitted it, as each pair needed a grant -- sec 976",
	),
	(
		"estate-pairing-any-filed",
		"node/pair.c",
		"\t    && memcmp(fzn_hop_grantor(last), p.node, FZN_PUBKEY_LEN) == 0) {\n",
		"\t    && 1) {\n",
		"a sibling's pairing by membership is taken for the one the node joined by -- sec 976",
	),
	(
		"preset-value-stands-however-written",
		"node/presets.c",
		"\t\t    && !(marked && len == mark_len && memcmp(held, mark, len) == 0)) {\n",
		"\t\t    && 1) {\n",
		"a value a preset wrote is a choice from then on, and no revision reaches it -- sec 973",
	),
	(
		"preset-marks-nothing",
		"node/presets.c",
		"\t\tif (keeps_mark && !ops->set(ops->ctx, mark_key, t[i].value))\n\t\t\treturn -1;\n\t\twrote++;\n",
		"\t\twrote++;\n",
		"a preset writes no mark, so what it wrote reads as somebody's choice -- sec 973",
	),
	(
		"sync-plan-takes-the-smallest",
		"record/sync.c",
		"\t\tt = sorted[first + n - 1u];\n\n\t\tadd_range(mine->issuer",
		"\t\tt = sorted[first];\n\n\t\tadd_range(mine->issuer",
		"a fetch plans from the smallest of a peer's duplicate positions, so the peer's order decides -- sec 972",
	),
	(
		"sync-plan-marks-nothing-followed",
		"record/sync.c",
		"\t\twhile (n--)\n\t\t\tmatched[first + n] = 1;\n",
		"\t\t(void)n;\n",
		"every position reads as an issuer this host does not follow -- sec 972",
	),
	(
		"import-title-not-cut",
		"notes/import.c",
		"\t\tkeep--;\n\treturn keep;\n}\n",
		"\t\tkeep--;\n\treturn n;\n}\n",
		"an imported title past the bound is kept whole, past what a note may hold -- sec 982",
	),
	(
		"import-refusal-reason-lost",
		"node/notes.c",
		"\tcase FZN_NOTES_IMPORT_PENDING:\n\t\treturn \"pending\";\n",
		"\tcase FZN_NOTES_IMPORT_PENDING:\n\t\treturn \"failed\";\n",
		"a note refused for content not yet here is said to have failed, so its user "
		"does not know to import again -- sec 982",
	),
	(
		"import-format-by-name",
		"node/notes.c",
		"\tif (i < got && head[i] == '{')\n\t\treturn 'j';\n",
		"\tif (i < got && head[i] == '{')\n\t\treturn 0;\n",
		"a Keep note with no .json suffix is called no export, though it is one -- sec 982",
	),
	(
		"import-takeout-top-not-walked",
		"node/notes.c",
		"\tfor (d = 0; own_count == 0 && d < 2; d++) {\n",
		"\tfor (d = 0; own_count == 0 && d < 0; d++) {\n",
		"an extracted Takeout archive picked from its top imports nothing -- sec 985",
	),
	(
		"import-colour-dropped",
		"notes/import.c",
		"\tnote.colour = e->colour;\n",
		"\tnote.colour = 0u;\n",
		"a Keep note's colour is parsed and then not given to the note -- sec 985",
	),
	(
		"import-attachments-unsaid",
		"notes/import.c",
		"\tif (e->attachments)\n\t\trun->attached++;\n",
		"\tif (!e->attachments)\n\t\trun->attached++;\n",
		"a note whose files stay in the export is not said to have them -- sec 985",
	),
	(
		"import-page-never-ends",
		"notes/import.c",
		"\tif (run->batch && at - run->from >= run->batch) {\n",
		"\tif (run->batch && at - run->from >= run->batch + 1000u) {\n",
		"an import runs past its page and holds the host to the end of the export -- sec 991",
	),
	(
		"import-page-skips-nothing",
		"notes/import.c",
		"\tif (at < run->from)\n\t\treturn 0;\n",
		"",
		"a page from FROM takes the export from its start again -- sec 991",
	),
	(
		"notebook-view-labels-never-saved",
		"gui/notebook_view.cpp",
		"\tif (!m_labels->isReadOnly() && m_labels->text() != m_labels_read) {\n",
		"\tif (!m_labels->isReadOnly() && m_labels->text() == m_labels_read) {\n",
		"labels typed into a note are not saved with it -- sec 983",
	),
	(
		"notebook-view-labels-not-in-row",
		"gui/notebook_view.cpp",
		"\t\tif (!e->pending && !labels.isEmpty())\n\t\t\tshown += ",
		"\t\tif (e->pending && !labels.isEmpty())\n\t\t\tshown += ",
		"a note's labels are shown only on hover, not in its row -- sec 983",
	),
	(
		"notebook-view-list-unnamed",
		"gui/notebook_view.cpp",
		"\tm_list->setAccessibleName(QStringLiteral(\"Notes\"));\n",
		"",
		"the list of notes is nothing to a screen reader -- sec 983",
	),
	(
		"notebook-view-backfill-choice-ignored",
		"gui/notebook_view.cpp",
		"contact.startsWith(QLatin1Char('@')) && backfill >= 0 ? (backfill ? 1 : 0) : -1",
		"contact.startsWith(QLatin1Char('@')) && backfill > 1 ? (backfill ? 1 : 0) : -1",
		"what a later group member gets, chosen when sharing, is not sent -- sec 986",
	),
	(
		"notebook-view-contested-unsaid",
		"gui/notebook_view.cpp",
		"\t\tif (e->contested)\n",
		"\t\tif (0)\n",
		"a note moved apart into two folders lists as any other -- sec 987",
	),
	(
		"notebook-view-elsewhere-unsaid",
		"gui/notebook_view.cpp",
		"\t\t\telse if (!r.reachable && !shared())\n",
		"\t\t\telse if (0 && !shared())\n",
		"an opened note whose folder is not here does not say so -- sec 987",
	),
	(
		"notebook-view-group-sharers-not-offered",
		"gui/notebook_view.cpp",
		"\t\t\t\t} else if (kind == QStringLiteral(\"group\")) {\n",
		"\t\t\t\t} else if (kind == QStringLiteral(\"groups\")) {\n",
		"a group member's shared tree, no contact here, cannot be opened -- sec 988",
	),
	(
		"notebook-view-contact-offered-twice",
		"gui/notebook_view.cpp",
		"\t\t\t\t\tif (m_trees->findData(name) < 0)\n",
		"\t\t\t\t\tif (m_trees->findData(name) < 1000)\n",
		"a contact whose share was received is offered twice in the chooser -- sec 988",
	),
	(
		"notebook-view-trash-row-does-not-wrap",
		"gui/notebook_view.cpp",
		"\tauto *trash_row = new flow_row();\n",
		"\tauto *trash_row = new QHBoxLayout();\n",
		"the row of nine note actions sets the notebook wider than a phone -- sec 989",
	),
	(
		"notebook-view-refusal-only-logged",
		"gui/notebook_view.cpp",
		"\tsay(line);\n\tif (m_notice)\n\t\tm_notice(line);\n\telse\n\t\tset_status(line);\n",
		"\tsay(line);\n",
		"a refusal of what the person just did goes only to a log they are not reading -- sec 990",
	),
	(
		"safe-direction-reversed",
		"state/schema.c",
		"\treturn (e->flags & FZN_SCHEMA_SAFE_LOWER) ? y < x : y > x;\n",
		"\treturn (e->flags & FZN_SCHEMA_SAFE_LOWER) ? y > x : y < x;\n",
		"of two values written apart the less restrictive stands -- sec 981",
	),
	(
		"exchange-digest-room-capped",
		"record/exchange.c",
		"\t\tsize_t want = d->total < FZN_SYNC_MAX_POSITIONS ? d->total : FZN_SYNC_MAX_POSITIONS;\n",
		"\t\tsize_t want = d->total < 8192u ? d->total : 8192u;\n",
		"a pull reads a peer's digest only to 8192 positions, as it did -- sec 992",
	),
	(
		"exchange-own-digest-capped",
		"record/exchange.c",
		"\twant = journal->used < FZN_SYNC_MAX_POSITIONS ? journal->used : FZN_SYNC_MAX_POSITIONS;\n",
		"\twant = journal->used < 8192u ? journal->used : 8192u;\n",
		"a host offers only its first 8192 positions in its digest -- sec 992",
	),
	(
		"shares-blob-index-never-read-again",
		"node/notes.c",
		"\tif (root_claims_read && root_claims_of == store && store->stamp && stamp == root_claims_stamp)\n",
		"\tif (root_claims_read && root_claims_of == store && store->stamp)\n",
		"a text written after the index was read is not found, and the old one still served -- sec 995",
	),
	(
		"tree-ordered-walk-one-level",
		"tree/tree.c",
		"\t\t\t\tmark[order[low]] = 1u;\n\t\t\t\tqueue[tail++] = order[low];\n",
		"\t\t\t\tmark[order[low]] = 1u;\n",
		"the ordered walk marks the root's grandchildren unreachable -- sec 996",
	),
	(
		"files-fetch-ignores-the-playhead",
		"node/files.c",
		"\t\t\t                           fzn_node_files_playhead(f->files, f->root), f->span[k],\n",
		"\t\t\t                           0, f->span[k],\n",
		"a file played from its middle is fetched from its start, and a player waits -- sec 998",
	),
	(
		"attachment-served-whatever-the-scope",
		"node/notes.c",
		"\t\tif (fzn_notes_get_key(&n->store, attached[i].key, claim_record, sizeof(claim_record),\n\t\t                      &len) == FZN_NOTES_OK\n\t\t    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK\n\t\t    && fzn_notes_sync_scope_admits(&scope, rec))\n",
		"\t\tif (fzn_notes_get_key(&n->store, attached[i].key, claim_record, sizeof(claim_record),\n\t\t                      &len) == FZN_NOTES_OK\n\t\t    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK)\n",
		"a file attached anywhere is every contact's to fetch, share or none -- sec 1000",
	),
	(
		"attachment-any-text",
		"notes/note.c",
		"\t\tif (note->text_len != FZN_NOTE_BLOB_REF_LEN || !note->text\n",
		"\t\tif (!note->text\n",
		"an attachment whose text is no file reference is written -- sec 1000",
	),
	(
		"notebook-view-fetches-by-root",
		"gui/notebook_view.cpp",
		"\tif (ask(QStringLiteral(\"fetch file %1\").arg(m_ref), &why) != 1) {\n",
		"\tif (ask(QStringLiteral(\"fetch file %1\").arg(m_ref.left(64)), &why) != 1) {\n",
		"an attachment's file is asked for by its root alone, which no store fetches -- sec 1001",
	),
	(
		"live-gap-not-lost",
		"node/live.c",
		"\t\tst->lost += seq - st->highest - 1u;\n",
		"\t\t(void)0;\n",
		"a gap past the highest piece is not counted lost -- sec 1021",
	),
	(
		"live-report-held-unread",
		"node/live.c",
		"\t\tout->held_ms = fzn_call_report_held_ms_get(b);\n",
		"",
		"a report's HELD is read as nothing, and a sender's round trip reads long by the receiver's wait -- sec 1026",
	),
	(
		"live-count-keeps-no-arrival",
		"node/live.c",
		"\tst->last_arrival_ms = now_ms;\n",
		"",
		"a receiver reports HELD from no arrival at all, and the round trip is nonsense -- sec 1026",
	),
	(
		"rate-earns-too-fast",
		"node/rate.c",
		"\twindows = (now_ms - s->earned_ms) / s->window_ms;\n",
		"\twindows = 1u;\n",
		"a name earns a pass every millisecond and a flood is stored near its own rate -- sec 1037",
	),
	(
		"rate-due-takes-every-kind",
		"node/rate.c",
		"\t\t    || (prefix_len\n",
		"\t\t    || (0 && prefix_len\n",
		"one kind's pass counts another kind's held value passed and drops it, and a held setting is never written -- sec 1037",
	),
	(
		"settings-held-written-at-once",
		"node/settings.c",
		"\t\t\t    == FZN_RATE_HELD) {\n\t\t\t\tif (first && ns->held)\n",
		"\t\t\t    == 99) {\n\t\t\t\tif (first && ns->held)\n",
		"a script setting a cell in a loop journals and carries every write -- sec 1037",
	),
	(
		"rate-floor-ignored",
		"node/rate.c",
		"\ts->window_ms = every_ms < FZN_RATE_FLOOR_MS ? FZN_RATE_FLOOR_MS : every_ms;\n",
		"\ts->window_ms = every_ms;\n",
		"a value declared with no window is stored and carried on every write -- sec 1034",
	),
	(
		"rate-window-ignored",
		"node/rate.c",
		"\tif (!s->pending && s->passes && burst_take(r, now_ms)) {\n",
		"\tif (!s->pending && burst_take(r, now_ms)) {\n",
		"a button pressed a thousand times a second is stored a thousand times -- sec 1034",
	),
	(
		"rate-due-spends-no-burst",
		"node/rate.c",
		"\t\t    || !burst_take(r, now_ms))\n",
		"\t\t    || 0)\n",
		"many names held at once are all handed back in one pass, past the burst -- sec 1034",
	),
	(
		"rate-said-every-time",
		"node/rate.c",
		"\tif (!s->said) {\n",
		"\tif (1) {\n",
		"a flood's holding is said on every write, and the log reporting it floods -- sec 1034",
	),
	(
		"rate-oldest-kept",
		"node/rate.c",
		"\tmemcpy(s->value, value, value_len);\n\ts->value_len = value_len;\n",
		"\tif (!s->pending) {\n\t\tmemcpy(s->value, value, value_len);\n\t\ts->value_len = value_len;\n\t}\n",
		"a held window hands back its first value, not the newest, and a lamp ends where it was first pressed -- sec 1034",
	),
	(
		"reach-told-before-proven",
		"node/reach.c",
		"\t\tif (!best || p->source > best->source\n",
		"\t\tif (!best || p->source < best->source\n",
		"an advertised address behind a NAT is chosen over where the host said hello from -- sec 1036",
	),
	(
		"reach-lapsed-still-held",
		"node/reach.c",
		"\treturn p->used && (p->until == 0u || p->until > now);\n",
		"\treturn p->used && (p->until == 0u || p->until >= now);\n",
		"a hello is used for a second past its hold, a way the NAT may have closed -- sec 1036",
	),
	(
		"reach-older-of-two",
		"node/reach.c",
		"\t\t    || (p->source == best->source && p->learnt > best->learnt))\n",
		"\t\t    || (p->source == best->source && p->learnt < best->learnt))\n",
		"of two hellos the older is used, after the host has moved -- sec 1036",
	),
	(
		"reach-told-demotes-proven",
		"node/reach.c",
		"\t    && memcmp(r->pairs[pick].host, host, FZN_PUBKEY_LEN) == 0)\n\t\treturn;\n",
		"\t    && 0)\n\t\treturn;\n",
		"a manifest repeating a proven way drops it to a told one, and its hold with it -- sec 1036",
	),
	(
		"caller-out-ignored",
		"node/caller.c",
		"\t\tif (caller->out ? !caller->out(caller->out_ctx, caller, msg, frame, frame_len)\n",
		"\t\tif (0 && caller->out ? !caller->out(caller->out_ctx, caller, msg, frame, frame_len)\n",
		"a request to a host behind a NAT leaves from a socket the NAT never admits, and is never answered -- sec 1036",
	),
	(
		"setting-window-undeclared",
		"node/settings.c",
		"\t\tuint64_t every = we && we->every_ms ? we->every_ms : FZN_NODE_SETTINGS_EVERY_MS;\n",
		"\t\tuint64_t every = FZN_NODE_SETTINGS_EVERY_MS;\n",
		"a value its schema declares slow is written at the floor's pace -- sec 1042",
	),
	(
		"live-ended-forgotten",
		"node/live.c",
		"\t\tif (memcmp(t->ended[i], call, FZN_LIVE_CALL_LEN) == 0)\n",
		"\t\tif (0 && memcmp(t->ended[i], call, FZN_LIVE_CALL_LEN) == 0)\n",
		"a ring said again after a decline opens the declined call a second time -- sec 1039",
	),
	(
		"relay-session-any-sender",
		"node/relay.c",
		"\t\tif (w->used && w->until > now && w->handle == handle && same_at(&w->from, from)) {\n",
		"\t\tif (w->used && w->until > now && w->handle == handle) {\n",
		"a relay forwards a session's frames from any host that names its handle -- sec 1045",
	),
	(
		"serve-session-unrelayed",
		"node/serve.c",
		"\t\tif (state->relay && state->udp_fd >= 0\n",
		"\t\tif (0 && state->relay && state->udp_fd >= 0\n",
		"a session's frames reach a relay and go no further -- sec 1045",
	),
	(
		"journal-index-unfilled",
		"record/journal.c",
		"\tjournal->index[s] = (uint32_t)(at + 1u);\n",
		"\t(void)s;\n",
		"a stream anchored is not found through the journal's index, and is anchored again -- sec 1048",
	),
	(
		"records-ungated",
		"node/records.c",
		"\tif (nr->rate && nr->now_ms\n",
		"\tif (0 && nr->rate && nr->now_ms\n",
		"a reading fed faster than its window is kept every time -- sec 1049",
	),
	(
		"relay-session-uncharged",
		"node/serve.c",
		"\t\t    && (!state->relay_charge\n",
		"\t\t    && (1 || !state->relay_charge\n",
		"a relayed session's frames are sent on whatever its asker's quota says -- sec 1050",
	),
	(
		"metric-estimate-unrounded",
		"node/metric.c",
		"\treturn (total >> FZN_METRIC_SMOOTH_SHIFT) + (sample > old && (total & (parts - 1u)) != 0u);\n",
		"\treturn (total >> FZN_METRIC_SMOOTH_SHIFT);\n",
		"a metric's estimate parts from link/'s, and a steady sample is approached for ever -- sec 1055",
	),
	(
		"metric-eviction-unsaid",
		"node/metric.c",
		"\t\t*evicted = oldest->total;\n",
		"\t\t*evicted = 0;\n",
		"a count evicted past its prefix's bound takes its total with it, and a family's sum shrinks -- sec 1058",
	),
	(
		"relay-own-route-unmarked",
		"node/relay.c",
		"\t\t\tr->routes[i].own = 1;\n",
		"\t\t\tr->routes[i].own = 0;\n",
		"an answer to this host's own ask opens here and is not routed on, and a call to a host behind a NAT never rings -- sec 1031",
	),
	(
		"live-frame-from-unread",
		"node/live.c",
		"\t\tout->from = fzn_call_frame_from_get(b);\n",
		"",
		"every frame of a call of several reads as the caller's, two senders' numbering one -- sec 1024",
	),
	(
		"live-piece-past-its-pieces",
		"node/live.c",
		"\t\treturn out->piece < out->pieces;\n",
		"\t\treturn 1;\n",
		"a frame's piece past its pieces is read -- sec 1019",
	),
	(
		"live-up-call-kept-as-ringing",
		"node/live.c",
		"\t\tuint64_t from = c->state == FZN_LIVE_UP ? c->heard_s : c->since_s;\n",
		"\t\tuint64_t from = c->since_s;\n",
		"a call up is timed from its start, not from the last word heard -- sec 1019",
	),
	(
		"live-ring-time-ignored",
		"node/live.c",
		"\t\t                 : c->ring_s                ? c->ring_s\n",
		"\t\t                 : 0                        ? c->ring_s\n",
		"a call rings 45 s whatever its receiver set -- sec 1073",
	),
	(
		"guard-never-spends-a-token",
		"node/guard.c",
		"\t\ts->tokens--;\n",
		"\t\t(void)s->tokens;\n",
		"a caller rings without end, its tokens never spent -- sec 1074",
	),
	(
		"guard-forgets-its-rows-growing",
		"node/guard.c",
		"\tmemset(rows + g->cap, 0, (cap - g->cap) * sizeof(*rows));\n",
		"\tmemset(rows, 0, cap * sizeof(*rows));\n",
		"a table grown sets every blocked caller free -- sec 1074",
	),
	(
		"status-reads-a-byte-after",
		"wire/status_message.c",
		"\t    || FZN_STATUS_HEAD_LEN + fzn_status_message_why_len(v) != len\n",
		"\t    || FZN_STATUS_HEAD_LEN + fzn_status_message_why_len(v) > len\n",
		"a status with bytes after its reason is read as one -- sec 1076",
	),
	(
		"relay-ok-not-a-status",
		"node/daemon.c",
		"#undef RELAY_NO\n\treturn fzn_status_write(reply, reply_cap, FZN_STATUS_OK, NULL);\n",
		"#undef RELAY_NO\n\treturn (size_t)snprintf((char *)reply, reply_cap, \"ok\\n\");\n",
		"a relay says its ok in text, which its asker no longer reads -- sec 1076",
	),
	(
		"address-never-read",
		"node/daemon.c",
		"\t\tif (!address_read(reply, len, host, &port)) {\n\t\t\tchar said[FZN_STATUS_LEN_MAX + 16u];\n\n\t\t\tsay(FZN_ENTRY_DEBUG, \"node/siblings\",",
		"\t\tif (1) {\n\t\t\tchar said[FZN_STATUS_LEN_MAX + 16u];\n\n\t\t\tsay(FZN_ENTRY_DEBUG, \"node/siblings\",",
		"a sibling's introduction is never taken, where it is -- sec 1077",
	),
	(
		"routing-reply-never-taken",
		"node/daemon.c",
		"\t    || reply[0] != FZN_CMD_REACH || reply[1] != FZN_SUBCMD_REACH_ROUTING\n\t    || (n = len - 2u) > sizeof(bytes))\n",
		"\t    || reply[0] != FZN_CMD_REACH || reply[1] == FZN_SUBCMD_REACH_ROUTING\n\t    || (n = len - 2u) > sizeof(bytes))\n",
		"a member's routing manifest, asked, is never taken -- sec 1081",
	),
	(
		"call-ended-not-kept",
		"node/daemon.c",
		"\tlive_end_siblings(c);\n\tcall_ended_note(c, why);\n\tlive_told(c->call, why);\n",
		"\tlive_end_siblings(c);\n\tlive_told(c->call, why);\n",
		"a call ended leaves no reason for a client to read -- sec 1082",
	),
	(
		"answered-elsewhere-said-as-hangup",
		"node/daemon.c",
		"\t\t\t\tsize_t bn = live_bare(FZN_LIVE_ANSWERED_ELSEWHERE, w.call, bye);\n",
		"\t\t\t\tsize_t bn = live_bare(FZN_LIVE_HANGUP, w.call, bye);\n",
		"a call answered on one of a user's hosts reads as hung up on the others, a missed call -- sec 1090",
	),
	(
		"hex-decode-takes-a-wrong-length",
		"hex/hex.c",
		"\tif (strlen(hex) != out_len * 2) return -1;\n",
		"",
		"hex of the wrong length decodes into the bytes asked for -- sec 1092",
	),
	(
		"hex-decode-takes-a-bad-digit",
		"hex/hex.c",
		"\t\tif (hex_nibble(hex[i * 2], &hi) != 0) return -1;\n",
		"\t\t(void)hex_nibble(hex[i * 2], &hi);\n",
		"a character no hex digit is decoded as one -- sec 1092",
	),
	(
		"hex-byte-digits-swapped",
		"hex/hex.h",
		"\tout[0] = digits[byte >> 4];\n\tout[1] = digits[byte & 0x0Fu];\n",
		"\tout[0] = digits[byte & 0x0Fu];\n\tout[1] = digits[byte >> 4];\n",
		"a byte is written low digit first, in every escape and name the tree writes -- sec 1146",
	),
	(
		"hex-digit-lower-takes-upper",
		"hex/hex.h",
		"\tif (c >= 'a' && c <= 'f')\n\t\treturn c - 'a' + 10;\n\treturn -1;\n",
		"\tif (c >= 'a' && c <= 'f')\n\t\treturn c - 'a' + 10;\n\tif (c >= 'A' && c <= 'F')\n\t\treturn c - 'A' + 10;\n\treturn -1;\n",
		"a canonical name's reader takes an upper-case spelling, a second name for one thing -- sec 1147",
	),
	(
		"hex-digit-refuses-upper",
		"hex/hex.h",
		"\treturn c >= 'A' && c <= 'F' ? c - 'A' + 10 : fzn_hex_digit_lower(c);\n",
		"\treturn fzn_hex_digit_lower(c);\n",
		"a %XX escape another escaper wrote in upper case is refused -- sec 1147",
	),
	(
		"geo-bearing-left-negative",
		"location/geo.c",
		"\tdeg = fmod(deg + 360.0, 360.0);\n\tif (deg < 0.0) deg += 360.0;\n",
		"",
		"a bearing west of north comes out negative, not in [0, 360) -- sec 1093",
	),
	(
		"geo-bearing-meaningful-at-any-distance",
		"location/geo.c",
		"\treturn distance_m > FZN_GEO_BEARING_MIN_RATIO * combined_accuracy_m;\n",
		"\treturn 1;\n",
		"an arrow drawn between two fixes closer than their error -- sec 1093",
	),
	(
		"own-address-link-local-ranked-first",
		"net/own_address.c",
		"\tif (starts_with(ip, \"169.254.\")) return 3;\n",
		"",
		"a self-assigned 169.254 address is offered before a real one -- sec 1094",
	),
	(
		"own-address-duplicates-kept",
		"net/own_address.c",
		"\t\t\tif (held(out, w, c)) continue;\n",
		"",
		"one address offered twice when two interfaces share it -- sec 1094",
	),
	(
		"read-where-read-writes-a-record",
		"messages/messages.c",
		"\tif (fzn_messages_read_position(m, contact, held) && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0)\n\t\treturn FZN_MESSAGES_OK;\n",
		"\tif (0 && fzn_messages_read_position(m, contact, held) && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0)\n\t\treturn FZN_MESSAGES_OK;\n",
		"a read at the line already read writes a record each time -- sec 1084",
	),
	(
		"read-where-read-publishes",
		"node/messages.c",
		"\t\tif (fzn_messages_read_position(&nm->m, contact, held)\n\t\t    && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0)\n\t\t\treturn say(reply, cap, FZN_REPLY_OK, \"unchanged\");\n",
		"",
		"a read at the line already read is published as a change -- sec 1084",
	),
	(
		"session-grant-drops-an-ask",
		"node/sessions.c",
		"\t\tif (!s->used || s->confirmed || s->initiator\n",
		"\t\tif (!s->used || s->confirmed\n",
		"a host's grant to a peer drops the session it asked of that peer -- sec 1018",
	),
	(
		"roster-index-finds-nothing",
		"roster/roster.c",
		"\t\t\tif (memcmp(e->subject, subject, FZN_PUBKEY_LEN) == 0\n\t\t\t    && memcmp(e->incarnation, incarnation, FZN_ROSTER_INCARNATION_LEN) == 0)\n\t\t\t\treturn e;\n",
		"\t\t\t(void)e;\n",
		"past 256 entries the index finds no entry, so the same add is taken twice -- sec 1007",
	),
	(
		"verify-memo-never-grows",
		"node/verify_memo.c",
		"\t\tif (m->filled < m->room / 4u || !grow(m)) {\n",
		"\t\tif (1) {\n",
		"a full pair of sets puts a held digest out, and the table never grows for it -- sec 1007",
	),
	(
		"verify-memo-one-way",
		"node/verify_memo.h",
		"#define FZN_VERIFY_MEMO_WAYS 4u\n",
		"#define FZN_VERIFY_MEMO_WAYS 1u\n",
		"one way a set: the memo grows for every pair that meets, far past its load -- sec 1007",
	),
	(
		"notebook-view-lists-every-refresh",
		"gui/notebook_view.cpp",
		"\tif (!stamp || stamp != m_shown_stamp || key != m_shown_key) {\n",
		"\tif (1) {\n",
		"every refresh reads every page of the folder, nothing having moved -- sec 1006",
	),
	(
		"notebook-view-refresh-overwrites",
		"gui/notebook_view.cpp",
		"\tbool same = have && editing && m_read_note == m_open;\n",
		"\tbool same = false;\n",
		"a refresh writes the node's copy over an edit not yet saved -- sec 1003",
	),
	(
		"notebook-view-change-underneath-unsaid",
		"gui/notebook_view.cpp",
		"\tif ((keep_title && m_title_read != title_was) || (keep_labels && m_labels_read != labels_was)\n",
		"\tif (false && (keep_title && m_title_read != title_was) || (keep_labels && m_labels_read != labels_was)\n",
		"a note changed underneath an unsaved edit is not said -- sec 1003",
	),
	(
		"notes-scope-kept-past-a-write",
		"node/notes.c",
		"\tif (have && sender && n->store.stamp && kept_of == &n->store && stamp == kept_stamp\n",
		"\tif (have && sender && n->store.stamp && kept_of == &n->store\n",
		"a share's scope is kept after its notes moved, so a note moved out is still served -- sec 995",
	),
	(
		"exchange-empty-journal-silent",
		"record/exchange.c",
		"\tif (want > held_room || !held) {\n",
		"\tif (want > held_room) {\n",
		"a host holding nothing answers no digest, and a pull from it fails -- sec 992",
	),
	(
		"schema-unusable-unsaid",
		"node/schema.c",
		"\treturn fzn_schema_check(e, s->value, s->value_len);\n}\n",
		"\treturn NULL;\n}\n",
		"a setting arriving with a value this host cannot use falls back without a word -- sec 984",
	),
	(
		"schema-unusable-other-hosts-cell",
		"node/schema.c",
		"\t             && memcmp(s->about, own, FZN_PUBKEY_LEN) == 0)))\n",
		"\t             && memcmp(s->about, own, FZN_PUBKEY_LEN) >= 0)))\n",
		"another host's own cell, never read here, is warned of as unusable -- sec 984",
	),
	(
		"schema-row-advertised-unsaid",
		"node/schema.c",
		"\tif (e->flags & FZN_SCHEMA_ADVERTISED)\n\t\t(void)strcat(flags, \"+advertised\");\n",
		"",
		"a setting peers can see is listed as though it were private -- sec 984",
	),
	(
		"sticker-why-counts-from-zero",
		"sticker/pack.c",
		"\t\t\t\t               i + 1u, j + 1u, (unsigned long long)e->id);\n",
		"\t\t\t\t               i, j, (unsigned long long)e->id);\n",
		"a pack's refusal names the stickers by a place the spec does not give them -- sec 980",
	),
	(
		"sticker-ref-description-never-cut",
		"sticker/pack.c",
		"\t\tif (keep > room) {\n",
		"\t\tif (keep > room && 0) {\n",
		"a sticker's reference past a message is refused rather than its description shortened -- sec 980",
	),
	(
		"reconcile-ids-share-the-buckets-room",
		"node/reconcile.c",
		"static size_t served_ids_room, held_ids_room;\n",
		"static size_t served_room, held_ids_room;\n#define served_ids_room served_room\n",
		"the ids served and the buckets served count one room, and a peer is told `unsupported` -- sec 971",
	),
	(
		"stamp-not-moved-by-a-save",
		"persist/persist_file.c",
		"\t\tr->moved++;\n",
		"",
		"a save leaves its slot's stamp standing, and a reader keeps what it no longer holds -- sec 971",
	),
	(
		"holdings-kept-past-their-stamp",
		"node/holdings.c",
		"\treturn at && k->stamp == at && k->store == store && k->hash == hash ? k : NULL;\n",
		"\treturn k->stamp && k->store == store && k->hash == hash ? k : NULL;\n",
		"a class is answered as kept after its slot moved -- sec 971",
	),
	(
		"holdings-not-grown",
		"node/holdings.c",
		"\tif (c->n >= c->max && c->grown) {\n",
		"\tif (c->n >= c->max && c->grown && c->max < 4096u) {\n",
		"a class of holdings stops at 4096 again, and reconcile passes it over -- sec 970",
	),
	(
		"grant-index-by-grantor",
		"node/apply.c",
		"\treturn ap->grants[fnv(key, FZN_PUBKEY_LEN) % ap->grants_cap].first_by_grantee;\n",
		"\treturn ap->grants[fnv(key, FZN_PUBKEY_LEN) % ap->grants_cap].first_by_hop;\n",
		"a walk by the index reads the wrong chain, and finds no grant naming a key -- sec 969",
	),
	(
		"grant-index-keeps-no-tail",
		"node/apply.c",
		"\tif (by_grantee->last_by_grantee)\n",
		"\tif (0)\n",
		"each grant added starts its chain again, so the index finds the last alone -- sec 969",
	),
	(
		"grant-index-no-dedupe",
		"node/apply.c",
		"\t\t\tif (memcmp(ap->grants[at - 1u].hop, body, FZN_HOP_LEN) == 0)\n\t\t\t\treturn 0;\n",
		"\t\t\tif (0)\n\t\t\t\treturn 0;\n",
		"a grant held already is indexed again, through the index's hop chains -- sec 969",
	),
	(
		"sync-load-grows-at-rest",
		"node/sync_load.c",
		"(st.now <= sample_at(s, s->samples[q], 0) || rises < s->n / 2u)",
		"(st.now <= sample_at(s, s->samples[q], 0))",
		"a queue at rest that ends one up reads as growing -- sec 966",
	),
	(
		"sync-load-falls-ignored",
		"node/sync_load.c",
		"\t	if (i && v < prev - prev / 4u)\n\t\t\tst.growing = 0;\n",
		"",
		"a queue the rounds drained deep on the way reads as growing -- sec 966",
	),
	(
		"object-values-kept-two",
		"node/records.h",
		'"prune records text=list/object-value/ count 1"',
		'"prune records text=list/object-value/ count 2"',
		"each host keeps two of an object's values, not its newest alone -- sec 963",
	),
	(
		"object-values-no-default",
		"node/records.c",
		"\treturn fzn_retain_parse(RULE, sizeof(RULE) - 1u, out) == FZN_RETAIN_OK ? 1u : 0u;\n",
		"\treturn 0u;\n",
		"no default rule, so an object's values grow a record a set for good -- sec 963",
	),
	(
		"list-cache-misses-a-write",
		"node/records.c",
		"\t\tnote_listed(nr, nr->id->pubkey, &s);\n",
		"",
		"a list read through the cache misses this host's own change -- sec 950",
	),
	(
		"list-cache-unsorted",
		"node/records.c",
		"\t\telse if (added)\n\t\t\tqsort(l->rows, l->n, sizeof(*l->rows), by_member);\n",
		"",
		"a member new to a cached list is listed last, not by member -- sec 950",
	),
	(
		"list-cache-any-name",
		"node/records.c",
		"\t\t\tif (!nr->cache->lists[i].held || nr->cache->lists[i].name_len != name_len\n\t\t\t    || memcmp(nr->cache->lists[i].name, name, name_len) != 0)\n",
		"\t\t\tif (!nr->cache->lists[i].held)\n",
		"a list is answered with another list's members -- sec 950",
	),
	(
		"object-takes-any-value",
		"node/objects.c",
		"\tif (!allows(held.allowed, held.allowed_len, value, value_len))\n\t\treturn FZN_NODE_OBJECT_REFUSED;\n",
		"",
		"a lamp of on and off takes any word, and a light reads what it cannot show -- sec 948",
	),
	(
		"object-set-goes-by-the-clock",
		"node/objects.c",
		"\tchange_floor = f.found ? f.row.at + 1u : 0u;\n",
		"\tchange_floor = 0u;\n",
		"a host whose clock is behind answers ok and changes nothing anybody reads -- sec 948",
	),
	(
		"object-call-forgets-the-device",
		"node/objects.c",
		"\t\t    || ((err = fzn_node_object_set(o, name, name_len, value, value_len, caller))\n",
		"\t\t    || ((err = fzn_node_object_set(o, name, name_len, value, value_len, NULL))\n",
		"a value says the gateway set it, and nobody can tell which button did -- sec 948",
	),
	(
		"object-remove-keeps-its-value",
		"node/objects.c",
		"\terr = change(o, FZN_NODE_OBJECT_VALUE_LIST, name, name_len, 0, NULL, 0u);\n",
		"\terr = FZN_NODE_OBJECT_OK;\n",
		"an object made again begins with the value of the one removed -- sec 948",
	),
	(
		"object-add-overwrites",
		"node/objects.c",
		"\t\t               : FZN_NODE_OBJECT_EXISTS;\n",
		"\t\t               : FZN_NODE_OBJECT_OK;\n",
		"a second `add object` of other values answers ok and changes nothing -- sec 948",
	),
	(
		"object-page-shows-no-more",
		"node/objects.c",
		"\tif (p->n == PAGE_ROWS) {\n\t\tp->more = 1;\n\t\treturn;\n\t}\n",
		"\tif (p->n == PAGE_ROWS)\n\t\treturn;\n",
		"a listing stops at its first page, saying that is all -- sec 948",
	),
	(
		"object-lists-open-to-listed",
		"node/records.c",
		"\t    && (is_word(name, name_len, \"object\") || is_word(name, name_len, \"object-value\")))\n",
		"\t    && 0)\n",
		"`add listed` writes an object's value, past what it may be -- sec 948",
	),
	(
		"object-waits-for-a-round",
		"node/daemon.c",
		"\tobject_round_due = 1;\n",
		"\tobject_round_due = 0;\n",
		"a change waits out a round, 60 s for a lamp; live_objects only, as a round is the loop's -- sec 948",
	),
	(
		"object-miss-not-asked-again",
		"node/daemon.c",
		"\t\t\t\t\t\tchange_undelivered = 1;\n\t\t\t\t\t\tnews_round_due = 1;\n",
		"\t\t\t\t\t\tchange_undelivered = 1;\n",
		"a change's round that missed a live sibling waits out the timed round; live_object_missed only -- sec 1149",
	),
	(
		"rpc-library-empty-qsort-null",
		"local/rpc.c",
		"\t\tif (is.count) qsort(is.rows, is.count, sizeof *is.rows, cmp_root_issuer);\n",
		"\t\tqsort(is.rows, is.count, sizeof *is.rows, cmp_root_issuer);\n",
		"an empty library hands qsort a NULL array; sancheck only, UBSan's report -- sec 1153",
	),
	(
		"library-play-not-fetched-as-storage",
		"local/rpc.c",
		"\t\tif (rc == FZN_RPC_OK) return fail(c, FZN_RPC_ERR_NOT_FETCHED, fzn_rpc_err_str(FZN_RPC_ERR_NOT_FETCHED));\n",
		"\t\tif (rc == FZN_RPC_OK) return fail(c, FZN_RPC_ERR_STORAGE_IO, \"not in the library\");\n",
		"a file none of which is here is said to be not in the library, with no word of fetching -- sec 1153",
	),
	(
		"messages-binary-listing-unended",
		"node/messages_binary.c",
		"\treturn w.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);\n",
		"\treturn w.ok;\n",
		"a binary listing of conversations ends with no STATUS, so a cut one reads as whole -- sec 1155",
	),
	(
		"rpc-conversations-cut-whole",
		"local/rpc.c",
		"\tif (!a->status_seen) return unreadable(c);\n",
		"",
		"a binary listing of conversations cut before its STATUS is read as whole -- sec 1155",
	),
	(
		"library-view-unshare-shares",
		"gui/library_view.cpp",
		"\tif (fzn_rpc_file_share(&m_rpc->c, (const uint8_t *)root.constData(), to.isEmpty() ? nullptr : who.constData(), 0)\n",
		"\tif (fzn_rpc_file_share(&m_rpc->c, (const uint8_t *)root.constData(), to.isEmpty() ? nullptr : who.constData(), 1)\n",
		"taking a share back shares the file again -- sec 1156",
	),
	(
		"library-view-broken-unsaid",
		"gui/library_view.cpp",
		"\tsay(dropped ? tr(\"%1 pieces checked; %2 broken, dropped to be fetched again.\")\n",
		"\tsay(0 ? tr(\"%1 pieces checked; %2 broken, dropped to be fetched again.\")\n",
		"a verified file's broken pieces are said as every one whole -- sec 1156",
	),
	(
		"hosts-view-grant-chain-unshown",
		"gui/hosts_view.cpp",
		"\trefresh();\n\tm_given->setText(QString::fromUtf8((const char *)out.chain_blob, (int)out.chain_blob_len));\n",
		"\trefresh();\n",
		"a host made an admin is not shown the chain to carry to it -- sec 1157",
	),
	(
		"hosts-view-revoked-grant-standing",
		"gui/hosts_view.cpp",
		"\t\t\t\tif (e->revoked)\n\t\t\t\t\tline += tr(\", revoked as far as this host has heard\");\n",
		"",
		"a revoked admin grant is listed as standing -- sec 1157",
	),
	(
		"devices-view-scan-mid-join",
		"gui/devices_view.cpp",
		"\tif (m_join_looks || frame.isNull())\n",
		"\tif (frame.isNull())\n",
		"each camera frame after the one read joins again, the same code over and over -- sec 1158",
	),
	(
		"devices-view-scan-padded-rows",
		"gui/qr_frame.h",
		"\t\t\tmemcpy(rows.data() + (size_t)y * w, gray.constScanLine((int)y), w);\n",
		"\t\t\tmemcpy(rows.data() + (size_t)y * w, gray.constBits() + (size_t)y * w, w);\n",
		"a picture whose width is not a multiple of four is read slanted, and its code never found -- secs 1158, 1559",
	),
	(
		"camera-feed-every-frame",
		"gui/camera_feed.cpp",
		"\tif (m->since.isValid() && m->since.elapsed() < FRAME_EVERY_MS)\n",
		"\tif (m->since.isValid() && m->since.elapsed() < 0)\n",
		"every camera frame is scanned, thirty a second, and the view stops answering -- sec 1158",
	),
	(
		"camera-feed-full-size",
		"gui/camera_feed.cpp",
		"\tif (picture.width() > FRAME_WIDTH_MAX)\n",
		"\tif (picture.width() > 99999)\n",
		"a camera's frames are scanned at full size -- sec 1158",
	),
	(
		"rpc-lines-binary-group-as-inbox",
		"local/rpc.c",
		"\t\tif (fzn_messages_local_line_row_group_get(b) || *a->count == a->cap) return;\n",
		"\t\tif (*a->count == a->cap) return;\n",
		"a group's line read in binary is put in a contact's inbox -- sec 1159",
	),
	(
		"messages-lines-unknown-key-empty",
		"node/messages_binary.c",
		"\t\tif (listed < 0)\n",
		"\t\tif (0)\n",
		"lines asked for a key that is no contact or group read as an empty conversation -- sec 1159",
	),
	(
		"messages-lines-max-unheld",
		"node/messages.c",
		"\t\tsize_t want = max - given < FZN_MESSAGES_PAGE_MAX ? max - given : FZN_MESSAGES_PAGE_MAX;\n",
		"\t\tsize_t want = FZN_MESSAGES_PAGE_MAX;\n",
		"lines in binary are answered past the most asked for -- sec 1159",
	),
	(
		"rpc-send-binary-never",
		"local/rpc.c",
		"\tif (who_len != 64 || text_len > 512u || (attach && !root)) return FZN_RPC_OK;\n",
		"\tif (1) return FZN_RPC_OK;\n",
		"a line to a key goes by the verb and a staged file, never whole in binary -- sec 1161",
	),
	(
		"messages-send-anyone",
		"node/messages.c",
		"\tif (fzn_contact_get(nm->m.store, key, &c) != FZN_CONTACT_OK\n\t    && fzn_node_group_name(nm->m.store, key, group, &group_len) != FZN_CONTACT_OK) {\n\t\t*why = \"no contact or group by that key\";\n",
		"\tif (0) {\n\t\t*why = \"no contact or group by that key\";\n",
		"a line sent in binary to a key nobody holds is written -- sec 1161",
	),
	(
		"rpc-contacts-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c);\n",
		"\tif (a.bad) return unreadable(c);\n",
		"a contacts listing cut before its STATUS is read as every contact -- sec 1162",
	),
	(
		"contacts-binary-unended",
		"node/contacts_binary.c",
		"\treturn w.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);\n}\n",
		"\treturn w.ok;\n}\n",
		"a contacts listing in binary ends with no STATUS, and a reader cannot tell it whole -- sec 1162",
	),
	(
		"serve-poll-past-asks-due",
		"node/serve.c",
		"\t\t\ttimeout_ms = (int)due;\n",
		"\t\t\t(void)due;\n",
		"the loop polls its full second past a resend due, and a span's wait holds one resend of three -- sec 1165",
	),
	(
		"asks-due-in-without-resends",
		"node/asks.c",
		": d->slots[i].deadline_ms - now;\n",
		": d->slots[i].end_ms - now;\n",
		"the table says its deadline is next while a resend is due before it -- sec 1165",
	),
	(
		"contacts-binary-clash-unsaid",
		"node/contacts_binary.c",
		"\tfor (i = 0; i < n && i < 4u; i++) {\n",
		"\tfor (i = 0; 0; i++) {\n",
		"a contact added in binary under a name another holds is answered as if the name were its own -- sec 1167",
	),
	(
		"rpc-contact-change-clash-failed",
		"local/rpc.c",
		"\tif (len < 2 || msg[0] != FZN_CMD_CONTACTS || msg[1] != FZN_CONTACTS_LOCAL_OP_CLASH || a->status_seen)\n",
		"\tif (1)\n",
		"a rename whose name another contact shares is read as a failure -- sec 1167",
	),
	(
		"asks-part-held-resent-slowly",
		"node/asks.c",
		"\tif (fzn_caller_holds_part(e->caller, e->msg))\n\t\t(void)situ_drive_reply_to_part_held",
		"\tif (0)\n\t\t(void)situ_drive_reply_to_part_held",
		"a reply part in is resent as slowly as one with nothing back, and a lossy fetch takes three times as long -- sec 1168",
	),
	(
		"caller-holds-part-never",
		"node/caller.c",
		"\t       && n > 0u;\n",
		"\t       && 0;\n",
		"a reply part-held is never said so -- sec 1168",
	),
	(
		"rpc-request-grant-sent-as-add",
		"local/rpc.c",
		"\t\t\tframed = fzn_contacts_local_message_build_grant(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,\n",
		"\t\t\tframed = fzn_contacts_local_message_build_add(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,\n",
		"letting a request in adds the key as a contact and leaves the request and its host unkept -- sec 1169",
	),
	(
		"rpc-requests-binary-where-dropped",
		"local/rpc.c",
		"\tmemcpy(r->address, fzn_contacts_local_request_row_where_ptr(b), r->address_len);\n",
		"\tr->address_len = 0;\n",
		"a request's address, signed by the asker, is lost when read in binary -- sec 1169",
	),
	(
		"groups-binary-unended",
		"node/groups_binary.c",
		"\treturn w.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);\n}\n",
		"\treturn w.ok;\n}\n",
		"a groups listing in binary ends with no STATUS, and a reader cannot tell it whole -- sec 1170",
	),
	(
		"rpc-groups-binary-admin-dropped",
		"local/rpc.c",
		"\tg->is_admin = fzn_groups_local_row_admin_get(b);\n",
		"\tg->is_admin = 0;\n",
		"a group this user may change is read in binary as one it may not -- sec 1170",
	),
	(
		"rpc-latest-binary-own-hosts-kept",
		"local/rpc.c",
		"\tif (!name_len || name_len > FZN_RPC_PEER_NAME_MAX) return;\n",
		"\tif (name_len > FZN_RPC_PEER_NAME_MAX) return;\n",
		"this user's own hosts' fixes read in binary are listed as a nameless contact's -- sec 1171",
	),
	(
		"rpc-latest-binary-accuracy-dropped",
		"local/rpc.c",
		"\tl->fix.acc_e_m = fzn_streams_local_location_row_acc_e_m_get(b);\n",
		"\tl->fix.acc_e_m = 0;\n",
		"a fix read in binary loses how far east-west it may be off -- sec 1171",
	),
	(
		"rpc-packs-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the packs cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the packs cut short */\n",
		"a packs listing cut before its STATUS is read as every pack -- sec 1172",
	),
	(
		"stickers-binary-any-op",
		"node/stickers_binary.c",
		"\tif (fzn_stickers_local_message_op_get(v) != FZN_STICKERS_LOCAL_OP_PACKS)\n\t\treturn status(put, put_ctx, FZN_STATUS_MALFORMED, \"not a stickers request\");\n",
		"\tif (0)\n\t\treturn status(put, put_ctx, FZN_STATUS_MALFORMED, \"not a stickers request\");\n",
		"a pack row sent as a request is answered as the listing -- sec 1172",
	),
	(
		"rpc-packs-binary-name-dropped",
		"local/rpc.c",
		"\tmemcpy(e->name, fzn_stickers_local_pack_row_name_ptr(b), name_len);\n",
		"\tname_len = 0;\n",
		"a pack read in binary loses its name -- sec 1172",
	),
	(
		"rpc-library-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the library cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the library cut short */\n",
		"a library listing cut before its STATUS is read as every file -- sec 1174",
	),
	(
		"notes-binary-shared-reads-own",
		"node/notes.c",
		"\t\tstore = &shared_store;\n\t}\n\terr = gather(",
		"\t}\n\terr = gather(",
		"a sharer's tree asked in binary is answered from this user's own notes -- sec 1191",
	),
	(
		"rpc-request-gone-is-no-contact",
		"local/rpc.c",
		"\t               : no_request                     ? FZN_RPC_ERR_NO_PEER_REQUEST\n",
		"",
		"a request not there, refused in binary, reads as no such contact -- sec 1195",
	),
	(
		"rpc-play-anything-unheld-is-to-fetch",
		"local/rpc.c",
		"\t\treturn c->answered ? fail(c, FZN_RPC_ERR_STORAGE_IO, \"not in the library\") : rc;\n",
		"\t\treturn fail(c, FZN_RPC_ERR_NOT_FETCHED, fzn_rpc_err_str(FZN_RPC_ERR_NOT_FETCHED));\n",
		"a root no library lists is told to be fetched -- sec 1195",
	),
	(
		"rpc-conversations-no-room-is-bad",
		"local/rpc.c",
		"\tif (!a->cap && !a->deliveries) {\n",
		"\tif (0) {\n",
		"unread_all or newest_all asked with no room fails in binary, where the verb gave the total -- sec 1193",
	),
	(
		"location-view-never-narrow",
		"gui/location_view.cpp",
		"\tconst bool narrow = fzn_phone_layout(event->size().width());\n",
		"\tconst bool narrow = false;\n",
		"a phone's width keeps every column of the positions -- sec 1197",
	),
	(
		"location-view-stale-shown-as-distance",
		"gui/location_view.cpp",
		"\tif (badge_is_stale(name) || !m_have_mine)\n",
		"\tif (!m_have_mine)\n",
		"a two-hour-old fix shows a distance as if current -- sec 1197",
	),
	(
		"location-view-asks-again-at-once",
		"gui/location_view.cpp",
		"\tif (asked && at - asked < FZN_LOCATION_VIEW_ASK_GAP_S) {\n",
		"\tif (0) {\n",
		"asking a contact again at once sends a second question, unsaid -- sec 1197",
	),
	(
		"location-view-no-self-fix-unsaid",
		"gui/location_view.cpp",
		"\tif (!from && count)\n\t\town += QLatin1Char(' ')\n",
		"\tif (0)\n\t\town += QLatin1Char(' ')\n",
		"a host with no fix of its own shows no distance and says nothing of why -- sec 1197",
	),
	(
		"location-view-bearing-without-degrees",
		"gui/location_view.cpp",
		"\t\t\t\t        + QStringLiteral(\" %1\").arg(b, 0, 'f', 0) + QString::fromUtf8(\"\\xc2\\xb0\");\n",
		"\t\t\t\t        ;\n",
		"the bearing is said as a compass word alone, not in degrees -- sec 1197",
	),
	(
		"reach-view-activity-keeps-preamble",
		"gui/reach_view.cpp",
		"\t\t\tif (close > 0)\n\t\t\t\tline = line.mid(close + 2);\n",
		"",
		"the node's activity shows each line's preamble, where a narrow column cuts the message -- sec 1196",
	),
	(
		"reach-view-advertise-whole-address",
		"gui/reach_view.cpp",
		"(address.left(colon) + QLatin1Char(' ') + address.mid(colon + 1))",
		"(address)",
		"an address is advertised as written, HOST:PORT, where net/address takes HOST PORT -- sec 1196",
	),
	(
		"reach-view-first-report-only",
		"gui/reach_view.cpp",
		"\tfor (i = 0; i < seen.count; i++) {\n\t\tconst fzn_rpc_addr_observed_entry_t &e",
		"\tfor (i = 0; i < (seen.count ? 1u : 0u); i++) {\n\t\tconst fzn_rpc_addr_observed_entry_t &e",
		"only the first host's report of where it sees this one is listed -- sec 1196",
	),
	(
		"reach-view-relay-per-peer-unsaid",
		"gui/reach_view.cpp",
		"\tfor (i = 0; i < relay->count; i++)\n\t\tnew QTreeWidgetItem(m_relayed",
		"\tfor (i = 0; i < 0u; i++)\n\t\tnew QTreeWidgetItem(m_relayed",
		"the relay says its quota and not what each peer used or was refused -- sec 1196",
	),
	(
		"reach-view-never-narrow",
		"gui/reach_view.cpp",
		"\tnarrow(fzn_phone_layout(event->size().width()));\n",
		"\tnarrow(false);\n",
		"a phone's width keeps every column -- sec 1196",
	),
	(
		"notes-note-piece-past-local-bound",
		"node/notes.c",
		"#define FZN_NODE_NOTES_PIECE 8000u\n",
		"#define FZN_NODE_NOTES_PIECE 32768u\n",
		"a note's text is sent in pieces past the local leg's 0x1fff, which the daemon does not write -- sec 1201",
	),
	(
		"rpc-note-piece-gap-taken",
		"local/rpc.c",
		"\t\tif (at != o->text_len || at + piece > o->length) {\n",
		"\t\tif (at + piece > o->length) {\n",
		"a note's text piece after a gap is taken, the text shown with a hole in it -- sec 1201",
	),
	(
		"rpc-note-text-short-taken",
		"local/rpc.c",
		"\tif (!a.fields_seen || (!out->pending && !out->ref_len && out->text_len != out->length)) return unreadable(c);\n",
		"\tif (!a.fields_seen) return unreadable(c);\n",
		"a note whose text stopped short of its length is shown as the whole of it -- sec 1201",
	),
	(
		"notebook-view-open-note-in-text",
		"gui/notebook_view.cpp",
		"\t\tif (idb.size() == 32 && (!shared() || key.size() == 32))\n",
		"\t\tif (0)\n",
		"the open note is asked by three or four verbs each refresh although the node reads it in binary -- sec 1201",
	),
	(
		"notes-share-key-overrun",
		"node/notes.c",
		"\t\t*name_len = 2u * FZN_PUBKEY_LEN;\n",
		"\t\t*name_len = 2u * FZN_PUBKEY_LEN + 2u;\n",
		"a share to a key no contact names lists two bytes past the key -- sec 1200",
	),
	(
		"notes-share-group-as-contact",
		"node/notes.c",
		"\t\t*to = 1;\n",
		"\t\t*to = 0;\n",
		"a share to a group is listed as one to a contact of that name, losing its @ and its catching up -- sec 1200",
	),
	(
		"rpc-shares-binary-group-lost",
		"local/rpc.c",
		"\tr->to_group = fzn_notes_local_share_row_to_get(b) == 1;\n",
		"\tr->to_group = 0;\n",
		"a group's share read in binary is taken for a contact's -- sec 1200",
	),
	(
		"notes-binary-stamp-still",
		"node/notes.c",
		"\t\tconst uint64_t stamp = n->store.stamp ? n->store.stamp(n->store.stamp_ctx) : 0u;\n",
		"\t\tconst uint64_t stamp = 0u;\n",
		"the notes' stamp asked in binary never moves, so a view reads a folder every refresh -- sec 1199",
	),
	(
		"rpc-notes-stamp-two-taken",
		"local/rpc.c",
		"\tif (a.rows != 1) return unreadable(c);\n",
		"\tif (0) return unreadable(c);\n",
		"an answer carrying two stamps is taken, the last one winning -- sec 1199",
	),
	(
		"notebook-view-shares-to-suspended",
		"gui/notebook_view.cpp",
		"\t\t\t\tif (peers.entries[k].state == FZN_RPC_CONTACT_ACTIVE)\n",
		"\t\t\t\tif (1)\n",
		"a contact the roster marks suspended is offered to share notes with -- sec 1198",
	),
	(
		"notebook-view-no-groups-to-share-with",
		"gui/notebook_view.cpp",
		"\t\tif (fzn_rpc_group_list(&m_rpc->c, &groups) == FZN_RPC_OK)\n",
		"\t\tif (0)\n",
		"no group is offered to share notes with -- sec 1198",
	),
	(
		"notebook-view-shared-as-own",
		"gui/notebook_view.cpp",
		"shared() ? sharer : nullptr",
		"nullptr",
		"a shared tree chosen in the notebook lists this user's own notes -- sec 1194",
	),
	(
		"notebook-view-sharer-keys-unkept",
		"gui/notebook_view.cpp",
		"\t\t\t\tm_sharer_keys.insert(kind == QStringLiteral(\"contact\") ? name : key, key);\n",
		"",
		"a contact's shared tree, chosen by name, has no key to be asked by and lists nothing -- sec 1194",
	),
	(
		"notebook-view-items-asked-again",
		"gui/notebook_view.cpp",
		"\t\t\t\tr.items_known = e == FZN_NOTE_ERR_SHORT;\n",
		"\t\t\t\tr.items_known = false;\n",
		"a checklist read in binary asks its items again a page at a time -- sec 1202",
	),
	(
		"notebook-view-binary-ticks-unkept",
		"gui/notebook_view.cpp",
		"\t\t\t\tif (r.items_known)\n\t\t\t\t\tm_ticks = r.ticks;\n",
		"",
		"a checklist read in binary shows its items and cannot tick one -- sec 1202",
	),
	(
		"notebook-view-history-every-refresh",
		"gui/notebook_view.cpp",
		"\tif (stamp && stamp == m_history_stamp && of == m_history_of)\n\t\treturn;\n",
		"",
		"the notebook lists a note's history on every refresh, the node opening every version each time -- sec 1205",
	),
	(
		"notebook-view-history-of-another-note",
		"gui/notebook_view.cpp",
		"\tif (stamp && stamp == m_history_stamp && of == m_history_of)\n",
		"\tif (stamp && stamp == m_history_stamp)\n",
		"a note opened shows the history of the one open before it -- sec 1205",
	),
	(
		"library-view-find-case-sensitive",
		"gui/library_view.cpp",
		"\t\tconst bool show = (text.isEmpty() || name.contains(text, Qt::CaseInsensitive)\n",
		"\t\tconst bool show = (text.isEmpty() || name.contains(text)\n",
		"a file is not found by a word of its name typed in another case -- sec 1207",
	),
	(
		"library-view-find-not-by-kind",
		"gui/library_view.cpp",
		"\t\t                   || k.contains(text, Qt::CaseInsensitive))\n",
		"\t\t                   )\n",
		"a file is not found by a word of its kind -- sec 1207",
	),
	(
		"library-view-hidden-file-chosen",
		"gui/library_view.cpp",
		"row < m_table->rowCount() && !m_table->isRowHidden(row);",
		"row < m_table->rowCount();",
		"a file hidden by what is being found is played or removed unseen -- sec 1207",
	),
	(
		"library-view-kind-lost-on-refresh",
		"gui/library_view.cpp",
		"\t\tm_kind->setCurrentIndex(qMax(0, m_kind->findData(chosen)));\n",
		"\t\tm_kind->setCurrentIndex(0);\n",
		"the kind chosen goes back to every kind at each refresh -- sec 1207",
	),
	(
		"rpc-leg-heard-at-a-silence",
		"local/rpc.c",
		"\tl->since_success_ms = fzn_reach_local_leg_row_since_answer_ms_get(b);\n",
		"\tl->since_success_ms = fzn_reach_local_leg_row_age_s_get(b) * 1000u;\n",
		"a leg that just went quiet is said to have answered a moment ago -- sec 1210",
	),
	(
		"leg-view-narrow-keeps-all",
		"gui/leg_view.cpp",
		"\t\tm_table->setColumnHidden(k, yes);\n",
		"\t\tm_table->setColumnHidden(k, false);\n",
		"a phone is shown every column of a leg, the address pushed off -- sec 1210",
	),
	(
		"leg-view-unlimited-as-spent",
		"gui/leg_view.cpp",
		"\tconst QString budget = l->budget_limit\n",
		"\tconst QString budget = true\n",
		"a leg with no budget is drawn as a budget of nothing, fully spent -- sec 1210",
	),
	(
		"leg-view-silence-unsaid",
		"gui/leg_view.cpp",
		"\t\tif (l->consecutive_failures)\n",
		"\t\tif (0)\n",
		"a leg losing every ask in a row reads like one answering now and then -- sec 1210",
	),
	(
		"daemon-leg-never-in-use",
		"node/daemon.c",
		"\tf->in_use = leg_in_use(&m->at);\n",
		"\tf->in_use = 0;\n",
		"every leg is said to reach no peer; live_pairing phase e only -- sec 1210",
	),
	(
		"daemon-fetch-past-budget",
		"node/daemon.c",
		"\t\t\t\tif (leg_over_budget(leg)) {\n",
		"\t\t\t\tif (0) {\n",
		"a file is fetched over a leg past its budget; live_catalog phase d0 only -- sec 1210",
	),
	(
		"compass-needle-ignores-heading",
		"gui/compass_rose.cpp",
		"\treturn wrapped(m_bearing - (m_have_heading ? m_heading : 0.0));\n",
		"\treturn wrapped(m_bearing);\n",
		"the needle points at the bearing from north however the phone is held -- sec 1211",
	),
	(
		"qr-decode-mirror-unread",
		"qr/decode.c",
		"\t\t\tquirc_flip(&code);\n",
		"",
		"a code read off a front camera's mirrored picture is never found -- secs 1095, 1213",
	),
	(
		"serve-want-sends-every-piece",
		"node/serve.c",
		"\t\tfor (i = first; i < first + count && i < plan.chunks && sent < plan.chunks; i++) {\n",
		"\t\tfor (i = 0; i < plan.chunks && sent < plan.chunks; i++) {\n",
		"a want for one missing piece has the whole reply sent again -- sec 1214",
	),
	(
		"replies-wanted-unbounded",
		"node/replies.c",
		"\t\tif (k->wants >= FZN_NODE_REPLIES_WANTS_MAX)\n\t\t\treturn NULL;\n",
		"",
		"a peer can have one kept reply's pieces sent again without end -- sec 1214",
	),
	(
		"asks-want-without-fallback",
		"node/asks.c",
		"\tif (e->wanted && missing >= e->missing_at_want) {\n",
		"\tif (0) {\n",
		"a peer that reads no want is asked for pieces for ever, and never resent whole -- sec 1214",
	),
	(
		"asks-never-want",
		"node/asks.c",
		"\telse if (e->request && !want_instead(e))\n",
		"\telse if (e->request && 1)\n",
		"a reply part in is resent whole for want of one piece, as before sec 1214",
	),
	(
		"hosts-view-reset-always-offered",
		"gui/hosts_view.cpp",
		"\t\tm_reset->setEnabled(!m_reset_phrase.isEmpty() && t == m_reset_phrase);\n",
		"\t\tm_reset->setEnabled(true);\n",
		"the button that wipes this host is live before its name is typed -- sec 1215",
	),
	(
		"hosts-view-reset-unchecked",
		"gui/hosts_view.cpp",
		"\tif (!m_user_known || m_reset_typed->text() != m_reset_phrase) {\n",
		"\tif (!m_user_known) {\n",
		"a host is wiped on part of its name, or on none -- sec 1215",
	),
	(
		"notes-binary-write-always-ok",
		"node/notes.c",
		"\tif (len >= 2u && memcmp(reply, \"ok\", 2u) == 0 && (len == 2u || reply[2] == ' '))\n",
		"\tif (1)\n",
		"a write the verb refused is answered ok in binary -- sec 1218",
	),
	(
		"notes-binary-labels-one",
		"node/notes.c",
		"\t\t\t\tconst uint8_t *end = memchr(value + at, 0, value_len - at);\n",
		"\t\t\t\tconst uint8_t *end = NULL;\n",
		"labels sent in binary are taken as one label holding their separators -- sec 1218",
	),
	(
		"rpc-note-add-id-unread",
		"local/rpc.c",
		"\tif (id && rows) memcpy(id, a.id, 32);\n",
		"",
		"a note added in binary is answered with an id the caller never reads -- sec 1218",
	),
	(
		"notebook-view-labels-run-together",
		"gui/notebook_view.cpp",
		"\t\t\t\tif (!labels.isEmpty())\n\t\t\t\t\tlabels += '\\0';\n",
		"",
		"a note's labels are saved as one, run together -- sec 1218",
	),
	(
		"notes-binary-text-gap-taken",
		"node/notes.c",
		"\t\t    || total != staged_total || offset != staged_have || piece_len > staged_total - staged_have) {\n",
		"\t\t    || total != staged_total || piece_len > staged_total - staged_have) {\n",
		"a note's text saved in pieces takes one past a gap, and the text is saved with a hole -- sec 1219",
	),
	(
		"notes-binary-text-staging-kept",
		"node/notes.c",
		"\t\t\tstaging = 0;\n\t\t\treturn binary_status(put, put_ctx, FZN_STATUS_ERROR, \"a piece of text out of order\");\n",
		"\t\t\treturn binary_status(put, put_ctx, FZN_STATUS_ERROR, \"a piece of text out of order\");\n",
		"after a piece out of order the staging goes on, and a later piece completes a text it never had -- sec 1219",
	),
	(
		"rpc-note-text-pieces-too-big",
		"local/rpc.c",
		"\t\tconst size_t piece = text_len - at < 8000u ? text_len - at : 8000u;\n",
		"\t\tconst size_t piece = text_len - at < 9000u ? text_len - at : 9000u;\n",
		"a note's text is cut into pieces past the local leg's message bound -- sec 1219",
	),
	(
		"notes-binary-trash-figures-swapped",
		"node/notes.c",
		"\t\tif (fzn_notes_local_trash_emptied_build(row, sizeof(row), (uint64_t)queued, (uint64_t)pending, &row_len)\n",
		"\t\tif (fzn_notes_local_trash_emptied_build(row, sizeof(row), (uint64_t)pending, (uint64_t)queued, &row_len)\n",
		"emptying the trash says waiting what was queued, and queued what waits -- sec 1220",
	),
	(
		"notes-binary-attach-id-unsent",
		"node/notes.c",
		"\t\tr = add_attachment(n, arg, used, reply, sizeof(reply));\n\t\tif (r < 3u + 2u * FZN_TREE_ID_LEN || memcmp(reply, \"ok \", 3u) != 0)\n",
		"\t\tr = add_attachment(n, arg, used, reply, sizeof(reply));\n\t\tif (1)\n",
		"an attachment made in binary is answered without its id -- sec 1220",
	),
	(
		"daemon-binary-write-untold",
		"node/daemon.c",
		"\tif (subject && local_last_status == (int)FZN_STATUS_OK && !local_last_unchanged)\n\t\tpublish(subject, NULL);\n",
		"\t(void)subject;\n",
		"a write made in binary tells no subscriber, and a second window stays as it was; live_events phase a2 only -- sec 1221",
	),
	(
		"groups-binary-write-always-ok",
		"node/groups_binary.c",
		"\tif (len >= 2u && memcmp(reply, \"ok\", 2u) == 0 && (len == 2u || reply[2] == ' '))\n\t\treturn status(put, ctx, FZN_STATUS_OK, NULL);\n",
		"\treturn status(put, ctx, FZN_STATUS_OK, NULL);\n",
		"a group write the verb refused is answered ok in binary -- sec 1222",
	),
	(
		"groups-binary-made-without-id",
		"node/groups_binary.c",
		"\tif (what == 1u && r >= 3u + 64u && memcmp(reply, \"ok \", 3u) == 0) {\n",
		"\tif (0) {\n",
		"a group made in binary is answered without its id -- sec 1222",
	),
	(
		"daemon-binary-unchanged-told",
		"node/daemon.c",
		"\tif (subject && local_last_status == (int)FZN_STATUS_OK && !local_last_unchanged)",
		"\tif (subject && local_last_status == (int)FZN_STATUS_OK)",
		"a read in binary that changed nothing tells the subscribers anyway; live_events phase d2 only -- sec 1223",
	),
	(
		"messages-binary-read-skips-verb",
		"node/messages_binary.c",
		"\t\tr = fzn_node_messages_local(nm, FZN_ORIGIN_SAME_USER, &req, reply, sizeof(reply));\n",
		"\t\tr = (size_t)snprintf(reply, sizeof(reply), \"ok\");\n",
		"a conversation read in binary is answered ok and reads nothing -- sec 1223",
	),
	(
		"conversations-delete-unconfirmed",
		"gui/conversations_view.cpp",
		"\t\tif (m_armed != group || now > m_armed_at + FZN_CONVERSATIONS_CONFIRM_S) {\n",
		"\t\tif (0) {\n",
		"a group's copy is deleted from this device at the first choice, unasked -- sec 1246",
	),
	(
		"conversations-k-of-n-unsaid",
		"gui/conversations_view.cpp",
		"\tif (needed > approvals)\n",
		"\tif (0)\n",
		"an admin change waiting on other admins is said done -- sec 1246",
	),
	(
		"conversations-members-to-anyone",
		"gui/conversations_view.cpp",
		"\tif (!show.is_admin) {\n",
		"\tif (0) {\n",
		"one who is not a group's admin is offered its members' changes, to be refused -- sec 1246",
	),
	(
		"conversations-layout-wipes-status",
		"gui/conversations_view.cpp",
		"\tplace.restore();\n\t/* THE OPEN ONE STAYS CHOSEN on a desktop",
		"\tplace.restore();\n\tm_status->clear();\n\t/* THE OPEN ONE STAYS CHOSEN on a desktop",
		"a change of width wipes what the last refresh said -- sec 1245",
	),
	(
		"conversations-never-flat",
		"gui/conversations_view.cpp",
		"\tconst bool flat = m_layout_pin < 0 ? fzn_phone_layout(event->size().width()) : m_layout_pin == 1;\n",
		"\tconst bool flat = false;\n",
		"a phone shows the conversations under two headings, never one list -- sec 1245",
	),
	(
		"conversations-flat-group-unmarked",
		"gui/conversations_view.cpp",
		"\t\tif (m_flat && is_group) {\n",
		"\t\tif (0) {\n",
		"in the one list a group cannot be told from a contact -- sec 1245",
	),
	(
		"conversations-flat-wrong-kind",
		"gui/conversations_view.cpp",
		"\t\t\tif ((item->data(0, ROLE_KIND).toInt() == ROW_GROUP) == (group == 1) && k++ == row)\n",
		"\t\t\tif ((item->data(0, ROLE_KIND).toInt() == ROW_GROUP) != (group == 1) && k++ == row)\n",
		"flat, choosing a group opens a contact's conversation -- sec 1245",
	),
	(
		"conversation-sticker-sends-text",
		"gui/conversation_view.cpp",
		"\tif (!send_as_reply(ref.toUtf8()))\n",
		"\tif (!send_as_reply(m_text->text().toUtf8()))\n",
		"a sticker chosen sends the words being written in its place -- sec 1243",
	),
	(
		"conversation-picker-stays-open",
		"gui/conversation_view.cpp",
		"\tshow_stickers(false);\n\trefresh();\n\treturn true;\n",
		"\trefresh();\n\treturn true;\n",
		"the sticker picker stays open over the conversation after a sticker is sent -- sec 1243",
	),
	(
		"conversation-open-saves-partial",
		"gui/conversation_view.cpp",
		"\tif (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known\n\t    && st.complete)\n\t\treturn save_to(save_path);\n",
		"\tif (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known)\n\t\treturn save_to(save_path);\n",
		"a file line opened before the file is whole is saved half, not asked for -- sec 1242",
	),
	(
		"conversation-never-bubbles",
		"gui/conversation_view.cpp",
		"\tm_bubbles->narrow = m_touch_pin < 0 ? fzn_phone_layout(width()) : m_touch_pin == 1;\n",
		"\tm_bubbles->narrow = false;\n",
		"a phone shows a conversation as a log, never as bubbles -- sec 1241",
	),
	(
		"conversation-bubbles-swapped",
		"gui/conversation_view.cpp",
		"\t\tconst int x = index.data(ROLE_IN).toBool() ? option.rect.left() + PAD",
		"\t\tconst int x = !index.data(ROLE_IN).toBool() ? option.rect.left() + PAD",
		"this user's lines drawn at the left and everyone else's at the right -- sec 1241",
	),
	(
		"conversation-sending-unsaid",
		"gui/conversation_view.cpp",
		"\tcase FZN_RPC_LINE_NONE:\n\t\treturn QObject::tr(\" (sending)\");\n",
		"\tcase FZN_RPC_LINE_NONE:\n\t\tbreak;\n",
		"a line on its way reads as nothing, and cannot be told from one stuck -- sec 1241",
	),
	(
		"gone-grants-never-swept",
		"node/daemon.c",
		"\t\t\t\tmetric_log_legs(now);\n\t\t\t\tgrants_of_the_gone(now);\n",
		"\t\t\t\tmetric_log_legs(now);\n",
		"a member keeps what it granted a contact the estate removed; live_group_hosts phase a4 only -- sec 1244",
	),
	(
		"gone-own-removal-untold",
		"node/admin.c",
		"\tif (!add && err == FZN_NODE_ROSTER_OK && admin->contact_gone)\n",
		"\tif (0 && !add && err == FZN_NODE_ROSTER_OK && admin->contact_gone)\n",
		"a contact removed here and added back holds the grant made before; live_location phase f only -- sec 1244",
	),
	(
		"follow-by-the-wrong-key",
		"node/daemon.c",
		"\t\tif (!fzn_streams_last(&node_streams, \"location\", 8u, ct->pt.pairing.node))\n",
		"\t\tif (!fzn_streams_last(&node_streams, \"location\", 8u, ct->pt.node))\n",
		"a followed contact is looked for under the wrong key and never fetched; live_pairing phase g3 only -- sec 1240",
	),
	(
		"follow-when-off",
		"node/daemon.c",
		"\t    || here_flag(\"location/follow\") != 1)\n",
		"\t    || 0)\n",
		"positions are fetched unasked with location/follow off; live_pairing phase g3 only -- sec 1240",
	),
	(
		"read-by-unsaid",
		"gui/conversation_view.cpp",
		"\tif (read_by)\n\t\treturn QObject::tr(\" (read by %n)\", nullptr, (int)read_by);\n",
		"",
		"a group line's readers are not said, only that it was read; conversation_view_test -- sec 1273",
	),
	(
		"pair-into-served-store",
		"node/daemon.c",
		"\t\tif (taken == FZN_CLAIM_ERR_HELD) {\n",
		"\t\tif (0) {\n",
		"--pair writes into a store a running daemon serves, which never sees the device; live_device -- beerssh 2026-11-18",
	),
	(
		"pair-lets-the-claim-go",
		"node/daemon.c",
		"\t\tif (taken == FZN_CLAIM_OK)\n\t\t\t(void)fzn_claim_release(&pair_claim);\n\t\tif (opened)\n\t\t\t(void)fzn_claim_file_close(&pair_claim_file);\n",
		"\t\t(void)opened;\n",
		"--pair keeps the claim it took only to ask, and a program going on after fzn_daemon_main holds a lock it never meant to; live_session -- sec 1349",
	),
	(
		"read-menu-wrong-key",
		"gui/conversations_view.cpp",
		"\treturn QByteArray(\"message.read.\") + key.left(24).toHex();\n",
		"\treturn QByteArray(\"message.read.\") + key.left(16).toHex();\n",
		"the menu sets a key the node never reads for that conversation; conversations_view_test -- sec 1274",
	),
	(
		"read-menu-choice-unmarked",
		"gui/conversations_view.cpp",
		"\t\tchosen = own.value_len == 2 && !memcmp(own.value, \"on\", 2) ? 1 : 0;\n",
		"\t\t(void)own;\n",
		"the menu marks Following whatever the conversation chose; conversations_view_test -- sec 1274",
	),
	(
		"group-mark-filed-as-line",
		"node/daemon.c",
		"\t\t\t\t    && fzn_node_messages_read_mark_parse((const char *)line.text, line.text_len, &read_to)) {\n",
		"\t\t\t\t    && 0) {\n",
		"a member's read mark is filed as a line of text, and their reading never kept; live_groups dr -- sec 1273",
	),
	(
		"group-mark-never-sealed",
		"node/daemon.c",
		"\t\tif (fzn_node_messages_read_due(&node_messages, g->id, read_id, &read_stime)\n",
		"\t\tif (0 && fzn_node_messages_read_due(&node_messages, g->id, read_id, &read_stime)\n",
		"this user's reading of a group is never told; live_groups dr -- sec 1273",
	),
	(
		"group-read-never-listed",
		"node/messages.c",
		"\tif (p->direction == FZN_MESSAGE_OUT && fzn_messages_read_by(&nm->m, p->contact, p->stime))\n",
		"\tif (0)\n",
		"a group line its members read is never listed read; live_groups dr -- sec 1273",
	),
	(
		"read-mark-any-digits",
		"node/messages.c",
		"\t\tif (text[i] < '0' || text[i] > '9' || v > (UINT64_MAX - 9u) / 10u)\n",
		"\t\tif (v > (UINT64_MAX - 9u) / 10u)\n",
		"a line beginning with the mark's prefix is taken for a mark; messages_test (node) -- sec 1273",
	),
	(
		"member-seen-older-wins",
		"messages/messages.c",
		"\t\tif (fzn_get_be64(held + at * READER_LEN + 8u) >= stime)\n\t\t\treturn 1;\n",
		"",
		"an older telling moves a member's reading back; messages_test -- sec 1273",
	),
	(
		"match-line-break-sent",
		"local/rpc.c",
		"\t\targ[n++] = (ch < ' ' || ch == 0x7f) ? ' ' : (char)ch;\n",
		"\t\targ[n++] = (char)ch;\n",
		"a line break typed goes to the node raw and ends the request there; rpc_test -- sec 1272",
	),
	(
		"suggest-never-shown",
		"gui/conversation_view.cpp",
		"\tfor (size_t i = 0; i < found->count && i < SUGGEST_SHOWN; i++) {\n",
		"\tfor (size_t i = 0; i < 0u; i++) {\n",
		"no sticker is offered for what is typed; conversation_view_test -- sec 1272",
	),
	(
		"suggest-words-kept",
		"gui/conversation_view.cpp",
		"\tm_text->clear();\n\tm_suggest->clear();\n",
		"\tm_suggest->clear();\n",
		"a sticker sent for the words leaves the words to be sent again; conversation_view_test -- sec 1272",
	),
	(
		"reply-without-its-space",
		"messages/reply.c",
		"\t    || len <= FZN_MESSAGE_REPLY_HEAD_LEN || text[FZN_MESSAGE_REPLY_HEAD_LEN - 1u] != ' ')\n",
		"\t    || len <= FZN_MESSAGE_REPLY_HEAD_LEN)\n",
		"a line with no space after the id read as a reply; reply_test -- sec 1282",
	),
	(
		"reply-upper-hex",
		"messages/reply.c",
		"\telse if (c >= 'a' && c <= 'f')\n\t\t*v = c - 'a' + 10u;\n",
		"\telse if ((c | 0x20u) >= 'a' && (c | 0x20u) <= 'f')\n\t\t*v = (c | 0x20u) - 'a' + 10u;\n",
		"a reply's id read in two spellings; reply_test -- sec 1282",
	),
	(
		"reaction-with-a-space",
		"messages/reply.c",
		"\t\tif ((unsigned char)r[i] <= 0x20u || (unsigned char)r[i] == 0x7fu)\n",
		"\t\tif ((unsigned char)r[i] < 0x20u || (unsigned char)r[i] == 0x7fu)\n",
		"a reaction of two words taken; reply_test -- sec 1282",
	),
	(
		"reaction-shown-as-line",
		"gui/conversation_view.cpp",
		"\t\t/* A REACTION IS SHOWN ON ITS LINE, never as one (sec 1282). */\n\t\tif (reaction_of(l, &to, &reaction))\n\t\t\tcontinue;\n\t\tconst QString said = shown_words(l, about);\n\t\tauto *item = new QListWidgetItem(QStringLiteral(\"%1 %2: %3\")\n\t\t                         .arg(",
		"\t\tconst QString said = shown_words(l, about);\n\t\tauto *item = new QListWidgetItem(QStringLiteral(\"%1 %2: %3\")\n\t\t                         .arg(",
		"a reaction shown as a line of its own; conversation_view_test -- sec 1282",
	),
	(
		"reply-sent-plain",
		"gui/conversation_view.cpp",
		"\tif (m_reply_to.size() == (int)FZN_MESSAGE_ID_LEN && !text.trimmed().isEmpty()) {\n",
		"\tif (0) {\n",
		"a reply sent without the line it answers; conversation_view_test -- sec 1282",
	),
	(
		"reply-never-ends",
		"gui/conversation_view.cpp",
		"\tif (!send_line(out))\n\t\treturn false;\n\treply_to(QByteArray());\n",
		"\tif (!send_line(out))\n\t\treturn false;\n",
		"every line after a reply sent as a reply too; conversation_view_test -- sec 1282",
	),
	(
		"reaction-never-sent",
		"gui/conversation_view.cpp",
		"\tif (!send_line(QByteArray(text, (int)n)))\n\t\treturn false;\n\trefresh();\n\treturn true;\n",
		"\trefresh();\n\treturn true;\n",
		"a reaction said sent that never reached the node; conversation_view_test -- sec 1282",
	),
	(
		"unsent-not-sticky",
		"messages/messages.c",
		"\tif (len == STATE_LEN && held[0] == FZN_MESSAGE_UNSENT)\n\t\treturn 1;\n",
		"",
		"a delivery marked after a line was taken back brings it back; messages_test -- sec 1284",
	),
	(
		"unsent-text-kept",
		"messages/messages.c",
		"\t\ts.opened = 0u;\n\t\ts.text_len = 0;\n\t\ts.held = 0u;\n\t\treturn line_row(m, e.device, e.seq, row)",
		"\t\treturn line_row(m, e.device, e.seq, row)",
		"a line taken back keeps its text in its row; messages_test -- sec 1284",
	),
	(
		"unsent-mark-before-line",
		"messages/messages.c",
		"\tif (fzn_messages_state(m, contact, last->direction, last->id) == FZN_MESSAGE_UNSENT)\n\t\ts.held = 0u;\n",
		"",
		"a line kept after its taking back keeps its text; messages_test -- sec 1284",
	),
	(
		"unsent-not-absorbed",
		"messages/messages.c",
		"\t\t    || (mark.state == FZN_MESSAGE_UNSENT && !let_go_one(m, contact, mark.direction, mark.id)))\n",
		"\t\t    || 0)\n",
		"the user's other device keeps a line taken back; messages_test -- sec 1284",
	),
	(
		"unsend-listed",
		"messages/messages.c",
		"\treturn e->size == FZN_MESSAGE_UNSEND_LEN && stored_load(m, e->device, e->seq, buf, &s) && s.opened\n",
		"\treturn 0 && stored_load(m, e->device, e->seq, buf, &s) && s.opened\n",
		"an unsend listed and counted as a line; messages_test -- sec 1284",
	),
	(
		"unsend-past-the-hour",
		"node/messages.c",
		"\tif (now < stime || now - stime > FZN_MESSAGE_UNSEND_WINDOW_MS)\n",
		"\tif (now < stime)\n",
		"a line taken back long after it was sent; node messages_test -- sec 1284",
	),
	(
		"unsend-while-off",
		"node/messages.c",
		"\tif (!nm->unsends || !nm->unsends(nm->unsends_ctx))\n\t\treturn say(reply, cap, FZN_REPLY_DENIED, \"unsend is off here (message/unsend)\");\n",
		"",
		"a line taken back with unsend off; node messages_test -- sec 1284",
	),
	(
		"unsend-honoured-while-off",
		"node/messages.c",
		"\t\t\t    && nm->unsends && nm->unsends(nm->unsends_ctx)\n",
		"",
		"a contact's unsend honoured by a user with unsend off; node messages_test -- sec 1284",
	),
	(
		"unsend-as-text",
		"node/messages.c",
		"\t\tif (fzn_message_unsend_parse(text, len, named)) {\n",
		"\t\tif (0 && fzn_message_unsend_parse(text, len, named)) {\n",
		"an unsend written as a line's text, past the hour and the setting; node messages_test -- sec 1284",
	),
	(
		"unsent-said-as-text",
		"gui/conversation_view.cpp",
		"\tif (l->state == FZN_RPC_LINE_UNSENT)\n\t\tsaid = QObject::tr(\"This line was taken back.\");\n\telse if (",
		"\tif (",
		"a line taken back shown as an empty line; conversation_view_test -- sec 1284",
	),
	(
		"group-own-line-own-id",
		"node/messages.c",
		"\tif (group && p->direction == FZN_MESSAGE_OUT && fzn_group_lines_filed_id(nm->m.hash, p->device, p->id, out))\n",
		"\tif (0 && group && p->direction == FZN_MESSAGE_OUT && fzn_group_lines_filed_id(nm->m.hash, p->device, p->id, out))\n",
		"this user's group line listed under an id the other members do not hold; node messages_test -- sec 1285",
	),
	(
		"group-shared-id-not-mapped",
		"node/messages.c",
		"\t\t\t    && (memcmp(h, given, FZN_MESSAGE_ID_LEN) == 0\n",
		"\t\t\t    && (0\n",
		"a group line not taken back by the id it is listed under; node messages_test -- sec 1285",
	),
	(
		"reaction-raw-in-the-list",
		"gui/conversations_view.cpp",
		"\t\telse if (fzn_message_reaction_parse(e->text, e->text_len, id, &at, &n))\n",
		"\t\telse if (0)\n",
		"a reaction shown in the chat list as its reference; conversations_view_test -- sec 1282",
	),
	(
		"newest-unsent-said-shell",
		"node/messages.c",
		"\tif (p->state == FZN_MESSAGE_UNSENT)\n\t\treturn \"unsent\";\n",
		"",
		"a line taken back, a conversation's newest, said as one that cannot be read; node messages_test -- sec 1284",
	),
	(
		"search-cursor-not-strict",
		"search/search.c",
		"\t    || (q->to_ms && h->time_ms > q->to_ms) || (q->after && !fzn_search_before(q->after, h))\n",
		"\t    || (q->to_ms && h->time_ms > q->to_ms)\n",
		"a page after a cursor repeats the page before it; search_test -- sec 1287",
	),
	(
		"search-item-twice",
		"search/search.c",
		"\t\tif (!same_item(&g->keep[i], h))\n\t\t\tcontinue;\n",
		"\t\tif (1)\n\t\t\tcontinue;\n",
		"one item found at two hosts listed twice; search_test -- sec 1287",
	),
	(
		"search-word-missing-found",
		"search/words.c",
		"\t\t\tif (!got)\n\t\t\t\treturn 0;\n",
		"",
		"a text lacking a word asked for is found; search_test -- sec 1287",
	),
	(
		"search-with-group-reads-its-conversation",
		"node/search.c",
		"\t\t\tif (q->within && memcmp(p->contact, q->within, FZN_PUBKEY_LEN) != 0)\n",
		"\t\t\tif (0)\n",
		"a search with a group finds every conversation's lines -- secs 1399, 1400",
	),
	(
		"search-with-group-asks-its-members",
		"node/search.c",
		"\t\tif (held.ask.query.within)\n\t\t\theld.asked += members_asked(",
		"\t\tif (0)\n\t\t\theld.asked += members_asked(",
		"a search with a group asks none of its members' hosts -- sec 1400",
	),
	(
		"a11y-rechoose-loops",
		"gui/choose_accessible.h",
		"			        if (last->isValid() && picked.first().row() == last->row()\n			            && picked.first().parent() == last->parent())\n				        return;\n",
		"",
		"an act moving the current row on a widened tree is run again without end -- sec 1425",
	),
	(
		"a11y-settings-not-chosen",
		"gui/settings_view.cpp",
		"	fzn_choose_on_accessible_select(m_list, nullptr);\n",
		"	(void)0;\n",
		"a TalkBack user cannot choose a setting: the double tap only selects -- sec 1423",
	),
	(
		"a11y-sticker-not-sent",
		"gui/sticker_picker_view.cpp",
		"		fzn_choose_on_accessible_select(list, [this, list](const QModelIndex &at) { pick_item(list->item(at.row())); });\n",
		"		(void)list;\n",
		"a TalkBack user cannot send a sticker of a pack: the double tap only selects -- sec 1423",
	),
	(
		"a11y-current-not-moved",
		"gui/choose_accessible.h",
		"			        now->setCurrentIndex(picked.first(), QItemSelectionModel::NoUpdate);\n",
		"			        (void)picked;\n",
		"a row a screen reader toggles is not made current, so nothing choosing on it runs -- sec 1423",
	),
	(
		"seal-expiry-in-seconds",
		"wire/seal.c",
		"situ_fzn_frame_head_expires_at_set(&msg, fv, frame_us(what->expires_at));",
		"situ_fzn_frame_head_expires_at_set(&msg, fv, what->expires_at);",
		"a frame carries its expiry in seconds, read as microseconds by every peer -- sec 1417",
	),
	(
		"seal-subsecond-expiry-is-none",
		"wire/seal.c",
		"	return us == 0u ? 0u : us < US_PER_S ? 1u : us / US_PER_S;\n",
		"	return us / US_PER_S;\n",
		"an expiry under a second reads as 0, no expiry, which a grant may carry -- sec 1417",
	),
	(
		"seal-far-expiry-wraps",
		"wire/seal.c",
		"	return seconds > UINT64_MAX / US_PER_S ? UINT64_MAX : seconds * US_PER_S;\n",
		"	return seconds * US_PER_S;\n",
		"a lifetime past what microseconds hold wraps into the past or inside a horizon -- sec 1417",
	),
	(
		"permit-situ-trailing-spaces-kept",
		"node/permit.c",
		"	while (len && value[len - 1u] == ' ')\n		len--;\n	if (len == 0u)\n		return 1;\n",
		"	if (len == 0u)\n		return 1;\n",
		"a permit ending in a space is refused, the run asking for a grant there -- secs 1415, 1420",
	),
	(
		"permit-situ-rw-read-only",
		"node/permit.c",
		"	case FZN_PERMIT_RIGHTS_WORD_RW:\n		return FZN_PERMIT_READ | FZN_PERMIT_CHANGE;\n",
		"	case FZN_PERMIT_RIGHTS_WORD_RW:\n		return FZN_PERMIT_READ;\n",
		"a grant of rw gives read alone -- sec 1415",
	),
	(
		"permit-situ-id-as-name",
		"node/permit.c",
		"		g->numeric = 1;\n		/* ITS DIGITS",
		"		/* ITS DIGITS",
		"a grant to #ID is looked up as a user or group named by its digits -- sec 1415",
	),
	(
		"schema-own-log-level-unchecked",
		"node/schema.c",
		"	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_LEVEL:\n		return log_level_check;\n",
		"	case FZN_SETTINGS_REGISTRY_NODE_CELL_LOG_LEVEL:\n		return NULL;\n",
		"log/level takes any printable word, a level its reader cannot read -- sec 1414",
	),
	(
		"schema-own-count-read-as-text",
		"node/schema.c",
		"	case FZN_SETTINGS_REGISTRY_NODE_CELL_COUNT:\n		return FZN_SCHEMA_COUNT;\n",
		"	case FZN_SETTINGS_REGISTRY_NODE_CELL_COUNT:\n		return FZN_SCHEMA_TEXT;\n",
		"a count in the registry is typed as text in the table, any printable value taken -- sec 1412",
	),
	(
		"schema-own-check-not-attached",
		"node/schema.c",
		"			e->check = hand_checks[k].check;\n",
		"			(void)0;\n",
		"a permit, a rank or a log level loses its own grammar, any printable text taken -- sec 1412",
	),
	(
		"rrpc-binary-one-part",
		"node/rrpc_binary.c",
		"		const size_t one = n - at < FZN_NODE_RRPC_PART_MAX ? n - at : FZN_NODE_RRPC_PART_MAX;\n",
		"		const size_t one = n - at;\n",
		"a binary call's answer sent as one part however long, past what a local message holds -- sec 1411",
	),
	(
		"rrpc-binary-name-unchecked",
		"node/rrpc_binary.c",
		"		if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9')))\n			return 0;\n",
		"		;\n",
		"the node runs a procedure named past a-z and 0-9 -- sec 1411",
	),
	(
		"rrpc-binary-no-closing-ok",
		"node/rrpc_binary.c",
		"	return status(put, put_ctx, FZN_STATUS_OK, NULL);\n}\n",
		"	return 1;\n}\n",
		"a binary call's answer ends without its STATUS ok, so a whole one reads as one cut short -- sec 1411",
	),
	(
		"rrpc-client-over-not-said",
		"local/rpc.c",
		"	if (a.over) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL,",
		"	if (0) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL,",
		"an answer longer than the caller's room is taken as whole -- sec 1411",
	),
	(
		"rrpc-client-name-unchecked",
		"local/rpc.c",
		"		if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9'))) return 0;\n",
		"		;\n",
		"the client sends a name past a-z and 0-9, and the node's refusal reads as an old node -- sec 1411",
	),
	(
		"search-with-group-asks-contacts-alone",
		"node/search.c",
		"\t\tif (!self || memcmp(g.members[i], self, FZN_PUBKEY_LEN) != 0)\n\t\t\tn += s->ask_hosts(",
		"\t\tif ((!self || memcmp(g.members[i], self, FZN_PUBKEY_LEN) != 0)\n\t\t    && fzn_node_search_is_contact(s, g.members[i]))\n\t\t\tn += s->ask_hosts(",
		"a search with a group asks only its members who are contacts, as before sec 1406",
	),
	(
		"search-with-group-asks-this-user",
		"node/search.c",
		"\t\tif (!self || memcmp(g.members[i], self, FZN_PUBKEY_LEN) != 0)\n\t\t\tn += s->ask_hosts(",
		"\t\tif (1)\n\t\t\tn += s->ask_hosts(",
		"a search with a group asks this user, a member, as one of its members -- sec 1406",
	),
	(
		"search-group-member-refused",
		"node/relay.c",
		"(asker->member || asker->contact || asker->group_member)",
		"(asker->member || asker->contact)",
		"a host a shared group lists is refused a search, as before sec 1406",
	),
	(
		"search-group-member-passes-every-gate",
		"node/relay.c",
		"\treturn asker && (asker->member || asker->contact) ? NULL\n\t                                                  : \"clocks only",
		"\treturn asker && (asker->member || asker->contact || asker->group_member) ? NULL\n\t                                                  : \"clocks only",
		"a group's member who is no contact is told this host's clock -- sec 1406 widened the search alone",
	),
	(
		"search-with-group-asks-no-host",
		"node/search.c",
		"\t\theld.ask.query.within = held.ask.within;\n\t\tif (!(len = fzn_search_ask_write(",
		"\t\tif (!(len = fzn_search_ask_write(",
		"a search with a group asks this user's hosts unscoped, every conversation answered -- sec 1400",
	),
	(
		"search-reaction-searched",
		"node/search.c",
		"\tif (!p->readable || !p->text_len\n\t    || fzn_message_reaction_parse(p->text, p->text_len, id, &at, &n))\n",
		"\tif (!p->readable || !p->text_len)\n",
		"a reaction searched as a line of words; node messages_test -- sec 1287",
	),
	(
		"search-note-trashed-found",
		"node/notes.c",
		"\t\t            != FZN_NOTE_OK\n\t\t    || (meta.flags & FZN_NOTE_FLAG_TRASHED))\n\t\t\tcontinue;\n",
		"\t\t            != FZN_NOTE_OK)\n\t\t\tcontinue;\n",
		"a trashed note found by the search; node notes_test -- sec 1287",
	),
	(
		"search-note-items-unread",
		"node/notes.c",
		"\t\t\twhile (fzn_note_item_next(&note, &at, &item) == FZN_NOTE_OK)\n",
		"\t\t\twhile (0 && fzn_note_item_next(&note, &at, &item) == FZN_NOTE_OK)\n",
		"a checklist's items not searched; node notes_test -- sec 1287",
	),
	(
		"search-contact-any-conversation",
		"node/search.c",
		"\t\tr->open = memcmp(conversation, asker, FZN_PUBKEY_LEN) == 0;\n",
		"\t\tr->open = 1;\n",
		"a contact answered the lines of another's conversation; node messages_test -- sec 1291",
	),
	(
		"search-contact-told-contacts",
		"node/search.c",
		"\tif (asker || q->within)\n\t\treturn 1;\n\treturn fzn_contact_each",
		"\tif (q->within)\n\t\treturn 1;\n\treturn fzn_contact_each",
		"a contact answered this user's contacts by a search; node messages_test -- sec 1291",
	),
	(
		"search-note-share-unscoped",
		"node/notes.c",
		"\t\tif (scope) {\n\t\t\tfzn_record_t rec;\n",
		"\t\tif (0 && scope) {\n\t\t\tfzn_record_t rec;\n",
		"a contact answered notes not shared with it; node notes_test -- sec 1291",
	),
	(
		"search-binary-with-anyone",
		"node/search_binary.c",
		"\tif (with && !fzn_node_search_is_contact(s, with))\n",
		"\tif (0 && with && !fzn_node_search_is_contact(s, with))\n",
		"a binary search with a key that is no contact run as that key; node messages_test -- sec 1293",
	),
	(
		"search-view-whole-unanswered",
		"gui/search_view.cpp",
		"\treturn m_asked && m_page->answered + m_page->late >= m_page->asked;\n",
		"\treturn m_asked;\n",
		"a page said whole while a host asked has not answered; search_view_test -- sec 1293",
	),
	(
		"conversation-sticker-boxes-read-again",
		"gui/conversation_view.cpp",
		"\t\theld = m_art->boxes.insert(pack, by_id);\n",
		"\t\theld = m_art->boxes.insert(QByteArray(), by_id);\n",
		"a pack's boxes read again for every sticker sent with words; conversation_view_test -- sec 1295",
	),
	(
		"picker-words-never-asked",
		"gui/sticker_picker_view.cpp",
		"\tif (limit > 0) {\n",
		"\tif (0 && limit > 0) {\n",
		"a message sticker chosen sent without asking for its words; sticker_picker_view_test -- sec 1296",
	),
	(
		"words-mark-past-ascii-a-letter",
		"search/words.c",
		"\t\t\tif (cp && is_gap(cp)) {\n",
		"\t\t\tif (0 && cp && is_gap(cp)) {\n",
		"a typographic quote or dash taken as a letter of the word beside it; search_test -- sec 1297",
	),
	(
		"words-capital-past-ascii-kept",
		"search/words.c",
		"\t\t\t\tconst unsigned to = cp ? fold(cp) : 0u;\n",
		"\t\t\t\tconst unsigned to = cp;\n",
		"a capital past ASCII not folded, so \"ÅSA\" misses \"åsa\"; search_test -- sec 1297",
	),
	(
		"picker-found-any-sticker",
		"gui/sticker_picker_view.cpp",
		"\t\t\t\tif (list->item(r)->data(ROLE_ID).toULongLong() == (qulonglong)matched->entries[i].id)\n",
		"\t\t\t\tif (list->item(r)->data(ROLE_ID).toULongLong() != (qulonglong)matched->entries[i].id)\n",
		"finding a sticker shows its pack's others; sticker_picker_view_test -- sec 1298",
	),
	(
		"picker-let-go-nothing",
		"gui/sticker_picker_view.cpp",
		"\tif (hex.size() != 64 || fzn_hex_decode(hex.constData(), root, sizeof root) != 0)\n",
		"\tif (hex.size() == 64 || fzn_hex_decode(hex.constData(), root, sizeof root) != 0)\n",
		"letting the pack on show go does nothing; sticker_picker_view_test -- sec 1298",
	),
	(
		"search-library-told-contacts",
		"node/catalog_search.c",
		"\tif (asker || q->within)\n\t\treturn 1;\n",
		"\tif (q->within)\n\t\treturn 1;\n",
		"a contact answered this user's library by a search; node_catalog_test -- sec 1299",
	),
	(
		"conversation-raster-played",
		"gui/conversation_view.cpp",
		"\tif (!item || !m_art->lottie.contains(key) || m_playing == item)\n",
		"\tif (!item || m_playing == item)\n",
		"a raster sticker chosen taken as one to play; conversation_view_test -- sec 1300",
	),
	(
		"sticker-sound-any",
		"gui/conversation_view.cpp",
		"\tconst bool has = sticker_box(sticker.left(144), id, box) && (box->flags & FZN_STICKER_FLAG_SOUND);\n",
		"\tconst bool has = sticker_box(sticker.left(144), id, box);\n",
		"a sticker with no sound asked for one and handed to the player; conversation_view_test -- sec 1301",
	),
	(
		"sticker-sound-written-again",
		"gui/conversation_view.cpp",
		"\tm_art->sound_at.insert(sticker, path);\n",
		"",
		"a sticker's sound written again each time it is chosen; conversation_view_test -- sec 1301",
	),
	(
		"prekey-open-unvalidated",
		"prekey/prekey.c",
		"\t    || fzn_prekey_record_fzn_prekey_record_validate(v) != SITU_OK)\n\t\treturn FZN_PREKEY_ERR_SHAPE;",
		")\n\t\treturn FZN_PREKEY_ERR_SHAPE;",
		"a prekey of another version or object opened: a signed object read as one it is not -- secs 45, 1340",
	),
	(
		"prekey-open-exact-length",
		"prekey/prekey.c",
		"\tif (len != FZN_PREKEY_LEN_TOTAL)\n",
		"\tif (len < FZN_PREKEY_LEN_TOTAL)\n",
		"a prekey with bytes after it opened: two encodings of one signed record -- sec 1340",
	),
	(
		"prekey-signs-what-situ-covers",
		"prekey/prekey.c",
		"out + at, n))",
		"out + at, n - 1u))",
		"a prekey signed over less than its body: the last byte of created_at is anybody's -- sec 1340",
	),
	(
		"opjournal-entry-unvalidated",
		"node/opjournal.c",
		"\t    || fzn_opjournal_row_fzn_opjournal_entry_validate(v) != SITU_OK)\n",
		"\t    )\n",
		"an entry read without the schema's checks: an unknown op or flag replayed -- secs 523, 1337",
	),
	(
		"location-fix-unvalidated",
		"location/location.c",
		" || fzn_fix_row_fzn_location_fix_validate(v) != SITU_OK)\n",
		")\n",
		"a fix read without the schema's checks: out of range, an undefined flag, an absent field not zero -- secs 676, 770, 1336",
	),
	(
		"location-fix-absent-altitude-written",
		"location/location.c",
		"fix->has_alt ? fix->alt_m : 0, fix->has_bearing",
		"fix->alt_m, fix->has_bearing",
		"an altitude written though none is flagged: a second encoding of one fix -- secs 770, 1336",
	),
	(
		"routing-any-length",
		"node/routing.c",
		"\t    || need != len)\n\t\treturn FZN_ROUTING_ERR_SHAPE;",
		"\t    )\n\t\treturn FZN_ROUTING_ERR_SHAPE;",
		"a routing manifest with bytes after it read: one document, two encodings -- secs 611, 1335",
	),
	(
		"card-any-length",
		"node/contact_card.c",
		"(bytes, (uint32_t)len, &need) != SITU_OK || need != len)\n\t\treturn FZN_CONTACT_CARD_ERR_SHAPE;",
		"(bytes, (uint32_t)len, &need) != SITU_OK)\n\t\treturn FZN_CONTACT_CARD_ERR_SHAPE;",
		"a card with bytes after it read: one card, two encodings -- secs 617, 1334",
	),
	(
		"memo-file-any-length",
		"node/verify_memo.c",
		"\t\t    || need != (uint32_t)len\n",
		"",
		"a memo file with bytes after its signature read; verify_memo_test -- secs 938, 1333",
	),
	(
		"note-hit-unlabelled",
		"node/notes.c",
		"\t\t\t\t(void)fzn_search_facet_add(&h, \"label\", (const char *)l, l_len);\n",
		"\t\t\t\t;\n",
		"a note's hit carries none of its labels, so no filter selects a note by one; notes_test -- sec 1332",
	),
	(
		"library-hit-untagged",
		"node/catalog_search.c",
		"\t\tfacets_of(c, e->entity, &dims, &excluded, &h);\n",
		"",
		"a library hit carries none of its claims, so no filter selects a file by them; node_catalog_test -- sec 1331",
	),
	(
		"search-short-store-whole",
		"search/search.c",
		"\t\t\telse if (r == 2)\n\t\t\t\t*partial = 1;\n",
		"",
		"a store that stopped short reported as a whole search; search_test -- sec 1328",
	),
	(
		"filter-not-taken-as-where",
		"search/filter.c",
		"\tt = negated ? &f->neg[f->n_neg++] : &f->pos[f->n_pos++];\n",
		"\tt = &f->pos[f->n_pos++];\n",
		"a `not` term read as one a hit must be at: the filter selects the opposite; messages_test -- secs 1319, 1324",
	),
	(
		"filter-line-any-word",
		"search/filter.c",
		"\t\tif (!((n == 5u && !memcmp(line + w, \"where\", 5u)) || (n == 3u && !memcmp(line + w, \"not\", 3u))))\n\t\t\treturn 0;\n",
		"",
		"a word that is no `where` or `not` read as one; remote_test -- sec 1324",
	),
	(
		"group-line-any-length",
		"node/group_line.c",
		"\t    || need != len)\n",
		"\t    )\n",
		"a group line read with bytes after it: one line, two encodings -- secs 628, 1326",
	),
	(
		"group-line-head-unbound",
		"node/group_line.c",
		"\tok = aead->seal(aead->ctx, key, out + FZN_GROUP_LINE_HEAD_LEN, out, FZN_GROUP_LINE_HEAD_LEN, text,\n",
		"\tok = aead->seal(aead->ctx, key, out + FZN_GROUP_LINE_HEAD_LEN, out, 0u, text,\n",
		"a group line sealed with its head outside the tag: a sender may be rewritten on the way -- secs 628, 1326",
	),
	(
		"group-act-any-length",
		"node/group_act.c",
		" || need != len)\n",
		")\n",
		"a group act read with bytes after it: one act, two encodings, two hashes -- secs 626, 1323",
	),
	(
		"group-act-signs-its-signature",
		"node/group_act.c",
		"\tif (!n || !sign->sign(sign->ctx, a->sig, bytes, n - FZN_SIG_LEN))\n",
		"\tif (!n || !sign->sign(sign->ctx, a->sig, bytes, n))\n",
		"a group act signed over the bytes of its own empty signature; no act verifies -- secs 626, 1323",
	),
	(
		"apng-first-frame-only",
		"gui/sticker_render.cpp",
		"\t\t\timg = apng_draw(*p, at);\n",
		"\t\t\timg = apng_draw(*p, 0);\n",
		"an APNG drawn at its first frame wherever asked: it never moves; sticker_picker_view_test -- sec 1322",
	),
	(
		"picker-still-plays",
		"gui/sticker_picker_view.cpp",
		"\tif (!item || item->data(ROLE_MOVING).toByteArray().isEmpty() || m_playing == item)\n",
		"\tif (!item || m_playing == item)\n",
		"a still sticker touched in the picker set playing; sticker_picker_view_test -- sec 1322",
	),
	(
		"log-raster-never-moves",
		"gui/conversation_view.cpp",
		"\t\t\tif (format == FZN_STICKER_LOTTIE || fzn_sticker_render_frames(bytes, len, format) > 1) {\n",
		"\t\t\tif (format == FZN_STICKER_LOTTIE) {\n",
		"an APNG sticker chosen in the log never plays; conversation_view_test -- sec 1322",
	),
	(
		"search-keep-ignored",
		"search/search.c",
		"\t    || (q->keep && !q->keep(q->keep_ctx, h)))\n",
		")\n",
		"a hit the query's filter refuses kept in a search here; search_test -- sec 1319",
	),
	(
		"search-merge-filters-again",
		"search/search.c",
		"\tunfiltered.keep = NULL;\n",
		"",
		"hits merged from other hosts, which carry no facets, filtered again and lost; search_test -- sec 1319",
	),
	(
		"search-within-read-from-the-ask",
		"search/remote.c",
		"\t\tout->query.within = out->within;\n",
		"",
		"a host asked within a group answers every conversation -- sec 1400",
	),
	(
		"search-filter-not-carried",
		"search/remote.c",
		"\t                              q->filter_len ? q->filter : NULL, (uint32_t)q->filter_len, q->within,\n",
		"\t                              NULL, 0u, q->within,\n",
		"an ask sent to another host without its filter, answered unfiltered; remote_test -- sec 1319",
	),
	(
		"facet-entity-answers-range",
		"facet/facet.c",
		"\t\t\treturn FZN_FACET_ERR_INCOMPLETE; /* no order to answer it by, F25 */\n",
		"\t\t\tcontinue;\n",
		"a RANGE answered for one entity with no order to answer it by; facet_test -- sec 1319",
	),
	(
		"facet-entity-ignores-n",
		"facet/facet.c",
		"\t\tholds = term_holds(&expr->neg[i], nodes, node_count);\n",
		"\t\tholds = 0;\n",
		"an entity at a term of N selected; facet_test -- sec 1319",
	),
	(
		"stickers-sent-twice",
		"node/messages.c",
		"\t\tif (s->out[i].id == ref.id && !memcmp(s->out[i].root, ref.root, sizeof(ref.root)))\n",
		"\t\tif (0)\n",
		"a sticker sent twice listed twice among those sent lately; messages_test -- sec 1317",
	),
	(
		"stickers-sent-received-too",
		"node/messages.c",
		"if (s->n == s->max || !line->outgoing || ",
		"if (s->n == s->max || ",
		"a sticker received listed among those this user sent; messages_test -- sec 1317",
	),
	(
		"sticker-effect-none",
		"gui/conversation_view.cpp",
		", effect = known && box->type == FZN_STICKER_EFFECT;",
		", effect = false;",
		"an effect sticker chosen plays nothing behind the lines; conversation_view_test -- sec 1315",
	),
	(
		"sticker-effect-unpainted",
		"gui/conversation_view.cpp",
		"\t\tp.drawPixmap(room.center().x() - at.width() / 2, room.center().y() - at.height() / 2, m_art->behind_frame);\n",
		"",
		"an effect sticker's frame never painted under the lines; conversation_view_test -- sec 1315",
	),
	(
		"picker-sound-any",
		"gui/sticker_picker_view.cpp",
		" || !(item->data(ROLE_FLAGS).toInt() & FZN_STICKER_FLAG_SOUND))\n",
		")\n",
		"a sticker with no sound fetched one when touched in the picker; sticker_picker_view_test -- sec 1314",
	),
	(
		"picker-sound-written-again",
		"gui/sticker_picker_view.cpp",
		"\tm_sounds->at.insert(key, path);\n",
		"",
		"a sticker's sound written again on each touch in the picker; sticker_picker_view_test -- sec 1314",
	),
	(
		"sticker-popup-any",
		"gui/conversation_view.cpp",
		"\tconst bool popup = known && box->type == FZN_STICKER_POPUP,",
		"\tconst bool popup = known,",
		"any sticker chosen popped up across the log; conversation_view_test -- sec 1302",
	),
	(
		"sticker-popup-asked-again",
		"gui/conversation_view.cpp",
		"\t\tm_art->popup_art.insert(sticker, QByteArray((const char *)bytes, (int)len));\n",
		"",
		"a pop-up's art asked of the node each time it is chosen; conversation_view_test -- sec 1302",
	),
	(
		"offer-padding-unchecked",
		"node/offer.c",
		"\t\tif (in[i])\n\t\t\treturn 0;\n",
		"",
		"a probe carrying something in its padding read as one; offer_test -- sec 1288",
	),
	(
		"offer-other-probe-answer",
		"node/offer.c",
		"\t    || in[1] != FZN_OFFER_VERSION || memcmp(in + 2, nonce, FZN_OFFER_NONCE_LEN) != 0)\n",
		"\t    || in[1] != FZN_OFFER_VERSION)\n",
		"an answer to another device's probe taken; offer_test -- sec 1288",
	),
	(
		"ports-span-too-wide",
		"net/ports.c",
		"\treturn (port >= FZN_PORTS_ROOT_FIRST && port < FZN_PORTS_ROOT_FIRST + FZN_PORTS_SPAN)\n",
		"\treturn (port >= FZN_PORTS_ROOT_FIRST && port <= FZN_PORTS_ROOT_FIRST + FZN_PORTS_SPAN)\n",
		"940, outside the root span, taken for one of its ports; ports_test -- sec 1289",
	),
	(
		"search-ask-half-cursor",
		"search/remote.c",
		"\t} else if (k || out->after.key_len) {\n\t\treturn 0;\n\t}\n",
		"\t}\n",
		"an ask with half a cursor read as one without; remote_test -- sec 1287",
	),
	(
		"search-merge-more-lost",
		"search/search.c",
		"\t*more = more_held || g.more || g.n > q->k;\n",
		"\t*more = g.more || g.n > q->k;\n",
		"a host's MORE lost in the merge; remote_test -- sec 1287",
	),
	(
		"search-stale-answer-taken",
		"node/search.c",
		"\tif (!held.live || generation != held.generation)\n",
		"\tif (!held.live)\n",
		"an answer to an earlier search taken into the next; messages_test -- sec 1287",
	),
	(
		"search-stranger-answered",
		"node/relay.c",
		"\treturn asker && (asker->member || asker->contact || asker->group_member)\n",
		"\treturn asker\n",
		"a host neither of the estate, a contact's nor a shared group's answered a search; relay_test -- secs 1287, 1406",
	),
	(
		"pack-old-opens",
		"sticker/pack.c",
		"\tif (v != FZN_STICKER_VERSION)\n\t\treturn 0;\n\t/* THE PACK'S OWN ID",
		"\tif (v != FZN_STICKER_VERSION && v != 4u)\n\t\treturn 0;\n\t/* THE PACK'S OWN ID",
		"a version 4 pack opens as a current one, two formats read where one is; sticker_test -- sec 1278",
	),
	(
		"pack-phrase-cap-narrow",
		"sticker/pack.c",
		"\t\t\tif (e->keyword_lens[r] > FZN_STICKER_KEYWORD_MAX)\n",
		"\t\t\tif (e->keyword_lens[r] > 64u)\n",
		"a phrase capped narrower than its length byte; sticker_test -- sec 1278",
	),
	(
		"pack-name-cut-mid-character",
		"node/stickers.c",
		"\tif (taken < pack_name_len) {\n",
		"\tif (0) {\n",
		"a pack's name kept cut inside a character where its cell is full; files_test -- sec 1278",
	),
	(
		"pack-key-random",
		"node/stickers.c",
		"\tok = fzn_node_files_put_keyed(st->files, scratch, key, ref) == FZN_NODE_FILES_OK;\n",
		"\tok = fzn_node_files_put(st->files, scratch, ref) == FZN_NODE_FILES_OK;\n",
		"a pack put under a fresh key, so the same pack is another blob on every put; files_test -- sec 1278",
	),
	(
		"convert-v2-no-pack-id",
		"tool/sticker_convert.c",
		"\tif (!m.id\n\t    && (!(scratch = malloc(largest))",
		"\tif (0\n\t    && (!(scratch = malloc(largest))",
		"a version 2 pack converted with no pack id of its own; sticker_convert_test -- sec 1278",
	),
	(
		"convert-old-caps-ignored",
		"tool/sticker_convert.c",
		"\tconst size_t phrases = v == 4u ? 128u : 32u, phrase = v == 4u ? 64u : 24u;\n",
		"\tconst size_t phrases = 255u, phrase = 255u;\n",
		"an old pack past its version's caps converted, a pack nobody wrote; sticker_convert_test -- sec 1278",
	),
	(
		"keyed-put-ignores-key",
		"node/files.c",
		"\tif (given)\n\t\tmemcpy(key, given, sizeof(key));\n\telse if",
		"\tif",
		"a keyed put seals under a fresh key; files_test -- sec 1278",
	),
	(
		"match-half-typed-unseen",
		"sticker/pack.c",
		"\t\t    && (tl >= 2u || k >= 2u) && (t->open_end || tl == p->len[k - 1u]))\n",
		"\t\t    && 0)\n",
		"a phrase being typed is not offered until it is whole; sticker_test, live_pairing h0 -- sec 1272",
	),
	(
		"match-apostrophe-kept",
		"search/words.c",
		"\t\tif (c == '\\'') {\n\t\t\tcontinue;\n\t\t}\n",
		"",
		"\"you're\" is two words, so a phrase typed with one does not fit; sticker_test -- sec 1272",
	),
	(
		"phone-width-400",
		"gui/phone_layout.h",
		"#define FZN_PHONE_LAYOUT_WIDTH_PX 600\n",
		"#define FZN_PHONE_LAYOUT_WIDTH_PX 400\n",
		"a Pixel's 411 dp is laid out as a desktop's five columns; location_view_test -- sec 1271",
	),
	(
		"phone-pin-ignored",
		"gui/phone_layout.h",
		"\treturn pinned >= 0 ? pinned == 1 : width < FZN_PHONE_LAYOUT_WIDTH_PX;\n",
		"\treturn width < FZN_PHONE_LAYOUT_WIDTH_PX;\n",
		"a host's pinned phone layout is ignored for the width; location_view_test -- sec 1271",
	),
	(
		"own-coordinates-said",
		"gui/location_view.cpp",
		"\tm_own->setToolTip(at);\n",
		"\tm_own->setText(own + at);\n",
		"the own line says coordinates rather than a person's words; location_view_test -- sec 1271",
	),
	(
		"newest-call-ignored",
		"node/messages.c",
		"\t\t    && call.started && call.started * 1000u > newest_rows[b].stime) {\n",
		"\t\t    && 0) {\n",
		"a call newer than any line neither lists nor orders its conversation; messages_test -- sec 1270",
	),
	(
		"newest-call-word-dropped",
		"local/rpc.c",
		"\t\t\t         : f_len == 4 && !memcmp(f, \"call\", 4)    ? FZN_RPC_NEWEST_CALL\n",
		"",
		"the client reads a call as nothing said yet; rpc_test -- sec 1270",
	),
	(
		"newest-call-missed-unsaid",
		"gui/conversations_view.cpp",
		"\t\t\treturn video ? QObject::tr(\"Missed video call\") : QObject::tr(\"Missed call\");\n",
		"\t\t\treturn QString();\n",
		"a missed call says nothing in the conversation list; conversations_view_test -- sec 1270",
	),
	(
		"store-dir-not-made",
		"node/daemon.c",
		"\t\t\tif (errno != ENOENT || mkdir(store_dir, 0700) != 0) {\n",
		"\t\t\tif (errno != ENOENT) {\n",
		"a missing --fuzznet-dir is not made: --prekey keeps its key in memory only and --accept makes a second; live_device -- beerssh 2026-11-18",
	),
	(
		"read-word-unread",
		"local/rpc.c",
		"\t             : f_len == 4 && !memcmp(f, \"read\", 4)             ? FZN_RPC_LINE_READ\n",
		"",
		"a line the contact read is listed as sending -- sec 1269",
	),
	(
		"read-told-by-default",
		"node/daemon.c",
		"\treturn choice_of(\"message/read-marks\") == 1;\n",
		"\treturn choice_of(\"message/read-marks\") != 0;\n",
		"read marks go to every contact unless turned off, against the holder's off by default; live_pairing phase b2 -- sec 1269",
	),
	(
		"read-own-choice-ignored",
		"node/daemon.c",
		"\tif ((v = choice_of(key)) >= 0)\n\t\treturn v;\n",
		"",
		"one conversation's own choice is ignored for the user-wide one; live_pairing phase b2 -- sec 1269",
	),
	(
		"read-seen-never-listed",
		"node/messages.c",
		"\tif (p->direction == FZN_MESSAGE_OUT && fzn_messages_seen_at(&nm->m, p->contact, &seen) && p->stime <= seen)\n",
		"\tif (0)\n",
		"a line the contact read is never listed read; live_pairing phase b2 -- sec 1269",
	),
	(
		"self-held-without-delivered",
		"local/rpc.c",
		"\tout->outbox_held = fzn_members_local_self_row_held_get(b) + fzn_members_local_self_row_delivered_get(b);\n",
		"\tout->outbox_held = fzn_members_local_self_row_held_get(b);\n",
		"the lines owed are counted without those delivered and unsettled -- sec 1266",
	),
	(
		"self-node-name-escaped",
		"node/daemon.c",
		"\t\t\tif (*p == '%' && hexval((uint8_t)p[1]) >= 0 && hexval((uint8_t)p[2]) >= 0) {\n\t\t\t\tname[name_len++] = (uint8_t)(hexval((uint8_t)p[1]) * 16 + hexval((uint8_t)p[2]));\n",
		"\t\t\tif (0) {\n\t\t\t\tname[name_len++] = (uint8_t)(hexval((uint8_t)p[1]) * 16 + hexval((uint8_t)p[2]));\n",
		"this host's name comes in binary still escaped, %20 for its spaces; live_location phase u -- sec 1266",
	),
	(
		"gov-binary-k-unread",
		"local/rpc.c",
		"\t\tif (a->roots) a->roots->k = fzn_members_local_quorum_row_k_get(b);\n",
		"\t\tif (a->roots) a->roots->k = 0;\n",
		"k is read as 0 from the roots in binary -- sec 1265",
	),
	(
		"gov-binary-in-force-unsaid",
		"local/rpc.c",
		"\t\tif (fzn_members_local_preset_row_in_force_get(b)) snprintf(a->presets->current, sizeof a->presets->current, \"%s\", name);\n",
		"",
		"the profile in force is not said when the profiles come in binary -- sec 1265",
	),
	(
		"gov-node-acting-dropped",
		"node/daemon.c",
		"\t\t\t\t    || fzn_members_local_root_row_build(row, sizeof(row), a, (uint8_t)(c1 && !memcmp(c1 + 1, \"acting\", 6)), &row_len)\n",
		"\t\t\t\t    || fzn_members_local_root_row_build(row, sizeof(row), a, 0u, &row_len)\n",
		"the node never says in binary which root this host acts as; live_location phase t -- sec 1265",
	),
	(
		"initial-undarkened",
		"gui/conversations_view.cpp",
		"\twhile (1.05 / (luminance(c) + 0.05) < 4.5 && c.lightness() > 20)\n",
		"\twhile (0)\n",
		"a name's initial is white on a colour too light to read it on -- sec 1264",
	),
	(
		"initial-unshown",
		"gui/conversations_view.cpp",
		"\t\t\titem->setIcon(0, initial_icon(r.name, r.key));\n",
		"\t\t\t(void)r;\n",
		"a contact on a phone's list has no picture -- sec 1264",
	),
	(
		"conversation-empty-unsaid",
		"gui/conversation_view.cpp",
		"\trefresh_quiet(m_notice, count ? QString() : tr(\"No messages with %1 yet. Say hello!\").arg(m_contact));\n",
		"\trefresh_quiet(m_notice, QString());\n",
		"an empty conversation shows a blank page, read as one still loading -- sec 1263",
	),
	(
		"bar-missed-untold",
		"gui/call_bar.cpp",
		"\t\t\tif (m_missed_told)\n\t\t\t\tm_missed_told(it->who, (it->kinds & 2) != 0);\n",
		"",
		"a call missed here is never told the host, and the phone says nothing of it -- sec 1262",
	),
	(
		"bar-tick-silent",
		"gui/call_bar.cpp",
		"\tif (m_state == FZN_RPC_UP && !m_id.isEmpty()) {\n\t\tsay_shown();\n",
		"\tif (0) {\n\t\tsay_shown();\n",
		"a call's time moves only when the host refreshes, every two seconds -- sec 1262",
	),
	(
		"bar-picture-unshown",
		"gui/call_bar.cpp",
		"\tm_picture->setPixmap(QPixmap::fromImage(canvas));\n\tm_picture->show();\n",
		"\tm_picture->setPixmap(QPixmap::fromImage(canvas));\n\tm_picture->hide();\n",
		"the other end's picture never shows in the bar -- sec 1262",
	),
	(
		"gov-roots-acting-unread",
		"local/rpc.c",
		"\t\tout->root[out->count++].acting = w_len > 64 && gov_field(w, w_len, 1, 0, &f, &f_len) && f_len == 6\n",
		"\t\tout->root[out->count++].acting = 0 && gov_field(w, w_len, 1, 0, &f, &f_len) && f_len == 6\n",
		"the root this host acts as is never said -- sec 1261",
	),
	(
		"gov-votes-withdrawn-unread",
		"local/rpc.c",
		"\t\tout->vote[out->count++].withdrawn = f_len == 9 && memcmp(f, \"withdrawn\", 9) == 0;\n",
		"\t\tout->vote[out->count++].withdrawn = 0;\n",
		"a withdrawn vote is counted as standing, nearer k than it is -- sec 1261",
	),
	(
		"gov-staged-key-cut",
		"local/rpc.c",
		"\t\t    || !gov_field(w, w_len, 2, 1, &f, &f_len)\n\t\t    || !gov_copy(out->change[out->count].key, sizeof out->change[0].key, f, f_len))\n",
		"\t\t    || !gov_field(w, w_len, 2, 0, &f, &f_len)\n\t\t    || !gov_copy(out->change[out->count].key, sizeof out->change[0].key, f, f_len))\n",
		"a staged change's key is cut at its first comma -- sec 1261",
	),
	(
		"restart-term-not-kept",
		"node/daemon.c",
		"\t(void)sigprocmask(SIG_BLOCK, &term, &was);\n\tif (stop_due) {\n",
		"\tif (0) {\n",
		"a TERM sent as the node starts again in place is lost with the image, and it serves on; live_location phase s -- sec 1259",
	),
	(
		"restart-term-left-blocked",
		"node/daemon.c",
		"\tstop_on_terminate();\n\tterm_unblock();\n",
		"\tstop_on_terminate();\n",
		"a TERM kept pending across a start in place is never taken by the new image; live_location phase s -- sec 1259",
	),
	(
		"restart-listener-not-kept",
		"node/daemon.c",
		"\tkeep = lfd >= 0 && fcntl(lfd, F_SETFD, 0) == 0 && snprintf(word, sizeof(word), \"%d\", lfd) > 0\n",
		"\tkeep = 0 && fcntl(lfd, F_SETFD, 0) == 0 && snprintf(word, sizeof(word), \"%d\", lfd) > 0\n",
		"the socket's path is gone while the node starts again in place, and a request then finds none; live_location phase s -- sec 1259",
	),
	(
		"rules-client-scope-dropped",
		"local/rpc.c",
		"\t\treq[2] = (uint8_t)(estate ? 1 : 0);\n\t\treq[3] = (uint8_t)(rule_len >> 8);\n",
		"\t\treq[2] = 0;\n\t\treq[3] = (uint8_t)(rule_len >> 8);\n",
		"an estate rule is added as this host's alone -- sec 1258",
	),
	(
		"rules-node-estate-ignored",
		"node/daemon.c",
		"\t\testate = fzn_settings_local_rule_change_estate_get(b);\n",
		"\t\testate = 0;\n",
		"the node adds an estate rule as its own alone, in binary; live_location phase r only -- sec 1258",
	),
	(
		"rules-node-unescaped",
		"node/daemon.c",
		"\t\t\t\tif (*w == '%' && w + 2 < end + 0 && hexval((uint8_t)w[1]) >= 0 && hexval((uint8_t)w[2]) >= 0) {\n",
		"\t\t\t\tif (0) {\n",
		"the node lists a rule in binary still escaped, %20 where its words have spaces; live_location phase r only -- sec 1258",
	),
	(
		"rules-view-estate-is-node",
		"gui/retention_view.cpp",
		"\tif (fzn_rpc_rules(&m_rpc->c, estate ? 1 : 0, rules) != FZN_RPC_OK) {\n",
		"\tif (fzn_rpc_rules(&m_rpc->c, 0, rules) != FZN_RPC_OK) {\n",
		"the view lists this node's rules where the estate's belong -- sec 1258",
	),
	(
		"share-groups-unlisted",
		"gui/share_view.cpp",
		"\t\t\tm_all << QLatin1Char('@') + QString::fromUtf8(groups->entries[i].name, (int)groups->entries[i].name_len);\n",
		"\t\t\t(void)groups;\n",
		"a share cannot go to a group, none being listed -- sec 1257",
	),
	(
		"share-file-sent-as-words",
		"gui/share_view.cpp",
		"\tfor (const QString &file : m_files) {\n\t\tQTemporaryFile staged(fzn_staged_template(\"share\"));\n",
		"\tfor (const QString &file : QStringList()) {\n\t\tQTemporaryFile staged(fzn_staged_template(\"share\"));\n",
		"a file shared is sent as empty words, never the file -- sec 1257",
	),
	(
		"share-host-told-on-refusal",
		"gui/share_view.cpp",
		"\t\treturn false;\n\t}\n\tlet_go();\n",
		"\t\tif (m_sent)\n\t\t\tm_sent(to);\n\t\treturn false;\n\t}\n\tlet_go();\n",
		"the host is told a refused share went, and opens a conversation it never reached -- sec 1257",
	),
	(
		"share-filter-ignored",
		"gui/share_view.cpp",
		"\t\tif (words.isEmpty() || name.contains(words, Qt::CaseInsensitive))\n",
		"\t\tif (1)\n",
		"the filter narrows nothing, and a long contact list is searched by eye -- sec 1257",
	),
	(
		"history-client-direction-flipped",
		"local/rpc.c",
		"\t\tp.out = fzn_call_past_row_direction_get(b) == 1;\n",
		"\t\tp.out = fzn_call_past_row_direction_get(b) == 2;\n",
		"a call this user rang is read in binary as rung to them -- sec 1255",
	),
	(
		"history-view-calls-at-end",
		"gui/conversation_view.cpp",
		"\t\twhile (at > 0 && m_lines->item(at - 1)->data(ROLE_AT).toULongLong() > past[i].started)\n\t\t\tat--;\n",
		"",
		"every call is shown after the newest line, not where it happened among them -- sec 1255",
	),
	(
		"history-view-missed-unsaid",
		"local/rpc.c",
		"\t\treturn snprintf(out, cap, \"Missed call from %s%s\", who, video);\n",
		"\t\treturn snprintf(out, cap, \"You called %s, no answer%s\", who, video);\n",
		"a call missed here is said as one the other end did not answer; the wording the library's since sec 1575 -- sec 1255",
	),
	(
		"history-node-binary-rows-unwritten",
		"node/daemon.c",
		"\t\tfor (i = 0; i < count; i++)\n\t\t\tif (fzn_call_past_row_build(row, sizeof(row), got[i].direction, got[i].kinds, got[i].outcome,\n",
		"\t\tfor (i = 0; i < 0u; i++)\n\t\t\tif (fzn_call_past_row_build(row, sizeof(row), got[i].direction, got[i].kinds, got[i].outcome,\n",
		"the node answers a contact's history in binary with no rows; live_call phase k2 only -- sec 1255",
	),
	(
		"history-not-carried",
		"messages/messages.c",
		"\t} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_CALL_KIND) {\n",
		"\t} else if (0) {\n",
		"a call kept on one device never reaches the user's other -- sec 1255",
	),
	(
		"history-answered-loses",
		"messages/messages.c",
		"\t\t\tif (c->outcome != FZN_MESSAGE_CALL_ANSWERED || held[i].outcome == FZN_MESSAGE_CALL_ANSWERED)\n\t\t\t\treturn 1;\n",
		"\t\t\treturn 1;\n",
		"a call answered on one device stays missed in the history kept on the other -- sec 1255",
	),
	(
		"history-equal-second-behind",
		"messages/messages.c",
		"\tfor (at = 0; at < n && held[at].started > c->started; at++)\n",
		"\tfor (at = 0; at < n && held[at].started >= c->started; at++)\n",
		"a call rung the same second as another is kept behind it, not as the newer; live_call phase k2 only -- sec 1255",
	),
	(
		"history-direction-swapped",
		"node/daemon.c",
		"\th.direction = c->rang_out ? FZN_MESSAGE_OUT : FZN_MESSAGE_IN;\n",
		"\th.direction = c->rang_out ? FZN_MESSAGE_IN : FZN_MESSAGE_OUT;\n",
		"a call this user rang is kept as rung to them; live_call phase k2 only -- sec 1255",
	),
	(
		"history-missed-as-no-answer",
		"node/daemon.c",
		"\t\th.outcome = FZN_MESSAGE_CALL_MISSED;\n",
		"\t\th.outcome = FZN_MESSAGE_CALL_NO_ANSWER;\n",
		"a call that rang here unanswered is kept as one the other end did not answer; live_call phase k2 only -- sec 1255",
	),
	(
		"sound-coded-stream-unread",
		"local/call_sound.c",
		"\t\t\t        || (got[i].stream == FZN_CALL_SOUND_CODED_STREAM && s->codec\n",
		"\t\t\t        || (got[i].stream == 99u && s->codec\n",
		"Opus arriving on stream 1 is passed over, and a call with a codec hears nothing -- sec 1254",
	),
	(
		"sound-coded-sent-on-ulaw",
		"local/call_sound.c",
		"\t\trc = fzn_rpc_frame_add(c, s->id, s->codec ? FZN_CALL_SOUND_CODED_STREAM : FZN_CALL_SOUND_ULAW_STREAM,\n",
		"\t\trc = fzn_rpc_frame_add(c, s->id, FZN_CALL_SOUND_ULAW_STREAM,\n",
		"Opus goes out on mu-law's stream, and the other end plays it as mu-law -- sec 1254",
	),
	(
		"sound-ulaw-not-at-codec-rate",
		"local/call_sound.c",
		"\ttimes = fzn_call_sound_rate(s) / 8000u;\n",
		"\ttimes = 1u;\n",
		"mu-law at an end with a codec plays a sixth of each frame, at six times its pitch -- sec 1254",
	),
	(
		"sound-quality-of-ulaw",
		"local/call_sound.c",
		"\trc = fzn_rpc_quality(c, s->id, s->codec ? FZN_CALL_SOUND_CODED_STREAM : FZN_CALL_SOUND_ULAW_STREAM, &q);\n",
		"\trc = fzn_rpc_quality(c, s->id, FZN_CALL_SOUND_ULAW_STREAM, &q);\n",
		"an end sending Opus reads the report of a stream it does not send -- sec 1254",
	),
	(
		"opus-decode-unscaled",
		"gui/call_opus.cpp",
		"\t\t\t\tconst float v = reinterpret_cast<const float *>(o->out->data[0])[i] * 32768.0f;\n",
		"\t\t\t\tconst float v = reinterpret_cast<const float *>(o->out->data[0])[i];\n",
		"Opus decoded as float is played unscaled, as silence; call_audio_test where FFmpeg decodes to float -- sec 1254",
	),
	(
		"audio-opus-at-any-rate",
		"gui/call_audio.cpp",
		"\tif (m_opus && (!test || m_test_rate == (int)FZN_CALL_OPUS_RATE))\n",
		"\tif (m_opus)\n",
		"Opus is given to devices running at 8 kHz -- sec 1254",
	),
	(
		"notice-refresh-wipes-answer",
		"gui/conversation_view.cpp",
		"\tif (notice->text().isEmpty() || notice->from_refresh())\n\t\tnotice->say(text, true);\n",
		"\tnotice->say(text, true);\n",
		"every refresh wipes the answer to the person's last act, and the offer of the line chosen -- sec 1253",
	),
	(
		"notice-chosen-line-dropped",
		"gui/conversation_view.cpp",
		"\tif (at >= 0) {\n\t\tm_lines->setCurrentRow(at);\n",
		"\tif (0) {\n",
		"a refresh drops the line chosen, and its offer with it -- sec 1253",
	),
	(
		"notice-file-always-got",
		"gui/conversation_view.cpp",
		"\t\tif (fzn_rpc_blob_status(&m_rpc->c, (const uint8_t *)ref.constData(), &st) == FZN_RPC_OK && st.known\n\t\t    && st.complete)\n",
		"\t\tif (0)\n",
		"a file here whole offers to be got again, never saved -- sec 1253",
	),
	(
		"notice-offer-stands-after-act",
		"gui/notice_line.h",
		"\t\tm_act = nullptr;\n\t\tm_refresh = from_refresh;\n",
		"\t\tm_refresh = from_refresh;\n",
		"an offer's action stands once something is said, and pressing it does the act again -- sec 1253",
	),
	(
		"notice-no-touch",
		"gui/conversation_view.cpp",
		"\t\tw->setMinimumHeight(m_bubbles->narrow ? FZN_NOTICE_LINE_TOUCH_PX : 0);\n",
		"\t\tw->setMinimumHeight(0);\n",
		"on a phone the buttons are smaller than a finger -- sec 1253",
	),
	(
		"show-client-every-host",
		"local/rpc.c",
		"\tfor (size_t h = 0; h < a->n_hosts && !wanted; h++) wanted = memcmp(host, a->hosts[h], 16) == 0;\n",
		"\twanted = 1;\n",
		"this host's fixes read in binary take another host's in, and a sibling's position is said as this one's -- sec 1252",
	),
	(
		"calls-client-state-swapped",
		"local/rpc.c",
		"\t\te.state = state == 1 ? FZN_RPC_RINGING_IN : state == 2 ? FZN_RPC_RINGING_OUT : FZN_RPC_UP;\n",
		"\t\te.state = state == 2 ? FZN_RPC_RINGING_IN : state == 1 ? FZN_RPC_RINGING_OUT : FZN_RPC_UP;\n",
		"a call ringing here is read in binary as ringing out, and offers no Answer -- sec 1251",
	),
	(
		"calls-client-respond-word",
		"local/rpc.c",
		"\t\treq[10] = strcmp(what, \"answer\") == 0 ? 2 : strcmp(what, \"decline\") == 0 ? 3 : 4;\n",
		"\t\treq[10] = strcmp(what, \"answer\") == 0 ? 2 : 4;\n",
		"declining a call in binary hangs it up instead -- sec 1251",
	),
	(
		"calls-node-state-swapped",
		"node/daemon.c",
		"\t\t\t                            c->state == FZN_LIVE_RINGING_IN ? 1u : c->state == FZN_LIVE_UP ? 3u : 2u,\n",
		"\t\t\t                            c->state == FZN_LIVE_RINGING_IN ? 2u : c->state == FZN_LIVE_UP ? 3u : 1u,\n",
		"the node says a call ringing here is ringing out, in binary; live_call phase a2 only -- sec 1251",
	),
	(
		"calls-node-ended-unsaid",
		"node/daemon.c",
		"\tif (kind == FZN_CALL_KIND_ENDED && r > 9u && memcmp(reply, \"ok ended \", 9u) == 0) {\n",
		"\tif (0) {\n",
		"the node never says why a call ended, in binary; live_call phase f only -- sec 1251",
	),
	(
		"invites-client-overruns-room",
		"local/rpc.c",
		"\t\tif (*a->count < a->keys_cap) memcpy(a->keys[(*a->count)++], fzn_members_local_waiting_row_key_ptr(b), 32);\n",
		"\t\tif (*a->count < a->keys_cap + 1) (*a->count)++;\n",
		"the devices waiting are counted past the room given, their keys unread -- sec 1250",
	),
	(
		"invites-client-always-let-in",
		"local/rpc.c",
		"\t\treq[34] = let_in ? 1 : 0;\n",
		"\t\treq[34] = 1;\n",
		"turning a device away in binary lets it in -- sec 1250",
	),
	(
		"invites-node-answer-ignores-word",
		"node/daemon.c",
		"\t\treq.parsed = fzn_members_local_answer_ask_let_in_get(b) ? FZN_VERB_GRANT : FZN_VERB_REMOVE;\n",
		"\t\treq.parsed = FZN_VERB_REMOVE;\n",
		"the node turns away a device its user let in, in binary; live_invite phase h only -- sec 1250",
	),
	(
		"invites-node-waiting-unlisted",
		"node/daemon.c",
		"\t\tconst char *p = strchr(reply + 3, ' ');\n",
		"\t\tconst char *p = NULL;\n",
		"the node lists no device waiting, in binary; live_invite phase h only -- sec 1250",
	),
	(
		"location-status-client-connecting-unsaid",
		"local/rpc.c",
		"\tif (on && link == 2) out->stopped_reason = FZN_RPC_LOCATION_STOPPED_UNREACHABLE;\n",
		"",
		"gpsd still connecting is read in binary as no reason to have stopped -- sec 1249",
	),
	(
		"location-status-node-source-off",
		"node/daemon.c",
		"\tln->link = !ln->on || !location_aimed ? 0 : 1 + (int)fzn_gpsd_link(&location_gpsd);\n",
		"\tln->link = 0;\n",
		"the gpsd link is said off whatever it is, in text and binary alike; live_location only -- sec 1249",
	),
	(
		"location-status-binary-gpsd-unnamed",
		"node/daemon.c",
		"\t\t\tif ((sp = strrchr(gpsd, ' ')) != NULL)\n\t\t\t\t*sp = ':';\n",
		"\t\t\tgpsd[0] = '\\0';\n",
		"the binary status names no gpsd while aimed at one; live_location only -- sec 1249",
	),
	(
		"stickers-client-turn-dropped",
		"local/rpc.c",
		"\te->text_turn = fzn_stickers_local_item_row_text_turn_get(b);\n",
		"\te->text_turn = 0;\n",
		"a sticker's box is read unturned from its binary row -- sec 1248",
	),
	(
		"stickers-client-kept-for-whom",
		"local/rpc.c",
		"\t\t\t\tif (host_only) *host_only = !a.estate;\n",
		"\t\t\t\tif (host_only) *host_only = a.estate;\n",
		"a pack kept for this host alone is read as kept for the estate -- sec 1248",
	),
	(
		"stickers-node-refusal-malformed",
		"node/stickers_binary.c",
		"\t\t              r > 7u && memcmp(reply, \"denied \", 7u) == 0 ? FZN_STATUS_DENIED : FZN_STATUS_ERROR,\n\t\t              memchr(reply, ' ', r) ? (const char *)memchr(reply, ' ', r) + 1 : \"the pack would not change\");\n",
		"\t\t              FZN_STATUS_MALFORMED,\n\t\t              memchr(reply, ' ', r) ? (const char *)memchr(reply, ' ', r) + 1 : \"the pack would not change\");\n",
		"a pack the verb refuses is answered malformed, and a client takes the node for one reading no binary; live_pairing phase hb only -- sec 1248",
	),
	(
		"call-bar-never-a-screen",
		"gui/call_bar.cpp",
		"\tas_screen(ringing && m_screen_allowed);\n",
		"\tas_screen(false);\n",
		"a call ringing here stays a thin bar where a screen was allowed -- sec 1247",
	),
	(
		"call-bar-ringing-told-always",
		"gui/call_bar.cpp",
		"\tif (ringing != m_ringing) {\n",
		"\tif (1) {\n",
		"the host is told a call rings at every refresh, not as it starts -- sec 1247",
	),
	(
		"call-bar-prefers-up",
		"gui/call_bar.cpp",
		"\t\t\treturn state == FZN_RPC_RINGING_IN ? 3 : state == FZN_RPC_UP ? 2 : 1;\n",
		"\t\t\treturn state == FZN_RPC_UP ? 3 : state == FZN_RPC_RINGING_IN ? 2 : 1;\n",
		"a call ringing here is hidden behind one already up -- sec 1238",
	),
	(
		"call-bar-carries-nothing",
		"gui/call_bar.cpp",
		"\tcarry(m_id, m_state == FZN_RPC_UP);\n",
		"\tcarry(m_id, false);\n",
		"a call answered carries no sound -- sec 1238",
	),
	(
		"call-bar-time-restarts",
		"gui/call_bar.cpp",
		"(before != was.constEnd() && before->state == FZN_RPC_UP ? before->up_at : t)",
		"t",
		"how long a call has run starts again at every refresh -- sec 1238",
	),
	(
		"call-bar-missed-unsaid",
		"gui/call_bar.cpp",
		"\t\telse if (it->state == FZN_RPC_RINGING_IN && fzn_rpc_missed(reason)) {\n",
		"\t\telse if (0) {\n",
		"a call missed is not said as missed -- secs 1238, 1262",
	),
	(
		"call-bar-always-shown",
		"gui/call_bar.cpp",
		"\tsetVisible(!m_said->text().isEmpty());\n",
		"\tsetVisible(true);\n",
		"an empty bar takes a line over every page with no call -- sec 1238",
	),
	(
		"call-video-any-stream",
		"gui/call_video.cpp",
		"\t\tif (f.stream != 2u)\n\t\t\tcontinue;\n",
		"",
		"a frame on the sound's stream is shown as a picture -- sec 1237",
	),
	(
		"call-video-oversize",
		"gui/call_video.cpp",
		"\t\tif (small.save(&buf, \"JPG\", quality) && (size_t)out.size() <= max)\n",
		"\t\tif (small.save(&buf, \"JPG\", quality))\n",
		"a picture too large for one frame is made one anyway -- sec 1237",
	),
	(
		"call-video-wrong-stream",
		"gui/call_video.cpp",
		"\tif (fzn_rpc_media_send(m_media, 2, m_sent, at,",
		"\tif (fzn_rpc_media_send(m_media, 1, m_sent, at,",
		"a picture goes on the sound's stream, and the other end never shows it -- sec 1237",
	),
	(
		"call-audio-mute-dropped",
		"gui/call_audio.cpp",
		"void fzn_call_audio::set_muted(bool muted) { m_sound->muted = muted ? 1 : 0; }",
		"void fzn_call_audio::set_muted(bool muted) { (void)muted; }",
		"the mute button does nothing to what is sent -- sec 1236",
	),
	(
		"call-audio-plays-nothing",
		"gui/call_audio.cpp",
		"\t\tm_test_sink(played, frame);\n",
		"\t\t(void)played;\n",
		"what arrived is never played -- sec 1236",
	),
	(
		"call-audio-quality-unsaid",
		"gui/call_audio.cpp",
		"\tif (++m_ticks % 50u == 0u && fzn_call_sound_quality(",
		"\tif (0 && ++m_ticks % 50u == 0u && fzn_call_sound_quality(",
		"how this end is heard is never said -- sec 1236",
	),
	(
		"call-sound-mute-ignored",
		"local/call_sound.c",
		"\t\ts->pending[s->pending_n++] = s->muted ? 0 : pcm[i];\n",
		"\t\ts->pending[s->pending_n++] = pcm[i];\n",
		"a muted end sends what its microphone hears -- sec 1235",
	),
	(
		"call-sound-renumbers-lost",
		"local/call_sound.c",
		"\t\ts->seq++;\n\t\tsent++;\n",
		"\t\ts->seq += taken ? 1u : 0u;\n\t\tsent++;\n",
		"a frame the node said lost is numbered over, and the other end counts no gap -- sec 1235",
	),
	(
		"call-sound-reads-once",
		"local/call_sound.c",
		"\t\ts->from = next;\n",
		"\t\t(void)next;\n\t\tbreak;\n",
		"only the first reply's frames are read a tick, and the rest wait or go -- sec 1235",
	),
	(
		"call-sound-trip-counts-held",
		"local/call_sound.c",
		"(long)(since - q.last_at - q.held_ms)",
		"(long)(since - q.last_at)",
		"the round trip includes the time the other end held the frame -- sec 1235",
	),
	(
		"jitter-late-taken",
		"media/jitter.c",
		"\tif (j->playing && before(seq, j->next))\n\t\treturn 0;\n",
		"",
		"a frame already played past is taken, and plays out of turn -- sec 1234",
	),
	(
		"jitter-never-catches-up",
		"media/jitter.c",
		"\tif (fzn_jitter_held(j) <= FZN_JITTER_CATCH_UP)\n\t\treturn;\n",
		"\tif (1)\n\t\treturn;\n",
		"a stall becomes a lasting delay: held frames are never caught up -- sec 1234",
	),
	(
		"jitter-plays-too-soon",
		"media/jitter.c",
		"\t\tif (fzn_jitter_held(j) < FZN_JITTER_START || !oldest(j, &j->next))\n",
		"\t\tif (fzn_jitter_held(j) < 1u || !oldest(j, &j->next))\n",
		"playing starts on the first frame, with nothing to absorb jitter -- sec 1234",
	),
	(
		"jitter-order-not-serial",
		"media/jitter.c",
		"\treturn (int32_t)(a - b) < 0;\n",
		"\treturn a < b;\n",
		"a call past 2^32 frames plays frame 0 before 2^32 - 1 -- sec 1234",
	),
	(
		"media-analysis-any-fold-clear",
		"media/analysis.c",
		"#define CLEAR 6.0\n",
		"#define CLEAR 1.0\n",
		"noise, a tone and random hits are given a beat: chance alone folds above 1 -- sec 1457",
	),
	(
		"media-analysis-dotted-pulse-taken",
		"media/analysis.c",
		"\t    && per_cycle(o, 2.0 * period / 3.0) > per_cycle(o, period)) {\n",
		"\t    && 0) {\n",
		"a pulse every beat and a half is taken for the beat, 88 for 132 -- sec 1457",
	),
	(
		"media-analysis-key-not-rotated",
		"media/analysis.c",
		"h = notes[(i + key % 12) % 12] - heard_mean;",
		"h = notes[i] - heard_mean;",
		"every key is compared at C's rotation, and only C and A minor can be found -- sec 1457",
	),
	(
		"media-analysis-loudness-offset",
		"media/analysis.c",
		"\t*out = -0.691 + 10.0 * log10(total / (double)count);\n",
		"\t*out = 10.0 * log10(total / (double)count);\n",
		"loudness without BS.1770's -0.691, 0.7 LU off every reading -- sec 1457",
	),
	(
		"media-decode-native-rate",
		"media/decode.c",
		"AV_SAMPLE_FMT_FLT, (int)FZN_MEDIA_ANALYSIS_RATE, &codec->ch_layout,",
		"AV_SAMPLE_FMT_FLT, codec->sample_rate, &codec->ch_layout,",
		"the sound handed on at the file's rate, not the 48 kHz the thresholds were measured at -- sec 1457",
	),
	(
		"media-decode-bound-ignored",
		"media/decode.c",
		"\t\tif ((uint64_t)n > *left)\n\t\t\tn = (int)*left;\n",
		"",
		"a decode asked for half a second hands on whole frames past it -- sec 1457",
	),
	(
		"catalog-search-key-no-word",
		"node/catalog_search.c",
		"\"camera\", \"key\" };",
		"\"camera\" };",
		"the key a host heard is no word, and \"8A\" finds nothing -- sec 1458",
	),
	(
		"search-listing-runs-every-store",
		"search/search.c",
		"asked(q, stores[i].name) && (q->words.n || stores[i].lists)) {",
		"asked(q, stores[i].name)) {",
		"a listing runs the stores found by words alone, each walking all it holds -- sec 1582",
	),
	(
		"catalog-search-lists-nothing",
		"node/catalog_search.c",
		": (unsigned)first_shown(c, i);",
		": 0u;",
		"the library answers a listing with nothing, a kind never listed alone -- sec 1582",
	),
	(
		"node-cli-socket-variable-unread",
		"cli/node_cli.c",
		"*env = g_face->socket_env ? getenv(g_face->socket_env) : NULL;",
		"*env = NULL;",
		"the face's socket variable is never read, so `fzp status` asks the default node -- sec 1583",
	),
	(
		"term-gfx-sixel-by-any-digit",
		"term/term_gfx.c",
		"if (v == 4) sixel = 1;",
		"if (v % 10 == 4) sixel = 1;",
		"a device-attributes parameter merely holding a 4 reads as sixel -- sec 1584",
	),
	(
		"term-kitty-stacking-dropped",
		"term/sticker_draw.c",
		"rows, z, more);",
		"rows, 0, more);",
		"a sticker meant behind the text is drawn over it, its z-index never sent -- sec 1584",
	),
	(
		"facet-range-lower-bound-ignored",
		"facet/facet.c",
		"if (c < 0 || (c == 0 && !t->lo.inclusive))",
		"if (c < -1 || (c == 0 && !t->lo.inclusive))",
		"a value below a range's lower bound lies within it -- sec 1585",
	),
	(
		"search-span-open-both-ends",
		"search/filter.c",
		"if ((lo == v && hi == end) || memchr(lo, '|', (size_t)(end - lo)))",
		"if (memchr(lo, '|', (size_t)(end - lo)))",
		"a span with no bound at either end is taken, a range that selects everything -- sec 1585",
	),
	(
		"png-decode-no-pixel-ceiling",
		"term/png_decode.c",
		"if ((uint64_t)hdr.w * hdr.h > max_pixels) {",
		"if (0) {",
		"a picture's size, out of the file, decides how much this host allocates -- sec 1587",
	),
	(
		"search-typed-digits-a-name",
		"search/filter.c",
		"while (i < n && ((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A'",
		"while (i < n && ((w[i] >= '0' && w[i] <= '9') || (w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A'",
		"\"10:30\" typed in a search is taken as a filter on a facet named 10 -- sec 1588",
	),
	(
		"node-cli-search-filter-dropped",
		"cli/node_cli.c",
		"fzn_rpc_search_fetch_where(&g_call, o->peer, words, where, NULL, &asked);",
		"fzn_rpc_search_fetch_where(&g_call, o->peer, words, NULL, NULL, &asked);",
		"a shell's kind:audio is dropped, and a filter alone lists nothing -- sec 1590",
	),
	(
		"search-exclusion-ignored",
		"search/remote.c",
		"return !(a->exclude_len && hit_matches(&a->exclude_expr, hit));",
		"return 1;",
		"\"heron -kind:list\" finds the lists it was told to leave out -- sec 1591",
	),
	(
		"music-view-tempo-fastest-first",
		"gui/music_view.cpp",
		"g = { bpm > 0 ? bpm : 100000,",
		"g = { bpm > 0 ? -bpm : 100000,",
		"the music by tempo stands fastest first -- sec 1458",
	),
	(
		"music-view-key-not-found",
		"gui/music_view.cpp",
		"words(e->genre), words(e->key),",
		"words(e->genre),",
		"a track is not found by the key it was heard in -- sec 1458",
	),
	(
		"media-fingerprint-first-not-best",
		"media/fingerprint.c",
		"\tif (r->id[0] && (!r->found || r->score > r->best.score)) {\n",
		"\tif (r->id[0] && !r->found) {\n",
		"AcoustID's first result is taken, not its best -- sec 1459",
	),
	(
		"media-fingerprint-id-unchecked",
		"media/fingerprint.c",
		"\tif (!r.found || !id_ok(r.best.acoustid))\n",
		"\tif (!r.found)\n",
		"an answer's id is asserted whatever its letters, a stranger's text in the catalogue -- sec 1459",
	),
	(
		"media-fingerprint-error-unknown",
		"media/fingerprint.c",
		"\t\treturn strcmp(r.status, \"error\") == 0 ? FZN_MEDIA_LOOKUP_REFUSED : FZN_MEDIA_LOOKUP_NO_ANSWER;\n",
		"\t\treturn FZN_MEDIA_LOOKUP_UNKNOWN;\n",
		"a refused lookup (a bad key) reads as an answer naming nothing, and the tune is marked identified -- sec 1459",
	),
	(
		"media-tags-song-taken",
		"media/tags.c",
		"\t\t\tif (picture)\n\t\t\t\tmp4_taken(created, out);\n",
		"\t\t\tmp4_taken(created, out);\n",
		"a song's M4A takes its encoding's time as when it was taken, and lands among the photographs -- sec 1460",
	),
	(
		"media-tags-keyed-in-udta-unread",
		"media/tags.c",
		"\t\t\tmp4_keyed(m, udta, h2, udta_size, out);\n",
		"\t\t\t;\n",
		"keyed metadata where ffmpeg writes it is unread: no local time, no place -- sec 1460",
	),
	(
		"media-tags-turn-reversed",
		"media/tags.c",
		"\tif (a == 0 && b == one && c == minus && d == 0)\n\t\treturn 6u;\n",
		"\tif (a == 0 && b == one && c == minus && d == 0)\n\t\treturn 8u;\n",
		"a video turned a quarter clockwise is shown turned the other way -- sec 1460",
	),
	(
		"media-tags-iso6709-longitude-digits",
		"media/tags.c",
		"!iso6709_part(&at, 3u, &lon)",
		"!iso6709_part(&at, 2u, &lon)",
		"ISO 6709's three digits of longitude refused, and no video says where -- sec 1460",
	),
	(
		"library-binary-video-not-photo",
		"node/library_binary.c",
		"int where, video = r->kind_len && kind_is(r->kind, r->kind_len, \"video/\");",
		"int where, video = 0;",
		"a phone's videos are left out of its gallery -- sec 1460",
	),
	(
		"photo-view-video-decoded",
		"gui/photo_view.cpp",
		"\tif (it->data(0, ROLE_VIDEO).toBool()) {\n",
		"\tif (0) {\n",
		"a video chosen is read whole to be decoded as a picture -- sec 1460",
	),
	(
		"photo-view-thumb-never-decoded",
		"gui/photo_view.cpp",
		"\t\t\tif (!complete || whole > THUMB_DECODE_MAX)\n\t\t\t\tcontinue;\n",
		"\t\t\tif (1)\n\t\t\t\tcontinue;\n",
		"a screenshot, a PNG or an editor's save shows no thumbnail, having none of the camera's -- sec 1461",
	),
	(
		"photo-view-thumb-read-past-bound",
		"gui/photo_view.cpp",
		"\t\t\twhile (!complete && whole <= THUMB_DECODE_MAX) {\n",
		"\t\t\twhile (!complete) {\n",
		"a photograph of any size is read whole for its thumbnail -- sec 1461",
	),
	(
		"library-binary-heard-unbounded",
		"node/library_binary.c",
		"\t\t\tif ((l[i] = word_of(set, n, names[i], &v[i])) > most[i])\n",
		"\t\t\tif ((l[i] = word_of(set, n, names[i], &v[i])) > 255u)\n",
		"a value past its field's bound is handed to the row, which then will not build, and the song is not listed -- sec 1462",
	),
	(
		"library-binary-beat-not-carried",
		"node/library_binary.c",
		"v[8], (uint32_t)l[8], v[9]",
		"v[8], 0u, v[9]",
		"a player reading the catalogue has a tempo and no first beat, and no grid -- sec 1462",
	),
	(
		"media-fingerprint-control-kept",
		"media/fingerprint.c",
		"\tif (!out || c < 0x20u || c == 0x7fu || (c >= 0xd800u && c <= 0xdfffu) || c > 0x10ffffu)\n",
		"\tif (!out || (c >= 0xd800u && c <= 0xdfffu) || c > 0x10ffffu)\n",
		"a stranger's control character reaches a title the catalogue shows -- sec 1463",
	),
	(
		"media-fingerprint-artists-not-joined",
		"media/fingerprint.c",
		"\t\tif (have) {\n\t\t\tmemcpy(r->artist + have, \", \", 2u);\n\t\t\thave += 2u;\n\t\t}\n",
		"\t\thave = 0;\n",
		"a recording's artists past the first are lost, each written over the last -- sec 1463",
	),
	(
		"ulaw-without-bias",
		"media/ulaw.c",
		"\ts += BIAS;\n",
		"",
		"mu-law encodes without G.711's bias, and quiet sound comes back wrong -- sec 1234",
	),
	(
		"location-chosen-told-every-time",
		"gui/location_view.cpp",
		"\t\tif (now_chosen != m_chosen_told) {\n",
		"\t\tif (1) {\n",
		"the host is told the chosen contact on every refresh, not when it changes -- sec 1233",
	),
	(
		"location-nobody-chosen-first",
		"gui/location_view.cpp",
		"\tif (chosen < 0 && m_table->rowCount() > 0) {\n",
		"\tif (0) {\n",
		"no contact is chosen until a person guesses to tap one, and Ask stays greyed -- sec 1233",
	),
	(
		"location-map-opener-ignored",
		"gui/location_view.cpp",
		"(m_open_map ? m_open_map(url) : QDesktopServices::openUrl(url))",
		"QDesktopServices::openUrl(url)",
		"Show on a map ignores the opener a host or a test gave -- sec 1233",
	),
	(
		"location-phone-five-columns",
		"gui/location_view.cpp",
		"\tm_table->setColumnHidden(COL_PHONE, !narrow);\n",
		"\tm_table->setColumnHidden(COL_PHONE, true);\n",
		"a phone's width shows no column of who, how far and how long ago -- sec 1233",
	),
	(
		"conversations-unread-plain",
		"gui/conversations_view.cpp",
		"\t\t\tbold.setBold(true);\n",
		"\t\t\tbold.setBold(false);\n",
		"a conversation's unread count reads as plain text, no mark -- sec 1232",
	),
	(
		"conversations-call-nobody-offered",
		"gui/conversations_view.cpp",
		"\t\t\tif (who.isEmpty())\n\t\t\t\tm_refused.insert(",
		"\t\t\tif (0)\n\t\t\t\tm_refused.insert(",
		"calling a group with nobody else in it is offered, to be refused when chosen -- sec 1232",
	),
	(
		"conversations-opened-left-highlighted",
		"gui/conversations_view.cpp",
		"\t\t/* NOTHING LEFT HIGHLIGHTED once it is open on a phone, sec 1232. */\n\t\tm_tree->clearSelection();\n\t\tm_tree->setCurrentItem(nullptr);\n",
		"",
		"a conversation opened on a phone stays highlighted in the list -- sec 1232",
	),
	(
		"conversations-stale-badge-bright",
		"gui/conversations_view.cpp",
		"\t\t\tif (stale)\n\t\t\t\titem->setForeground(1,",
		"\t\t\tif (0)\n\t\t\t\titem->setForeground(1,",
		"a contact's stale badge reads as fresh -- sec 1232",
	),
	(
		"contact-first-on-every-add",
		"node/admin.c",
		"\t                             == FZN_ROSTER_ABSENT;\n",
		"\t                             >= FZN_ROSTER_ABSENT;\n",
		"a contact added back after removal is granted this user's position again; live_location phase f only -- sec 1231",
	),
	(
		"contact-first-never-told",
		"node/admin.c",
		"\tif (first && err == FZN_NODE_ROSTER_OK)\n\t\tadmin->contact_first(admin->contact_first_ctx, key);\n",
		"",
		"a new contact is never granted this user's position by location/share-new; live_location phase f only -- sec 1231",
	),
	(
		"stop-drops-held-writes",
		"node/daemon.c",
		"static int stop_serving(int lfd, const char *sock_path, int ufd)\n{\n\tsound_stop();\n\tflush_held();\n",
		"static int stop_serving(int lfd, const char *sock_path, int ufd)\n{\n\tsound_stop();\n",
		"a write answered `ok held` is lost when the daemon stops inside its window; live_objects phase e2 only -- sec 1229",
	),
	(
		"reach-disagreement-unsaid",
		"gui/reach_view.cpp",
		"\tif (seen.count > 1 && seen.agree < seen.count)\n",
		"\tif (0)\n",
		"peers seeing this host at different addresses are counted and not said to disagree -- sec 1228",
	),
	(
		"reach-growing-queue-unnamed",
		"gui/reach_view.cpp",
		"\t\t\tif (!strcmp(load.queues[q].trend, \"growing\"))\n",
		"\t\t\tif (0)\n",
		"not keeping up does not name the queue that grows -- sec 1228",
	),
	(
		"asks-resend-at-the-end",
		"node/asks.c",
		"\tif (asks->stepping_ms + FZN_CALLER_RESEND_PART_MS / 2u >= e->deadline_ms)\n\t\treturn SITU_OK;\n",
		"",
		"a resend goes out too close to the end for its answer to come back -- sec 1227",
	),
	(
		"asks-answer-not-ended",
		"node/asks.c",
		"\t(void)situ_drive_reply_to_end(drive_of(asks), id_of(asks, e));\n",
		"",
		"an exchange answered or cancelled stays in the driver's schedule, resent and woken for -- sec 1227",
	),
	(
		"stream-grant-to-retired-contact",
		"node/daemon.c",
		"\tif ((!running_admin || fzn_node_admin_contact_stands(running_admin, owner))\n\t    && stream_granted(name, name_len, owner, &level))\n",
		"\tif (stream_granted(name, name_len, owner, &level))\n",
		"a member retired as a contact is served at the grant made to them as one; live_group_hosts phase a3 only -- sec 1226",
	),
	(
		"keep-place-forgets-choice",
		"gui/keep_place.h",
		"\t\t\t\tm_view->setCurrentIndex(at);\n",
		"\t\t\t\t(void)at;\n",
		"a refresh drops the row the person chose, in every view -- sec 1225",
	),
	(
		"keep-place-top-level-only",
		"gui/keep_place.h",
		"\t\t\tconst QModelIndex below = find(model->index(r, 0, parent));\n",
		"\t\t\tconst QModelIndex below;\n",
		"a row under a heading -- a conversation under Groups -- is not found again -- sec 1225",
	),
	(
		"keep-answer-drops-answer",
		"gui/keep_place.h",
		"\t\tif (m_status && m_answered)\n\t\t\tm_status->setText(m_before);\n",
		"",
		"a refresh wipes the answer to the person's last act -- sec 1225",
	),
	(
		"devices-none-chosen-keeps-row",
		"gui/devices_view.cpp",
		"\tif (!chosen && m_waiting->currentRow() >= 0)\n\t\tm_waiting->setCurrentRow(-1);\n",
		"",
		"choosing no device leaves the row an answer acts on -- sec 1225",
	),
	(
		"call-no-call-unmarked",
		"gui/call_view.cpp",
		"\tm_status->setText(tr(\"No call.\"));\n\tfzn_keep_answer::said(m_status);",
		"\tm_status->setText(tr(\"No call.\"));\n\t(void)0;",
		"a call ringing is shown under \"No call.\" -- sec 1225",
	),
	(
		"qr-decode-nothing-is-an-error",
		"qr/decode.c",
		"\t\tmemcpy(out, data.payload, (size_t)data.payload_len);\n\t\treturn data.payload_len;\n\t}\n\treturn 0;\n",
		"\t\tmemcpy(out, data.payload, (size_t)data.payload_len);\n\t\treturn data.payload_len;\n\t}\n\treturn -1;\n",
		"a frame with no code in it, the common case, reads as an error and the caller stops trying -- secs 1095, 1213",
	),
	(
		"compass-left-and-right-swapped",
		"gui/compass_rose.cpp",
		"\treturn r > 0.0 ? tr(\"%1 is %2 degrees to your right.\")",
		"\treturn r < 0.0 ? tr(\"%1 is %2 degrees to your right.\")",
		"a contact on the left is said to be on the right -- sec 1211",
	),
	(
		"compass-north-up-unsaid",
		"gui/compass_rose.cpp",
		"\tif (!m_have_heading)\n\t\treturn tr(\"%1 is at %2 degrees from north;",
		"\tif (0)\n\t\treturn tr(\"%1 is at %2 degrees from north;",
		"with no heading the rose says ahead or behind as though it knew which way the phone faced -- sec 1211",
	),
	(
		"location-view-badge-ignores-heading",
		"gui/location_view.cpp",
		"\t             - (m_have_heading ? m_heading : 0.0))\n",
		"\t             - 0.0)\n",
		"a badge's arrow points from north, not as the phone is held -- sec 1211",
	),
	(
		"location-view-rose-points-at-stale",
		"gui/location_view.cpp",
		"\tif (!deg || it == m_fixes.constEnd() || !m_have_mine || badge_is_stale(name))\n",
		"\tif (!deg || it == m_fixes.constEnd() || !m_have_mine)\n",
		"the rose points at where a contact was hours ago -- sec 1211",
	),
	(
		"notebook-view-file-state-unknown-said",
		"gui/notebook_view.cpp",
		"\t\t\t\t               == FZN_RPC_OK\n\t\t\t\t    && st.known) {\n",
		"\t\t\t\t               == FZN_RPC_OK) {\n",
		"an attachment whose file is not here is said to be zero bytes, none of none here -- sec 1203",
	),
	(
		"library-file-state-absent-refused",
		"node/library_binary.c",
		"\tif (!found)\n\t\treturn status(put, put_ctx, FZN_STATUS_OK, NULL);\n",
		"\tif (!found)\n\t\treturn status(put, put_ctx, FZN_STATUS_ERROR, NULL);\n",
		"a file not here is answered as a failure rather than as not here -- sec 1203",
	),
	(
		"rpc-file-state-partial-whole",
		"local/rpc.c",
		"\ta->out->complete = fzn_files_local_file_row_state_get(b) == 2u;\n",
		"\ta->out->complete = fzn_files_local_file_row_state_get(b) != 0u;\n",
		"a file part here is read as whole -- sec 1203",
	),
	(
		"rpc-file-state-second-row-taken",
		"local/rpc.c",
		"\tif (a->status_seen || a->rows || len > UINT32_MAX\n",
		"\tif (a->status_seen || len > UINT32_MAX\n",
		"two rows answering one file's state are read as an answer -- sec 1203",
	),
	(
		"rpc-file-state-text-only",
		"local/rpc.c",
		"\tif (!text) return brc;\n\tmemset(out, 0, sizeof(*out));\n",
		"\t(void)brc;\n\tmemset(out, 0, sizeof(*out));\n",
		"a file's state is asked by the verb although the node reads it in binary -- sec 1203",
	),
	(
		"rpc-shared-notes-text-only",
		"local/rpc.c",
		"\tconst int rc = notes_list_binary(c, key, parent, out, &text);\n\tif (!text) return rc;\n",
		"\t(void)notes_list_binary;\n\ttext = 1;\n",
		"a shared tree is read by the verbs although the node reads it in binary -- sec 1192",
	),
	(
		"rpc-group-sharers-groups-in-text",
		"local/rpc.c",
		"\tint rc = node_group_list(c, &rows);\n",
		"\tint rc = node_group_rows(c, &rows);\n",
		"a group's notebook finds its group by the text listing although the node reads it in binary -- sec 1192",
	),
	(
		"rpc-notes-binary-keeps-pending-bit",
		"local/rpc.c",
		"n->flags = (uint8_t)(fzn_notes_local_note_row_flags_get(b) & 0x7fu);",
		"n->flags = fzn_notes_local_note_row_flags_get(b);",
		"the node's not-here-yet bit reaches a client whose flags have no such bit -- sec 1191",
	),
	(
		"rpc-notes-binary-title-write-bound",
		"local/rpc.c",
		"n->title, FZN_RPC_NOTES_LIST_TITLE_MAX, &cut);",
		"n->title, FZN_RPC_NOTES_TITLE_MAX, &cut);",
		"a listed title is cut at the write bound of 100, where a note's title may be 255 -- sec 1194",
	),
	(
		"rpc-notes-binary-pending-unsaid",
		"local/rpc.c",
		"\tn->pending = (fzn_notes_local_note_row_flags_get(b) & 0x80u) != 0;\n",
		"",
		"a note whose text is not here lists as an untitled one, its pending bit dropped -- sec 1194",
	),
	(
		"library-one-retracted-listed",
		"node/library_binary.c",
		"\t\tlive = set[k].live != 0;\n",
		"\t\tlive = 1;\n",
		"a file every claim of which was retracted is given a row the listing does not give -- sec 1190",
	),
	(
		"rpc-library-show-any-root",
		"local/rpc.c",
		"one.count != 1 || memcmp(one.entries[0].root, root, 32) != 0",
		"one.count != 1",
		"another file's row is read as the one asked after -- sec 1190",
	),
	(
		"library-binary-any-claim-holds",
		"node/library_binary.c",
		"if (a->issuer_len < 8u || a->capability != FZN_CATALOG_CAP_HOLDER)",
		"if (a->issuer_len < 8u)",
		"a claim under another capability counts its issuer a holder, against C8 and `get catalog` -- sec 1189",
	),
	(
		"library-binary-held-not-holder",
		"node/library_binary.c",
		"\t\tif (!claimed && r->holders < 0xffffu)\n\t\t\tr->holders++;\n",
		"",
		"a file whole here that this host never claimed does not count it a holder, as the text join does -- sec 1174",
	),
	(
		"library-binary-dead-claim-opens-row",
		"node/library_binary.c",
		"\t\t\tearlier = cat->entries[j].live;\n",
		"\t\t\tearlier = 1;\n",
		"a file whose first claim was taken back is listed in no order the text listing gives -- sec 1174",
	),
	(
		"rpc-grants-binary-revoked-standing",
		"local/rpc.c",
		"\t\te->revoked = fzn_members_local_grant_row_stands_get(b) == 0;\n",
		"\t\te->revoked = 0;\n",
		"a grant that no longer stands is read in binary as standing -- sec 1188",
	),
	(
		"rpc-capabilities-binary-cut-whole",
		"local/rpc.c",
		"\tif (a->bad || !a->status_seen) return unreadable(c); /* the capabilities cut short */\n",
		"\tif (a->bad) return unreadable(c); /* the capabilities cut short */\n",
		"a capabilities listing cut before its STATUS is read as whole -- sec 1188",
	),
	(
		"decisions-binary-any-op",
		"node/decisions_binary.c",
		"\t    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_FORKS)\n",
		"\t    || 0)\n",
		"a fork row sent as a request is answered as the listing -- sec 1187",
	),
	(
		"rpc-forks-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the forks cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the forks cut short */\n",
		"a forks listing cut before its STATUS is read as every side -- sec 1187",
	),
	(
		"library-binary-any-op",
		"node/library_binary.c",
		"\tif (op != FZN_FILES_LOCAL_OP_LIBRARY)\n",
		"\tif (0)\n",
		"a library row sent as a request is answered as the listing -- sec 1174",
	),
	(
		"meter-binary-any-op",
		"node/meter_binary.c",
		"\t    || fzn_meter_local_message_op_get(v) != FZN_METER_LOCAL_OP_TRANSFERS)\n",
		"\t    || 0)\n",
		"a transfer row sent as a request is answered as the listing -- sec 1177",
	),
	(
		"clocks-binary-stale-kept",
		"node/clocks.c",
		"\tforget_old(c, now);\n\treturn c->used;\n",
		"\treturn c->used;\n",
		"a peer past its keeping is listed in binary where the verb forgot it -- sec 1184",
	),
	(
		"clocks-binary-any-op",
		"node/clocks_binary.c",
		"\t    || fzn_time_local_message_op_get(v) != FZN_TIME_LOCAL_OP_CLOCKS)\n",
		"\t    || 0)\n",
		"a clock row sent as a request is answered as the listing -- sec 1184",
	),
	(
		"rpc-clocks-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the clocks cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the clocks cut short */\n",
		"a clocks listing cut before its STATUS is read as every peer -- sec 1184",
	),
	(
		"rpc-legs-binary-row-before-summary",
		"local/rpc.c",
		"\tif (!a->summary_seen || fzn_reach_local_message_op_get(v) != FZN_REACH_LOCAL_OP_LEG_ROW\n",
		"\tif (fzn_reach_local_message_op_get(v) != FZN_REACH_LOCAL_OP_LEG_ROW\n",
		"a link read before the listing's summary is taken -- sec 1183",
	),
	(
		"rpc-leg-text-heard-at-a-silence",
		"local/rpc.c",
		"\t\t\tl->since_success_ms = has_more ? more[1] : seen ? age * 1000u : 0;\n",
		"\t\t\tl->since_success_ms = seen ? age * 1000u : 0;\n",
		"a leg read in text that just went quiet is said to have answered a moment ago -- sec 1210",
	),
	(
		"traffic-view-open-folded",
		"gui/traffic_view.cpp",
		"\t\tparent->setExpanded(was_open.contains(it.key()));\n",
		"\t\tparent->setExpanded(false);\n",
		"the traffic view folds what a person opened at every refresh -- sec 1182",
	),
	(
		"rpc-ask-socket-host-on-lines",
		"gui/rpc_ask.h",
		"\t    && fzn_rpc_set_node_socket(&r->c, (const char *)ask_ctx) == 0 && r->c.node_socket[0])\n\t\treturn;\n",
		"\t    && fzn_rpc_set_node_socket(&r->c, (const char *)ask_ctx) == 0 && r->c.node_socket[0])\n\t\t;\n",
		"a view on a host's socket asks through the line callback, every call text -- sec 1181",
	),
	(
		"rpc-deliveries-binary-settled-kept",
		"local/rpc.c",
		"\t\t    || state == FZN_RPC_LINE_SETTLED || out->count >= FZN_RPC_DELIVERY_LIST_MAX)\n",
		"\t\t    || out->count >= FZN_RPC_DELIVERY_LIST_MAX)\n",
		"a line settled is listed as still being delivered -- sec 1180",
	),
	(
		"rpc-deliveries-binary-group-kept",
		"local/rpc.c",
		"\t\tif (fzn_messages_local_line_row_group_get(b) || !fzn_messages_local_line_row_outgoing_get(b)\n",
		"\t\tif (!fzn_messages_local_line_row_outgoing_get(b)\n",
		"a group's line is listed among the deliveries to contacts -- sec 1180",
	),
	(
		"rpc-roster-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the roster cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the roster cut short */\n",
		"a group's roster cut before its STATUS is read as every member -- sec 1179",
	),
	(
		"groups-roster-admin-dropped",
		"node/groups.c",
		"\t\tm.admin = fzn_group_is_admin(&held, held.members[i]);\n",
		"\t\tm.admin = 0;\n",
		"a group's roster in binary marks no admin -- sec 1179",
	),
	(
		"rpc-transfers-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the transfers cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the transfers cut short */\n",
		"a transfers listing cut before its STATUS is read as every row -- sec 1177",
	),
	(
		"meter-row-key-dropped",
		"node/meter.c",
		"\tr.has_key = *key && key_of(key, r.key);\n",
		"\tr.has_key = 0;\n",
		"a file's row in binary loses its root -- sec 1177",
	),
	(
		"meter-binary-families-skipped",
		"node/meter_binary.c",
		"\t\tif (!up && !down)\n\t\t\tcontinue;\n",
		"\t\tcontinue;\n",
		"the families' totals are left out of the answer in binary -- sec 1177",
	),
	(
		"rpc-siblings-binary-cut-whole",
		"local/rpc.c",
		"\tif (a.bad || !a.status_seen) return unreadable(c); /* the siblings cut short */\n",
		"\tif (a.bad) return unreadable(c); /* the siblings cut short */\n",
		"a siblings listing cut before its STATUS is read as every host -- sec 1176",
	),
	(
		"rpc-siblings-binary-unpaired-valid",
		"local/rpc.c",
		"\te->valid = fzn_members_local_sibling_row_paired_get(b) == 1;\n",
		"\te->valid = 1;\n",
		"an unpaired host read in binary is listed as valid -- sec 1176",
	),
	(
		"rpc-group-lines-binary-contact-as-group",
		"local/rpc.c",
		"\t\tif (!fzn_messages_local_line_row_group_get(b)) {\n\t\t\ta->bad = 1;\n\t\t\treturn;\n\t\t}\n",
		"",
		"a contact's line under a group's key is read as the group's -- sec 1175",
	),
	(
		"rpc-group-lines-binary-member-dropped",
		"local/rpc.c",
		"\t\tmemcpy(e->sender_name, fzn_messages_local_line_row_sender_ptr(b), e->sender_name_len);\n",
		"\t\te->sender_name_len = 0;\n",
		"a group's line read in binary loses the member who wrote it -- sec 1175",
	),
	(
		"objects-binary-reader-changes",
		"node/objects_binary.c",
		"\tif (!may_change && fzn_node_objects_binary_changes(msg, len))\n",
		"\tif (0 && !may_change && fzn_node_objects_binary_changes(msg, len))\n",
		"a caller granted only reading sets an object in binary -- sec 1152",
	),
	(
		"objects-binary-list-unended",
		"node/objects_binary.c",
		"\t\treturn l.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);\n",
		"\t\treturn l.ok;\n",
		"a binary list ends with no STATUS, so a cut one reads as whole -- sec 1152",
	),
	(
		"rpc-objects-never-binary",
		"local/rpc_binary.c",
		"\tif (c->binary_answer || c->answer) {\n",
		"\tif (1) {\n\t\t*text = 1;\n\t\treturn FZN_RPC_OK;\n\t}\n\tif (c->binary_answer || c->answer) {\n",
		"the typed client never asks objects in binary, and falls back to text every time -- sec 1152",
	),
	(
		"rpc-objects-cut-list-whole",
		"local/rpc.c",
		"\tif (rc == FZN_RPC_OK && !a.status_seen) return unreadable(c);\n",
		"",
		"a binary list cut before its STATUS is read as the whole list -- sec 1152",
	),
	(
		"rpc-objects-malformed-not-text",
		"local/rpc_binary.c",
		"\t\t    && code == FZN_STATUS_MALFORMED) {\n",
		"\t\t    && code == 99) {\n",
		"a node reading no binary is not asked again in text -- sec 1152",
	),
	(
		"loop-held-answering-unsaid",
		"node/daemon.c",
		"\tif (s->held_ms >= limit)\n",
		"\tif (s->held_ms >= limit + 600000u)\n",
		"a request that held the loop is answered without a word; live_loop_held only, as the "
		"loop is the daemon's -- sec 993",
	),
	(
		"loop-held-names-the-verb-alone",
		"node/serve.c",
		"\t\t\t\tif (c == ' ' && ++words == 2u)\n",
		"\t\t\t\tif (c == ' ' && ++words == 1u)\n",
		"the request that held the loop is named by its verb alone, `add` for an import; "
		"live_loop_held only -- sec 994",
	),
	(
		"wait-leaves-the-parked",
		"node/serve.c",
		"\t\tsize_t n_own = 0, n_wait = local && state ? state->n_waiting : 0u, s;\n",
		"\t\tsize_t n_own = 0, n_wait = 0u, s;\n",
		"a client whose line comes after its connection waits out every silent peer of a round, past its own wait -- sec 949",
	),
	(
		"wait-serves-the-parked-unasked",
		"node/serve.c",
		"\t\tsize_t n_own = 0, n_wait = local && state ? state->n_waiting : 0u, s;\n",
		"\t\tsize_t n_own = 0, n_wait = state ? state->n_waiting : 0u, s;\n",
		"a wait not saying local runs a handler inside a handler -- sec 949",
	),
	(
		"named-unsorted",
		"node/notes.c",
		"\t\t\tqsort(named.roots, named.count, FZN_BLOB_HASH_LEN, root_order);\n",
		"\t\t\t(void)root_order;\n",
		"what the trees name is searched out of order, and a named text is removed -- sec 943",
	),
	(
		"named-read-once-a-text",
		"node/notes.c",
		"\tif (!named.collecting)\n\t\tnamed_drop();\n\treturn found;\n",
		"\tnamed_drop();\n\treturn found;\n",
		"every tree is read again for each text, and a round holds the loop -- sec 943",
	),
	(
		"named-outlives-a-collection",
		"node/notes.c",
		"void fzn_node_notes_collecting(int on)\n{\n\tnamed_drop();\n",
		"void fzn_node_notes_collecting(int on)\n{\n",
		"what one collection read answers the next, and a text written since is removed -- sec 943",
	),
	(
		"named-kept-past-an-answer",
		"node/notes.c",
		"\tif (!named.collecting)\n\t\tnamed_drop();\n\treturn found;\n",
		"\treturn found;\n",
		"an answer outside a collection stands for the next, and a text written since is removed -- sec 943",
	),
	(
		"named-unread-removes",
		"node/notes.c",
		"\t\tnamed.keep_all = !named_read(n);\n",
		"\t\t(void)named_read(n);\n",
		"a tree that will not read is taken as naming nothing, and its texts are removed -- sec 443, 943",
	),
	(
		"share-scope-floor-left-behind",
		"node/notes.c",
		"\t\tfloors[i] = reach_floor[order[i]];\n",
		"\t\tfloors[i] = reach_floor[i];\n",
		"a note's floor stays where the sort left it, so another note's floor is served -- sec 655, 942",
	),
	(
		"share-scope-unsorted",
		"node/notes.c",
		"\tqsort(order, scope->count, sizeof(order[0]), reach_order);\n",
		"",
		"a scope said to be in order is not, so what a share reaches is not found -- sec 942",
	),
	(
		"share-walks-a-cycle",
		"notes/share.c",
		"\t\t\tif (seen[at])\n\t\t\t\tcontinue;\n\t\t\tseen[at] = 1u;\n",
		"",
		"a note reached twice goes in twice, and a cycle runs to the cap -- sec 942",
	),
	(
		"shared-stamp-misses-a-write",
		"notes/received.c",
		"\trows_written++;\n\treturn seam->base->save(seam->base->ctx, FZN_PERSIST_SHARED_NOTE, key, row,\n",
		"\treturn seam->base->save(seam->base->ctx, FZN_PERSIST_SHARED_NOTE, key, row,\n",
		"a note pulled into a sharer's tree is not seen until something else moves it -- sec 942",
	),
	(
		"shared-stamp-one-for-all",
		"notes/received.c",
		"\treturn rows_written ^ who;\n",
		"\t(void)who;\n\treturn rows_written;\n",
		"one sharer's page answers with another's tree -- sec 942",
	),
	(
		"notes-page-outlives-a-write",
		"node/notes.c",
		"\tif (purges_read && listed.generation == view->generation && listed.shared == shared\n",
		"\tif (purges_read && listed.generation && listed.shared == shared\n",
		"a page from a list kept past a write points at nodes a load moved -- sec 940",
	),
	(
		"notes-page-of-another-parent",
		"node/notes.c",
		"\t    && memcmp(listed.parent, parent, FZN_TREE_ID_LEN) == 0 && listed.n_purges == n_purges\n",
		"\t    && listed.n_purges == n_purges\n",
		"a folder's page answers with the list last asked for -- sec 940",
	),
	(
		"notes-page-outlives-a-purge",
		"node/notes.c",
		"\t    && memcmp(listed.parent, parent, FZN_TREE_ID_LEN) == 0 && listed.n_purges == n_purges\n\t    && memcmp(listed.purges, purges, n_purges * FZN_TREE_ID_LEN) == 0) {\n",
		"\t    && memcmp(listed.parent, parent, FZN_TREE_ID_LEN) == 0) {\n",
		"a note emptied comes back on a page, as a purge moves no note -- sec 434, 940",
	),
	(
		"notes-dispute-outlives-a-view",
		"node/notes.c",
		"\tif (disputed.generation != view->generation) {\n",
		"\tif (!disputed.generation) {\n",
		"a note moved by another writer is not said to be disputed -- sec 940",
	),
	(
		"tree-children-unsorted",
		"tree/tree.c",
		"\tif (walk->emitted > 1u)\n\t\tqsort(out, walk->emitted, sizeof(out[0]), child_cmp);\n",
		"\t(void)child_cmp;\n",
		"siblings come in the order they were read, not the order they say -- sec 940",
	),
	(
		"index-misses-a-remove",
		"persist/persist_file.c",
		"\t\tindex_wrote(store, slot, subject, 0);\n",
		"",
		"a remove the index did not hear: a walk hands over a row with nothing behind it -- sec 936",
	),
	(
		"index-trusts-a-moved-directory",
		"persist/persist_file.c",
		"\tif ((!x->whole || now.tv_sec != x->dir_time.tv_sec || now.tv_nsec != x->dir_time.tv_nsec)\n",
		"\tif (!x->whole\n",
		"a directory changed behind the index is never read again -- sec 936",
	),
	(
		"index-walks-its-own-rows",
		"persist/persist_file.c",
		"\t\t\t\tif (!fn(arg, rows + i * FZN_PUBKEY_LEN))\n",
		"\t\t\t\tif (!fn(arg, held->rows + i * FZN_PUBKEY_LEN))\n",
		"a walker that removes shifts the rows beneath it, so every other is skipped -- sec 936",
	),
	(
		"bearer-piece-reads-as-bare",
		"net/bearer.c",
		"\tif ((id >> 8) == FZN_SESSION_FRAME_MARK)\n\t\tid = (uint16_t)(id ^ 0x0100u);\n",
		"",
		"a piece whose id opens with the mark is taken whole, and its frame lost -- sec 937",
	),
	(
		"memo-file-believed-unsigned",
		"node/verify_memo.c",
		"\t    || !m->inner->verify(m->inner->ctx, own, hashed, sizeof(hashed), file + body)\n",
		"",
		"a memo nobody signed taken in: a forgery added to the file passes every check -- sec 938",
	),
	(
		"memo-file-hash-covers-no-digest",
		"node/verify_memo.c",
		"\tif (!m->hash->hash(m->hash->ctx, hashed, sizeof(hashed), file, body)\n",
		"\tif (!m->hash->hash(m->hash->ctx, hashed, sizeof(hashed), file, FILE_HEAD_LEN)\n",
		"the signature stops short of the digests, so a digest changed in the file is believed -- sec 938",
	),
	(
		"session-frame-skips-the-capability",
		"node/serve.c",
		"\tresult = fzn_node_serve_authorise(&state->config, &held, state->sign, now, &opened);\n",
		"\tresult = FZN_NODE_REMOTE_GRANTED;\n",
		"a session outlives a revocation for every request but a call, which asks again: live_device could not see this -- sec 932",
	),
	(
		"session-frame-skips-the-expiry",
		"node/serve.c",
		"\tif (!state->replay || got.expires_at <= now || got.expires_at > now + state->replay->max_ahead) {\n",
		"\tif (!state->replay) {\n",
		"a frame held back and let go later is a press an hour late -- sec 932",
	),
	(
		"session-outlives-its-peer",
		"node/serve.c",
		"\tif (!found || memcmp(found->recv_key, s->root, FZN_AEAD_KEY_LEN) != 0) {\n\t\tfzn_node_sessions_drop(s);\n\t\treturn;\n\t}\n\theld = *found;\n",
		"\tif (!found)\n\t\tfound = &state->peers[0];\n\theld = *found;\n",
		"a peer unpaired still speaks in its session -- sec 932",
	),
	(
		"session-forgery-moves-the-window",
		"wire/session_frame.c",
		"\t\treturn FZN_SESSION_FRAME_ERR_TAG;\n\t/* AFTER IT",
		"\t{\n\t\t(void)fzn_session_frame_wire_heard_record(&window, head, &verdict);\n\t\tend->newest = (uint32_t)window.top;\n\t\tend->heard = window.seen;\n\t\treturn FZN_SESSION_FRAME_ERR_TAG;\n\t}\n\t/* AFTER IT",
		"a counter recorded though its tag failed: one forged frame spends the real one's counter -- secs 932, 1320",
	),
	(
		"session-counter-heard-twice",
		"wire/session_frame.c",
		"\tw.seen = end->heard;\n",
		"\tw.seen = 0u;\n",
		"the window forgets what it heard: a frame played back is a press pressed again -- secs 932, 1320",
	),
	(
		"session-window-unbounded",
		"wire/session_frame.c",
		"\tw.any = end->newest != 0u;\n",
		"\tw.any = 0u;\n",
		"every frame read as the first: everything too old to remember opens again -- secs 932, 1320",
	),
	(
		"session-head-unbound",
		"wire/session_frame.c",
		"\tif (!aead->open(aead->ctx, end->recv_key, nonce, frame, FZN_SESSION_FRAME_HEAD_LEN, text,\n",
		"\tif (!aead->open(aead->ctx, end->recv_key, nonce, frame, 0u, text,\n",
		"the head outside the tag: a handle may be rewritten on the air -- sec 932",
	),
	(
		"session-one-key-both-ways",
		"wire/session_frame.c",
		"\t\tmemcpy(end->recv_key, keys + (initiator ? FZN_AEAD_KEY_LEN : 0u), FZN_AEAD_KEY_LEN);\n",
		"\t\tmemcpy(end->recv_key, keys + (initiator ? 0u : FZN_AEAD_KEY_LEN), FZN_AEAD_KEY_LEN);\n",
		"both directions under one key: the same counter means the same nonce, and the seal breaks -- sec 932",
	),
	(
		"session-counter-wraps",
		"wire/session_frame.c",
		"\tif (end->sent == UINT32_MAX)\n\t\treturn FZN_SESSION_FRAME_ERR_SPENT;\n",
		"",
		"a counter round again under one key is a nonce reused -- sec 932",
	),
	(
		"session-grant-ignores-a-random",
		"wire/session_frame.c",
		"\tmemcpy(in + at, grant, FZN_SESSION_GRANT_LEN);\n",
		"\tmemset(in + at, 0, FZN_SESSION_GRANT_LEN);\n",
		"keys from the asker's random alone: an asker that crashed can reuse a key and its counters -- sec 932",
	),
	(
		"sessions-replay-takes-the-session",
		"node/sessions.c",
		"\t\tif (!s->used || s->confirmed || s->initiator\n",
		"\t\tif (!s->used || s->initiator\n",
		"an old ask played back ends the session in use, with no key -- sec 932",
	),
	(
		"sessions-confirm-keeps-the-old",
		"node/sessions.c",
		"\t\t\tfzn_node_sessions_drop(other);\n\t}\n\ts->confirmed = 1;\n",
		"\t\t\t(void)other;\n\t}\n\ts->confirmed = 1;\n",
		"a sender's sessions pile up: a table no longer bounded by its peers -- sec 932",
	),
	(
		"sessions-ask-again-granted-anew",
		"node/sessions.c",
		"\t\t\tmemcpy(grant_out, s->grant, FZN_SESSION_GRANT_LEN);\n\t\t\treturn 1;\n",
		"\t\t\tfzn_node_sessions_drop(s);\n\t\t\tcontinue;\n",
		"a resent ask granted afresh: the grant a device heard no longer stands -- sec 932",
	),
	(
		"sessions-handle-keeps-no-draw",
		"node/sessions.c",
		"\tif (!t || slot >= t->cap || !t->table[slot].used || t->table[slot].end.hears_as != handle)\n",
		"\tif (!t || slot >= t->cap || !t->table[slot].used)\n",
		"a slot answers to any handle ending in it: a stale frame spends a decryption and finds a stranger's session -- sec 932",
	),
	(
		"device-session-never-given-up",
		"device/device.c",
		"\t\t\tif (++d->silent >= SILENCE_BEFORE_ASKING)\n\t\t\t\td->session_up = 0;\n",
		"\t\t\td->silent++;\n",
		"a gateway started again says nothing, so a device that trusts its session is dumb for ever -- sec 932",
	),
	(
		"memo-forgets-the-message",
		"node/verify_memo.c",
		"\tif (!m->hash->hash(m->hash->ctx, all, FZN_VERIFY_MEMO_DIGEST, msg, msg_len))\n\t\treturn 0;\n",
		"\tmemset(all, 0, FZN_VERIFY_MEMO_DIGEST);\n\t(void)msg;\n\t(void)msg_len;\n",
		"a signature good for one message passes for any other -- sec 931",
	),
	(
		"memo-keeps-a-failure",
		"node/verify_memo.c",
		"\tif (!m->inner->verify(m->inner->ctx, pubkey, msg, msg_len, sig))\n\t\treturn 0;\n\tif (have) {\n",
		"\tif (!m->inner->verify(m->inner->ctx, pubkey, msg, msg_len, sig)) {\n\t\tif (have)\n\t\t\tkeep(m, digest);\n\t\treturn 0;\n\t}\n\tif (have) {\n",
		"a forgery remembered passes the second time it is shown -- sec 931",
	),
	(
		"delta-flush-past-refusal",
		"persist/delta.c",
		"\t\tif (!wrote) {\n\t\t\td->stuck = 1;\n\t\t\treturn done;\n\t\t}\n",
		"\t\tif (!wrote) {\n\t\t\td->stuck = 1;\n\t\t}\n",
		"a row the store refused is dropped as though it were written -- sec 917",
	),
	(
		"held-sheds-the-journal",
		"record/store_held.c",
		"\t\tif (r->stream != FZN_RECORD_HELD_KEPT_STREAM) {\n",
		"\t\tif (1) {\n",
		"a journal record is shed, and a grant never travels -- sec 917",
	),
	(
		"held-flush-drops",
		"record/store_held.c",
		"\t\t\th->stuck = 1;\n\t\t\treturn done;\n",
		"\t\t\th->stuck = 1;\n",
		"a record the store refused is dropped as though it were written -- sec 917",
	),
	(
		"pressure-falls-at-once",
		"node/pressure.c",
		"\t} else if (++p->calm_ticks >= FZN_PRESSURE_CALM_TICKS) {\n",
		"\t} else if (1) {\n",
		"a host at a threshold flaps, restarting what loads it -- sec 917",
	),
	(
		"pressure-survival-floor",
		"node/pressure.c",
		"\t\treturn rank >= FZN_RANK_CONTROL;\n",
		"\t\treturn rank >= FZN_RANK_USER;\n",
		"the last state keeps what it is meant to let go -- sec 917",
	),
	(
		"pressure-rule-reaches-control",
		"node/pressure.c",
		"\telse if (len == 4u && memcmp(value, \"user\", 4u) == 0)\n\t\t*rank = FZN_RANK_USER;\n\telse\n\t\treturn 0;\n",
		"\telse if (len == 4u && memcmp(value, \"user\", 4u) == 0)\n\t\t*rank = FZN_RANK_USER;\n\telse\n\t\t*rank = FZN_RANK_CONTROL;\n",
		"a rule's value past the ladder's reach is taken -- sec 917",
	),
	(
		"turns-owe-nobody",
		"node/pressure.c",
		"\tif (used + owed >= FZN_PRESSURE_TURNS_PER_S)\n",
		"\tif (used >= FZN_PRESSURE_TURNS_PER_S)\n",
		"a flood takes every turn, and a revocation waits behind logs -- sec 917",
	),
	(
		"group-heads-walk-stops",
		"node/group_lines.c",
		"\treturn w->count < w->cap;\n",
		"\treturn 0;\n",
		"a group's heads are looked for in the first row of every group's -- sec 913",
	),
	(
		"group-water-said-again-writes",
		"node/group_lines.c",
		"== FZN_GROUP_LINES_OK && was.have == have)\n",
		"== FZN_GROUP_LINES_OK && 0)\n",
		"a member's high water said again is written, every round of a quiet group -- sec 911",
	),
	(
		"group-water-full-sync-says-none",
		"node/group_lines.c",
		"\tif (!fzn_group_lines_in_range(range, self))\n\t\treturn 0;\n",
		"\tif (0)\n\t\treturn 0;\n",
		"a sync's page that does not hold this host says it holds none of its lines -- sec 911, sec 1604",
	),
	(
		"group-lines-put-from-trims",
		"node/group_lines.c",
		"\tif (n > h.have + 1u) {\n\t\terr = fzn_group_lines_trim(",
		"\tif (0) {\n\t\terr = fzn_group_lines_trim(",
		"a host's first line past its head is refused for good -- sec 664",
	),
	(
		"escape-reads-upper-hex",
		"local/escape.c",
		"\tif (c >= 'A' && c <= 'F')\n\t\treturn c - 'A' + 10;\n",
		"\tif (0)\n\t\treturn c - 'A' + 10;\n",
		"an upper-case escape, as another escaper writes it, is refused -- secs 654, 668",
	),
	(
		"escape-cut-short-refused",
		"local/escape.c",
		"\t\t\tif (i + 2u >= n)\n\t\t\t\treturn 0;\n",
		"\t\t\tif (i + 2u > n)\n\t\t\t\treturn 0;\n",
		"an escape cut short at the end reads past the input -- sec 668",
	),
	(
		"escape-whole-or-none",
		"local/escape.c",
		"\t\t\tif (cap - w < 3u)\n\t\t\t\tbreak;\n",
		"\t\t\tif (cap - w < 1u)\n\t\t\t\tbreak;\n",
		"an escape cut by the room writes half of one, which reads as another byte -- sec 668",
	),
	(
		"provision-host-shape-checked",
		"provision/provision.c",
		"\tif (!host_ok(fzn_provision_record_fzn_provision_card_host_ptr(v), a, port))\n\t\treturn FZN_PROVISION_ERR_SHAPE;\n",
		"",
		"sec 671: a card's host is read into a join's root address, so a card whose host is not a host's shape must not open; provision_test's space-in-host and port-0 checks catch it",
	),
	(
		"provision-port-beside-no-host",
		"provision/provision.c",
		"\tif (a == 0u)\n\t\treturn port == 0u;\n",
		"\tif (a == 0u)\n\t\treturn 1;\n",
		"sec 671: a card says nowhere with both host_len and port 0, so one string of bytes has one meaning; provision_test's port-with-no-host check catches it",
	),
	(
		"admin-extension-reply-vocabulary",
		"node/admin.c",
		"\t\tif (n > reply_cap || (n && (reply[n - 1u] != '\\n'\n",
		"\t\tif (n > reply_cap || (0 && (reply[n - 1u] != '\\n'\n",
		"sec 673: an extension's verb must answer in fuzznet's reply vocabulary, or a verb moving into fuzznet would change what clients read; admin_test's garbled-answer check catches it",
	),
	(
		"admin-extension-one-line",
		"node/admin.c",
		"\t\t                            || memchr(reply, '\\n', n - 1u) != NULL\n",
		"",
		"sec 673: a reply is one line, so an extension answering two would leave a client reading the second as the next answer; admin_test's two-line check catches it",
	),
	(
		"admin-extension-cmd",
		"node/admin.c",
		"\tif (req->payload && req->payload_len >= 2u && req->payload[0] == FZN_CMD_EXTENSION) {\n",
		"\tif (req->payload && req->payload_len >= 2u) {\n",
		"sec 674 and 1085: only the extension's CMD reaches an extension, or it would answer fuzznet's own; admin_test's another-CMD check catches it",
	),
	(
		"apply-extension-handed",
		"node/apply.c",
		"\t\tif (ap->extension && kind != 0u && !FZN_OBJECT_IS_LIBRARY(kind) && kind < 256u) {\n",
		"\t\tif (0) {\n",
		"sec 675: a consumer-half kind is handed to the extension, or an extension's records are carried and never applied; apply_test's handed-after-a-start check catches it",
	),
	(
		"journal-extension-consumer-half",
		"node/journal.c",
		"\t    || FZN_OBJECT_IS_LIBRARY(object[1])\n",
		"",
		"sec 675: an extension writes only the consumer half, or it could put a library object in the stream unjudged by its own writer; apply_test's each-half check catches it",
	),
	(
		"location-acc-unknown-kept",
		"location/location.c",
		"\treturn code > 254u ? 254u : (uint8_t)code;\n",
		"\treturn code > 255u ? 255u : (uint8_t)code;\n",
		"sec 676: 255 is unknown, so no real accuracy may encode to it; location_test's saturation check catches it",
	),
	(
		"location-degrade-marks-coarse",
		"location/location.c",
		"\t\tfix->lon_e7 = -FZN_LOCATION_LON_E7_MAX;\n\tfix->is_coarse = 1;\n",
		"\t\tfix->lon_e7 = -FZN_LOCATION_LON_E7_MAX;\n",
		"sec 676: a degraded fix says so on the wire, or a reader takes a grid point for a measurement; location_test's grid checks catch it",
	),
	(
		"location-grid-half-away",
		"location/location.c",
		"\tint64_t r = x >= 0 ? ((x + g / 2) / g) * g : -(((-x) + g / 2) / g) * g;\n",
		"\tint64_t r = ((x + g / 2) / g) * g;\n",
		"sec 676: rounding south and west toward zero biases every degraded fix one way; location_test's south-and-west check catches it",
	),
	(
		"location-degrees-limit",
		"location/location.c",
		"\tif (v > limit_e7)\n\t\treturn 0;\n",
		"",
		"sec 677: a coordinate past 90 or 180 degrees is no position, and a fix made of it would not encode; location_test's past-its-limit check catches it",
	),
	(
		"location-degrees-seven-places",
		"location/location.c",
		"(point && places == 7u) || ",
		"",
		"sec 677: an eighth place would be scaled past 1e-7 degrees into a wrong value; location_test's 1.00000001 check catches it",
	),
	(
		"tpv-2d-has-no-altitude",
		"location/tpv.c",
		"\tif (mode >= 3 && (scaled(&t, K_ALT_HAE, 0, &alt)",
		"\tif ((scaled(&t, K_ALT_HAE, 0, &alt)",
		"sec 678: a 2D fix's altitude is no measurement, and flagging it present is the lie the flag exists to stop; tpv_test's 2D check catches it",
	),
	(
		"tpv-round-half-away",
		"location/tpv.c",
		"\twhole += round_up;\n",
		"",
		"sec 678: truncating biases every fix south and west by up to 1e-7 degrees; tpv_test's rounding check catches it",
	),
	(
		"tpv-no-exponent",
		"location/tpv.c",
		"\tif (v != end)\n\t\treturn 0;\n",
		"",
		"sec 678: an exponent read as its mantissa is a wrong position; tpv_test's exponent check catches it",
	),
	(
		"tpv-range-refused",
		"location/tpv.c",
		"\t    || lon > FZN_LOCATION_LON_E7_MAX || lon < -FZN_LOCATION_LON_E7_MAX)\n\t\treturn -1;\n",
		"\t    || 0)\n\t\treturn -1;\n",
		"sec 678: a longitude past 180 is no fix, and would not encode; tpv_test's out-of-range check catches it",
	),
	(
		"gpsd-watch-asked",
		"location/gpsd.c",
		"#define WATCH \"?WATCH={\\\"enable\\\":true,\\\"json\\\":true}\\n\"\n",
		"#define WATCH \"?WATCH={}\\n\"\n",
		"sec 678: gpsd sends no reports until asked for JSON, so a node that asks otherwise samples nothing; gpsd_test's WATCH check catches it",
	),
	(
		"gpsd-fix-given-once",
		"location/gpsd.c",
		"\t*out = g->latest;\n\tg->have_latest = 0;\n",
		"\t*out = g->latest;\n",
		"sec 678: one report given twice is a second fix kept that gpsd never sent; gpsd_test's given-twice check catches it",
	),
	(
		"gpsd-split-line-kept",
		"location/gpsd.c",
		"\t\t\tg->buf_len -= start;\n",
		"\t\t\tg->buf_len = 0;\n",
		"sec 678: a report split between reads is half a line the next read completes, and dropping it loses fixes; gpsd_test's split-report check catches it",
	),
	(
		"gpsd-closed-is-down",
		"location/gpsd.c",
		"\t\tif (r == 0) {\n\t\t\tfzn_gpsd_close(g);\n\t\t\treturn;\n\t\t}\n",
		"\t\tif (r == 0)\n\t\t\treturn;\n",
		"sec 678: a gpsd gone must read as down and be reconnected, or sampling stops for good; gpsd_test's closed-gpsd check catches it",
	),
	(
		"sticker-distinct-ids",
		"sticker/pack.c",
		"\t\t\t\tif (out->entries[i].id == out->entries[j].id)\n\t\t\t\t\treturn 0;\n",
		"\t\t\t\tif (0)\n\t\t\t\t\treturn 0;\n",
		"sec 680: a reference names a sticker by id, so two with one id make it ambiguous; sticker_test's repeated-id check catches it",
	),
	(
		"sticker-sound-carried",
		"sticker/pack.c",
		"\tif ((e->flags & FZN_STICKER_FLAG_SOUND) && !e->audio_len)\n\t\treturn 0;\n",
		"",
		"sec 680: a sound claimed and not carried fails silently at the worst moment; sticker_test's sound-flag check catches it",
	),
	(
		"sticker-message-box",
		"sticker/pack.c",
		"\t    && (!e->text_limit || !e->text_w || !e->text_h))\n",
		"\t    && 0)\n",
		"sec 680: a message or name sticker has a box for the sender's text, or there is nowhere to put it; sticker_test's no-box check catches it",
	),
	(
		"sticker-no-big-emoji",
		"sticker/pack.c",
		"\tif (e->type == FZN_STICKER_EMOJI && (e->flags & FZN_STICKER_FLAG_BIG))\n\t\treturn 0;\n",
		"",
		"sec 680: an emoji is drawn at text size, so big is a contradiction; sticker_test's big-emoji check catches it",
	),
	(
		"sticker-range-in-data",
		"sticker/pack.c",
		"\t\tif ((uint64_t)e->renditions[r].offset + e->renditions[r].len > dl)\n",
		"\t\tif (0 && (uint64_t)e->renditions[r].offset + e->renditions[r].len > dl)\n",
		"sec 680: a rendition past the data area reads bytes the pack does not hold; sticker_test's past-the-data check catches it",
	),
	(
		"sticker-nothing-after",
		"sticker/pack.c",
		"\tif (rd.bad || !(b = take(&rd, dl)) || rd.left)\n",
		"\tif (rd.bad || !(b = take(&rd, dl)))\n",
		"sec 680: bytes after the data area are no part of the pack, and accepting them makes two packs of one; sticker_test's byte-after check catches it",
	),
	(
		"sticker-description-text",
		"sticker/pack.c",
		"\t\tmemcpy(e->description, b, e->description_len);\n\tif (!text_ok(e->description, e->description_len))\n\t\treturn 0;\n",
		"\t\tmemcpy(e->description, b, e->description_len);\n",
		"sec 680: a description with a line break is one no reference can carry; sticker_test's line-break check catches it",
	),
	(
		"sticker-ref-old-scheme",
		"sticker/pack.c",
		"&& memcmp(text, OLD_SCHEME, SCHEME_LEN) != 0)",
		"&& 1)",
		"sec 680: references in messages fuzzypickles already sent are fzp:sticker, and the holder kept them readable; sticker_test's fzp check catches it",
	),
	(
		"sticker-spec-path-inside",
		"sticker/pack.c",
		"\t\t\tif (!fzn_sticker_path_ok(v, n))\n\t\t\t\treturn refuse(out, err, err_cap, line, \"rendition path is empty, too long or not inside the spec's directory\");\n",
		"",
		"sec 680: an import reads the files a spec names, so a path above it reads what it should not; sticker_test's outside-the-directory check catches it",
	),
	(
		"sticker-ref-id-one-spelling",
		"sticker/pack.c",
		"\tif (!digits || *first == '0' || (p < end && *p != ' ' && *p != ':'))\n",
		"\tif (!digits || (p < end && *p != ' ' && *p != ':'))\n",
		"one sticker has two references, an id of 7 and of 07 -- sec 809",
	),
	(
		"sticker-words-one-spelling",
		"sticker/pack.c",
		"\t\t\t\tif (hi < 0 || lo < 0 || text_plain((unsigned char)(hi * 16 + lo)))\n",
		"\t\t\t\tif (hi < 0 || lo < 0)\n",
		"a sticker's words have two spellings, a byte written plain and escaped -- sec 830",
	),
	(
		"sticker-words-are-text",
		"sticker/pack.c",
		"\t\tif (!text_valid((const unsigned char *)out->text, t))\n\t\t\treturn 0;\n",
		"",
		"words no client could draw -- not UTF-8, or a control -- read as a sticker's -- sec 830",
	),
	(
		"sticker-ref-length-needed",
		"sticker/pack.c",
		"\t\tif (!digits || *first == '0' || p >= end || *p != '/')\n",
		"\t\tif (!digits || p >= end || *p != '/')\n",
		"sec 680: a fetch wants the pack's length, so an fzn reference of length 0 names a pack nobody can fetch; and since sec 809 the same check gives a length one spelling, 12 and not 012",
	),
	(
		"sticker-ref-ends-at-id",
		"sticker/pack.c",
		"\tif (p < end && *p == ':') {",
		"\tif (*p == ':') {",
		"a reference ending at its id, as one with no description does since sec 702, reads a byte past its end -- found by sticker_fuzz on its guarded page -- sec 836",
	),
	(
		"sticker-derived-id-never-0",
		"sticker/pack.c",
		"\t\te->id = id ? id : 1u;\n",
		"\t\te->id = id;\n",
		"a digest opening with eight zero bytes makes id 0, which no pack or reference takes -- sec 836",
	),
	(
		"sticker-spec-refusal-not-room",
		"sticker/pack.c",
		"\tout->count = 0;\n\treturn fail(err, cap, line, why);\n",
		"\treturn fail(err, cap, line, why);\n",
		"a spec wrong after its first sticker, read with too little room, reads as wanting room, and a caller reads it again into more for ever -- sec 836",
	),
	(
		"sticker-build-distinct-ids",
		"sticker/pack.c",
		"\t\t\tif (m->entries[i].id == m->entries[j].id)\n\t\t\t\treturn 0;\n",
		"\t\t\tif (0)\n\t\t\t\treturn 0;\n",
		"two stickers of one art take one id, and a pack of them makes every reference to either ambiguous -- sec 836",
	),
	(
		"meter-cause-looked-through",
		"node/meter.c",
		"\tif (payload[0] == FZN_CMD_CAUSE\n",
		"\tif (0 && payload[0] == FZN_CMD_CAUSE\n",
		"sec 685: the daemon wraps what it asks in a cause envelope, so a meter that does not look through it counts every asked request as other; meter_test's cause-envelope check catches it",
	),
	(
		"meter-want-root-offset",
		"node/meter.c",
		"payload[1] == FZN_MSG_WANT ? FZN_MSG_WANT_OFF_ROOT : 0u;",
		"payload[1] == FZN_MSG_WANT ? FZN_MSG_HAVE_OFF_ROOT : 0u;",
		"sec 685: a file's row is keyed by the root its request names, which a WANT carries at its own offset; meter_test's WANT-root check catches it",
	),
	(
		"meter-evicted-kept",
		"node/meter.c",
		"\t*evicted += gone;\n",
		"",
		"sec 685: an evicted row's bytes go to the family's evicted totals so get transfer stays whole; meter_test's eviction check catches it",
	),
	(
		"meter-evict-least-recent",
		"node/metric.c",
		"\t\tif (!oldest || m->rows[i].last_ms < oldest->last_ms)\n",
		"\t\tif (!oldest || m->rows[i].last_ms > oldest->last_ms)\n",
		"sec 685: a full table evicts its least recently active row, so a busy transfer keeps its row; meter_test's oldest-evicted check catches it",
	),
	(
		"meter-totals-evicted",
		"node/meter.c",
		"\t*up = m ? m->evicted_up[family] : 0u;\n",
		"\t*up = 0u;\n",
		"sec 685: get transfer's totals include evicted rows' bytes; meter_test's totals check catches it",
	),
	(
		"meter-page-room",
		"node/meter.c",
		"\tif (!n || l->at + 1u + n + 1u >= l->cap) {\n",
		"\tif (!n || l->at + 1u + n + 1u >= 2u * l->cap) {\n",
		"sec 685: a page holds only what fits one reply; past it the reply is cut and rows are lost; meter_test's page checks catch it",
	),
	(
		"meter-own-user",
		"node/meter.c",
		"\tif (origin != FZN_ORIGIN_SAME_USER)\n\t\treturn REPLY(\"denied traffic is this node's own user's\\n\");\n",
		"",
		"sec 685: who this node talks to and how much is its own user's; meter_test's other-user check catches it",
	),
	(
		"schema-flag-read",
		"state/schema.c",
		"\treturn fzn_settings_registry_flag_value_get(v) ? 1 : 0;\n",
		"\treturn 0;\n",
		"a flag reads as off whatever it says, `on` and `1` included -- secs 686, 1408",
	),
	(
		"schema-count-digit-limit",
		"state/schema.c",
		"\tif (len > digits_of(max) || !wrap(&m, value, len)\n",
		"\tif (!wrap(&m, value, len)\n",
		"a count padded past its bound's digits (\"0007\" where 255 is the most) is taken where the hand parser refused it -- secs 686, 1408",
	),
	(
		"schema-family-one-word",
		"state/schema.c",
		"\t\t\tif (!((key[j] >= 'a' && key[j] <= 'z') || (key[j] >= '0' && key[j] <= '9')))\n",
		"\t\t\tif (!((key[j] >= 'a' && key[j] <= 'z') || (key[j] >= '0' && key[j] <= '9') || key[j] == '/'))\n",
		"sec 686: a family's instance is one word, so a deeper key is somebody else's; schema_test's family check catches it",
	),
	(
		"schema-overlap-family",
		"state/schema.c",
		"\t\treturn a[la - 1u] == '/' && memcmp(a, b, la) == 0;\n",
		"\t\treturn 0;\n",
		"sec 686: an extension declaring a key inside fuzznet's family claims fuzznet's cell; schema_test's overlap and extension checks catch it",
	),
	(
		"schema-ext-claims-own",
		"node/schema.c",
		"\t\t\tif (fzn_schema_overlap(key, fzn_node_schema_own()[j].key))\n\t\t\t\treturn key;\n",
		"\t\t\tif (fzn_schema_overlap(key, fzn_node_schema_own()[j].key))\n\t\t\t\t(void)key;\n",
		"sec 686: a cell has one owner, so an extension declaring fuzznet's key must end the start; schema_test's extension check catches it",
	),
	(
		"schema-page-room",
		"node/schema.c",
		"\t\t\tif (!n || at + 1u + n + 1u >= cap) {\n",
		"\t\t\tif (!n || at + 1u + n + 1u >= 2u * cap) {\n",
		"sec 686: a page holds only what fits one reply; schema_test's page checks catch it",
	),
	(
		"settings-declared-value-checked",
		"node/settings.c",
		"\t\tif (e && (why = fzn_schema_check(e, value, value_len)) != NULL) {\n",
		"\t\tif (0 && e && (why = fzn_schema_check(e, value, value_len)) != NULL) {\n",
		"sec 686: a declared key's bad value is refused rather than journaled for its reader to ignore; apply_test's declared-value checks catch it",
	),
	(
		"settings-declared-scope-checked",
		"node/settings.c",
		"\t\tif (e && !(e->scopes & (scope == FZN_SCOPE_HOST ? FZN_SCHEMA_HOST : FZN_SCHEMA_ESTATE))) {\n",
		"\t\tif (0 && e && !(e->scopes & (scope == FZN_SCOPE_HOST ? FZN_SCHEMA_HOST : FZN_SCHEMA_ESTATE))) {\n",
		"sec 686: a cell at a scope its reader never reads is configuration that does nothing; apply_test's scope check catches it",
	),
	(
		"udp-local-port-byte-order",
		"net/udp.c",
		"\t\t*port = ntohs(((const struct sockaddr_in *)&ss)->sin_port);\n",
		"\t\t*port = ((const struct sockaddr_in *)&ss)->sin_port;\n",
		"sec 687: a port read in network order names another port, and `get node` would send a client to it; udp_test's read-back check catches it",
	),
	(
		"groups-last-admin-told-ways-out",
		"node/groups.c",
		"\t\t    && held.n_admins == 1u)\n",
		"\t\t    && held.n_admins == 2u)\n",
		"sec 688: the last admin's refused leave says what to do, where the log's bare refusal left a person with nothing to act on; groups_test's last-admin check catches it",
	),
	(
		"files-step-stale-generation",
		"node/files.c",
		"\tif (f->phase != 1 || slot >= FZN_TRANSFER_MAX_ASSIGNS || !f->out[slot].live\n\t    || f->out[slot].gen != (tag >> 8))\n",
		"\tif (f->phase != 1 || slot >= FZN_TRANSFER_MAX_ASSIGNS || !f->out[slot].live)\n",
		"sec 694: a span's answer that comes after the span was asked again lands in a slot reused for another; files_test's stepped fetch catches it taking the new span's place",
	),
	(
		"rpc-call-past-no-hours",
		"local/rpc.c",
		"\tif (p->seconds >= 3600u)\n\t\tsnprintf(lasted, sizeof lasted, \"%u:%02u:%02u\"",
		"\tif (0)\n\t\tsnprintf(lasted, sizeof lasted, \"%u:%02u:%02u\"",
		"a call past an hour is said as sixty-odd minutes; rpc_test -- sec 1575",
	),
	(
		"phone-layout-pin-untold",
		"gui/phone_layout.h",
		"\t\tQCoreApplication::sendEvent(w.data(), &same);\n",
		"\t\t(void)same;\n",
		"a layout pinned in a window that keeps its size leaves every view drawn as it was; traffic_view_test -- sec 1580",
	),
	(
		"phone-layout-pin-dangling",
		"gui/phone_layout.h",
		"\t\tif (!w)\n\t\t\tcontinue;\n\t\tQResizeEvent same",
		"\t\tQResizeEvent same",
		"a view deleted by another's resize during a pin is handed to Qt anyway, and the host crashes; traffic_view_test -- sec 1580",
	),
	(
		"attachments-received-name-unkept",
		"node/attachments.c",
		"\t(void)direction;\n\tnamed_note(a, contact, att);\n",
		"\t(void)direction;\n",
		"a received file's name is not kept, so it never enters the library by it; attachments_test -- sec 1574",
	),
	(
		"attachment-kind-case-bound",
		"messages/attachment.c",
		"\t\t\t\tc = (char)(c - 'A' + 'a');\n",
		"\t\t\t\tc = (char)(c + 0);\n",
		"a photograph named .JPG has no kind, as a phone names them; attachment_test -- sec 1574",
	),
	(
		"daemon-sent-unnamed",
		"node/daemon.c",
		"\t * while a contact fetches it, as a received file is while it comes. */\n\t(void)catalog_received(a.root);\n",
		"\t * while a contact fetches it, as a received file is while it comes. */\n",
		"a file this user sent is not in the library, so the traffic view shows its upload by its root; live_pairing h3, live_trim s0 -- sec 1576",
	),
	(
		"daemon-library-own-ignored",
		"node/daemon.c",
		"\t    || !fzn_attachments_received(&node_attachments, root, conversation, name, &name_len)\n\t    || library_own(root))\n",
		"\t    || !fzn_attachments_received(&node_attachments, root, conversation, name, &name_len))\n",
		"a file in the library, once sent, becomes an attachment its rules let go; live_trim s0 -- sec 1576",
	),
	(
		"daemon-filed-keeps-from",
		"node/daemon.c",
		"\tif (request->parsed == FZN_VERB_ADD && !(name_len == 4u && !memcmp(name, \"from\", 4u))) {\n",
		"\tif (0) {\n",
		"a sent file the person files in the library is still let go by its attachment rules; live_trim s0 -- sec 1576",
	),
	(
		"traffic-view-silent-rows-kept",
		"gui/traffic_view.cpp",
		"\t\tby_family_->clear();\n\t\tby_host_->clear();\n\t\treturn false;\n",
		"\t\treturn false;\n",
		"a node that stopped answering still shows its last rows and rates as moving; traffic_view_test -- sec 1577",
	),
	(
		"daemon-received-unnamed",
		"node/daemon.c",
		"\tput += received_claim(root, \"name\", name, name_len, capability);\n",
		"\t(void)name_len;\n",
		"a received file enters the library with no name; live_pairing h3, live_trim s0 -- sec 1574",
	),
	(
		"daemon-received-never-holder",
		"node/daemon.c",
		"\tcapability = held ? FZN_CATALOG_CAP_HOLDER : FZN_CATALOG_CAP_NONE;\n",
		"\tcapability = FZN_CATALOG_CAP_NONE;\n",
		"a received file held here is never claimed as held, so no host is its holder; live_pairing h3 -- sec 1574",
	),
	(
		"daemon-received-claims-keep",
		"node/daemon.c",
		"\t\t\t\t    && !memcmp(set[k].name, \"from\", 4u))\n",
		"\t\t\t\t    && 0)\n",
		"a received file's own claims keep it past its attachment rules for good; live_trim s -- sec 1574",
	),
	(
		"daemon-trimmed-claims-stay",
		"node/daemon.c",
		"\t * by this host's claims (sec 1574), which must not outlive its bytes. */\n\t(void)catalog_retract_own(root);\n",
		"\t * by this host's claims (sec 1574), which must not outlive its bytes. */\n",
		"a file the attachment rules removed is still claimed held, so other hosts ask this one for it; live_trim s -- sec 1574",
	),
]

# Entries known to survive for a reason rather than through a gap. Listed so
# that a clean run reads as clean: an expected survivor reported as a finding
# every time is how a report stops being read. Removing an id from here is
# how you ask the question again.
EXPECTED_SURVIVORS = {
	"manifest-sig-zero-sign",
	"authz-print-asks-the-library",
	# CANNOT BE CAUGHT BY BEHAVIOUR, and that is a fact about the two
	# expressions rather than a gap in the suite. sec 165, and it MOVED
	# with the logic in sec 199 rather than being retired.
	#
	# `fzn_authz_origin_permitted` is `origin != FZN_ORIGIN_NONE &&
	# (origins & FZN_ORIGIN_BIT(origin))`, and only the three real origins
	# are ever asked about -- so the call and the open-coded bitmask agree
	# on every input either the printer or the widget can produce. A test
	# comparing the output against the library compares a copy of the rule
	# against the rule.
	#
	# THAT IT SURVIVED THE MOVE IS THE POINT. sec 199 consolidated the
	# widget onto the printer, and the mutation is no more catchable in one
	# place than it was in the other: the uncatchability was never about
	# WHERE the code lived, it was about the two expressions being equal
	# over the reachable inputs. Consolidation fixes duplication and does
	# not turn a structural guard into a behavioural one.
	#
	# THE GUARD IS STILL REAL AND IS STRUCTURAL: there must be ONE
	# implementation of reachability, because the day the library's answer
	# grows a condition -- as it already has one for FZN_ORIGIN_NONE -- a
	# copy stops agreeing and nothing says so.
	#
	# It would become catchable if anything ever reported FZN_ORIGIN_NONE,
	# which neither deliberately does.
	# `seal-refused-build-wipes-frame` WAS HERE AND IS NOT ANY MORE, removed
	# 2026-09-05 because the harness reported it CAUGHT. Kept as a comment
	# rather than deleted, because the exemption predicted its own end and
	# getting that right is worth more than the line it saved.
	#
	# It read: prospective by the code's own measurement, not for want of a
	# test -- every SHAPE refusal returns before the capability is copied
	# in, so the wipe's reproduction cases no longer reached it -- and it
	# was kept because "the hazard returns the moment any refusal surfaces
	# after the copy".
	#
	# That is exactly what happened. `f05d977` made the AEAD seam return a
	# value, and an AEAD refusal happens AFTER the copy, so the wipe went
	# live again in the same commit that gave it something to be live for.
	# The case that catches it is that commit's own refusing-aead test.
	#
	# The lesson is the exemption's shape rather than this instance: it
	# named the condition under which it would stop being true, so the day
	# it stopped, the harness said so and nobody had to remember.
	# REDUNDANT WITH ANOTHER PROJECT'S GENERATED CODE, which is why it is
	# kept rather than deleted. `situ_view_at` bounds-checks before any
	# accessor reads, so a frame too short for the hop header is refused
	# there and this returns the same 0 either way -- measured 2026-09-03.
	# Two redundant checks inside one file have been deleted here twice, on
	# the argument that a reader should not have to work out which is
	# load-bearing; this one guards against a change in a schema compiler
	# that lives in a different repository and is not covered by this
	# tree's gates, which is a different risk and not one to trade away
	# without the holder.
	"relay-hop-header-min",
	# THE WIRING OF A FIX WHOSE LOGIC IS HELD. `fzn_peer_whole_lines` is
	# caught by peer_test; the call to it is reached only when a
	# /proc/<pid>/status read fills 8192 bytes, which no test can arrange
	# -- this process's own status file is about a tenth of that and
	# nothing here can grow it. Listed rather than omitted so the gap is a
	# recorded one: sec 55's fix is verified in its logic and unverified in
	# its placement, and those should not look the same from the table.
	"peer-linux-trim-call",
}


def make_env():
	"""The environment for the inner `make`, with the outer one's removed.

	Run from a `make sabotage` recipe this is a nested make, and MAKEFLAGS
	carries the parent's jobserver file descriptors. A sub-make that inherits
	them without having been started by make itself reports "jobserver
	unavailable" and drops to serial, which is noise in the one place the
	output has to be read carefully. MAKELEVEL goes for the same reason.
	"""
	env = dict(os.environ)
	for name in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL"):
		env.pop(name, None)
	return env


def digest_of(path):
	return hashlib.sha256(io.open(path, "rb").read()).hexdigest()


def refuse(*lines):
	for line in lines:
		sys.stderr.write("sabotage: " + line + "\n")
	raise SystemExit(2)


def dirty_files(paths):
	"""Which of `paths` git reports as modified, staged or untracked."""
	out = subprocess.run(
		["git", "-C", ROOT, "status", "--porcelain", "--"] + list(paths),
		capture_output=True, text=True, check=False)
	if out.returncode != 0:
		# A git that will not answer is a broken instrument, not a clean
		# tree, and the two arrive here identically as empty output. The
		# same reasoning as style_gate.py's discovery step.
		refuse("git will not report the status of the files to be edited.",
		       *out.stderr.strip().splitlines(),
		       "refusing rather than editing a tree whose state is unknown.")
	return [line[3:] for line in out.stdout.splitlines() if line.strip()]


# Library sources with nothing to sabotage, named with the reason. A source
# is either covered by an entry or listed here; one that is neither fails the
# gate, which is what stops the census from decaying the next time a module
# is added.
#
# The bar for this list is "no branch, no bound, no clear, no comparison" --
# not "well tested" and not "small". A module whose guards are all held
# elsewhere still gets an entry, because the table is where that fact is
# recorded.
NO_GUARDS = {
	"local/rpc_err.c": "the typed client's refusals in words: a table of strings, nothing to remove",
	"local/rpc_compat.h": "portability shims over libc calls, each one line of the platform's own",
	"version/version.c": "three accessors returning macros; nothing to remove",
	"fault/fault.c": "compiled out of every build `make test` makes (FZN_TEST_FAULTS, sec "
	                 "690), so no mutation here could be caught; its faults are shown "
	                 "taken by `make livecheck-faults` instead",
	"gui/heading_feed.cpp": "its one guard, the compass's calibration floor, is compiled only "
	                        "with Qt Sensors (FZN_SENSORS_ON, sec 1211), which no build `make "
	                        "test` makes has, so no mutation there could be caught; a phone's "
	                        "build is where it is seen",
}


def source_list():
	"""The library's own source list, from `make manifest`.

	That target is pure `echo` with no prerequisites, so this builds
	nothing and cannot recurse. `make_env` strips the parent's MAKEFLAGS
	for the reason it always does.
	"""
	try:
		out = subprocess.run(["make", "-s", "manifest"], cwd=ROOT, env=make_env(),
		                     capture_output=True, text=True, check=False)
	except OSError:
		return None
	if out.returncode != 0:
		return None
	# EVERY KIND OF SOURCE, NOT ONLY THE ONES SPELLED `source`. The manifest
	# names the crypto bindings `binding ` and the file backends `backend `,
	# each with the macro that gates it -- so a census reading only `source `
	# excluded eight files, seven of which had never been sabotaged while
	# this printed a coverage figure. `record/store_file.c` had entries
	# anyway, which is what shows the exclusion was an artifact of the word
	# rather than a decision. project.md sec 221.
	#
	# A `backend ` line carries a second field (the macro), so the path is
	# the SECOND word and not the rest of the line.
	# AND THE FRONT ENDS, which were the last kind the census could not see.
	# sec 221 widened this to `binding` and `backend`; `subsystem` was still
	# outside it, and until sec 225 those lines named one file where the tree
	# has sixteen, so widening to them would have been widening to a wrong
	# list. Both are fixed together for that reason.
	#
	# A `subsystem` line carries the gating macro as its third field, exactly
	# as `backend` does, so the path is still the SECOND word.
	want = ("source ", "binding ", "backend ", "subsystem ")
	return [l.split()[1] for l in out.stdout.splitlines() if l.startswith(want)]


def code_header_list():
	"""The installed headers that carry executable code, from the same target.

	SOME HEADERS ARE CODE, and this census could not see them. A `static
	inline` body is compiled into every consumer's translation unit, so it
	is more exposed than a `.c` rather than less -- and `record/record.h`
	holds eleven of them, every accessor of the richest format here, with
	no entry against it while a figure over "92 of 93 sources" was
	printed. project.md sec 234.

	Which headers those are is decided by READING them rather than by a
	naming convention, for sec 217's reason: a population derived from a
	convention is an enumeration wearing a derivation's clothes. The
	manifest supplies the list of headers; their contents supply which of
	them hold code.

	Returns None on the same failures `source_list` does, and for the same
	reason -- a census that cannot read its population has not passed.
	"""
	try:
		out = subprocess.run(["make", "-s", "manifest"], cwd=ROOT, env=make_env(),
		                     capture_output=True, text=True, check=False)
	except OSError:
		return None
	if out.returncode != 0:
		return None
	found = []
	for line in out.stdout.splitlines():
		if not line.startswith("header "):
			continue
		rel = line.split()[1]
		path = os.path.join(ROOT, rel)
		if not os.path.exists(path):
			return None
		text = io.open(path, encoding="utf-8").read()
		if "\nstatic inline" in text or text.startswith("static inline"):
			found.append(rel)
	return found


# EVERY ENTRY STILL NAMES EXACTLY ONE SITE.
#
# An entry whose `old` text has stopped matching is not a milder version of a
# finding -- it is an entry that reports nothing while sitting in a table that
# reads as coverage. The sweep already says so when it runs, and the whole
# problem is that it runs rarely, because it rewrites tracked files and cannot
# be part of a routine gate.
#
# Nothing here opens a compiler or writes a byte, so it can be. The check that
# would have caught 3131bc0 the same afternoon is a substring count.
#
# IT ALSO CHECKS THE SURVIVOR LIST, for the same reason in the other
# direction. An id in EXPECTED_SURVIVORS that no longer names an entry is a
# silenced verdict with nothing behind it: rename an entry and its exemption
# stays, ready to suppress a real survivor that happens to reuse the name.
def verify():
	bad = 0
	files = {rel for _, rel, _, _, _ in SABOTAGES}
	for sid, rel, old, new, _ in SABOTAGES:
		path = os.path.join(ROOT, rel)
		if not os.path.exists(path):
			print("sabotage: %s names %s, which does not exist" % (sid, rel))
			bad += 1
			continue
		seen = io.open(path, encoding="utf-8").read().count(old)
		if seen == 0:
			print("sabotage: %s matches nothing in %s" % (sid, rel))
			bad += 1
		elif seen > 1:
			print("sabotage: %s matches %d sites in %s, wanted 1 -- spell it "
			      "with enough context to name one" % (sid, seen, rel))
			bad += 1
		if old == new:
			print("sabotage: %s replaces its text with itself" % sid)
			bad += 1
	ids = {sid for sid, _, _, _, _ in SABOTAGES}
	for sid in sorted(EXPECTED_SURVIVORS):
		if sid not in ids:
			print("sabotage: %s is exempted as an expected survivor and is "
			      "not in the table" % sid)
			bad += 1
	# AND EVERY LIBRARY SOURCE IS EITHER COVERED OR EXCLUDED ON PURPOSE.
	#
	# The table grew by shape for its first four batches and a census found
	# seven unheld guards in the fifteen sources it had never touched
	# (project.md sec 53). Nothing stopped that gap reopening: a module
	# added tomorrow joins the build, the suite and the style gate, and
	# this table would not notice. Now it does.
	#
	# A FAILURE TO READ THE SOURCE LIST IS A FAILURE, not a skip. A
	# coverage check that quietly checks nothing reports success exactly as
	# loudly as a real pass, which is the shape this tree keeps meeting.
	srcs = source_list()
	if srcs is None:
		print("sabotage: `make manifest` could not be read, so coverage was "
		      "NOT checked -- this is a failure rather than a skip, because a "
		      "coverage check over an empty list passes")
		bad += 1
	else:
		for src in srcs:
			if src not in files and src not in NO_GUARDS:
				print("sabotage: %s has no entry and is not listed as "
				      "guard-free" % src)
				bad += 1
	# AND THE HEADERS THAT ARE CODE, on the same terms.
	hdrs = code_header_list()
	if hdrs is None:
		print("sabotage: the header list could not be read, so header "
		      "coverage was NOT checked -- a failure rather than a skip, for "
		      "the reason above")
		bad += 1
		hdrs = []
	else:
		for hdr in hdrs:
			if hdr not in files and hdr not in NO_GUARDS:
				print("sabotage: %s carries inline bodies, has no entry and "
				      "is not listed as guard-free" % hdr)
				bad += 1

	if srcs is not None:
		for src in sorted(NO_GUARDS):
			if src not in srcs and src not in hdrs:
				print("sabotage: %s is listed as guard-free and is not a "
				      "library source or a header carrying code" % src)
				bad += 1

	if bad:
		print("sabotage: %d problem(s). A stale entry reports a guard as "
		      "defended without testing it; an uncovered source reports a "
		      "module as swept when nothing swept it." % bad)
		return 2
	# THE REPORT NAMES THE WHOLE POPULATION, because a figure that describes
	# a narrower one is how the headers went unnoticed: this line said "92 of
	# 93 sources" while `record/record.h` had never been touched. A count
	# that does not name its denominator is the same shape as a gate over an
	# empty list.
	print("sabotage: %d entries over %d of %d library, binding, backend and "
	      "front-end sources and %d of %d headers carrying inline bodies, "
	      "each naming exactly one site (nothing was built or changed)"
	      % (len(SABOTAGES), len(srcs) - len(NO_GUARDS), len(srcs),
	         len([h for h in hdrs if h not in NO_GUARDS]), len(hdrs)))
	return 0


def main(argv):
	ap = argparse.ArgumentParser(
		description="break one guard at a time and rebuild through make test")
	ap.add_argument("--list", action="store_true",
	                help="print the entries and exit, running nothing")
	ap.add_argument("--only", metavar="ID", action="append",
	                help="run only this entry; repeatable. Controls are "
	                     "always added, since a run without them proves "
	                     "nothing")
	ap.add_argument("--timeout", type=int, default=TIMEOUT, metavar="SECONDS",
	                help="ceiling on one `make test` (default %d)" % TIMEOUT)
	# READ-ONLY, BUILDS NOTHING, AND THAT IS WHY `make style` CAN CALL IT.
	# The full sweep rewrites tracked files, so it is deliberately outside
	# `make check` and gets run when somebody remembers. That left a stale
	# pattern undetected for two days -- see project.md sec 52. Everything
	# needed to notice it was a substring count.
	ap.add_argument("--verify", action="store_true",
	                help="check every entry still names exactly one site, "
	                     "without mutating or building anything")
	# ONE-OFF MUTATIONS BELONG HERE TOO, and this argument exists because
	# they were repeatedly written by hand instead. Exploring "is this
	# constant pinned by anything?" is the same operation as an entry in
	# the table -- clean tree, mutation asserted to land, process group
	# killed on a timeout, restore verified, the verdict distinguishing a
	# failed build from a failed test -- and every one of those disciplines
	# was got wrong at least once in the hand-written version. Three probes
	# reported catches they had not earned. See project.md sec 45.
	ap.add_argument("--probe", nargs=3, metavar=("FILE", "OLD", "NEW"),
	                help="run ONE mutation not in the table and report it, "
	                     "then restore. For asking whether something is "
	                     "pinned before deciding to pin it")
	args = ap.parse_args(argv)

	if args.list:
		for sid, rel, _, _, why in SABOTAGES:
			mark = " (expected survivor)" if sid in EXPECTED_SURVIVORS else ""
			print("%-24s %-22s %s%s" % (sid, rel, why, mark))
		return 0

	if args.verify:
		return verify()

	chosen = SABOTAGES
	if args.probe:
		if args.only:
			refuse("--probe runs one mutation of its own; --only selects "
			       "from the table. Use one or the other.")
		rel, old_text, new_text = args.probe
		if old_text == new_text:
			refuse("--probe was given the same text twice, so the mutation "
			       "cannot land and the run would prove nothing.")
		# NO CONTROL IS AVAILABLE for a one-off, and that is a real
		# limitation rather than an oversight: the table's controls prove
		# the suite can fail at all, and a probe borrows no such proof. So
		# a SURVIVED here is weaker evidence than a SURVIVED below, and
		# saying so is cheaper than someone assuming otherwise.
		chosen = [("PROBE", rel, old_text, new_text, "one-off probe")]
	elif args.only:
		wanted = set(args.only) | {s[0] for s in SABOTAGES
		                           if s[0].startswith("CONTROL")}
		unknown = set(args.only) - {s[0] for s in SABOTAGES}
		if unknown:
			refuse("no such entry: " + ", ".join(sorted(unknown)))
		chosen = [s for s in SABOTAGES if s[0] in wanted]

	touched = sorted({rel for _, rel, _, _, _ in chosen})

	# The tree has to be clean in the files about to be rewritten. More than
	# one session works in these trees, and a file that is dirty is somebody
	# else's work in progress until proven otherwise.
	dirty = dirty_files(touched)
	if dirty:
		refuse("these files have uncommitted changes:", *["  " + d for d in dirty],
		       "this rewrites them in place and restores from memory, so a",
		       "hard kill leaves `git checkout` as the recovery -- which would",
		       "discard whatever is uncommitted. Commit or stash first.")

	pristine = {rel: io.open(os.path.join(ROOT, rel), encoding="utf-8").read()
	            for rel in touched}
	digests = {rel: digest_of(os.path.join(ROOT, rel)) for rel in touched}

	def restore_all():
		for rel, text in pristine.items():
			io.open(os.path.join(ROOT, rel), "w", encoding="utf-8").write(text)

	def on_signal(signum, frame):
		# A restore that only runs on the happy path is not a restore. The
		# suite is the long part of every iteration, so an interrupt almost
		# always arrives with a file mutated.
		del frame
		restore_all()
		sys.stderr.write("\nsabotage: signal %d -- files restored\n" % signum)
		raise SystemExit(130)

	signal.signal(signal.SIGINT, on_signal)
	signal.signal(signal.SIGTERM, on_signal)

	results = []
	try:
		for sid, rel, old, new, why in chosen:
			path = os.path.join(ROOT, rel)
			text = pristine[rel]
			seen = text.count(old)
			if seen != 1:
				print("%-24s PATTERN-MISS (%d matches), not run" % (sid, seen),
				      flush=True)
				results.append((sid, "PATTERN", why))
				continue
			io.open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
			if digest_of(path) == digests[rel]:
				restore_all()
				refuse("%s: the file did not change on disk." % sid,
				       "a mutation that did not apply looks exactly like a",
				       "guard nothing catches, so this stops instead.")
			# A SABOTAGE THAT HANGS IS A THIRD ANSWER, not a crash. Removing
			# record/sync.c's clear_plan made `make test` run past half an
			# hour: the suite consumed a plan full of the caller's bytes and
			# looped on a count that was never zeroed. Letting TimeoutExpired
			# propagate lost every entry after it and printed a traceback
			# where a result belonged -- so it is caught, reported as HUNG,
			# and the sweep carries on.
			#
			# It is deliberately NOT folded into CAUGHT. A hang does stop a
			# green suite, but as a detection it is the worst kind: it names
			# nothing, it costs the whole timeout, and in CI it looks like
			# infrastructure rather than a fault. A guard whose absence hangs
			# the suite wants a test that fails fast, and calling that CAUGHT
			# would retire the question.
			#
			# AND THE TIMEOUT KILLS THE PROCESS GROUP, not the `make` it
			# started. subprocess's own timeout signals the direct child
			# only, so the recipe's `for t in ...; do $t; done` shell and
			# whichever test binary is looping are reparented to init and go
			# on running. Measured: one hang left a shell loop alive for 34
			# minutes, found by `ps --ppid 1` afterwards and not by anything
			# in the run. running-code.md is about exactly this -- a bound
			# that stops the supervisor while the work continues is worse
			# than no bound, because it converts a runaway into an invisible
			# one. start_new_session puts make in its own group; killpg takes
			# the whole tree.
			run = None
			proc = subprocess.Popen(["make", "test"], cwd=ROOT,
			                        env=make_env(), stdout=subprocess.PIPE,
			                        stderr=subprocess.STDOUT, text=True,
			                        start_new_session=True)
			try:
				out, _ = proc.communicate(timeout=args.timeout)
				run = subprocess.CompletedProcess(proc.args, proc.returncode,
			                                          out, "")
			except subprocess.TimeoutExpired:
				try:
					os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
				except (ProcessLookupError, PermissionError):
					proc.kill()
				proc.wait()
			io.open(path, "w", encoding="utf-8").write(text)
			if digest_of(path) != digests[rel]:
				refuse("%s: restore did not reproduce the original." % rel)
			if run is None:
				results.append((sid, "HUNG", why))
				print("%-24s %-9s make test did not finish in %ds"
				      % (sid, "HUNG", args.timeout), flush=True)
				continue
			# WHICH KIND OF CAUGHT, because they are not the same
			# evidence and a non-zero exit does not distinguish them.
			#
			# A FAILED BUILD EXITS NON-ZERO EXACTLY AS A FAILING TEST
			# DOES. This cost a wrong result: `fzn_put_be64` was swapped
			# for `fzn_put_le64` to check that blob's index encoding was
			# pinned, the run came back non-zero, and it was recorded as
			# CAUGHT. `fzn_put_le64` does not exist in this library. The
			# mutation was a compile error and the probe had tested
			# nothing -- see project.md sec 45.
			#
			# A STATIC ASSERTION IS THE OPPOSITE CASE and also does not
			# build. Since the layout entries are held by
			# `_Static_assert`, refusing to compile IS the guard working,
			# and it is the loudest, cheapest form available. So the two
			# must be told apart rather than both called "did not build":
			# an assertion firing is a catch, any other compile error
			# means the entry stopped being evidence and needs fixing.
			out = run.stdout or ""
			asserts = [ln for ln in out.splitlines()
			           if "static assertion failed" in ln]
			errors = [ln for ln in out.splitlines()
			          if "error:" in ln and "static assertion" not in ln]
			named = [ln for ln in out.splitlines()
			         if "FAIL" in ln and "deliberate" not in ln]
			# A SUITE THAT NEVER RAN fails `make test` as a caught guard
			# does. Measured 2026-10-23 in a scratch copy: a test binary's
			# link was killed half-way, make kept the empty file as
			# current, and every probe after it -- 22 of them -- exited
			# non-zero at `Permission denied` and read CAUGHT, with no
			# check named. The controls could not see it: they fail too.
			# So the shell saying it could not run a program is its own
			# verdict, and a control that meets it is not caught.
			unrun = [ln for ln in out.splitlines()
			         if ln.startswith("/bin/sh") and ("Permission denied" in ln
			                                          or "not found" in ln
			                                          or "No such file" in ln)]
			if run.returncode == 0:
				verdict, detail = "SURVIVED", ""
			elif unrun:
				verdict = "NOT-RUN"
				detail = unrun[0].strip()[-70:]
			elif asserts:
				verdict = "CAUGHT"
				detail = asserts[0].split("failed:", 1)[-1].strip()[:70]
			elif errors:
				verdict = "NOT-BUILT"
				detail = errors[0].strip()[-70:]
			else:
				verdict = "CAUGHT"
				# PREFER A FAILURE FROM THE SABOTAGED MODULE'S OWN
				# SUITE, because which line is shown was otherwise a
				# fact about RUN ORDER rather than about coverage.
				#
				# `named[-1]` is the last suite to fail, and the last
				# suite to run is arbitrary with respect to the file
				# that was broken. Measured 2026-09-06: breaking
				# `trust/trust.c` reported a failure from
				# `persist_test.c`, which reads as though trust's own
				# suite did not hold its own guard -- and it does, and
				# is the first to say so. The report sent a reader to
				# the wrong file.
				#
				# So it shows a line from a suite under the same
				# top-level directory as the sabotaged source when
				# there is one. When there is NOT, the line shown is
				# still another module's, and that is informative
				# rather than misleading: it says no test in this
				# module's own suite caught it, which is a gap worth
				# seeing.
				#
				# THREE RUNGS, BECAUSE THE PARAGRAPH ABOVE DESCRIBED
				# A DIRECTORY AND THE CODE MATCHED A STEM. That gap
				# cost a real report on 2026-09-06: breaking a guard
				# in `catalog/catalog.c` is caught by
				# `catalog/test/sweep_test.c`, whose stem is not
				# `catalog_test.c`, so the same-stem rung missed and
				# the fallback showed the LAST failure anywhere --
				# three lines below the assertion written for the
				# guard. The comment had said "same directory" all
				# along; only the code disagreed.
				#
				#   1. the suite named for the file, by this tree's
				#      convention that `<dir>/<stem>.c` is covered by
				#      `<dir>/test/<stem>_test.c`
				#   2. any suite under the same `<dir>/test/`, which
				#      is what the paragraph above always meant
				#   3. the FIRST failure anywhere, not the last: a
				#      run's first refusal is nearer the cause than
				#      its last, and both are arbitrary with respect
				#      to the broken file
				stem = os.path.basename(rel)[:-2] + "_test.c"
				mine = [ln for ln in named if stem in ln]
				if not mine:
					here = os.path.join(os.path.dirname(rel), "test")
					siblings = [f for f in os.listdir(here)
					            if f.endswith("_test.c")] \
						if os.path.isdir(here) else []
					mine = [ln for ln in named
					        if any(sib in ln for sib in siblings)]
				detail = (mine[0] if mine else named[0]).strip()[:70] if named else ""
			results.append((sid, verdict, detail or why))
			print("%-24s %-9s %s" % (sid, verdict, detail), flush=True)
	finally:
		restore_all()
		for rel in touched:
			if digest_of(os.path.join(ROOT, rel)) != digests[rel]:
				sys.stderr.write("sabotage: %s NOT RESTORED\n" % rel)
				return 2

	if args.probe:
		verdict = results[0][1] if results else "PATTERN"
		print("\nsabotage: probe %s." % verdict)
		if verdict == "SURVIVED":
			print("sabotage: nothing in the suite noticed. NOTE that a probe")
			print("sabotage: runs no control, so this says the suite did not")
			print("sabotage: fail -- not that it could have.")
		return 0 if verdict in ("CAUGHT", "SURVIVED") else 2

	controls = [r for r in results if r[0].startswith("CONTROL")]
	if not controls or any(v != "CAUGHT" for _, v, _ in controls):
		refuse("a control was not caught, so nothing above means anything.",
		       "the suite or the build is not running what it appears to be.")

	missed = [r for r in results if r[1] == "PATTERN"]
	if missed:
		refuse("%d pattern(s) matched nothing, so the sweep is incomplete."
		       % len(missed),
		       "a stale pattern reports a guard as defended without testing it.")

	# A MUTATION THAT DID NOT COMPILE TESTED NOTHING, and it is the same
	# failure as a stale pattern one step later: the entry looks like a
	# result and is not one. Refused rather than reported, because a sweep
	# that prints CAUGHT beside an entry it never ran is worse than a sweep
	# that stops -- see `evidence.md` on a gate that inspected nothing.
	broken = [(sid, why) for sid, verdict, why in results
	          if verdict == "NOT-BUILT"]
	if broken:
		refuse("%d entr(y/ies) failed to COMPILE rather than to test:"
		       % len(broken),
		       *["  %s: %s" % (sid, why) for sid, why in broken],
		       "a build that fails exits non-zero exactly as a failing test",
		       "does, so this would otherwise have been reported as CAUGHT.",
		       "fix the mutation so it compiles, or the entry proves nothing.")

	hung = [(sid, why) for sid, verdict, why in results if verdict == "HUNG"]
	for sid, why in hung:
		print("\nsabotage: %s HUNG the suite rather than failing it." % sid)
		print("sabotage: the guard is load-bearing and its absence is not")
		print("sabotage: diagnosable -- it wants a test that fails fast. %s" % why)
	surprises = [(sid, why) for sid, verdict, why in results
	             if verdict == "SURVIVED" and sid not in EXPECTED_SURVIVORS]
	unexpected_catch = [sid for sid, verdict, _ in results
	                    if verdict == "CAUGHT" and sid in EXPECTED_SURVIVORS]
	for sid in unexpected_catch:
		print("\nsabotage: %s is listed as an expected survivor and was "
		      "CAUGHT." % sid)
		print("sabotage: something now tests it -- take it off the list.")
	if not surprises and not hung:
		print("\nsabotage: every guard is held to account by something.")
		return 0
	if not surprises:
		return 1
	print("\nsabotage: %d guard(s) nothing noticed:" % len(surprises))
	for sid, why in surprises:
		print("   %s: %s" % (sid, why))
	return 1


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
