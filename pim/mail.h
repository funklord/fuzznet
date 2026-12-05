/*
 * A MAIL MESSAGE READ, project.md sec 1635: step 6 of sec 1616's plan, the
 * reading half of mail storage. An RFC 5322 message -- as a file holds it,
 * CRLF or LF -- is asked for its headers (unfolded, RFC 2047's encoded
 * words decoded), its Message-ID (the key that merges copies of one
 * message), its date as UTC, and its text: the MIME tree (RFC 2045-2046)
 * walked to the first text/plain part not an attachment, its transfer
 * encoding (quoted-printable, base64) undone and its charset (UTF-8,
 * US-ASCII, ISO-8859-1, Windows-1252) made UTF-8.
 *
 * It reads; it never trusts. Every length is bounded by the message's own,
 * a MIME tree deeper than FZN_MAIL_DEPTH_MAX is not walked further, and
 * nothing is allocated.
 */
#ifndef FZN_PIM_MAIL_H
#define FZN_PIM_MAIL_H

#include <stddef.h>
#include <stdint.h>

/* MIME PARTS NESTED at most this deep: a message is a few levels, and a
 * deeper one is built to make a reader recurse. */
#define FZN_MAIL_DEPTH_MAX 8u

/* WHERE THE HEADERS END: the offset of the body (past the empty line), or
 * `len` for a message with no body. */
size_t fzn_mail_body_at(const uint8_t *msg, size_t len);

/* THE `index`-TH HEADER NAMED `name` (any case) of the `len` bytes of
 * headers at `head`, unfolded -- its continuation lines joined, the CR LF
 * and the leading white space that folded it taken out -- into `out`
 * (`cap`), raw: 1 with `*out_len`, or 0 for none or no room. */
int fzn_mail_header(const uint8_t *head, size_t len, const char *name, size_t index, char *out, size_t cap,
                    size_t *out_len);

/* READ BY THE CLIENT THAT KEPT IT, sec 1694: its `Status:` header holds
 * `R`, as an mbox mail client writes one (mutt writes `RO` for a message
 * read, `O` for one only seen), or Thunderbird's `X-Mozilla-Status`, four
 * hex digits of its flags, has Read (0x0001) set. 1 or 0. */
int fzn_mail_seen(const uint8_t *msg, size_t len);

/* FLAGGED BY THE CLIENT THAT KEPT IT, sec 1698: `X-Status:` holds `F`, as
 * mutt writes it, or Thunderbird's `X-Mozilla-Status` has Marked (0x0004)
 * set. 1 or 0. */
int fzn_mail_flagged(const uint8_t *msg, size_t len);

/* RFC 2047's ENCODED WORDS in a header's value -- `=?utf-8?Q?...?=`,
 * `=?iso-8859-1?B?...?=` -- decoded to UTF-8, the white space between two
 * adjacent ones dropped as the RFC says. A word in a charset not read here
 * is left as written. 1 with `*out_len`, or 0 for no room. */
int fzn_mail_words(const char *in, size_t len, char *out, size_t cap, size_t *out_len);

/* THE MESSAGE-ID, its angle brackets taken off: 1, or 0 for none. */
int fzn_mail_message_id(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len);

/* A MAIL's PLACE IN A CONVERSATION, sec 1662 (RFC 5322 3.6.4): its own
 * Message-ID and the ids it answers, each as a 64-bit hash of the id
 * inside its brackets (never 0). `*self` is 0 where it has no Message-ID.
 * `refs` takes References' ids in order, oldest first, and In-Reply-To's
 * after them where References does not end with it -- the last `cap` of
 * them where there are more, the nearest being the ones that matter.
 * `*n` says how many. */
#define FZN_MAIL_THREAD_REFS 16u
void fzn_mail_thread_ids(const uint8_t *msg, size_t len, uint64_t *self, uint64_t *refs, size_t cap, size_t *n);

/* THE DATE, RFC 5322's date-time (`Tue, 3 Dec 2026 09:15:00 +0100`, the
 * day's name optional, obsolete zone names read), as seconds since 1970
 * UTC: 1, or 0 for none or one that does not read. */
int fzn_mail_date(const uint8_t *msg, size_t len, int64_t *utc);

/* THE TEXT a person reads, as UTF-8: 1 with `*out_len`, or 0 for a
 * message with no text/plain part, or one whose text does not fit. */
int fzn_mail_text(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len);

/* A PART SET ASIDE, sec 1640: its body exactly as it came (still in its
 * transfer encoding) to keep, and the name it is kept by -- the caller's
 * words, a file reference in hex say -- written to `name` (`cap`). 1, or 0
 * to refuse, which refuses the split. */
typedef int (*fzn_mail_keep_fn)(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap,
                                size_t *name_len);

/* THE MESSAGE WITH ITS ATTACHMENTS SET ASIDE, sec 1640, for a message past
 * what one note holds: every leaf part but a text/plain one that is no
 * attachment -- files, images, an HTML alternative -- has its body handed
 * to `keep`, and in the message written to `out` (`cap`) keeps its headers,
 * gains `X-Fuzznet-Part: NAME` after them, and has an empty body. The
 * rest, and every boundary, byte for byte. A message that is one part is
 * not split. 1 with `*out_len` and the parts set aside in `*parts`, or 0
 * for no room, a part refused, or a tree past FZN_MAIL_DEPTH_MAX. */
int fzn_mail_split(const uint8_t *msg, size_t len, fzn_mail_keep_fn keep, void *ctx, uint8_t *out, size_t cap,
                   size_t *out_len, size_t *parts);

/* A PART FETCHED BACK by its name: 1 with its body in `out` (`cap`), or 0. */
typedef int (*fzn_mail_fetch_fn)(void *ctx, const char *name, size_t name_len, uint8_t *out, size_t cap,
                                 size_t *len);

/* AND BACK: every part carrying `X-Fuzznet-Part` given its body again,
 * fetched by its name, the header taken out -- the message as it came,
 * byte for byte. 1 with `*out_len`, or 0 for no room or a part not
 * fetched. */
int fzn_mail_join(const uint8_t *msg, size_t len, fzn_mail_fetch_fn fetch, void *ctx, uint8_t *out, size_t cap,
                  size_t *out_len);

/* HOW MANY PARTS NAME ONE SET ASIDE: a message as it came names none,
 * since the header is this library's; one that does was not split here,
 * and is refused rather than joined (sec 1640). */
size_t fzn_mail_parts_named(const uint8_t *msg, size_t len);

/* EACH NAME a part is kept by, to `fn` -- what keeps the parts' files from
 * being collected while the mail is held (sec 1640). How many. */
typedef void (*fzn_mail_part_name_fn)(void *ctx, const char *name, size_t name_len);
size_t fzn_mail_parts_each(const uint8_t *msg, size_t len, fzn_mail_part_name_fn fn, void *ctx);

/* ---- attachments, sec 1643 ---------------------------------------------- */

/* A SIZE NOT KNOWN without the part's file: a part set aside. */
#define FZN_MAIL_SIZE_UNKNOWN ((size_t)-1)

/* ONE ATTACHMENT of a message: a leaf part that is a file to a reader --
 * marked `attachment`, or carrying a file name, or of a type not text --
 * an image, a PDF, a forwarded message. The text and an HTML
 * alternative without a name are not. */
typedef struct fzn_mail_attachment {
	size_t index;          /* 0, 1, ... in the order the message holds them */
	const char *name;      /* the file name as UTF-8 -- RFC 2231 or 2047 */
	size_t name_len;       /* decoded, any directory taken off -- or 0 */
	const char *type;      /* `image/jpeg`, lowered, NUL-ended */
	const char *encoding;  /* `base64`, lowered, NUL-ended; "" for none */
	const uint8_t *body;   /* in place, still encoded; NULL when set aside */
	size_t body_len;
	const char *part;      /* the name it is kept by when set aside (sec */
	size_t part_len;       /* 1640), else NULL and 0 */
	size_t size;           /* decoded; FZN_MAIL_SIZE_UNKNOWN when set aside
	                        * or in an encoding not undone here */
} fzn_mail_attachment_t;

/* 1 to go on, 0 to stop the walk. The pointers last for the call. */
typedef int (*fzn_mail_attachment_fn)(void *ctx, const fzn_mail_attachment_t *a);

/* EACH ATTACHMENT, walking the MIME tree fzn_mail_text walks: how many were
 * handed to `fn` (which may be NULL, to count them). */
size_t fzn_mail_attachments_each(const uint8_t *msg, size_t len, fzn_mail_attachment_fn fn, void *ctx);

/* A PART's TRANSFER ENCODING UNDONE: `encoding` as the walk gives it --
 * base64, quoted-printable, or none (7bit, 8bit, binary, ""). The bytes
 * written to `out` (`cap`), or with `out` NULL only counted; (size_t)-1
 * for no room or an encoding not read here. Never longer than `len`. */
size_t fzn_mail_decode(const uint8_t *body, size_t len, const char *encoding, uint8_t *out, size_t cap);

/* A WRITE of `len` bytes: 1, or 0 to stop -- the caller's file, say. */
typedef int (*fzn_mail_write_fn)(void *ctx, const uint8_t *bytes, size_t len);

/* ONE MESSAGE AS AN MBOX ENTRY, sec 1655: the mboxrd form, the inverse of
 * what fzn_notes_import_mail reads. A `From SENDER DATE` line -- SENDER its
 * Return-Path, else its From's address, else MAILER-DAEMON; DATE its Date
 * in UTC, else `when` -- then the message, each line opening `From `,
 * `>From `, `>>From `... given one more `>`, ended in its own line ending
 * if it was not, then an empty line in that same ending. So each entry
 * reads back as the bytes it was written from, a message that did not end
 * its last line aside. 1, or 0 where `fn` stopped. */
int fzn_mail_mboxrd(const uint8_t *msg, size_t len, int64_t when, fzn_mail_write_fn fn, void *ctx);

#endif /* FZN_PIM_MAIL_H */
