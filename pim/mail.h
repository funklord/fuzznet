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

/* RFC 2047's ENCODED WORDS in a header's value -- `=?utf-8?Q?...?=`,
 * `=?iso-8859-1?B?...?=` -- decoded to UTF-8, the white space between two
 * adjacent ones dropped as the RFC says. A word in a charset not read here
 * is left as written. 1 with `*out_len`, or 0 for no room. */
int fzn_mail_words(const char *in, size_t len, char *out, size_t cap, size_t *out_len);

/* THE MESSAGE-ID, its angle brackets taken off: 1, or 0 for none. */
int fzn_mail_message_id(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len);

/* THE DATE, RFC 5322's date-time (`Tue, 3 Dec 2026 09:15:00 +0100`, the
 * day's name optional, obsolete zone names read), as seconds since 1970
 * UTC: 1, or 0 for none or one that does not read. */
int fzn_mail_date(const uint8_t *msg, size_t len, int64_t *utc);

/* THE TEXT a person reads, as UTF-8: 1 with `*out_len`, or 0 for a
 * message with no text/plain part, or one whose text does not fit. */
int fzn_mail_text(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len);

#endif /* FZN_PIM_MAIL_H */
