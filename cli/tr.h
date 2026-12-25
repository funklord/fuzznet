/* tolk's tr() for C.
 *
 * Text a user is likely to want in their own language is marked where it
 * is written (working-practice.md, *Mark text for translation as you
 * write*), and tolk extracts what is marked.
 *
 *     printf(tr("%d files copied\n"), n);
 *     menu_add(tr_disambiguated("Open", "a file, not a door"));
 *     LOG(log, "net", WARN, 0, tr_noop("link down"));
 *
 * - tr(text): translated where the program shows it.
 * - tr_disambiguated(text, disambiguation): the same, where one text needs
 *   two translations -- the disambiguation is for the translator, never
 *   shown.
 * - tr_noop(text): marked for the translator but kept in the source
 *   language here, translated only when displayed -- what a log entry
 *   needs, which may be read on another machine in another language.
 *
 * TWO BUILDS. By default these are stand-ins that return their text and
 * cost nothing: inline functions the compiler folds away. Built with
 * TOLK_LOOKUP defined, and tr.c linked, they look the text up in the
 * catalogue the program installed -- one `tolk compile` wrote from a .ts:
 *
 *     extern const struct tolk_catalogue tolk_catalogue_sv;
 *     tolk_install(&tolk_catalogue_sv);
 *
 * and return the text itself when none is installed, or it has no
 * translation there.
 *
 * THE CONTEXT is the file, as tolk extract records it: a call passes
 * __FILE__, and the lookup matches it to the catalogue's context by path,
 * ignoring the extension and whatever leading directories one has and the
 * other lacks -- "../src/net/link.c" finds "net/link". A file that names
 * its own context defines TR_CONTEXT before including this header:
 *
 *     #define TR_CONTEXT "printing"
 *     #include "tr.h"
 *
 * Defined after it, the compiler warns that TR_CONTEXT is redefined.
 *
 * THE TEXT IS A FORMAT AND STAYS ONE: C translates strings only, for now,
 * and the caller formats. ISO printf has no numbered placeholders, so a
 * translation keeps the source's placeholders in their order; tolk refuses
 * one that does not, in check and in compile, and format_arg has the
 * compiler check a call such as printf(tr("%d files"), n) against the
 * literal, as gettext's do.
 *
 * Function-like macros: a macro replaces `tr` only where `(` follows, so a
 * variable named tr -- fuzznet has one -- is left alone, and the function
 * underneath carries the attribute a macro cannot.
 */

#ifndef TOLK_TR_H
#define TOLK_TR_H

#include <stddef.h>

#if defined(__GNUC__)
#define TOLK_FORMAT_ARG(n) __attribute__((format_arg(n)))
#else
#define TOLK_FORMAT_ARG(n)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* One translated message. A catalogue's messages are sorted by source,
 * then context, then disambiguation, in strcmp's order -- what tolk
 * compile writes -- and the lookup searches them by halves. */
struct tolk_message {
	const char *context;
	const char *source;
	const char *disambiguation; /* "" where there is none */
	const char *translation;
};

struct tolk_catalogue {
	const char *language;
	size_t count;
	const struct tolk_message *messages;
};

#ifdef TOLK_LOOKUP

#ifndef TR_CONTEXT
#define TR_CONTEXT __FILE__
#endif

/* Install a catalogue, or NULL to show the source text again. A plain
 * pointer store: install before the threads that call tr start. */
void tolk_install(const struct tolk_catalogue *catalogue);
const struct tolk_catalogue *tolk_installed(void);

/* The translation of `text` in `context`, or `text` itself. */
const char *tolk_lookup(const char *context, const char *text,
                        const char *disambiguation) TOLK_FORMAT_ARG(2);

#define tr(text) tolk_lookup(TR_CONTEXT, text, NULL)
#define tr_disambiguated(text, disambiguation) tolk_lookup(TR_CONTEXT, text, disambiguation)

#else /* the stand-ins */

static inline const char *tolk_tr(const char *text) TOLK_FORMAT_ARG(1);
static inline const char *tolk_tr(const char *text)
{
	return text;
}

static inline const char *tolk_tr_disambiguated(const char *text,
                                                const char *disambiguation)
                                                TOLK_FORMAT_ARG(1);
static inline const char *tolk_tr_disambiguated(const char *text,
                                                const char *disambiguation)
{
	(void)disambiguation;
	return text;
}

#define tr(text) tolk_tr(text)
#define tr_disambiguated(text, disambiguation) tolk_tr_disambiguated(text, disambiguation)

#endif /* TOLK_LOOKUP */

#define tr_noop(text) (text)

#ifdef __cplusplus
}
#endif

#endif /* TOLK_TR_H */
