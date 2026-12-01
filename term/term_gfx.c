/* term_gfx.h, sec 1584: moved from fuzzypickles' tui/ (to its 714b0f51). */
#include "term_gfx.h"

#include <poll.h>
#include <string.h>
#include <unistd.h>

/*
 * One batched query, in the order the replies are expected back, with Primary
 * Device Attributes last as the fence. Batched rather than probed in
 * sequence for the reason fuzzypickles' keys.c gives: four sequential probes would cost
 * four round trips before the first frame, and over ssh that is the whole of
 * a noticeable startup delay.
 *
 *   ESC _ G i=31,s=1,v=1,a=q,t=d,f=24;AAAA ESC \
 *       The kitty graphics protocol's own "can you hear me" -- a query
 *       action carrying one 24-bit pixel of direct data. A terminal that
 *       does not implement it ignores the APC string entirely, which is what
 *       makes this safe to send blind.
 *
 *   ESC P + q 524742 ; 5463 ESC \
 *       XTGETTCAP for the "RGB" and "Tc" terminfo capabilities, hex-encoded,
 *       which is how a terminal is asked whether it means direct colour
 *       rather than a 256-entry palette. Asked rather than taken from
 *       $COLORTERM because that variable is inherited across ssh and su and
 *       is routinely wrong in both directions.
 *
 *   ESC [ 16 t
 *       Cell size in pixels. Needed to keep a sticker's aspect ratio: a
 *       half-block pixel is one cell wide and half a cell tall, and treating
 *       that as square squashes every picture on a terminal whose cells are
 *       not 1:2.
 *
 *   ESC ] 11 ; ? ESC \
 *       The background colour, which the tiers below kitty need because they
 *       composite the sticker's alpha against it themselves.
 *
 *   ESC [ c
 *       Device attributes. Doubles as the sixel probe -- attribute 4 in the
 *       reply is what "I speak sixel" has meant since the VT240 -- and as
 *       the fence that says the terminal has finished answering.
 */
static const char GFX_QUERY[] = "\033_Gi=31,s=1,v=1,a=q,t=d,f=24;AAAA\033\\"
                                "\033P+q524742;5463\033\\"
                                "\033]11;?\033\\"
                                "\033[16t"
                                "\033[c";

static ssize_t write_all(int fd, const char *buf, size_t n) {
	size_t off = 0;
	while (off < n) {
		ssize_t w = write(fd, buf + off, n - off);
		if (w <= 0) return -1;
		off += (size_t)w;
	}
	return (ssize_t)off;
}

/* Reads a decimal run at *i, advancing it. Returns -1 when there are no
 * digits, which is what separates "parameter absent" from "parameter 0". */
static int scan_uint(const unsigned char *buf, size_t len, size_t *i) {
	unsigned long v = 0;
	int digits = 0;
	while (*i < len && buf[*i] >= '0' && buf[*i] <= '9') {
		if (v < 1000000) v = v * 10 + (unsigned long)(buf[*i] - '0');
		(*i)++;
		digits++;
	}
	return digits ? (int)v : -1;
}

/*
 * The kitty graphics reply, ESC _ G <key=value pairs> ; <status> ESC \.
 *
 * A terminal that implements the protocol answers "OK" to a query action;
 * one that implements it but refused this particular image answers an
 * error code instead. Both mean the protocol is there, which is the question
 * being asked -- but only OK is accepted, because a terminal that cannot
 * even take a 1x1 direct-transmission pixel is not one to send a sticker to.
 */
static int find_kitty_gfx(const unsigned char *buf, size_t len) {
	for (size_t i = 0; i + 3 < len; i++) {
		if (buf[i] != 0x1b || buf[i + 1] != '_' || buf[i + 2] != 'G') continue;
		size_t j = i + 3;
		while (j < len && buf[j] != ';' && buf[j] != 0x1b) j++;
		if (j + 2 < len && buf[j] == ';' && buf[j + 1] == 'O' && buf[j + 2] == 'K') return 1;
	}
	return 0;
}

/*
 * Device attributes, ESC [ ? <p> ; <p> ; ... c. Attribute 4 is sixel.
 *
 * Parsed as a parameter LIST rather than searched for the text "4", which
 * would match the 4 inside 14 (the DEC "national replacement character sets"
 * attribute) and report sixel support on a terminal that has none.
 */
static void scan_da(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out) {
	for (size_t i = 0; i + 2 < len; i++) {
		if (buf[i] != 0x1b || buf[i + 1] != '[') continue;
		size_t j = i + 2;
		if (buf[j] == '?' || buf[j] == '>') j++;
		int saw_param = 0, sixel = 0;
		for (;;) {
			int v = scan_uint(buf, len, &j);
			if (v >= 0) {
				saw_param = 1;
				if (v == 4) sixel = 1;
			}
			if (j < len && buf[j] == ';') { j++; continue; }
			break;
		}
		if (!saw_param || j >= len || buf[j] != 'c') continue;
		out->answered = 1;
		if (sixel) out->sixel = 1;
		return;
	}
}

/* The cell-size report, ESC [ 6 ; height ; width t. Height first: xterm's
 * window operations report rows before columns throughout, and swapping them
 * would stretch every sticker by the cell aspect instead of correcting for
 * it -- a wrong picture rather than a missing one. */
static void scan_cellsize(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out) {
	for (size_t i = 0; i + 2 < len; i++) {
		if (buf[i] != 0x1b || buf[i + 1] != '[') continue;
		size_t j = i + 2;
		if (scan_uint(buf, len, &j) != 6) continue;
		if (j >= len || buf[j] != ';') continue;
		j++;
		int h = scan_uint(buf, len, &j);
		if (h < 0 || j >= len || buf[j] != ';') continue;
		j++;
		int w = scan_uint(buf, len, &j);
		if (w < 0 || j >= len || buf[j] != 't') continue;
		if (w > 0 && h > 0) { out->cell_w = w; out->cell_h = h; }
		return;
	}
}

/*
 * The XTGETTCAP reply, ESC P 1 + r <name>=<value> ; <name>=<value> ESC \.
 * A leading 0 rather than 1 is the terminal saying it knows the request and
 * has none of those capabilities, which is a "no" and not a parse failure.
 *
 * Only the NAMES are compared. Searching the whole reply for "524742" would
 * also match those digits appearing inside some other capability's
 * hex-encoded value, which is the kind of false positive that shows up as a
 * garbled screen on one person's terminal and nowhere else.
 */
static void scan_tcap(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out) {
	static const char RGB_HEX[] = "524742"; /* "RGB" */
	static const char TC_HEX[] = "5463";    /* "Tc" */
	for (size_t i = 0; i + 4 < len; i++) {
		if (buf[i] != 0x1b || buf[i + 1] != 'P') continue;
		size_t j = i + 2;
		if (j + 2 >= len || buf[j] != '1' || buf[j + 1] != '+' || buf[j + 2] != 'r') continue;
		j += 3;
		while (j < len && buf[j] != 0x1b && buf[j] != 0x07) {
			size_t name = j;
			while (j < len && buf[j] != '=' && buf[j] != ';' && buf[j] != 0x1b && buf[j] != 0x07)
				j++;
			size_t nlen = j - name;
			if ((nlen == 6 && memcmp(buf + name, RGB_HEX, 6) == 0) ||
			    (nlen == 4 && memcmp(buf + name, TC_HEX, 4) == 0)) {
				out->truecolor = 1;
			}
			/* Skip this entry's value, if it has one. */
			while (j < len && buf[j] != ';' && buf[j] != 0x1b && buf[j] != 0x07) j++;
			if (j < len && buf[j] == ';') j++;
		}
		return;
	}
}

static int hex_digit(unsigned char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/*
 * The OSC 11 reply, ESC ] 11 ; rgb:<r>/<g>/<b> ST.
 *
 * Each component is one to four hex digits and is scaled to eight bits by
 * its own width -- "rgb:f/f/f" is white, not near-black, and reading the
 * first two digits of each field would make it the latter on every terminal
 * that answers in the short form.
 */
static void scan_osc11(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out) {
	static const char PREFIX[] = "\033]11;rgb:";
	const size_t plen = sizeof(PREFIX) - 1;
	for (size_t i = 0; i + plen < len; i++) {
		if (memcmp(buf + i, PREFIX, plen) != 0) continue;
		size_t j = i + plen;
		unsigned char rgb[3];
		for (int c = 0; c < 3; c++) {
			unsigned long v = 0;
			int digits = 0;
			while (j < len && hex_digit(buf[j]) >= 0 && digits < 4) {
				v = v * 16 + (unsigned long)hex_digit(buf[j]);
				j++;
				digits++;
			}
			if (digits == 0) return;
			unsigned long span = (1ul << (4 * digits)) - 1;
			rgb[c] = (unsigned char)((v * 255 + span / 2) / span);
			if (c < 2) {
				if (j >= len || buf[j] != '/') return;
				j++;
			}
		}
		out->bg_known = 1;
		memcpy(out->bg, rgb, 3);
		return;
	}
}

void fzn_gfx_scan_reply(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out) {
	if (find_kitty_gfx(buf, len)) { out->kitty = 1; out->answered = 1; }
	scan_tcap(buf, len, out);
	scan_osc11(buf, len, out);
	scan_cellsize(buf, len, out);
	scan_da(buf, len, out);
}

int fzn_gfx_reply_complete(const unsigned char *buf, size_t len) {
	fzn_gfx_caps_t probe;
	memset(&probe, 0, sizeof(probe));
	scan_da(buf, len, &probe);
	return probe.answered;
}

fzn_gfx_tier_t fzn_gfx_tier_select(const fzn_gfx_caps_t *caps, unsigned built) {
	/*
	 * Strictly fuzzypickles sec 15's order, and each step is "supported AND emittable" --
	 * the two conditions are separate because a terminal that speaks sixel
	 * while this build cannot write any must land on half-blocks rather than
	 * on a tier that draws nothing.
	 */
	if (caps->kitty && (built & (1u << FZN_GFX_KITTY))) return FZN_GFX_KITTY;
	if (caps->sixel && (built & (1u << FZN_GFX_SIXEL))) return FZN_GFX_SIXEL;
	if (caps->truecolor && (built & (1u << FZN_GFX_HALFBLOCK))) return FZN_GFX_HALFBLOCK;
	/* libcaca's tier, and the only one with a floor on the palette: fuzzypickles sec 15
	 * puts it here precisely because it is what a 16-colour terminal gets. */
	if (caps->colors >= 8 && (built & (1u << FZN_GFX_CACA))) return FZN_GFX_CACA;
	return FZN_GFX_DESCRIPTION;
}

const char *fzn_gfx_tier_name(fzn_gfx_tier_t tier) {
	switch (tier) {
	case FZN_GFX_KITTY:       return "kitty graphics";
	case FZN_GFX_SIXEL:       return "sixel";
	case FZN_GFX_HALFBLOCK:   return "half-blocks";
	case FZN_GFX_CACA:        return "libcaca";
	case FZN_GFX_DESCRIPTION: return "description only";
	}
	return "description only";
}

void fzn_gfx_detect(int in_fd, int out_fd, int timeout_ms, int ncurses_colors,
                    const char *colorterm, fzn_gfx_caps_t *out) {
	memset(out, 0, sizeof(*out));
	out->colors = ncurses_colors;

	/*
	 * Two answers this does not have to ask a terminal for.
	 *
	 * ncurses reporting 2^24 colours is terminfo's own direct-colour entry
	 * (xterm-direct and friends), which is as authoritative as the XTGETTCAP
	 * reply and arrives without a round trip. $COLORTERM is weaker -- it is
	 * inherited by anything this shell started, so it survives an ssh into a
	 * machine whose terminal is not the one that set it -- but it is what
	 * almost every truecolor terminal actually sets, and it is only ever
	 * consulted as a way to say yes. Nothing here can turn truecolor OFF, so
	 * a stale COLORTERM costs at worst a picture drawn in approximated
	 * colour, never a screen full of escape sequences.
	 */
	if (ncurses_colors >= (1 << 24)) out->truecolor = 1;
	if (colorterm && (strcmp(colorterm, "truecolor") == 0 || strcmp(colorterm, "24bit") == 0))
		out->truecolor = 1;

	if (write_all(out_fd, GFX_QUERY, sizeof(GFX_QUERY) - 1) < 0) return;

	unsigned char buf[512];
	size_t len = 0;
	int remaining = timeout_ms;

	/* Polled in slices and re-scanned after each chunk, exactly as fuzzypickles' keys.c
	 * does: the replies are not guaranteed to arrive together and over ssh
	 * routinely do not, so stopping at the first readable chunk would report
	 * "no graphics" for a terminal whose answer merely got split. */
	while (remaining > 0 && len < sizeof(buf)) {
		struct pollfd p = { .fd = in_fd, .events = POLLIN, .revents = 0 };
		int slice = remaining < 50 ? remaining : 50;
		int r = poll(&p, 1, slice);
		if (r < 0) break;
		if (r == 0) { remaining -= slice; continue; }

		ssize_t got = read(in_fd, buf + len, sizeof(buf) - len);
		if (got <= 0) break;
		len += (size_t)got;
		if (!fzn_gfx_reply_complete(buf, len)) continue;
		fzn_gfx_scan_reply(buf, len, out);
		return;
	}
	/* Timed out or the buffer filled. Whatever did arrive still counts --
	 * a terminal that answered the graphics query and nothing else is a
	 * terminal we can draw on. */
	fzn_gfx_scan_reply(buf, len, out);
}
