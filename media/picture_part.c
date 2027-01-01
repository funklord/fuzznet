/*
 * Whether one picture is a part of another: media/picture_part.h,
 * project.md sec 2300.
 */
#include "picture_part.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define LEVELS 8
#define LEVEL_STEP 1.25
#define AROUND 13              /* how far out the points compared lie */
#define BORDER (AROUND + 3)    /* and with the five by five each is the mean of */
#define CORNER_THRESHOLD 18
#define CELL 40                /* corners are kept by parts of this size, so one tree has not all */
#define ENOUGH 10u             /* corners agreeing on one place */
#define SMALLEST 0.2           /* of the whole's side: less is a speck */
#define AGREEING 0.2           /* of a part's corners, where it is the whole's size */
#define SLACK 4.0              /* pixels they may be out */
#define WAYS 8
/* Of 256 comparisons, how many may differ in two views of one corner; two
 * picked at random differ in 128, give or take 8. A second as near as RIVAL
 * spoils the best: any farther cannot. */
#define NEAR_ENOUGH 64u
#define RIVAL (NEAR_ENOUGH * 10u / 8u)

/* ---- the eight ways round ---------------------------------------------------------- */

/* FROM WHERE A POINT at x, y about a corner comes, as picture_print.c's
 * fzn_media_picture_upright has it: {x from x, x from y, y from x, y from y}. */
static const signed char way[WAYS][4] = { { 1, 0, 0, 1 },   { -1, 0, 0, 1 }, { -1, 0, 0, -1 }, { 1, 0, 0, -1 },
	                                  { 0, 1, 1, 0 },   { 0, 1, -1, 0 }, { 0, -1, -1, 0 }, { 0, -1, 1, 0 } };

/* Which way is way `a` of way `b`'s point. */
static unsigned way_of_way(unsigned a, unsigned b)
{
	const signed char *p = way[a], *q = way[b];
	const int m[4] = { p[0] * q[0] + p[1] * q[2], p[0] * q[1] + p[1] * q[3], p[2] * q[0] + p[3] * q[2],
		           p[2] * q[1] + p[3] * q[3] };
	unsigned w;

	for (w = 0; w < WAYS - 1u; w++)
		if (way[w][0] == m[0] && way[w][1] == m[1] && way[w][2] == m[2] && way[w][3] == m[3])
			break;
	return w;
}

/* A byte of a corner's comparisons as the picture turned has it. */
static void turned_bytes(int orientation, uint8_t table[256])
{
	unsigned from[WAYS], g, v;

	for (g = 0; g < WAYS; g++)
		from[g] = way_of_way((unsigned)orientation - 1u, g);
	for (v = 0; v < 256u; v++) {
		unsigned out = 0;

		for (g = 0; g < WAYS; g++)
			out |= (v >> from[g] & 1u) << g;
		table[v] = (uint8_t)out;
	}
}

static void turned_marks(const fzn_media_picture_marks_t *in, int orientation, fzn_media_picture_mark_t *out)
{
	const unsigned w = in->width * 64u, h = in->height * 64u;
	uint8_t table[256];
	uint32_t i;
	unsigned k;

	turned_bytes(orientation, table);
	for (i = 0; i < in->count; i++) {
		const unsigned x = in->mark[i].x, y = in->mark[i].y;
		unsigned tx = x, ty = y;

		switch (orientation) {
		case 2: tx = w - x; break;
		case 3: tx = w - x; ty = h - y; break;
		case 4: ty = h - y; break;
		case 5: tx = y; ty = x; break;
		case 6: tx = h - y; ty = x; break;
		case 7: tx = h - y; ty = w - x; break;
		case 8: tx = y; ty = w - x; break;
		}
		out[i] = in->mark[i];
		out[i].x = (uint16_t)tx;
		out[i].y = (uint16_t)ty;
		for (k = 0; k < sizeof(out[i].around); k++)
			out[i].around[k] = table[in->mark[i].around[k]];
	}
}

struct pair {
	signed char ax, ay, bx, by;
};

static uint32_t rolled(uint32_t *state)
{
	*state ^= *state << 13;
	*state ^= *state >> 17;
	*state ^= *state << 5;
	return *state >> 8;
}

/* THE PAIRS OF POINTS, the same in every build: bit `g` of byte `k` is pair
 * `k` the way `g` round. Two dice a coordinate: more near the middle than
 * far out. */
static void pairs_make(struct pair out[32][WAYS])
{
	uint32_t state = 20261215u;
	unsigned k, g;
	int v[4], i;

	for (k = 0; k < 32u; k++) {
		do {
			for (i = 0; i < 4; i++)
				v[i] = (int)(rolled(&state) % (AROUND + 1)) + (int)(rolled(&state) % (AROUND + 1)) - AROUND;
			/* ONE ON AN AXIS OF THE TURNS says one thing twice. */
		} while (abs(v[0] - v[2]) + abs(v[1] - v[3]) < 5 || (!v[0] && !v[2]) || (!v[1] && !v[3])
		         || (v[0] == v[1] && v[2] == v[3]) || (v[0] == -v[1] && v[2] == -v[3]));
		for (g = 0; g < WAYS; g++) {
			out[k][g].ax = (signed char)(way[g][0] * v[0] + way[g][1] * v[1]);
			out[k][g].ay = (signed char)(way[g][2] * v[0] + way[g][3] * v[1]);
			out[k][g].bx = (signed char)(way[g][0] * v[2] + way[g][1] * v[3]);
			out[k][g].by = (signed char)(way[g][2] * v[2] + way[g][3] * v[3]);
		}
	}
}

/* ---- a picture made small ----------------------------------------------------------- */

/* EACH PIXEL THE MEAN of what it covers, by rows and then by columns: 0 where
 * memory ran out. Never larger than it was. */
static int scaled(const uint8_t *in, unsigned w, unsigned h, size_t stride, uint8_t *out, unsigned tw, unsigned th)
{
	float *line = calloc(tw, sizeof(*line)), *sum = calloc(tw, sizeof(*sum));
	const double sx = (double)w / tw, sy = (double)h / th;
	unsigned x, y, ty;

	if (!line || !sum) {
		free(line);
		free(sum);
		return 0;
	}
	for (ty = 0; ty < th; ty++) {
		const double top = ty * sy, bottom = (ty + 1u) * sy;

		memset(sum, 0, tw * sizeof(*sum));
		for (y = (unsigned)top; y < h && y < bottom; y++) {
			const double part = fmin(bottom, y + 1.0) - fmax(top, y);
			const uint8_t *row = in + (size_t)y * stride;

			if (part <= 1e-6)
				continue;
			for (x = 0; x < tw; x++) {
				const double left = x * sx, right = (x + 1u) * sx;
				unsigned i = (unsigned)left;
				double s = 0;

				if (tw == w) {
					s = row[x];
				} else {
					for (; i < w && i < right; i++)
						s += (fmin(right, i + 1.0) - fmax(left, i)) * row[i];
					s /= sx;
				}
				sum[x] += (float)(s * part);
			}
		}
		for (x = 0; x < tw; x++) {
			const double v = sum[x] / sy + 0.5;

			out[(size_t)ty * tw + x] = (uint8_t)(v > 255.0 ? 255.0 : v);
		}
	}
	free(line);
	free(sum);
	return 1;
}

static void fitted(unsigned w, unsigned h, unsigned side, unsigned *tw, unsigned *th)
{
	const unsigned longer = w > h ? w : h;

	*tw = w;
	*th = h;
	if (longer > side) {
		*tw = (unsigned)(((uint64_t)w * side + longer / 2u) / longer);
		*th = (unsigned)(((uint64_t)h * side + longer / 2u) / longer);
	}
	*tw = *tw ? *tw : 1u;
	*th = *th ? *th : 1u;
}

/* ---- the corners --------------------------------------------------------------------- */

/* Each pixel the mean of the five by five about it: one pixel of a
 * compressed picture is noise. */
static void softened(const uint8_t *in, uint8_t *out, int w, int h)
{
	int x, y, dx, dy;

	memcpy(out, in, (size_t)w * (size_t)h);
	for (y = 2; y < h - 2; y++)
		for (x = 2; x < w - 2; x++) {
			int sum = 0;

			for (dy = -2; dy <= 2; dy++)
				for (dx = -2; dx <= 2; dx++)
					sum += in[(y + dy) * w + x + dx];
			out[y * w + x] = (uint8_t)(sum / 25);
		}
}

/* HOW STRONG A CORNER IS at `p`, 0 for none: nine in a row of a circle of
 * sixteen, three pixels out, all lighter or all darker than the middle. */
static int corner(const uint8_t *p, int w)
{
	static const signed char circle[16][2] = { { 0, -3 }, { 1, -3 }, { 2, -2 }, { 3, -1 }, { 3, 0 }, { 3, 1 },
		                                   { 2, 2 },  { 1, 3 },  { 0, 3 },  { -1, 3 }, { -2, 2 }, { -3, 1 },
		                                   { -3, 0 }, { -3, -1 }, { -2, -2 }, { -1, -3 } };
	int up = 0, down = 0, strength = 0, i, k;
	uint32_t bits[2] = { 0, 0 };

	/* Nine of sixteen take in two of the four compass points at the least:
	 * most of a picture is told from a corner by those. */
	for (i = 0; i < 16; i += 4) {
		const int d = p[circle[i][1] * w + circle[i][0]] - *p;

		up += d > CORNER_THRESHOLD;
		down += d < -CORNER_THRESHOLD;
	}
	if (up < 2 && down < 2)
		return 0;
	for (i = 0; i < 16; i++) {
		const int d = p[circle[i][1] * w + circle[i][0]] - *p;

		if (d > CORNER_THRESHOLD)
			bits[0] |= 1u << i;
		else if (d < -CORNER_THRESHOLD)
			bits[1] |= 1u << i;
		strength += abs(d) > CORNER_THRESHOLD ? abs(d) - CORNER_THRESHOLD : 0;
	}
	for (k = 0; k < 2; k++) {
		uint32_t run = bits[k] | bits[k] << 16;

		for (i = 1; i < 9; i++)
			run &= run >> 1;
		if (run)
			return strength;
	}
	return 0;
}

struct found {
	int strength, order;
	fzn_media_picture_mark_t mark;
};

static int stronger(const void *a, const void *b)
{
	const struct found *x = a, *y = b;

	return x->strength != y->strength ? (x->strength > y->strength ? -1 : 1) : x->order - y->order;
}

/* The `keep` strongest corners of the part of `strength` from left, top,
 * each the strongest of its neighbours. */
static int strongest(const int *strength, int w, int left, int top, int right, int bottom, int keep, int *at)
{
	int n = 0, x, y, i;

	for (y = top; y < bottom; y++)
		for (x = left; x < right; x++) {
			const int here = strength[y * w + x], *s = &strength[y * w + x];

			if (!here || s[-1] > here || s[1] > here || s[-w] > here || s[w] > here || s[-w - 1] > here
			    || s[-w + 1] > here || s[w - 1] > here || s[w + 1] > here)
				continue;
			for (i = n; i > 0 && strength[at[i - 1]] < here; i--)
				if (i < keep)
					at[i] = at[i - 1];
			if (i < keep) {
				at[i] = y * w + x;
				n += n < keep;
			}
		}
	return n;
}

int fzn_media_picture_marks_make(const uint8_t *grey, unsigned width, unsigned height, size_t stride,
                                 fzn_media_picture_marks_t *out)
{
	struct pair pairs[32][WAYS];
	unsigned w, h, sw, sh;
	uint8_t *whole = NULL, *sharp = NULL, *soft = NULL;
	int *strength = NULL, level, ok = 0, top, left, k, g;
	struct found *all = NULL;
	size_t n = 0, cap, i;
	double scale = 1;

	if (!out)
		return 0;
	memset(out, 0, sizeof(*out));
	if (!grey || !width || !height || stride < width)
		return 0;
	fitted(width, height, FZN_MEDIA_PICTURE_MARKS_SIDE, &w, &h);
	fitted(w, h, FZN_MEDIA_PICTURE_SMALL_SIDE, &sw, &sh);
	/* AT MOST ten a part, eight sizes. */
	cap = (size_t)(w / CELL + 1u) * (h / CELL + 1u) * 10u * LEVELS;
	whole = malloc((size_t)w * h);
	sharp = malloc((size_t)w * h);
	soft = malloc((size_t)w * h);
	strength = malloc((size_t)w * h * sizeof(*strength));
	all = malloc(cap * sizeof(*all));
	if (!whole || !sharp || !soft || !strength || !all || !scaled(grey, width, height, stride, whole, w, h)
	    || !scaled(whole, w, h, w, out->small, sw, sh))
		goto done;
	pairs_make(pairs);
	for (level = 0; level < LEVELS; level++, scale *= LEVEL_STEP) {
		const int lw = (int)lround(w / scale), lh = (int)lround(h / scale);
		const int keep = (int)(10 / scale) > 2 ? (int)(10 / scale) : 2;
		int x, y, at[10];

		if ((lw < lh ? lw : lh) < 2 * BORDER + 8)
			break;
		if (!scaled(whole, w, h, w, sharp, (unsigned)lw, (unsigned)lh))
			goto done;
		softened(sharp, soft, lw, lh);
		memset(strength, 0, (size_t)lw * (size_t)lh * sizeof(*strength));
		for (y = BORDER; y < lh - BORDER; y++)
			for (x = BORDER; x < lw - BORDER; x++)
				strength[y * lw + x] = corner(&sharp[y * lw + x], lw);
		for (top = BORDER; top < lh - BORDER; top += CELL)
			for (left = BORDER; left < lw - BORDER; left += CELL) {
				const int right = left + CELL < lw - BORDER ? left + CELL : lw - BORDER;
				const int bottom = top + CELL < lh - BORDER ? top + CELL : lh - BORDER;
				const int count = strongest(strength, lw, left, top, right, bottom, keep, at);
				int c;

				for (c = 0; c < count && n < cap; c++) {
					const uint8_t *p = &soft[at[c]];
					struct found *f = &all[n];

					memset(f, 0, sizeof(*f));
					f->strength = strength[at[c]];
					f->order = (int)n++;
					f->mark.x = (uint16_t)lround((at[c] % lw + 0.5) * w / lw * 64.0);
					f->mark.y = (uint16_t)lround((at[c] / lw + 0.5) * h / lh * 64.0);
					f->mark.scale = (uint16_t)lround(scale * 64.0);
					for (k = 0; k < 32; k++)
						for (g = 0; g < WAYS; g++)
							if (p[pairs[k][g].ay * lw + pairs[k][g].ax]
							    < p[pairs[k][g].by * lw + pairs[k][g].bx])
								f->mark.around[k] |= (uint8_t)(1u << g);
				}
			}
	}
	if (n)
		qsort(all, n, sizeof(*all), stronger);
	for (i = 0; i < n && i < FZN_MEDIA_PICTURE_MARKS; i++)
		out->mark[i] = all[i].mark;
	out->count = (uint32_t)i;
	out->width = (uint16_t)w;
	out->height = (uint16_t)h;
	out->small_width = (uint16_t)sw;
	out->small_height = (uint16_t)sh;
	ok = 1;
done:
	free(whole);
	free(sharp);
	free(soft);
	free(strength);
	free(all);
	return ok;
}

/* ---- one in another --------------------------------------------------------------------- */

struct match {
	double px, py, wx, wy;
	unsigned distance;
};

static int nearer(const void *a, const void *b)
{
	const struct match *x = a, *y = b;

	if (x->distance != y->distance)
		return x->distance < y->distance ? -1 : 1;
	return x->px != y->px ? (x->px < y->px ? -1 : 1) : x->py < y->py ? -1 : x->py > y->py;
}

/* THE CORNERS OF `whole` THAT THOSE OF `part` ARE, where one is near and
 * nearer than the next: a fence's posts all look alike. */
#if defined(__GNUC__)
__attribute__((always_inline))
#endif
static inline size_t matches_among(const fzn_media_picture_mark_t *part, uint32_t n,
                                   const fzn_media_picture_marks_t *whole, struct match *out)
{
	size_t found = 0;
	uint32_t i, c;

	for (i = 0; i < n; i++) {
		unsigned best = 257, second = 257;
		const fzn_media_picture_mark_t *to = NULL;
		uint64_t a[4];

		memcpy(a, part[i].around, sizeof(a));
		for (c = 0; c < whole->count; c++) {
			const fzn_media_picture_mark_t *m = &whole->mark[c];
			uint64_t b[4];
			unsigned d;
			int same = 0;

			memcpy(b, m->around, sizeof(b));
			/* HALF OF THEM FIRST: too many already, and the rest is not asked. */
			d = (unsigned)(__builtin_popcountll(a[0] ^ b[0]) + __builtin_popcountll(a[1] ^ b[1]));
			if (d > RIVAL * 5u / 8u)
				continue;
			d += (unsigned)(__builtin_popcountll(a[2] ^ b[2]) + __builtin_popcountll(a[3] ^ b[3]));
			if (d >= second)
				continue;
			/* The same corner found at the next size is no rival. */
			if (to) {
				const double dx = (double)to->x - m->x, dy = (double)to->y - m->y, r = 4.0 * m->scale;

				same = dx * dx + dy * dy <= r * r;
			}
			if (d < best) {
				if (to && !same)
					second = best;
				best = d;
				to = m;
			} else if (!same) {
				second = d;
			}
		}
		if (to && best <= NEAR_ENOUGH && best * 10u < second * 8u) {
			out[found].px = part[i].x / 64.0;
			out[found].py = part[i].y / 64.0;
			out[found].wx = to->x / 64.0;
			out[found].wy = to->y / 64.0;
			out[found++].distance = best;
		}
	}
	return found;
}

/* COUNTING BITS IS ONE INSTRUCTION since 2008, which a program for any
 * x86-64 may not assume: asked for as it runs, since it is most of the work. */
#if defined(__x86_64__) && defined(__GNUC__)
__attribute__((target("popcnt"))) static size_t matches_fast(const fzn_media_picture_mark_t *part, uint32_t n,
                                                             const fzn_media_picture_marks_t *whole, struct match *out)
{
	return matches_among(part, n, whole, out);
}
#endif

static size_t matches_of(const fzn_media_picture_mark_t *part, uint32_t n, const fzn_media_picture_marks_t *whole,
                         struct match *out)
{
#if defined(__x86_64__) && defined(__GNUC__)
	if (__builtin_cpu_supports("popcnt"))
		return matches_fast(part, n, whole, out);
#endif
	return matches_among(part, n, whole, out);
}

static int agrees(const struct match *m, double scale, double left, double top)
{
	const double dx = m->wx - (scale * m->px + left), dy = m->wy - (scale * m->py + top);

	return dx * dx + dy * dy <= SLACK * SLACK;
}

/* WHERE THE MATCHES SAY, in `whole`'s pixels: the move the most of them
 * agree on, and then the best fit to those, which two alone are not. */
static size_t voted(const struct match *m, size_t n, double *scale, double *left, double *top)
{
	const size_t proposers = n < 40u ? n : 40u;
	size_t i, j, k, most = 0;
	double s = 0, x = 0, y = 0, fx = 0, fy = 0, tx = 0, ty = 0, along = 0, spread = 0;

	for (i = 0; i < proposers; i++)
		for (j = i + 1u; j < proposers; j++) {
			const double px = m[j].px - m[i].px, py = m[j].py - m[i].py, wx = m[j].wx - m[i].wx,
			             wy = m[j].wy - m[i].wy, apart = px * px + py * py;
			double ts, lx, ly;
			size_t votes = 0;

			if (apart < 30.0 * 30.0)
				continue;
			ts = (px * wx + py * wy) / apart;
			/* NEVER LARGER THAN THE WHOLE, and not a speck of it. */
			if (ts < 0.1 || ts > 1.1 || hypot(wx - ts * px, wy - ts * py) > SLACK)
				continue;
			lx = m[i].wx - ts * m[i].px;
			ly = m[i].wy - ts * m[i].py;
			for (k = 0; k < n; k++)
				votes += (size_t)agrees(&m[k], ts, lx, ly);
			if (votes > most) {
				most = votes;
				s = ts;
				x = lx;
				y = ly;
			}
		}
	if (most < ENOUGH || most * 3u < n)
		return 0;
	for (k = 0; k < n; k++)
		if (agrees(&m[k], s, x, y)) {
			fx += m[k].px / (double)most;
			fy += m[k].py / (double)most;
			tx += m[k].wx / (double)most;
			ty += m[k].wy / (double)most;
		}
	for (k = 0; k < n; k++)
		if (agrees(&m[k], s, x, y)) {
			along += (m[k].px - fx) * (m[k].wx - tx) + (m[k].py - fy) * (m[k].wy - ty);
			spread += (m[k].px - fx) * (m[k].px - fx) + (m[k].py - fy) * (m[k].py - fy);
		}
	if (spread <= 0)
		return 0;
	*scale = along / spread;
	*left = tx - *scale * fx;
	*top = ty - *scale * fy;
	return most;
}

int fzn_media_picture_part_of(const fzn_media_picture_marks_t *part, const fzn_media_picture_marks_t *whole,
                              int orientation, fzn_media_picture_place_t *place)
{
	fzn_media_picture_mark_t *turned;
	struct match *m;
	int o, found = 0;

	if (!part || !whole || orientation < 0 || orientation > WAYS || part->count < ENOUGH || whole->count < ENOUGH)
		return 0;
	turned = malloc(part->count * sizeof(*turned));
	m = malloc(part->count * sizeof(*m));
	for (o = orientation ? orientation : 1; turned && m && !found && o <= (orientation ? orientation : WAYS); o++) {
		const double pw = o > 4 ? part->height : part->width, ph = o > 4 ? part->width : part->height;
		const double slack = 0.02;
		uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID];
		fzn_media_picture_print_t a, b;
		double scale, left, top, right, bottom;
		unsigned d;
		size_t n, agreeing;

		turned_marks(part, o, turned);
		n = matches_of(turned, part->count, whole, m);
		if (n < ENOUGH)
			continue;
		qsort(m, n, sizeof(*m), nearer);
		if (!(agreeing = voted(m, n, &scale, &left, &top)))
			continue;
		right = (left + scale * pw) / whole->width;
		bottom = (top + scale * ph) / whole->height;
		left /= whole->width;
		top /= whole->height;
		if (left < -slack || top < -slack || right > 1.0 + slack || bottom > 1.0 + slack)
			continue;
		left = fmax(left, 0.0);
		top = fmax(top, 0.0);
		right = fmin(right, 1.0);
		bottom = fmin(bottom, 1.0);
		/* A SPECK is a guess, and A LARGE PIECE has most of its corners where
		 * they should be: two pages of one book share their furniture, a
		 * seventh of them at the most, and a crop to 70 per cent never under
		 * a fifth (sec 2300). */
		if (fmax(right - left, bottom - top) < SMALLEST
		    || (double)agreeing < AGREEING * (right - left) * (bottom - top) * part->count)
			continue;
		/* THE PICTURES DECIDE. */
		if (!fzn_media_picture_grid_grey(part->small, part->small_width, part->small_height, part->small_width, 0.0,
		                                 0.0, 1.0, 1.0, grid))
			continue;
		fzn_media_picture_upright(grid, o);
		fzn_media_picture_print_grid(grid, &a);
		if (!fzn_media_picture_grid_grey(whole->small, whole->small_width, whole->small_height, whole->small_width,
		                                 left, top, right, bottom, grid))
			continue;
		fzn_media_picture_print_grid(grid, &b);
		d = fzn_media_picture_distance(&a, &b);
		if (d > FZN_MEDIA_PICTURE_PART_NEAR)
			continue;
		found = 1;
		if (place) {
			place->left = left;
			place->top = top;
			place->width = right - left;
			place->height = bottom - top;
			place->orientation = o;
			place->distance = d;
			place->agreeing = (unsigned)agreeing;
		}
	}
	free(turned);
	free(m);
	return found;
}

int fzn_media_picture_cut(const fzn_media_picture_marks_t *a, const fzn_media_picture_marks_t *b, int orientation,
                          fzn_media_picture_place_t *place)
{
	/* A QUARTER TURN BACK is the other quarter turn; the rest undo themselves. */
	const int back = orientation == 6 ? 8 : orientation == 8 ? 6 : orientation;

	if (fzn_media_picture_part_of(a, b, orientation, place))
		return 1;
	return fzn_media_picture_part_of(b, a, back, place) ? 2 : 0;
}

/* ---- among many ------------------------------------------------------------------------- */

/* FOUR KEYS A CORNER, each of seven whole bytes of its comparisons: whole,
 * so a turned picture's keys are its own with their bytes' bits in order.
 * Measured over 2,800 pictures and 589 crops, tilts and borders of 31 of
 * them: the picture cut from is among the first 16 for 552, the first for
 * 534; with five bytes a key 530, with eight keys a corner 558 at twice the
 * memory (sec 2300). */
#define TABLES 4u
#define KEY_BYTES 7u
#define KEY_STEP 5u
#define SHARED 0.5f         /* less than this says nothing */
#define BUCKET_MAX 400u     /* a key more corners have than this, the sky's, says nothing of any */

struct entry {
	uint32_t key, at;
};

struct fzn_media_picture_parts {
	struct entry *entries;
	size_t n, pictures;
	uint32_t *first; /* by a key's top 16 bits: its first entry */
};

static uint32_t key_of(const uint8_t around[32], unsigned t, const uint8_t *table)
{
	uint64_t h = t + 1u;
	unsigned k;

	for (k = 0; k < KEY_BYTES; k++) {
		const uint8_t v = around[(t * KEY_BYTES + k * KEY_STEP) % 32u];

		h = (h ^ (table ? table[v] : v)) * 0x9e3779b97f4a7c15ull;
		h ^= h >> 29;
	}
	return (uint32_t)(h >> 32);
}

static int entry_order(const void *a, const void *b)
{
	const struct entry *x = a, *y = b;

	return x->key != y->key ? (x->key < y->key ? -1 : 1) : (x->at > y->at) - (x->at < y->at);
}

#define FIRSTS ((size_t)1u << 16)

fzn_media_picture_parts_t *fzn_media_picture_parts_make(const fzn_media_picture_marks_t *const *marks, size_t n)
{
	fzn_media_picture_parts_t *p = calloc(1, sizeof(*p));
	size_t i, e = 0, k;
	uint32_t m;
	unsigned t;

	if (!p || (!marks && n))
		goto fail;
	for (i = 0; i < n; i++)
		e += marks[i] ? (size_t)marks[i]->count * TABLES : 0u;
	if (e >= UINT32_MAX || n >= UINT32_MAX)
		goto fail;
	p->pictures = n;
	p->first = malloc((FIRSTS + 1u) * sizeof(*p->first));
	p->entries = malloc((e ? e : 1u) * sizeof(*p->entries));
	if (!p->first || !p->entries)
		goto fail;
	for (i = 0; i < n; i++)
		for (m = 0; marks[i] && m < marks[i]->count; m++)
			for (t = 0; t < TABLES; t++) {
				p->entries[p->n].key = key_of(marks[i]->mark[m].around, t, NULL);
				p->entries[p->n++].at = (uint32_t)i;
			}
	if (p->n)
		qsort(p->entries, p->n, sizeof(*p->entries), entry_order);
	for (i = 0, k = 0; k <= FIRSTS; k++) {
		while (i < p->n && p->entries[i].key >> 16 < k)
			i++;
		p->first[k] = (uint32_t)i;
	}
	return p;
fail:
	fzn_media_picture_parts_free(p);
	return NULL;
}

void fzn_media_picture_parts_free(fzn_media_picture_parts_t *parts)
{
	if (!parts)
		return;
	free(parts->entries);
	free(parts->first);
	free(parts);
}

static int likelier(const void *a, const void *b)
{
	const fzn_media_picture_likely_t *x = a, *y = b;

	if (x->shared != y->shared)
		return x->shared > y->shared ? -1 : 1;
	return x->at != y->at ? (x->at < y->at ? -1 : 1) : x->orientation - y->orientation;
}

size_t fzn_media_picture_parts_likely(const fzn_media_picture_parts_t *parts, const fzn_media_picture_marks_t *marks,
                                      int turned, fzn_media_picture_likely_t *out, size_t cap)
{
	float *shared;
	size_t n = 0, i;
	int o;

	if (!parts || !marks || !out || !cap || !parts->pictures)
		return 0;
	if (!(shared = malloc(parts->pictures * sizeof(*shared))))
		return SIZE_MAX;
	for (o = 1; o <= (turned ? WAYS : 1); o++) {
		uint8_t table[256];
		uint32_t m;
		unsigned t;

		turned_bytes(o, table);
		memset(shared, 0, parts->pictures * sizeof(*shared));
		for (m = 0; m < marks->count; m++)
			for (t = 0; t < TABLES; t++) {
				const uint32_t key = key_of(marks->mark[m].around, t, table);
				const size_t stop = parts->first[(key >> 16) + 1u];
				size_t at = parts->first[key >> 16], end;

				while (at < stop && parts->entries[at].key < key)
					at++;
				for (end = at; end < stop && parts->entries[end].key == key; end++)
					;
				if (end == at || end - at > BUCKET_MAX)
					continue;
				/* ONE HIT SHARED BY ALL THAT HAVE IT: a corner only one
				 * picture has says which, a fence's post little. */
				for (i = at; i < end; i++)
					shared[parts->entries[i].at] += 1.0f / (float)(end - at);
			}
		for (i = 0; i < parts->pictures; i++) {
			const fzn_media_picture_likely_t l = { i, o, shared[i] };
			size_t k;

			if (l.shared < SHARED || (n == cap && likelier(&l, &out[n - 1u]) > 0))
				continue;
			k = n < cap ? n++ : n - 1u;
			for (; k > 0 && likelier(&l, &out[k - 1u]) < 0; k--)
				out[k] = out[k - 1u];
			out[k] = l;
		}
	}
	free(shared);
	return n;
}
