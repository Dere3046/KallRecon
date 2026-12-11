// SPDX-License-Identifier: GPL-2.0-only
/*
 * raana_task.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/limits.h>
#include <asm/page.h>

#include "raana.h"
#include "../core.h"
#include "../ks_dbg.h"
#include "../hint.h"

static inline u64 raana_zero16(u64 w)
{
	return (w - 0x0001000100010001ULL) &
		~(w | 0x7FFF7FFF7FFF7FFFULL) & 0x8000800080008000ULL;
}

static inline u64 raana_zero32(u64 w)
{
	return (w - 0x0000000100000001ULL) &
		~(w | 0x7FFFFFFF7FFFFFFFULL) & 0x8000000080000000ULL;
}

struct raana_run {
	int active;
	int len;
	int prev;
	unsigned long cand;
	unsigned long prev_addr;
};

static void raana_ti_record(struct raana_ctx *ctx, unsigned long addr)
{
	int i;

	spin_lock(&ctx->lock);
	if (ctx->nti < RAANA_MAX_TI) {
		ctx->ti_hits[ctx->nti++] = addr;
	} else if (ctx->ceil && addr < ctx->ceil) {
		int largest = 0;

		for (i = 1; i < ctx->nti; i++) {
			if (ctx->ti_hits[i] > ctx->ti_hits[largest]) {
				largest = i;
			}
		}
		ctx->ti_hits[largest] = addr;
	}
	ctx->ceil = 0;
	for (i = 0; i < ctx->nti; i++) {
		if (!ctx->ceil || ctx->ti_hits[i] < ctx->ceil) {
			ctx->ceil = ctx->ti_hits[i];
		}
	}
	spin_unlock(&ctx->lock);
}

static void raana_stop_set(struct raana_ctx *ctx)
{
	spin_lock(&ctx->lock);
	ctx->stop = 1;
	spin_unlock(&ctx->lock);
}

/* probe one word per page returns first unreadable page start */
static unsigned long raana_probe(unsigned long addr, unsigned long end)
{
	unsigned char tmp[8];
	unsigned long pos = addr;
	unsigned int n = 0;

	while (pos < end) {
		if (safe_read(tmp, (void *)pos, sizeof(tmp))) {
			break;
		}
		if (((++n) & RAANA_PROBE_TMO_MASK) == 0 && kr_timeout_hit()) {
			break;
		}
		if (pos > ULONG_MAX - PAGE_SIZE) {
			return end;
		}
		pos = (pos + PAGE_SIZE) & PAGE_MASK;
	}
	return pos;
}

static int raana_ti_cand(struct raana_ctx *ctx, unsigned long base,
			 u64 z, unsigned long scan_end,
			 unsigned long readable)
{
	while (z) {
		unsigned long o = base + (__builtin_ctzll(z) >> 3) - 1;

		z &= z - 1;
		if (o >= scan_end || o + KS_TI_BYTES < o ||
		    o + KS_TI_BYTES > readable) {
			continue;
		}
		if (*(unsigned short *)(o + 2) == 0) {
			continue;
		}
		if (kr_check_ti_strong((unsigned short *)o)) {
			raana_ti_record(ctx, o);
			return 1;
		}
	}
	return 0;
}

static int raana_token_window(struct raana_ctx *ctx, unsigned long addr)
{
	unsigned long chunk_end = addr + KS_WIN_SIZE;
	unsigned long readable = raana_probe(addr, chunk_end + PAGE_SIZE);
	unsigned long scan_end = readable < chunk_end ? readable : chunk_end;
	unsigned long pos = addr;

	while (pos + 16 <= scan_end) {
		u64 z0 = raana_zero16(
			*(const u64 *)pos);
		u64 z1 = raana_zero16(
			*(const u64 *)(pos + 8));

		if (raana_ti_cand(ctx, pos, z0, scan_end, readable) ||
		    raana_ti_cand(ctx, pos + 8, z1, scan_end, readable)) {
			return 1;
		}
		pos += 16;
	}
	while (pos + 8 <= scan_end) {
		u64 z = raana_zero16(
			*(const u64 *)pos);

		if (raana_ti_cand(ctx, pos, z, scan_end, readable)) {
			return 1;
		}
		pos += 8;
	}
	while (pos + 2 <= scan_end) {
		if (pos + KS_TI_BYTES >= pos && pos + KS_TI_BYTES <= readable &&
		    *(unsigned short *)pos == 0 &&
		    *(unsigned short *)(pos + 2) != 0 &&
		    kr_check_ti_strong((unsigned short *)pos)) {
			raana_ti_record(ctx, pos);
			return 1;
		}
		pos += 2;
	}
	return 0;
}

static unsigned long raana_chunk_addr(struct raana_ctx *ctx, int idx)
{
	int pri = ctx->pri_cnt;

	if (idx < pri) {
		return ctx->start + (unsigned long)(ctx->pri_idx + idx) *
			KS_WIN_SIZE;
	}
	idx -= pri;
	if (idx < ctx->pri_idx) {
		return ctx->start + (unsigned long)idx * KS_WIN_SIZE;
	}
	idx -= ctx->pri_idx;
	return ctx->start + (unsigned long)(ctx->pri_idx + pri + idx) *
		KS_WIN_SIZE;
}

int raana_token_worker(struct raana_worker *wk)
{
	struct raana_ctx *ctx = wk->ctx;

	for (;;) {
		unsigned long addr, ceil;
		int idx, stop;

		spin_lock(&ctx->lock);
		idx = ctx->next++;
		stop = ctx->stop;
		ceil = ctx->ceil;
		spin_unlock(&ctx->lock);
		if (stop || idx >= ctx->nchunks) {
			break;
		}
		addr = raana_chunk_addr(ctx, idx);
		if (ceil && addr > ceil) {
			continue;
		}
		if (raana_token_window(ctx, addr)) {
			continue;
		}
		if (kr_timeout_hit()) {
			raana_stop_set(ctx);
			break;
		}
	}
	return 0;
}

static int raana_r2_idle(unsigned long *pos, unsigned long scan_end,
			 unsigned long *out)
{
	unsigned long p = *pos;
	unsigned int n = 0;

	while (p + 16 <= scan_end) {
		u64 z0 = raana_zero32(
			*(const u64 *)p);
		u64 z1 = raana_zero32(
			*(const u64 *)(p + 8));

		while (z0) {
			unsigned long o = p + (__builtin_ctzll(z0) >> 3) - 3;

			z0 &= z0 - 1;
			if (*(unsigned int *)o == 0) {
				*out = o;
				return 1;
			}
		}
		while (z1) {
			unsigned long o = p + 8 +
				(__builtin_ctzll(z1) >> 3) - 3;

			z1 &= z1 - 1;
			if (*(unsigned int *)o == 0) {
				*out = o;
				return 1;
			}
		}
		p += 16;
		if (((++n) & KS_TIMEOUT_STRIDE) == 0 && kr_timeout_hit()) {
			return -1;
		}
	}
	while (p + 8 <= scan_end) {
		u64 z = raana_zero32(
			*(const u64 *)p);

		while (z) {
			unsigned long o = p + (__builtin_ctzll(z) >> 3) - 3;

			z &= z - 1;
			if (*(unsigned int *)o == 0) {
				*out = o;
				return 1;
			}
		}
		p += 8;
	}
	if (p + 4 <= scan_end && *(unsigned int *)p == 0) {
		*out = p;
		return 1;
	}
	*pos = p;
	return 0;
}

static int raana_r2_scan(struct raana_ctx *ctx, unsigned long start,
			 unsigned long end, int *stop, unsigned long confirm,
			 int clen);
static int raana_r3_scan(struct raana_ctx *ctx, unsigned long start,
			 unsigned long end, int *stop, unsigned long confirm,
			 int clen);

static int raana_confirm(struct raana_ctx *ctx, unsigned long cand, int len,
			 int selfrel)
{
	unsigned long start = cand > RAANA_CROSS_PAD ?
		(cand - RAANA_CROSS_PAD) & ~KS_PAGE_MASK : 0;
	unsigned long end = cand + (unsigned long)len * 4 + RAANA_CROSS_PAD;
	int stop = 0;

	if (selfrel) {
		return raana_r3_scan(ctx, start, end, &stop, cand, len);
	}
	return raana_r2_scan(ctx, start, end, &stop, cand, len);
}

static int raana_hit_stop(struct raana_ctx *ctx, unsigned long hc, int hl,
			  int selfrel)
{
	if (ctx->first_hit || !ctx->range_active ||
	    raana_confirm(ctx, hc, hl, selfrel)) {
		ctx->hit_cand = hc;
		ctx->hit_len = hl;
		ctx->hit_ok = 1;
		return 1;
	}
	kloffs_addr = 0;
	klnum_val = 0;
	klbase_addr = 0;
	klbase_val = 0;
	ks_dbg("[raana] confirm miss 0x%lx len=%d\n", hc, hl);
	return 0;
}

static int raana_finish_run(struct raana_ctx *ctx, struct raana_run *r,
			    unsigned long *best_cand, int *best_len,
			    int selfrel, unsigned long confirm, int clen,
			    int *stop, int *hit)
{
	int len = r->len;
	int ok = 0;
	unsigned long hc = 0;
	int hl = 0;

	if (len >= KS_RUN_MIN && (confirm || len > *best_len)) {
		if (selfrel) {
			ok = kr_commit_selfrel(r->cand, len, best_cand,
					       best_len);
		} else {
			ok = kr_commit_offsets(r->cand, len, r->prev,
					       best_cand, best_len);
		}
		if (ok) {
			hc = r->cand;
			hl = *best_len;
		}
	}
	r->active = 0;
	if (!ok) {
		return 0;
	}
	if (confirm) {
		if (hc == confirm && hl - clen <= RAANA_CONFIRM_SLOP &&
		    clen - hl <= RAANA_CONFIRM_SLOP) {
			*hit = 1;
			return 1;
		}
		return 0;
	}
	if (raana_hit_stop(ctx, hc, hl, selfrel)) {
		*stop = 1;
		*hit = 1;
		return 1;
	}
	*best_cand = 0;
	*best_len = 0;
	return 0;
}

static int raana_skip_hole(unsigned long *pos_io, unsigned long end, int *stop)
{
	unsigned long pos = *pos_io;
	unsigned char c;
	unsigned long next;

	while (pos < end) {
		if (!safe_read(&c, (void *)pos, 1)) {
			*pos_io = pos;
			return 1;
		}
		if (kr_timeout_hit()) {
			*stop = 1;
			return 0;
		}
		if (pos > ULONG_MAX - PAGE_SIZE) {
			return 0;
		}
		next = (pos + PAGE_SIZE) & PAGE_MASK;
		if (next <= pos) {
			return 0;
		}
		pos = next;
	}
	*pos_io = pos;
	return 0;
}

static int raana_r2_scan(struct raana_ctx *ctx, unsigned long start,
			 unsigned long end, int *stop, unsigned long confirm,
			 int clen)
{
	struct raana_run r = {0};
	unsigned long best_cand = 0;
	int best_len = 0;
	unsigned int m = 0;
	unsigned long pos;
	int hit = 0;

	start &= ~KS_PAGE_MASK;
	if (!confirm) {
		end = (end + KS_PAGE_MASK) & ~KS_PAGE_MASK;
	}
	pos = start;

	while (pos < end) {
		unsigned long readable = raana_probe(pos, end);
		unsigned long scan_end = readable < end ? readable : end;

		if (kr_timeout_hit()) {
			*stop = 1;
			return 0;
		}
		while (pos + 4 <= scan_end) {
			unsigned int v;

			if (((++m) & KS_TIMEOUT_STRIDE) == 0 &&
			    kr_timeout_hit()) {
				*stop = 1;
				return 0;
			}
			if (!r.active) {
				unsigned long o;
				int rc = raana_r2_idle(&pos, scan_end, &o);

				if (rc < 0) {
					*stop = 1;
					return 0;
				}
				if (!rc) {
					break;
				}
				r.active = 1;
				r.cand = o;
				r.prev = 0;
				r.len = 1;
				r.prev_addr = o;
				pos = o + 4;
				continue;
			}
			v = *(unsigned int *)pos;
			if ((int)v < r.prev) {
				if (raana_finish_run(ctx, &r, &best_cand,
						     &best_len, 0, confirm,
						     clen, stop, &hit)) {
					return hit;
				}
				if (!v) {
					r.active = 1;
					r.cand = pos;
					r.prev = 0;
					r.len = 1;
					r.prev_addr = pos;
				}
			} else {
				r.prev = (int)v;
				r.len++;
				r.prev_addr = pos;
			}
			pos += 4;
		}

		if (r.active &&
		    raana_finish_run(ctx, &r, &best_cand, &best_len, 0,
				     confirm, clen, stop, &hit)) {
			return hit;
		}
		if (scan_end >= end) {
			break;
		}
		pos = scan_end;
		if (!raana_skip_hole(&pos, end, stop)) {
			break;
		}
	}
	return confirm ? 0 : ctx->hit_ok;
}

static int raana_r2_seg(struct raana_ctx *ctx, unsigned long start,
			unsigned long end, int *stop)
{
	return raana_r2_scan(ctx, start, end, stop, 0, 0);
}

static int raana_r3_scan(struct raana_ctx *ctx, unsigned long start,
			 unsigned long end, int *stop, unsigned long confirm,
			 int clen)
{
	struct raana_run r = {0};
	unsigned long best_cand = 0;
	int best_len = 0;
	unsigned int m = 0;
	unsigned long pos;
	int hit = 0;

	start &= ~KS_PAGE_MASK;
	if (!confirm) {
		end = (end + KS_PAGE_MASK) & ~KS_PAGE_MASK;
	}
	pos = start;

	while (pos < end) {
		unsigned long readable = raana_probe(pos, end);
		unsigned long scan_end = readable < end ? readable : end;

		if (kr_timeout_hit()) {
			*stop = 1;
			return 0;
		}
		while (pos + 8 <= scan_end && !r.active) {
			u64 w = *(const u64 *)pos;

			if (((++m) & KS_TIMEOUT_STRIDE) == 0 &&
			    kr_timeout_hit()) {
				*stop = 1;
				return 0;
			}
			if (!(w & RAANA_SELFREL_SIGN_MASK)) {
				pos += 8;
				continue;
			}
			break;
		}
		while (pos + 4 <= scan_end) {
			unsigned int v = *(unsigned int *)pos;

			if (((++m) & KS_TIMEOUT_STRIDE) == 0 &&
			    kr_timeout_hit()) {
				*stop = 1;
				return 0;
			}
			if (r.active) {
				if ((s64)(s32)v < (s64)r.prev - 4) {
					if (raana_finish_run(ctx, &r,
							     &best_cand,
							     &best_len, 1,
							     confirm, clen,
							     stop, &hit)) {
						return hit;
					}
					if ((s32)v < 0) {
						r.active = 1;
						r.cand = pos;
						r.prev = (s32)v;
						r.len = 1;
					}
				} else {
					r.prev = (s32)v;
					r.len++;
				}
			} else if ((s32)v < 0) {
				r.active = 1;
				r.cand = pos;
				r.prev = (s32)v;
				r.len = 1;
			}
			pos += 4;
		}

		if (r.active &&
		    raana_finish_run(ctx, &r, &best_cand, &best_len, 1,
				     confirm, clen, stop, &hit)) {
			return hit;
		}
		if (scan_end >= end) {
			break;
		}
		pos = scan_end;
		if (!raana_skip_hole(&pos, end, stop)) {
			break;
		}
	}
	return confirm ? 0 : ctx->hit_ok;
}

static int raana_r3_seg(struct raana_ctx *ctx, unsigned long start,
			unsigned long end, int *stop)
{
	return raana_r3_scan(ctx, start, end, stop, 0, 0);
}

typedef int (*raana_seg_fn)(struct raana_ctx *ctx, unsigned long start,
			    unsigned long end, int *stop);

static void raana_segments(struct raana_ctx *ctx, unsigned long sw,
			   unsigned long se, int *stop, raana_seg_fn seg)
{
	if (ctx->range_active) {
		unsigned long pl = ctx->rlo > sw ? ctx->rlo : sw;
		unsigned long ph = ctx->rhi < se ? ctx->rhi : se;

		pl &= ~KS_PAGE_MASK;
		if (ph > pl) {
			seg(ctx, pl, se, stop);
			if (*stop) {
				return;
			}
			if (pl > sw) {
				seg(ctx, sw, pl, stop);
			}
			return;
		}
	}
	seg(ctx, sw, se, stop);
}

void raana_offsets_phase(struct raana_ctx *ctx, unsigned long ti,
			 unsigned long kltable)
{
	unsigned long sw, se;
	int stop = 0;

	kr_scan_bounds(kltable, ti, ctx->sback, ctx->sfwd, &sw, &se);

	raana_segments(ctx, sw, se, &stop, raana_r2_seg);
	if (stop || ctx->hit_ok) {
		return;
	}
	raana_segments(ctx, sw, se, &stop, raana_r3_seg);
}
