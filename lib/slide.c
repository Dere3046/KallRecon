// SPDX-License-Identifier: GPL-2.0-only
/*
 * slide.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/build_bug.h>
#include "core.h"
#include "slide.h"

#ifdef KALLRECON_DEBUG
#define slide_dbg(fmt, ...) pr_info("[slide] " fmt, ##__VA_ARGS__)
#else
#define slide_dbg(fmt, ...) do { if (0) pr_info("[slide] " fmt, ##__VA_ARGS__); } while (0)
#endif

unsigned int slide_buf[SLIDE_BUF_WORDS];

static_assert(sizeof(slide_buf) >= KS_WIN_SIZE + KS_WIN_MARGIN);
static_assert(KS_WIN_MARGIN >= KS_TI_BYTES);

/* try full read then page by page fallback */
static void slide_read(struct slide_win *w, unsigned long addr)
{
	unsigned int total = w->chunksz + w->margin;
	unsigned int got = 0;

	w->addr = addr;
	w->off = 0;
	if (addr > ULONG_MAX - (total - 1)) {
		w->valid = 0;
		w->next = addr;
		memset(slide_buf, 0, total);
		return;
	}

	if (!safe_read(slide_buf, (void *)addr, total)) {
		w->valid = total;
		w->next = 0;
		return;
	}

	while (got < total) {
		unsigned int n = total - got;
		unsigned int page_rem = KS_PAGE_SIZE -
			((addr + got) & KS_PAGE_MASK);

		if (n > page_rem) {
			n = page_rem;
		}
		if (safe_read((unsigned char *)slide_buf + got,
			      (void *)(addr + got), n)) {
			break;
		}
		got += n;
	}
	w->valid = got;
	w->next = got < total ? addr + got : 0;
	if (got < total) {
		memset((unsigned char *)slide_buf + got, 0, total - got);
	}
}

/* step past holes up to KS_HOLE_MAX */
static int slide_load(struct slide_win *w, unsigned long addr)
{
	unsigned long skipped = 0;
	unsigned long next;

	slide_read(w, addr);
	while (!w->valid && w->next && skipped < KS_HOLE_MAX) {
		if (w->next > ULONG_MAX - KS_PAGE_SIZE) {
			break;
		}
		next = (w->next + KS_PAGE_SIZE) & ~KS_PAGE_MASK;
		if (next - w->next > KS_HOLE_MAX - skipped) {
			break;
		}
		skipped += next - w->next;
		slide_read(w, next);
	}
	return w->valid != 0;
}

int slide_init(struct slide_win *w, unsigned long pos,
	       unsigned int chunksz, unsigned int margin)
{
	if (!w || !chunksz || chunksz > sizeof(slide_buf) ||
	    margin > sizeof(slide_buf) - chunksz) {
		return -1;
	}
	w->chunksz = chunksz;
	w->margin = margin;

	slide_dbg("init pos=0x%lx chunksz=%u margin=%u\n", pos, chunksz, margin);

	if (!slide_load(w, pos)) {
		slide_dbg("init FAIL read @ 0x%lx\n", pos);
		return -1;
	}

	slide_dbg("init ok addr=0x%lx valid=%u\n", w->addr, w->valid);
	return 0;
}

int slide_advance(struct slide_win *w, unsigned int n)
{
	unsigned long old_addr = w->addr;
	unsigned long old_next = w->next;
	unsigned int old_off = w->off;
	unsigned int old_valid = w->valid;
	unsigned int limit = w->next ? w->valid : w->chunksz;
	unsigned long off = (unsigned long)w->off + n;
	unsigned long cursor, new_addr;

	if (off > ULONG_MAX - w->addr) {
		return -1;
	}
	if (off < limit) {
		w->off = off;
		return 0;
	}

	cursor = w->addr + off;
	if (w->next) {
		new_addr = w->next;
	} else {
		new_addr = cursor > w->margin ?
			(cursor - w->margin) & ~KS_PAGE_MASK : 0;
		if (cursor - new_addr >= w->chunksz) {
			new_addr = cursor & ~KS_PAGE_MASK;
		}
	}

	slide_dbg("slide cursor=0x%lx old=0x%lx new=0x%lx\n",
		  cursor, w->addr, new_addr);

	if (!slide_load(w, new_addr)) {
		slide_dbg("slide FAIL read @ 0x%lx\n", new_addr);
		w->addr = old_addr;
		w->off = old_off;
		w->valid = old_valid;
		w->next = old_next;
		return -1;
	}

	if (cursor >= w->addr && cursor - w->addr < w->valid) {
		w->off = cursor - w->addr;
	} else {
		w->off = 0;
	}

	slide_dbg("slide ok addr=0x%lx valid=%u next=0x%lx off=%u\n",
		  w->addr, w->valid, w->next, w->off);
	return 0;
}
