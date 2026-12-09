// SPDX-License-Identifier: GPL-2.0-only
/*
 * symbol.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/limits.h>
#include <linux/atomic.h>
#include <linux/kallsyms.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include "core.h"
#include "ks_dbg.h"
#include "access.h"
#include "slide.h"
#include "symbol.h"

/* kernels without the CFI backport (vanilla 5.10) do not define __nocfi */
#ifndef __nocfi
#define __nocfi
#endif

/* markers sanity: walking 256 symbols from the stream start must land
 * on the offset stored in markers[1]; only then get_sym_offset() may
 * trust markers to skip ahead */
static int kl_markers_ok;

/* KALLRECON_NO_MARKERS forces the original full names walk */
int ks_markers_usable(void)
{
#ifdef KALLRECON_NO_MARKERS
	return 0;
#else
	return kl_markers_ok == 1;
#endif
}

void kr_markers_reset(void)
{
	kl_markers_ok = 0;
}

void kr_verify_markers(void)
{
	u32 m0, m1;
	const u8 *p;
	int i;

	if (!klmarks_addr || !klnames_addr || klnum_val <= 512)
		return;
	if (safe_read(&m0, (void *)klmarks_addr, 4) ||
	    safe_read(&m1, (void *)(klmarks_addr + 4), 4) || m0 != 0) {
		kl_markers_ok = -1;
		return;
	}

	p = (const u8 *)klnames_addr;
	for (i = 0; i < 256; i++) {
		unsigned char lb;
		int len;

		if (safe_read(&lb, (void *)p, 1))
			break;
		len = lb;
		if (len & 0x80) {
			if (safe_read(&lb, (void *)(p + 1), 1))
				break;
			len = (len & 0x7F) | (lb << 7);
			p += 2 + len;
		} else {
			p += 1 + len;
		}
	}
	kl_markers_ok = (i == 256 &&
			 (unsigned long)(p - (const u8 *)klnames_addr) == m1)
		? 1 : -1;
	ks_dbg("[kallrecon] markers verify: %s\n",
		kl_markers_ok == 1 ? "OK" : "MISMATCH");
}

#define KS_CLEANUP_PROBE	8192

unsigned short ti_buf[256];
unsigned char tt_buf[KS_TT_SIZE];

static DEFINE_MUTEX(ks_tok_lock);
static unsigned short ks_ti_cache[256];
static unsigned char ks_tt_cache[KS_TT_SIZE];
static unsigned int ks_tt_cache_len;
static unsigned long ks_tok_ti_addr, ks_tok_tt_addr;
static atomic_t ks_tok_ready = ATOMIC_INIT(0);

/* salvage the readable prefix when the table ends near a page boundary */
static int ks_tt_read(unsigned char *dst, unsigned long addr,
		      unsigned int *len_out)
{
	unsigned int got = 0;

	if (!safe_read(dst, (void *)addr, KS_TT_SIZE)) {
		*len_out = KS_TT_SIZE;
		return 1;
	}
	while (got < KS_TT_SIZE) {
		unsigned int n = KS_TT_SIZE - got;
		unsigned int page_rem;

		if (addr > ULONG_MAX - got)
			break;
		page_rem = 0x1000U - ((addr + got) & 0xFFFU);
		if (n > page_rem)
			n = page_rem;
		if (safe_read(dst + got, (void *)(addr + got), n))
			break;
		got += n;
	}
	*len_out = got;
	return got != 0;
}

int ks_token_cache_get(const unsigned short **ti, const unsigned char **tt,
		       unsigned int *tt_len)
{
	unsigned long ti_addr = READ_ONCE(klindex_addr);
	unsigned long tt_addr = READ_ONCE(kltable_addr);
	unsigned int len;
	int ready = 0;

	if (!ti || !tt || !tt_len || !ti_addr || !tt_addr)
		return 0;
	if (atomic_read_acquire(&ks_tok_ready) &&
	    READ_ONCE(ks_tok_ti_addr) == ti_addr &&
	    READ_ONCE(ks_tok_tt_addr) == tt_addr)
		goto cached;

	mutex_lock(&ks_tok_lock);
	if (atomic_read_acquire(&ks_tok_ready) &&
	    ks_tok_ti_addr == ti_addr && ks_tok_tt_addr == tt_addr) {
		ready = 1;
		goto out;
	}
	atomic_set_release(&ks_tok_ready, 0);
	if (safe_read(ks_ti_cache, (void *)ti_addr, sizeof(ks_ti_cache)) ||
	    !ks_tt_read(ks_tt_cache, tt_addr, &len) ||
	    ks_ti_cache[255] >= len)
		goto out;
	WRITE_ONCE(ks_tt_cache_len, len);
	WRITE_ONCE(ks_tok_ti_addr, ti_addr);
	WRITE_ONCE(ks_tok_tt_addr, tt_addr);
	atomic_set_release(&ks_tok_ready, 1);
	ready = 1;
out:
	mutex_unlock(&ks_tok_lock);
	if (!ready)
		return 0;
cached:
	*ti = ks_ti_cache;
	*tt = ks_tt_cache;
	*tt_len = READ_ONCE(ks_tt_cache_len);
	return 1;
}

void kr_token_cache_reset(void)
{
	mutex_lock(&ks_tok_lock);
	atomic_set_release(&ks_tok_ready, 0);
	WRITE_ONCE(ks_tok_ti_addr, 0);
	WRITE_ONCE(ks_tok_tt_addr, 0);
	mutex_unlock(&ks_tok_lock);
}

void kr_token_cache_prime(void)
{
	const unsigned short *ti;
	const unsigned char *tt;
	unsigned int tt_len;

	ks_token_cache_get(&ti, &tt, &tt_len);
}

/* strip one LTO suffix. SEQS (default) is the original GKI proven rule
 * and costs nothing; AUTO probes the names stream once and is the
 * opt-in setting for third party kernels; LLVM and DOLLAR force one
 * style */
static int kr_cleanup_mode = KALLRECON_CLEANUP_SEQS;
static int kr_cleanup_style;

static noinline int ks_cleanup_decode(unsigned long addr,
				      const unsigned short *ti,
				      const unsigned char *tt,
				      unsigned int tt_len, char *buf)
{
	unsigned char enc[2 + KS_ENC_MAX];
	unsigned int len, hdr = 1;

	if (safe_read(enc, (void *)addr, 1))
		return 0;
	len = enc[0];
	if (len & 0x80) {
		if (addr == ULONG_MAX ||
		    safe_read(enc + 1, (void *)(addr + 1), 1))
			return 0;
		len = (len & 0x7F) | (enc[1] << 7);
		hdr = 2;
	}
	if (!len || len > KS_ENC_MAX ||
	    addr > ULONG_MAX - (hdr + len - 1) ||
	    safe_read(enc + hdr, (void *)(addr + hdr), len))
		return 0;
	if (!ks_expand_raw_bounded(enc, ti, tt, tt_len, buf, 256, NULL))
		return 0;
	return hdr + len;
}

static noinline int kr_cleanup_probe(void)
{
	const unsigned short *ti;
	const unsigned char *tt;
	unsigned int tt_len;
	char buf[256];
	unsigned long off = 0;
	int has_llvm = 0, has_dollar = 0;

	if (!klnames_addr || !ks_token_cache_get(&ti, &tt, &tt_len))
		return klseqs_addr ? 1 : 2;

	for (int i = 0; i < KS_CLEANUP_PROBE && (unsigned int)i < klnum_val; i++) {
		int len;

		if (klnames_addr > ULONG_MAX - off)
			break;
		len = ks_cleanup_decode(klnames_addr + off, ti, tt, tt_len, buf);
		if (!len)
			break;
		if (strstr(buf, ".llvm."))
			has_llvm = 1;
		else if (strchr(buf, '$'))
			has_dollar = 1;
		if (has_llvm && has_dollar)
			break;
		off += len;
	}

	if (has_llvm && !has_dollar)
		return 1;
	if (has_dollar && !has_llvm)
		return 2;
	return klseqs_addr ? 1 : 2;
}

static int kr_cleanup_get_style(void)
{
	int mode = READ_ONCE(kr_cleanup_mode);
	int style = READ_ONCE(kr_cleanup_style);

	if (mode == KALLRECON_CLEANUP_SEQS)
		return klseqs_addr ? 1 : 2;
	if (mode == KALLRECON_CLEANUP_LLVM)
		return 1;
	if (mode == KALLRECON_CLEANUP_DOLLAR)
		return 2;
	if (!style) {
		style = kr_cleanup_probe();
		WRITE_ONCE(kr_cleanup_style, style);
	}
	return style;
}

static int ks_cleanup_name(char *s)
{
	char *res;

	if (kr_cleanup_get_style() == 1)
		res = strstr(s, ".llvm.");
	else
		res = strrchr(s, '$');
	if (!res)
		return 0;
	*res = '\0';
	return 1;
}

void kallrecon_set_cleanup_mode(enum kallrecon_cleanup mode)
{
	if (mode != KALLRECON_CLEANUP_AUTO &&
	    mode != KALLRECON_CLEANUP_SEQS &&
	    mode != KALLRECON_CLEANUP_LLVM &&
	    mode != KALLRECON_CLEANUP_DOLLAR)
		return;
	WRITE_ONCE(kr_cleanup_mode, (int)mode);
	WRITE_ONCE(kr_cleanup_style, 0);
}

void kr_cleanup_reset(void)
{
	WRITE_ONCE(kr_cleanup_style, 0);
}

static int (*kallrecon_user_cleanup)(char *s);

static __nocfi int ks_cleanup_name_chain(char *s)
{
	int (*cb)(char *s) = READ_ONCE(kallrecon_user_cleanup);
	int r = ks_cleanup_name(s);

	if (cb)
		r |= cb(s) ? 1 : 0;
	return r;
}

void kallrecon_set_cleanup(int (*cb)(char *s))
{
	WRITE_ONCE(kallrecon_user_cleanup, cb);
}

unsigned long sym_addr(int idx)
{
	u32 off;

	if (idx < 0 || idx >= (int)klnum_val)
		return 0;
	if (safe_read(&off, (void *)(kloffs_addr + (unsigned long)idx * 4), 4))
		return 0;
#ifdef CONFIG_X86_64
	if (kl_addr_mode == KS_MODE_ABSPCPU) {
		s32 so = (s32)off;

		if (so >= 0)
			return (unsigned long)(u32)so;
		return klbase_val - 1 - so;
	}
#endif
	if (kl_addr_mode == KS_MODE_SELFREL)
		return kloffs_addr + (unsigned long)idx * 4 + (s32)off;
	return klbase_val + off;
}

/* decode one symbol, a null token table reads through safe_read */
int ks_expand_raw_bounded(const unsigned char *enc, const unsigned short *ti,
			  const unsigned char *tt, unsigned int tt_len,
			  char *buf, int max, int *trunc)
{
	unsigned int len;
	char *out;
	int skipped = 0;

	if (trunc)
		*trunc = 0;
	if (!enc || !ti || !buf || max <= 0)
		return 0;
	out = buf;
	out[0] = 0;
	len = *enc++;
	if (len & 0x80)
		len = (len & 0x7F) | (*enc++ << 7);
	if (!len || len > KS_ENC_MAX || (!tt && !kltable_addr))
		return 0;

	for (unsigned int i = 0; i < len; i++) {
		unsigned short to = ti[*enc++];

		if (to >= tt_len) {
			out[0] = 0;
			return 0;
		}
		if (tt) {
			const unsigned char *tp = tt + to;

			for (;;) {
				if ((unsigned int)(tp - tt) >= tt_len) {
					out[0] = 0;
					return 0;
				}
				if (!*tp)
					break;
				if (skipped) {
					if (max <= 1) {
						if (trunc)
							*trunc = 1;
						goto done;
					}
					*buf++ = *tp;
					max--;
				} else {
					skipped = 1;
				}
				tp++;
			}
		} else {
			unsigned long tp = kltable_addr + to;

			for (;;) {
				unsigned char ch;

				if (tp < kltable_addr ||
				    tp - kltable_addr >= tt_len ||
				    safe_read(&ch, (void *)tp, 1)) {
					out[0] = 0;
					return 0;
				}
				if (!ch)
					break;
				if (skipped) {
					if (max <= 1) {
						if (trunc)
							*trunc = 1;
						goto done;
					}
					*buf++ = ch;
					max--;
				} else {
					skipped = 1;
				}
				tp++;
			}
		}
	}
done:
	*buf = 0;
	return 1;
}

int ks_expand_raw(const unsigned char *enc, const unsigned short *ti,
		  const unsigned char *tt, char *buf, int max)
{
	return ks_expand_raw_bounded(enc, ti, tt, KS_TT_SIZE, buf, max, NULL);
}

static noinline int ks_expand_at(unsigned long addr, unsigned char *enc,
				 char *buf, int max, int *trunc)
{
	const unsigned short *ti;
	const unsigned char *tt;
	unsigned int len, hdr = 1, got = 64, tt_len;

	if (!ks_token_cache_get(&ti, &tt, &tt_len))
		return 0;
	if (addr > ULONG_MAX - (got - 1) ||
	    safe_read(enc, (void *)addr, got)) {
		got = 0x1000U - (addr & 0xFFFU);
		if (got > 64)
			got = 64;
		if (addr > ULONG_MAX - (got - 1) ||
		    safe_read(enc, (void *)addr, got))
			return 0;
	}
	len = enc[0];
	if (len & 0x80) {
		if (got < 2 &&
		    (addr == ULONG_MAX ||
		     safe_read(enc + 1, (void *)(addr + 1), 1)))
			return 0;
		len = (len & 0x7F) | (enc[1] << 7);
		hdr = 2;
	}
	if (!len || len > KS_ENC_MAX)
		return 0;
	if (hdr + len > got &&
	    (addr > ULONG_MAX - (hdr + len - 1) ||
	     safe_read(enc + hdr, (void *)(addr + hdr), len)))
		return 0;
	if (!ks_expand_raw_bounded(enc, ti, tt, tt_len, buf, max, trunc))
		return 0;
	return (int)(hdr + len);
}

noinline int ks_expand_sym_checked(unsigned int off, char *buf, int max,
				   int *trunc)
{
	unsigned char enc[2 + KS_ENC_MAX];

	if (trunc)
		*trunc = 0;
	if (!buf || max <= 0)
		return 0;
	buf[0] = 0;
	if (off == UINT_MAX || !klnames_addr ||
	    klnames_addr > ULONG_MAX - off)
		return 0;
	return ks_expand_at(klnames_addr + off, enc, buf, max, trunc);
}

noinline int expand_sym(unsigned int off, char *buf, int max)
{
	return ks_expand_sym_checked(off, buf, max, NULL);
}

unsigned int get_sym_seq(int idx)
{
	unsigned int i, seq = 0;

	if (idx < 0 || (unsigned int)idx >= klnum_val)
		return (unsigned int)idx;
	if (klseqs_addr) {
		if (klseqs_stride == 4) {
			u32 v;

			if (safe_read(&v, (const void *)(klseqs_addr +
					(unsigned long)idx * 4), 4))
				return (unsigned int)idx;
			return v;
		}
		{
			unsigned char buf[3];

			if (safe_read(buf, (const void *)(klseqs_addr +
					(unsigned long)idx * 3), 3))
				return (unsigned int)idx;
			for (i = 0; i < 3; i++)
				seq = (seq << 8) | buf[i];
			return seq;
		}
	}
	return (unsigned int)idx;
}

noinline unsigned int get_sym_offset(unsigned int seq)
{
	unsigned char chunk[256];
	const u8 *p;
	unsigned int pos = 0, got = 0;

	if (!klnames_addr || seq >= klnum_val)
		return UINT_MAX;

	/* markers hold the stream offset of every 256th symbol; jump to
	 * the nearest one instead of walking the whole stream */
	if (ks_markers_usable() && seq >= 256) {
		unsigned int m = seq / 256;
		u32 mo;

		if (safe_read(&mo, (void *)(klmarks_addr + (unsigned long)m * 4), 4))
			return UINT_MAX;
		seq -= m * 256;
		p = (const u8 *)(klnames_addr + mo);
	} else {
		p = (const u8 *)klnames_addr;
	}

	for (unsigned int i = 0; i < seq; i++) {
		unsigned int len, hdr = 1;

		if (pos + 2 > got) {
			got = sizeof(chunk);
			if (safe_read(chunk, p, got)) {
				got = 0x1000U - ((unsigned long)p & 0xFFFU);
				if (got > sizeof(chunk))
					got = sizeof(chunk);
				if (safe_read(chunk, p, got))
					return UINT_MAX;
			}
			pos = 0;
		}
		len = chunk[pos];
		if (len & 0x80) {
			unsigned char lb;

			if (pos + 1 < got)
				lb = chunk[pos + 1];
			else if (safe_read(&lb, p + 1, 1))
				return UINT_MAX;
			len = (len & 0x7F) | (lb << 7);
			hdr = 2;
		}
		if (!len || len > KS_ENC_MAX)
			return UINT_MAX;
		p += hdr + len;
		pos += hdr + len;
		if ((unsigned long)(p - (const u8 *)klnames_addr) > UINT_MAX)
			return UINT_MAX;
	}
	return p - (const u8 *)klnames_addr;
}

DEFINE_MUTEX(ks_linear_lock);

static unsigned long name_to_addr_linear_locked(const char *name)
{
	const unsigned short *ti;
	const unsigned char *tt;
	unsigned int tt_len;
	char nbuf[KSYM_NAME_LEN];
	int idx, hit = 0, decoded = 0, retried = 0;
	struct slide_win w;

	ks_dbg("[kallrecon] linear: search '%s' n=%u\n", name, klnum_val);

	if (!ks_token_cache_get(&ti, &tt, &tt_len)) {
		ks_dbg("[kallrecon] linear: token cache FAIL\n");
		return 0;
	}

	if (slide_init(&w, klnames_addr, KS_WIN_SIZE, KS_WIN_MARGIN)) {
		ks_dbg("[kallrecon] linear: slide init FAIL\n");
		return 0;
	}

	for (idx = 0; idx < (int)klnum_val; ) {
		const unsigned char *name_start = slide_ptr(&w, slide_buf);
		int lb, elen, trunc, hdr = 1;

		if (w.off >= w.valid)
			goto window_end;
		lb = *name_start;
		elen = lb;
		if (lb & 0x80) {
			if (w.off + 2 > w.valid)
				goto window_end;
			elen = (lb & 0x7F) | (name_start[1] << 7);
			hdr = 2;
		}
		if (!elen || elen > KS_ENC_MAX)
			break;
		if (w.off + hdr + elen > w.valid)
			goto window_end;
		retried = 0;

		if (!ks_expand_raw_bounded(name_start, ti, tt, tt_len,
					   nbuf, sizeof(nbuf), &trunc)) {
			ks_dbg("[kallrecon] linear: decode fail idx=%d\n", idx);
			nbuf[0] = '\0';
		} else {
			decoded++;
		}
		{
			int sample = 0;

			if (idx < 5)
				sample = 1;
			else if (idx == (int)klnum_val / 2)
				sample = 1;
			else if (idx >= (int)klnum_val - 5)
				sample = 1;
			else if (nbuf[0] == 'k' && nbuf[1] == 'a')
				sample = 1;
			if (sample)
				ks_dbg("[kallrecon] linear: [%d] '%s'\n",
					idx, nbuf);
		}
		if (!trunc) {
			if (strcmp(nbuf, name) == 0) {
				hit = 1;
				ks_dbg("[kallrecon] linear: HIT idx=%d\n", idx);
				return sym_addr(idx);
			}
			if (ks_cleanup_name_chain(nbuf) &&
			    strcmp(nbuf, name) == 0) {
				hit = 1;
				ks_dbg("[kallrecon] linear: HIT(cln) idx=%d\n", idx);
				return sym_addr(idx);
			}
		}

		if (slide_next(&w, hdr + elen)) {
			ks_dbg("[kallrecon] linear: slide fail idx=%d\n", idx);
			break;
		}
		idx++;
		continue;
window_end:
		ks_dbg("[kallrecon] linear: window end idx=%d\n", idx);
		if (retried || slide_init(&w, slide_addr(&w),
					  KS_WIN_SIZE, KS_WIN_MARGIN))
			break;
		retried = 1;
	}

	ks_dbg("[kallrecon] linear: done idx=%d decoded=%d hit=%d\n",
		idx, decoded, hit);
	return 0;
}

/* linear scan shares slide_buf with discovery and variant lookups */
static unsigned long name_to_addr_linear(const char *name)
{
	unsigned long ret;

	mutex_lock(&ks_linear_lock);
	ret = name_to_addr_linear_locked(name);
	mutex_unlock(&ks_linear_lock);
	return ret;
}

#ifdef KALLRECON_MODULE_LOOKUP
static __nocfi unsigned long ks_call_module_klp(const char *name)
{
	unsigned long (*klp)(const char *name) = READ_ONCE(kallrecon_module_klp);

	return klp ? klp(name) : 0;
}
#endif

static noinline unsigned long ks_lookup_seqs(const char *name)
{
	int low = 0, high = (int)klnum_val - 1;
	char nbuf[KSYM_NAME_LEN];

	while (low <= high) {
		int mid = low + (high - low) / 2;
		unsigned int seq = get_sym_seq(mid);
		unsigned int off = get_sym_offset(seq);
		int trunc;

		if (off == UINT_MAX ||
		    !ks_expand_sym_checked(off, nbuf, sizeof(nbuf), &trunc))
			break;
		ks_cleanup_name_chain(nbuf);

		int r = strcmp(name, nbuf);

		if (r == 0 && trunc) {
			high = mid - 1;
			continue;
		}
		if (r > 0)
			low = mid + 1;
		else if (r < 0)
			high = mid - 1;
		else {
			unsigned int first = mid;

			while (first > 0) {
				unsigned int pseq = get_sym_seq(first - 1);
				unsigned int poff = get_sym_offset(pseq);

				if (poff == UINT_MAX ||
				    !ks_expand_sym_checked(poff, nbuf, sizeof(nbuf),
							   &trunc))
					break;
				if (trunc)
					break;
				ks_cleanup_name_chain(nbuf);
				if (strcmp(name, nbuf))
					break;
				first--;
			}
			return sym_addr(get_sym_seq(first));
		}
	}
	return 0;
}

unsigned long kallsyms_name_to_addr(const char *name)
{
	unsigned long addr;

	if (!name || !name[0])
		return 0;
	if (!klnum_val || !klnames_addr || !kloffs_addr ||
	    !klindex_addr || !kltable_addr)
		goto fallback;
	if (!klseqs_addr) {
		addr = name_to_addr_linear(name);
		if (addr)
			return addr;
		goto fallback;
	}
	addr = ks_lookup_seqs(name);
	if (addr)
		return addr;
fallback:
#ifdef KALLRECON_MODULE_LOOKUP
	return ks_call_module_klp(name);
#else
	return 0;
#endif
}

int sym_name_at(unsigned long addr, char *buf, int max)
{
	int low = 0, high = (int)klnum_val;

	if (!buf || max <= 0)
		return -1;
	buf[0] = '\0';
	if (!klnum_val || !kloffs_addr || !klnames_addr || addr < sym_addr(0))
		return -1;

	while (high - low > 1) {
		int mid = low + (high - low) / 2;

		if (sym_addr(mid) <= addr)
			low = mid;
		else
			high = mid;
	}

	unsigned int off = get_sym_offset(low);

	if (off == UINT_MAX || !expand_sym(off, buf, max))
		return -1;
	ks_cleanup_name_chain(buf);
	return low;
}
