// SPDX-License-Identifier: GPL-2.0-only
/*
 * symbol.h
 *
 * Copyright (C) 2026 dere3046
 */

#ifndef SYMBOL_H
#define SYMBOL_H

#include <linux/mutex.h>

#define KS_TT_SIZE		2048
#define KS_ENC_MAX		510
#define KS_HDR_LONG		0x80
#define KS_HDR_MASK		0x7F
#define KS_CLEANUP_PROBE	8192
#define KS_EXPAND_PREFETCH	64
#define KS_OFFSET_CHUNK		256
#define KS_PROBE_NAME_MAX	256

extern unsigned short ti_buf[256];
extern unsigned char tt_buf[KS_TT_SIZE];
extern struct mutex ks_linear_lock;

int ks_expand_raw(const unsigned char *enc, const unsigned short *ti,
		  const unsigned char *tt, char *buf, int max);
int ks_expand_raw_bounded(const unsigned char *enc, const unsigned short *ti,
			  const unsigned char *tt, unsigned int tt_len,
			  char *buf, int max, int *trunc);
int ks_expand_sym_checked(unsigned int off, char *buf, int max, int *trunc);
int ks_token_cache_get(const unsigned short **ti, const unsigned char **tt,
		       unsigned int *tt_len);
void kr_token_cache_reset(void);
void kr_token_cache_prime(void);

int ks_markers_usable(void);

void kr_verify_markers(void);
void kr_markers_reset(void);
void kr_cleanup_reset(void);

#endif
