// SPDX-License-Identifier: GPL-2.0-only
/*
 * discover.h
 *
 * Copyright (C) 2026 dere3046
 */

#ifndef DISCOVER_H
#define DISCOVER_H

#include "core.h"

#define KS_RUN_MIN		5000		/* min offsets run length */
#define KS_RUN_MAX		500000		/* run scan cap */
#define KS_FALLBACK_OFF		0x1000		/* token_table fallback guess */
#define KS_SCAN_BACK		0x400000	/* scan range below token_table */
#define KS_SCAN_FWD		0x200000	/* scan range above token_index */
#define KS_RB_SEARCH		4096		/* rb delta search range */
#define KS_RB_SKIP_MAX		20
#define KS_NUM_SEARCH		0x1000000	/* v3 num_syms search below names */
#define KS_NUM_V2_RANGE		0x300000
#define KS_NUM_V2_EST_WIN	0x10000
#define KS_NUM_BLK_SIZE		0x200
#define KS_NUM_SLOP		16
#define KS_OFFS_DELTA_MAX	64
#define KS_PCPU_EXT_MAX		100000		/* percpu extend entry cap */
#define KS_PCPU_MAX		0x10000000	/* percpu absolute address cap */
#define KS_SEQ_SAMPLES		5
#define KS_NAME_STRICT_MAX	128
#define KS_NAME_LOOSE_MAX	512
#define KS_NAME_CHECK_CNT	16

int kr_discover_layout(void);
void kr_discover_reset(void);
int kr_setup_token_table(unsigned long ti);
void kr_layout_from_offsets(unsigned long ti);
void kr_scan_bounds(unsigned long kltable, unsigned long ti,
		    unsigned long sback, unsigned long sfwd,
		    unsigned long *start_out, unsigned long *end_out);

#endif
