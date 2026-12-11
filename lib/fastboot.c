// SPDX-License-Identifier: GPL-2.0-only
/*
 * fastboot.c
 *
 * Copyright (C) 2026 dere3046
 */

#ifdef KALLRECON_FAST_BOOT

#include <linux/kallsyms.h>
#include <linux/string.h>
#include "core.h"
#include "hint.h"
#include "fastboot.h"

/* sprint walk both ways from the anchor in turn, LTO decides which
 * side holds the target, best effort only and a miss falls back to
 * the full lookup */

/* one step from *addr: 1 found 0 advanced -1 dead end
 * found leaves *addr at the symbol start */
static int fast_hex_val(char c, unsigned long *out)
{
	if (c >= '0' && c <= '9') {
		*out = c - '0';
		return 1;
	}
	if (c >= 'a' && c <= 'f') {
		*out = c - 'a' + 10;
		return 1;
	}
	if (c >= 'A' && c <= 'F') {
		*out = c - 'A' + 10;
		return 1;
	}
	return 0;
}

static int fast_step(unsigned long *addr, int up)
{
	static const char klp_name[] = "kallsyms_lookup_name";
	char buf[KSYM_SYMBOL_LEN];
	char *plus;
	unsigned long off = 0, size = 0;
	const char *q;
	unsigned long d;

	sprint_symbol(buf, *addr);

	plus = strrchr(buf, '+');
	if (!plus) {
		return -1;
	}

	/* sscanf is not exported */
	q = plus + 1;
	if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
		q += 2;
	}
	while (*q && *q != '/') {
		if (!fast_hex_val(*q++, &d)) {
			return -1;
		}
		off = (off << 4) | d;
	}
	if (*q++ != '/') {
		return -1;
	}
	if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
		q += 2;
	}
	while (*q) {
		if (!fast_hex_val(*q++, &d)) {
			break;
		}
		size = (size << 4) | d;
	}

	if (!strncmp(buf, klp_name, sizeof(klp_name) - 1)) {
		char e = buf[sizeof(klp_name) - 1];

		if (e == '+' || e == '$' ||
		    !strncmp(buf + sizeof(klp_name) - 1, ".llvm.", 6)) {
			*addr -= off;
			return 1;
		}
	}

	if (up) {
		if (!size || size <= off) {
			return -1;
		}
		*addr = (*addr - off) + size;
	} else {
		if (off) {
			*addr = (*addr - off) - 1;
		} else if (*addr > 1) {
			*addr -= 1;
		} else {
			return -1;
		}
	}
	return 0;
}

unsigned long fast_find_klp(void)
{
	unsigned long up = sprint_addr, down = sprint_addr;
	int up_dead = 0, down_dead = 0;
	int i, r;

	for (i = 0; i < KS_FASTBOOT_MAX_STEPS && (!up_dead || !down_dead); i++) {
		if (!(i & KS_TIMEOUT_STRIDE) && kr_timeout_hit()) {
			break;
		}
		if (!up_dead) {
			r = fast_step(&up, 1);
			if (r > 0) {
				return up;
			}
			up_dead = r < 0;
		}
		if (!down_dead) {
			r = fast_step(&down, 0);
			if (r > 0) {
				return down;
			}
			down_dead = r < 0;
		}
	}
	return 0;
}

#endif
