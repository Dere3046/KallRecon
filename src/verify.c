// SPDX-License-Identifier: GPL-2.0-only
/*
 * verify.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/module.h>
#include <linux/printk.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include "../lib/core.h"
#include "verify.h"

/* kernels without the CFI backport (vanilla 5.10) do not define __nocfi */
#ifndef __nocfi
#define __nocfi
#endif

typedef int (*reg_kp_t)(struct kprobe *);
typedef void (*unreg_kp_t)(struct kprobe *);

static reg_kp_t reg_kp;
static unreg_kp_t unreg_kp;
static int kprobe_ok;

__nocfi
static int call_reg_kp(reg_kp_t fn, struct kprobe *kp)
{
	return fn(kp);
}

__nocfi
static void call_unreg_kp(unreg_kp_t fn, struct kprobe *kp)
{
	fn(kp);
}

typedef int (*sno_t)(char *, unsigned long);

__nocfi
static int call_sno(sno_t fn, char *buf, unsigned long addr)
{
	return fn(buf, addr);
}

static int probe_kprobe(void)
{
	unsigned long addr;
	struct kprobe kp = {
		.flags = KPROBE_FLAG_DISABLED,
	};

	reg_kp = (reg_kp_t)kallsyms_name_to_addr("register_kprobe");
	unreg_kp = (unreg_kp_t)kallsyms_name_to_addr("unregister_kprobe");

	if (!reg_kp || !unreg_kp) {
		kprobe_ok = -1;
		return 0;
	}

	addr = kallsyms_name_to_addr("sprint_symbol");
	if (!addr) {
		kprobe_ok = -1;
		return 0;
	}
	kp.addr = (kprobe_opcode_t *)addr;
	if (call_reg_kp(reg_kp, &kp) < 0) {
		kprobe_ok = -1;
		return 0;
	}
	call_unreg_kp(unreg_kp, &kp);
	kprobe_ok = 1;
	return 1;
}

static unsigned long resolve_addr(const char *name)
{
	unsigned long addr, ret;
	struct kprobe kp = {
		.flags = KPROBE_FLAG_DISABLED,
	};

	if (kprobe_ok == 0) {
		probe_kprobe();
	}
	if (kprobe_ok < 0) {
		return 0;
	}

	addr = kallsyms_name_to_addr(name);
	if (!addr) {
		return 0;
	}

	kp.addr = (kprobe_opcode_t *)addr;
	if (call_reg_kp(reg_kp, &kp) < 0) {
		return 0;
	}
	ret = (unsigned long)kp.addr;
	call_unreg_kp(unreg_kp, &kp);
	return ret;
}

void verify_kallsyms(void)
{
	unsigned long test_addr, lookup;
	char truth[256], our[256];
	sno_t sno;
	unsigned int op;
	int idx, match;

	test_addr = resolve_addr("kallsyms_lookup_name");
	if (!test_addr) {
		pr_info("[kallrecon] verify: kprobe unavailable\n");
		return;
	}

	if (!klnum_val || !kloffs_addr ||
	    !klnames_addr || !kltable_addr || !klindex_addr) {
		pr_info("[kallrecon] verify: kallsyms data incomplete\n");
		return;
	}

	pr_info("[kallrecon] verify: bootstrapping...\n");

	sno = (sno_t)kallsyms_name_to_addr("sprint_symbol_no_offset");
	if (sno) {
		call_sno(sno, truth, test_addr);
	} else {
		strcpy(truth, "(no sprint_symbol_no_offset)");
	}

	idx = sym_name_at(test_addr, our, sizeof(our));
	pr_info("[kallrecon] verify: addr->name [%d] '%s' %s\n", idx,
		our, strcmp(truth, our) == 0 ? "MATCH" : "MISMATCH");

	lookup = kallsyms_name_to_addr("kallsyms_lookup_name");
	match = lookup == test_addr;

	/* x86 IBT kprobe lands 4 bytes past symbol start */
	if (!match && lookup && test_addr == lookup + 4 &&
	    !safe_read(&op, (void *)lookup, 4) &&
	    (op == X86_ENDBR64_OP || op == X86_ENDBR64_NOP ||
	     op == X86_ENDBR64_POISON)) {
		match = 1;
	}
	pr_info("[kallrecon] verify: name->addr 0x%lx %s\n",
		lookup, match ? "MATCH" : "MISMATCH");
}

void dump_kallsyms_layout(void)
{
	if (!kloffs_addr || !klnum_val) {
		pr_info("[kallrecon] layout: insufficient data\n");
		return;
	}

	pr_info("[kallrecon] layout: %u symbols, %u markers\n",
		klnum_val, (klnum_val + KS_MARKER_STEP - 1) / KS_MARKER_STEP);
}
