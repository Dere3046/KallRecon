// SPDX-License-Identifier: GPL-2.0-only
/*
 * verify.h
 *
 * Copyright (C) 2026 dere3046
 */

#ifndef VERIFY_H
#define VERIFY_H

#define X86_ENDBR64_OP		0xFA1E0FF3U
#define X86_ENDBR64_NOP		0x001F0F66U
#define X86_ENDBR64_POISON	0xD6401F0FU

void verify_kallsyms(void);
void dump_kallsyms_layout(void);

#endif
