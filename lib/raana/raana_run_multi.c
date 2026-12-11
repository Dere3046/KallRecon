// SPDX-License-Identifier: GPL-2.0-only
/*
 * raana_run_multi.c
 *
 * Copyright (C) 2026 dere3046
 */

#include <linux/kthread.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/cpumask.h>

#include "raana.h"

static int raana_worker_thread(void *data)
{
	struct raana_worker *wk = data;

	return raana_token_worker(wk);
}

int raana_run(struct raana_ctx *ctx)
{
	struct raana_worker *wks;
	struct task_struct *tsks[RAANA_MAX_WORKERS] = { NULL };
	struct task_struct *tsk;
	int n, i, started;

	n = num_online_cpus();
	if (n > RAANA_MAX_WORKERS) {
		n = RAANA_MAX_WORKERS;
	}
	if (n < 1) {
		n = 1;
	}

	wks = kcalloc(n, sizeof(*wks), GFP_KERNEL);
	if (!wks) {
		return 0;
	}

	for (i = 0; i < n; i++) {
		wks[i].ctx = ctx;
		wks[i].id = i;
	}

	started = 0;
	for (i = 0; i < n; i++) {
		tsk = kthread_create(raana_worker_thread, &wks[i], "raana%d", i);
		if (IS_ERR(tsk)) {
			break;
		}
		get_task_struct(tsk);
		tsks[started++] = tsk;
		wake_up_process(tsk);
	}

	if (!started) {
		raana_token_worker(&wks[0]);
	}
	for (i = 0; i < started; i++) {
		kthread_stop(tsks[i]);
		put_task_struct(tsks[i]);
	}

	kfree(wks);
	return ctx->nti != 0;
}
