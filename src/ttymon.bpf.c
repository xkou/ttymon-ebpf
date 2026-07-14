// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * ttymon.bpf.c — eBPF TTY sniffer (TX via n_tty_write, RX via
 * n_tty_receive_buf_common). Filters by tty_struct->name (e.g. "ttyUSB0").
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "ttymon.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tty_filter);
} filter_map SEC(".maps");

static __always_inline int name_matches(const char *tty_name)
{
	__u32 key = 0;
	struct tty_filter *f;
	int i;

	f = bpf_map_lookup_elem(&filter_map, &key);
	if (!f)
		return 1; /* no filter installed → allow all */

	/* Empty filter name matches everything */
	if (f->name[0] == '\0')
		return 1;

#pragma unroll
	for (i = 0; i < TTYMON_TTY_NAME_LEN; i++) {
		char a = tty_name[i];
		char b = f->name[i];

		if (a != b)
			return 0;
		if (a == '\0')
			return 1;
	}
	return 1;
}

static __always_inline int emit_event(struct tty_struct *tty, const u8 *buf,
				      size_t count, __u8 dir)
{
	struct tty_event *e;
	char name[TTYMON_TTY_NAME_LEN] = {};
	__u32 capture;

	if (!tty || !buf || count == 0)
		return 0;

	bpf_core_read_str(name, sizeof(name), &tty->name);
	if (!name_matches(name))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->tid = (__u32)bpf_get_current_pid_tgid();
	e->len = (__u32)count;
	e->dir = dir;
	e->pad[0] = e->pad[1] = e->pad[2] = 0;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->tty_name, name, TTYMON_TTY_NAME_LEN);

	capture = count > TTYMON_DATA_MAX ? TTYMON_DATA_MAX : (__u32)count;
	e->data_len = capture;
	/*
	 * buf is a kernel pointer on both n_tty_write and
	 * n_tty_receive_buf_common paths.
	 */
	if (capture)
		bpf_probe_read_kernel(e->data, capture, buf);

	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * TX: userspace write path after copy-to-kernel.
 *   ssize_t n_tty_write(struct tty_struct *tty, struct file *file,
 *                       const unsigned char *buf, size_t nr)
 */
SEC("fentry/n_tty_write")
int BPF_PROG(ttymon_n_tty_write, struct tty_struct *tty, struct file *file,
	     const u8 *buf, size_t nr)
{
	return emit_event(tty, buf, nr, TTY_DIR_TX);
}

/*
 * RX: line-discipline receive path (device → host).
 *   size_t n_tty_receive_buf_common(struct tty_struct *tty,
 *                                   const unsigned char *cp,
 *                                   const unsigned char *fp,
 *                                   int count, ...)
 * Note: count is size_t in modern kernels (BTF says size_t).
 */
SEC("fentry/n_tty_receive_buf_common")
int BPF_PROG(ttymon_n_tty_receive, struct tty_struct *tty, const u8 *cp,
	     const u8 *fp, size_t count)
{
	return emit_event(tty, cp, count, TTY_DIR_RX);
}


