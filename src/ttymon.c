// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * ttymon — userspace loader for the TTY eBPF sniffer.
 *
 * Usage:
 *   sudo ./ttymon                     # all TTYs
 *   sudo ./ttymon -d ttyUSB0          # only /dev/ttyUSB0
 *   sudo ./ttymon -d /dev/ttyUSB0 -x  # hex dump of payload
 *   sudo ./ttymon -d ttyUSB0 -q       # quiet: payload content only
 *
 * Build produces a binary with the BPF object embedded via libbpf skeleton.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "ttymon.h"
#include "ttymon.skel.h"

static volatile sig_atomic_t exiting;

static void on_signal(int sig)
{
	(void)sig;
	exiting = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

/* Strip "/dev/" and pts "/" so users can pass /dev/ttyUSB0 or pts/0.
 * Kernel tty_struct->name uses forms like "ttyUSB0", "pts3" (no slash).
 */
static void normalize_tty_name(char *dst, size_t dst_sz, const char *arg)
{
	const char *p = arg;
	size_t i, j = 0;

	if (strncmp(p, "/dev/", 5) == 0)
		p += 5;

	for (i = 0; p[i] != '\0' && j + 1 < dst_sz; i++) {
		if (p[i] == '/')
			continue; /* pts/0 → pts0 */
		dst[j++] = p[i];
	}
	dst[j] = '\0';
}

static void print_ts(FILE *out, __u64 ts_ns)
{
	struct timespec wall;
	time_t sec;
	struct tm tm;
	char buf[32];
	__u32 ms;

	clock_gettime(CLOCK_REALTIME, &wall);
	/* Ringbuf timestamps are boot-time monotonic; show wall clock of
	 * delivery for readability. Per-event relative ns is still available
	 * as ts_ns if needed later. */
	sec = wall.tv_sec;
	ms = (__u32)(wall.tv_nsec / 1000000);
	localtime_r(&sec, &tm);
	strftime(buf, sizeof(buf), "%H:%M:%S", &tm);
	fprintf(out, "%s.%03u", buf, ms);
	(void)ts_ns;
}

static void print_ascii(FILE *out, const __u8 *data, __u32 len)
{
	__u32 i;

	fputc('"', out);
	for (i = 0; i < len; i++) {
		unsigned char c = data[i];

		if (c == '\\')
			fputs("\\\\", out);
		else if (c == '"')
			fputs("\\\"", out);
		else if (c == '\n')
			fputs("\\n", out);
		else if (c == '\r')
			fputs("\\r", out);
		else if (c == '\t')
			fputs("\\t", out);
		else if (c >= 0x20 && c < 0x7f)
			fputc(c, out);
		else
			fprintf(out, "\\x%02x", c);
	}
	fputc('"', out);
}

static void print_hex(FILE *out, const __u8 *data, __u32 len)
{
	__u32 i;

	for (i = 0; i < len; i++) {
		if (i)
			fputc(' ', out);
		fprintf(out, "%02x", data[i]);
	}
}

struct print_ctx {
	bool hex;
	bool quiet;
};

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	struct print_ctx *pc = ctx;
	const struct tty_event *e = data;
	const char *dir;

	if (data_sz < sizeof(*e))
		return 0;

	/* Quiet: only payload content (raw bytes, or hex with -x). */
	if (pc->quiet) {
		if (pc->hex) {
			print_hex(stdout, e->data, e->data_len);
			putchar('\n');
		} else {
			fwrite(e->data, 1, e->data_len, stdout);
		}
		fflush(stdout);
		return 0;
	}

	dir = e->dir == TTY_DIR_TX ? "TX" : "RX";

	print_ts(stdout, e->ts_ns);
	printf(" %-7s %-3s pid=%-6u comm=%-16s len=%-4u ",
	       e->tty_name, dir, e->pid, e->comm, e->len);

	if (pc->hex)
		print_hex(stdout, e->data, e->data_len);
	else
		print_ascii(stdout, e->data, e->data_len);

	if (e->data_len < e->len)
		printf(" ...(+%u)", e->len - e->data_len);
	putchar('\n');
	fflush(stdout);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"\n"
		"Monitor TTY device I/O using eBPF (n_tty TX/RX paths).\n"
		"\n"
		"Options:\n"
		"  -d <name>   Only this TTY (e.g. ttyUSB0 or /dev/ttyUSB0)\n"
		"  -x          Hex dump of payload (default: escaped ASCII)\n"
		"  -q          Quiet: print payload content only (no metadata)\n"
		"  -h          Show this help\n"
		"\n"
		"Requires root (or CAP_BPF + CAP_PERFMON) and a BTF-enabled kernel.\n"
		"BPF object is embedded; no .o file needed at runtime.\n",
		prog);
}

int main(int argc, char **argv)
{
	struct ttymon *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct tty_filter filter = {};
	struct print_ctx pctx = { .hex = false, .quiet = false };
	int err = 0;
	int opt;
	__u32 key = 0;

	while ((opt = getopt(argc, argv, "d:xqh")) != -1) {
		switch (opt) {
		case 'd':
			normalize_tty_name(filter.name, sizeof(filter.name),
					   optarg);
			break;
		case 'x':
			pctx.hex = true;
			break;
		case 'q':
			pctx.quiet = true;
			break;
		case 'h':
		default:
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}

	libbpf_set_print(libbpf_print_fn);

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	skel = ttymon__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF skeleton\n");
		return 1;
	}

	err = ttymon__load(skel);
	if (err) {
		fprintf(stderr, "failed to load BPF skeleton: %d\n", err);
		goto cleanup;
	}

	/* Install device name filter before attaching */
	err = bpf_map__update_elem(skel->maps.filter_map, &key, sizeof(key),
				   &filter, sizeof(filter), BPF_ANY);
	if (err) {
		fprintf(stderr, "failed to set filter: %d\n", err);
		goto cleanup;
	}

	err = ttymon__attach(skel);
	if (err) {
		fprintf(stderr,
			"failed to attach BPF programs: %d\n"
			"Hint: need root/CAP_BPF; fentry requires BTF "
			"(/sys/kernel/btf/vmlinux).\n",
			err);
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event,
			      &pctx, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %d\n", err);
		goto cleanup;
	}

	if (!pctx.quiet)
		fprintf(stderr, "ttymon: monitoring %s (Ctrl-C to stop)\n",
			filter.name[0] ? filter.name : "all TTYs");

	while (!exiting) {
		err = ring_buffer__poll(rb, 200 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring buffer poll error: %d\n", err);
			break;
		}
	}

cleanup:
	ring_buffer__free(rb);
	ttymon__destroy(skel);
	return err < 0 ? 1 : 0;
}
