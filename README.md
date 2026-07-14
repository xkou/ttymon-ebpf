# ttymon

**ttymon** is a standalone eBPF tool that monitors TTY device I/O in real time.
Use it to sniff serial ports such as `/dev/ttyUSB0`, pseudo-terminals, or any
other device that goes through the kernel **n_tty** line discipline.

It attaches lightweight **fentry** probes, filters by TTY name, and prints each
TX/RX chunk as escaped ASCII or a hex dump.

```
sudo ./build/ttymon -d /dev/ttyUSB0 -x
```

```
14:22:01.123 ttyUSB0 TX  pid=1234   comm=minicom          len=5    41 54 0d 0a 0a
14:22:01.145 ttyUSB0 RX  pid=0      comm=kworker/u32:0    len=4    4f 4b 0d 0a
```

---

## Features

- **TX capture** — host → device writes (`n_tty_write`)
- **RX capture** — device → host data (`n_tty_receive_buf_common`)
- **Device filter** — match a single TTY (e.g. `ttyUSB0`) or watch all
- **Payload dump** — escaped ASCII (default) or hex (`-x`)
- **CO-RE / BTF** — works across BTF-enabled kernels without per-kernel rebuilds of field offsets
- **Embedded BPF** — bytecode is built into the userspace binary via a libbpf skeleton

---

## Requirements

| Component | Notes |
|-----------|--------|
| Linux kernel | BTF enabled (`/sys/kernel/btf/vmlinux`) |
| Privileges | root, or `CAP_BPF` + `CAP_PERFMON` |
| Build tools | `clang`, `bpftool`, `gcc`/`cc`, `make` |
| Libraries | `libbpf-dev`, `libelf`, zlib, libzstd |

### Debian / Ubuntu

```bash
sudo apt-get install -y clang bpftool libbpf-dev libelf-dev zlib1g-dev libzstd-dev
```

Confirm BTF is available:

```bash
ls /sys/kernel/btf/vmlinux
```

---

## Build

```bash
make
# → build/ttymon
```

What `make` does:

1. Generates `include/vmlinux.h` from the running kernel BTF
2. Compiles `src/ttymon.bpf.c` to BPF bytecode
3. Runs `bpftool gen skeleton` to embed the BPF object
4. Links the userspace loader into `build/ttymon`

### Make targets

| Target | Description |
|--------|-------------|
| `make` / `make all` | Build `build/ttymon` |
| `make clean` | Remove `build/` and generated `vmlinux.h` |
| `make run` | Build and run: `sudo ./build/ttymon -d ttyUSB0 -x` |
| `make run DEVICE=ttyACM0` | Same for another device |
| `make STATIC=1` / `make static` | Fully static userspace binary |
| `make vmlinux` | Only generate `include/vmlinux.h` |

Switching between dynamic and static always relinks (link mode is tracked).
On Debian/Ubuntu, static builds use `src/eu_stubs.c` to satisfy missing
`eu_*` symbols in static `libelf.a`. The BPF program is embedded either way.

---

## Usage

```bash
sudo ./build/ttymon [options]
```

### Options

| Option | Description |
|--------|-------------|
| `-d <name>` | Only this TTY. Accepts `ttyUSB0`, `/dev/ttyUSB0`, `pts/0` (normalized to kernel name `pts0`) |
| `-x` | Hex dump of payload (default: escaped ASCII) |
| `-q` | Quiet: print payload content only (no timestamp/metadata/banner) |
| `-h` | Help |

### Examples

```bash
# All TTY traffic (noisy on a desktop with open terminals)
sudo ./build/ttymon

# USB-serial adapter only
sudo ./build/ttymon -d ttyUSB0
sudo ./build/ttymon -d /dev/ttyUSB0 -x

# Pseudo-terminal (kernel name is ptsN, not pts/N)
sudo ./build/ttymon -d pts0
sudo ./build/ttymon -d pts/3 -x

# Quiet: raw payload only (good for piping)
sudo ./build/ttymon -d ttyUSB0 -q
sudo ./build/ttymon -d ttyUSB0 -q -x   # hex content only

# Convenience wrapper (default device: ttyUSB0)
make run
make run DEVICE=ttyACM0
```

Stop with **Ctrl-C**.

---

## Output format

```
HH:MM:SS.mmm  <tty>  <dir>  pid=<pid>  comm=<comm>  len=<n>  <payload>
```

| Field | Meaning |
|-------|---------|
| timestamp | Local wall-clock time when the event is printed |
| tty | Kernel TTY name (`ttyUSB0`, `pts3`, …) |
| dir | `TX` = host→device, `RX` = device→host |
| pid / comm | Process that performed the write (RX may show a kworker) |
| len | Original I/O length in bytes |
| payload | Up to 256 bytes; longer I/O shows `...(+N)` |

ASCII mode escapes control characters (`\n`, `\r`, `\xHH`, …).  
Hex mode prints space-separated bytes.

---

## Architecture

```
  userspace app                     kernel n_tty                     ttymon
  (minicom, …)                      line discipline                  userspace
 ─────────────                     ───────────────                  ─────────
       │ write()                          │                              │
       ├───────────────────────────────► n_tty_write ──fentry──────────►│ TX event
       │                                  │                              │
  device / UART                           │                              │
       │ RX data                          │                              │
       ├────────────────► n_tty_receive_buf_common ──fentry────────────►│ RX event
       │                                  │                              │
       │                                  │         ring buffer          │
       │                                  └─────────────────────────────►│ print
```

### Project layout

```
ttymon/
├── Makefile              # build rules
├── README.md
├── src/
│   ├── ttymon.bpf.c      # eBPF programs (fentry hooks)
│   ├── ttymon.c          # userspace loader & pretty-printer
│   └── ttymon.h          # shared event / filter structs
├── include/
│   └── vmlinux.h         # generated at build time (not checked in)
└── build/
    ├── ttymon.bpf.o      # intermediate BPF object
    ├── ttymon.skel.h     # generated libbpf skeleton
    └── ttymon            # final binary
```

### Kernel hooks

| Direction | Function | Role |
|-----------|----------|------|
| TX | `fentry/n_tty_write` | Data already copied into a kernel buffer on the write path |
| RX | `fentry/n_tty_receive_buf_common` | Bytes delivered into the line discipline from the driver |

### Maps

| Map | Type | Purpose |
|-----|------|---------|
| `events` | `BPF_MAP_TYPE_RINGBUF` | Event stream to userspace (256 KiB) |
| `filter_map` | `BPF_MAP_TYPE_ARRAY` (1 slot) | Optional TTY name filter; empty name = match all |

### Event record (`struct tty_event`)

| Field | Description |
|-------|-------------|
| `ts_ns` | `bpf_ktime_get_ns()` timestamp |
| `pid` / `tid` | Current task identifiers |
| `len` | Original length |
| `data_len` | Captured length (≤ 256) |
| `dir` | `TTY_DIR_TX` or `TTY_DIR_RX` |
| `comm` | Task command name |
| `tty_name` | `tty_struct->name` |
| `data[]` | Payload bytes |

---

## Limitations

- Only traffic through the **n_tty** line discipline is visible. Raw/PPP/other
  ldiscs will not show up.
- Payload capture is capped at **256 bytes** per event; full length is still
  reported in `len`.
- High-volume TTYs (busy interactive `pts` sessions) can produce a lot of
  output — prefer `-d` to filter.
- Needs a BTF-enabled kernel and sufficient capabilities to attach fentry
  programs.

---

## Troubleshooting

| Symptom | What to check |
|---------|----------------|
| `failed to load BPF skeleton` | Kernel too old, or missing BTF (`ls /sys/kernel/btf/vmlinux`) |
| `failed to attach BPF programs` | Run as root; confirm fentry is supported; `dmesg` for verifier errors |
| No events for `/dev/ttyUSB0` | Device open and in use? Name is `ttyUSB0` (no `/dev/`). Is the port using n_tty? |
| Flood of `pts*` events | Filter with `-d ttyUSB0` instead of monitoring all TTYs |
| Build fails on `vmlinux.h` | Install `bpftool` and ensure `/sys/kernel/btf/vmlinux` exists |
| `make STATIC=1` does nothing | Fixed: link mode is stamped; try again or `make static` |
| `STATIC=1` link errors | Install static zlib/zstd; ensure `libbpf-dev` provides `libbpf.a` |

### Quick self-test (no USB device)

```bash
sudo timeout 5 stdbuf -oL ./build/ttymon -d pts3 &
sleep 0.5
python3 -c '
import os, pty, time
m, s = pty.openpty()
print("opened", os.ttyname(s))
os.write(s, b"HELLO_TX\n")
time.sleep(0.1)
os.write(m, b"HELLO_RX\n")
time.sleep(0.3)
os.close(s); os.close(m)
'
```

You should see `TX` / `RX` lines for `pts3` with the HELLO payloads
(adjust `-d ptsN` to match the printed path).

---

## License

Dual license: **LGPL-2.1 OR BSD-2-Clause** (same style as libbpf examples).
