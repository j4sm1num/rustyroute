# rustyroute

My traceroute in Rust. It runs on Linux, macOS and Windows, supports IPv4 and IPv6, and sends probes over UDP or ICMP.

```
$ sudo rustyroute 1.1.1.1
rustyroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets
 1  router.lan (192.168.1.1)  1.204 ms  0.981 ms  0.953 ms
 2  10.20.0.1 (10.20.0.1)  4.512 ms  4.330 ms  4.871 ms
 3  * * *
 4  one.one.one.one (1.1.1.1)  9.102 ms  8.877 ms  9.004 ms
```

Several hops are probed at the same time, so a trace finishes faster than with the regular `traceroute`.

## Installation

Requires Rust 1.85+ ([rustup.rs](https://rustup.rs)).

**Linux / macOS**

```sh
git clone https://github.com/j4sm1num/rustyroute.git && cd rustyroute
./install.sh
```

The script builds the program and installs it to `/usr/local/bin`. To use a different location, set it with `PREFIX=~/.local ./install.sh`. On Linux the script also grants the binary `cap_net_raw`, so it can run without `sudo`.

Uninstall: `./install.sh --uninstall`

**Windows** (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

The program is installed to `%LOCALAPPDATA%\Programs\rustyroute` and added to PATH. Uninstall: run the same script with the `-Uninstall` flag.

## Usage

```
rustyroute [options] <host> [packet_len]
```

On macOS (and on Linux without `cap_net_raw`) the program must be run with `sudo`, because it uses raw sockets. On Windows no administrator rights are needed.

| Option | Description | Default |
|---|---|---|
| `-4`, `-6` | IPv4 / IPv6 only | |
| `-I` | ICMP probes | on Windows |
| `-U` | UDP probes (not supported on Windows) | on Linux/macOS |
| `-M METHOD` | probe method: `icmp` or `udp` | |
| `-f N` | first TTL | 1 |
| `-m N` | max hops | 30 |
| `-q N` | probes per hop | 3 |
| `-w SEC` | time to wait for a reply | 5 |
| `-N N` | probes in flight at once | 16 |
| `-z MS` | pause between probes | 0 |
| `-p PORT` | base UDP port | 33434 |
| `-s ADDR` | source address | |
| `-n` | don't resolve hostnames | |

`packet_len` is the total probe size in bytes, including the IP header (default 60 for IPv4, 80 for IPv6, max 1500).

Run `rustyroute --help` for the full list.

Exit codes: `0` means the host was reached, `1` means it was not reached, `2` means an error occurred.

## Building and testing

```sh
cargo build --release
cargo test
```

## Roadmap

- TCP SYN probes
- UDP on Windows
