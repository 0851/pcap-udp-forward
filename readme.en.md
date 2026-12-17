# pcap-udp-forward

[简体中文](readme.md) | [English](readme.en.md)

`pcap-udp-forward` is a **packet capture based UDP forwarder** written in Go with libpcap. It captures packets from one or more network interfaces, extracts the transport-layer payload, and forwards it over UDP to one or more `host:port` destinations. It is useful for traffic replay, capture forwarding, traffic mirroring, and debugging.

**Keywords**: pcap UDP forwarder, packet capture forwarder, live pcap forward, network interface capture, traffic replay, pcap replay, traffic mirroring, libpcap, gopacket, BPF filter, 抓包转发, 流量回放

## When to Use

- **Traffic replay**: replay captured UDP traffic from production or test environments to a local or downstream service to reproduce issues or verify behavior.
- **Debugging and integration**: forward UDP packets from an isolated or production network to a local mock/debug service, or to a Wireshark/tcpdump listening port.
- **Traffic mirroring / duplication**: send traffic matching a BPF filter from a network interface to multiple analysis, monitoring, or storage destinations at once.
- **Protocol development and testing**: feed real UDP traffic into your own service to validate parsing, monitoring, and load behavior.
- **Security and observability**: forward matching traffic to IDS, audit, or analytics components.

This tool is not intended for:

- TCP forwarding, reliable delivery, or application-layer protocol reassembly;
- saving complete pcap files to disk (use tcpdump, tshark, or similar tools);
- scenarios that require lossless, strictly ordered delivery.

The forwarder sends transport-layer payloads over UDP. Limit captured traffic to UDP with `-f` (for example, `udp port 53`). UDP delivery and ordering are not guaranteed.

## Features

- Capture from multiple network interfaces simultaneously and forward concurrently
- Support multiple destination addresses with an auto-generated BPF exclusion clause to prevent forwarding loops
- Reuse one connected UDP socket per destination instead of resolving and dialing per packet
- Per-packet send logs are disabled by default to reduce logging overhead under high traffic; enable with `--verbose`
- List local network interfaces and addresses with `-l`

## Requirements

- Go 1.13+
- libpcap development library
  - macOS: included with the system
  - Debian/Ubuntu: `sudo apt-get install libpcap-dev`
  - Windows: install Npcap and enable WinPcap compatibility mode

Capturing packets usually requires administrator or root privileges, depending on how BPF device permissions are configured on your system.

## Build

```bash
go build -o pcap-udp-forward .
```

Cross-compilation targets are available in the makefile (requires `upx` installed locally):

```bash
make forward-linux
make forward-darwin
make forward-windows
make forward-mips
```

Build artifacts are placed in `build/<os>/<arch>/` and `upx/<os>/<arch>/`.

## Usage

```text
NAME:
   pcap-udp-forward - forward packet with udp

USAGE:
   pcap-udp-forward [global options] command [command options] [arguments...]

GLOBAL OPTIONS:
   --source value, -s value  source pcap interface name
   --filter value, -f value  pcap filter string
   --dest value, -d value    destination ip address and port , address:port
   --list, -l                show device list
   --verbose                 log every forwarded packet
   --help, -h                show help
   --version, -v             print the version
```

Options:

- `-s, --source`: capture interface name; repeatable to capture from multiple interfaces
- `-f, --filter`: libpcap BPF filter expression; using `udp port ...` is recommended to limit traffic to UDP
- `-d, --dest`: destination `address:port`; repeatable for multiple destinations
- `-l, --list`: list local interfaces with their IP addresses and netmasks, then exit
- `--verbose`: log every forwarded packet; useful for troubleshooting, but adds noticeable overhead under high traffic

### BPF Filter Examples

The filter option uses [BPF syntax](https://biot.com/capstats/bpf.html):

```bash
# Filter by IP address
host 10.1.1.3

# Filter by network
net 128.3.0.0/16

# Filter by port
port 53

# Filter by host and port
host 8.8.8.8 and udp port 53

# Filter by network and port
net 199.16.156.0/22 and port 80

# Filter non-local web traffic
(port 80 or port 443) and not host 192.168.0.1
```

## Examples

```bash
# List all network interfaces
./pcap-udp-forward -l

# Capture UDP port 53 traffic and forward to one destination
./pcap-udp-forward -s eth0 -f "udp port 53" -d 127.0.0.1:8080

# Forward to multiple destinations (macOS interfaces are usually en0)
./pcap-udp-forward -s en0 -f "udp port 57" -d 127.0.0.1:8080 -d 127.0.0.1:9000

# Capture from multiple interfaces
./pcap-udp-forward -s en0 -s en1 -f "udp port 53" -d 127.0.0.1:8080

# Print per-packet send logs
./pcap-udp-forward -s en0 -f "udp port 53" -d 127.0.0.1:8080 --verbose
```

## FAQ

**Will forwarded packets be captured again and cause a loop?**

No. The tool appends exclusion clauses for each destination address and port to the BPF filter, for example `udp port 53 and (not ((dst host 127.0.0.1 and dst port 8080)))`, to prevent forwarding loops.

**Why is there no per-packet send log by default?**

Per-packet logging adds significant overhead under high traffic. Only startup parameters, filters, and errors are logged by default. Use `--verbose` when troubleshooting.

**Does it support TCP or other protocols?**

The tool extracts transport-layer payloads and sends them over UDP, so it is best suited to UDP traffic. Use `-f` to explicitly restrict captured protocols. For TCP forwarding, protocol reassembly, or saving complete pcap files, use a dedicated tool.

**What if I get a permission error when running it?**

Packet capture requires administrator or root privileges. Run it with `sudo`, or configure BPF/pcap access permissions for your user according to your system's requirements.

## Implementation Notes

- Destinations are resolved once at startup; each destination reuses one UDP connection to avoid per-packet `ResolveUDPAddr`, `DialUDP`, and `Close` calls
- The BPF filter is built once at startup. Multiple destinations are combined with `or`, producing a filter like `filter and (not ((dst host a and dst port p) or (dst host b and dst port q)))` to exclude traffic addressed to the forwarding targets and prevent loops
- Captured packets are forwarded by their transport-layer payload; use the filter option to control which protocols are captured (for example, UDP only)
- By default only startup, filter, and error logs are written; per-packet `[Send]` logs require `--verbose`

## Testing

Tests use simulated capture handles and a local UDP receiver, so they do not require root privileges or a real network interface:

```bash
go test ./...

# Coverage
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```
