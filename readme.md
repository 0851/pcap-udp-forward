# pcap-udp-forward

基于 libpcap 抓取指定网卡上的数据包，提取传输层载荷并通过 UDP 转发到一个或多个 `host:port` 目标，适用于流量回放、联调和抓包转发场景。

## 特性

- 支持同时监听多个网卡并并发转发
- 支持配置多个目标地址，并自动生成排除目标流量的 BPF 条件，避免转发回环
- 每个目标复用一条已连接的 UDP socket，不在每个数据包上重复解析地址和建连
- 默认关闭逐包发送日志，降低高流量场景下的日志开销；可通过 `--verbose` 开启
- 支持 `-l` 列出本机网卡及地址

## 依赖

- Go 1.13+
- libpcap 开发库
  - macOS：系统自带
  - Debian/Ubuntu：`sudo apt-get install libpcap-dev`
  - Windows：安装 Npcap，并启用 WinPcap 兼容模式

抓包通常需要管理员或 root 权限，具体取决于系统对 BPF 设备的权限配置。

## 构建

```bash
go build -o pcap-udp-forward .
```

交叉编译可使用 makefile 中已有目标（需要本机安装 `upx`）：

```bash
make forward-linux
make forward-darwin
make forward-windows
make forward-mips
```

构建产物分别位于 `build/<os>/<arch>/` 和 `upx/<os>/<arch>/`。

## 使用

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

参数说明：

- `-s, --source`：抓包网卡名称，可重复指定多个网卡
- `-f, --filter`：libpcap BPF 过滤表达式，建议使用 `udp port ...` 限制为 UDP 流量
- `-d, --dest`：转发目标 `address:port`，可重复指定多个目标
- `-l, --list`：列出本机网卡及其 IP、掩码后退出
- `--verbose`：打印每个转发数据包的日志，排查问题时使用，高流量下会明显影响性能

### BPF 过滤示例

filter 参数使用 [BPF 语法](https://biot.com/capstats/bpf.html)：

```bash
# 过滤指定 IP
host 10.1.1.3

# 过滤网段
net 128.3.0.0/16

# 过滤指定端口
port 53

# 过滤主机和端口
host 8.8.8.8 and udp port 53

# 过滤网段和端口
net 199.16.156.0/22 and port 80

# 过滤非本机 Web 流量
(port 80 or port 443) and not host 192.168.0.1
```

## 示例

```bash
# 获取所有网卡设备
./pcap-udp-forward -l

# 抓取指定网卡 UDP 53 流量，转发到单个目标
./pcap-udp-forward -s eth0 -f "udp port 53" -d 127.0.0.1:8080

# 转发到多个目标（macOS 网卡名通常为 en0）
./pcap-udp-forward -s en0 -f "udp port 57" -d 127.0.0.1:8080 -d 127.0.0.1:9000

# 同时监听多个网卡
./pcap-udp-forward -s en0 -s en1 -f "udp port 53" -d 127.0.0.1:8080

# 打印逐包发送日志
./pcap-udp-forward -s en0 -f "udp port 53" -d 127.0.0.1:8080 --verbose
```

## 实现说明

- 目标地址在启动时解析一次，每个目标复用一条 UDP 连接，避免逐包 `ResolveUDPAddr`、`DialUDP` 和 `Close`
- BPF 过滤条件在启动时拼接一次，多目标使用 `or` 组合，最终形如 `filter and (not ((dst host a and dst port p) or (dst host b and dst port q)))`，用于排除发往目标地址的流量，防止回环
- 抓包到的数据包转发其传输层载荷；请通过 filter 控制抓取的协议范围（例如只抓 UDP）
- 默认仅记录启动、过滤条件和错误日志，逐包 `[Send]` 日志需显式开启 `--verbose`

## 测试

测试使用模拟抓包句柄与本地 UDP 接收端，不需要 root 权限和真实网卡：

```bash
go test ./...

# 覆盖率
go test -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```
