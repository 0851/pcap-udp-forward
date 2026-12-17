package main

import (
	"bytes"
	"errors"
	"io"
	"io/ioutil"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type fakeCaptureHandle struct {
	linkType  layers.LinkType
	filter    string
	filterErr error
	closed    bool
}

func (f *fakeCaptureHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return nil, gopacket.CaptureInfo{}, io.EOF
}

func (f *fakeCaptureHandle) SetBPFFilter(expr string) error {
	f.filter = expr
	return f.filterErr
}

func (f *fakeCaptureHandle) LinkType() layers.LinkType {
	return f.linkType
}

func (f *fakeCaptureHandle) Close() {
	f.closed = true
}

type fakePacketStream struct {
	packets chan gopacket.Packet
}

func (f *fakePacketStream) Packets() chan gopacket.Packet {
	return f.packets
}

type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write failed")
}

type udpReceiver struct {
	conn *net.UDPConn
	port string
}

func newUDPReceiver(t *testing.T) *udpReceiver {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := conn.LocalAddr().(*net.UDPAddr)
	return &udpReceiver{conn: conn, port: strconv.Itoa(addr.Port)}
}

func (r *udpReceiver) read(t *testing.T) string {
	t.Helper()
	if err := r.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, _, err := r.conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return string(buf[:n])
}

func (r *udpReceiver) close() {
	_ = r.conn.Close()
}

func buildUDPPacket(t *testing.T, payload []byte) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
			DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
			EthernetType: layers.EthernetTypeIPv4,
		},
		&layers.IPv4{
			Version:  4,
			TTL:      64,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    net.IPv4(127, 0, 0, 1),
			DstIP:    net.IPv4(127, 0, 0, 1),
		},
		&layers.UDP{SrcPort: 12345, DstPort: 53},
		gopacket.Payload(payload),
	)
	if err != nil {
		t.Fatalf("serialize udp packet: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func buildErrorPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	raw := []byte{
		0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x00,
		0x45,
	}
	packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
	if packet.ErrorLayer() == nil {
		t.Fatal("expected malformed packet to contain an error layer")
	}
	return packet
}

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	oldWriter := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	}()
	fn()
	return buf.String()
}

func stubPcapVersion(fn func() string) func() {
	old := pcapVersion
	pcapVersion = fn
	return func() { pcapVersion = old }
}

func stubFindAllDevs(fn func() ([]pcap.Interface, error)) func() {
	old := findAllDevs
	findAllDevs = fn
	return func() { findAllDevs = old }
}

func stubOpenLive(fn func(string, int32, bool, time.Duration) (captureHandle, error)) func() {
	old := openLive
	openLive = fn
	return func() { openLive = old }
}

func stubNewPacketSource(fn func(captureHandle) packetStream) func() {
	old := newPacketSource
	newPacketSource = fn
	return func() { newPacketSource = old }
}

func stubResolveUDPAddr(fn func(string, string) (*net.UDPAddr, error)) func() {
	old := resolveUDPAddr
	resolveUDPAddr = fn
	return func() { resolveUDPAddr = old }
}

func stubDialUDP(fn func(string, *net.UDPAddr, *net.UDPAddr) (*net.UDPConn, error)) func() {
	old := dialUDP
	dialUDP = fn
	return func() { dialUDP = old }
}

func TestParseDestinations(t *testing.T) {
	got, err := parseDestinations([]string{"127.0.0.1:8080", "localhost:9000"})
	if err != nil {
		t.Fatalf("parseDestinations unexpected error: %v", err)
	}
	want := []udpDestination{
		{host: "127.0.0.1", port: "8080"},
		{host: "localhost", port: "9000"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d destinations, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("destination[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	for _, input := range []string{"127.0.0.1", ":8080", "127.0.0.1:", ""} {
		if _, err := parseDestinations([]string{input}); err == nil {
			t.Errorf("parseDestinations(%q) expected error, got nil", input)
		}
	}
}

func TestBuildBPFFilter(t *testing.T) {
	single := []udpDestination{{host: "127.0.0.1", port: "8080"}}
	multiple := []udpDestination{
		{host: "127.0.0.1", port: "8080"},
		{host: "10.0.0.1", port: "9000"},
	}

	tests := []struct {
		name         string
		filter       string
		destinations []udpDestination
		want         string
	}{
		{
			name:         "no destinations keeps filter",
			filter:       "udp port 53",
			destinations: nil,
			want:         "udp port 53",
		},
		{
			name:         "empty filter with single destination",
			filter:       "",
			destinations: single,
			want:         "not ((dst host 127.0.0.1 and dst port 8080))",
		},
		{
			name:         "filter with multiple destinations",
			filter:       "udp port 53",
			destinations: multiple,
			want:         "udp port 53 and (not ((dst host 127.0.0.1 and dst port 8080) or (dst host 10.0.0.1 and dst port 9000)))",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildBPFFilter(tt.filter, tt.destinations); got != tt.want {
				t.Errorf("buildBPFFilter() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLogErrorMessage(t *testing.T) {
	errLayer := buildErrorPacket(t).ErrorLayer()
	out := captureLog(t, func() {
		logErrorMessage(errors.New("boom"), "title")
		logErrorMessage(errLayer, "pcap error layer")
		logErrorMessage(nil, "ignored")
	})
	if !strings.Contains(out, "[Error]: boom | title") {
		t.Errorf("missing generic error log, got %q", out)
	}
	if !strings.Contains(out, "[ErrorLayer]:") || !strings.Contains(out, "pcap error layer") {
		t.Errorf("missing error layer log, got %q", out)
	}
	if strings.Contains(out, "ignored") {
		t.Errorf("nil error should not be logged, got %q", out)
	}
}

func TestPrintAllDevices(t *testing.T) {
	restore := stubFindAllDevs(func() ([]pcap.Interface, error) {
		return []pcap.Interface{
			{
				Name: "eth0",
				Addresses: []pcap.InterfaceAddress{
					{IP: net.IP{10, 0, 0, 1}, Netmask: net.IPMask{255, 255, 255, 0}},
				},
			},
			{Name: "lo0"},
		}, nil
	})
	defer restore()

	var buf bytes.Buffer
	out := captureLog(t, func() {
		printAllDevices(&buf)
	})
	if out != "" {
		t.Errorf("unexpected log output: %q", out)
	}
	want := "name : eth0\n       ip : 10.0.0.1\n       mask : ffffff00\nname : lo0\n"
	if buf.String() != want {
		t.Errorf("printAllDevices() = %q, want %q", buf.String(), want)
	}
}

func TestPrintAllDevicesFindError(t *testing.T) {
	restore := stubFindAllDevs(func() ([]pcap.Interface, error) {
		return nil, errors.New("find failed")
	})
	defer restore()

	var buf bytes.Buffer
	out := captureLog(t, func() {
		printAllDevices(&buf)
	})
	if !strings.Contains(out, "[Error]: find failed | print all devs") {
		t.Errorf("missing find error log, got %q", out)
	}
	if buf.Len() != 0 {
		t.Errorf("expected empty output, got %q", buf.String())
	}
}

func TestPrintAllDevicesFlushError(t *testing.T) {
	restore := stubFindAllDevs(func() ([]pcap.Interface, error) {
		return []pcap.Interface{{Name: "eth0"}}, nil
	})
	defer restore()

	out := captureLog(t, func() {
		printAllDevices(failingWriter{})
	})
	if !strings.Contains(out, "[Error]: write failed | print devices") {
		t.Errorf("missing flush error log, got %q", out)
	}
}

func TestUDPSenderSend(t *testing.T) {
	receiver := newUDPReceiver(t)
	defer receiver.close()

	sender, err := newUDPSender("127.0.0.1", receiver.port)
	if err != nil {
		t.Fatalf("newUDPSender unexpected error: %v", err)
	}
	if err := sender.send([]byte("hello")); err != nil {
		t.Fatalf("send unexpected error: %v", err)
	}
	if got := receiver.read(t); got != "hello" {
		t.Errorf("received %q, want %q", got, "hello")
	}

	sender.close()
	if err := sender.send([]byte("after close")); err == nil {
		t.Fatal("expected error when sending on a closed socket")
	}
	var nilSender *udpSender
	nilSender.close()
}

func TestNewUDPSenderErrors(t *testing.T) {
	restoreResolve := stubResolveUDPAddr(func(string, string) (*net.UDPAddr, error) {
		return nil, errors.New("resolve failed")
	})
	_, err := newUDPSender("127.0.0.1", "8080")
	restoreResolve()
	if err == nil || !strings.Contains(err.Error(), "resolve failed") {
		t.Fatalf("expected resolve error, got %v", err)
	}
	if err := newUDPSenderWithBadDial(t); err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("expected dial error, got %v", err)
	}
}

func newUDPSenderWithBadDial(t *testing.T) error {
	t.Helper()
	restoreResolve := stubResolveUDPAddr(func(string, string) (*net.UDPAddr, error) {
		return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}, nil
	})
	defer restoreResolve()
	restoreDial := stubDialUDP(func(string, *net.UDPAddr, *net.UDPAddr) (*net.UDPConn, error) {
		return nil, errors.New("dial failed")
	})
	defer restoreDial()
	_, err := newUDPSender("127.0.0.1", "8080")
	return err
}

func TestForwardValidation(t *testing.T) {
	out := captureLog(t, func() {
		forward(nil, []string{"127.0.0.1:8080"}, "", false)
	})
	if !strings.Contains(out, "lose source") {
		t.Errorf("missing source warning, got %q", out)
	}

	out = captureLog(t, func() {
		forward([]string{"lo"}, nil, "", false)
	})
	if !strings.Contains(out, "lose dest") {
		t.Errorf("missing dest warning, got %q", out)
	}

	out = captureLog(t, func() {
		forward([]string{"lo"}, []string{"invalid"}, "", false)
	})
	if !strings.Contains(out, "parse dest") {
		t.Errorf("missing parse dest error, got %q", out)
	}
}

func TestForwardStartsAllSources(t *testing.T) {
	var mu sync.Mutex
	var devices []string
	restore := stubOpenLive(func(device string, snaplen int32, promisc bool, timeout time.Duration) (captureHandle, error) {
		mu.Lock()
		devices = append(devices, device)
		mu.Unlock()
		return nil, errors.New("open failed")
	})
	defer restore()

	out := captureLog(t, func() {
		forward([]string{"dev0", "dev1"}, []string{"127.0.0.1:9"}, "udp", false)
	})

	mu.Lock()
	defer mu.Unlock()
	if len(devices) != 2 {
		t.Fatalf("openLive called %d times, want 2", len(devices))
	}
	seen := map[string]bool{}
	for _, d := range devices {
		seen[d] = true
	}
	if !seen["dev0"] || !seen["dev1"] {
		t.Errorf("devices = %v, want dev0 and dev1", devices)
	}
	if !strings.Contains(out, "[Run]: Start forward dev0,dev1") {
		t.Errorf("missing run log, got %q", out)
	}
	if !strings.Contains(out, "open pcap") {
		t.Errorf("missing open pcap error, got %q", out)
	}
}

func TestForwardOnePacketNoSender(t *testing.T) {
	restoreResolve := stubResolveUDPAddr(func(string, string) (*net.UDPAddr, error) {
		return nil, errors.New("resolve failed")
	})
	defer restoreResolve()

	out := captureLog(t, func() {
		forwardOnePacket("lo", []udpDestination{{host: "127.0.0.1", port: "9"}}, "udp", false)
		forwardOnePacket("lo", nil, "udp", false)
	})
	if !strings.Contains(out, "[Error]: resolve failed | create udp 127.0.0.1:9") {
		t.Errorf("missing sender creation log, got %q", out)
	}
	if !strings.Contains(out, "lose dest") {
		t.Errorf("missing dest warning, got %q", out)
	}
}

func TestForwardOnePacketOpenError(t *testing.T) {
	restore := stubOpenLive(func(string, int32, bool, time.Duration) (captureHandle, error) {
		return nil, errors.New("open failed")
	})
	defer restore()

	out := captureLog(t, func() {
		forwardOnePacket("lo", []udpDestination{{host: "127.0.0.1", port: "9"}}, "udp", false)
	})
	if !strings.Contains(out, "[Error]: open failed | open pcap") {
		t.Errorf("missing open pcap error, got %q", out)
	}
}

func TestForwardOnePacketFilterError(t *testing.T) {
	handle := &fakeCaptureHandle{linkType: layers.LinkTypeEthernet, filterErr: errors.New("bad filter")}
	dests := []udpDestination{{host: "127.0.0.1", port: "9"}}
	restoreOpen := stubOpenLive(func(string, int32, bool, time.Duration) (captureHandle, error) {
		return handle, nil
	})
	defer restoreOpen()
	restoreSource := stubNewPacketSource(func(captureHandle) packetStream {
		t.Fatal("packet source should not be created when SetBPFFilter fails")
		return nil
	})
	defer restoreSource()

	out := captureLog(t, func() {
		forwardOnePacket("lo", dests, "udp", false)
	})
	if !handle.closed {
		t.Error("expected handle to be closed")
	}
	if want := buildBPFFilter("udp", dests); handle.filter != want {
		t.Errorf("filter = %q, want %q", handle.filter, want)
	}
	if !strings.Contains(out, "[Error]: bad filter | set filter") {
		t.Errorf("missing filter error, got %q", out)
	}
}

func TestForwardOnePacketSuccess(t *testing.T) {
	receiver1 := newUDPReceiver(t)
	defer receiver1.close()
	receiver2 := newUDPReceiver(t)
	defer receiver2.close()
	dests := []udpDestination{
		{host: "127.0.0.1", port: receiver1.port},
		{host: "127.0.0.1", port: receiver2.port},
	}
	handle := &fakeCaptureHandle{linkType: layers.LinkTypeEthernet}
	packets := make(chan gopacket.Packet, 2)
	packets <- buildUDPPacket(t, []byte("payload"))
	packets <- buildErrorPacket(t)
	close(packets)
	stream := &fakePacketStream{packets: packets}

	restoreOpen := stubOpenLive(func(string, int32, bool, time.Duration) (captureHandle, error) {
		return handle, nil
	})
	defer restoreOpen()
	restoreSource := stubNewPacketSource(func(h captureHandle) packetStream {
		if h != handle {
			t.Errorf("newPacketSource got unexpected handle %T", h)
		}
		return stream
	})
	defer restoreSource()

	out := captureLog(t, func() {
		forwardOnePacket("lo", dests, "udp port 53", true)
	})
	if !handle.closed {
		t.Error("expected handle to be closed")
	}
	if want := buildBPFFilter("udp port 53", dests); handle.filter != want {
		t.Errorf("filter = %q, want %q", handle.filter, want)
	}
	if got := receiver1.read(t); got != "payload" {
		t.Errorf("receiver1 got %q, want payload", got)
	}
	if got := receiver2.read(t); got != "payload" {
		t.Errorf("receiver2 got %q, want payload", got)
	}
	if !strings.Contains(out, "[Catch]:  "+handle.filter) {
		t.Errorf("missing catch log, got %q", out)
	}
	if !strings.Contains(out, "[Send]:  127.0.0.1:"+receiver1.port+" | udp port 53") {
		t.Errorf("missing verbose send log, got %q", out)
	}
	if !strings.Contains(out, "[ErrorLayer]:") {
		t.Errorf("missing error layer log, got %q", out)
	}
}

func TestPacketHandleSendErrorAndNonVerbose(t *testing.T) {
	addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatalf("resolve addr: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close conn: %v", err)
	}
	sender := &udpSender{host: "127.0.0.1", port: "9", conn: conn}
	packet := buildUDPPacket(t, []byte("x"))
	errorPacket := buildErrorPacket(t)

	out := captureLog(t, func() {
		packetHandle(packet, []*udpSender{sender}, "udp", false)
		packetHandle(errorPacket, []*udpSender{sender}, "udp", false)
	})
	if !strings.Contains(out, "[Error]:") || !strings.Contains(out, "write payload") {
		t.Errorf("missing write payload error, got %q", out)
	}
	if !strings.Contains(out, "[ErrorLayer]:") {
		t.Errorf("missing error layer log, got %q", out)
	}
	if strings.Contains(out, "[Send]") {
		t.Errorf("verbose=false should not log per-packet sends, got %q", out)
	}
}

func TestDefaultAdapters(t *testing.T) {
	handle := &fakeCaptureHandle{linkType: layers.LinkTypeEthernet}
	stream := defaultNewPacketSource(handle)
	if stream == nil {
		t.Fatal("defaultNewPacketSource returned nil")
	}
	for packet := range stream.Packets() {
		t.Fatalf("expected no packets, got %v", packet)
	}

	if _, err := defaultOpenLive("__no_such_pcap_device__", snapshotLength, promiscuous, captureTimeout); err == nil {
		t.Fatal("expected openLive error for nonexistent device")
	}
}

func TestMainListDevices(t *testing.T) {
	restoreVersion := stubPcapVersion(func() string { return "libpcap test" })
	defer restoreVersion()
	restoreDevs := stubFindAllDevs(func() ([]pcap.Interface, error) {
		return []pcap.Interface{{Name: "test0"}}, nil
	})
	defer restoreDevs()

	tmp, err := ioutil.TempFile("", "pcap-udp-forward-stdout-*")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	name := tmp.Name()
	oldStdout := os.Stdout
	oldArgs := os.Args
	os.Stdout = tmp
	os.Args = []string{"pcap-udp-forward", "--list"}
	defer func() {
		os.Stdout = oldStdout
		os.Args = oldArgs
		_ = tmp.Close()
		_ = os.Remove(name)
	}()

	out := captureLog(t, func() {
		main()
	})
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("seek temp file: %v", err)
	}
	data, err := ioutil.ReadAll(tmp)
	if err != nil {
		t.Fatalf("read temp file: %v", err)
	}
	if !strings.Contains(string(data), "name : test0") {
		t.Errorf("stdout = %q, want device list", string(data))
	}
	if !strings.Contains(out, "libpcap test") {
		t.Errorf("missing pcap version log, got %q", out)
	}
}

func TestNewAppForwardAction(t *testing.T) {
	var calledDevice string
	restoreOpen := stubOpenLive(func(device string, snaplen int32, promisc bool, timeout time.Duration) (captureHandle, error) {
		calledDevice = device
		return nil, errors.New("open failed")
	})
	defer restoreOpen()

	app := newApp()
	var runErr error
	out := captureLog(t, func() {
		runErr = app.Run([]string{
			"pcap-udp-forward",
			"--source", "lo",
			"--dest", "127.0.0.1:9",
			"--filter", "udp",
			"--verbose",
		})
	})
	if runErr != nil {
		t.Fatalf("app.Run unexpected error: %v", runErr)
	}
	if calledDevice != "lo" {
		t.Errorf("called device = %q, want lo", calledDevice)
	}
	if !strings.Contains(out, "open pcap") {
		t.Errorf("missing open pcap error, got %q", out)
	}
}
