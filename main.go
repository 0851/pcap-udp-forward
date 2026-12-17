package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/urfave/cli"
)

const (
	snapshotLength = 65535
	promiscuous    = false
	captureTimeout = -1 * time.Second
)

type captureHandle interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	SetBPFFilter(string) error
	LinkType() layers.LinkType
	Close()
}

type packetStream interface {
	Packets() chan gopacket.Packet
}

type udpDestination struct {
	host string
	port string
}

type udpSender struct {
	host string
	port string
	conn *net.UDPConn
}

var (
	pcapVersion     = pcap.Version
	findAllDevs     = pcap.FindAllDevs
	openLive        = defaultOpenLive
	newPacketSource = defaultNewPacketSource
	resolveUDPAddr  = net.ResolveUDPAddr
	dialUDP         = net.DialUDP
)

func defaultOpenLive(device string, snaplen int32, promisc bool, timeout time.Duration) (captureHandle, error) {
	return pcap.OpenLive(device, snaplen, promisc, timeout)
}

func defaultNewPacketSource(handle captureHandle) packetStream {
	return gopacket.NewPacketSource(handle, handle.LinkType())
}

func logErrorMessage(err interface{}, title string) {
	switch e := err.(type) {
	case gopacket.ErrorLayer:
		log.Printf("[ErrorLayer]: %s | %s", e.Error(), title)
	case error:
		log.Printf("[Error]: %s | %s", e.Error(), title)
	default:

	}
}

func printAllDevices(w io.Writer) {
	ifs, err := findAllDevs()
	logErrorMessage(err, "print all devs")

	bw := bufio.NewWriter(w)
	for _, item := range ifs {
		fmt.Fprintf(bw, "name : %s\n", item.Name)
		for _, addr := range item.Addresses {
			fmt.Fprintf(bw, "       ip : %s\n", addr.IP)
			fmt.Fprintf(bw, "       mask : %s\n", addr.Netmask)
		}
	}
	if err := bw.Flush(); err != nil {
		logErrorMessage(err, "print devices")
	}
}

func parseDestinations(dest []string) ([]udpDestination, error) {
	destinations := make([]udpDestination, 0, len(dest))
	for _, d := range dest {
		host, port, err := net.SplitHostPort(d)
		if err != nil {
			return nil, fmt.Errorf("invalid destination %q: %w", d, err)
		}
		if host == "" || port == "" {
			return nil, fmt.Errorf("invalid destination %q: host and port are required", d)
		}
		destinations = append(destinations, udpDestination{host: host, port: port})
	}
	return destinations, nil
}

func buildBPFFilter(filter string, destinations []udpDestination) string {
	if len(destinations) == 0 {
		return filter
	}
	clauses := make([]string, 0, len(destinations))
	for _, d := range destinations {
		clauses = append(clauses, fmt.Sprintf("(dst host %s and dst port %s)", d.host, d.port))
	}
	exclude := "not (" + strings.Join(clauses, " or ") + ")"
	if strings.TrimSpace(filter) == "" {
		return exclude
	}
	return filter + " and (" + exclude + ")"
}

func newUDPSender(host string, port string) (*udpSender, error) {
	addr, err := resolveUDPAddr("udp4", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	conn, err := dialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	return &udpSender{host: host, port: port, conn: conn}, nil
}

func (s *udpSender) send(payload []byte) error {
	_, err := s.conn.Write(payload)
	return err
}

func (s *udpSender) close() {
	if s != nil && s.conn != nil {
		_ = s.conn.Close()
	}
}

func openSenders(destinations []udpDestination) []*udpSender {
	senders := make([]*udpSender, 0, len(destinations))
	for _, d := range destinations {
		sender, err := newUDPSender(d.host, d.port)
		if err != nil {
			logErrorMessage(err, "create udp "+net.JoinHostPort(d.host, d.port))
			continue
		}
		senders = append(senders, sender)
	}
	return senders
}

func closeSenders(senders []*udpSender) {
	for _, sender := range senders {
		sender.close()
	}
}

func forward(source []string, dest []string, filter string, verbose bool) {
	if len(source) == 0 {
		log.Println("[Warning]: lose source , usage : -s device name -s device name")
		return
	}
	if len(dest) == 0 {
		log.Println("[Warning]: lose dest , usage : -d ip:port -d ip:port")
		return
	}
	destinations, err := parseDestinations(dest)
	if err != nil {
		logErrorMessage(err, "parse dest")
		return
	}

	log.Printf("[Run]: Start forward %s | %s | %s", strings.Join(source, ","), strings.Join(dest, ","), filter)

	var wg sync.WaitGroup
	for _, s := range source {
		wg.Add(1)
		go func(device string) {
			defer wg.Done()
			forwardOnePacket(device, destinations, filter, verbose)
		}(s)
	}
	wg.Wait()
}

func forwardOnePacket(source string, destinations []udpDestination, filter string, verbose bool) {
	senders := openSenders(destinations)
	if len(senders) == 0 {
		log.Println("[Warning]: lose dest , usage : -d ip:port -d ip:port")
		return
	}
	defer closeSenders(senders)

	handle, err := openLive(source, snapshotLength, promiscuous, captureTimeout)
	if err != nil {
		logErrorMessage(err, "open pcap")
		return
	}
	defer handle.Close()

	bpfFilter := buildBPFFilter(filter, destinations)
	if err := handle.SetBPFFilter(bpfFilter); err != nil {
		logErrorMessage(err, "set filter")
		return
	}
	log.Printf("[Catch]:  %s", bpfFilter)

	packetSource := newPacketSource(handle)
	for packet := range packetSource.Packets() {
		packetHandle(packet, senders, filter, verbose)
	}
}

func packetHandle(p gopacket.Packet, senders []*udpSender, filter string, verbose bool) {
	udpLayer := p.TransportLayer()
	if udpLayer != nil {
		payload := udpLayer.LayerPayload()
		for _, sender := range senders {
			if verbose {
				log.Printf("[Send]:  %s:%s | %s", sender.host, sender.port, filter)
			}
			if err := sender.send(payload); err != nil {
				logErrorMessage(err, "write payload")
			}
		}
	}
	if errLayer := p.ErrorLayer(); errLayer != nil {
		logErrorMessage(errLayer, "pcap error layer")
	}
}

func newApp() *cli.App {
	app := cli.NewApp()
	app.Name = "pcap-udp-forward"
	app.Usage = "forward packet with udp"
	app.Flags = []cli.Flag{
		cli.StringSliceFlag{
			Name:  "source,s",
			Usage: "source pcap interface name",
		},
		cli.StringFlag{
			Name:  "filter,f",
			Usage: "pcap filter string",
		},
		cli.StringSliceFlag{
			Name:  "dest,d",
			Usage: "destination ip address and port , address:port",
		},
		cli.BoolFlag{
			Name:  "list,l",
			Usage: "show device list",
		},
		cli.BoolFlag{
			Name:  "verbose",
			Usage: "log every forwarded packet",
		},
	}
	app.Action = func(c *cli.Context) error {
		if c.Bool("list") {
			printAllDevices(os.Stdout)
			return nil
		}

		source := c.StringSlice("source")
		dest := c.StringSlice("dest")
		filter := c.String("filter")
		verbose := c.Bool("verbose")

		forward(source, dest, filter, verbose)

		return nil
	}
	return app
}

func main() {
	log.Println(pcapVersion())
	app := newApp()
	err := app.Run(os.Args)
	logErrorMessage(err, "start error")
}
