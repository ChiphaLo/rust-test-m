// A WireGuard peer for the interop tests, on wireguard-go with its
// userspace gVisor network stack (no TUN device or privileges needed).
// Inside the tunnel it serves TCP and UDP echo on port 7, TCP discard on
// port 9 (answers the byte count), a TCP source on port 19 (sends the
// requested number of bytes) and DNS on port 53 (echo.test resolves to the
// tunnel addresses).
//
//	wgserver [-mtu 1420] [-psk] [-reserved 1,2,3] [-peer-ip 10.77.0.2]
//	         [-awg key=value ...] [-awg-version 3]
//
// It prints SERVERPUB, CLIENTPRIV, PSK (with -psk) and LISTEN lines, then
// serves until killed. With -reserved, it drops packets that lack those
// header bytes and sets them on what it sends, like Cloudflare WARP. With
// -awg (amneziawg-go UAPI options such as jc=4 or h1=100-200) or
// -awg-version, it runs amneziawg-go instead of wireguard-go.
package main

import (
	"crypto/ecdh"
	"time"
	"encoding/binary"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var (
	addr4 = netip.MustParseAddr("10.77.0.1")
	addr6 = netip.MustParseAddr("fd77::1")
)

type reservedBind struct {
	conn.Bind
	reserved [3]byte
}

func (b *reservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		fn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			for j := 0; j < n; j++ {
				p := packets[j][:sizes[j]]
				if len(p) < 4 || p[1] != b.reserved[0] || p[2] != b.reserved[1] || p[3] != b.reserved[2] {
					sizes[j] = 0 // wireguard-go ignores empty packets
					continue
				}
				p[1], p[2], p[3] = 0, 0, 0
			}
			return n, err
		}
	}
	return wrapped, actual, nil
}

func (b *reservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	out := make([][]byte, len(bufs))
	for i, p := range bufs {
		q := append([]byte(nil), p...)
		if len(q) >= 4 {
			copy(q[1:4], b.reserved[:])
		}
		out[i] = q
	}
	return b.Bind.Send(out, ep)
}

func key() *ecdh.PrivateKey {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return k
}

func main() {
	mtu := flag.Int("mtu", 1420, "tunnel MTU")
	usePSK := flag.Bool("psk", false, "use a preshared key")
	reserved := flag.String("reserved", "", "three reserved header bytes, e.g. 1,2,3")
	peerIP := flag.String("peer-ip", "10.77.0.2", "client tunnel IPv4")
	var awgOpts awgFlags
	flag.Var(&awgOpts, "awg", "AmneziaWG UAPI option key=value (repeatable)")
	awgVersion := flag.Int("awg-version", 0, "AmneziaWG version (3 selects the v3 device)")
	flag.Parse()
	useAwg := len(awgOpts) > 0 || *awgVersion != 0

	server, client := key(), key()
	var psk [32]byte
	if *usePSK {
		_, _ = rand.Read(psk[:])
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr4, addr6}, nil, *mtu)
	if err != nil {
		log.Fatal(err)
	}
	var bind conn.Bind = conn.NewDefaultBind()
	if *reserved != "" {
		rb := &reservedBind{Bind: bind}
		for i, f := range strings.Split(*reserved, ",") {
			v, err := strconv.Atoi(f)
			if err != nil || i > 2 {
				log.Fatal("bad -reserved")
			}
			rb.reserved[i] = byte(v)
		}
		bind = rb
	}
	level := device.LogLevelError
	if os.Getenv("WG_DEBUG") != "" {
		level = device.LogLevelVerbose
	}
	var dev ipcDevice
	awgCfg := ""
	if useAwg {
		if *reserved != "" {
			log.Fatal("-reserved does not apply to AmneziaWG")
		}
		dev, awgCfg = newAwgDevice(tun, *awgVersion, awgOpts)
	} else {
		dev = device.NewDevice(tun, bind, device.NewLogger(level, "wg: "))
	}
	// Pick the port here: the bind reports none when asked for port 0.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		log.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n%spublic_key=%s\nallowed_ip=%s/32\nallowed_ip=fd77::2/128\n",
		hex.EncodeToString(server.Bytes()), port, awgCfg, hex.EncodeToString(client.PublicKey().Bytes()), *peerIP)
	if *usePSK {
		cfg += "preshared_key=" + hex.EncodeToString(psk[:]) + "\n"
	}
	if err := dev.IpcSet(cfg); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	for _, a := range []netip.Addr{addr4, addr6} {
		ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(a, 7))
		if err != nil {
			log.Fatal(err)
		}
		go serveTCP(ln)
		pc, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(a, 7))
		if err != nil {
			log.Fatal(err)
		}
		go serveUDP(pc)
		dl, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(a, 9))
		if err != nil {
			log.Fatal(err)
		}
		go serveDiscard(dl)
		sl, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(a, 19))
		if err != nil {
			log.Fatal(err)
		}
		go serveSource(sl)
	}
	dns, err := tnet.ListenUDPAddrPort(netip.AddrPortFrom(addr4, 53))
	if err != nil {
		log.Fatal(err)
	}
	go serveDNS(dns)

	fmt.Printf("SERVERPUB %s\nCLIENTPRIV %s\n", base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()),
		base64.StdEncoding.EncodeToString(client.Bytes()))
	if *usePSK {
		fmt.Printf("PSK %s\n", base64.StdEncoding.EncodeToString(psk[:]))
	}
	// wireguard-go's event worker brings the interface up (and rebinds) a
	// moment after Up() returns; let it settle before clients connect.
	time.Sleep(300 * time.Millisecond)
	// The rebind can lose the port (another socket took it while it was
	// free): make sure the device holds it, asking for it again if not.
	for i := 0; i < 100; i++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			break // in use: the device has it
		}
		_ = c.Close()
		time.Sleep(50 * time.Millisecond)
		if i%10 == 9 {
			fmt.Fprintf(os.Stderr, "wgserver: port %d not bound, rebinding\n", port)
			_ = dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port))
		}
	}
	fmt.Printf("LISTEN %d\n", port)
	select {}
}

func serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

// serveDiscard reads until EOF and answers with the byte count (8 bytes BE).
func serveDiscard(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			n, _ := io.Copy(io.Discard, c)
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], uint64(n))
			_, _ = c.Write(b[:])
		}()
	}
}

// serveSource reads an 8-byte BE length and sends that many bytes.
func serveSource(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			var b [8]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint64(b[:])
			buf := make([]byte, 64*1024)
			for n > 0 {
				k := uint64(len(buf))
				if n < k {
					k = n
				}
				if _, err := c.Write(buf[:k]); err != nil {
					return
				}
				n -= k
			}
		}()
	}
}

func serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pc.WriteTo(buf[:n], from)
	}
}

func serveDNS(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var p dnsmessage.Parser
		h, err := p.Start(buf[:n])
		if err != nil {
			continue
		}
		q, err := p.Question()
		if err != nil {
			continue
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
		if strings.EqualFold(q.Name.String(), "echo.test.") {
			switch q.Type {
			case dnsmessage.TypeA:
				_ = b.AResource(rh, dnsmessage.AResource{A: addr4.As4()})
			case dnsmessage.TypeAAAA:
				_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr6.As16()})
			}
		}
		out, err := b.Finish()
		if err == nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}
