// A MASQUE test server for the Masque interop tests. mihomo has no MASQUE
// inbound, so this serves the protocol of Cloudflare WARP's MASQUE endpoint
// with the libraries mihomo's client uses (metacubex quic-go http3 and
// connect-ip-go), and terminates the tunnel in mihomo's own userspace IP
// stack (mipstack):
//
//   - HTTP/3 extended CONNECT with :protocol cf-connect-ip; IP packets in
//     HTTP datagrams (context ID 0).
//   - HTTP/2 CONNECT with cf-connect-proto: cf-connect-ip; IP packets in
//     DATAGRAM capsules (type 0) without a context ID.
//   - HTTP/3 plain CONNECT to host:port (the h3-l4proxy mode), relayed over
//     the host network.
//
// Both sides authenticate with pinned ECDSA keys: the client presents a
// self-signed certificate for -client-key, the server a certificate for its
// own generated key. Inside each IP tunnel the stack owns 10.88.0.1 and
// fd88::1 and echoes TCP and UDP on port 7.
//
// It prints SERVERPUB, CLIENTPRIV (base64 DER, as mihomo's public-key and
// private-key take them) and LISTEN <port> (UDP for HTTP/3, TCP for HTTP/2).
// scripts/build_masqueserver.sh builds it inside a mihomo checkout.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	connectip "github.com/metacubex/connect-ip-go"
	"github.com/metacubex/http"
	"github.com/metacubex/mipstack"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

var (
	stackAddrs = []netip.Prefix{netip.MustParsePrefix("10.88.0.1/32"), netip.MustParsePrefix("fd88::1/128")}
	requests   sync.Map // protocol name -> count, for -stats
)

func certFor(key *ecdsa.PrivateKey) []byte {
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return der
}

// newStack returns a fresh IP stack with TCP and UDP echo on port 7.
func newStack(mtu uint32) (*mipstack.Stack, error) {
	s, err := mipstack.New(mipstack.Config{LocalAddresses: stackAddrs, MTU: mtu})
	if err != nil {
		return nil, err
	}
	if err = s.Start(); err != nil {
		return nil, err
	}
	for _, p := range stackAddrs {
		ln, err := s.ListenTCP(context.Background(), "tcp", netip.AddrPortFrom(p.Addr(), 7))
		if err != nil {
			return nil, err
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
		bl, err := s.ListenTCP(context.Background(), "tcp", netip.AddrPortFrom(p.Addr(), 9))
		if err != nil {
			return nil, err
		}
		go func() {
			for {
				c, err := bl.Accept()
				if err != nil {
					return
				}
				go bulk(c)
			}
		}()
		pc, err := s.ListenUDP(context.Background(), "udp", netip.AddrPortFrom(p.Addr(), 7))
		if err != nil {
			return nil, err
		}
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
	return s, nil
}

func bulk(c net.Conn) {
	defer c.Close()
	var h [8]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	n := uint64(h[0])<<56 | uint64(h[1])<<48 | uint64(h[2])<<40 | uint64(h[3])<<32 | uint64(h[4])<<24 | uint64(h[5])<<16 | uint64(h[6])<<8 | uint64(h[7])
	buf := make([]byte, 256*1024)
	if n>>63 == 1 {
		left := n &^ (1 << 63)
		for left > 0 {
			k := uint64(len(buf))
			if left < k {
				k = left
			}
			if _, err := c.Write(buf[:k]); err != nil {
				return
			}
			left -= k
		}
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
		return
	}
	_, _ = c.Write([]byte("k"))
}

// pipe moves packets between the tunnel and a new stack until either ends.
func pipe(read func() ([]byte, error), write func([]byte) error) {
	s, err := newStack(1500)
	if err != nil {
		log.Println("stack:", err)
		return
	}
	defer s.Close()
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			p, err := read()
			if err != nil {
				return
			}
			if _, err = s.Write([][]byte{p}, 0); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65536)
		sizes := []int{0}
		for {
			if _, err := s.Read([][]byte{buf}, sizes, 0); err != nil {
				return
			}
			if err := write(append([]byte(nil), buf[:sizes[0]]...)); err != nil {
				return
			}
		}
	}()
	<-done
}

func count(name string) {
	v, _ := requests.LoadOrStore(name, new(int64))
	p := v.(*int64)
	*p++
	log.Printf("request %s #%d", name, *p)
}

func h3Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	if r.Proto == "cf-connect-ip" {
		count("h3-connect-ip " + r.Host + r.URL.Path + " ua=" + fmt.Sprintf("%q", r.Header.Get("User-Agent")))
		conn, err := (&connectip.Proxy{}).Proxy(w, nil)
		if err != nil {
			log.Println("proxy:", err)
			return
		}
		defer conn.Close()
		// Like WARP, route everything into the tunnel; the server-side
		// connection drops packets to destinations it did not advertise.
		if err = conn.AdvertiseRoute(r.Context(), []connectip.IPRoute{
			{StartIP: netip.MustParseAddr("0.0.0.0"), EndIP: netip.MustParseAddr("255.255.255.255")},
			{StartIP: netip.IPv6Unspecified(), EndIP: netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
		}); err != nil {
			log.Println("advertise:", err)
			return
		}
		pipe(conn.ReadPacket, func(p []byte) error {
			_, err := conn.WritePacket(p)
			return err
		})
		return
	}
	if r.Proto != "HTTP/3.0" {
		http.Error(w, "unsupported protocol", http.StatusBadRequest)
		return
	}
	count("h3-l4 " + r.Host)
	target, err := net.Dial("tcp", r.Host)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer target.Close()
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	str := w.(http3.HTTPStreamer).HTTPStream()
	defer str.Close()
	go func() { _, _ = io.Copy(target, str); _ = target.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(str, target)
}

func h2Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Header.Get("cf-connect-proto") != "cf-connect-ip" {
		http.Error(w, "unsupported request", http.StatusBadRequest)
		return
	}
	count("h2-connect-ip " + r.Host + " pq=" + r.Header.Get("pq-enabled"))
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	reader := bufio.NewReader(r.Body)
	var mu sync.Mutex
	pipe(func() ([]byte, error) {
		for {
			typ, err := quicvarint.Read(reader)
			if err != nil {
				return nil, err
			}
			n, err := quicvarint.Read(reader)
			if err != nil {
				return nil, err
			}
			p := make([]byte, n)
			if _, err = io.ReadFull(reader, p); err != nil {
				return nil, err
			}
			if typ == 0 {
				return p, nil
			}
		}
	}, func(p []byte) error {
		frame := quicvarint.Append(nil, 0)
		frame = quicvarint.Append(frame, uint64(len(p)))
		frame = append(frame, p...)
		mu.Lock()
		defer mu.Unlock()
		if _, err := w.Write(frame); err != nil {
			return err
		}
		w.(http.Flusher).Flush()
		return nil
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address for HTTP/3 (UDP) and HTTP/2 (TCP)")
	flag.Parse()
	log.SetOutput(os.Stderr)

	serverKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serverPub, _ := x509.MarshalPKIXPublicKey(&serverKey.PublicKey)
	clientPriv, _ := x509.MarshalECPrivateKey(clientKey)

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certFor(serverKey)}, PrivateKey: serverKey}},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no client certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&clientKey.PublicKey) {
				return errors.New("tls: access denied")
			}
			return nil
		},
	}

	var udp net.PacketConn
	var tcp net.Listener
	for attempt := 0; ; attempt++ {
		var err error
		udp, err = net.ListenPacket("udp", *listen)
		if err != nil {
			log.Fatal(err)
		}
		tcp, err = net.Listen("tcp", udp.LocalAddr().String())
		if err == nil {
			break
		}
		_ = udp.Close()
		if attempt > 20 {
			log.Fatal(err)
		}
	}

	h3conf := tlsConf.Clone()
	h3conf.NextProtos = []string{http3.NextProtoH3}
	h3 := &http3.Server{
		Handler:         http.HandlerFunc(h3Handler),
		EnableDatagrams: true,
		TLSConfig:       h3conf,
		QUICConfig:      &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second},
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			log.Printf("QUIC ACCEPT %s", c.RemoteAddr())
			return ctx
		},
	}
	go func() { log.Fatal(h3.Serve(udp)) }()

	h2conf := tlsConf.Clone()
	h2conf.NextProtos = []string{"h2"}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	h2 := &http.Server{Handler: http.HandlerFunc(h2Handler), Protocols: protocols, TLSConfig: h2conf}
	go func() { log.Fatal(h2.Serve(tls.NewListener(tcp, h2conf))) }()

	fmt.Printf("SERVERPUB %s\n", base64.StdEncoding.EncodeToString(serverPub))
	fmt.Printf("CLIENTPRIV %s\n", base64.StdEncoding.EncodeToString(clientPriv))
	fmt.Printf("LISTEN %d\n", udp.LocalAddr().(*net.UDPAddr).Port)
	select {}
}
