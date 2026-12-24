// Miu test server for the Miu interop tests. mihomo has no Miu listener, so
// this wraps the server of mihomo's transport/miu package (copied next to
// this file by scripts/build_miuserver.sh) in a TLS 1.3 listener with a
// self-signed certificate. It prints "LISTEN <port>" once it accepts lanes,
// and logs every stream and lane error to stderr.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"miuserver/miu"
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on")
	psk := flag.String("psk", "", "pre-shared key")
	padding := flag.String("padding", "", `padding scheme, lines separated by "\n" or ";"`)
	noRaw := flag.Bool("no-raw", false, "declare raw=0")
	laneLifetime := flag.Duration("lane-lifetime", 0, "close each accepted test lane after this duration")
	idle := flag.Duration("idle", 0, "advertised server lane idle timeout")
	flag.Parse()
	log.SetOutput(os.Stderr)

	scheme := strings.NewReplacer(`\n`, "\n", ";", "\n").Replace(*padding)
	srv, err := miu.NewServer(miu.ServerConfig{
		Users:         []miu.User{{Name: "u", PSK: *psk}},
		PaddingScheme: scheme,
		DisableRaw:    *noRaw,
		IdleTimeout:   *idle,
		OnAccess: func(a miu.Access) {
			log.Printf("ACCESS %s %s %s %s", a.User, a.Network, a.Target, a.Remote)
		},
		OnClose: func(a miu.Access, t miu.Traffic) {
			log.Printf("CLOSE %s %s up=%d down=%d", a.Network, a.Target, t.Up, t.Down)
		},
		Logf: func(format string, args ...any) { log.Printf(format, args...) },
	})
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned()}, MinVersion: tls.VersionTLS13}
	fmt.Printf("LISTEN %d\n", ln.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("ACCEPT %s", c.RemoteAddr())
		go func() {
			defer log.Printf("DISCONNECT %s", c.RemoteAddr())
			if *laneLifetime > 0 {
				t := time.AfterFunc(*laneLifetime, func() { c.Close() })
				defer t.Stop()
			}
			if err := srv.Serve(context.Background(), tls.Server(c, cfg)); err != nil {
				log.Printf("LANE %v", err)
			}
		}()
	}
}
