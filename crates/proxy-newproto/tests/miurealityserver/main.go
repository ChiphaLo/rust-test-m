// Miu REALITY test server for tests/interop_miu.rs: the server of the fork's
// transport/miu package (copied next to this file by build.sh) behind a
// REALITY listener of metacubex/utls, the library mihomo's listener/reality
// uses. The camouflage handshake goes to -dest. Lanes declare raw=0 here
// (the client does too). Prints "LISTEN <port>".
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	utls "github.com/metacubex/utls"

	"miurealityserver/miu"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on")
	psk := flag.String("psk", "", "pre-shared key")
	dest := flag.String("dest", "", "REALITY handshake destination host:port")
	priv := flag.String("private-key", "", "REALITY private key (base64url, no padding)")
	sni := flag.String("sni", "example.com", "accepted server name")
	sid := flag.String("short-id", "", "accepted short id (hex)")
	flag.Parse()
	log.SetOutput(os.Stderr)

	key, err := base64.RawURLEncoding.DecodeString(*priv)
	if err != nil || len(key) != 32 {
		log.Fatal("bad private key")
	}
	var short [8]byte
	if b, err := hex.DecodeString(*sid); err != nil || len(b) > 8 {
		log.Fatal("bad short id")
	} else {
		copy(short[:], b)
	}
	rc := &utls.RealityConfig{}
	rc.SessionTicketsDisabled = true
	rc.Type = "tcp"
	rc.Dest = *dest
	rc.ServerNames = map[string]bool{*sni: true}
	rc.PrivateKey = key
	rc.MaxTimeDiff = 0
	rc.ShortIds = map[[8]byte]bool{short: true}
	rc.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}

	srv, err := miu.NewServer(miu.ServerConfig{
		Users:      []miu.User{{Name: "u", PSK: *psk}},
		DisableRaw: true,
		OnAccess: func(a miu.Access) {
			log.Printf("ACCESS %s %s %s %s", a.User, a.Network, a.Target, a.Remote)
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
	fmt.Printf("LISTEN %d\n", ln.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			tc, err := utls.RealityServer(ctx, c, rc)
			cancel()
			if err != nil {
				log.Printf("REALITY %v", err)
				return
			}
			log.Printf("ACCEPT %s", c.RemoteAddr())
			if err := srv.Serve(context.Background(), tc); err != nil {
				log.Printf("LANE %v", err)
			}
		}()
	}
}
