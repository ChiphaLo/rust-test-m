// ECH test server for tests/ech_local.rs: crypto/tls with
// EncryptedClientHelloKeys (mihomo `generate ech-keypair` PEM) and optional
// curve preferences (to force a HelloRetryRequest). After the handshake it
// sends one byte (1 when ECH was accepted, else 0), then echoes.
//
//	echserver -listen 127.0.0.1:0 -ech keys.pem -cert c.pem -key k.pem [-curves p256]
package main

import (
	"crypto/tls"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
)

func loadECHKeys(path string) []tls.EncryptedClientHelloKey {
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "ECH KEYS" {
		log.Fatal("bad ECH KEYS pem")
	}
	b := block.Bytes
	next := func() []byte {
		n := int(b[0])<<8 | int(b[1])
		v := b[2 : 2+n]
		b = b[2+n:]
		return v
	}
	var keys []tls.EncryptedClientHelloKey
	for len(b) > 0 {
		k := tls.EncryptedClientHelloKey{PrivateKey: next()}
		k.Config = next()
		keys = append(keys, k)
	}
	return keys
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "")
	echKey := flag.String("ech", "", "")
	certF := flag.String("cert", "", "")
	keyF := flag.String("key", "", "")
	curves := flag.String("curves", "", "p256 to force an HRR for X25519 key shares")
	flag.Parse()
	cert, err := tls.LoadX509KeyPair(*certF, *keyF)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, EncryptedClientHelloKeys: loadECHKeys(*echKey)}
	if *curves == "p256" {
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}
	l, err := tls.Listen("tcp", *listen, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(l.Addr().String())
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			tc := c.(*tls.Conn)
			if err := tc.Handshake(); err != nil {
				log.Println("handshake:", err)
				return
			}
			flag := byte(0)
			if tc.ConnectionState().ECHAccepted {
				flag = 1
			}
			if _, err := c.Write([]byte{flag}); err != nil {
				return
			}
			io.Copy(c, c)
		}(c)
	}
}
