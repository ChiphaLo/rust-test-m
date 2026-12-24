// Reference gost relay server for the GostRelay interop tests: parses the
// relay protocol with github.com/go-gost/relay and multiplexes with
// github.com/xtaci/smux (the upstream libraries of gost).
//
//	gostserver -listen 127.0.0.1:PORT [-tls cert,key] [-mux] [-user u -pass p] [-forward host:port]
package main

import (
	"crypto/tls"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"strconv"
	"net"
	"strings"

	"github.com/go-gost/relay"
	"github.com/xtaci/smux"
)

var (
	listen  = flag.String("listen", "127.0.0.1:0", "")
	tlsKP   = flag.String("tls", "", "cert,key")
	useMux  = flag.Bool("mux", false, "")
	user    = flag.String("user", "", "")
	pass    = flag.String("pass", "", "")
	forward = flag.String("forward", "", "")
)

func respond(c net.Conn, status uint8) {
	(&relay.Response{Version: relay.Version1, Status: status}).WriteTo(c)
}

func handle(c net.Conn) {
	defer c.Close()
	req := relay.Request{}
	if _, err := req.ReadFrom(c); err != nil {
		log.Println("read request:", err)
		return
	}
	var target, network = "", "tcp"
	var u, p string
	for _, f := range req.Features {
		switch ff := f.(type) {
		case *relay.UserAuthFeature:
			u, p = ff.Username, ff.Password
		case *relay.AddrFeature:
			target = net.JoinHostPort(ff.Host, strconv.Itoa(int(ff.Port)))
		case *relay.NetworkFeature:
			if ff.Network == relay.NetworkUDP {
				network = "udp"
			}
		}
	}
	if (*user != "" || *pass != "") && (u != *user || p != *pass) {
		respond(c, relay.StatusUnauthorized)
		return
	}
	if req.Cmd&relay.FUDP != 0 {
		network = "udp"
	}
	if *forward != "" {
		target = *forward
	}
	if target == "" {
		respond(c, relay.StatusBadRequest)
		return
	}
	log.Printf("cmd=%#x network=%s target=%s", req.Cmd, network, target)
	if network == "tcp" {
		t, err := net.Dial("tcp", target)
		if err != nil {
			respond(c, relay.StatusHostUnreachable)
			return
		}
		defer t.Close()
		respond(c, relay.StatusOK)
		go func() { io.Copy(t, c); t.(*net.TCPConn).CloseWrite() }()
		io.Copy(c, t)
		return
	}
	t, err := net.Dial("udp", target)
	if err != nil {
		respond(c, relay.StatusHostUnreachable)
		return
	}
	defer t.Close()
	respond(c, relay.StatusOK)
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := t.Read(b)
			if err != nil {
				return
			}
			var h [2]byte
			binary.BigEndian.PutUint16(h[:], uint16(n))
			c.Write(append(h[:], b[:n]...))
		}
	}()
	for {
		var h [2]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(h[:]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		t.Write(b)
	}
}

func main() {
	flag.Parse()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if *tlsKP != "" {
		kp := strings.SplitN(*tlsKP, ",", 2)
		cert, err := tls.LoadX509KeyPair(kp[0], kp[1])
		if err != nil {
			log.Fatal(err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	log.Println("listening", ln.Addr())
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		if !*useMux {
			go handle(c)
			continue
		}
		go func(c net.Conn) {
			sess, err := smux.Server(c, nil)
			if err != nil {
				return
			}
			defer sess.Close()
			for {
				s, err := sess.AcceptStream()
				if err != nil {
					return
				}
				go handle(s)
			}
		}(c)
	}
}
