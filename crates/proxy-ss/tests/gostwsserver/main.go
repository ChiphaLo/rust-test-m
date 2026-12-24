// Reference gost-plugin server for the interop tests: gost v2's "ws"/"mws"
// transports (gorilla/websocket binary messages, xtaci/smux on top when
// -mux), forwarding every stream to -forward.
//
//	gostwsserver -listen 127.0.0.1:PORT -forward 127.0.0.1:SS [-mux] [-tls cert,key] [-path /ws]
package main

import (
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/smux"
)

var (
	listen  = flag.String("listen", "127.0.0.1:0", "")
	forward = flag.String("forward", "", "")
	useMux  = flag.Bool("mux", false, "")
	tlsKP   = flag.String("tls", "", "cert,key")
	path    = flag.String("path", "/", "")
)

// wsConn adapts a websocket to net.Conn (gost ws transport).
type wsConn struct {
	*websocket.Conn
	r io.Reader
}

func (c *wsConn) Read(b []byte) (int, error) {
	for {
		if c.r == nil {
			_, r, err := c.NextReader()
			if err != nil {
				return 0, err
			}
			c.r = r
		}
		n, err := c.r.Read(b)
		if err == io.EOF {
			c.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsConn) Write(b []byte) (int, error) {
	if err := c.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *wsConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func relay(c net.Conn) {
	defer c.Close()
	t, err := net.Dial("tcp", *forward)
	if err != nil {
		log.Println("dial:", err)
		return
	}
	defer t.Close()
	go func() { io.Copy(t, c); t.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, t)
}

func main() {
	flag.Parse()
	up := websocket.Upgrader{ReadBufferSize: 32 * 1024, WriteBufferSize: 32 * 1024, CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	mux.HandleFunc(*path, func(w http.ResponseWriter, r *http.Request) {
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			log.Println("upgrade:", err)
			return
		}
		c := &wsConn{Conn: ws}
		if !*useMux {
			relay(c)
			return
		}
		cfg := smux.DefaultConfig()
		cfg.KeepAliveDisabled = true
		sess, err := smux.Server(c, cfg)
		if err != nil {
			log.Println("smux:", err)
			return
		}
		defer sess.Close()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go relay(st)
		}
	})
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if *tlsKP != "" {
		kp := strings.SplitN(*tlsKP, ",", 2)
		cert, err := tls.LoadX509KeyPair(kp[0], kp[1])
		if err != nil {
			log.Fatal(err)
		}
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}})
	}
	log.Fatal(http.Serve(l, mux))
}
