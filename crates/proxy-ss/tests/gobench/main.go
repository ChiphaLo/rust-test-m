// Bulk transfer through one mihomo outbound used in-process (as miaospeed-go
// does), against the proxy-ss bench sink; prints MB/s and process CPU.
//
//	gobench '<json proxy map>' up|down <sink port> <bytes>
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
)

func cpu() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Nano()+ru.Stime.Nano()) / 1e9
}

// sink: 8-byte BE N; top bit set -> send N&^top bytes, else read N bytes;
// then "ok".
func sink(port string) {
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		panic(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var h [8]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint64(h[:])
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
			} else if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
				return
			}
			c.Write([]byte("ok"))
		}(c)
	}
}

func main() {
	if os.Args[1] == "sink" {
		sink(os.Args[2])
		return
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(os.Args[1]), &m); err != nil {
		panic(err)
	}
	p, err := adapter.ParseProxy(m)
	if err != nil {
		fmt.Println("parse error:", err)
		os.Exit(2)
	}
	mode := os.Args[2]
	port, _ := strconv.Atoi(os.Args[3])
	n, _ := strconv.ParseUint(os.Args[4], 10, 64)
	md := &C.Metadata{NetWork: C.TCP, DstIP: netip.MustParseAddr("127.0.0.1"), DstPort: uint16(port)}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	c0 := cpu()
	start := time.Now()
	c, err := p.DialContext(ctx, md)
	if err != nil {
		fmt.Println("dial error:", err)
		os.Exit(1)
	}
	var hdr [8]byte
	buf := make([]byte, 256*1024)
	if mode == "up" {
		binary.BigEndian.PutUint64(hdr[:], n)
		if _, err := c.Write(hdr[:]); err != nil {
			panic(err)
		}
		left := n
		for left > 0 {
			k := uint64(len(buf))
			if left < k {
				k = left
			}
			if _, err := c.Write(buf[:k]); err != nil {
				panic(err)
			}
			left -= k
		}
		if _, err := io.ReadFull(c, hdr[:2]); err != nil {
			panic(err)
		}
	} else {
		binary.BigEndian.PutUint64(hdr[:], n|1<<63)
		if _, err := c.Write(hdr[:]); err != nil {
			panic(err)
		}
		left := n + 2
		for left > 0 {
			k, err := c.Read(buf)
			if err != nil {
				panic(err)
			}
			if uint64(k) > left {
				k = int(left)
			}
			left -= uint64(k)
		}
	}
	el := time.Since(start).Seconds()
	fmt.Printf("%.1f %.3f\n", float64(n)/el/1e6, cpu()-c0)
}
