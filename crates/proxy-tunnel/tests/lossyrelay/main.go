// lossy UDP relay: relay <listenport> <serverport> <loss%> <delayms>
package main

import (
	"fmt"
	"math/rand"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

type pkt struct {
	at time.Time
	b  []byte
}

func main() {
	lp, _ := strconv.Atoi(os.Args[1])
	sp, _ := strconv.Atoi(os.Args[2])
	loss, _ := strconv.ParseFloat(os.Args[3], 64)
	dms, _ := strconv.Atoi(os.Args[4])
	delay := time.Duration(dms) * time.Millisecond
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: lp})
	if err != nil {
		panic(err)
	}
	back, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sp})
	if err != nil {
		panic(err)
	}
	front.SetReadBuffer(8 << 20)
	front.SetWriteBuffer(8 << 20)
	back.SetReadBuffer(8 << 20)
	back.SetWriteBuffer(8 << 20)
	var client atomic.Pointer[net.UDPAddr]
	up := make(chan pkt, 1<<16)
	down := make(chan pkt, 1<<16)
	go func() {
		for p := range up {
			time.Sleep(time.Until(p.at))
			back.Write(p.b)
		}
	}()
	go func() {
		for p := range down {
			time.Sleep(time.Until(p.at))
			if c := client.Load(); c != nil {
				front.WriteToUDP(p.b, c)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := back.Read(buf)
			if err != nil {
				continue
			}
			if rand.Float64()*100 < loss {
				continue
			}
			down <- pkt{time.Now().Add(delay), append([]byte(nil), buf[:n]...)}
		}
	}()
	fmt.Println("READY")
	buf := make([]byte, 65536)
	for {
		n, a, err := front.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		client.Store(a)
		if rand.Float64()*100 < loss {
			continue
		}
		up <- pkt{time.Now().Add(delay), append([]byte(nil), buf[:n]...)}
	}
}
