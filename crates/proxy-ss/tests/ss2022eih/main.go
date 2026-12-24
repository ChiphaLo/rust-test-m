// Shadowsocks 2022 multi-user (EIH) reference server built from
// sing-shadowsocks: TCP + UDP on one port, forwarding to the requested
// destination.
//
//	ss2022eih -listen 127.0.0.1:PORT -method 2022-blake3-aes-128-gcm -ipsk B64 -upsk B64[,B64...]
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

var (
	listen = flag.String("listen", "127.0.0.1:0", "")
	method = flag.String("method", "2022-blake3-aes-128-gcm", "")
	ipsk   = flag.String("ipsk", "", "")
	upsk   = flag.String("upsk", "", "")
)

type handler struct{}

func (handler) NewConnection(ctx context.Context, conn net.Conn, md M.Metadata) error {
	defer conn.Close()
	t, err := net.Dial("tcp", md.Destination.String())
	if err != nil {
		return err
	}
	defer t.Close()
	go func() { io.Copy(t, conn); t.(*net.TCPConn).CloseWrite() }()
	io.Copy(conn, t)
	return nil
}

func (handler) NewPacketConnection(ctx context.Context, conn N.PacketConn, md M.Metadata) error {
	u, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	defer u.Close()
	go func() {
		b := make([]byte, 65536)
		for {
			u.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, from, err := u.ReadFromUDP(b)
			if err != nil {
				return
			}
			buffer := buf.NewSize(n + 1024)
			buffer.Resize(512, 0)
			buffer.Write(b[:n])
			if err := conn.WritePacket(buffer, M.SocksaddrFromNet(from)); err != nil {
				return
			}
		}
	}()
	for {
		buffer := buf.NewPacket()
		dst, err := conn.ReadPacket(buffer)
		if err != nil {
			return err
		}
		a, err := net.ResolveUDPAddr("udp", dst.String())
		if err == nil {
			u.WriteToUDP(buffer.Bytes(), a)
		}
		buffer.Release()
	}
}

func (handler) NewError(ctx context.Context, err error) { log.Println(err) }

func main() {
	flag.Parse()
	users := strings.Split(*upsk, ",")
	ids := make([]int, len(users))
	for i := range ids {
		ids[i] = i
	}
	svc, err := shadowaead_2022.NewMultiServiceWithPassword[int](*method, *ipsk, 60, handler{}, time.Now)
	if err != nil {
		log.Fatal(err)
	}
	if err := svc.UpdateUsersWithPasswords(ids, users); err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		packetConn := bufio.NewPacketConn(pc)
		for {
			buffer := buf.NewPacket()
			n, from, err := pc.ReadFrom(buffer.FreeBytes())
			if err != nil {
				return
			}
			buffer.Truncate(n)
			if err := svc.NewPacket(context.Background(), packetConn, buffer, M.Metadata{Source: M.SocksaddrFromNet(from)}); err != nil {
				log.Println("udp:", err)
			}
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			if err := svc.NewConnection(context.Background(), c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())}); err != nil {
				log.Println("tcp:", err)
			}
		}()
	}
}
