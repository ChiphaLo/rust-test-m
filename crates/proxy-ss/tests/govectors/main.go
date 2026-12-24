// Prints AEAD test vectors from the Go implementations mihomo uses.
package main

import (
	"crypto/cipher"
	"encoding/hex"
	"fmt"

	"github.com/RyuaNerin/go-krypto/lea"
	"github.com/Yawning/aez"
	"github.com/ericlagergren/aegis"
	"github.com/metacubex/ascon"
	"github.com/oasisprotocol/deoxysii"
	"github.com/sina-ghaderi/rabaead"
)

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + 1)
	}
	return b
}

func show(name string, a cipher.AEAD, keyLen int) {
	pt := []byte("The quick brown fox jumps over the lazy dog, twice over!")
	ct := a.Seal(nil, seq(a.NonceSize()), pt, nil)
	fmt.Printf("%s %d %d %s\n", name, keyLen, a.NonceSize(), hex.EncodeToString(ct))
}

func main() {
	r, _ := rabaead.NewAEAD(seq(16))
	show("rabbit128-poly1305", r, 16)
	a1, _ := aegis.New(seq(16))
	show("aegis-128l", a1, 16)
	a2, _ := aegis.New(seq(32))
	show("aegis-256", a2, 32)
	d, _ := deoxysii.New(seq(32))
	show("deoxys-ii-256-128", d, 32)
	for _, k := range []int{16, 24, 32} {
		b, _ := lea.NewCipher(seq(k))
		g, _ := cipher.NewGCM(b)
		show(fmt.Sprintf("lea-%d-gcm", k*8), g, k)
	}
	s1, _ := ascon.New(seq(16), ascon.Ascon128)
	show("ascon128", s1, 16)
	s2, _ := ascon.New(seq(16), ascon.Ascon128a)
	show("ascon128a", s2, 16)
	z, _ := aez.New(seq(48))
	show("aez-384", z, 48)
	for _, n := range []int{0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 100, 255, 1000} {
		pt := seq(n + 3)[3:]
		ct := z.Seal(nil, seq(16), pt, nil)
		fmt.Printf("aezlen %d %s\n", n, hex.EncodeToString(ct))
	}
}
