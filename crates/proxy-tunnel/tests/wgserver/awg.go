package main

import (
	"errors"
	"os"
	"strings"

	amneziav3 "github.com/metacubex/amneziawg-go/device"
	amnezia "github.com/metacubex/amneziawg-go/device_v1"
	mconn "github.com/metacubex/wireguard-go/conn"
	mdevice "github.com/metacubex/wireguard-go/device"
	mtun "github.com/metacubex/wireguard-go/tun"
	"golang.zx2c4.com/wireguard/tun"
)

// awgTun hands the gVisor netstack TUN to amneziawg-go, whose tun package
// has the same interface but its own Event type.
type awgTun struct {
	tun.Device
	events chan mtun.Event
}

func newAwgTun(t tun.Device) *awgTun {
	a := &awgTun{Device: t, events: make(chan mtun.Event, 4)}
	go func() {
		for e := range t.Events() {
			a.events <- mtun.Event(e)
		}
		close(a.events)
	}()
	return a
}

func (a *awgTun) Events() <-chan mtun.Event { return a.events }

type ipcDevice interface {
	IpcSet(string) error
	Up() error
}

// awgFlags collects repeated -awg key=value options (amneziawg-go UAPI keys,
// e.g. jc=4 or h1=100-200).
type awgFlags []string

func (f *awgFlags) String() string { return strings.Join(*f, ",") }
func (f *awgFlags) Set(v string) error {
	if !strings.Contains(v, "=") {
		return errors.New("expected key=value")
	}
	*f = append(*f, v)
	return nil
}

// newAwgDevice makes an AmneziaWG device (version 3 uses the v3 device, any
// other version the v1.x/v2 device, as mihomo does) and returns the UAPI
// lines for its options.
func newAwgDevice(t tun.Device, version int, opts awgFlags) (ipcDevice, string) {
	level := mdevice.LogLevelError
	if os.Getenv("WG_DEBUG") != "" {
		level = mdevice.LogLevelVerbose
	}
	logger := mdevice.NewLogger(level, "awg: ")
	var dev ipcDevice
	if version == 3 {
		dev = amneziav3.NewDevice(newAwgTun(t), mconn.NewDefaultBind(), logger, 0)
	} else {
		dev = amnezia.NewDevice(newAwgTun(t), mconn.NewDefaultBind(), logger, 0)
	}
	cfg := ""
	for _, o := range opts {
		cfg += o + "\n"
	}
	return dev, cfg
}
