package main

import "C"
import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/gofrs/uuid/v5"
	hy "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	T "github.com/sagernet/sing/common/tls"
	"io"
	"net"
	"sync"
	"time"
	"unsafe"
)

type config struct {
	t       *tls.Config
	timeout time.Duration
}

func (c *config) ServerName() string                  { return c.t.ServerName }
func (c *config) SetServerName(v string)              { c.t.ServerName = v }
func (c *config) NextProtos() []string                { return c.t.NextProtos }
func (c *config) SetNextProtos(v []string)            { c.t.NextProtos = v }
func (c *config) HandshakeTimeout() time.Duration     { return c.timeout }
func (c *config) SetHandshakeTimeout(v time.Duration) { c.timeout = v }
func (c *config) STDConfig() (*tls.Config, error)     { return c.t, nil }
func (c *config) Client(v net.Conn) (T.Conn, error)   { return tls.Client(v, c.t), nil }
func (c *config) Clone() T.Config                     { return &config{c.t.Clone(), c.timeout} }

type client interface {
	DialConn(context.Context, M.Socksaddr) (net.Conn, error)
	CloseWithError(error) error
}

// Entries live only while the C++ flow and its QUIC stream are both active.
var active sync.Map

//export RippleCloseQUIC
func RippleCloseQUIC(token unsafe.Pointer) {
	var key [32]byte
	copy(key[:], unsafe.Slice((*byte)(token), 32))
	if closeStream, ok := active.LoadAndDelete(key); ok {
		closeStream.(func())()
	}
}

func bridge(l *net.TCPListener, key [32]byte, remote net.Conn, cl client, cancel context.CancelFunc) {
	defer active.Delete(key)
	defer cancel()
	defer cl.CloseWithError(net.ErrClosed)
	defer remote.Close()
	defer l.Close()
	l.SetDeadline(time.Now().Add(5 * time.Second))
	local, err := l.AcceptTCP()
	if err != nil {
		return
	}
	l.Close()
	defer local.Close()
	local.SetReadDeadline(time.Now().Add(5 * time.Second))
	var got [32]byte
	if _, err = io.ReadFull(local, got[:]); err != nil || subtle.ConstantTimeCompare(key[:], got[:]) != 1 {
		return
	}
	local.SetReadDeadline(time.Time{})
	if _, err = local.Write([]byte{1}); err != nil {
		return
	}
	go func() {
		_, err := io.Copy(remote, local)
		if err != nil {
			remote.Close()
			return
		}
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		remote.SetReadDeadline(time.Now().Add(10 * time.Minute))
	}()
	io.Copy(local, remote)
}

//export RippleQUIC
func RippleQUIC(kind, server, sni, id, pass, obfs, cc, addr *C.char, token unsafe.Pointer) C.int {
	cfg := &config{&tls.Config{ServerName: C.GoString(sni), MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}, 10 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	var cl client
	var trace *hyTrace
	var err error
	target := M.ParseSocksaddr(C.GoString(server))
	if C.GoString(kind) == "tuic" {
		u, e := uuid.FromString(C.GoString(id))
		if e != nil {
			cancel()
			return -1
		}
		cl, err = tuic.NewClient(tuic.ClientOptions{Context: ctx, Dialer: N.SystemDialer, ServerAddress: target, TLSConfig: cfg, UUID: u, Password: C.GoString(pass), CongestionControl: C.GoString(cc)})
	} else {
		trace = newTrace(cfg)
		cl, err = hy.NewClient(hy.ClientOptions{Context: ctx, Dialer: tracedDialer{N.SystemDialer, trace}, Logger: logger.NOP(), ServerAddress: target, TLSConfig: &tracedTLS{cfg, trace}, Password: C.GoString(pass), SalamanderPassword: C.GoString(obfs), UDPDisabled: true})
	}
	if err != nil {
		cancel()
		if trace != nil {
			trace.report(err)
		}
		return -2
	}
	deadline, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	remote, err := cl.DialConn(deadline, M.ParseSocksaddr(C.GoString(addr)))
	if trace != nil {
		trace.report(err)
	}
	if err != nil {
		cl.CloseWithError(err)
		cancel()
		var hostname x509.HostnameError
		var issuer x509.UnknownAuthorityError
		var invalid *tls.CertificateVerificationError
		var netErr net.Error
		switch {
		case errors.As(err, &hostname):
			return -5
		case errors.As(err, &issuer):
			return -6
		case errors.As(err, &invalid):
			return -7
		case errors.As(err, &netErr) && netErr.Timeout():
			return -8
		}
		return -3
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		remote.Close()
		cl.CloseWithError(err)
		cancel()
		return -4
	}
	port := l.Addr().(*net.TCPAddr).Port
	var key [32]byte
	rand.Read(key[:])
	copy(unsafe.Slice((*byte)(token), 32), key[:])
	active.Store(key, func() {
		cancel()
		l.Close()
		remote.SetDeadline(time.Now())
	})
	go bridge(l, key, remote, cl, cancel)
	return C.int(port)
}
func main() {}
