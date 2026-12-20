package main

import (
	"context"
	"crypto/tls"
	hy "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	T "github.com/sagernet/sing/common/tls"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

type server struct{ *config }

func (s server) Start() error                      { return nil }
func (s server) Close() error                      { return nil }
func (s server) Server(c net.Conn) (T.Conn, error) { return tls.Server(c, s.t), nil }

type echo struct{}

func (echo) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
	defer c.Close()
	if dst.String() != "echo.test:443" {
		return
	}
	io.Copy(c, c)
}
func (echo) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, done N.CloseHandlerFunc) {
	c.Close()
}
func TestQUIC(t *testing.T) {
	d := t.TempDir()
	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1", "-keyout", d+"/key", "-out", d+"/cert")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(d+"/cert", d+"/key")
	if err != nil {
		t.Fatal(err)
	}
	cfg := func() server {
		return server{&config{&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, 5 * time.Second}}
	}
	a, err := hy.NewService[int](hy.ServiceOptions{Context: context.Background(), Logger: logger.NOP(), TLSConfig: cfg(), Handler: echo{}, UDPDisabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := tuic.NewService[int](tuic.ServiceOptions{Context: context.Background(), Logger: logger.NOP(), TLSConfig: cfg(), Handler: echo{}})
	if err != nil {
		t.Fatal(err)
	}
	a.UpdateUsers([]int{1}, []string{"abc:123"})
	b.UpdateUsers([]int{1}, [][16]byte{{1}}, []string{"abc:123"})
	var ports []string
	for _, s := range []interface {
		Start(net.PacketConn) error
		Close() error
	}{a, b} {
		p, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if err = s.Start(p); err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		ports = append(ports, p.LocalAddr().String())
	}
	cmd = exec.Command("python3", "interop.py", ports[0], ports[1])
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+d+"/cert")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		t.Fatal(err)
	}
}
