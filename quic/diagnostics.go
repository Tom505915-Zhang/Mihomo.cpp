package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var traceID atomic.Uint64

// Each DialConn owns its trace. Never print request headers, URLs, peer
// supplied error messages, or the contents of a certificate.
type hyTrace struct {
	sync.Mutex
	id                              uint64
	start                           time.Time
	dns, udp, handshake, cert, auth string
}

func newTrace(c *config) *hyTrace {
	t := &hyTrace{id: traceID.Add(1), start: time.Now(), dns: "not-started", udp: "not-started", handshake: "not-started", cert: "not-observed", auth: "not-observed"}
	// Runs after Go's normal chain and hostname checks.
	c.t.VerifyConnection = func(tls.ConnectionState) error {
		t.Lock()
		t.cert = "verified"
		t.Unlock()
		return nil
	}
	return t
}

type tracedDialer struct {
	N.Dialer
	t *hyTrace
}

func (d tracedDialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	t := d.t
	t.Lock()
	if dst.IsIP() {
		t.dns = "ip-literal"
	} else {
		t.dns = "not-observed"
	}
	t.Unlock()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{DNSDone: func(info httptrace.DNSDoneInfo) {
		t.Lock()
		defer t.Unlock()
		if info.Err != nil {
			t.dns = "failed"
		} else {
			t.dns = fmt.Sprintf("resolved(%d)", len(info.Addrs))
		}
	}})
	conn, err := d.Dialer.DialContext(ctx, network, dst)
	t.Lock()
	defer t.Unlock()
	var dns *net.DNSError
	if errors.As(err, &dns) {
		t.dns = "failed"
	} else if err != nil {
		t.udp = "failed"
	} else {
		if t.dns == "not-observed" {
			t.dns = "resolved"
		}
		t.udp = "socket-connected"
	}
	return conn, err
}

// Delegate to sing-quic's original config, preserving its transport settings.
type tracedTLS struct {
	*config
	t *hyTrace
}

var _ qtls.Config = (*tracedTLS)(nil)

func (c *tracedTLS) Dial(ctx context.Context, n net.Conn, q *quic.Config) (*quic.Conn, error) {
	return qtls.Dial(ctx, n, c.config, q)
}
func (c *tracedTLS) DialEarly(ctx context.Context, n net.Conn, q *quic.Config) (*quic.Conn, error) {
	return qtls.DialEarly(ctx, n, c.config, q)
}
func (c *tracedTLS) CreateTransport(n net.Conn, p **quic.Conn, q *quic.Config) http.RoundTripper {
	return c.observe(qtls.CreateTransport(n, p, c.config, q))
}
func (c *tracedTLS) CreatePacketTransport(n net.PacketConn, a net.Addr, p **quic.Conn, q *quic.Config) http.RoundTripper {
	return c.observe(qtls.CreatePacketTransport(n, a, p, c.config, q))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (c *tracedTLS) observe(rt http.RoundTripper, setupErr error) http.RoundTripper {
	t := c.t
	if h, ok := rt.(*http3.Transport); ok && h.Dial != nil {
		dial := h.Dial
		h.Dial = func(ctx context.Context, a string, cfg *tls.Config, q *quic.Config) (*quic.Conn, error) {
			t.Lock()
			t.handshake = "started"
			t.Unlock()
			conn, err := dial(ctx, a, cfg, q)
			t.Lock()
			defer t.Unlock()
			if err != nil {
				t.handshake = "failed"
			} else {
				select {
				case <-conn.HandshakeComplete():
					t.handshake = "complete"
				default:
					t.handshake = "early"
				}
			}
			return conn, err
		}
	}
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if setupErr != nil {
			return nil, setupErr
		}
		resp, err := rt.RoundTrip(r)
		t.Lock()
		defer t.Unlock()
		if resp != nil {
			t.handshake = "complete"
			outcome := "rejected"
			if resp.StatusCode == 233 {
				outcome = "accepted"
			}
			t.auth = fmt.Sprintf("%s(%d)", outcome, resp.StatusCode)
		} else if t.handshake == "complete" {
			t.auth = "no-response"
		}
		return resp, err
	})
}

func (t *hyTrace) report(err error) {
	if err == nil && os.Getenv("RIPPLE_QUIC_DEBUG") != "1" {
		return
	}
	t.Lock()
	defer t.Unlock()
	detail := "none"
	if err != nil {
		var host x509.HostnameError
		var issuer x509.UnknownAuthorityError
		var cert *tls.CertificateVerificationError
		var dns *net.DNSError
		var errno syscall.Errno
		var transport *quic.TransportError
		var app *quic.ApplicationError
		var h3 *http3.Error
		var timeout net.Error
		switch {
		case errors.As(err, &host):
			t.cert = "hostname-mismatch"
		case errors.As(err, &issuer):
			t.cert = "untrusted-issuer"
		case errors.As(err, &cert):
			t.cert = "failed"
		}
		switch {
		case strings.HasPrefix(t.auth, "rejected("):
			detail = "authentication-rejected"
		case errors.As(err, &dns):
			detail = fmt.Sprintf("DNS(not-found=%t,timeout=%t)", dns.IsNotFound, dns.Timeout())
		case errors.As(err, &errno):
			detail = fmt.Sprintf("errno(%d:%s)", uintptr(errno), errno.Error())
		case errors.As(err, &transport):
			detail = fmt.Sprintf("transport(code=0x%x,remote=%t)", uint64(transport.ErrorCode), transport.Remote)
		case errors.As(err, &app):
			detail = fmt.Sprintf("application(code=0x%x,remote=%t)", uint64(app.ErrorCode), app.Remote)
		case errors.As(err, &h3):
			detail = fmt.Sprintf("HTTP3(code=0x%x)", uint64(h3.ErrorCode))
		case errors.As(err, &timeout) && timeout.Timeout():
			detail = fmt.Sprintf("timeout(%T)", timeout)
		default:
			for errors.Unwrap(err) != nil {
				err = errors.Unwrap(err)
			}
			detail = fmt.Sprintf("%T", err)
		}
	}
	fmt.Fprintf(os.Stderr, "hysteria2 #%d %dms DNS=%s UDP=%s QUIC=%s TLS=%s HTTP3-auth=%s error=%s\n", t.id, time.Since(t.start).Milliseconds(), t.dns, t.udp, t.handshake, t.cert, t.auth, detail)
}
