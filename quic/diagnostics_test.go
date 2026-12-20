package main

import (
	"context"
	"net"
	"strings"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type failedDial struct {
	N.Dialer
	err error
}

func (f failedDial) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, f.err
}

func TestTraceDial(t *testing.T) {
	for _, tc := range []struct {
		dial     N.Dialer
		dns, udp string
	}{
		{N.SystemDialer, "resolved", "socket-connected"},
		{failedDial{nil, &net.DNSError{IsNotFound: true}}, "failed", "not-started"},
		{failedDial{nil, net.ErrClosed}, "not-observed", "failed"},
	} {
		tr := &hyTrace{udp: "not-started"}
		conn, _ := (tracedDialer{tc.dial, tr}).DialContext(context.Background(), "udp", M.ParseSocksaddr("localhost:443"))
		if conn != nil {
			conn.Close()
		}
		if !strings.HasPrefix(tr.dns, tc.dns) || tr.udp != tc.udp {
			t.Fatalf("dns=%s udp=%s", tr.dns, tr.udp)
		}
	}
}
