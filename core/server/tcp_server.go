package server

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/apernet/hysteria/core/v2/internal/silent"
)

type tcpListener struct {
	listener net.Listener
	secret   []byte
}

func newTCPListener(addr string, tlsConfig *tls.Config) (*tcpListener, error) {
	secret := silent.GenerateSecret()
	listener, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to start TCP listener: %w", err)
	}
	return &tcpListener{listener: listener, secret: secret}, nil
}

func (l *tcpListener) Accept() (net.Conn, error) {
	conn, err := l.listener.Accept()
	if err != nil {
		return nil, err
	}
	// Verify silent token
	if err := silent.ReadToken(conn, l.secret); err != nil {
		conn.Close()
		return nil, err // caller will retry
	}
	return conn, nil
}

func (l *tcpListener) Close() error {
	return l.listener.Close()
}

func (l *tcpListener) Addr() net.Addr {
	return l.listener.Addr()
}
