package client

import (
	"crypto/sha256"
	"crypto/tls"
	"net"
	"time"

	"github.com/apernet/hysteria/core/v2/internal/silent"
)

type realTcpConn struct {
	conn net.Conn
}

func (c *realTcpConn) Read(b []byte) (int, error)  { return c.conn.Read(b) }
func (c *realTcpConn) Write(b []byte) (int, error) { return c.conn.Write(b) }
func (c *realTcpConn) Close() error                { return c.conn.Close() }
func (c *realTcpConn) LocalAddr() net.Addr         { return c.conn.LocalAddr() }
func (c *realTcpConn) RemoteAddr() net.Addr        { return c.conn.RemoteAddr() }
func (c *realTcpConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *realTcpConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *realTcpConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func dialTCP(addr string, tlsConfig *tls.Config) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	// Derive secret from ServerName
	secret := sha256.Sum256([]byte(tlsConfig.ServerName))
	// Send silent token FIRST
	if err := silent.WriteToken(conn, secret[:]); err != nil {
		conn.Close()
		return nil, err
	}
	tlsConn := tls.Client(conn, tlsConfig)
	if err = tlsConn.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func dialTCPPadded(addr string, tlsConfig *tls.Config) (net.Conn, *PaddedConn, error) {
	conn, err := dialTCP(addr, tlsConfig)
	if err != nil {
		return nil, nil, err
	}
	return conn, NewPaddedConn(conn), nil
}
