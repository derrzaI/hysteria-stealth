package client

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"time"
)

const (
	firstPaddings = 8
	maxPadding    = 255
)

type PaddedConn struct {
	conn         io.ReadWriter
	readPadding  int
	writePadding int
}

func NewPaddedConn(conn io.ReadWriter) *PaddedConn {
	return &PaddedConn{
		conn:         conn,
		readPadding:  firstPaddings,
		writePadding: firstPaddings,
	}
}

func (c *PaddedConn) Read(b []byte) (int, error) {
	if c.readPadding > 0 {
		c.readPadding--
		return c.paddedRead(b)
	}
	return c.conn.Read(b)
}

func (c *PaddedConn) Write(b []byte) (int, error) {
	if c.writePadding > 0 {
		c.writePadding--
		return c.paddedWrite(b)
	}
	return c.conn.Write(b)
}

func (c *PaddedConn) Close() error {
	if closer, ok := c.conn.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

func (c *PaddedConn) LocalAddr() net.Addr {
	if conn, ok := c.conn.(net.Conn); ok {
		return conn.LocalAddr()
	}
	return nil
}

func (c *PaddedConn) RemoteAddr() net.Addr {
	if conn, ok := c.conn.(net.Conn); ok {
		return conn.RemoteAddr()
	}
	return nil
}

func (c *PaddedConn) SetDeadline(t time.Time) error {
	if conn, ok := c.conn.(net.Conn); ok {
		return conn.SetDeadline(t)
	}
	return nil
}

func (c *PaddedConn) SetReadDeadline(t time.Time) error {
	if conn, ok := c.conn.(net.Conn); ok {
		return conn.SetReadDeadline(t)
	}
	return nil
}

func (c *PaddedConn) SetWriteDeadline(t time.Time) error {
	if conn, ok := c.conn.(net.Conn); ok {
		return conn.SetWriteDeadline(t)
	}
	return nil
}

func (c *PaddedConn) paddedRead(b []byte) (int, error) {
	header := make([]byte, 3)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return 0, err
	}
	dataSize := int(binary.BigEndian.Uint16(header[:2]))
	paddingSize := int(header[2])

	if dataSize > len(b) {
		dataSize = len(b)
	}

	n, err := io.ReadFull(c.conn, b[:dataSize])
	if err != nil {
		return n, err
	}

	if paddingSize > 0 {
		padding := make([]byte, paddingSize)
		io.ReadFull(c.conn, padding)
	}

	return n, nil
}

func (c *PaddedConn) paddedWrite(b []byte) (int, error) {
	dataSize := len(b)
	if dataSize > 65535 {
		dataSize = 65535
	}

	padSize, _ := rand.Int(rand.Reader, big.NewInt(maxPadding+1))
	paddingSize := int(padSize.Int64())

	header := make([]byte, 3)
	binary.BigEndian.PutUint16(header[:2], uint16(dataSize))
	header[2] = byte(paddingSize)

	if _, err := c.conn.Write(header); err != nil {
		return 0, err
	}
	if _, err := c.conn.Write(b[:dataSize]); err != nil {
		return 0, err
	}
	if paddingSize > 0 {
		padding := make([]byte, paddingSize)
		rand.Read(padding)
		if _, err := c.conn.Write(padding); err != nil {
			return 0, err
		}
	}

	return dataSize, nil
}
