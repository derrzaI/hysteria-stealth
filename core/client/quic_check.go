package client

import (
	"crypto/tls"
	"net"
	"time"

	"github.com/apernet/quic-go"
)

func CheckQUIC(addr string) bool {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h3"},
	}
	quicConfig := &quic.Config{
		MaxIdleTimeout: 3 * time.Second,
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return false
	}
	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return false
	}
	defer conn.Close()

	tr := &quic.Transport{Conn: conn}
	qconn, err := tr.DialEarly(nil, udpAddr, tlsConfig, quicConfig)
	if err != nil {
		return false
	}
	qconn.CloseWithError(0, "")
	return true
}
