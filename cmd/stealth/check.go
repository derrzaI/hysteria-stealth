package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

func main() {
	if len(os.Args) < 3 || os.Args[1] != "--server" {
		fmt.Println("Usage: hysteria-stealth check --server=addr:port")
		os.Exit(1)
	}

	addr := os.Args[2]
	fmt.Printf("Checking connectivity to %s...\n\n", addr)

	results := make(map[string]string)

	// QUIC check
	quicOK := client.CheckQUIC(addr)
	if quicOK {
		results["QUIC (UDP)"] = "OK"
	} else {
		results["QUIC (UDP)"] = "BLOCKED"
	}

	// TCP padded check
	tcpPaddedOK := checkTCP(addr, true)
	if tcpPaddedOK {
		results["TCP (padded)"] = "OK"
	} else {
		results["TCP (padded)"] = "BLOCKED"
	}

	// TCP raw check
	tcpRawOK := checkTCP(addr, false)
	if tcpRawOK {
		results["TCP (raw)"] = "OK"
	} else {
		results["TCP (raw)"] = "BLOCKED"
	}

	// Print results
	for proto, status := range results {
		icon := "✅"
		if status != "OK" {
			icon = "❌"
		}
		fmt.Printf("  %-20s %s\n", proto+":", icon+" "+status)
	}

	// Best mode
	fmt.Println()
	if quicOK {
		fmt.Println("Best mode: QUIC (fastest)")
	} else if tcpPaddedOK {
		fmt.Println("Best mode: TCP with padding (stealth)")
	} else if tcpRawOK {
		fmt.Println("Best mode: TCP (works)")
	} else {
		fmt.Println("All protocols blocked. Try DNS stealth mode.")
	}
}

func checkTCP(addr string, padded bool) bool {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         addr,
	})
	err = tlsConn.Handshake()
	if err != nil {
		return false
	}

	if padded {
		// Try sending padded data
		paddedConn := client.NewPaddedConn(tlsConn)
		testData := []byte("health check")
		if _, err := paddedConn.Write(testData); err != nil {
			return false
		}
	}

	return true
}
