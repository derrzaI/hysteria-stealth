package silent

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const TokenSize = 16

var ErrInvalidToken = errors.New("invalid silent token")

// DeriveToken creates a time-based token from a secret
func DeriveToken(secret []byte) []byte {
	now := time.Now().Unix() / 30 // changes every 30 seconds
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(now))
	mac := hmac.New(sha256.New, secret)
	mac.Write(buf)
	return mac.Sum(nil)[:TokenSize]
}

// WriteToken sends the token
func WriteToken(w io.Writer, secret []byte) error {
	token := DeriveToken(secret)
	_, err := w.Write(token)
	return err
}

// ReadToken reads and verifies the token
func ReadToken(r io.Reader, secret []byte) error {
	token := make([]byte, TokenSize)
	if _, err := io.ReadFull(r, token); err != nil {
		return err
	}
	expected := DeriveToken(secret)
	if !hmac.Equal(token, expected) {
		return ErrInvalidToken
	}
	return nil
}

// GenerateSecret creates a random secret
func GenerateSecret() []byte {
	secret := make([]byte, 32)
	rand.Read(secret)
	return secret
}
