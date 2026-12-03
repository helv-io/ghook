// Package payloadenc encrypts outbound webhook bodies so only the receiver
// who holds the matching private key can read them.
package payloadenc

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

// pqPrefix starts a post-quantum (ML-KEM-768 hybrid) age recipient.
const pqPrefix = "age1pq1"

// LegacyWarning is the one-line notice shown for a legacy key.
const LegacyWarning = "Legacy age key. A recorded body could be decrypted once quantum computers break X25519. Use an age1pq1 key."

// Validate checks an age recipient: a post-quantum key (age1pq1...) or a
// legacy X25519 key (age1...).
func Validate(pub string) error {
	_, err := parse(pub)
	return err
}

// Legacy reports whether pub is a valid X25519 recipient, which a future
// quantum computer could break. Post-quantum keys and junk return false.
func Legacy(pub string) bool {
	pub = strings.TrimSpace(pub)
	if pub == "" || strings.HasPrefix(pub, pqPrefix) {
		return false
	}
	_, err := age.ParseX25519Recipient(pub)
	return err == nil
}

func parse(pub string) (age.Recipient, error) {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return nil, fmt.Errorf("payload public key is empty")
	}
	if strings.HasPrefix(pub, pqPrefix) {
		rec, err := age.ParseHybridRecipient(pub)
		if err != nil {
			return nil, fmt.Errorf("payload public key is not a valid age1pq1 key")
		}
		return rec, nil
	}
	rec, err := age.ParseX25519Recipient(pub)
	if err != nil {
		return nil, fmt.Errorf("payload public key must be an age key (age1pq1... or age1...)")
	}
	return rec, nil
}

// Encrypt seals plain for the given age recipient.
func Encrypt(pub string, plain []byte) ([]byte, error) {
	rec, err := parse(pub)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rec)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decrypt is used by tests. Receivers decrypt with age on their side.
func Decrypt(ident age.Identity, ct []byte) ([]byte, error) {
	r, err := age.Decrypt(bytes.NewReader(ct), ident)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}
