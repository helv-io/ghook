package payloadenc

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"
)

func roundTrip(t *testing.T, pub string, ident age.Identity) {
	t.Helper()
	if err := Validate(pub); err != nil {
		t.Fatal(err)
	}
	ct, err := Encrypt(pub, []byte(`{"source":"ghook"}`))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte("ghook")) {
		t.Fatal("plaintext leaked into the ciphertext")
	}
	pt, err := Decrypt(ident, ct)
	if err != nil || string(pt) != `{"source":"ghook"}` {
		t.Fatalf("decrypt %q %v", pt, err)
	}
}

func TestLegacyX25519RoundTrip(t *testing.T) {
	ident, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub := ident.Recipient().String()
	roundTrip(t, pub, ident)
	if !Legacy(pub) {
		t.Fatal("an X25519 key is legacy")
	}
}

func TestPostQuantumRoundTrip(t *testing.T) {
	ident, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub := ident.Recipient().String()
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Fatalf("unexpected recipient %q", pub[:8])
	}
	roundTrip(t, pub, ident)
	if Legacy(pub) {
		t.Fatal("a post-quantum key is not legacy")
	}
}

func TestRejectsJunk(t *testing.T) {
	for _, bad := range []string{"not-a-key", "age1", "age1pq1abc", "age1pq1" + strings.Repeat("q", 40)} {
		if err := Validate(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
		if Legacy(bad) {
			t.Fatalf("%q is not a legacy key", bad)
		}
	}
	if Legacy("") {
		t.Fatal("empty is not legacy")
	}
}
