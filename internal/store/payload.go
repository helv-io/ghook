package store

import "github.com/helv-io/ghook/internal/payloadenc"

// ValidatePayloadPubKey checks an optional age recipient used to encrypt
// outbound webhook bodies.
func ValidatePayloadPubKey(pub string) error {
	return payloadenc.Validate(pub)
}

// PayloadKeyWarning is a short notice when the target's age key is legacy
// X25519, or empty when the key is post-quantum or unset.
func (t Target) PayloadKeyWarning() string {
	if payloadenc.Legacy(t.PayloadPubKey) {
		return payloadenc.LegacyWarning
	}
	return ""
}
