// Package challenge builds the message the card is asked to sign.
//
// The card's key is the same one used for advanced electronic signatures,
// so the card must never sign an opaque digest chosen by a server. The
// message always starts with a fixed, human-readable prefix that says what
// it is for, so a login signature cannot be passed off as a signature on a
// document.
package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// Prefix identifies an authentication challenge of this proof of concept.
const Prefix = "AGORA-AUTH-POC/v1"

// Challenge is a random, timestamped authentication challenge.
type Challenge struct {
	Message []byte
	Digest  [32]byte
}

// New creates a fresh challenge with 32 random bytes.
func New(now time.Time) (Challenge, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Challenge{}, err
	}
	return FromParts(now, nonce), nil
}

// FromParts builds a challenge from a time and nonce (useful for tests).
func FromParts(now time.Time, nonce []byte) Challenge {
	msg := fmt.Sprintf("%s\npurpose=authentication\nissued=%s\nnonce=%s\n",
		Prefix, now.UTC().Format(time.RFC3339), hex.EncodeToString(nonce))
	return Challenge{Message: []byte(msg), Digest: sha256.Sum256([]byte(msg))}
}
