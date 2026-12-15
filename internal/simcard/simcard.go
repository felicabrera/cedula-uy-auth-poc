// Package simcard is a software stand-in for the IAS application of the
// Uruguayan ID card. It answers the same APDUs as the real card, with a
// freshly generated key and a throwaway test PKI, so the whole flow can be
// exercised (and tested in CI) without a card, a reader or any real data.
//
// Nothing here is derived from a real card.
package simcard

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

// PIN of the simulated card. It is a test value printed by --simulate.
const PIN = "1357"

// MaxTries is the PIN try counter of the simulated card.
const MaxTries = 3

var aid = []byte{0xA0, 0x00, 0x00, 0x00, 0x18, 0x40, 0x00, 0x00, 0x01, 0x63, 0x42, 0x00}

// Card is a simulated ID card.
type Card struct {
	Root, Intermediate, Leaf *x509.Certificate
	key                      *rsa.PrivateKey

	triesLeft  int
	verified   bool
	selected   bool
	curFile    []byte
	envKeyRef  byte
	envAlg     byte
	envSet     bool
	digest     []byte
	pending    []byte // for GET RESPONSE when T0 is true
	T0         bool   // emulate T=0: long answers come back as 61xx
	TriesSeen  []int  // tries counter seen by each VERIFY, for tests
	LastPINLen int
}

// New builds a simulated card with its own throwaway root CA, intermediate
// CA and holder certificate.
func New() (*Card, error) {
	now := time.Now()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SIMULATED Root CA (not real)", Country: []string{"UY"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	root, _ := x509.ParseCertificate(rootDER)

	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "SIMULATED Issuing CA (not real)", Country: []string{"UY"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	inter, _ := x509.ParseCertificate(interDER)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject: pkix.Name{
			CommonName:   "SIMULATED HOLDER",
			SerialNumber: "DNI00000000",
			Country:      []string{"UY"},
		},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, &key.PublicKey, interKey)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(leafDER)

	return &Card{Root: root, Intermediate: inter, Leaf: leaf, key: key, triesLeft: MaxTries}, nil
}

// SetTriesLeft changes the PIN try counter (for tests).
func (c *Card) SetTriesLeft(n int) { c.triesLeft = n }

func sw(data []byte, s uint16) []byte {
	return append(append([]byte(nil), data...), byte(s>>8), byte(s))
}

func (c *Card) answer(data []byte) []byte {
	if c.T0 && len(data) > 0 {
		c.pending = data
		n := len(data)
		if n > 256 {
			n = 256
		}
		return sw(nil, 0x6100|uint16(n&0xFF))
	}
	return sw(data, 0x9000)
}

// Transmit implements apdu.Transmitter.
func (c *Card) Transmit(cmd []byte) ([]byte, error) {
	if len(cmd) < 4 {
		return sw(nil, 0x6700), nil
	}
	ins, p1, p2 := cmd[1], cmd[2], cmd[3]
	var data []byte
	if len(cmd) > 5 {
		lc := int(cmd[4])
		if 5+lc > len(cmd) {
			return sw(nil, 0x6700), nil
		}
		data = cmd[5 : 5+lc]
	}

	if ins == 0xC0 { // GET RESPONSE
		if c.pending == nil {
			return sw(nil, 0x6985), nil
		}
		n := 256
		if len(cmd) == 5 && cmd[4] != 0 {
			n = int(cmd[4])
		}
		if n > len(c.pending) {
			n = len(c.pending)
		}
		out := c.pending[:n]
		c.pending = c.pending[n:]
		if len(c.pending) == 0 {
			c.pending = nil
			return sw(out, 0x9000), nil
		}
		rest := len(c.pending)
		if rest > 256 {
			rest = 256
		}
		return sw(out, 0x6100|uint16(rest&0xFF)), nil
	}

	switch ins {
	case 0xA4: // SELECT
		if p1 == 0x04 {
			if !bytes.Equal(data, aid) {
				return sw(nil, 0x6A82), nil
			}
			c.selected, c.verified, c.envSet, c.digest = true, false, false, nil
			return c.answer([]byte{0x6F, 0x00}), nil
		}
		if !c.selected {
			return sw(nil, 0x6A82), nil
		}
		if !bytes.Equal(data, []byte{0xB0, 0x01}) {
			return sw(nil, 0x6A82), nil
		}
		c.curFile = c.Leaf.Raw
		n := len(c.curFile)
		return c.answer([]byte{0x62, 0x04, 0x80, 0x02, byte(n >> 8), byte(n)}), nil

	case 0xB0: // READ BINARY
		if c.curFile == nil {
			return sw(nil, 0x6986), nil
		}
		off := int(p1)<<8 | int(p2)
		le := 256
		if len(cmd) == 5 && cmd[4] != 0 {
			le = int(cmd[4])
		}
		if off >= len(c.curFile) {
			return sw(nil, 0x6B00), nil
		}
		end := off + le
		if end > len(c.curFile) {
			return sw(c.curFile[off:], 0x6282), nil
		}
		return sw(c.curFile[off:end], 0x9000), nil

	case 0x20: // VERIFY
		if !c.selected || p2 != 0x11 {
			return sw(nil, 0x6A86), nil
		}
		if c.triesLeft == 0 {
			return sw(nil, 0x6983), nil
		}
		if data == nil {
			if c.verified {
				return sw(nil, 0x9000), nil
			}
			return sw(nil, 0x63C0|uint16(c.triesLeft)), nil
		}
		if len(data) != 12 {
			return sw(nil, 0x6700), nil
		}
		c.TriesSeen = append(c.TriesSeen, c.triesLeft)
		got := bytes.TrimRight(data, "\x00")
		c.LastPINLen = len(got)
		if string(got) == PIN {
			c.triesLeft, c.verified = MaxTries, true
			return sw(nil, 0x9000), nil
		}
		c.triesLeft--
		c.verified = false
		if c.triesLeft == 0 {
			return sw(nil, 0x6983), nil
		}
		return sw(nil, 0x63C0|uint16(c.triesLeft)), nil

	case 0x22: // MSE SET
		if p1 != 0x41 || p2 != 0xB6 {
			return sw(nil, 0x6A86), nil
		}
		if !bytes.Equal(data, []byte{0x84, 0x01, 0x01, 0x80, 0x01, 0x42}) {
			return sw(nil, 0x6A88), nil
		}
		c.envKeyRef, c.envAlg, c.envSet = data[2], data[5], true
		return sw(nil, 0x9000), nil

	case 0x2A: // PSO
		switch {
		case p1 == 0x90 && p2 == 0xA0: // HASH
			if !c.envSet {
				return sw(nil, 0x6985), nil
			}
			if len(data) != 34 || data[0] != 0x90 || data[1] != 0x20 {
				return sw(nil, 0x6A80), nil
			}
			c.digest = append([]byte(nil), data[2:]...)
			return sw(nil, 0x9000), nil
		case p1 == 0x9E && p2 == 0x9A: // COMPUTE DIGITAL SIGNATURE
			if !c.verified {
				return sw(nil, 0x6982), nil
			}
			if c.digest == nil {
				return sw(nil, 0x6985), nil
			}
			sig, err := rsa.SignPKCS1v15(nil, c.key, crypto.SHA256, c.digest)
			if err != nil {
				return nil, err
			}
			c.digest = nil
			return c.answer(sig), nil
		}
		return sw(nil, 0x6A86), nil
	}
	return sw(nil, 0x6D00), nil
}
