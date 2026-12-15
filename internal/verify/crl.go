package verify

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

// CRL is a parsed revocation list with its serials indexed for lookup.
// The Ministerio del Interior list holds more than 250,000 entries.
type CRL struct {
	NextUpdate time.Time

	list    *x509.RevocationList
	serials map[string]struct{}
}

// ParseCRL accepts DER or PEM ("X509 CRL").
func ParseCRL(b []byte) (*CRL, error) {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN")) {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("PEM data without a block")
		}
		b = block.Bytes
	}
	list, err := x509.ParseRevocationList(b)
	if err != nil {
		return nil, err
	}
	c := &CRL{NextUpdate: list.NextUpdate, list: list, serials: make(map[string]struct{}, len(list.RevokedCertificateEntries))}
	for _, e := range list.RevokedCertificateEntries {
		c.serials[e.SerialNumber.String()] = struct{}{}
	}
	return c, nil
}

func (c *CRL) checkSignature(issuer *x509.Certificate) error {
	return c.list.CheckSignatureFrom(issuer)
}

// Revoked reports whether serial is on the list.
func (c *CRL) Revoked(serial *big.Int) bool {
	_, ok := c.serials[serial.String()]
	return ok
}

// Entries is the number of revoked certificates on the list.
func (c *CRL) Entries() int { return len(c.serials) }
