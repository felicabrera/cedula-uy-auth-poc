// Package verify checks what the card returned: the signature over the
// challenge, the certificate chain up to the national root (ACRN), the
// validity period and, when reachable, the revocation list.
package verify

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Signature checks an RSA PKCS#1 v1.5 SHA-256 signature with the
// certificate's public key.
func Signature(cert *x509.Certificate, digest, sig []byte) error {
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("unexpected public key type %T (expected RSA)", cert.PublicKey)
	}
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig)
}

// LoadCertDir reads every .cer, .crt, .der or .pem certificate in dir.
func LoadCertDir(dir string) ([]*x509.Certificate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, e := range entries {
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if e.IsDir() || (ext != ".cer" && ext != ".crt" && ext != ".der" && ext != ".pem") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		certs, err := ParseCerts(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, certs...)
	}
	return out, nil
}

// HTTPClient is used for AIA and CRL downloads.
var HTTPClient = &http.Client{Timeout: 2 * time.Minute}

// MaxDownload caps certificate and CRL downloads. The Ministerio del
// Interior CRL is about 13 MB, so the cap leaves room to grow. A file
// over it is reported, never cut and parsed (a cut CRL fails as malformed).
var MaxDownload = 64 << 20

// Fetch downloads a certificate or CRL.
func Fetch(url string) ([]byte, error) {
	resp, err := HTTPClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(MaxDownload)+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(b) > MaxDownload {
		return nil, fmt.Errorf("GET %s: larger than %d MB, not checked", url, MaxDownload>>20)
	}
	return b, nil
}

// IntermediatesFromAIA downloads the issuer certificates named in the
// certificate's Authority Information Access extension.
func IntermediatesFromAIA(cert *x509.Certificate) ([]*x509.Certificate, []error) {
	var out []*x509.Certificate
	var errs []error
	for _, u := range cert.IssuingCertificateURL {
		b, err := Fetch(u)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		certs, err := ParseCerts(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		out = append(out, certs...)
	}
	return out, errs
}

// Chain verifies leaf up to one of roots, using intermediates as needed.
// Any extended key usage is accepted here; the caller reports what the
// certificate declares.
func Chain(leaf *x509.Certificate, intermediates, roots []*x509.Certificate, at time.Time) ([][]*x509.Certificate, error) {
	if len(roots) == 0 {
		return nil, errors.New("no trusted root certificates loaded")
	}
	rp := x509.NewCertPool()
	for _, r := range roots {
		rp.AddCert(r)
	}
	ip := x509.NewCertPool()
	for _, c := range intermediates {
		ip.AddCert(c)
	}
	return leaf.Verify(x509.VerifyOptions{
		Roots:         rp,
		Intermediates: ip,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
}

// RevocationStatus is the outcome of a CRL check.
type RevocationStatus int

const (
	RevocationUnknown RevocationStatus = iota
	RevocationGood
	RevocationRevoked
)

// CheckCRL downloads the certificate's CRL, checks it is signed by issuer
// and current, and looks the certificate up in it.
func CheckCRL(cert, issuer *x509.Certificate, at time.Time) (RevocationStatus, error) {
	if len(cert.CRLDistributionPoints) == 0 {
		return RevocationUnknown, errors.New("the certificate names no CRL distribution point")
	}
	var lastErr error
	for _, u := range cert.CRLDistributionPoints {
		b, err := Fetch(u)
		if err != nil {
			lastErr = err
			continue
		}
		crl, err := ParseCRL(b)
		if err != nil {
			lastErr = fmt.Errorf("%s (%d bytes): %w", u, len(b), err)
			continue
		}
		if err := crl.checkSignature(issuer); err != nil {
			lastErr = fmt.Errorf("%s: CRL signature does not match the issuer: %w", u, err)
			continue
		}
		if !crl.NextUpdate.IsZero() && at.After(crl.NextUpdate) {
			lastErr = fmt.Errorf("%s: CRL expired on %s", u, crl.NextUpdate.Format(time.DateOnly))
			continue
		}
		if crl.Revoked(cert.SerialNumber) {
			return RevocationRevoked, nil
		}
		return RevocationGood, nil
	}
	return RevocationUnknown, lastErr
}
