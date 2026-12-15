package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CRL CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func testCRL(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, revoked ...int64) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParseCRLDERAndPEM(t *testing.T) {
	ca, key := testCA(t)
	der := testCRL(t, ca, key, 42)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	for name, data := range map[string][]byte{"der": der, "pem": pemData} {
		crl, err := ParseCRL(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := crl.checkSignature(ca); err != nil {
			t.Fatalf("%s: signature: %v", name, err)
		}
		if !crl.Revoked(big.NewInt(42)) || crl.Revoked(big.NewInt(7)) {
			t.Fatalf("%s: wrong revocation lookup", name)
		}
		if crl.Entries() != 1 || crl.NextUpdate.IsZero() {
			t.Fatalf("%s: entries %d, next update %v", name, crl.Entries(), crl.NextUpdate)
		}
	}
}

func TestParseCRLRejectsGarbage(t *testing.T) {
	if _, err := ParseCRL([]byte("not a crl")); err == nil {
		t.Fatal("expected an error")
	}
	ca, key := testCA(t)
	der := testCRL(t, ca, key)
	if _, err := ParseCRL(der[:len(der)/2]); err == nil {
		t.Fatal("expected an error for a truncated CRL")
	}
}

func TestCRLSignatureFromOtherIssuerFails(t *testing.T) {
	ca, key := testCA(t)
	other, _ := testCA(t)
	crl, err := ParseCRL(testCRL(t, ca, key))
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.checkSignature(other); err == nil {
		t.Fatal("expected a signature error")
	}
}

func TestFetchRefusesOversizedFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, 2048))
	}))
	defer srv.Close()
	old := MaxDownload
	defer func() { MaxDownload = old }()

	MaxDownload = 2048
	if b, err := Fetch(srv.URL); err != nil || len(b) != 2048 {
		t.Fatalf("at the limit: %d bytes, %v", len(b), err)
	}
	MaxDownload = 1024
	if _, err := Fetch(srv.URL); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("over the limit: want a clear error, got %v", err)
	}
}
