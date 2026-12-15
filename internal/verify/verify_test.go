package verify

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/felicabrera/cedula-uy-auth-poc/internal/simcard"
)

func TestParseCertsPEMAndDER(t *testing.T) {
	sim, err := simcard.New()
	if err != nil {
		t.Fatal(err)
	}
	pemData := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Root.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sim.Intermediate.Raw})...)
	cs, err := ParseCerts(pemData)
	if err != nil || len(cs) != 2 {
		t.Fatalf("PEM: %d certs, %v", len(cs), err)
	}
	cs, err = ParseCerts(sim.Leaf.Raw)
	if err != nil || len(cs) != 1 {
		t.Fatalf("DER: %d certs, %v", len(cs), err)
	}
}

func TestChainRejectsWrongRoot(t *testing.T) {
	a, _ := simcard.New()
	b, _ := simcard.New()
	if _, err := Chain(a.Leaf, nil, nil, time.Now()); err == nil {
		t.Error("expected error with no roots")
	}
	if _, err := Chain(a.Leaf, nil, []*x509.Certificate{b.Root}, time.Now()); err == nil {
		t.Error("chain to an unrelated root must fail")
	}
	if _, err := Chain(a.Leaf, []*x509.Certificate{a.Intermediate}, []*x509.Certificate{a.Root}, time.Now().Add(48*time.Hour)); err == nil {
		t.Error("expired certificate must fail")
	}
}

func TestSignatureRejectsTampering(t *testing.T) {
	sim, _ := simcard.New()
	d := sha256.Sum256([]byte("x"))
	if err := Signature(sim.Leaf, d[:], make([]byte, 256)); err == nil {
		t.Error("zero signature must not verify")
	}
}

func TestSplitRoots(t *testing.T) {
	sim, _ := simcard.New()
	r, i := SplitRoots([]*x509.Certificate{sim.Intermediate, sim.Root})
	if len(r) != 1 || r[0] != sim.Root || len(i) != 1 || i[0] != sim.Intermediate {
		t.Fatalf("roots=%d intermediates=%d", len(r), len(i))
	}
}
