package ias_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/felicabrera/cedula-uy-auth-poc/internal/challenge"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/ias"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/simcard"
	"github.com/felicabrera/cedula-uy-auth-poc/internal/verify"
)

func newCard(t *testing.T, t0 bool) (*simcard.Card, *ias.Card) {
	t.Helper()
	sim, err := simcard.New()
	if err != nil {
		t.Fatal(err)
	}
	sim.T0 = t0
	c := &ias.Card{T: sim}
	if err := c.SelectIAS(); err != nil {
		t.Fatal(err)
	}
	return sim, c
}

func TestFullFlow(t *testing.T) {
	for _, t0 := range []bool{false, true} {
		sim, c := newCard(t, t0)

		der, err := c.ReadFile(ias.FileCertificate)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(der, sim.Leaf.Raw) {
			t.Fatalf("certificate mismatch: got %d bytes want %d", len(der), len(sim.Leaf.Raw))
		}
		if len(der) <= 0xFF {
			t.Fatal("test certificate should need several READ BINARY calls")
		}

		tries, verified, known, err := c.PINTriesLeft()
		if err != nil || !known || verified || tries != simcard.MaxTries {
			t.Fatalf("tries=%d verified=%v known=%v err=%v", tries, verified, known, err)
		}

		pin := []byte(simcard.PIN)
		if err := c.VerifyPIN(pin); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pin, make([]byte, len(pin))) {
			t.Error("PIN buffer was not wiped")
		}

		ch := challenge.FromParts(time.Unix(0, 0), make([]byte, 32))
		sig, err := c.SignSHA256(ch.Digest[:], ias.DefaultKeyRef, ias.AlgRSASHA256PKCS1)
		if err != nil {
			t.Fatal(err)
		}
		if err := verify.Signature(sim.Leaf, ch.Digest[:], sig); err != nil {
			t.Fatal(err)
		}
		if _, err := verify.Chain(sim.Leaf, []*x509.Certificate{sim.Intermediate}, []*x509.Certificate{sim.Root}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWrongPINReportsTriesAndDoesNotRetry(t *testing.T) {
	sim, c := newCard(t, false)
	err := c.VerifyPIN([]byte("0000"))
	var w *ias.WrongPINError
	if !errors.As(err, &w) || w.TriesLeft != simcard.MaxTries-1 {
		t.Fatalf("got %v", err)
	}
	if len(sim.TriesSeen) != 1 {
		t.Fatalf("VerifyPIN sent %d VERIFY commands, want exactly 1", len(sim.TriesSeen))
	}
}

func TestSignWithoutPINFails(t *testing.T) {
	_, c := newCard(t, false)
	_, err := c.SignSHA256(make([]byte, 32), ias.DefaultKeyRef, ias.AlgRSASHA256PKCS1)
	if err == nil {
		t.Fatal("signing without PIN should fail")
	}
}

func TestBlockedPIN(t *testing.T) {
	sim, c := newCard(t, false)
	sim.SetTriesLeft(0)
	if _, _, _, err := c.PINTriesLeft(); !errors.Is(err, ias.ErrPINBlocked) {
		t.Fatalf("got %v", err)
	}
}

func TestPINValidationSendsNothing(t *testing.T) {
	sim, c := newCard(t, false)
	for _, p := range []string{"12", "1234567890123", "12\x0034"} {
		if err := c.VerifyPIN([]byte(p)); err == nil {
			t.Errorf("PIN %q should be rejected locally", p)
		}
	}
	if len(sim.TriesSeen) != 0 {
		t.Fatal("an invalid PIN reached the card")
	}
}

func TestSafeToTry(t *testing.T) {
	cases := []struct {
		tries           int
		verified, known bool
		ok              bool
	}{
		{3, false, true, true},
		{2, false, true, true},
		{1, false, true, false},
		{0, false, true, false},
		{3, false, false, false},
		{0, true, true, false},
	}
	for _, c := range cases {
		err := ias.SafeToTry(c.tries, c.verified, c.known)
		if (err == nil) != c.ok {
			t.Errorf("SafeToTry(%d,%v,%v) = %v", c.tries, c.verified, c.known, err)
		}
	}
}
