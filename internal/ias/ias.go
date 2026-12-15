// Package ias talks to the identification and signature application (IAS
// Classic) of the Uruguayan national ID card over the contact interface.
//
// Commands follow Agesic's public "Guía de uso de Cédula de Identidad con
// chip a través de APDU". Over the contact interface there is no PACE
// secure channel, so plain CLA 0x00 is used throughout.
package ias

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/felicabrera/cedula-uy-auth-poc/internal/apdu"
)

// AID of the IAS application on the Uruguayan ID card.
var AID = []byte{0xA0, 0x00, 0x00, 0x00, 0x18, 0x40, 0x00, 0x00, 0x01, 0x63, 0x42, 0x00}

// File identifiers inside the IAS application.
var (
	FileCertificate = []byte{0xB0, 0x01} // holder certificate (X.509, DER)
)

const (
	// PINRef is the global PIN reference used by VERIFY.
	PINRef = 0x11
	// PINBlockLen is the fixed length of the VERIFY data field.
	PINBlockLen = 12

	// DefaultKeyRef is the private key reference used in MSE SET.
	DefaultKeyRef = 0x01
	// AlgRSASHA256PKCS1 selects RSA with SHA-256 and PKCS#1 v1.5 padding.
	AlgRSASHA256PKCS1 = 0x42
)

// ErrPINBlocked means the card reports the PIN as blocked.
var ErrPINBlocked = errors.New("the card reports the PIN as blocked; only DNIC can unblock it")

// WrongPINError is returned after a failed VERIFY.
type WrongPINError struct{ TriesLeft int }

func (e *WrongPINError) Error() string {
	return fmt.Sprintf("wrong PIN: the card says %d tries are left", e.TriesLeft)
}

// Card wraps a transmitter connected to an ID card.
type Card struct {
	T apdu.Transmitter
}

// SelectIAS selects the IAS application. It must run before anything else.
func (c *Card) SelectIAS() error {
	r, err := apdu.Send(c.T, apdu.Command{INS: 0xA4, P1: 0x04, P2: 0x00, Data: AID, Le: 0})
	if err != nil {
		return err
	}
	if !r.OK() {
		return &apdu.StatusError{Op: "select IAS application", SW: r.SW}
	}
	return nil
}

// ReadFile selects an elementary file by id and reads it whole.
func (c *Card) ReadFile(fid []byte) ([]byte, error) {
	r, err := apdu.Send(c.T, apdu.Command{INS: 0xA4, P1: 0x00, P2: 0x00, Data: fid, Le: 0})
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, &apdu.StatusError{Op: fmt.Sprintf("select file %X", fid), SW: r.SW}
	}
	size, err := fileSize(r.Data)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, size)
	for off := 0; off < size; {
		n := size - off
		if n > 0xFF {
			n = 0xFF
		}
		if off > 0x7FFF {
			return nil, errors.New("file too large for READ BINARY with a 15-bit offset")
		}
		r, err := apdu.Send(c.T, apdu.Command{INS: 0xB0, P1: byte(off >> 8), P2: byte(off), Le: n})
		if err != nil {
			return nil, err
		}
		if !r.OK() && r.SW != 0x6282 {
			return nil, &apdu.StatusError{Op: fmt.Sprintf("read file %X at offset %d", fid, off), SW: r.SW}
		}
		if len(r.Data) == 0 {
			break
		}
		out = append(out, r.Data...)
		off += len(r.Data)
		if r.SW == 0x6282 { // end of file reached early
			break
		}
	}
	return out, nil
}

// fileSize finds the file size in an FCP/FCI template. It looks for tag 80
// (or 81) inside the 62/6F template, and falls back to bytes 4-5, which is
// where Agesic's guide says the size of B001 sits.
func fileSize(fci []byte) (int, error) {
	body := fci
	if len(fci) >= 2 && (fci[0] == 0x62 || fci[0] == 0x6F) {
		l := int(fci[1])
		if 2+l <= len(fci) {
			body = fci[2 : 2+l]
		}
	}
	for i := 0; i+1 < len(body); {
		tag, l := body[i], int(body[i+1])
		if i+2+l > len(body) {
			break
		}
		if (tag == 0x80 || tag == 0x81) && l >= 1 && l <= 3 {
			v := 0
			for _, b := range body[i+2 : i+2+l] {
				v = v<<8 | int(b)
			}
			if v > 0 {
				return v, nil
			}
		}
		i += 2 + l
	}
	if len(fci) >= 6 {
		if v := int(fci[4])<<8 | int(fci[5]); v > 0 {
			return v, nil
		}
	}
	return 0, fmt.Errorf("could not find the file size in the card's answer (% X)", fci)
}

// PINTriesLeft asks the card how many PIN tries are left, without
// presenting a PIN (VERIFY with no data). verified is true when the PIN is
// already verified in this session. known is false when the card does not
// report a counter.
func (c *Card) PINTriesLeft() (tries int, verified, known bool, err error) {
	r, err := apdu.Send(c.T, apdu.Command{INS: 0x20, P1: 0x00, P2: PINRef, Le: apdu.NoLe})
	if err != nil {
		return 0, false, false, err
	}
	switch {
	case r.OK():
		return 0, true, true, nil
	case r.SW&0xFFF0 == 0x63C0:
		return int(r.SW & 0x0F), false, true, nil
	case r.SW == 0x6983:
		return 0, false, true, ErrPINBlocked
	default:
		return 0, false, false, nil
	}
}

// VerifyPIN presents the PIN once. It never retries. The caller's PIN
// slice is wiped before returning.
func (c *Card) VerifyPIN(pin []byte) error {
	defer wipe(pin)
	if len(pin) < 4 || len(pin) > PINBlockLen {
		return fmt.Errorf("the PIN must have between 4 and %d characters", PINBlockLen)
	}
	for _, b := range pin {
		if b < 0x20 || b > 0x7E {
			return errors.New("the PIN has characters that are not plain ASCII")
		}
	}
	block := make([]byte, PINBlockLen)
	defer wipe(block)
	copy(block, pin)

	r, err := apdu.Send(c.T, apdu.Command{INS: 0x20, P1: 0x00, P2: PINRef, Data: block, Le: apdu.NoLe})
	if err != nil {
		return err
	}
	switch {
	case r.OK():
		return nil
	case r.SW&0xFFF0 == 0x63C0:
		return &WrongPINError{TriesLeft: int(r.SW & 0x0F)}
	case r.SW == 0x6983:
		return ErrPINBlocked
	default:
		return &apdu.StatusError{Op: "verify PIN", SW: r.SW}
	}
}

// SignSHA256 asks the card to sign a SHA-256 digest with RSA PKCS#1 v1.5,
// using MSE SET (DST), PSO HASH and PSO COMPUTE DIGITAL SIGNATURE. The PIN
// must be verified first.
func (c *Card) SignSHA256(digest []byte, keyRef, alg byte) ([]byte, error) {
	if len(digest) != 32 {
		return nil, errors.New("digest must be 32 bytes (SHA-256)")
	}
	mse := []byte{0x84, 0x01, keyRef, 0x80, 0x01, alg}
	r, err := apdu.Send(c.T, apdu.Command{INS: 0x22, P1: 0x41, P2: 0xB6, Data: mse, Le: apdu.NoLe})
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, &apdu.StatusError{Op: "set security environment (MSE SET)", SW: r.SW}
	}

	hashData := append([]byte{0x90, byte(len(digest))}, digest...)
	r, err = apdu.Send(c.T, apdu.Command{INS: 0x2A, P1: 0x90, P2: 0xA0, Data: hashData, Le: apdu.NoLe})
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, &apdu.StatusError{Op: "send hash (PSO HASH)", SW: r.SW}
	}

	r, err = apdu.Send(c.T, apdu.Command{INS: 0x2A, P1: 0x9E, P2: 0x9A, Le: 256})
	if err != nil {
		return nil, err
	}
	if !r.OK() {
		return nil, &apdu.StatusError{Op: "compute signature (PSO CDS)", SW: r.SW}
	}
	if len(r.Data) == 0 {
		return nil, errors.New("the card returned an empty signature")
	}
	return bytes.Clone(r.Data), nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// MinTriesToAttempt is the smallest try counter at which this tool will
// present a PIN. With one try left a wrong PIN blocks the card, so the tool
// refuses.
const MinTriesToAttempt = 2

// SafeToTry decides, from PINTriesLeft's answer, whether presenting a PIN
// is acceptable.
func SafeToTry(tries int, verified, known bool) error {
	switch {
	case verified:
		return errors.New("the card says the PIN is already verified in this session; remove and reinsert the card, then try again")
	case !known:
		return errors.New("the card did not report its PIN try counter, so this tool will not risk a PIN attempt")
	case tries < MinTriesToAttempt:
		return fmt.Errorf("only %d PIN try left; this tool refuses to use it because a wrong PIN would block the card", tries)
	}
	return nil
}
