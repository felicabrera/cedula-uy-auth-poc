// Package apdu builds ISO/IEC 7816-4 command APDUs and parses responses.
//
// It only knows about short APDUs (Lc and Le up to 255/256 bytes), which is
// all the Uruguayan ID card needs for this proof of concept.
package apdu

import (
	"errors"
	"fmt"
)

// Transmitter sends one raw command APDU and returns the raw response
// (data followed by SW1 SW2). A PC/SC reader and the card simulator both
// implement it.
type Transmitter interface {
	Transmit(cmd []byte) ([]byte, error)
}

// Command is a short command APDU.
type Command struct {
	CLA, INS, P1, P2 byte
	Data             []byte
	// Le is the expected response length. -1 means "no Le field";
	// 0 means "up to 256 bytes" (encoded as 0x00).
	Le int
}

// NoLe marks a command without an Le field.
const NoLe = -1

// Bytes encodes the command as a short APDU.
func (c Command) Bytes() ([]byte, error) {
	if len(c.Data) > 255 {
		return nil, fmt.Errorf("apdu: data too long for a short APDU (%d bytes)", len(c.Data))
	}
	if c.Le > 256 || c.Le < NoLe {
		return nil, fmt.Errorf("apdu: invalid Le %d", c.Le)
	}
	b := []byte{c.CLA, c.INS, c.P1, c.P2}
	if len(c.Data) > 0 {
		b = append(b, byte(len(c.Data)))
		b = append(b, c.Data...)
	}
	if c.Le != NoLe {
		b = append(b, byte(c.Le)) // 256 encodes as 0x00
	}
	return b, nil
}

// Response is a parsed response APDU.
type Response struct {
	Data []byte
	SW   uint16
}

// SW1 returns the first status byte.
func (r Response) SW1() byte { return byte(r.SW >> 8) }

// SW2 returns the second status byte.
func (r Response) SW2() byte { return byte(r.SW) }

// OK reports whether the status word is 90 00.
func (r Response) OK() bool { return r.SW == 0x9000 }

// ParseResponse splits a raw response into data and status word.
func ParseResponse(raw []byte) (Response, error) {
	if len(raw) < 2 {
		return Response{}, errors.New("apdu: response shorter than 2 bytes")
	}
	n := len(raw) - 2
	data := make([]byte, n)
	copy(data, raw[:n])
	return Response{Data: data, SW: uint16(raw[n])<<8 | uint16(raw[n+1])}, nil
}

// Send transmits a command and transparently handles the T=0 helpers:
// 61xx (more data, fetched with GET RESPONSE) and 6Cxx (wrong Le, resent
// with the length the card asks for).
func Send(t Transmitter, c Command) (Response, error) {
	raw, err := c.Bytes()
	if err != nil {
		return Response{}, err
	}
	out, err := t.Transmit(raw)
	if err != nil {
		return Response{}, err
	}
	resp, err := ParseResponse(out)
	if err != nil {
		return Response{}, err
	}

	if resp.SW1() == 0x6C {
		c.Le = int(resp.SW2())
		if c.Le == 0 {
			c.Le = 256
		}
		if raw, err = c.Bytes(); err != nil {
			return Response{}, err
		}
		if out, err = t.Transmit(raw); err != nil {
			return Response{}, err
		}
		if resp, err = ParseResponse(out); err != nil {
			return Response{}, err
		}
	}

	data := resp.Data
	for i := 0; resp.SW1() == 0x61; i++ {
		if i > 64 {
			return Response{}, errors.New("apdu: too many GET RESPONSE rounds")
		}
		le := int(resp.SW2())
		if le == 0 {
			le = 256
		}
		gr, _ := Command{CLA: c.CLA & 0x03, INS: 0xC0, Le: le}.Bytes()
		if out, err = t.Transmit(gr); err != nil {
			return Response{}, err
		}
		if resp, err = ParseResponse(out); err != nil {
			return Response{}, err
		}
		data = append(data, resp.Data...)
	}
	resp.Data = data
	return resp, nil
}

// StatusError describes a status word the caller did not expect.
type StatusError struct {
	Op string
	SW uint16
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: card answered %04X (%s)", e.Op, e.SW, Describe(e.SW))
}

// Describe gives a short human explanation of common status words.
func Describe(sw uint16) string {
	switch {
	case sw == 0x9000:
		return "success"
	case sw&0xFFF0 == 0x63C0:
		return fmt.Sprintf("verification failed, %d tries left", sw&0x0F)
	case sw == 0x6283:
		return "selected file or application is deactivated"
	case sw == 0x6700:
		return "wrong length"
	case sw == 0x6982:
		return "security status not satisfied (PIN not verified?)"
	case sw == 0x6983:
		return "authentication method blocked (PIN blocked)"
	case sw == 0x6984:
		return "reference data not usable"
	case sw == 0x6985:
		return "conditions of use not satisfied"
	case sw == 0x6A80:
		return "incorrect data field"
	case sw == 0x6A81:
		return "function not supported"
	case sw == 0x6A82:
		return "file or application not found"
	case sw == 0x6A86:
		return "incorrect P1 or P2"
	case sw == 0x6A88:
		return "referenced data (key or algorithm) not found"
	case sw == 0x6D00:
		return "instruction not supported"
	case sw == 0x6E00:
		return "class not supported"
	default:
		return "unexpected status"
	}
}
