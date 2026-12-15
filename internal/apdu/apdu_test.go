package apdu

import (
	"bytes"
	"testing"
)

func TestBytes(t *testing.T) {
	cases := []struct {
		name string
		c    Command
		want []byte
	}{
		{"case1", Command{CLA: 0, INS: 0x20, P1: 0, P2: 0x11, Le: NoLe}, []byte{0, 0x20, 0, 0x11}},
		{"case2 le256", Command{INS: 0x2A, P1: 0x9E, P2: 0x9A, Le: 256}, []byte{0, 0x2A, 0x9E, 0x9A, 0}},
		{"case3", Command{INS: 0xA4, Data: []byte{0xB0, 0x01}, Le: NoLe}, []byte{0, 0xA4, 0, 0, 2, 0xB0, 0x01}},
		{"case4", Command{INS: 0xA4, Data: []byte{0xB0, 0x01}, Le: 0}, []byte{0, 0xA4, 0, 0, 2, 0xB0, 0x01, 0}},
	}
	for _, tc := range cases {
		got, err := tc.c.Bytes()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(got, tc.want) {
			t.Errorf("%s: got % X want % X", tc.name, got, tc.want)
		}
	}
	if _, err := (Command{Data: make([]byte, 256)}).Bytes(); err == nil {
		t.Error("expected error for 256-byte data")
	}
}

type scripted struct {
	replies [][]byte
	sent    [][]byte
}

func (s *scripted) Transmit(cmd []byte) ([]byte, error) {
	s.sent = append(s.sent, append([]byte(nil), cmd...))
	r := s.replies[0]
	s.replies = s.replies[1:]
	return r, nil
}

func TestSendGetResponse(t *testing.T) {
	s := &scripted{replies: [][]byte{
		{0x61, 0x02},
		{0xAA, 0xBB, 0x61, 0x01},
		{0xCC, 0x90, 0x00},
	}}
	r, err := Send(s, Command{INS: 0x2A, P1: 0x9E, P2: 0x9A, Le: 256})
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || !bytes.Equal(r.Data, []byte{0xAA, 0xBB, 0xCC}) {
		t.Fatalf("got %X % X", r.SW, r.Data)
	}
	if !bytes.Equal(s.sent[1], []byte{0, 0xC0, 0, 0, 2}) {
		t.Errorf("bad GET RESPONSE % X", s.sent[1])
	}
}

func TestSendWrongLe(t *testing.T) {
	s := &scripted{replies: [][]byte{{0x6C, 0x10}, append(make([]byte, 16), 0x90, 0x00)}}
	r, err := Send(s, Command{INS: 0xB0, Le: 0xFF})
	if err != nil || !r.OK() || len(r.Data) != 16 {
		t.Fatalf("got %v %X %d", err, r.SW, len(r.Data))
	}
	if s.sent[1][4] != 0x10 {
		t.Errorf("Le not corrected: % X", s.sent[1])
	}
}

func TestDescribe(t *testing.T) {
	if Describe(0x63C3) != "verification failed, 3 tries left" {
		t.Error(Describe(0x63C3))
	}
}
