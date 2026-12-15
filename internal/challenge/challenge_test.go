package challenge

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

func TestChallenge(t *testing.T) {
	a, err := New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New(time.Now())
	if bytes.Equal(a.Message, b.Message) {
		t.Fatal("two challenges are identical")
	}
	if !strings.HasPrefix(string(a.Message), Prefix+"\n") {
		t.Fatalf("missing prefix: %q", a.Message)
	}
	if a.Digest != sha256.Sum256(a.Message) {
		t.Fatal("digest does not match message")
	}
}
