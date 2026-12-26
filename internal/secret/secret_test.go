package secret

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := New(bytes.Repeat([]byte{2}, 32))
	s := b.Seal("header", "7", []byte("hello"))
	if p, err := b.Open("header", "7", s); err != nil || string(p) != "hello" {
		t.Fatalf("round trip: %q, %v", p, err)
	}
	if bytes.Equal(s, b.Seal("header", "7", []byte("hello"))) {
		t.Error("two seals of the same text are equal")
	}
	flipped := append([]byte(nil), s...)
	flipped[len(flipped)-1] ^= 1
	for name, f := range map[string]func() ([]byte, error){
		"purpose": func() ([]byte, error) { return b.Open("channel", "7", s) },
		"row":     func() ([]byte, error) { return b.Open("header", "8", s) },
		"key":     func() ([]byte, error) { return other.Open("header", "7", s) },
		"flipped": func() ([]byte, error) { return b.Open("header", "7", flipped) },
		"short":   func() ([]byte, error) { return b.Open("header", "7", s[:5]) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: opened, want an error", name)
		}
	}
	if _, err := New(make([]byte, 31)); err == nil {
		t.Error("accepted a 31-byte key")
	}
}
