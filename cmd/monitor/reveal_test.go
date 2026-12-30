package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestGenerateRevealKey(t *testing.T) {
	var buf bytes.Buffer
	if err := generateRevealKey(&buf); err != nil {
		t.Fatal(err)
	}
	key, line, ok := strings.Cut(strings.TrimSpace(buf.String()), "\n")
	key = strings.TrimPrefix(key, "Reveal key (save privately): ")
	if !ok || len(key) < 26 || line != fmt.Sprintf("MONITOR_REVEAL_KEY_HASH=%x", sha256.Sum256([]byte(key))) {
		t.Fatal("generated verifier does not match the key")
	}
}
