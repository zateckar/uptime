// Package secret encrypts values stored in the database.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

var errOpen = errors.New("secret: cannot decrypt value")

// Box seals values with AES-256-GCM. Each purpose has its own key, and each
// value is bound to its row, so ciphertext cannot be moved elsewhere.
type Box struct{ key []byte }

func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("secret: the key must be 32 bytes")
	}
	return &Box{append([]byte(nil), key...)}, nil
}

func (b *Box) aead(purpose string) cipher.AEAD {
	k, err := hkdf.Key(sha256.New, b.key, nil, "monitor/"+purpose, 32)
	if err != nil {
		panic(err) // only for impossible lengths
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

func (b *Box) Seal(purpose, row string, plain []byte) []byte {
	g := b.aead(purpose)
	nonce := make([]byte, g.NonceSize(), g.NonceSize()+len(plain)+g.Overhead())
	rand.Read(nonce) // never fails
	return g.Seal(nonce, nonce, plain, []byte(purpose+"\x00"+row))
}

func (b *Box) Open(purpose, row string, sealed []byte) ([]byte, error) {
	g := b.aead(purpose)
	if len(sealed) < g.NonceSize() {
		return nil, errOpen
	}
	p, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(purpose+"\x00"+row))
	if err != nil {
		return nil, errOpen
	}
	return p, nil
}
