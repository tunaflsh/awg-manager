package wgcrypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const keyLen = 32

// GenerateKeyPair creates a WireGuard/AmneziaWG X25519 keypair encoded as standard Base64.
// The private key is clamped per RFC 7748 to match `wg genkey` / `awg genkey`.
func GenerateKeyPair() (privB64, pubB64 string, err error) {
	var raw [keyLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	// RFC 7748 / WireGuard scalar clamping.
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64

	priv, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return "", "", fmt.Errorf("construct x25519 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw[:]),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// PublicKey derives the Base64 X25519 public key corresponding to a Base64 private key.
func PublicKey(privB64 string) (string, error) {
	raw, err := decodeKey(privB64)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("parse x25519 private key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ValidateKey verifies that keyB64 decodes to exactly 32 bytes.
func ValidateKey(keyB64 string) error {
	_, err := decodeKey(keyB64)
	return err
}

// GeneratePresharedKey generates a 32-byte random Base64 WireGuard preshared key.
func GeneratePresharedKey() (string, error) {
	var raw [keyLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

// GenerateSeed generates a 32-byte (64 hex char) cryptographic random seed for obfuscation derivation.
func GenerateSeed() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func decodeKey(keyB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(raw) != keyLen {
		return nil, fmt.Errorf("key length = %d bytes, want %d", len(raw), keyLen)
	}
	return raw, nil
}
