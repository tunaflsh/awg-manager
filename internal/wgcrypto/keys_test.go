package wgcrypto

import (
	"bytes"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
)

func TestGenerateKeyPairAndPublicKey(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(raw) != 32 {
		t.Fatalf("unexpected decoded private key: len=%d err=%v", len(raw), err)
	}
	// Verify RFC 7748 clamping bits.
	if raw[0]&7 != 0 || raw[31]&128 != 0 || raw[31]&64 == 0 {
		t.Fatalf("private key not clamped per RFC 7748: raw[0]=%08b raw[31]=%08b", raw[0], raw[31])
	}

	derived, err := PublicKey(priv)
	if err != nil {
		t.Fatalf("PublicKey failed: %v", err)
	}
	if derived != pub {
		t.Fatalf("PublicKey mismatch: got %q want %q", derived, pub)
	}
}

func TestPublicKeyMatchesAWGCLI(t *testing.T) {
	awgPath, err := exec.LookPath("awg")
	if err != nil {
		t.Skip("awg binary not installed; skipping interoperability test")
	}

	for range 5 {
		priv, pub, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair failed: %v", err)
		}
		cmd := exec.Command(awgPath, "pubkey")
		cmd.Stdin = strings.NewReader(priv + "\n")
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("awg pubkey failed: %v", err)
		}
		got := strings.TrimSpace(out.String())
		if got != pub {
			t.Fatalf("awg pubkey = %q, wgcrypto = %q", got, pub)
		}
	}
}

func TestPSKAndSeed(t *testing.T) {
	psk, err := GeneratePresharedKey()
	if err != nil {
		t.Fatalf("GeneratePresharedKey failed: %v", err)
	}
	if raw, err := base64.StdEncoding.DecodeString(psk); err != nil || len(raw) != 32 {
		t.Fatalf("unexpected PSK: len=%d err=%v", len(raw), err)
	}
	seed, err := GenerateSeed()
	if err != nil {
		t.Fatalf("GenerateSeed failed: %v", err)
	}
	if len(seed) != 64 {
		t.Fatalf("seed len = %d, want 64 hex chars", len(seed))
	}
}
