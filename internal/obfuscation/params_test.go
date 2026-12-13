package obfuscation

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/tunaflsh/awg-manager/internal/config"
)

func TestDeriveInvariants(t *testing.T) {
	for i := range 10000 {
		cfg := config.ObfuscationConfig{
			Seed: fmt.Sprintf("seed-%05d", i),
			Jc:   2,
			Jmin: 16,
			Jmax: 96,
		}
		p, err := Derive(cfg)
		if err != nil {
			t.Fatalf("seed %d: Derive failed: %v", i, err)
		}
		if p.S1 < 15 || p.S1 > 150 || p.S2 < 15 || p.S2 > 150 {
			t.Fatalf("seed %d: S1=%d S2=%d out of [15,150]", i, p.S1, p.S2)
		}
		if p.S1+56 == p.S2 {
			t.Fatalf("seed %d: handshake size collision S1=%d S2=%d", i, p.S1, p.S2)
		}
		hs := []int{p.H1, p.H2, p.H3, p.H4}
		seen := make(map[int]bool, 4)
		for _, h := range hs {
			if h < 5 || h > math.MaxInt32 {
				t.Fatalf("seed %d: H=%d out of range", i, h)
			}
			if seen[h] {
				t.Fatalf("seed %d: duplicate H value %d in %v", i, h, hs)
			}
			seen[h] = true
		}
	}
}

func TestDeriveDeterminismAndOverrides(t *testing.T) {
	s1 := 40
	h2 := 999999
	s3 := 12
	cfg := config.ObfuscationConfig{
		Seed: "fixed-seed",
		Jc:   3,
		Jmin: 20,
		Jmax: 120,
		S1:   &s1,
		H2:   &h2,
		S3:   &s3,
		I1:   "<b 0x1234>",
	}
	p1, err := Derive(cfg)
	if err != nil {
		t.Fatalf("Derive 1 failed: %v", err)
	}
	p2, err := Derive(cfg)
	if err != nil {
		t.Fatalf("Derive 2 failed: %v", err)
	}
	if p1.FormatINI() != p2.FormatINI() {
		t.Fatalf("Derive is non-deterministic:\n%s\nvs\n%s", p1.FormatINI(), p2.FormatINI())
	}
	if p1.S1 != 40 || p1.H2 != 999999 {
		t.Fatalf("overrides ignored: %+v", p1)
	}
	ini := p1.FormatINI()
	for _, want := range []string{"Jc = 3", "S1 = 40", "S3 = 12", "H2 = 999999", "I1 = <b 0x1234>"} {
		if !strings.Contains(ini, want) {
			t.Fatalf("FormatINI missing %q:\n%s", want, ini)
		}
	}
}

func TestDeriveDuplicateOverrideRejected(t *testing.T) {
	dup := 10000
	_, err := Derive(config.ObfuscationConfig{
		Seed: "seed",
		H1:   &dup,
		H3:   &dup,
	})
	if err == nil {
		t.Fatal("expected error for duplicate H overrides")
	}
}
