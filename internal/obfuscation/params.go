package obfuscation

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/tunaflsh/awg-manager/internal/config"
)

const (
	domainPrefix = "awg-manager:v1:"
	sMin         = 15
	sRange       = 136 // [15, 150]
	hMin         = 5
	hRange       = math.MaxInt32 - hMin + 1 // [5, 2147483647]
)

// Params holds the resolved AmneziaWG obfuscation parameters.
type Params struct {
	Jc   int `json:"jc"`
	Jmin int `json:"jmin"`
	Jmax int `json:"jmax"`
	S1   int `json:"s1"`
	S2   int `json:"s2"`
	H1   int `json:"h1"`
	H2   int `json:"h2"`
	H3   int `json:"h3"`
	H4   int `json:"h4"`

	// Optional AmneziaWG 1.5 / 2.0 extensions.
	S3 *int   `json:"s3,omitempty"`
	S4 *int   `json:"s4,omitempty"`
	I1 string `json:"i1,omitempty"`
	I2 string `json:"i2,omitempty"`
	I3 string `json:"i3,omitempty"`
	I4 string `json:"i4,omitempty"`
	I5 string `json:"i5,omitempty"`
}

// Derive computes deterministic AmneziaWG parameters from cfg, honoring explicit overrides.
func Derive(cfg config.ObfuscationConfig) (Params, error) {
	p := Params{
		Jc:   cfg.Jc,
		Jmin: cfg.Jmin,
		Jmax: cfg.Jmax,
		S3:   cfg.S3,
		S4:   cfg.S4,
		I1:   cfg.I1,
		I2:   cfg.I2,
		I3:   cfg.I3,
		I4:   cfg.I4,
		I5:   cfg.I5,
	}

	if cfg.S1 != nil {
		p.S1 = *cfg.S1
	} else {
		p.S1 = sMin + int(hashUint32(cfg.Seed, "s1")%sRange)
	}

	if cfg.S2 != nil {
		p.S2 = *cfg.S2
		// Handshake init is 148 bytes and response is 92 bytes (diff = 56).
		// If S2 is fixed and S1 was derived, bump S1 to avoid colliding with S2.
		if cfg.S1 == nil && p.S1+56 == p.S2 {
			p.S1 = sMin + ((p.S1 - sMin + 1) % sRange)
		}
	} else {
		p.S2 = sMin + int(hashUint32(cfg.Seed, "s2")%sRange)
		// Padding must not make the two handshake message sizes collide.
		if p.S1+56 == p.S2 {
			p.S2 = sMin + ((p.S2 - sMin + 1) % sRange)
		}
	}
	if p.S1+56 == p.S2 {
		return Params{}, fmt.Errorf("invalid obfuscation params: s1 (%d) + 56 == s2 (%d)", p.S1, p.S2)
	}

	// Track explicitly overridden H values first so derived values never collide with them.
	usedH := make(map[int]struct{}, 4)
	overrides := [4]*int{cfg.H1, cfg.H2, cfg.H3, cfg.H4}
	for i, ov := range overrides {
		if ov == nil {
			continue
		}
		if *ov < hMin || *ov > math.MaxInt32 {
			return Params{}, fmt.Errorf("h%d (%d) out of range [%d, %d]", i+1, *ov, hMin, math.MaxInt32)
		}
		if _, dup := usedH[*ov]; dup {
			return Params{}, fmt.Errorf("duplicate explicit header override value %d", *ov)
		}
		usedH[*ov] = struct{}{}
	}

	var hs [4]int
	for i, ov := range overrides {
		if ov != nil {
			hs[i] = *ov
			continue
		}
		for attempt := 0; ; attempt++ {
			label := fmt.Sprintf("h%d:%d", i+1, attempt)
			candidate := hMin + int(uint64(hashUint32(cfg.Seed, label))%uint64(hRange))
			if _, dup := usedH[candidate]; !dup {
				usedH[candidate] = struct{}{}
				hs[i] = candidate
				break
			}
		}
	}
	p.H1, p.H2, p.H3, p.H4 = hs[0], hs[1], hs[2], hs[3]

	return p, nil
}

// FormatINI formats the obfuscation parameters as WireGuard/AmneziaWG INI lines.
func (p Params) FormatINI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Jc = %d\n", p.Jc)
	fmt.Fprintf(&b, "Jmin = %d\n", p.Jmin)
	fmt.Fprintf(&b, "Jmax = %d\n", p.Jmax)
	fmt.Fprintf(&b, "S1 = %d\n", p.S1)
	fmt.Fprintf(&b, "S2 = %d\n", p.S2)
	if p.S3 != nil {
		fmt.Fprintf(&b, "S3 = %d\n", *p.S3)
	}
	if p.S4 != nil {
		fmt.Fprintf(&b, "S4 = %d\n", *p.S4)
	}
	fmt.Fprintf(&b, "H1 = %d\n", p.H1)
	fmt.Fprintf(&b, "H2 = %d\n", p.H2)
	fmt.Fprintf(&b, "H3 = %d\n", p.H3)
	fmt.Fprintf(&b, "H4 = %d\n", p.H4)
	for i, v := range []string{p.I1, p.I2, p.I3, p.I4, p.I5} {
		if v != "" {
			fmt.Fprintf(&b, "I%d = %s\n", i+1, v)
		}
	}
	return b.String()
}

func hashUint32(seed, label string) uint32 {
	sum := sha256.Sum256([]byte(domainPrefix + seed + ":" + label))
	return binary.BigEndian.Uint32(sum[:4])
}
