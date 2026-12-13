package qr

import (
	"fmt"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	ansiBlackOnWhite = "\x1b[30;47m"
	ansiReset        = "\x1b[0m"
)

// RenderTerminal encodes content into a compact Unicode half-block QR code with explicit
// black-on-white ANSI styling so it scans reliably on both dark and light terminal themes.
func RenderTerminal(content string) (string, error) {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	bitmap := q.Bitmap()
	if len(bitmap) == 0 {
		return "", fmt.Errorf("empty QR bitmap")
	}

	var b strings.Builder
	rows := len(bitmap)
	for y := 0; y < rows; y += 2 {
		b.WriteString(ansiBlackOnWhite)
		top := bitmap[y]
		var bottom []bool
		if y+1 < rows {
			bottom = bitmap[y+1]
		}
		for x := range top {
			tDark := top[x]
			bDark := false
			if bottom != nil && x < len(bottom) {
				bDark = bottom[x]
			}
			switch {
			case tDark && bDark:
				b.WriteRune('█')
			case tDark && !bDark:
				b.WriteRune('▀')
			case !tDark && bDark:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		b.WriteString(ansiReset)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// RenderPNG encodes content into a PNG QR code of size x size pixels (default 256).
func RenderPNG(content string, size int) ([]byte, error) {
	if size <= 0 {
		size = 256
	}
	png, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		return nil, fmt.Errorf("encode PNG QR code: %w", err)
	}
	return png, nil
}
