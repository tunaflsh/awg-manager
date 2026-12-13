package qr

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderTerminalAndPNG(t *testing.T) {
	sample := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"

	term, err := RenderTerminal(sample)
	if err != nil {
		t.Fatalf("RenderTerminal failed: %v", err)
	}
	if !strings.Contains(term, "█") || !strings.Contains(term, "▀") || !strings.Contains(term, "\x1b[30;47m") {
		t.Fatalf("unexpected terminal QR output")
	}

	png, err := RenderPNG(sample, 256)
	if err != nil {
		t.Fatalf("RenderPNG failed: %v", err)
	}
	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if !bytes.HasPrefix(png, pngMagic) {
		t.Fatalf("PNG output missing PNG signature")
	}
}
