package input_test

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
	"math/rand"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func TestPictureBoundsAndNormalization(t *testing.T) {
	t.Parallel()
	const side = 128
	encode := func(x, y int) []byte {
		t.Helper()
		var out bytes.Buffer
		err := png.Encode(&out, image.NewNRGBA(image.Rect(0, 0, x, y)))
		if err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	valid := encode(side, side)
	raw := append(bytes.Clone(valid), []byte("metadata after raster")...)
	picture, err := input.ParsePicture(base64.StdEncoding.EncodeToString(raw))
	if err != nil || bytes.Contains(picture.Bytes(), []byte("metadata")) {
		t.Fatalf("normalized picture: %v", err)
	}
	for name, encoded := range map[string]string{
		"missing PNG":       "",
		"oversize":          strings.Repeat("A", 132*1024),
		"invalid base64":    "###",
		"wrong dimensions":  base64.StdEncoding.EncodeToString(encode(side, side-1)),
		"incomplete pixels": base64.StdEncoding.EncodeToString(valid[:len(valid)-20]),
	} {
		_, parseErr := input.ParsePicture(encoded)
		if parseErr == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A 16-bit raster with a repeated 24 KiB region compresses very well at the
// highest setting. Its normalized fast encoding crosses the stored byte bound.
func TestPictureBoundsNormalizedFile(t *testing.T) {
	t.Parallel()
	im := image.NewNRGBA64(image.Rect(0, 0, 128, 128))
	const period = 24 * 1024
	// The repeated texture must be deterministic across test runs.
	random := rand.New(rand.NewSource(42)) //nolint:gosec // generates repeatable test pixels
	_, _ = random.Read(im.Pix[:period])
	for offset := period; offset < len(im.Pix); offset += period {
		copy(im.Pix[offset:], im.Pix[:period])
	}
	var file bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestCompression}
	err := encoder.Encode(&file, im)
	if err != nil || file.Len() >= 96*1024 {
		t.Fatalf("bad test image (%d bytes): %v", file.Len(), err)
	}
	_, err = input.ParsePicture(base64.StdEncoding.EncodeToString(file.Bytes()))
	if err == nil {
		t.Fatal("oversized normalized file accepted")
	}
}
