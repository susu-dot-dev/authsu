package input

import (
	"bytes"
	"encoding/base64"
	"image/png"
)

const pictureSide = 128
const maxPictureBytes = 96 * 1024

// Picture is a validated, normalized account thumbnail.
type Picture struct{ data []byte }

// ParsePicture bounds the dimensions before decoding, then writes only the raster, discarding metadata.
func ParsePicture(encoded string) (Picture, error) {
	invalid := refuse("invalid_picture", "choose a 128 by 128 PNG image")
	if len(encoded) > base64.StdEncoding.EncodedLen(maxPictureBytes) {
		return Picture{}, invalid
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Picture{}, invalid
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width != pictureSide || cfg.Height != pictureSide {
		return Picture{}, invalid
	}
	pixels, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return Picture{}, invalid
	}
	var out bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	err = encoder.Encode(&out, pixels)
	if err != nil || out.Len() > maxPictureBytes {
		return Picture{}, invalid
	}
	return Picture{data: out.Bytes()}, nil
}

// Bytes returns the normalized PNG for storage.
func (p Picture) Bytes() []byte { return p.data }
