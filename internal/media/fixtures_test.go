package media_test

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/media"
)

var (
	errFakeR2       = errors.New("r2 failed")
	errFakeRollback = errors.New("rollback delete failed")
	errFakeImages   = errors.New("images failed")

	// errPlatformMessage stands for the text the platform puts in a rejection.
	errPlatformMessage = errors.New("the platform's own words")

	// errMessageNamesAClientCode is a failure whose message mentions a client code
	// but which carries none: classification must not read the message.
	errMessageNamesAClientCode = errors.New("IMAGES_INFO_9412: the requested file is not an image")
)

// validWebP stands in for what the Images service returns; the Worker stores it
// without reading it.
func validWebP() []byte { return []byte("RIFF....WEBPVP8 fake output") }

// uploadBytes is a body ValidateUpload accepts; what it contains does not
// matter, because the Images service decides what the bytes are.
func uploadBytes() []byte { return []byte("any bytes the images service will judge") }

// typePNG is a claimed upload type the tests use; production only lists it in httpapi.ImageTypes.
const typePNG = "image/png"

type fakeBlobs struct {
	data   map[string]media.Object
	putErr map[string]error
	delErr error
	delLog [][]string
}

func (f *fakeBlobs) Get(_ context.Context, key string) (media.Object, bool, error) {
	obj, ok := f.data[key]

	return obj, ok, nil
}

func (f *fakeBlobs) Head(_ context.Context, key string) (media.Object, bool, error) {
	obj, ok := f.data[key]
	obj.Body = nil

	return obj, ok, nil
}

func (f *fakeBlobs) Put(_ context.Context, key string, data []byte, contentType, _ string) error {
	err := f.putErr[key]
	if err != nil {
		return err
	}

	if f.data == nil {
		f.data = map[string]media.Object{}
	}

	f.data[key] = media.Object{Body: bytes.Clone(data), ContentType: contentType}

	return nil
}

func (f *fakeBlobs) Delete(_ context.Context, keys ...string) error {
	f.delLog = append(f.delLog, slices.Clone(keys))
	if f.delErr != nil {
		return f.delErr
	}

	for _, k := range keys {
		delete(f.data, k)
	}

	return nil
}

type fakeImages struct {
	info      media.ImageInfo
	infoErr   error
	resizeOut map[int][]byte
	resizeErr map[int]error
	// resized records the bytes each resize was given, by output width.
	resized map[int][]byte
}

func (f *fakeImages) Info(_ context.Context, _ []byte) (media.ImageInfo, error) {
	return f.info, f.infoErr
}

func (f *fakeImages) ResizeWebP(_ context.Context, data []byte, width, _ int, _ int) ([]byte, error) {
	if f.resized == nil {
		f.resized = map[int][]byte{}
	}

	f.resized[width] = bytes.Clone(data)

	err := f.resizeErr[width]
	if err != nil {
		return nil, err
	}

	if out, ok := f.resizeOut[width]; ok {
		return out, nil
	}

	return validWebP(), nil
}
