package media_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/media"
)

const (
	// serviceUsageLimit is the service's "usage limit reached" code, which is not
	// the client's doing.
	serviceUsageLimit = 9422

	typeGIF = "image/gif"

	token   = "0123456789abcdef0123456789abcdef"
	sprite  = "sprite:courier"
	nothing = "empty"
)

func TestHelpers(t *testing.T) {
	t.Parallel()

	const origin = "https://auth.susu.dev"

	tests := []struct {
		name string
		got  func() any
		want any
	}{
		{"ObjectKey small", func() any { return media.ObjectKey(token, media.SizeSmall) }, "pictures/" + token + "/64"},
		{"ObjectKey large", func() any { return media.ObjectKey(token, media.SizeLarge) }, "pictures/" + token + "/256"},
		{
			"ObjectKeys", func() any { return media.ObjectKeys(token) },
			[]string{"pictures/" + token + "/64", "pictures/" + token + "/256"},
		},
		{"Sizes", func() any { return media.Sizes() }, []int{64, 256}},
		{"RoutePattern small", func() any { return media.RoutePattern(media.SizeSmall) }, "/picture/{token}/64"},
		{"RoutePattern large", func() any { return media.RoutePattern(media.SizeLarge) }, "/picture/{token}/256"},
		{
			"FormatURL upload", func() any { return media.FormatURL(origin, "upload:"+token) },
			origin + "/picture/" + token + "/256",
		},
		{"FormatURL sprite", func() any { return media.FormatURL(origin, sprite) }, sprite},
		{"FormatURL monogram", func() any { return media.FormatURL(origin, "monogram:cobalt:CL") }, "monogram:cobalt:CL"},
		{"FormatURL empty", func() any { return media.FormatURL(origin, "") }, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := tt.got()

			switch want := tt.want.(type) {
			case []string:
				if !slices.Equal(got.([]string), want) { //nolint:forcetypeassert // the table pairs the types
					t.Errorf("got %v, want %v", got, want)
				}
			case []int:
				if !slices.Equal(got.([]int), want) { //nolint:forcetypeassert // the table pairs the types
					t.Errorf("got %v, want %v", got, want)
				}
			default:
				if got != want {
					t.Errorf("got %v, want %v", got, want)
				}
			}
		})
	}
}

// countingReader hands out an endless run of bytes and counts what was taken.
type countingReader struct{ taken int }

func (c *countingReader) Read(p []byte) (int, error) {
	c.taken += len(p)

	return len(p), nil
}

func TestReadBounded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		reader  io.Reader
		limit   int
		wantLen int
		// wantErr is the cause to find in the error; refused says it must be an error whatever the cause, which is
		// how going over the limit shows, since the limit's sentinel is not exported.
		wantErr error
		refused bool
	}{
		{"empty", strings.NewReader(""), 4, 0, nil, false},
		{"under the limit", strings.NewReader("abc"), 4, 3, nil, false},
		{"exactly the limit", strings.NewReader("abcd"), 4, 4, nil, false},
		{"one byte over", strings.NewReader("abcde"), 4, 0, nil, true},
		{"far over", strings.NewReader(strings.Repeat("a", 1000)), 4, 0, nil, true},
		{"a read that fails", iotest.ErrReader(errFakeR2), 4, 0, errFakeR2, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := media.ReadBounded(tt.reader, tt.limit)
			if (err != nil) != tt.refused || len(got) != tt.wantLen ||
				(tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
				t.Errorf("got %d bytes, %v; want %d bytes, refused %v, cause %v",
					len(got), err, tt.wantLen, tt.refused, tt.wantErr)
			}
		})
	}
}

// TestReadBoundedStopsReading pins the point of the limit: an endless source is
// left unread past the limit, so it cannot fill memory.
func TestReadBoundedStopsReading(t *testing.T) {
	t.Parallel()

	src := &countingReader{}

	_, err := media.ReadBounded(src, media.MaxObjectBytes)
	if err == nil {
		t.Fatal("an endless source was read without error")
	}

	// io.ReadAll grows its buffer by reading into spare capacity, so allow a
	// small multiple; an unbounded read would never return.
	if src.taken > 2*media.MaxObjectBytes+1<<12 {
		t.Errorf("read %d bytes of an endless source for a %d byte limit", src.taken, media.MaxObjectBytes)
	}
}

func TestUploadToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		stored string
		want   string
		wantOK bool
	}{
		{"upload:" + token, token, true},
		{"upload:", "", false},
		{"", "", false},
		{sprite, "", false},
		{"UPLOAD:" + token, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.stored, func(t *testing.T) {
			t.Parallel()

			got, ok := media.UploadToken(tt.stored)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("UploadToken(%q) = (%q, %v), want (%q, %v)", tt.stored, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestValidToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"valid", token, true},
		{"upper case", strings.ToUpper(token), false},
		{"short", token[:31], false},
		{"long", token + "0", false},
		{nothing, "", false},
		{"non hex", strings.Repeat("g", media.PictureTokenHexLen), false},
		{"punctuation", strings.Repeat("-", media.PictureTokenHexLen), false},
		{"a slash", token[:31] + "/", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := media.ValidToken(tt.in); got != tt.want {
				t.Errorf("ValidToken(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestPublicPicturePath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want bool
	}{
		{"/picture/" + token + "/64", true},
		{"/picture/" + token + "/256", true},
		{"/picture/" + token + "/128", false},
		{"/picture/" + token + "/064", false},
		{"/picture/" + token + "/64/", false},
		{"/picture/" + token, false},
		{"/picture/" + strings.ToUpper(token) + "/64", false},
		{"/picture/short/64", false},
		{"/other/" + token + "/64", false},
		{"picture/" + token + "/64", false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()

			if got := media.PublicPicturePath(tt.path); got != tt.want {
				t.Errorf("PublicPicturePath(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

// TestEverySizeIsAPublicPath ties the sizes to the path check and the route
// pattern, so a size added in one place is served and public in all of them.
func TestEverySizeIsAPublicPath(t *testing.T) {
	t.Parallel()

	for _, size := range media.Sizes() {
		path := strings.Replace(media.RoutePattern(size), "{token}", token, 1)
		if !media.PublicPicturePath(path) {
			t.Errorf("route %q for size %d is not a public picture path", path, size)
		}

		if !slices.Contains(media.ObjectKeys(token), media.ObjectKey(token, size)) {
			t.Errorf("size %d has no object key in ObjectKeys", size)
		}
	}
}

func TestValidateUpload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		claimed  string
		data     []byte
		wantCode string
	}{
		{"png", typePNG, uploadBytes(), ""},
		{"jpeg", media.ContentTypeJPEG, uploadBytes(), ""},
		{"webp", media.ContentTypeWebP, uploadBytes(), ""},
		{"exactly the limit", typePNG, make([]byte, media.MaxUploadBytes), ""},
		{nothing, typePNG, nil, media.CodeInvalidImage},
		{"one byte over the limit", typePNG, make([]byte, media.MaxUploadBytes+1), "body_too_large"},
		{"svg", "image/svg+xml", uploadBytes(), media.CodeUnsupportedType},
		{"gif", typeGIF, uploadBytes(), media.CodeUnsupportedType},
		{"no type", "", uploadBytes(), media.CodeUnsupportedType},
		{"a type with a parameter", "image/png; charset=binary", uploadBytes(), media.CodeUnsupportedType},
		{"upper case", "IMAGE/PNG", uploadBytes(), media.CodeUnsupportedType},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := media.ValidateUpload(tt.claimed, tt.data)
			if tt.wantCode == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				return
			}

			if err == nil || apierr.As(err).Code != tt.wantCode {
				t.Errorf("got %v, want code %q", err, tt.wantCode)
			}
		})
	}
}

func TestValidateDimensions(t *testing.T) {
	t.Parallel()

	info := func(format string, w, h int) media.ImageInfo {
		return media.ImageInfo{Format: format, Width: w, Height: h}
	}

	tests := []struct {
		name     string
		claimed  string
		info     media.ImageInfo
		wantCode string
	}{
		{"ok png", typePNG, info(typePNG, 256, 256), ""},
		{"ok jpg alias", media.ContentTypeJPEG, info("image/jpg", 100, 400), ""},
		{"ok at the smallest", typePNG, info(typePNG, 16, 16), ""},
		{"ok at the largest", typePNG, info(typePNG, 4096, 4096), ""},
		{"ok at the aspect limit", typePNG, info(typePNG, 100, 400), ""},
		{
			"a format that is not the claim", typePNG,
			info(media.ContentTypeJPEG, 256, 256), media.CodeInvalidImage,
		},
		{"a format with no name", typePNG, info("", 256, 256), media.CodeInvalidImage},
		{"an svg", typePNG, info("image/svg+xml", 0, 0), media.CodeInvalidImage},
		{"narrow", typePNG, info(typePNG, 15, 16), media.CodeBadDimensions},
		{"short", typePNG, info(typePNG, 16, 15), media.CodeBadDimensions},
		{"wide", typePNG, info(typePNG, 4097, 2048), media.CodeBadDimensions},
		{"tall", typePNG, info(typePNG, 2048, 4097), media.CodeBadDimensions},
		{"zero", typePNG, info(typePNG, 0, 0), media.CodeBadDimensions},
		{"negative", typePNG, info(typePNG, -1, 256), media.CodeBadDimensions},
		{"past the aspect limit", typePNG, info(typePNG, 100, 401), media.CodeBadDimensions},
		{
			"past the aspect limit the other way", typePNG,
			info(typePNG, 401, 100), media.CodeBadDimensions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := media.ValidateDimensions(tt.claimed, tt.info)
			if tt.wantCode == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				return
			}

			if err == nil || apierr.As(err).Code != tt.wantCode {
				t.Errorf("got %v, want code %q", err, tt.wantCode)
			}
		})
	}
}

func TestProcessAndStore(t *testing.T) {
	t.Parallel()

	blobs := &fakeBlobs{}
	imgs := &fakeImages{info: media.ImageInfo{Format: typePNG, Width: 512, Height: 512}}
	upload := uploadBytes()

	got, err := media.ProcessAndStore(t.Context(), blobs, imgs,
		bytes.NewReader(bytes.Repeat([]byte{0xab}, 64)), typePNG, upload)
	if err != nil {
		t.Fatalf("ProcessAndStore: %v", err)
	}

	if want := strings.Repeat("ab", 16); got != want {
		t.Fatalf("token = %q, want %q", got, want)
	}

	for _, size := range media.Sizes() {
		obj, ok := blobs.data[media.ObjectKey(got, size)]
		if !ok || obj.ContentType != media.ContentTypeWebP {
			t.Errorf("size %d: stored = %v, type %q", size, ok, obj.ContentType)
		}
	}

	if !bytes.Equal(imgs.resized[media.SizeLarge], upload) {
		t.Error("the large variant was not made from the upload")
	}

	if !bytes.Equal(imgs.resized[media.SizeSmall], blobs.data[media.ObjectKey(got, media.SizeLarge)].Body) {
		t.Error("the small variant was not made from the stored large one")
	}
}

// storeCase is one ProcessAndStore that must fail.
type storeCase struct {
	name     string
	blobs    *fakeBlobs
	imgs     *fakeImages
	entropy  io.Reader
	data     []byte
	wantCode string
}

func okInfo() media.ImageInfo {
	return media.ImageInfo{Format: typePNG, Width: 256, Height: 256}
}

func fixedEntropy() io.Reader { return bytes.NewReader(bytes.Repeat([]byte{0xcd}, 16)) }

func inputFailures() []storeCase {
	classified := apierr.New(apierr.BadRequest, media.CodeInvalidImage, "corrupt")
	rejected := func(code int) *fakeImages {
		return &fakeImages{infoErr: &media.ImageRejectionError{Code: code, Cause: errPlatformMessage}}
	}
	info := func(format string, w, h int) *fakeImages {
		return &fakeImages{info: media.ImageInfo{Format: format, Width: w, Height: h}}
	}

	return []storeCase{
		{"empty body", &fakeBlobs{}, &fakeImages{}, fixedEntropy(), nil, media.CodeInvalidImage},
		{
			"info fails", &fakeBlobs{}, &fakeImages{infoErr: errFakeImages},
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"info says not an image", &fakeBlobs{}, &fakeImages{infoErr: classified},
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"info rejects bytes that are not an image", &fakeBlobs{},
			rejected(media.ServiceNotAnImage),
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"info rejects an unsupported type", &fakeBlobs{},
			rejected(media.ServiceUnsupportedType),
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"info rejects too large for service", &fakeBlobs{},
			rejected(media.ServiceTooLarge),
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"a rejection code that is not the client's", &fakeBlobs{},
			rejected(serviceUsageLimit),
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"a client code in the message is not a client code", &fakeBlobs{},
			&fakeImages{infoErr: errMessageNamesAClientCode},
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"a rejection of the transform is the client's too", &fakeBlobs{},
			&fakeImages{info: okInfo(), resizeErr: map[int]error{
				media.SizeLarge: &media.ImageRejectionError{Code: media.ServiceNotAnImage, Cause: errFakeImages},
			}},
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"info says a different format", &fakeBlobs{}, info(media.ContentTypeJPEG, 256, 256),
			fixedEntropy(), uploadBytes(), media.CodeInvalidImage,
		},
		{
			"info says too small", &fakeBlobs{}, info(typePNG, 4, 4),
			fixedEntropy(), uploadBytes(), media.CodeBadDimensions,
		},
	}
}

func outputFailures() []storeCase {
	bigLarge := make([]byte, media.MaxLargeOutputBytes+1)
	bigSmall := make([]byte, media.MaxSmallOutputBytes+1)
	images := func(resizeErr map[int]error, out map[int][]byte) *fakeImages {
		return &fakeImages{info: okInfo(), resizeErr: resizeErr, resizeOut: out}
	}

	return []storeCase{
		{
			"large resize fails", &fakeBlobs{}, images(map[int]error{media.SizeLarge: errFakeImages}, nil),
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"small resize fails", &fakeBlobs{}, images(map[int]error{media.SizeSmall: errFakeImages}, nil),
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"large output is too big", &fakeBlobs{}, images(nil, map[int][]byte{media.SizeLarge: bigLarge}),
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"small output is too big", &fakeBlobs{}, images(nil, map[int][]byte{media.SizeSmall: bigSmall}),
			fixedEntropy(), uploadBytes(), media.CodeProcessFailed,
		},
	}
}

func storageFailures() []storeCase {
	tok := strings.Repeat("cd", 16)
	fails := func(size int) *fakeBlobs {
		return &fakeBlobs{putErr: map[string]error{media.ObjectKey(tok, size): errFakeR2}}
	}
	images := func() *fakeImages { return &fakeImages{info: okInfo()} }

	return []storeCase{
		{
			"no entropy", &fakeBlobs{}, images(),
			iotest.ErrReader(io.ErrUnexpectedEOF), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"short entropy", &fakeBlobs{}, images(),
			bytes.NewReader([]byte{1, 2, 3}), uploadBytes(), media.CodeProcessFailed,
		},
		{
			"storing the large one fails", fails(media.SizeLarge), images(),
			fixedEntropy(), uploadBytes(), media.CodeStorageFailed,
		},
		{
			"storing the small one fails, and the large one is taken back", fails(media.SizeSmall), images(),
			fixedEntropy(), uploadBytes(), media.CodeStorageFailed,
		},
	}
}

// TestProcessAndStoreRollbackFails pins that a rollback which itself fails is
// reported with the upload's failure, since it leaves an object nothing refers to.
func TestProcessAndStoreRollbackFails(t *testing.T) {
	t.Parallel()

	tok := strings.Repeat("cd", 16)
	blobs := &fakeBlobs{
		putErr: map[string]error{media.ObjectKey(tok, media.SizeSmall): errFakeR2},
		delErr: errFakeRollback,
	}

	_, err := media.ProcessAndStore(
		t.Context(), blobs, &fakeImages{info: okInfo()}, fixedEntropy(), typePNG, uploadBytes(),
	)
	if err == nil || apierr.As(err).Code != media.CodeStorageFailed {
		t.Fatalf("got %v, want code %q", err, media.CodeStorageFailed)
	}

	if !errors.Is(err, errFakeR2) || !errors.Is(err, errFakeRollback) {
		t.Errorf("err = %v, want both the failed put and the failed rollback in its chain", err)
	}

	if _, orphaned := blobs.data[media.ObjectKey(tok, media.SizeLarge)]; !orphaned {
		t.Error("the large object was expected to remain, since its delete failed")
	}
}

// TestProcessAndStoreErrors checks each failure answers with its code and leaves
// no object behind.
func TestProcessAndStoreErrors(t *testing.T) {
	t.Parallel()

	for _, tt := range slices.Concat(inputFailures(), outputFailures(), storageFailures()) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := media.ProcessAndStore(t.Context(), tt.blobs, tt.imgs, tt.entropy, typePNG, tt.data)
			if err == nil || apierr.As(err).Code != tt.wantCode {
				t.Fatalf("got %v, want code %q", err, tt.wantCode)
			}

			if len(tt.blobs.data) != 0 {
				t.Errorf("%d objects left stored: %v", len(tt.blobs.data), tt.blobs.data)
			}
		})
	}
}

func TestCleanupUploaded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		stored   []string
		delErr   error
		wantDels int
		wantKeys int
		wantLogs int
	}{
		{"nothing", nil, nil, 0, 0, 0},
		{"descriptors that are not uploads", []string{sprite, "monogram:cobalt:CL", ""}, nil, 0, 0, 0},
		{"one upload", []string{"upload:" + token}, nil, 1, 2, 0},
		{"two uploads in one delete", []string{"upload:" + token, "upload:" + strings.Repeat("a", 32)}, nil, 1, 4, 0},
		{"an upload among others", []string{sprite, "upload:" + token}, nil, 1, 2, 0},
		{"a failed delete is logged, not returned", []string{"upload:" + token}, errFakeR2, 1, 2, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			blobs := &fakeBlobs{delErr: tt.delErr}

			var logged int

			logger := func(httpapi.Request, *apierr.Error) { logged++ }

			media.Pictures{Blobs: blobs, Log: logger}.Cleanup(httpapi.Request{Context: context.Background()}, tt.stored...)

			var keys int
			for _, call := range blobs.delLog {
				keys += len(call)
			}

			if len(blobs.delLog) != tt.wantDels || keys != tt.wantKeys || logged != tt.wantLogs {
				t.Errorf("deletes = %d, keys = %d, logged = %d; want %d, %d, %d",
					len(blobs.delLog), keys, logged, tt.wantDels, tt.wantKeys, tt.wantLogs)
			}
		})
	}
}

func TestReplaced(t *testing.T) {
	t.Parallel()

	up := "upload:" + token
	other := "upload:" + strings.Repeat("b", 32)

	tests := []struct {
		name              string
		previous, current string
		wantKeys          int
	}{
		{"replaced by another upload", up, other, 2},
		{"replaced by a sprite", up, sprite, 2},
		{"cleared", up, "", 2},
		{"unchanged, as when only another field was written", up, up, 0},
		{"a sprite replaced by an upload has nothing to delete", sprite, up, 0},
		{"nothing before, nothing after", "", "", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			blobs := &fakeBlobs{}
			logger := func(httpapi.Request, *apierr.Error) {}

			media.Pictures{Blobs: blobs, Log: logger}.
				Replaced(httpapi.Request{Context: context.Background()}, tt.previous, tt.current)

			var keys int
			for _, call := range blobs.delLog {
				keys += len(call)
			}

			if keys != tt.wantKeys {
				t.Errorf("deleted %d keys, want %d", keys, tt.wantKeys)
			}
		})
	}
}

func uploadRequest() httpapi.Request {
	return httpapi.Request{Context: context.Background(), ContentType: typePNG, Body: uploadBytes()}
}

func uploadPictures(blobs *fakeBlobs) media.Pictures {
	return media.Pictures{
		Blobs: blobs, Images: &fakeImages{info: okInfo()}, Entropy: fixedEntropy(),
		Log: func(httpapi.Request, *apierr.Error) {},
	}
}

func TestUploadWritesTheDescriptorItMade(t *testing.T) {
	t.Parallel()

	blobs := &fakeBlobs{}

	var wrote string

	got, err := media.Upload(uploadPictures(blobs), uploadRequest(), func(descriptor string) (string, error) {
		wrote = descriptor

		return "written", nil
	}).Get()

	want := "upload:" + strings.Repeat("cd", 16)
	if err != nil || got != "written" || wrote != want {
		t.Fatalf("got %q, %v, wrote %q; want written, nil, %q", got, err, wrote, want)
	}

	if len(blobs.data) != 2 || len(blobs.delLog) != 0 {
		t.Errorf("%d objects stored, %d deletes; want 2, 0", len(blobs.data), len(blobs.delLog))
	}
}

func TestUploadTakesTheObjectsBackWhenTheWriteFails(t *testing.T) {
	t.Parallel()

	blobs := &fakeBlobs{}

	_, err := media.Upload(uploadPictures(blobs), uploadRequest(), func(string) (string, error) {
		return "", errFakeR2
	}).Get()
	if !errors.Is(err, errFakeR2) {
		t.Fatalf("err = %v, want the write's error unchanged", err)
	}

	if len(blobs.data) != 0 {
		t.Errorf("%d objects left stored after the write failed: %v", len(blobs.data), blobs.data)
	}
}

func TestUploadNeverWritesARefusedImage(t *testing.T) {
	t.Parallel()

	req := uploadRequest()
	req.ContentType = typeGIF

	_, err := media.Upload(uploadPictures(&fakeBlobs{}), req, func(string) (string, error) {
		t.Error("write called for a refused image")

		return "", nil
	}).Get()
	if err == nil || apierr.As(err).Code != media.CodeUnsupportedType {
		t.Errorf("err = %v, want %s", err, media.CodeUnsupportedType)
	}
}

// TestEveryImageTypeTheBoundaryAdmitsIsAccepted pins the two lists together: the
// route boundary admits exactly the types ValidateUpload accepts, so adding a
// format in one place cannot leave the other refusing it.
func TestEveryImageTypeTheBoundaryAdmitsIsAccepted(t *testing.T) {
	t.Parallel()

	for _, contentType := range httpapi.ImageTypes() {
		err := media.ValidateUpload(contentType, uploadBytes())
		if err != nil {
			t.Errorf("%s is admitted by the boundary but refused by ValidateUpload: %v", contentType, err)
		}
	}

	for _, refused := range []string{typeGIF, "image/svg+xml", "image/avif", "image/*", ""} {
		if slices.Contains(httpapi.ImageTypes(), refused) {
			t.Errorf("%q is admitted by the boundary", refused)
		}
	}
}

// TestImageRejectionErrorMessage pins what an operator reads in the log: the
// code the service gave and its own words, and that the cause is reachable.
func TestImageRejectionErrorMessage(t *testing.T) {
	t.Parallel()

	err := error(&media.ImageRejectionError{Code: media.ServiceNotAnImage, Cause: errPlatformMessage})

	const want = "images service rejected the call with code 9412: the platform's own words"
	if err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}

	if !errors.Is(err, errPlatformMessage) {
		t.Error("the cause is not reachable through errors.Is")
	}
}
