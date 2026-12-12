// Package media defines the platform ports and the R2/Images orchestration for uploaded profile pictures.
package media

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Variant dimensions, quality, and byte/pixel limits.
const (
	SizeSmall   = 64
	SizeLarge   = 256
	WebPQuality = 85

	MaxUploadBytes      = 1 << 20
	MinDimension        = 16
	MaxDimension        = 4096
	MaxPixels           = 16_777_216
	MaxAspectRatio      = 4
	MaxSmallOutputBytes = 16 << 10
	MaxLargeOutputBytes = 128 << 10
	// MaxObjectBytes is the most the Worker holds in memory when it reads a
	// picture back, from the Images service or from R2.
	MaxObjectBytes = MaxLargeOutputBytes

	PictureTokenBytes  = 16
	PictureTokenHexLen = PictureTokenBytes * 2
)

// Canonical storage prefixes, paths, and HTTP metadata values.
const (
	UploadPrefix          = "upload:"
	ServePathPrefix       = "/picture/"
	ContentTypeJPEG       = "image/jpeg"
	ContentTypeWebP       = "image/webp"
	CacheControlImmutable = "public, max-age=31536000, immutable"
)

// Error codes returned by media validation and storage.
const (
	CodeInvalidImage    = "invalid_picture_image"
	CodeUnsupportedType = "unsupported_picture_format"
	CodeBadDimensions   = "invalid_picture_dimensions"
	CodeProcessFailed   = "picture_processing_failed"
	CodeStorageFailed   = "picture_storage_failed"
)

// Object is a stored binary object and its media type.
type Object struct {
	Body        []byte
	ContentType string
}

// BlobStore is the object storage port (R2 in production).
type BlobStore interface {
	Get(ctx context.Context, key string) (Object, bool, error)
	// Head is Get without the body: it reports the object's media type and
	// whether it exists, and reads no bytes.
	Head(ctx context.Context, key string) (Object, bool, error)
	Put(ctx context.Context, key string, data []byte, contentType, cacheControl string) error
	Delete(ctx context.Context, keys ...string) error
}

// ImageInfo is the format and dimensions reported by ImageProcessor.Info.
type ImageInfo struct {
	Format string
	Width  int
	Height int
}

// ImageProcessor is the image inspection and resizing port (Cloudflare Images in production).
type ImageProcessor interface {
	Info(ctx context.Context, data []byte) (ImageInfo, error)
	ResizeWebP(ctx context.Context, data []byte, width, height, quality int) ([]byte, error)
}

func fail(kind apierr.Kind, code, desc string) *apierr.Error {
	return apierr.New(kind, code, desc)
}

// ObjectKey returns the R2 object key for a token and variant size.
func ObjectKey(token string, size int) string {
	return "pictures/" + token + "/" + strconv.Itoa(size)
}

// ObjectKeys returns the object key of every stored variant for a token, which
// is every size Sizes lists, so cleanup removes exactly what is served.
func ObjectKeys(token string) []string {
	sizes := Sizes()
	keys := make([]string, len(sizes))

	for i, size := range sizes {
		keys[i] = ObjectKey(token, size)
	}

	return keys
}

// UploadToken extracts the token from an "upload:<token>" descriptor.
func UploadToken(stored string) (string, bool) {
	token, ok := strings.CutPrefix(stored, UploadPrefix)
	if !ok || token == "" {
		return "", false
	}

	return token, true
}

// FormatURL converts a stored picture descriptor into its public representation:
// "upload:<token>" becomes "<apiOrigin>/picture/<token>/256", while other
// descriptors ("sprite:...", "monogram:...", "") are returned unchanged.
func FormatURL(apiOrigin, stored string) string {
	if token, ok := UploadToken(stored); ok {
		return apiOrigin + ServePathPrefix + token + "/" + strconv.Itoa(SizeLarge)
	}

	return stored
}

// Sizes lists the stored variant sizes, which are also the sizes the public
// route serves.
func Sizes() []int { return []int{SizeSmall, SizeLarge} }

// RoutePattern returns the mux pattern serving one variant size, with
// "{token}" as the wildcard.
func RoutePattern(size int) string {
	return ServePathPrefix + "{token}/" + strconv.Itoa(size)
}

// ValidToken reports whether s is a picture token: PictureTokenHexLen lowercase
// hexadecimal characters.
func ValidToken(s string) bool {
	if len(s) != PictureTokenHexLen {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// PublicPicturePath reports whether path is an exact public picture variant
// route: ServePathPrefix, a valid token, and one of Sizes.
func PublicPicturePath(path string) bool {
	rest, ok := strings.CutPrefix(path, ServePathPrefix)
	if !ok {
		return false
	}

	token, size, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || !ValidToken(token) {
		return false
	}

	return slices.ContainsFunc(Sizes(), func(n int) bool { return size == strconv.Itoa(n) })
}

// ValidateUpload checks the body size and that claimedType is one of the
// accepted picture types. Everything else about the bytes (that they really are
// that format, and their dimensions) is decided by the Images service, see
// ProcessAndStore.
func ValidateUpload(claimedType string, data []byte) error {
	if len(data) == 0 {
		return fail(apierr.BadRequest, CodeInvalidImage, "picture body must not be empty")
	}

	if len(data) > MaxUploadBytes {
		return fail(apierr.PayloadTooLarge, "body_too_large", "picture body is too large")
	}

	if !slices.Contains(httpapi.ImageTypes(), claimedType) {
		return fail(apierr.BadRequest, CodeUnsupportedType, "picture must be PNG, JPEG, or WebP")
	}

	return nil
}

// ValidateDimensions verifies that the decoded format matches claimedType and
// that dimensions, pixel count, and aspect ratio are within bounds.
func ValidateDimensions(claimedType string, info ImageInfo) error {
	format := strings.ToLower(strings.TrimSpace(info.Format))
	if format == "image/jpg" {
		format = ContentTypeJPEG
	}

	if format != claimedType {
		return fail(apierr.BadRequest, CodeInvalidImage, "decoded image format does not match Content-Type")
	}

	if info.Width < MinDimension || info.Height < MinDimension ||
		info.Width > MaxDimension || info.Height > MaxDimension {
		return fail(apierr.BadRequest, CodeBadDimensions,
			"image width and height must be between 16 and 4096 pixels")
	}

	// coverage:ignore: MaxDimension^2 equals MaxPixels; kept as a defensive guard if MaxDimension is raised
	if int64(info.Width)*int64(info.Height) > MaxPixels {
		return fail(apierr.BadRequest, CodeBadDimensions, "image pixel count exceeds limit")
	}

	if max(info.Width, info.Height) > MaxAspectRatio*min(info.Width, info.Height) {
		return fail(apierr.BadRequest, CodeBadDimensions, "image aspect ratio must be at most 4:1")
	}

	return nil
}

// upload is a picture on its way through ProcessAndStore: each step fills in
// what the next needs.
type upload struct {
	ctx     context.Context //nolint:containedctx // a short-lived value that exists for one call
	blobs   BlobStore
	images  ImageProcessor
	entropy io.Reader

	claimedType string
	raw         []byte

	large, small []byte
	token        string
}

// ProcessAndStore validates rawBytes, has the Images service inspect and resize
// it into 256x256 and 64x64 WebP variants, and stores both in
// blobs under a fresh 128-bit random token.
func ProcessAndStore(
	ctx context.Context, blobs BlobStore, images ImageProcessor, entropy io.Reader, claimedType string, rawBytes []byte,
) (string, error) {
	start := &upload{
		ctx: ctx, blobs: blobs, images: images, entropy: entropy, claimedType: claimedType, raw: rawBytes,
	}

	//nolint:wrapcheck // every error in the chain is already classified
	return result.Ok(start).
		Check(func(u *upload) error { return ValidateUpload(u.claimedType, u.raw) }).
		Then((*upload).inspect).
		Then((*upload).resize).
		Then((*upload).newToken).
		Then((*upload).store).
		Map(func(u *upload) string { return u.token }).
		Get()
}

// inspect has the service say what the bytes are, and refuses what the claim or
// the bounds do not allow.
func (u *upload) inspect() (*upload, error) {
	info, err := u.images.Info(u.ctx, u.raw)
	if err != nil {
		return nil, wrapProcessError(err)
	}

	return u, ValidateDimensions(u.claimedType, info)
}

// resize makes both variants. The small one comes from the already-cropped large
// one, which is at most MaxLargeOutputBytes rather than the whole upload.
func (u *upload) resize() (*upload, error) {
	large, err := resizeWebP(u.ctx, u.images, u.raw, SizeLarge, MaxLargeOutputBytes)
	if err != nil {
		return nil, err
	}

	small, err := resizeWebP(u.ctx, u.images, large, SizeSmall, MaxSmallOutputBytes)
	if err != nil {
		return nil, err
	}

	u.large, u.small = large, small

	return u, nil
}

func (u *upload) newToken() (*upload, error) {
	var raw [PictureTokenBytes]byte

	_, err := io.ReadFull(u.entropy, raw[:])
	if err != nil {
		return nil, apierr.Wrap(err, apierr.Internal, CodeProcessFailed, "could not generate picture token")
	}

	u.token = hex.EncodeToString(raw[:])

	return u, nil
}

// store writes both variants, taking the first back if the second fails so a
// failed upload leaves nothing behind.
func (u *upload) store() (*upload, error) {
	largeKey := ObjectKey(u.token, SizeLarge)

	err := u.blobs.Put(u.ctx, largeKey, u.large, ContentTypeWebP, CacheControlImmutable)
	if err != nil {
		return nil, storageFailed(err)
	}

	err = u.blobs.Put(u.ctx, ObjectKey(u.token, SizeSmall), u.small, ContentTypeWebP, CacheControlImmutable)
	if err != nil {
		// A failed rollback leaves the large object orphaned, so it is part of the error, and so gets logged.
		return nil, storageFailed(errors.Join(err, u.blobs.Delete(u.ctx, largeKey)))
	}

	return u, nil
}

func storageFailed(err error) error {
	return apierr.Wrap(err, apierr.Unavailable, CodeStorageFailed, "picture storage is temporarily unavailable")
}

func resizeWebP(
	ctx context.Context, images ImageProcessor, rawBytes []byte, size, maxBytes int,
) ([]byte, error) {
	//nolint:wrapcheck // every error in the chain is already classified
	return result.Of(images.ResizeWebP(ctx, rawBytes, size, size, WebPQuality)).
		MapErr(wrapProcessError).
		Check(func(resized []byte) error {
			if len(resized) > maxBytes {
				return fail(apierr.Unavailable, CodeProcessFailed, "processed picture exceeds maximum allowed size")
			}

			return nil
		}).
		Get()
}

// errTooLarge is the cause when ReadBounded finds more than its limit.
var errTooLarge = errors.New("media: object exceeds the size limit")

// ReadBounded reads r to the end, holding at most limit bytes: it stops one byte
// past the limit and returns errTooLarge rather than reading the rest.
func ReadBounded(r io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	if len(data) > limit {
		return nil, errTooLarge
	}

	return data, nil
}

// Codes the Images service rejects input with, as the binding reports them.
const (
	// ServiceNotAnImage: the bytes are not an image.
	ServiceNotAnImage = 9412
	// ServiceTooLarge: the image is larger than the service accepts.
	ServiceTooLarge = 9413
	// ServiceUnsupportedType: the image format is not supported.
	ServiceUnsupportedType = 9520
)

// ImageRejectionError is the Images service refusing a call, with the code it gave.
// The platform adapter returns it, so classifying a failure never reads message
// text.
type ImageRejectionError struct {
	Code  int
	Cause error
}

func (e *ImageRejectionError) Error() string {
	return "images service rejected the call with code " + strconv.Itoa(e.Code) + ": " + e.Cause.Error()
}

func (e *ImageRejectionError) Unwrap() error { return e.Cause }

// clientFault reports whether the service refused the input itself, which is the
// client's doing; every other failure is the service's or the platform's.
func (e *ImageRejectionError) clientFault() bool {
	return slices.Contains([]int{ServiceNotAnImage, ServiceTooLarge, ServiceUnsupportedType}, e.Code)
}

func wrapProcessError(err error) error {
	if classified, ok := errors.AsType[*apierr.Error](err); ok {
		return classified
	}

	rejection, rejected := errors.AsType[*ImageRejectionError](err)
	if rejected && rejection.clientFault() {
		return apierr.Wrap(err, apierr.BadRequest, CodeInvalidImage, "picture is not an image the service can read")
	}

	return apierr.Wrap(err, apierr.Unavailable, CodeProcessFailed, "image processing is temporarily unavailable")
}

// Pictures is what a feature needs to put an uploaded picture behind a database
// write and to clean up after it. It owns the two rules that must be the same
// for every kind of account: a new upload nothing refers to is dropped, and a
// replaced one is deleted once the write that replaced it has succeeded.
type Pictures struct {
	Blobs   BlobStore
	Images  ImageProcessor
	Entropy io.Reader
	Log     httpapi.Logger
}

// Upload processes and stores the image in req, then hands the descriptor it
// created to write, which records it. When write fails the new objects are
// deleted, since nothing refers to them.
func Upload[T any](
	p Pictures, req httpapi.Request, write func(descriptor string) (T, error),
) result.Result[T] {
	return result.Of(ProcessAndStore(req.Context, p.Blobs, p.Images, p.Entropy, req.ContentType, req.Body)).
		Then(func(token string) (T, error) {
			descriptor := UploadPrefix + token

			written, err := write(descriptor)
			if err != nil {
				p.Cleanup(req, descriptor)
			}

			return written, err
		})
}

// Replaced deletes the uploaded picture a write replaced. It does nothing when
// the picture is unchanged, which a write that touched only other fields leaves.
func (p Pictures) Replaced(req httpapi.Request, previous, current string) {
	if previous != current {
		p.Cleanup(req, previous)
	}
}

// Cleanup best-effort deletes the R2 objects of any "upload:<token>" value in
// storedPictures, logging errors without failing the caller.
func (p Pictures) Cleanup(req httpapi.Request, storedPictures ...string) {
	var keys []string

	for _, stored := range storedPictures {
		if token, ok := UploadToken(stored); ok {
			keys = append(keys, ObjectKeys(token)...)
		}
	}

	if len(keys) == 0 {
		return
	}

	err := p.Blobs.Delete(req.Context, keys...)
	if err != nil {
		p.Log(req, apierr.New(apierr.Internal, CodeStorageFailed,
			fmt.Sprintf("failed to delete picture objects %v", keys)).WithCause(err))
	}
}
