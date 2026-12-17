//go:build js && wasm

// Command worker is the Cloudflare Worker entrypoint. It only obtains platform
// resources that exist under js/wasm and hands them to internal/app.
package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"

	"github.com/syumai/workers-go"
	"github.com/syumai/workers-go/cloudflare"
	"github.com/syumai/workers-go/cloudflare/cron"
	"github.com/syumai/workers-go/cloudflare/d1" // also registers the "d1" database/sql driver
	workersfetch "github.com/syumai/workers-go/cloudflare/fetch"
	"github.com/syumai/workers-go/cloudflare/r2"
	"github.com/syumai/workers-go/exp/cloudflare/bindingerr"
	"github.com/syumai/workers-go/exp/cloudflare/images"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/app"
	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func main() {
	// sql.Open only records the driver and binding names; the binding is resolved per query.
	db, err := sql.Open("d1", "DB")
	if err != nil {
		log.Fatalf("open D1 binding: %v", err)
	}

	platform := app.Platform{
		Exec: batch(db), Getenv: cloudflare.Getenv, Log: logError, Fetch: outbound(), Edge: edge,
		Blobs: r2Blobs("PICTURES"), Images: cfImages("IMAGES"),
	}

	workers.ServeNonBlock(app.NewHandler(platform))
	cron.ScheduleTaskNonBlock(scheduled(app.NewScheduled(platform)))
	workers.Ready()

	<-workers.Done()
	<-cron.Done()
}

// scheduled adapts the app's scheduled handler to a cron task: it reads which expression fired. A job's failure is
// logged here and not returned: the bridge turns a returned error into a JS Error built from a global the runtime does
// not give it (syscall/js: call of Value.Call on null), so the run would end in an exception that hides the cause.
// The next trigger runs the job again whatever this one did.
func scheduled(run app.Scheduled) cron.Task {
	return func(ctx context.Context) error {
		event, err := cron.NewEvent(ctx)
		if err != nil {
			log.Printf("scheduled work failed: read scheduled event: %v", err)

			return nil
		}

		err = run(ctx, event.Cron)
		if err != nil {
			log.Printf("scheduled work failed: %s: %v", event.Cron, err)
		}

		return nil
	}
}

// edge reads what Cloudflare reports of the request's connection, from the cf object of the request being
// served. nil when there is none (a local run). A property Cloudflare did not send is left for the audit
// parser to drop, whether the library words it as "" or "<undefined>".
func edge(req *http.Request) map[string]string {
	props, err := workersfetch.NewIncomingProperties(req.Context())
	if err != nil {
		return nil
	}

	facts := map[string]string{
		httpapi.EdgeCountry: props.Country, httpapi.EdgeColo: props.Colo, httpapi.EdgeTLSVersion: props.TLSVersion,
		httpapi.EdgeTLSCipher: props.TLSCipher, httpapi.EdgeHTTPProtocol: props.HttpProtocol,
		httpapi.EdgeTLSCiphersSHA1: props.TLSClientCiphersSha1, httpapi.EdgeTLSExtensionsSHA1: props.TLSClientExtensionsSha1,
		httpapi.EdgeTLSHelloLength: props.TLSClientHelloLength,
	}

	if props.Asn != 0 {
		facts[httpapi.EdgeASN] = strconv.Itoa(props.Asn)
	}

	if props.BotManagement != nil {
		facts[httpapi.EdgeJA3] = props.BotManagement.JA3Hash
		facts[httpapi.EdgeJA4] = props.BotManagement.JA4
	}

	return facts
}

// outbound returns the outbound HTTP port: the platform's fetch with redirect
// mode manual, so a 3xx is returned as is. Workers has no "error" mode (it
// throws), and the request's context aborts the fetch when it ends.
func outbound() fetch.Doer {
	client := workersfetch.NewClient()
	options := &workersfetch.RequestInit{Redirect: workersfetch.RedirectModeManual}

	return func(req *http.Request) (*http.Response, error) {
		return client.Do(&workersfetch.Request{Request: req}, options)
	}
}

// logError writes the full detail of a failed request, cause included, to the
// Worker's log. The code comes first so a search or alert can key on it.
func logError(req httpapi.Request, failure *apierr.Error) {
	log.Printf("request failed: code=%s status=%d method=%s path=%s ray=%s ua=%q err=%v",
		failure.Code, failure.Kind.Status(), req.Method, req.Path, req.Client.Ray, req.Client.UserAgent, failure)
}

// batch returns the database port: D1's batch call, which runs every statement
// as one transaction and rolls the whole batch back if any fails.
func batch(db *sql.DB) store.Exec {
	return func(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
		converted := make([]d1.Statement, len(statements))
		for i, statement := range statements {
			converted[i] = d1.Statement{Query: statement.Query, Args: statement.Args}
		}

		raw, err := d1.Batch(ctx, db, converted...)
		if err != nil {
			return nil, store.Classify(err)
		}

		results := make([]store.Result, len(raw))
		for i, one := range raw {
			results[i] = store.Result{Changes: one.Meta.Changes, Rows: rowsOf(one.Rows)}
		}

		return results, nil
	}
}

// rowsOf converts the driver's row values to plain values; nil for a statement that returned no rows.
func rowsOf(raw [][]driver.Value) [][]any {
	if raw == nil {
		return nil
	}

	rows := make([][]any, len(raw))
	for i, row := range raw {
		rows[i] = make([]any, len(row))
		for j, value := range row {
			rows[i][j] = value
		}
	}

	return rows
}

type r2Blobs string

func (b r2Blobs) Get(_ context.Context, key string) (media.Object, bool, error) {
	bucket, err := r2.NewBucket(string(b))
	if err != nil {
		return media.Object{}, false, fmt.Errorf("open r2 bucket: %w", err)
	}

	obj, err := bucket.Get(key)
	if err != nil {
		return media.Object{}, false, fmt.Errorf("r2 get %s: %w", key, err)
	}

	if obj == nil {
		return media.Object{}, false, nil
	}

	defer func() { _ = obj.Body.Close() }()

	data, err := media.ReadBounded(obj.Body, media.MaxObjectBytes)
	if err != nil {
		return media.Object{}, false, fmt.Errorf("r2 read %s: %w", key, err)
	}

	return media.Object{Body: data, ContentType: obj.HTTPMetadata.ContentType}, true, nil
}

func (b r2Blobs) Head(_ context.Context, key string) (media.Object, bool, error) {
	bucket, err := r2.NewBucket(string(b))
	if err != nil {
		return media.Object{}, false, fmt.Errorf("open r2 bucket: %w", err)
	}

	obj, err := bucket.Head(key)
	if err != nil {
		return media.Object{}, false, fmt.Errorf("r2 head %s: %w", key, err)
	}

	if obj == nil {
		return media.Object{}, false, nil
	}

	return media.Object{ContentType: obj.HTTPMetadata.ContentType}, true, nil
}

func (b r2Blobs) Put(_ context.Context, key string, data []byte, contentType, cacheControl string) error {
	bucket, err := r2.NewBucket(string(b))
	if err != nil {
		return fmt.Errorf("open r2 bucket: %w", err)
	}

	_, err = bucket.Put(key, io.NopCloser(bytes.NewReader(data)), &r2.PutOptions{
		HTTPMetadata: r2.HTTPMetadata{ContentType: contentType, CacheControl: cacheControl},
	})
	if err != nil {
		return fmt.Errorf("r2 put %s: %w", key, err)
	}

	return nil
}

// Delete removes keys concurrently, one R2 call each, so the time taken is that
// of the slowest delete rather than the sum. It tries every key and joins the
// failures.
func (b r2Blobs) Delete(_ context.Context, keys ...string) error {
	bucket, err := r2.NewBucket(string(b))
	if err != nil {
		return fmt.Errorf("open r2 bucket: %w", err)
	}

	errs := make([]error, len(keys))

	var wg sync.WaitGroup

	for i, key := range keys {
		wg.Go(func() {
			delErr := bucket.Delete(key)
			if delErr != nil {
				errs[i] = fmt.Errorf("r2 delete %s: %w", key, delErr)
			}
		})
	}

	wg.Wait()

	return errors.Join(errs...)
}

type cfImages string

// rejected wraps a failed binding call so media can tell the service refusing
// the input, by the code it gave, from every other failure.
func rejected(what string, err error) error {
	rejection, ok := errors.AsType[*bindingerr.Error](err)
	if !ok {
		return fmt.Errorf("%s: %w", what, err)
	}

	return &media.ImageRejectionError{Code: rejection.Code, Cause: fmt.Errorf("%s: %w", what, err)}
}

func (i cfImages) Info(_ context.Context, data []byte) (media.ImageInfo, error) {
	binding, err := images.NewImagesBinding(string(i))
	if err != nil {
		return media.ImageInfo{}, fmt.Errorf("open images binding: %w", err)
	}

	info, err := binding.Info(bytes.NewReader(data), images.ImageInputOptions{})
	if err != nil {
		return media.ImageInfo{}, rejected("images info", err)
	}

	return media.ImageInfo{Format: info.Format, Width: int(info.Width), Height: int(info.Height)}, nil
}

func (i cfImages) ResizeWebP(_ context.Context, data []byte, width, height, quality int) ([]byte, error) {
	binding, err := images.NewImagesBinding(string(i))
	if err != nil {
		return nil, fmt.Errorf("open images binding: %w", err)
	}

	tr, err := binding.Input(bytes.NewReader(data), images.ImageInputOptions{})
	if err != nil {
		return nil, rejected("images input", err)
	}

	tr, err = tr.Transform(images.ImageTransform{Width: float64(width), Height: float64(height), Fit: "cover"})
	if err != nil {
		return nil, rejected("images transform", err)
	}

	// anim=false has the service flatten an animated input to its first frame.
	still := false

	res, err := tr.Output(images.ImageOutputOptions{
		Format: media.ContentTypeWebP, Quality: float64(quality), Anim: &still,
	})
	if err != nil {
		return nil, rejected("images output", err)
	}

	rc, err := res.Image(images.ImageTransformationOutputOptions{})
	if err != nil {
		return nil, rejected("images render", err)
	}

	defer func() { _ = rc.Close() }()

	out, err := media.ReadBounded(rc, media.MaxObjectBytes)
	if err != nil {
		return nil, fmt.Errorf("images read output: %w", err)
	}

	return out, nil
}
