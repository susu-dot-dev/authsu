package fetch_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

var errNetwork = errors.New("dial tcp 10.0.0.1:443: connect: connection refused")

const testURL = "https://client.example/metadata.json"

type body struct {
	source io.Reader
	// ended, when set, is the request's Done channel; a read then fails with err.
	ended <-chan struct{}
	err   func() error

	mu     sync.Mutex
	read   int
	closed chan struct{}
	once   sync.Once
}

func newBody(source io.Reader) *body {
	return &body{source: source, closed: make(chan struct{})}
}

func (b *body) Read(p []byte) (int, error) {
	if b.ended != nil {
		return b.readWithContext(p)
	}

	return b.readSource(p)
}

func (b *body) Close() error {
	b.once.Do(func() { close(b.closed) })

	return nil
}

// readWithContext gives up when the context ends, as the platform's body does.
func (b *body) readWithContext(p []byte) (int, error) {
	type outcome struct {
		n   int
		err error
	}

	done := make(chan outcome, 1)
	buf := make([]byte, len(p))

	go func() {
		n, err := b.readSource(buf)
		done <- outcome{n, err}
	}()

	select {
	case got := <-done:
		copy(p, buf[:got.n])

		return got.n, got.err
	case <-b.ended:
		return 0, b.err()
	}
}

func (b *body) readSource(p []byte) (int, error) {
	n, err := b.source.Read(p)

	b.mu.Lock()
	b.read += n
	b.mu.Unlock()

	return n, err //nolint:wrapcheck // a test fake passes its source's outcome through unchanged
}

func (b *body) bytesRead() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.read
}

func (b *body) isClosed() bool {
	select {
	case <-b.closed:
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

type blockedSource struct{}

func (blockedSource) Read([]byte) (int, error) { select {} }

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}

	return len(p), nil
}

type brokenAfter struct{ data string }

func (b *brokenAfter) Read(p []byte) (int, error) {
	if b.data == "" {
		return 0, errNetwork
	}

	n := copy(p, b.data)
	b.data = b.data[n:]

	return n, nil
}

type reply struct {
	status        int
	contentTypes  []string
	contentLength int64
	source        io.Reader
}

func jsonReply(payload string) reply {
	return reply{
		status: http.StatusOK, contentTypes: []string{"application/json"},
		contentLength: int64(len(payload)), source: strings.NewReader(payload),
	}
}

type fakeDoer struct {
	reply reply

	respond func(*http.Request) (*http.Response, error)

	mu       sync.Mutex
	requests []*http.Request
	body     *body
}

func (d *fakeDoer) do(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	d.requests = append(d.requests, req)
	d.mu.Unlock()

	if d.respond != nil {
		return d.respond(req)
	}

	header := http.Header{}
	for _, value := range d.reply.contentTypes {
		header.Add("Content-Type", value)
	}

	b := newBody(d.reply.source)
	b.ended, b.err = req.Context().Done(), req.Context().Err

	d.mu.Lock()
	d.body = b
	d.mu.Unlock()

	return &http.Response{
		StatusCode: d.reply.status, Header: header, ContentLength: d.reply.contentLength, Body: b,
	}, nil
}

func (d *fakeDoer) seen() []*http.Request {
	d.mu.Lock()
	defer d.mu.Unlock()

	return append([]*http.Request(nil), d.requests...)
}

func (d *fakeDoer) lastBody() *body {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.body
}

// blocked waits for the request's context to end, as the platform's fetch does.
type blocked struct {
	answer reply
}

func newBlocked(answer reply) *blocked { return &blocked{answer: answer} }

func (b *blocked) respond(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()

	//nolint:wrapcheck // a test fake returns the context's own error, as the platform's fetch does
	return nil, req.Context().Err()
}

func background() context.Context { return context.Background() }
