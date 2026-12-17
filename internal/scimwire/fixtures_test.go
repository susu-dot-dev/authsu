package scimwire_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

const (
	testBase   = "https://scim.example.com/scim/v2"
	testBearer = "tok-0123456789"

	scimType    = "application/scim+json"
	retryHeader = "Retry-After"
)

var errNetwork = errors.New("dial tcp 10.0.0.1:443: connect: connection refused")

// answer is one scripted response.
type answer struct {
	status  int
	header  http.Header
	body    io.Reader
	err     error
	nilBody bool
}

// okAnswer is a 200 with an empty JSON object.
func okAnswer() answer {
	return answer{status: http.StatusOK, header: http.Header{"Content-Type": {scimType}}, body: strings.NewReader("{}")}
}

// fakeDoer records every request, with its body, and replies as scripted.
type fakeDoer struct {
	reply answer

	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (d *fakeDoer) do(req *http.Request) (*http.Response, error) {
	var sent string

	if req.Body != nil {
		data, _ := io.ReadAll(req.Body)
		sent = string(data)
	}

	d.mu.Lock()
	d.requests = append(d.requests, req)
	d.bodies = append(d.bodies, sent)
	d.mu.Unlock()

	if d.reply.err != nil {
		return nil, d.reply.err
	}

	if d.reply.nilBody {
		return &http.Response{StatusCode: d.reply.status}, nil
	}

	return &http.Response{StatusCode: d.reply.status, Header: d.reply.header, Body: io.NopCloser(d.reply.body)}, nil
}

func (d *fakeDoer) last() (*http.Request, string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.requests[len(d.requests)-1], d.bodies[len(d.bodies)-1]
}

func (d *fakeDoer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return len(d.requests)
}

// endless is a body that never ends.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}

	return len(p), nil
}

// brokenBody fails after its data.
type brokenBody struct{ data string }

func (b *brokenBody) Read(p []byte) (int, error) {
	if b.data == "" {
		return 0, errNetwork
	}

	n := copy(p, b.data)
	b.data = b.data[n:]

	return n, nil
}

// blocked waits for the request's context to end, as the platform's fetch does.
func blocked(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()

	//nolint:wrapcheck // a test fake returns the context's own error, as the platform's fetch does
	return nil, req.Context().Err()
}

func background() context.Context { return context.Background() }
