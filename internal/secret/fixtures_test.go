package secret_test

import (
	"io"
	"sync"
)

// countingReader serves an endless stream (byte i is byte(i)) and records how much was read.
type countingReader struct {
	mu   sync.Mutex
	read int
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i := range p {
		p[i] = byte((r.read + i) & 0xff)
	}

	r.read += len(p)

	return len(p), nil
}

func (r *countingReader) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.read
}

type fixtureError string

func (e fixtureError) Error() string { return string(e) }

const errBoom = fixtureError("entropy source failed")

// failingReader returns data and then fails with err (io.EOF when nil), one byte per call.
type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 || len(p) == 0 {
		if r.err == nil {
			return 0, io.EOF
		}

		return 0, r.err
	}

	p[0] = r.data[0]
	r.data = r.data[1:]

	return 1, nil
}
