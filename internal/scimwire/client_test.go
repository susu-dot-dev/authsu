package scimwire_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
)

func clientOf(do fetch.Doer) scimwire.Client {
	return scimwire.Client{Do: do, Timeout: time.Second, MaxBytes: 64}
}

func someUser() scimwire.User {
	emails := []scimwire.Email{{Value: "a@example.com", Primary: true}}

	return scimwire.NewUser("u1", "a@example.com", "Alice", emails, true)
}

type shapeCase struct {
	send    func(scimwire.Client) scimwire.Response
	method  string
	url     string
	hasBody bool
}

func shapeCases() map[string]shapeCase {
	user := someUser()

	create := func(base string) func(scimwire.Client) scimwire.Response {
		return func(c scimwire.Client) scimwire.Response { return c.Create(background(), base, testBearer, user) }
	}
	replace := func(id string) func(scimwire.Client) scimwire.Response {
		return func(c scimwire.Client) scimwire.Response {
			return c.Replace(background(), testBase, testBearer, id, user)
		}
	}

	return map[string]shapeCase{
		"create":                        {create(testBase), http.MethodPost, testBase + "/Users", true},
		"create under a trailing slash": {create(testBase + "/"), http.MethodPost, testBase + "/Users", true},
		"replace":                       {replace("r-1"), http.MethodPut, testBase + "/Users/r-1", true},
		"replace escapes the id":        {replace("a/b?c"), http.MethodPut, testBase + "/Users/a%2Fb%3Fc", true},
		"delete": {
			func(c scimwire.Client) scimwire.Response {
				return c.Delete(background(), testBase, testBearer, scimwire.Groups, "g-1")
			},
			http.MethodDelete, testBase + "/Groups/g-1", false,
		},
		"find": {
			func(c scimwire.Client) scimwire.Response {
				return c.FindByExternalID(background(), testBase, testBearer, scimwire.Agents, `a"b\c`)
			},
			http.MethodGet, testBase + "/Agents?filter=externalId+eq+%22a%5C%22b%5C%5Cc%22", false,
		},
	}
}

// TestRequestShape pins what every receiver is sent: method, URL, the bearer, the SCIM media type, and a body
// only where there is a resource.
func TestRequestShape(t *testing.T) {
	t.Parallel()

	for name, tt := range shapeCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			doer := &fakeDoer{reply: okAnswer()}
			tt.send(clientOf(doer.do))

			req, body := doer.last()

			if req.Method != tt.method || req.URL.String() != tt.url {
				t.Errorf("request = %s %s, want %s %s", req.Method, req.URL, tt.method, tt.url)
			}

			if got := req.Header.Get("Authorization"); got != "Bearer "+testBearer {
				t.Errorf("Authorization = %q, want the bearer", got)
			}

			if got := req.Header.Get("Accept"); got != scimType {
				t.Errorf("Accept = %q, want %s", got, scimType)
			}

			contentType := req.Header.Get("Content-Type")
			if tt.hasBody != (contentType == scimType) || tt.hasBody != (body != "") {
				t.Errorf("Content-Type = %q, body = %q, want a body only for hasBody=%v", contentType, body, tt.hasBody)
			}
		})
	}
}

// TestReplaceSendsTheReceiversID: a PUT carries the id of the resource it replaces, whatever the caller built.
func TestReplaceSendsTheReceiversID(t *testing.T) {
	t.Parallel()

	doer := &fakeDoer{reply: okAnswer()}
	clientOf(doer.do).Replace(background(), testBase, testBearer, "r-9", someUser())

	_, body := doer.last()

	var sent map[string]any

	err := json.Unmarshal([]byte(body), &sent)
	if err != nil || sent["id"] != "r-9" {
		t.Errorf("body = %s, want id r-9 (%v)", body, err)
	}
}

type classifyCase struct {
	status  int
	header  http.Header
	body    string
	outcome scimwire.Outcome
	id      string
	wait    time.Duration
}

func retryAfterOf(value string) http.Header { return http.Header{retryHeader: {value}} }

func classifyCases() map[string]classifyCase {
	const listHit = `{"totalResults":1,"Resources":[{"id":"x3"}]}`

	return map[string]classifyCase{
		"200":                             {status: 200, body: `{"id":"x1"}`, outcome: scimwire.OK, id: "x1"},
		"200 without a body":              {status: 200, outcome: scimwire.OK},
		"200 with a body that is no JSON": {status: 200, body: `<html>`, outcome: scimwire.OK},
		"204":                             {status: 204, outcome: scimwire.OK},
		"201 with an id":                  {status: 201, body: `{"id":"x2"}`, outcome: scimwire.Created, id: "x2"},
		"201 without an id":               {status: 201, body: `{}`, outcome: scimwire.Created},
		"200 list with a match":           {status: 200, body: listHit, outcome: scimwire.OK, id: "x3"},
		"200 list with no match":          {status: 200, body: `{"Resources":[]}`, outcome: scimwire.OK},
		"404":                             {status: 404, outcome: scimwire.Gone},
		"409":                             {status: 409, outcome: scimwire.Conflict},
		"429":                             {status: 429, outcome: scimwire.Retry},
		"429 with Retry-After": {
			status: 429, header: retryAfterOf("30"), outcome: scimwire.Retry, wait: 30 * time.Second,
		},
		"429 with a huge Retry-After": {
			status: 429, header: retryAfterOf("99999999999"), outcome: scimwire.Retry, wait: scimwire.MaxRetryAfter,
		},
		"429 with a date Retry-After": {
			status: 429, header: retryAfterOf("Wed, 21 Oct 2026 07:28:00 GMT"), outcome: scimwire.Retry,
		},
		"429 with a zero Retry-After":     {status: 429, header: retryAfterOf("0"), outcome: scimwire.Retry},
		"429 with a negative Retry-After": {status: 429, header: retryAfterOf("-5"), outcome: scimwire.Retry},
		"500":                             {status: 500, outcome: scimwire.Retry},
		"503 with Retry-After": {
			status: 503, header: retryAfterOf("5"), outcome: scimwire.Retry, wait: 5 * time.Second,
		},
		"599": {status: 599, outcome: scimwire.Retry},
		"400": {status: 400, outcome: scimwire.Permanent},
		"401": {status: 401, outcome: scimwire.Permanent},
		"403": {status: 403, outcome: scimwire.Permanent},
		"422": {status: 422, outcome: scimwire.Permanent},
		"301": {
			status: 301, header: http.Header{"Location": {"https://evil.example/"}}, outcome: scimwire.Permanent,
		},
		"307": {status: 307, outcome: scimwire.Permanent},
		"399": {status: 399, outcome: scimwire.Permanent},
	}
}

// TestClassify pins the status to outcome table.
func TestClassify(t *testing.T) {
	t.Parallel()

	for name, tt := range classifyCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			doer := &fakeDoer{reply: answer{status: tt.status, header: tt.header, body: strings.NewReader(tt.body)}}

			got := clientOf(doer.do).Create(background(), testBase, testBearer, someUser())

			if got.Outcome != tt.outcome || got.ID != tt.id || got.RetryAfter != tt.wait || got.Status != tt.status {
				t.Errorf("response = %+v, want outcome %v id %q wait %v status %d",
					got, tt.outcome, tt.id, tt.wait, tt.status)
			}

			failed := tt.outcome == scimwire.Retry || tt.outcome == scimwire.Permanent
			if failed != (got.Err != nil) {
				t.Errorf("Err = %v, want it set only for a failed outcome", got.Err)
			}

			if got.Err != nil && strings.Contains(got.Err.Error(), testBearer) {
				t.Errorf("Err %q leaks the bearer", got.Err)
			}
		})
	}
}

// errBodyRead is what a body that must not be read returns when it is.
var errBodyRead = errors.New("the body of a 204 was read")

// tripwire is a body that fails the test when read.
type tripwire struct{ read *bool }

func (b tripwire) Read([]byte) (int, error) {
	*b.read = true

	return 0, errBodyRead
}

func (tripwire) Close() error { return nil }

// TestANoContentAnswerIsNotRead: a 204 has no body, and under workerd its body is null, where reading it crashes the
// whole run. The answer is classified from the status alone.
func TestANoContentAnswerIsNotRead(t *testing.T) {
	t.Parallel()

	var read bool

	do := func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: tripwire{&read}}, nil
	}

	got := clientOf(do).Delete(background(), testBase, testBearer, scimwire.Users, "x")
	if got.Outcome != scimwire.OK || got.Err != nil || read {
		t.Errorf("response = %+v, body read = %v, want OK without reading the body", got, read)
	}
}

// TestFailureErrorsAreClassified: each failed outcome carries the sentinel the log can key on.
func TestFailureErrorsAreClassified(t *testing.T) {
	t.Parallel()

	tests := map[int]error{
		302: scimwire.ErrRedirect, 400: scimwire.ErrRefused, 429: scimwire.ErrRateLimited,
		503: scimwire.ErrReceiverFailed,
	}

	for status, want := range tests {
		doer := &fakeDoer{reply: answer{status: status, body: strings.NewReader("")}}

		got := clientOf(doer.do).Create(background(), testBase, testBearer, someUser())
		if !errors.Is(got.Err, want) {
			t.Errorf("status %d: Err = %v, want %v", status, got.Err, want)
		}
	}
}

func TestRedirectIsNeverFollowed(t *testing.T) {
	t.Parallel()

	reply := answer{status: 302, header: http.Header{"Location": {"https://evil.example/"}}, body: strings.NewReader("")}
	doer := &fakeDoer{reply: reply}

	got := clientOf(doer.do).Delete(background(), testBase, testBearer, scimwire.Users, "u")

	if got.Outcome != scimwire.Permanent || !errors.Is(got.Err, scimwire.ErrRedirect) {
		t.Errorf("response = %+v, want Permanent wrapping ErrRedirect", got)
	}

	if doer.count() != 1 {
		t.Errorf("%d requests were sent, want 1: a redirect is never followed", doer.count())
	}
}

// TestTransportFailuresRetry: nothing says the receiver refused, so every failure to complete is Retry.
func TestTransportFailuresRetry(t *testing.T) {
	t.Parallel()

	endsItsOwnWay := func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()

		return nil, errNetwork
	}

	tests := map[string]struct {
		doer     fetch.Doer
		deadline bool
	}{
		"the Doer fails":        {doer: (&fakeDoer{reply: answer{err: errNetwork}}).do},
		"no response body":      {doer: (&fakeDoer{reply: answer{status: 200, nilBody: true}}).do},
		"the body fails":        {doer: (&fakeDoer{reply: answer{status: 200, body: &brokenBody{data: `{"i`}}}).do},
		"the body is endless":   {doer: (&fakeDoer{reply: answer{status: 200, body: endless{}}}).do},
		"the request times out": {doer: blocked, deadline: true},
		"the Doer words the end of the context its own way": {doer: endsItsOwnWay, deadline: true},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c := scimwire.Client{Do: tt.doer, Timeout: 50 * time.Millisecond, MaxBytes: 64}

			got := c.FindByExternalID(background(), testBase, testBearer, scimwire.Users, "u")

			if got.Outcome != scimwire.Retry || got.Err == nil {
				t.Errorf("response = %+v, want Retry with an error", got)
			}

			if tt.deadline && !errors.Is(got.Err, context.DeadlineExceeded) {
				t.Errorf("Err = %v, want it to say the deadline passed", got.Err)
			}
		})
	}
}

// TestBodyAtTheCapIsRead: the cap is on the body's size, so exactly the cap is read and one more byte is not.
func TestBodyAtTheCapIsRead(t *testing.T) {
	t.Parallel()

	const capBytes = 32

	pad := func(n int) string { return `{"id":"x"}` + strings.Repeat(" ", n-len(`{"id":"x"}`)) }

	tests := map[string]struct {
		size    int
		outcome scimwire.Outcome
	}{"at the cap": {capBytes, scimwire.OK}, "one over": {capBytes + 1, scimwire.Retry}}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			doer := &fakeDoer{reply: answer{status: 200, body: strings.NewReader(pad(tt.size))}}
			c := scimwire.Client{Do: doer.do, Timeout: time.Second, MaxBytes: capBytes}

			got := c.Create(background(), testBase, testBearer, someUser())
			if got.Outcome != tt.outcome {
				t.Errorf("outcome = %v, want %v", got.Outcome, tt.outcome)
			}

			if tt.outcome == scimwire.Retry && !errors.Is(got.Err, scimwire.ErrTooLarge) {
				t.Errorf("Err = %v, want ErrTooLarge", got.Err)
			}
		})
	}
}

// TestAnErrorBodyIsNotRead: an answer that is a failure is classified on its status alone, so a hostile body
// is never read.
func TestAnErrorBodyIsNotRead(t *testing.T) {
	t.Parallel()

	doer := &fakeDoer{reply: answer{status: 500, body: endless{}}}

	got := clientOf(doer.do).Create(background(), testBase, testBearer, someUser())
	if got.Outcome != scimwire.Retry {
		t.Errorf("outcome = %v, want Retry", got.Outcome)
	}
}

// TestBadRequestsAreNeverSent: a base URL net/http cannot build a request for is Permanent and sends nothing.
func TestBadRequestsAreNeverSent(t *testing.T) {
	t.Parallel()

	doer := &fakeDoer{reply: okAnswer()}

	got := clientOf(doer.do).Create(background(), "https://exa mple.com/\x7f", testBearer, someUser())

	if got.Outcome != scimwire.Permanent || got.Err == nil || doer.count() != 0 {
		t.Errorf("response = %+v after %d requests, want Permanent and none sent", got, doer.count())
	}
}

type unencodable struct{ scimwire.User }

func (unencodable) Encode() ([]byte, error) { return nil, errNetwork }

func TestAnUnencodableResourceIsNeverSent(t *testing.T) {
	t.Parallel()

	doer := &fakeDoer{reply: okAnswer()}

	got := clientOf(doer.do).Create(background(), testBase, testBearer, unencodable{someUser()})

	if got.Outcome != scimwire.Permanent || !errors.Is(got.Err, errNetwork) || doer.count() != 0 {
		t.Errorf("response = %+v after %d requests, want Permanent wrapping the encode error and none sent",
			got, doer.count())
	}
}

func TestNewClientUsesTheDefaultLimits(t *testing.T) {
	t.Parallel()

	c := scimwire.NewClient(func(*http.Request) (*http.Response, error) { return nil, errNetwork })

	if c.Timeout != scimwire.DefaultTimeout || c.MaxBytes != scimwire.DefaultMaxBytes || c.Do == nil {
		t.Errorf("NewClient() = %+v, want the default limits and the Doer", c)
	}
}

// TestReceiverIDsAreBounded: an id the outbox cannot hold, or a path cannot carry safely, is a retry that names it and
// never an id: it must not reach the row, where it would be refused and stall the receiver's drain.
func TestReceiverIDsAreBounded(t *testing.T) {
	t.Parallel()

	const ordinaryID = "remote-7"

	longest := strings.Repeat("a", scimwire.MaxIDBytes)
	tooLong := longest + "a"

	jsonID := func(id string) string {
		data, err := json.Marshal(map[string]string{"id": id})
		if err != nil {
			t.Fatal(err)
		}

		return string(data)
	}

	tests := []struct {
		name string
		body string
		want string
		bad  bool
	}{
		{name: "an ordinary id", body: jsonID(ordinaryID), want: ordinaryID},
		{name: "exactly the longest", body: jsonID(longest), want: longest},
		{name: "one byte over", body: jsonID(tooLong), bad: true},
		{name: "a NUL", body: `{"id":"a\u0000b"}`, bad: true},
		{name: "a newline", body: `{"id":"a\nb"}`, bad: true},
		{name: "a DEL", body: `{"id":"a\u007fb"}`, bad: true},
		{name: "non-ASCII", body: jsonID("idé"), bad: true},
		{name: "a dot segment", body: jsonID("."), bad: true},
		{name: "a parent segment", body: jsonID(".."), bad: true},
		{name: "a dot inside an id", body: jsonID("a.b"), want: "a.b"},
		{name: "a list match that is too long", body: `{"Resources":[{"id":"` + tooLong + `"}]}`, bad: true},
		{name: "a numeric id is none", body: `{"id":123}`, want: ""},
		{name: "a null id is none", body: `{"id":null}`, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doer := &fakeDoer{reply: answer{status: 201, body: strings.NewReader(tt.body)}}
			client := scimwire.Client{Do: doer.do, Timeout: time.Second, MaxBytes: 4096}

			got := client.Create(background(), testBase, testBearer, someUser())

			if tt.bad {
				if got.Outcome != scimwire.Retry || got.ID != "" || !errors.Is(got.Err, scimwire.ErrBadID) {
					t.Errorf("response = %+v, want a Retry wrapping ErrBadID and no id", got)
				}

				return
			}

			if got.Outcome != scimwire.Created || got.ID != tt.want {
				t.Errorf("response = %+v, want Created with id %q", got, tt.want)
			}
		})
	}
}
