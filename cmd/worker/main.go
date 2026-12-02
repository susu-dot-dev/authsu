//go:build js && wasm

// Command worker is the Cloudflare Worker entrypoint. It only obtains platform
// resources that exist under js/wasm and hands them to internal/app.
package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"log"
	"net/http"
	"strconv"

	"github.com/syumai/workers-go"
	"github.com/syumai/workers-go/cloudflare"
	"github.com/syumai/workers-go/cloudflare/d1" // also registers the "d1" database/sql driver
	workersfetch "github.com/syumai/workers-go/cloudflare/fetch"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/app"
	"github.com/susu-dot-dev/authsu/internal/fetch"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/store"
)

func main() {
	// sql.Open only records the driver and binding names; the binding is resolved per query.
	db, err := sql.Open("d1", "DB")
	if err != nil {
		log.Fatalf("open D1 binding: %v", err)
	}

	workers.Serve(app.NewHandler(app.Platform{
		Exec: batch(db), Getenv: cloudflare.Getenv, Log: logError, Fetch: outbound(), Edge: edge,
	}))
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
	log.Printf("request failed: code=%s status=%d method=%s path=%s err=%v",
		failure.Code, failure.Kind.Status(), req.Method, req.Path, failure)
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
