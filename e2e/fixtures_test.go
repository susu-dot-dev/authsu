//go:build e2e

package e2e_test

// This is the one fixtures file: the HTTP client, the software passkey and the
// state builders. Requests carry the session as a raw Cookie header because the
// cookie is Secure and the Worker is served over plain http. See docs/TESTING.md.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const (
	pathHealth        = "/healthz"
	pathFirstRun      = "/api/first-run"
	pathPreRegister   = "/api/pre-register"
	pathRegisterBegin = "/api/register/begin"
	pathRegisterEnd   = "/api/register/finish"
	pathLoginBegin    = "/api/login/begin"
	pathLoginEnd      = "/api/login/finish"
	pathUserInfo      = "/oauth/userinfo"
	pathLogout        = "/api/logout"
	pathAgent         = "/api/agent"
	pathInvitation    = "/api/invitation"
	pathUser          = "/api/user"

	cookieName = "__Host-session"
	jsonType   = "application/json"

	roleAdmin  = "admin"
	roleMember = "e2e_member" // a role no route treats as an administrator
)

const (
	codeUnauthenticated = "unauthenticated"
	codeForbidden       = "forbidden"
	codeInvalidID       = "invalid_id"
	codeInvalidLogin    = "invalid_login"
	codeBodyTooLarge    = "body_too_large"
	codeUnsupportedType = "unsupported_media_type"
	codeNotFound        = "not_found"
	codeMethodNotAllow  = "method_not_allowed"
	codeUnknownField    = "unknown_field"
)

const transportInternal = "internal"

const (
	memberChallenge      = "challenge"
	memberInvitationCode = "invitationCode"
	memberName           = "name"
	memberPicture        = "picture"
	memberNew            = "new"
	memberScopes         = "scopes"
	memberAppScopes      = "appScopes"
	memberEmail          = "email"
	memberOrgName        = "orgName"
	memberCredential     = "credential"
	memberClientData     = "clientDataJSON"
	memberAttStmt        = "attStmt"
	memberFmt            = "fmt"
	memberType           = "type"
	formatNone           = "none"
	typeCreate           = "webauthn.create"
	typeGet              = "webauthn.get"
	memberCrossOrigin    = "crossOrigin"
	memberOrigin         = "origin"
	memberAuthDataBytes  = "authData"
	memberAuthData       = "authenticatorData"
	memberSignature      = "signature"
	memberUserHandle     = "userHandle"
	spriteCourier        = "sprite:courier"
)

// ---- HTTP ------------------------------------------------------------------

type reply struct {
	status     int
	body       string
	header     http.Header
	setCookies []string
}

// bodyMatches compares response bodies ignoring an optional single trailing newline.
func bodyMatches(got, want string) bool {
	return strings.TrimSuffix(got, "\n") == strings.TrimSuffix(want, "\n")
}

// request describes one HTTP request to the Worker; the zero value is a plain GET.
type request struct {
	method string
	path   string
	body   []byte
	// token is the session token, sent as the session cookie.
	token string
	// bearer is an API key.
	bearer string
	// headers are set after the defaults; a header set to "" is removed.
	headers map[string]string
	// noType omits the default Content-Type of an unsafe method.
	noType bool
	// keepRedirect hands a 3xx back instead of following it.
	keepRedirect bool
	// noSeal skips the client's publicKey and unsealing (sealclient_test.go).
	noSeal bool
	// noApprove returns a gated route's approval_needed as it is, instead of having the signed-in administrator
	// approve it and retrying (approve_test.go).
	noApprove bool
}

func (r request) build(t *testing.T) *http.Request {
	t.Helper()

	method := r.method
	if method == "" {
		method = http.MethodGet
	}

	var reader io.Reader = http.NoBody
	if r.body != nil {
		reader = bytes.NewReader(r.body)
	}

	// Not t.Context(): that is cancelled before t.Cleanup callbacks run.
	req, err := http.NewRequestWithContext(context.Background(), method, target.baseURL+r.path, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}

	safe := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	if !safe && !r.noType {
		req.Header.Set("Content-Type", jsonType)
	}

	r.applyHeaders(req)

	return req
}

func (r request) applyHeaders(req *http.Request) {
	if r.token != "" {
		req.Header.Set("Cookie", cookieName+"="+r.token)
	}

	if r.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+r.bearer)
	}

	for name, value := range r.headers {
		if value == "" {
			req.Header.Del(name)

			continue
		}

		req.Header.Set(name, value)
	}
}

var noRedirectClient = &http.Client{ //nolint:gochecknoglobals // a stateless client shared by all tests
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func send(t *testing.T, r request) reply {
	t.Helper()

	member, sealing := r.sealsFor()

	var pair clientPair

	if sealing {
		pair = newClientPair(t)
		r = r.withPublicKey(pair.public)
	}

	got := sendRaw(t, r)
	if !r.noApprove {
		got = approvedAs(t, r, got)
	}

	if sealing {
		got = pair.opened(t, member, got)
	}

	return got
}

func sendRaw(t *testing.T, r request) reply {
	t.Helper()

	req := r.build(t)

	countWrite(req.Method)

	client := http.DefaultClient
	if r.keepRedirect {
		client = noRedirectClient
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, r.path, err)
	}

	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	return reply{
		status: resp.StatusCode, body: string(data), header: resp.Header,
		setCookies: resp.Header.Values("Set-Cookie"),
	}
}

func get(t *testing.T, path, token string) reply {
	t.Helper()

	return send(t, request{method: http.MethodGet, path: path, token: token})
}

func post(t *testing.T, path string, body []byte, token string) reply {
	t.Helper()

	return send(t, request{method: http.MethodPost, path: path, body: body, token: token})
}

func patch(t *testing.T, path string, body []byte, token string) reply {
	t.Helper()

	return send(t, request{method: http.MethodPatch, path: path, body: body, token: token})
}

func del(t *testing.T, path, token string) reply {
	t.Helper()

	return send(t, request{method: http.MethodDelete, path: path, token: token})
}

func (r reply) session() string {
	for _, line := range r.setCookies {
		if value, ok := strings.CutPrefix(line, cookieName+"="); ok {
			token, _, _ := strings.Cut(value, ";")

			return token
		}
	}

	return ""
}

func (r reply) errorCode() string {
	var parsed struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}

	err := json.Unmarshal([]byte(r.body), &parsed)
	if err != nil {
		return ""
	}

	return parsed.Error.Code
}

func (r reply) expect(t *testing.T, what string, status int, code string) {
	t.Helper()

	if r.status != status || (code != "" && r.errorCode() != code) {
		t.Errorf("%s = %d %s, want %d %s", what, r.status, r.body, status, code)
	}
}

// ---- the software passkey ---------------------------------------------------

// passkey is a software passkey that registers and signs through the real endpoints.
type passkey struct {
	priv   *ecdsa.PrivateKey
	credID []byte
	handle []byte
	userID string
}

type creationOptions struct {
	PublicKey struct {
		RP struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"user"`
		ExcludeCredentials []struct {
			ID string `json:"id"`
		} `json:"excludeCredentials"`
		Challenge        string `json:"challenge"`
		PubKeyCredParams []struct {
			Alg int `json:"alg"`
		} `json:"pubKeyCredParams"`
		Attestation string `json:"attestation"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge        string   `json:"challenge"`
		RPID             string   `json:"rpId"`
		UserVerification string   `json:"userVerification"`
		Timeout          int64    `json:"timeout"`
		AllowCredentials []string `json:"allowCredentials"`
	} `json:"publicKey"`
}

// authenticator builds registration responses; the override fields let a test
// send what no honest authenticator would.
type authenticator struct {
	rpID   string
	origin string
	credID []byte
	// flags default to UP | UV | AT.
	flags      byte
	transports []string

	// priv is generated when nil.
	priv *ecdsa.PrivateKey
	// cose replaces the credential public key.
	cose []byte
	// object replaces the canonical "none" attestation object.
	object func(authData []byte) []byte
	// clientData replaces the browser's clientDataJSON serialization.
	clientData func(challenge string) []byte
	// credIDLen overrides the credential id length written into authData.
	credIDLen *uint16
}

func newAuthenticator() authenticator {
	return authenticator{
		rpID: rpID, origin: target.origin, credID: randomBytes(32),
		flags: flagUP | flagUV | flagAT, transports: []string{transportInternal},
	}
}

const (
	flagUP byte = 0x01
	flagUV byte = 0x04
	flagAT byte = 0x40
)

func randomBytes(n int) []byte {
	out := make([]byte, n)

	_, err := rand.Read(out)
	if err != nil {
		panic(err) // crypto/rand does not fail
	}

	return out
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}

	return key
}

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()

	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return out
}

func mustCBOR(t *testing.T, v any) []byte {
	t.Helper()

	enc, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		t.Fatalf("cbor mode: %v", err)
	}

	out, err := enc.Marshal(v)
	if err != nil {
		t.Fatalf("cbor: %v", err)
	}

	return out
}

func coseES256(t *testing.T, x, y []byte) []byte {
	t.Helper()

	return mustCBOR(t, map[int64]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
}

// finishBody builds the register finish body answering options, with testEmail.
func (a authenticator) finishBody(t *testing.T, options creationOptions, code, name string) []byte {
	t.Helper()

	return a.finishBodyFor(t, options, code, name, testEmail)
}

func (a authenticator) finishBodyFor(t *testing.T, options creationOptions, code, name, email string) []byte {
	t.Helper()

	return a.finishBodyForOrg(t, options, code, name, email, "")
}

// finishBodyForOrg leaves orgName out when it is "".
func (a authenticator) finishBodyForOrg(
	t *testing.T, options creationOptions, code, name, email, orgName string,
) []byte {
	t.Helper()

	body := map[string]any{
		memberInvitationCode: code,
		memberName:           name,
		memberEmail:          email,
		memberCredential:     a.creationCredential(t, options),
	}

	if orgName != "" {
		body[memberOrgName] = orgName
	}

	return mustJSON(t, body)
}

func (a authenticator) creationCredential(t *testing.T, options creationOptions) map[string]any {
	t.Helper()

	clientData := mustJSON(t, map[string]any{
		memberType: typeCreate, memberChallenge: options.PublicKey.Challenge,
		memberOrigin: a.origin, memberCrossOrigin: false,
	})
	if a.clientData != nil {
		clientData = a.clientData(options.PublicKey.Challenge)
	}

	id := b64(a.credID)

	return map[string]any{
		"id": id, "rawId": id, memberType: "public-key",
		"response": map[string]any{
			memberClientData:    b64(clientData),
			"attestationObject": b64(a.attestationObject(t)),
			"transports":        a.transports,
		},
	}
}

func (a authenticator) attestationObject(t *testing.T) []byte {
	t.Helper()

	key := a.priv
	if key == nil {
		key = newKey(t)
	}

	cose := coseES256(t, key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32)))
	if a.cose != nil {
		cose = a.cose
	}

	hash := sha256.Sum256([]byte(a.rpID))

	idLen := uint16(min(len(a.credID), 1023))
	if a.credIDLen != nil {
		idLen = *a.credIDLen
	}

	authData := append([]byte(nil), hash[:]...)
	authData = append(authData, a.flags)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	authData = binary.BigEndian.AppendUint16(authData, idLen)
	authData = append(authData, a.credID...)
	authData = append(authData, cose...)

	if a.object != nil {
		return a.object(authData)
	}

	return mustCBOR(t, map[string]any{
		memberFmt: formatNone, memberAttStmt: map[string]any{}, memberAuthDataBytes: authData,
	})
}

func beginRegistration(t *testing.T, code, name string) reply {
	t.Helper()

	return beginRegistrationFor(t, code, name, testEmail)
}

func beginRegistrationFor(t *testing.T, code, name, email string) reply {
	t.Helper()

	return beginRegistrationForOrg(t, code, name, email, "")
}

func beginRegistrationForOrg(t *testing.T, code, name, email, orgName string) reply {
	t.Helper()

	body := map[string]string{memberInvitationCode: code, memberName: name, memberEmail: email}
	if orgName != "" {
		body[memberOrgName] = orgName
	}

	return post(t, pathRegisterBegin, mustJSON(t, body), "")
}

func mustBeginRegistration(t *testing.T, code, name string) creationOptions {
	t.Helper()

	return mustBeginRegistrationFor(t, code, name, testEmail)
}

func mustBeginRegistrationFor(t *testing.T, code, name, email string) creationOptions {
	t.Helper()

	return mustBeginRegistrationForOrg(t, code, name, email, "")
}

func mustBeginRegistrationForOrg(t *testing.T, code, name, email, orgName string) creationOptions {
	t.Helper()

	got := beginRegistrationForOrg(t, code, name, email, orgName)
	if got.status != http.StatusOK {
		t.Fatalf("register begin = %d %s, want 200", got.status, got.body)
	}

	var options creationOptions

	err := json.Unmarshal([]byte(got.body), &options)
	if err != nil {
		t.Fatalf("parse register begin: %v\n%s", err, got.body)
	}

	return options
}

type registered struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
}

// registerWith registers a passkey with the first-run invitation code.
func registerWith(t *testing.T, name string) passkey {
	t.Helper()

	return registerWithCode(t, firstRunSecret, name)
}

// registerWithCode registers a passkey with an invitation code.
func registerWithCode(t *testing.T, code, name string) passkey {
	t.Helper()

	return registerWithOrgName(t, code, name, "")
}

func registerWithOrgName(t *testing.T, code, name, orgName string) passkey {
	t.Helper()

	options := mustBeginRegistrationForOrg(t, code, name, testEmail, orgName)
	auth := newAuthenticator()
	auth.priv = newKey(t)

	got := post(t, pathRegisterEnd, auth.finishBodyForOrg(t, options, code, name, testEmail, orgName), "")
	if got.status != http.StatusCreated {
		t.Fatalf("register finish = %d %s, want 201", got.status, got.body)
	}

	var out registered

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil {
		t.Fatalf("parse register finish: %v\n%s", err, got.body)
	}

	handle, err := base64.RawURLEncoding.DecodeString(options.PublicKey.User.ID)
	if err != nil {
		t.Fatalf("user handle: %v", err)
	}

	return passkey{priv: auth.priv, credID: auth.credID, handle: handle, userID: out.UserID}
}

// newAdmin resets the deployment and registers its first administrator.
func newAdmin(t *testing.T) passkey {
	t.Helper()

	reset(t)

	got := post(t, pathFirstRun, nil, "")
	okStatus := got.status == http.StatusCreated || got.status == http.StatusOK
	if !okStatus || !strings.Contains(got.body, "invitation_pending") {
		t.Fatalf("first run = %d %s, want 201/200 pending", got.status, got.body)
	}

	return registerWith(t, "Admin")
}

// ---- assertions ------------------------------------------------------------

// assertion is what an authenticator signs for a login; the fields let a test
// send what no honest authenticator would.
type assertion struct {
	pk     passkey
	rpID   string
	origin string
	flags  byte
	handle []byte
	// challenge replaces the one echoed in clientDataJSON.
	challenge []byte
	// key signs the assertion; the passkey's own when nil.
	key *ecdsa.PrivateKey
	// typ defaults to webauthn.get.
	typ string
}

func (pk passkey) assertion() assertion {
	return assertion{pk: pk, rpID: rpID, origin: target.origin, flags: flagUP | flagUV, handle: pk.handle}
}

// signedLogin is kept in parts so a test can change any of them after signing.
type signedLogin struct {
	pk       passkey
	client   []byte
	authData []byte
	sig      []byte
}

func (a assertion) authDataPrefix() []byte {
	hash := sha256.Sum256([]byte(a.rpID))

	out := append([]byte(nil), hash[:]...)
	out = append(out, a.flags)

	return binary.BigEndian.AppendUint32(out, 0)
}

func (a assertion) clientDataFor(t *testing.T, options requestOptions) []byte {
	t.Helper()

	challenge := a.challenge
	if challenge == nil {
		var err error

		challenge, err = base64.RawURLEncoding.DecodeString(options.PublicKey.Challenge)
		if err != nil {
			t.Fatalf("challenge: %v", err)
		}
	}

	typ := a.typ
	if typ == "" {
		typ = typeGet
	}

	return mustJSON(t, map[string]any{
		memberType: typ, memberChallenge: b64(challenge), memberOrigin: a.origin, memberCrossOrigin: false,
	})
}

// sign answers options, signing over client or the default clientDataJSON when nil.
func (a assertion) sign(t *testing.T, options requestOptions, client []byte) signedLogin {
	t.Helper()

	if client == nil {
		client = a.clientDataFor(t, options)
	}

	authData := a.authDataPrefix()
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(authData), clientHash[:]...))

	key := a.key
	if key == nil {
		key = a.pk.priv
	}

	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	return signedLogin{pk: a.pk, client: client, authData: authData, sig: sig}
}

func (s signedLogin) body(t *testing.T, extra map[string]any) []byte {
	t.Helper()

	id := b64(s.pk.credID)
	members := map[string]any{
		"id": id, "rawId": id, memberType: "public-key",
		"response": map[string]any{
			memberClientData: b64(s.client),
			memberAuthData:   b64(s.authData),
			memberSignature:  b64(s.sig),
			memberUserHandle: b64(s.pk.handle),
		},
	}

	maps.Copy(members, extra)

	return mustJSON(t, members)
}

func (s signedLogin) withSig(sig []byte) signedLogin {
	s.sig = sig

	return s
}

func beginLogin(t *testing.T) requestOptions {
	t.Helper()

	got := post(t, pathLoginBegin, nil, "")
	if got.status != http.StatusOK {
		t.Fatalf("login begin = %d %s, want 200", got.status, got.body)
	}

	var options requestOptions

	err := json.Unmarshal([]byte(got.body), &options)
	if err != nil {
		t.Fatalf("parse login begin: %v\n%s", err, got.body)
	}

	return options
}

func login(t *testing.T, pk passkey) string {
	t.Helper()

	got := post(t, pathLoginEnd, pk.assertion().sign(t, beginLogin(t), nil).body(t, nil), "")
	if got.status != http.StatusOK {
		t.Fatalf("login finish = %d %s, want 200", got.status, got.body)
	}

	token := got.session()
	if token == "" {
		t.Fatalf("login set no session cookie: %v", got.setCookies)
	}

	remember(token, pk)

	return token
}

// ---- secrets ----------------------------------------------------------------

// Tokens are defined here independently of the Worker's code, so what it issues
// is checked against this definition. See docs/secrets_design.md.
const (
	tokenBodyBytes = 32
	tokenBodyLen   = 43

	tagInvitation = "inv"
	tagSession    = "ses"
	tagAPIKey     = "key"

	kindInvitation = "invitation"
	kindRecovery   = "recovery"
	kindSession    = "session"
	kindAPIKey     = "api_key"

	kindOAuthGrant  = "oauth_grant"
	kindOAuthAccess = "oauth_access"
)

func tokenPrefix(tag string) string { return "susu_" + tag + "_" }

func newToken(tag string) string {
	return tokenPrefix(tag) + b64(randomBytes(tokenBodyBytes))
}

// tokenHash is what the Worker stores: SHA-256 of the whole token, prefix included.
func tokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))

	return sum[:]
}

func kindTable(kind string) string {
	switch kind {
	case kindInvitation:
		return tableInvitations
	case kindRecovery:
		return tableRecoveryTokens
	case kindSession:
		return tableSessions
	case kindAPIKey:
		return tableKeys
	case kindOAuthGrant:
		return tableOAuthGrants
	case kindOAuthAccess:
		return tableOAuthAccess
	default:
		panic("unknown secret kind " + kind)
	}
}

// secretRow is a row of the secrets table, found by the token that hashes to it.
type secretRow struct {
	// found is false when no secret has the token's hash; nothing else is set.
	found bool
	id    string
	kind  string
	// expiresAt, createdAt, revokedAt are Unix seconds.
	expiresAt int64
	createdAt int64
	revoked   bool
	revokedAt int64
	// kindRow is whether the kind's own table has a row under the same id.
	kindRow bool
}

func secretOf(t *testing.T, token string) secretRow {
	t.Helper()

	cells, ok := firstRow(t,
		"SELECT id, kind, expires_at, ifnull(revoked_at, 'NULL'), created_at FROM secrets WHERE hash = ?",
		tokenHash(token))
	if !ok {
		return secretRow{}
	}

	out := secretRow{
		found: true, id: cells[0], kind: cells[1], expiresAt: parseInt(t, cells[2]), createdAt: parseInt(t, cells[4]),
	}

	if cells[3] != "NULL" {
		out.revoked, out.revokedAt = true, parseInt(t, cells[3])
	}

	out.kindRow = count(t, kindTable(out.kind)+" WHERE id = ?", out.id) == "1"

	return out
}

func mustSecretOf(t *testing.T, token string) secretRow {
	t.Helper()

	got := secretOf(t, token)
	if !got.found {
		t.Fatalf("no secret is stored under the hash of %.16s...", token)
	}

	return got
}

func idOfToken(t *testing.T, token string) string {
	t.Helper()

	return mustSecretOf(t, token).id
}

// expectToken fails unless token is its tag's prefix and 43 canonical base64url characters.
func expectToken(t *testing.T, token, tag string) {
	t.Helper()

	body, ok := strings.CutPrefix(token, tokenPrefix(tag))
	if !ok || len(body) != tokenBodyLen {
		t.Errorf("token %.20q... is not %s and %d characters", token, tokenPrefix(tag), tokenBodyLen)

		return
	}

	raw, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil || len(raw) != tokenBodyBytes {
		t.Errorf("token body %q is not canonical base64url of %d bytes: %v", body, tokenBodyBytes, err)
	}
}

// expectStoredNowhere fails if any column holds a token, its body, or the bytes
// the body encodes.
func expectStoredNowhere(t *testing.T, tokens ...string) {
	t.Helper()

	needles := make([]string, 0, 3*len(tokens))

	for _, token := range tokens {
		_, body, _ := strings.Cut(strings.TrimPrefix(token, "susu_"), "_")
		raw, _ := base64.RawURLEncoding.DecodeString(body)

		needles = append(needles, token, body, string(raw))
	}

	for _, column := range columnsHolding(t, needles...) {
		t.Errorf("%s holds a token in the clear", column)
	}
}

// expectNoOrphanSecrets catches a batch that wrote a secret and lost the rest.
func expectNoOrphanSecrets(t *testing.T) {
	t.Helper()

	kinds := []string{kindInvitation, kindRecovery, kindSession, kindAPIKey, kindOAuthGrant, kindOAuthAccess}

	for _, kind := range kinds {
		expectCount(t, "secrets WHERE kind = ? AND id NOT IN (SELECT id FROM "+kindTable(kind)+")", "0", kind)
	}

	expectCount(t, "secrets WHERE kind NOT IN (?, ?, ?, ?, ?, ?)", "0",
		kindInvitation, kindRecovery, kindSession, kindAPIKey, kindOAuthGrant, kindOAuthAccess)
}

func parseInt(t *testing.T, text string) int64 {
	t.Helper()

	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		t.Fatalf("not an integer: %q", text)
	}

	return n
}

// ---- state builders (seeds) -------------------------------------------------

// Deterministic ids for seeded rows, UUIDv7-shaped as the schema's CHECK requires.
const (
	idInvitationA = "00000000-0000-7000-8000-00000000a001"
	idInvitationB = "00000000-0000-7000-8000-00000000a002"
	idUserB       = "00000000-0000-7000-8000-00000000b001"
	idUserC       = "00000000-0000-7000-8000-00000000b002"
	idAgentA      = "00000000-0000-7000-8000-00000000d001"
	idAgentB      = "00000000-0000-7000-8000-00000000d002"

	idMissing = "00000000-0000-7000-8000-00000000ffff"
)

// idN returns the n-th id of a family; prefix is the family's 4 hex digits.
func idN(prefix string, n int) string {
	const digits = "0123456789abcdef"

	suffix := []byte("000000000000")

	for pos := len(suffix) - 1; n > 0 && pos >= 0; pos-- {
		suffix[pos] = digits[n%16]
		n /= 16
	}

	return "00000000-0000-7000-8000-" + prefix + string(suffix[4:])
}

// Joins for counting rows by state; qualify id and kind (k.id, s.id).
const (
	keyRows = "api_keys k JOIN secrets s ON s.id = k.id"

	// ownedSecrets covers everything a user holds, with the owner as user_id.
	ownedSecrets = "secrets s JOIN (SELECT id, user_id FROM sessions UNION ALL SELECT id, user_id FROM api_keys " +
		"UNION ALL SELECT id, user_id FROM oauth_grants " +
		"UNION ALL SELECT t.id, g.user_id FROM oauth_access_tokens t JOIN oauth_grants g ON g.id = t.grant_id) o " +
		"ON o.id = s.id"
)

const seedLifetime = 24 * 60 * 60

// seedSecret inserts the secret row only; the kind's own row is the caller's.
func seedSecret(t *testing.T, id, kind, token string) {
	t.Helper()

	seedAll(t, secretStatement(id, kind, token))
}

func secretStatement(id, kind, token string) statement {
	return sqlStmt("INSERT INTO secrets (id, kind, hash, expires_at, created_at) "+
		"VALUES (?, ?, ?, strftime('%s','now') + ?, strftime('%s','now'))", id, kind, tokenHash(token), seedLifetime)
}

// seedInvitation inserts an invitation of type 'e2e_invite', which registration
// can never redeem, and returns its token.
func seedInvitation(t *testing.T, id string, numInvites int) string {
	t.Helper()

	token := newToken(tagInvitation)

	seedAll(t, secretStatement(id, kindInvitation, token),
		sqlStmt("INSERT INTO invitations (id, type, label, num_invites) VALUES (?, 'e2e_invite', 'seeded', ?)",
			id, numInvites))

	return token
}

func seedUsers(t *testing.T, invitation string, n int) {
	t.Helper()

	for i := range n {
		seedAccount(t, "INSERT INTO users (id, user_handle, role, created_at) "+
			"VALUES (?, randomblob(16), 'e2e_none', strftime('%s','now'))", idN("0b00", i+1))
	}

	if invitation != "" && n > 0 {
		seed(t, "UPDATE invitations SET uses = uses + ? WHERE id = ?", n, invitation)
	}
}

// seedUser inserts an account with its own organization.
func seedUser(t *testing.T, id, role string) {
	t.Helper()

	seedAccount(t, "INSERT INTO users (id, user_handle, role, name, created_at) "+
		"VALUES (?, randomblob(16), ?, 'seeded', strftime('%s','now'))",
		id, role)
}

// seedUserOwn is seedUser with an own organization id that differs from the account's.
func seedUserOwn(t *testing.T, id, role, org string) {
	t.Helper()

	seedAccountIn(t, org, "INSERT INTO users (id, user_handle, role, name, created_at) "+
		"VALUES (?, randomblob(16), ?, 'seeded', strftime('%s','now'))",
		id, role)
}

const insertUserIn = "INSERT INTO users (id, user_handle, role, name, org_id, created_at) " +
	"VALUES (?, randomblob(16), ?, 'seeded', ?, strftime('%s','now'))"

func seedUserIn(t *testing.T, id, role, org string) {
	t.Helper()

	seed(t, insertUserIn, id, role, org)
}

// seedUserWithOrg inserts an account and the organization it created and belongs to.
func seedUserWithOrg(t *testing.T, id, role, org, name string) {
	t.Helper()

	seedAll(t,
		sqlStmt("INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', ?, ?, 1700000000)",
			org, name, id),
		sqlStmt(insertUserIn, id, role, org))
}

// allAppScopes is every scope the App resource owns. Introspection reports only
// the app scopes the agent holds, so seeded agents hold them all by default.
const allAppScopes = `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`

func seedAgent(t *testing.T, id, owner, name string) {
	t.Helper()

	seedAll(t, agentStatement(id, owner, name))
}

func agentStatement(id, owner, name string) statement {
	return sqlStmt("INSERT INTO agents (id, user_id, name, scopes, app_scopes, created_at) "+
		"VALUES (?, ?, ?, '[\"default:agent\"]', ?, strftime('%s','now'))", id, owner, name, allAppScopes)
}

const agentScope = `["default:agent"]`

// seedAPIKey inserts an API key and returns its token; agent "" makes the user's own key.
func seedAPIKey(t *testing.T, id, owner, agent string) string {
	t.Helper()

	token := newToken(tagAPIKey)
	seedAll(t, apiKeyStatements(id, owner, agent, token)...)

	return token
}

func apiKeyStatements(id, owner, agent, token string) []statement {
	var agentID any
	if agent != "" {
		agentID = agent
	}

	return []statement{secretStatement(id, kindAPIKey, token),
		sqlStmt("INSERT INTO api_keys (id, user_id, agent_id, name, scope) VALUES (?, ?, ?, 'seeded', ?)",
			id, owner, agentID, agentScope)}
}

// seedSession inserts a session on a passkey of its own and returns its token.
func seedSession(t *testing.T, id, user string) string {
	t.Helper()

	token := newToken(tagSession)

	seedAll(t,
		sqlStmt("INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) "+
			"VALUES (?, randomblob(32), ?, randomblob(77), 0, '{}', strftime('%s','now'))", id, user),
		secretStatement(id, kindSession, token),
		sqlStmt("INSERT INTO sessions (id, user_id, credential_id, granted_from) "+
			"VALUES (?, ?, ?, randomblob(32))", id, user, id))

	return token
}

func setRole(t *testing.T, id, role string) {
	t.Helper()

	seed(t, "UPDATE users SET role = ? WHERE id = ?", role, id)
}

// ---- OAuth ------------------------------------------------------------------

const (
	pathOAuthAuthorize  = "/oauth/authorize"
	pathOAuthToken      = "/oauth/token"
	pathOAuthRevoke     = "/oauth/revoke"
	pathOAuthIntrospect = "/oauth/introspect"
	pathOAuthRequest    = "/api/oauth/request"
	pathOAuthConsent    = "/api/oauth/consent"
	pathGrant           = "/api/grant"
	pathJWKS            = "/.well-known/jwks.json"
	pathOAuthMetadata   = "/.well-known/oauth-authorization-server"
	pathOpenIDConfig    = "/.well-known/openid-configuration"

	formType = "application/x-www-form-urlencoded"

	// oauthResource is the App resource of the development table, which the
	// Worker selects because its API_ORIGIN is http://localhost.
	oauthResource     = "http://localhost:9894"
	oauthAuthResource = "http://localhost:8787"
	// oauthScopes is what the tests ask for; oauthDefaultScopes is what a request
	// naming none is granted.
	oauthScopes        = "mcp:read mcp:write openid"
	oauthDefaultScopes = "pages:read pages:write"

	tagOAuthCode    = "code"
	tagOAuthRefresh = "rt"
	tagOAuthAccess  = "at"

	oauthClientName = "E2E Client"

	paramClientID     = "client_id"
	paramCode         = "code"
	paramNonce        = "nonce"
	paramResource     = "resource"
	paramScope        = "scope"
	paramRedirectURI  = "redirect_uri"
	paramGrantType    = "grant_type"
	grantTypeCode     = "authorization_code"
	paramToken        = "token"
	paramRefreshToken = "refresh_token"
	hdrContentType    = "Content-Type"
	authMethodNone    = "none"
	memberClientName  = "client_name"
	memberAuthMethod  = "token_endpoint_auth_method"
	memberRedirects   = "redirect_uris"
	responseTypeCode  = "code"
)

// Token lifetimes restated here so a change is a visible test change.
const (
	oauthAccessSeconds  = 15 * 60
	oauthRefreshSeconds = 30 * 24 * 60 * 60
	oauthCodeSeconds    = 60
	oauthIDTokenSeconds = 5 * 60
)

// oauthClient is a public OAuth client: a server of its own client metadata
// document (CIMD) at http://localhost:<port>/client.json, with a loopback redirect URI.
type oauthClient struct {
	// id is the client_id, the URL of the document.
	id       string
	redirect string
	name     string

	server *httptest.Server
	hits   atomic.Int64

	mu sync.Mutex
	// serve, when set, replaces the default document answer.
	serve    http.HandlerFunc
	requests []*http.Request
}

func newOAuthClient(t *testing.T) *oauthClient {
	t.Helper()

	client := &oauthClient{name: oauthClientName}

	client.server = httptest.NewServer(http.HandlerFunc(client.handle))
	t.Cleanup(func() {
		client.server.CloseClientConnections()
		client.server.Close()
	})

	_, port, err := net.SplitHostPort(client.server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("client address: %v", err)
	}

	client.id = "http://" + rpID + ":" + port + "/client.json"
	client.redirect = "http://127.0.0.1:" + port + "/callback"

	return client
}

func (c *oauthClient) handle(w http.ResponseWriter, r *http.Request) {
	c.hits.Add(1)

	c.mu.Lock()
	serve := c.serve
	c.requests = append(c.requests, r.Clone(r.Context()))
	c.mu.Unlock()

	if serve != nil {
		serve(w, r)

		return
	}

	w.Header().Set("Content-Type", jsonType)
	_, _ = w.Write(c.document())
}

func (c *oauthClient) seen() []*http.Request {
	c.mu.Lock()
	defer c.mu.Unlock()

	return slices.Clone(c.requests)
}

func (c *oauthClient) servesWith(serve http.HandlerFunc) {
	c.mu.Lock()
	c.serve = serve
	c.mu.Unlock()
}

func (c *oauthClient) document() []byte {
	out, err := json.Marshal(map[string]any{
		paramClientID: c.id, memberClientName: c.name, memberRedirects: []string{c.redirect},
		memberAuthMethod: authMethodNone,
	})
	if err != nil {
		panic(err) // a map of strings always encodes
	}

	return out
}

type pkce struct {
	verifier  string
	challenge string
}

func newPKCE() pkce {
	verifier := b64(randomBytes(tokenBodyBytes))
	sum := sha256.Sum256([]byte(verifier))

	return pkce{verifier: verifier, challenge: b64(sum[:])}
}

// authorizeQuery is a valid authorization request; a test changes the values it is about.
func (c *oauthClient) authorizeQuery(p pkce) url.Values {
	return url.Values{
		"response_type": {responseTypeCode}, paramClientID: {c.id}, paramRedirectURI: {c.redirect},
		"code_challenge": {p.challenge}, "code_challenge_method": {"S256"},
		"state": {"state-" + b64(randomBytes(6))}, paramNonce: {"nonce-" + b64(randomBytes(6))},
		paramResource: {oauthResource}, paramScope: {oauthScopes},
	}
}

func authorize(t *testing.T, query url.Values) reply {
	t.Helper()

	return send(t, request{path: pathOAuthAuthorize + "?" + query.Encode(), keepRedirect: true})
}

func (r reply) location() string { return r.header.Get("Location") }

func (r reply) locationURL(t *testing.T) *url.URL {
	t.Helper()

	parsed, err := url.Parse(r.location())
	if err != nil {
		t.Fatalf("Location %q: %v", r.location(), err)
	}

	return parsed
}

// pendingOf returns the sealed request of an acceptable authorize reply, failing on anything else.
func pendingOf(t *testing.T, got reply) string {
	t.Helper()

	if got.status != http.StatusFound || !strings.HasPrefix(got.location(), target.origin+"/oauth/consent?request=") {
		t.Fatalf("authorize = %d Location %q body %q, want 302 to %s/oauth/consent", got.status, got.location(),
			got.body, target.origin)
	}

	return got.locationURL(t).Query().Get("request")
}

func consentBody(t *testing.T, pending string, approve bool, agent map[string]any) []byte {
	t.Helper()

	body := map[string]any{"request": pending, "approve": approve}
	if agent != nil {
		body["agent"] = agent
	}

	return mustJSON(t, body)
}

func consent(t *testing.T, token, pending string, approve bool, agent map[string]any) reply {
	t.Helper()

	return post(t, pathOAuthConsent, consentBody(t, pending, approve, agent), token)
}

// newAgentChoice approves with a new agent holding every app scope.
func newAgentChoice(name string) map[string]any {
	return newAgentChoiceWithApp(name, appScopeNames())
}

// newAgentChoiceWithApp sends no appScopes member when appScopes is nil.
func newAgentChoiceWithApp(name string, appScopes []string) map[string]any {
	agent := map[string]any{memberName: name}
	if appScopes != nil {
		agent[memberAppScopes] = appScopes
	}

	return map[string]any{memberNew: agent}
}

func appScopeNames() []string {
	return strings.Split(strings.Trim(strings.ReplaceAll(allAppScopes, `"`, ""), "[]"), ",")
}

func newAgentChoiceWith(name string, scopes []string) map[string]any {
	return map[string]any{memberNew: map[string]any{
		memberName: name, memberPicture: spriteCourier, memberScopes: scopes,
		memberAppScopes: appScopeNames(),
	}}
}

func agentChoiceID(id string) map[string]any { return map[string]any{"id": id} }

func consentRedirect(t *testing.T, got reply) *url.URL {
	t.Helper()

	var out struct {
		Redirect string `json:"redirect"`
	}

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil || out.Redirect == "" {
		t.Fatalf("consent = %d %s, want 200 with a redirect (%v)", got.status, got.body, err)
	}

	parsed, err := url.Parse(out.Redirect)
	if err != nil {
		t.Fatalf("redirect %q: %v", out.Redirect, err)
	}

	return parsed
}

type approved struct {
	client *oauthClient
	pkce   pkce
	query  url.Values
	code   string
}

// approve runs an authorization and approval and returns the client's code.
func approve(t *testing.T, c *oauthClient, session string, agent map[string]any) approved {
	t.Helper()

	return approveWith(t, c, session, agent, nil)
}

func approveWith(
	t *testing.T, c *oauthClient, session string, agent map[string]any, mutate func(url.Values),
) approved {
	t.Helper()

	p := newPKCE()
	query := c.authorizeQuery(p)

	if mutate != nil {
		mutate(query)
	}

	pending := pendingOf(t, authorize(t, query))

	redirect := consentRedirect(t, consent(t, session, pending, true, agent))
	code := redirect.Query().Get("code")
	expectToken(t, code, tagOAuthCode)

	return approved{client: c, pkce: p, query: query, code: code}
}

func postForm(t *testing.T, path string, values url.Values) reply {
	t.Helper()

	return postRaw(t, path, values.Encode())
}

// postRaw sends body to path as a form. Introspection, the one endpoint that authenticates
// its caller, is sent as the app client, in an Authorization header.
func postRaw(t *testing.T, path, body string) reply {
	t.Helper()

	headers := map[string]string{hdrContentType: formType}
	if path == pathOAuthIntrospect {
		headers["Authorization"] = basicOf(appAudience, appClientSecret)
	}

	return send(t, request{method: http.MethodPost, path: path, body: []byte(body), headers: headers})
}

// basicOf is the Authorization header of client_secret_basic for an id and a secret, each
// form-encoded before they are joined (RFC 6749 section 2.3.1).
func basicOf(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

func (a approved) codeForm() url.Values {
	return url.Values{
		paramGrantType: {grantTypeCode}, paramClientID: {a.client.id}, paramCode: {a.code},
		paramRedirectURI: {a.client.redirect}, "code_verifier": {a.pkce.verifier},
	}
}

func (a approved) exchange(t *testing.T) reply {
	t.Helper()

	return postForm(t, pathOAuthToken, a.codeForm())
}

//nolint:tagliatelle // RFC 6749 section 5.1 names these members
type tokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
}

func mustTokens(t *testing.T, got reply) tokens {
	t.Helper()

	var out tokens

	if got.status != http.StatusOK {
		t.Fatalf("token = %d %s, want 200", got.status, got.body)
	}

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil {
		t.Fatalf("parse token response: %v\n%s", err, got.body)
	}

	return out
}

func (a approved) mustExchange(t *testing.T) tokens {
	t.Helper()

	return mustTokens(t, a.exchange(t))
}

func (a approved) refreshForm(refresh string) url.Values {
	return url.Values{paramGrantType: {paramRefreshToken}, paramClientID: {a.client.id}, paramRefreshToken: {refresh}}
}

func (a approved) refresh(t *testing.T, refresh string) reply {
	t.Helper()

	return postForm(t, pathOAuthToken, a.refreshForm(refresh))
}

// actor is the actor claim of an ID token and an introspection answer.
type actor struct {
	Sub string `json:"sub"`
}

//nolint:tagliatelle // RFC 7662 section 2.2 names these members
type introspection struct {
	Active    bool     `json:"active"`
	Scope     string   `json:"scope"`
	ClientID  string   `json:"client_id"`
	TokenType string   `json:"token_type"`
	Exp       int64    `json:"exp"`
	Iat       int64    `json:"iat"`
	Sub       string   `json:"sub"`
	Act       actor    `json:"act"`
	Aud       string   `json:"aud"`
	Iss       string   `json:"iss"`
	Oid       string   `json:"oid"`
	Roles     []string `json:"roles"`
}

const inactiveAnswer = `{"active":false}`

// introspectForm is the body of an introspection request; the app authenticates in the
// Authorization header (postRaw adds it), and the audience is the caller's, so there is no
// resource.
func introspectForm(token string) url.Values {
	return url.Values{paramToken: {token}}
}

// introspect expects a 200 and returns the decoded answer and the raw body.
func introspect(t *testing.T, token string) (introspection, string) {
	t.Helper()

	got := postForm(t, pathOAuthIntrospect, introspectForm(token))
	if got.status != http.StatusOK {
		t.Fatalf("introspect = %d %s, want 200", got.status, got.body)
	}

	var out introspection

	err := json.Unmarshal([]byte(got.body), &out)
	if err != nil {
		t.Fatalf("parse introspection: %v\n%s", err, got.body)
	}

	return out, got.body
}

// expectInactive requires exactly {"active":false}: an inactive answer must say nothing more.
func expectInactive(t *testing.T, what, token string) {
	t.Helper()

	_, body := introspect(t, token)
	if strings.TrimSpace(body) != inactiveAnswer {
		t.Errorf("%s: introspection = %s, want {\"active\":false}", what, body)
	}
}

func (r reply) oauthError() string {
	var parsed struct {
		Error string `json:"error"`
	}

	err := json.Unmarshal([]byte(r.body), &parsed)
	if err != nil {
		return ""
	}

	return parsed.Error
}

func (r reply) expectOAuth(t *testing.T, what string, status int, code string) {
	t.Helper()

	if r.status != status || r.oauthError() != code {
		t.Errorf("%s = %d %s, want %d %s", what, r.status, r.body, status, code)
	}
}

type oauthHolder struct {
	pk      passkey
	session string
	userID  string
}

func newOAuthHolder(t *testing.T) oauthHolder {
	t.Helper()

	pk := newAdmin(t)

	return oauthHolder{pk: pk, session: login(t, pk), userID: pk.userID}
}

func secondUser(t *testing.T) (string, string) {
	t.Helper()

	seedUser(t, idUserB, roleMember)

	return idUserB, seedSession(t, idN("5e00", 1), idUserB)
}
