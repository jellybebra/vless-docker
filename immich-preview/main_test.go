package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) *immichServer {
	t.Helper()
	dir := t.TempDir()
	webRoot := filepath.Join(dir, "www")

	mustWrite := func(rel, content string) {
		p := filepath.Join(webRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("index.html", "<!doctype html><html><body>Immich</body></html>")
	mustWrite("robots.txt", "User-agent: *\nDisallow: /\n")
	mustWrite("service-worker.js", "self.addEventListener('install', () => {});")
	mustWrite(".csp.json", `{"script-src":[]}`)
	mustWrite(".well-known/security.txt", "Contact: mailto:security@immich.app\n")
	mustWrite("_app/immutable/entry/app.js", "console.log('immich');")
	mustWrite("_app/immutable/entry/app.js.br", "fake-brotli-bytes")

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("console.log('immich');"))
	_ = gw.Close()
	mustWrite("_app/immutable/entry/app.js.gz", gzBuf.String())

	mf := manifest{
		Headers: map[string]string{
			"Content-Security-Policy":   "default-src 'self'",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "SAMEORIGIN",
			"Referrer-Policy":           "same-origin",
			"Strict-Transport-Security": "max-age=31536000",
		},
		UploadLimits: "min-size=1, max-age=259200",
		Payloads: map[string]json.RawMessage{
			"wellKnownImmich":      json.RawMessage(`{"api":{"endpoint":"/api"}}`),
			"serverPing":           json.RawMessage(`{"res":"pong"}`),
			"serverVersion":        json.RawMessage(`{"major":4,"minor":0,"patch":1,"prerelease":null,"featureLevel":5}`),
			"serverVersionHistory": json.RawMessage(`[{"id":"00000000-0000-4000-8000-000000000001","createdAt":"2026-12-22T20:42:08.318Z","version":"4.0.1"}]`),
			"serverConfig":         json.RawMessage(`{"loginPageMessage":"","isInitialized":true,"isOnboarded":true,"maintenanceMode":false,"trashDays":30,"userDeleteDelay":7}`),
			"serverFeatures":       json.RawMessage(`{"passwordLogin":true,"oauth":false,"smartSearch":true}`),
			"serverMediaTypes":     json.RawMessage(`{"video":[".mp4"],"image":[".jpg"],"sidecar":[".xmp"]}`),
			"publicConfig":         json.RawMessage(`{"passwordLogin":{"enabled":true},"passkey":{"enabled":true},"oauth":{"enabled":false},"server":{"loginPageMessage":""}}`),
			"publicConfigDefaults": json.RawMessage(`{"passwordLogin":{"enabled":true},"passkey":{"enabled":true},"oauth":{"enabled":false},"server":{"loginPageMessage":""}}`),
			"maintenanceStatus":    json.RawMessage(`{"active":false,"action":"end"}`),
		},
		AuthRoutes: []routeSpec{
			{Method: "GET", Path: "/api/users/me"},
			{Method: "GET", Path: "/api/users/me/preferences"},
			{Method: "GET", Path: "/api/config"},
			{Method: "GET", Path: "/api/server/about"},
			{Method: "GET", Path: "/api/assets/:id"},
			{Method: "POST", Path: "/api/auth/validateToken"},
			{Method: "POST", Path: "/api/auth/logout"},
			{Method: "POST", Path: "/api/uploads"},
		},
	}

	mfBytes, err := json.Marshal(mf)
	if err != nil {
		t.Fatal(err)
	}
	mfPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(mfPath, mfBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	srv, err := loadServer(webRoot, mfPath)
	if err != nil {
		t.Fatal(err)
	}
	srv.loginDelay = 0
	srv.loginJitter = 0
	return srv
}

func doReq(t *testing.T, h http.Handler, method, target string, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPublicEndpointsAndHeaders(t *testing.T) {
	srv := newTestServer(t)

	for _, tc := range []struct {
		path   string
		substr string
	}{
		{"/.well-known/immich", `"/api"`},
		{"/api/server/ping", `"pong"`},
		{"/api/server/version", `"featureLevel":5`},
		{"/api/server/version-history", `"4.0.1"`},
		{"/api/server/config", `"loginPageMessage":""`},
		{"/api/server/features", `"passwordLogin":true`},
		{"/api/server/media-types", `".jpg"`},
		{"/api/public/config", `"enabled":true`},
		{"/api/public/config/defaults", `"enabled":true`},
		{"/api/admin/maintenance/status", `"active":false`},
	} {
		rec := doReq(t, srv, http.MethodGet, tc.path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d (%s)", tc.path, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("%s: unexpected content-type %q", tc.path, ct)
		}
		if !strings.Contains(rec.Body.String(), tc.substr) {
			t.Fatalf("%s: expected %q in %s", tc.path, tc.substr, rec.Body.String())
		}
		if rec.Header().Get("X-Correlation-ID") == "" {
			t.Fatalf("%s: missing X-Correlation-ID", tc.path)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: missing helmet header", tc.path)
		}
		if rec.Header().Get("X-Immich-Preview") != "" || rec.Header().Get("Server") != "" {
			t.Fatalf("%s: unexpected non-Immich header", tc.path)
		}
		// Check ETag 304 behavior.
		etag := rec.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("%s: missing ETag", tc.path)
		}
		rec304 := doReq(t, srv, http.MethodGet, tc.path, "", map[string]string{"If-None-Match": etag})
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("%s: expected 304 for matching ETag, got %d", tc.path, rec304.Code)
		}
	}

	// Well-known webauthn disabled by default -> 404.
	rec := doReq(t, srv, http.MethodGet, "/.well-known/webauthn", "", nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != `{"message":"Not Found"}` {
		t.Fatalf("webauthn: got %d %s", rec.Code, rec.Body.String())
	}

	// Custom CSS.
	rec = doReq(t, srv, http.MethodGet, "/custom.css", "", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/css; charset=utf-8" || rec.Body.Len() != 0 {
		t.Fatalf("custom.css: got %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// OPTIONS /api/uploads.
	rec = doReq(t, srv, http.MethodOptions, "/api/uploads", "", nil)
	if rec.Code != http.StatusOK ||
		rec.Header().Get("Accept-Patch") != "application/partial-upload" ||
		rec.Header().Get("Upload-Limit") != "min-size=1, max-age=259200" {
		t.Fatalf("OPTIONS /api/uploads: got %d headers=%v", rec.Code, rec.Header())
	}

	// OAuth mobile redirect.
	rec = doReq(t, srv, http.MethodGet, "/api/oauth/mobile-redirect?code=abc&state=123", "", nil)
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "app.immich:///oauth-callback?code=abc&state=123" {
		t.Fatalf("mobile-redirect: got %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestLoginValidationAndRejection(t *testing.T) {
	srv := newTestServer(t)

	// Empty body -> 400 validation failed.
	rec := doReq(t, srv, http.MethodPost, "/api/auth/login", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
	var valErr struct {
		Message string            `json:"message"`
		Errors  []validationIssue `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &valErr); err != nil {
		t.Fatal(err)
	}
	if valErr.Message != "Validation failed" || len(valErr.Errors) != 2 {
		t.Fatalf("unexpected validation payload: %+v", valErr)
	}

	// Invalid email and empty password -> 400 with format + too_small.
	rec = doReq(t, srv, http.MethodPost, "/api/auth/login", `{"email":"not-an-email","password":""}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"invalid_format"`) || !strings.Contains(rec.Body.String(), `"too_small"`) {
		t.Fatalf("expected email/password issues, got %d %s", rec.Code, rec.Body.String())
	}

	// Malformed JSON -> 400.
	rec = doReq(t, srv, http.MethodPost, "/api/auth/login", `{bad`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed json: got %d %s", rec.Code, rec.Body.String())
	}

	// Valid credentials format -> 401 Incorrect email or password (no statusCode/error keys).
	rec = doReq(t, srv, http.MethodPost, "/api/auth/login", `{"email":"user@example.com","password":"secret"}`, map[string]string{
		"Content-Type":     "application/json",
		"X-Correlation-ID": "trace-42",
	})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Incorrect email or password"}` {
		t.Fatalf("login reject: got %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Correlation-ID") != "trace-42" {
		t.Fatalf("expected echoed correlation id, got %q", rec.Header().Get("X-Correlation-ID"))
	}
}

func TestOtherPublicPostEndpoints(t *testing.T) {
	srv := newTestServer(t)

	// Setup-only endpoints.
	for _, p := range []string{"/api/auth/admin-sign-up", "/api/admin/database-backups/start-restore"} {
		rec := doReq(t, srv, http.MethodPost, p, `{}`, map[string]string{"Content-Type": "application/json"})
		if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"message":"Admin setup is not available"}` {
			t.Fatalf("%s: got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// Maintenance login.
	rec := doReq(t, srv, http.MethodPost, "/api/admin/maintenance/login", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"message":"Not in maintenance mode"}` {
		t.Fatalf("maintenance login: got %d %s", rec.Code, rec.Body.String())
	}

	// Auth exchange.
	verifier := strings.Repeat("a", 43)
	rec = doReq(t, srv, http.MethodPost, "/api/auth/exchange", `{"code":"abc","codeVerifier":"`+verifier+`"}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid code"}` {
		t.Fatalf("exchange: got %d %s", rec.Code, rec.Body.String())
	}

	// OAuth disabled endpoints.
	rec = doReq(t, srv, http.MethodPost, "/api/oauth/authorize", `{"redirectUri":"https://example.com/auth/login"}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"message":"OAuth is not enabled"}` {
		t.Fatalf("oauth authorize: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/oauth/callback", `{"url":"https://example.com/auth/login?code=1"}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"message":"OAuth is not enabled"}` {
		t.Fatalf("oauth callback: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/oauth/backchannel-logout", "logout_token=jwt.here", map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "OAuth is not enabled") {
		t.Fatalf("oauth backchannel: got %d %s", rec.Code, rec.Body.String())
	}

	// Passkey start / finish.
	rec = doReq(t, srv, http.MethodPost, "/api/passkeys/authentication/start", "", nil)
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"message":"Origin header is missing"}` {
		t.Fatalf("passkey start missing origin: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/passkeys/authentication/start", "", map[string]string{"Origin": "https://photos.example.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("passkey start: got %d %s", rec.Code, rec.Body.String())
	}
	var pk map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &pk); err != nil {
		t.Fatal(err)
	}
	if pk["rpId"] != "photos.example.com" || pk["userVerification"] != "required" || len(pk["challenge"].(string)) < 40 {
		t.Fatalf("unexpected passkey options: %+v", pk)
	}

	rec = doReq(t, srv, http.MethodPost, "/api/passkeys/authentication/finish", `{"response":{"id":"cred1","response":{}}}`, map[string]string{
		"Content-Type": "application/json",
		"Origin":       "https://photos.example.com",
	})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid passkey"}` {
		t.Fatalf("passkey finish: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestProtectedAndUnknownAPIRoutes(t *testing.T) {
	srv := newTestServer(t)

	// Unauthenticated on exact + parameterized routes.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/users/me"},
		{http.MethodGet, "/api/users/me/preferences"},
		{http.MethodGet, "/api/config"},
		{http.MethodGet, "/api/server/about"},
		{http.MethodGet, "/api/assets/11111111-1111-4111-8111-111111111111"},
		{http.MethodPost, "/api/auth/validateToken"},
		{http.MethodPost, "/api/uploads"},
	} {
		rec := doReq(t, srv, tc.method, tc.path, "", nil)
		if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Authentication required"}` {
			t.Fatalf("%s %s: got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Specific auth credential error messages.
	rec := doReq(t, srv, http.MethodGet, "/api/users/me", "", map[string]string{"x-api-key": "k"})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid API key"}` {
		t.Fatalf("api key: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/users/me", "", map[string]string{"Authorization": "Bearer tok"})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid user token"}` {
		t.Fatalf("bearer: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/users/me?key=abc", "", nil)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid share key"}` {
		t.Fatalf("share key: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/api/users/me?slug=abc", "", nil)
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != `{"message":"Invalid share slug"}` {
		t.Fatalf("share slug: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/auth/logout", "", map[string]string{
		"Cookie":         "immich_access_token=abc",
		"Sec-Fetch-Site": "cross-site",
	})
	if rec.Code != http.StatusForbidden || rec.Body.String() != `{"message":"Cross-origin request blocked"}` {
		t.Fatalf("cross-origin cookie: got %d %s", rec.Code, rec.Body.String())
	}

	// Unknown route & wrong method -> NestJS Express 404.
	rec = doReq(t, srv, http.MethodGet, "/api/unknown", "", nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != `{"message":"Cannot GET /api/unknown"}` {
		t.Fatalf("unknown: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodPost, "/api/server/ping", "", nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != `{"message":"Cannot POST /api/server/ping"}` {
		t.Fatalf("wrong method: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStaticAndSSRBehavior(t *testing.T) {
	srv := newTestServer(t)

	// Static immutable asset with brotli negotiation.
	rec := doReq(t, srv, http.MethodGet, "/_app/immutable/entry/app.js", "", map[string]string{"Accept-Encoding": "gzip, br"})
	if rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Encoding") != "br" ||
		rec.Header().Get("Cache-Control") != "public,max-age=31536000,immutable" ||
		rec.Body.String() != "fake-brotli-bytes" {
		t.Fatalf("immutable br: got %d headers=%v body=%q", rec.Code, rec.Header(), rec.Body.String())
	}

	// Static .well-known/security.txt allowed; .csp.json NOT exposed as static file.
	rec = doReq(t, srv, http.MethodGet, "/.well-known/security.txt", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "security@immich.app") {
		t.Fatalf("security.txt: got %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, http.MethodGet, "/.csp.json", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusNotAcceptable {
		t.Fatalf(".csp.json must not be served statically, got %d %s", rec.Code, rec.Body.String())
	}

	// SSR routes return 200 HTML with no-store.
	for _, p := range []string{"/", "/auth/login", "/photos", "/albums"} {
		rec = doReq(t, srv, http.MethodGet, p, "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK ||
			rec.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(rec.Body.String(), "Immich") {
			t.Fatalf("SSR %s: got %d headers=%v", p, rec.Code, rec.Header())
		}
	}

	// Share paths return 404 HTML with no-store.
	for _, p := range []string{"/share/nonexistent", "/s/missing"} {
		rec = doReq(t, srv, http.MethodGet, p, "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), "Immich") {
			t.Fatalf("share %s: got %d", p, rec.Code)
		}
	}

	// Non-HTML Accept on SSR route returns 406 JSON.
	rec = doReq(t, srv, http.MethodGet, "/photos", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusNotAcceptable || !strings.Contains(rec.Body.String(), "only returns text/html") {
		t.Fatalf("non-HTML accept: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSocketIO(t *testing.T) {
	srv := newTestServer(t)

	// HTTP polling -> Engine.IO Transport unknown.
	rec := doReq(t, srv, http.MethodGet, "/api/socket.io/?EIO=4&transport=polling", "", nil)
	if rec.Code != http.StatusBadRequest || rec.Body.String() != `{"code":0,"message":"Transport unknown"}` {
		t.Fatalf("socket.io polling: got %d %s", rec.Code, rec.Body.String())
	}

	// Real WebSocket handshake -> open packet -> send 40 -> unauthorized disconnect.
	ts := httptest.NewServer(srv)
	defer ts.Close()

	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	_, err = io.WriteString(conn, "GET /api/socket.io/?EIO=4&transport=websocket HTTP/1.1\r\n"+
		"Host: localhost\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: "+wsKey+"\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	openMsg, err := readWSFrame(br)
	if err != nil || !strings.HasPrefix(string(openMsg), `0{"sid":`) {
		t.Fatalf("expected Engine.IO open packet, got %q err=%v", string(openMsg), err)
	}

	// Send masked client frame "40".
	mask := [4]byte{1, 2, 3, 4}
	payload := []byte("40")
	frame := []byte{0x81, 0x80 | byte(len(payload)), mask[0], mask[1], mask[2], mask[3], payload[0] ^ mask[0], payload[1] ^ mask[1]}
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}

	errMsg, err := readWSFrame(br)
	if err != nil || string(errMsg) != `42["error","unauthorized"]` {
		t.Fatalf("expected unauthorized error frame, got %q err=%v", string(errMsg), err)
	}
}
