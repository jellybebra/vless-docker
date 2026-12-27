package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxBodyBytes      = 64 << 10
	gzipThreshold     = 1024
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	base36Alphabet    = "0123456789abcdefghijklmnopqrstuvwxyz"
	mobileRedirectURI = "app.immich:///oauth-callback"
)

var (
	emailRegex     = regexp.MustCompile(`^[\p{L}\p{M}\p{N}.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{M}\p{N}])?)*$`)
	base64URLRegex = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

func init() {
	extraMIME := map[string]string{
		".ico":         "image/x-icon",
		".svg":         "image/svg+xml",
		".png":         "image/png",
		".jpg":         "image/jpeg",
		".jpeg":        "image/jpeg",
		".webp":        "image/webp",
		".avif":        "image/avif",
		".gif":         "image/gif",
		".ttf":         "font/ttf",
		".woff":        "font/woff",
		".woff2":       "font/woff2",
		".js":          "text/javascript; charset=utf-8",
		".mjs":         "text/javascript; charset=utf-8",
		".css":         "text/css; charset=utf-8",
		".json":        "application/json; charset=utf-8",
		".webmanifest": "application/manifest+json",
		".txt":         "text/plain; charset=utf-8",
		".html":        "text/html; charset=utf-8",
		".wasm":        "application/wasm",
	}
	for ext, typ := range extraMIME {
		_ = mime.AddExtensionType(ext, typ)
	}
}

type routeSpec struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type manifest struct {
	Headers      map[string]string          `json:"headers"`
	UploadLimits string                     `json:"uploadLimits"`
	Payloads     map[string]json.RawMessage `json:"payloads"`
	AuthRoutes   []routeSpec                `json:"authRoutes"`
}

type headerPair struct {
	key   string
	value string
}

type staticVariant struct {
	filePath string
	size     int64
	etag     string
}

type staticEntry struct {
	contentType string
	modTime     time.Time
	immutable   bool
	plain       *staticVariant
	gzip        *staticVariant
	brotli      *staticVariant
}

type paramRoute struct {
	segments []string
}

type routeMatcher struct {
	exact map[string]map[string]struct{}
	param map[string]map[int][]paramRoute
}

func newRouteMatcher(specs []routeSpec) *routeMatcher {
	m := &routeMatcher{
		exact: make(map[string]map[string]struct{}),
		param: make(map[string]map[int][]paramRoute),
	}
	for _, spec := range specs {
		method := strings.ToUpper(spec.Method)
		p := normalizePath(spec.Path)
		if !strings.Contains(p, ":") {
			if m.exact[method] == nil {
				m.exact[method] = make(map[string]struct{})
			}
			m.exact[method][p] = struct{}{}
			continue
		}
		segs := splitSegments(p)
		if m.param[method] == nil {
			m.param[method] = make(map[int][]paramRoute)
		}
		m.param[method][len(segs)] = append(m.param[method][len(segs)], paramRoute{segments: segs})
	}
	return m
}

func (m *routeMatcher) matchMethod(method, cleanPath string) bool {
	if _, ok := m.exact[method][cleanPath]; ok {
		return true
	}
	segs := splitSegments(cleanPath)
	candidates := m.param[method][len(segs)]
	for _, cand := range candidates {
		matched := true
		for i, pat := range cand.segments {
			if strings.HasPrefix(pat, ":") {
				if segs[i] == "" {
					matched = false
					break
				}
				continue
			}
			if pat != segs[i] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func (m *routeMatcher) match(method, cleanPath string) bool {
	if m.matchMethod(method, cleanPath) {
		return true
	}
	if method == http.MethodHead {
		return m.matchMethod(http.MethodGet, cleanPath)
	}
	return m.matchMethod("ALL", cleanPath)
}

type cachedPayload struct {
	body []byte
	etag string
}

type immichServer struct {
	headers      []headerPair
	uploadLimits string
	payloads     map[string]cachedPayload
	authRoutes   *routeMatcher
	staticFiles  map[string]*staticEntry
	indexPlain   []byte
	indexGzip    []byte
	indexBrotli  []byte
	loginDelay   time.Duration
	loginJitter  time.Duration
}

func loadServer(webRoot, manifestPath string) (*immichServer, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var mf manifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}

	keys := make([]string, 0, len(mf.Headers))
	for k := range mf.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	headers := make([]headerPair, 0, len(keys))
	for _, k := range keys {
		headers = append(headers, headerPair{key: k, value: mf.Headers[k]})
	}

	payloads := make(map[string]cachedPayload, len(mf.Payloads))
	for k, v := range mf.Payloads {
		compact := bytes.TrimSpace(v)
		payloads[k] = cachedPayload{
			body: compact,
			etag: strongETag(compact),
		}
	}

	staticFiles, err := indexStaticFiles(webRoot)
	if err != nil {
		return nil, fmt.Errorf("index static files: %w", err)
	}

	indexPlain, err := os.ReadFile(filepath.Join(webRoot, "index.html"))
	if err != nil {
		return nil, fmt.Errorf("read index.html: %w", err)
	}
	indexGzip, _ := os.ReadFile(filepath.Join(webRoot, "index.html.gz"))
	indexBrotli, _ := os.ReadFile(filepath.Join(webRoot, "index.html.br"))

	return &immichServer{
		headers:      headers,
		uploadLimits: mf.UploadLimits,
		payloads:     payloads,
		authRoutes:   newRouteMatcher(mf.AuthRoutes),
		staticFiles:  staticFiles,
		indexPlain:   indexPlain,
		indexGzip:    indexGzip,
		indexBrotli:  indexBrotli,
		loginDelay:   75 * time.Millisecond,
		loginJitter:  50 * time.Millisecond,
	}, nil
}

func indexStaticFiles(webRoot string) (map[string]*staticEntry, error) {
	entries := make(map[string]*staticEntry)
	err := filepath.WalkDir(webRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(webRoot, fullPath)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if isHiddenNonWellKnown(relSlash) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}

		// index.html is served through the SSR handler with Cache-Control: no-store.
		if relSlash == "index.html" || relSlash == "index.html.gz" || relSlash == "index.html.br" {
			return nil
		}

		baseRel := relSlash
		encoding := ""
		switch {
		case strings.HasSuffix(relSlash, ".br"):
			baseRel = strings.TrimSuffix(relSlash, ".br")
			encoding = "br"
		case strings.HasSuffix(relSlash, ".gz"):
			baseRel = strings.TrimSuffix(relSlash, ".gz")
			encoding = "gzip"
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		etag, err := fileETag(fullPath)
		if err != nil {
			return err
		}

		urlPath := "/" + baseRel
		entry := entries[urlPath]
		if entry == nil {
			entry = &staticEntry{
				contentType: detectContentType(baseRel),
				modTime:     info.ModTime().UTC(),
				immutable:   strings.HasPrefix(urlPath, "/_app/immutable/"),
			}
			entries[urlPath] = entry
		}
		variant := &staticVariant{
			filePath: fullPath,
			size:     info.Size(),
			etag:     etag,
		}
		switch encoding {
		case "br":
			entry.brotli = variant
		case "gzip":
			entry.gzip = variant
		default:
			entry.plain = variant
			entry.modTime = info.ModTime().UTC()
		}
		return nil
	})
	return entries, err
}

func isHiddenNonWellKnown(relSlash string) bool {
	parts := strings.Split(relSlash, "/")
	for _, part := range parts {
		if strings.HasPrefix(part, ".") && part != ".well-known" {
			return true
		}
	}
	return false
}

func detectContentType(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if typ := mime.TypeByExtension(ext); typ != "" {
		return typ
	}
	return "application/octet-stream"
}

func fileETag(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", err
	}
	sum := h.Sum(nil)
	return fmt.Sprintf("\"%x-%s\"", n, base64.RawURLEncoding.EncodeToString(sum)[:27]), nil
}

func strongETag(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("\"%x-%s\"", len(data), base64.RawURLEncoding.EncodeToString(sum[:])[:27])
}

func (s *immichServer) applyBaseHeaders(w http.ResponseWriter) {
	h := w.Header()
	for _, pair := range s.headers {
		h.Set(pair.key, pair.value)
	}
}

func applyCorrelationID(w http.ResponseWriter, r *http.Request) {
	cid := sanitizeCorrelationID(r.Header.Get("X-Correlation-ID"))
	if cid == "" {
		cid = randomBase36(8)
	}
	w.Header().Set("X-Correlation-ID", cid)
}

func sanitizeCorrelationID(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 128 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return ""
		}
	}
	return v
}

func randomBase36(n int) string {
	var b strings.Builder
	b.Grow(n)
	max := big.NewInt(int64(len(base36Alphabet)))
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			b.WriteByte('0')
			continue
		}
		b.WriteByte(base36Alphabet[idx.Int64()])
	}
	return b.String()
}

func randomBase64URL(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func normalizePath(p string) string {
	if p == "" {
		return "/"
	}
	cleaned := path.Clean("/" + p)
	if cleaned == "." {
		return "/"
	}
	return cleaned
}

func splitSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func (s *immichServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.applyBaseHeaders(w)

	rawPath := r.URL.Path
	cleanPath := normalizePath(rawPath)

	// 1. Static assets served by sirv (GET/HEAD only).
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if entry, ok := s.staticFiles[cleanPath]; ok {
			s.serveStatic(w, r, entry)
			return
		}
	}

	// 2. Root AppController routes (excluded from /api prefix).
	switch cleanPath {
	case "/.well-known/immich":
		applyCorrelationID(w, r)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.writeCachedPayload(w, r, "wellKnownImmich")
			return
		}
		s.writeCannotError(w, r)
		return
	case "/.well-known/webauthn":
		applyCorrelationID(w, r)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.writeError(w, r, http.StatusNotFound, "Not Found")
			return
		}
		s.writeCannotError(w, r)
		return
	case "/custom.css":
		applyCorrelationID(w, r)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
		s.writeCannotError(w, r)
		return
	}

	// 3. Socket.IO endpoint (/api/socket.io and /api/socket.io/).
	if cleanPath == "/api/socket.io" {
		s.handleSocketIO(w, r)
		return
	}

	// 4. API routes (/api and /api/*).
	if cleanPath == "/api" || strings.HasPrefix(cleanPath, "/api/") {
		applyCorrelationID(w, r)
		s.handleAPI(w, r, cleanPath)
		return
	}

	// 5. SSR fallback for web SPA routes (GET/HEAD only).
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.serveSSR(w, r, rawPath)
		return
	}

	applyCorrelationID(w, r)
	s.writeCannotError(w, r)
}

func (s *immichServer) serveStatic(w http.ResponseWriter, r *http.Request, entry *staticEntry) {
	hasCompressed := entry.brotli != nil || entry.gzip != nil
	if hasCompressed {
		w.Header().Add("Vary", "Accept-Encoding")
	}

	variant := entry.plain
	encoding := ""
	if entry.brotli != nil && acceptsEncoding(r, "br") {
		variant = entry.brotli
		encoding = "br"
	} else if entry.gzip != nil && acceptsEncoding(r, "gzip") {
		variant = entry.gzip
		encoding = "gzip"
	}
	if variant == nil {
		applyCorrelationID(w, r)
		s.writeCannotError(w, r)
		return
	}

	w.Header().Set("Content-Type", entry.contentType)
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	if entry.immutable {
		w.Header().Set("Cache-Control", "public,max-age=31536000,immutable")
	}
	w.Header().Set("ETag", variant.etag)
	w.Header().Set("Last-Modified", entry.modTime.Format(http.TimeFormat))

	if etagMatches(r.Header.Get("If-None-Match"), variant.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(variant.size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	f, err := os.Open(variant.filePath)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = io.Copy(w, f)
}

func (s *immichServer) serveSSR(w http.ResponseWriter, r *http.Request, rawPath string) {
	if !acceptsHTML(r.Header.Get("Accept")) {
		applyCorrelationID(w, r)
		msg := fmt.Sprintf("The route %s was requested as %s, but only returns text/html", rawPath, r.Header.Get("Accept"))
		s.writeError(w, r, http.StatusNotAcceptable, msg)
		return
	}

	status := http.StatusOK
	if hasNonEmptySuffix(rawPath, "/share/") || hasNonEmptySuffix(rawPath, "/s/") {
		status = http.StatusNotFound
	}

	body := s.indexPlain
	encoding := ""
	if len(s.indexBrotli) > 0 && acceptsEncoding(r, "br") {
		body = s.indexBrotli
		encoding = "br"
	} else if len(s.indexGzip) > 0 && acceptsEncoding(r, "gzip") {
		body = s.indexGzip
		encoding = "gzip"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if len(s.indexBrotli) > 0 || len(s.indexGzip) > 0 {
		w.Header().Add("Vary", "Accept-Encoding")
	}
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func hasNonEmptySuffix(rawPath, prefix string) bool {
	return strings.HasPrefix(rawPath, prefix) && len(rawPath) > len(prefix)
}

func (s *immichServer) handleAPI(w http.ResponseWriter, r *http.Request, cleanPath string) {
	isGetOrHead := r.Method == http.MethodGet || r.Method == http.MethodHead

	switch cleanPath {
	case "/api/server/ping":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverPing")
			return
		}
	case "/api/server/version":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverVersion")
			return
		}
	case "/api/server/version-history":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverVersionHistory")
			return
		}
	case "/api/server/config":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverConfig")
			return
		}
	case "/api/server/features":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverFeatures")
			return
		}
	case "/api/server/media-types":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "serverMediaTypes")
			return
		}
	case "/api/public/config":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "publicConfig")
			return
		}
	case "/api/public/config/defaults":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "publicConfigDefaults")
			return
		}
	case "/api/admin/maintenance/status":
		if isGetOrHead {
			s.writeCachedPayload(w, r, "maintenanceStatus")
			return
		}
	case "/api/uploads":
		if r.Method == http.MethodOptions {
			w.Header().Set("Accept-Patch", "application/partial-upload")
			w.Header().Set("Upload-Limit", s.uploadLimits)
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
	case "/api/oauth/mobile-redirect":
		if isGetOrHead {
			target := mobileRedirectURI + "?" + r.URL.RawQuery
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
	case "/api/auth/admin-sign-up", "/api/admin/database-backups/start-restore":
		if r.Method == http.MethodPost {
			s.writeError(w, r, http.StatusBadRequest, "Admin setup is not available")
			return
		}
	case "/api/admin/maintenance/login":
		if r.Method == http.MethodPost {
			s.handleMaintenanceLogin(w, r)
			return
		}
	case "/api/auth/login":
		if r.Method == http.MethodPost {
			s.handleLogin(w, r)
			return
		}
	case "/api/auth/exchange":
		if r.Method == http.MethodPost {
			s.handleAuthExchange(w, r)
			return
		}
	case "/api/oauth/authorize":
		if r.Method == http.MethodPost {
			s.handleOAuthAuthorize(w, r)
			return
		}
	case "/api/oauth/callback":
		if r.Method == http.MethodPost {
			s.handleOAuthCallback(w, r)
			return
		}
	case "/api/oauth/backchannel-logout":
		if r.Method == http.MethodPost {
			s.handleOAuthBackchannelLogout(w, r)
			return
		}
	case "/api/passkeys/authentication/start":
		if r.Method == http.MethodPost {
			s.handlePasskeyAuthStart(w, r)
			return
		}
	case "/api/passkeys/authentication/finish":
		if r.Method == http.MethodPost {
			s.handlePasskeyAuthFinish(w, r)
			return
		}
	}

	if s.authRoutes.match(r.Method, cleanPath) {
		s.handleAuthReject(w, r)
		return
	}

	s.writeCannotError(w, r)
}

type validationIssue struct {
	Code      string   `json:"code"`
	Path      []string `json:"path"`
	Message   string   `json:"message"`
	Minimum   *int     `json:"minimum,omitempty"`
	Maximum   *int     `json:"maximum,omitempty"`
	Inclusive *bool    `json:"inclusive,omitempty"`
	Format    string   `json:"format,omitempty"`
}

func intPtr(v int) *int    { return &v }
func boolPtr(v bool) *bool { return &v }

func jsTypeOf(val any, exists bool) string {
	if !exists {
		return "undefined"
	}
	if val == nil {
		return "null"
	}
	switch val.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

func decodeJSONObject(r *http.Request) (map[string]any, error) {
	ct := r.Header.Get("Content-Type")
	if ct != "" {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || (mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json")) {
			return map[string]any{}, nil
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, errors.New("Invalid request body")
	}
	if len(body) > maxBodyBytes {
		return nil, errors.New("request entity too large")
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return map[string]any{}, nil
	}

	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, errors.New("Unexpected token in JSON")
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return obj, nil
}

func (s *immichServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	var issues []validationIssue

	emailVal, emailExists := obj["email"]
	emailStr, emailIsStr := emailVal.(string)
	if !emailIsStr {
		issues = append(issues, validationIssue{
			Code:    "invalid_type",
			Path:    []string{"email"},
			Message: fmt.Sprintf("Invalid input: expected email, received %s", jsTypeOf(emailVal, emailExists)),
		})
	} else if !emailRegex.MatchString(emailStr) {
		issues = append(issues, validationIssue{
			Code:    "invalid_format",
			Path:    []string{"email"},
			Message: "Invalid input: expected email, received string",
			Format:  "email",
		})
	}

	passVal, passExists := obj["password"]
	passStr, passIsStr := passVal.(string)
	if !passIsStr {
		issues = append(issues, validationIssue{
			Code:    "invalid_type",
			Path:    []string{"password"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(passVal, passExists)),
		})
	} else if len(passStr) == 0 {
		issues = append(issues, validationIssue{
			Code:      "too_small",
			Path:      []string{"password"},
			Message:   "Too small: expected string to have >=1 characters",
			Minimum:   intPtr(1),
			Inclusive: boolPtr(true),
		})
	}

	if len(issues) > 0 {
		s.writeValidationError(w, r, issues)
		return
	}

	s.sleepBcryptDelay(r.Context())
	s.writeError(w, r, http.StatusUnauthorized, "Incorrect email or password")
}

func (s *immichServer) sleepBcryptDelay(ctx context.Context) {
	delay := s.loginDelay
	if s.loginJitter > 0 {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(s.loginJitter)))
		if err == nil {
			delay += time.Duration(n.Int64())
		}
	}
	if delay <= 0 {
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (s *immichServer) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	var issues []validationIssue

	codeVal, codeExists := obj["code"]
	codeStr, codeIsStr := codeVal.(string)
	if !codeIsStr {
		issues = append(issues, validationIssue{
			Code:    "invalid_type",
			Path:    []string{"code"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(codeVal, codeExists)),
		})
	} else if len(codeStr) == 0 {
		issues = append(issues, validationIssue{
			Code:      "too_small",
			Path:      []string{"code"},
			Message:   "Too small: expected string to have >=1 characters",
			Minimum:   intPtr(1),
			Inclusive: boolPtr(true),
		})
	}

	verVal, verExists := obj["codeVerifier"]
	verStr, verIsStr := verVal.(string)
	if !verIsStr {
		issues = append(issues, validationIssue{
			Code:    "invalid_type",
			Path:    []string{"codeVerifier"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(verVal, verExists)),
		})
	} else if len(verStr) < 43 {
		issues = append(issues, validationIssue{
			Code:      "too_small",
			Path:      []string{"codeVerifier"},
			Message:   "Too small: expected string to have >=43 characters",
			Minimum:   intPtr(43),
			Inclusive: boolPtr(true),
		})
	} else if len(verStr) > 128 {
		issues = append(issues, validationIssue{
			Code:      "too_big",
			Path:      []string{"codeVerifier"},
			Message:   "Too big: expected string to have <=128 characters",
			Maximum:   intPtr(128),
			Inclusive: boolPtr(true),
		})
	} else if !base64URLRegex.MatchString(verStr) {
		issues = append(issues, validationIssue{
			Code:    "invalid_format",
			Path:    []string{"codeVerifier"},
			Message: "Invalid base64url-encoded string",
			Format:  "base64url",
		})
	}

	if len(issues) > 0 {
		s.writeValidationError(w, r, issues)
		return
	}

	s.writeError(w, r, http.StatusUnauthorized, "Invalid code")
}

func (s *immichServer) handleMaintenanceLogin(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if tokVal, exists := obj["token"]; exists && tokVal != nil {
		if _, ok := tokVal.(string); !ok {
			s.writeValidationError(w, r, []validationIssue{{
				Code:    "invalid_type",
				Path:    []string{"token"},
				Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(tokVal, true)),
			}})
			return
		}
	}
	s.writeError(w, r, http.StatusBadRequest, "Not in maintenance mode")
}

func (s *immichServer) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	val, exists := obj["redirectUri"]
	if _, ok := val.(string); !ok {
		s.writeValidationError(w, r, []validationIssue{{
			Code:    "invalid_type",
			Path:    []string{"redirectUri"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(val, exists)),
		}})
		return
	}
	s.writeError(w, r, http.StatusBadRequest, "OAuth is not enabled")
}

func (s *immichServer) handleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	val, exists := obj["url"]
	str, ok := val.(string)
	if !ok {
		s.writeValidationError(w, r, []validationIssue{{
			Code:    "invalid_type",
			Path:    []string{"url"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(val, exists)),
		}})
		return
	}
	if len(str) == 0 {
		s.writeValidationError(w, r, []validationIssue{{
			Code:      "too_small",
			Path:      []string{"url"},
			Message:   "Too small: expected string to have >=1 characters",
			Minimum:   intPtr(1),
			Inclusive: boolPtr(true),
		}})
		return
	}
	s.writeError(w, r, http.StatusBadRequest, "OAuth is not enabled")
}

func (s *immichServer) handleOAuthBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	var hasToken bool
	ct := r.Header.Get("Content-Type")
	mediaType, _, _ := mime.ParseMediaType(ct)

	if mediaType == "application/x-www-form-urlencoded" {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		if err != nil || len(raw) > maxBodyBytes {
			s.writeError(w, r, http.StatusBadRequest, "Invalid request body")
			return
		}
		vals, err := url.ParseQuery(string(raw))
		if err == nil && vals.Has("logout_token") {
			hasToken = true
		}
	} else {
		obj, err := decodeJSONObject(r)
		if err != nil {
			s.writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if v, exists := obj["logout_token"]; exists {
			if _, ok := v.(string); ok {
				hasToken = true
			}
		}
	}

	if !hasToken {
		s.writeValidationError(w, r, []validationIssue{{
			Code:    "invalid_type",
			Path:    []string{"logout_token"},
			Message: "Invalid input: expected string, received undefined",
		}})
		return
	}
	s.writeError(w, r, http.StatusBadRequest, "Received backchannel logout request but OAuth is not enabled")
}

func parseRelyingPartyID(r *http.Request) (string, string) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return "", "Origin header is missing"
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "Origin header is invalid"
	}
	return u.Hostname(), ""
}

func (s *immichServer) handlePasskeyAuthStart(w http.ResponseWriter, r *http.Request) {
	rpID, errMsg := parseRelyingPartyID(r)
	if errMsg != "" {
		s.writeError(w, r, http.StatusBadRequest, errMsg)
		return
	}
	resp := map[string]any{
		"rpId":             rpID,
		"challenge":        randomBase64URL(32),
		"timeout":          60000,
		"userVerification": "required",
	}
	body, _ := json.Marshal(resp)
	s.writeJSON(w, r, http.StatusOK, body, false)
}

func (s *immichServer) handlePasskeyAuthFinish(w http.ResponseWriter, r *http.Request) {
	obj, err := decodeJSONObject(r)
	if err != nil {
		s.writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	respVal, exists := obj["response"]
	respObj, ok := respVal.(map[string]any)
	if !ok {
		s.writeValidationError(w, r, []validationIssue{{
			Code:    "invalid_type",
			Path:    []string{"response"},
			Message: fmt.Sprintf("Invalid input: expected object, received %s", jsTypeOf(respVal, exists)),
		}})
		return
	}
	if _, idOK := respObj["id"].(string); !idOK {
		s.writeValidationError(w, r, []validationIssue{{
			Code:    "invalid_type",
			Path:    []string{"response", "id"},
			Message: fmt.Sprintf("Invalid input: expected string, received %s", jsTypeOf(respObj["id"], respObj["id"] != nil)),
		}})
		return
	}
	if _, errMsg := parseRelyingPartyID(r); errMsg != "" {
		s.writeError(w, r, http.StatusBadRequest, errMsg)
		return
	}

	s.writeError(w, r, http.StatusUnauthorized, "Invalid passkey")
}

func (s *immichServer) handleAuthReject(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if firstNonEmpty(r.Header.Get("x-immich-share-key"), q.Get("key")) != "" {
		s.writeError(w, r, http.StatusUnauthorized, "Invalid share key")
		return
	}
	if firstNonEmpty(r.Header.Get("x-immich-share-slug"), q.Get("slug")) != "" {
		s.writeError(w, r, http.StatusUnauthorized, "Invalid share slug")
		return
	}

	explicitSession := firstNonEmpty(
		r.Header.Get("x-immich-user-token"),
		r.Header.Get("x-immich-session-token"),
		q.Get("sessionKey"),
		bearerToken(r.Header.Get("Authorization")),
	)
	if explicitSession != "" {
		s.writeError(w, r, http.StatusUnauthorized, "Invalid user token")
		return
	}
	if c, err := r.Cookie("immich_access_token"); err == nil && c.Value != "" {
		if isCrossOriginRequest(r) {
			s.writeError(w, r, http.StatusForbidden, "Cross-origin request blocked")
			return
		}
		s.writeError(w, r, http.StatusUnauthorized, "Invalid user token")
		return
	}
	if firstNonEmpty(r.Header.Get("x-api-key"), q.Get("apiKey")) != "" {
		s.writeError(w, r, http.StatusUnauthorized, "Invalid API key")
		return
	}

	s.writeError(w, r, http.StatusUnauthorized, "Authentication required")
}

func isCrossOriginRequest(r *http.Request) bool {
	isWebsocket := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	if !isWebsocket && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site != "same-origin" && site != "none"
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return true
	}
	return u.Host != r.Host
}

func (s *immichServer) handleSocketIO(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") && r.Header.Get("Sec-WebSocket-Key") != "" {
		s.handleSocketIOWebSocket(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	transport := r.URL.Query().Get("transport")
	var payload []byte
	if transport == "websocket" {
		payload = []byte(`{"code":3,"message":"Bad request"}`)
	} else {
		payload = []byte(`{"code":0,"message":"Transport unknown"}`)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusBadRequest)
	if r.Method != http.MethodHead {
		_, _ = w.Write(payload)
	}
}

func (s *immichServer) handleSocketIOWebSocket(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":3,"message":"Bad request"}`))
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	sum := sha1.Sum([]byte(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n")

	sid := randomBase64URL(15)
	openPacket := fmt.Sprintf(`0{"sid":%q,"upgrades":[],"pingInterval":25000,"pingTimeout":20000,"maxPayload":1000000}`, sid)
	_ = writeWSFrame(rw, 0x1, []byte(openPacket))
	_ = rw.Flush()

	// Wait briefly for Engine.IO/Socket.IO namespace connect ("40"), then reject as unauthorized.
	_, _ = readWSFrame(rw.Reader)
	_ = writeWSFrame(rw, 0x1, []byte(`42["error","unauthorized"]`))
	_ = writeWSFrame(rw, 0x1, []byte(`41`))
	_ = writeWSFrame(rw, 0x8, nil)
	_ = rw.Flush()
}

func writeWSFrame(w *bufio.ReadWriter, opcode byte, payload []byte) error {
	header := []byte{0x80 | (opcode & 0x0f)}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(n))
	case n <= 65535:
		header = append(header, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, 127)
		header = append(header, ext[:]...)
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func readWSFrame(r *bufio.Reader) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	masked := (head[1] & 0x80) != 0
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > 4096 {
		return nil, errors.New("frame too large")
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= maskKey[i%4]
		}
	}
	return buf, nil
}

func (s *immichServer) writeCachedPayload(w http.ResponseWriter, r *http.Request, name string) {
	p, ok := s.payloads[name]
	if !ok {
		s.writeError(w, r, http.StatusInternalServerError, "Internal server error")
		return
	}
	w.Header().Set("ETag", p.etag)
	if etagMatches(r.Header.Get("If-None-Match"), p.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	s.writeJSON(w, r, http.StatusOK, p.body, false)
}

func (s *immichServer) writeError(w http.ResponseWriter, r *http.Request, status int, message string) {
	body, _ := json.Marshal(struct {
		Message string `json:"message"`
	}{Message: message})
	s.writeJSON(w, r, status, body, false)
}

func (s *immichServer) writeValidationError(w http.ResponseWriter, r *http.Request, issues []validationIssue) {
	body, _ := json.Marshal(struct {
		Message string            `json:"message"`
		Errors  []validationIssue `json:"errors"`
	}{
		Message: "Validation failed",
		Errors:  issues,
	})
	s.writeJSON(w, r, http.StatusBadRequest, body, false)
}

func (s *immichServer) writeCannotError(w http.ResponseWriter, r *http.Request) {
	s.writeError(w, r, http.StatusNotFound, fmt.Sprintf("Cannot %s %s", r.Method, r.URL.Path))
}

func (s *immichServer) writeJSON(w http.ResponseWriter, r *http.Request, status int, body []byte, withETag bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if withETag && status == http.StatusOK && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		etag := strongETag(body)
		w.Header().Set("ETag", etag)
		if etagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	out := body
	if len(body) >= gzipThreshold {
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method != http.MethodHead && acceptsEncoding(r, "gzip") {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			if _, err := gz.Write(body); err == nil && gz.Close() == nil {
				out = buf.Bytes()
				w.Header().Set("Content-Encoding", "gzip")
			}
		}
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(out)
}

func acceptsEncoding(r *http.Request, target string) bool {
	header := r.Header.Get("Accept-Encoding")
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tok, params, hasParams := strings.Cut(part, ";")
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok != target {
			continue
		}
		if hasParams && isZeroQuality(params) {
			return false
		}
		return true
	}
	return false
}

func acceptsHTML(accept string) bool {
	if strings.TrimSpace(accept) == "" {
		return true
	}
	for _, part := range strings.Split(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		if q, ok := params["q"]; ok {
			if f, err := strconv.ParseFloat(q, 64); err == nil && f <= 0 {
				continue
			}
		}
		if mediaType == "text/html" || mediaType == "text/*" || mediaType == "*/*" {
			return true
		}
	}
	return false
}

func isZeroQuality(params string) bool {
	for _, kv := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return err == nil && f <= 0
	}
	return false
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	target := strings.TrimPrefix(etag, "W/")
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == target {
			return true
		}
	}
	return false
}

func bearerToken(authHeader string) string {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	webRoot := envOrDefault("IMMICH_WEB_ROOT", "/srv/www")
	manifestPath := envOrDefault("IMMICH_MANIFEST", "/srv/data/manifest.json")
	listenAddr := envOrDefault("LISTEN_ADDR", ":8080")

	handler, err := loadServer(webRoot, manifestPath)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("Immich Server is listening on %s", listenAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
