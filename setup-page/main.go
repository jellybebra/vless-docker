package main

import (
	"context"
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

//go:embed page.html
var page string

//go:embed icons/*.png
var icons embed.FS

type appLinks struct {
	Happ     template.URL
	V2RayTun template.URL
}

const maxSize = 1 << 20

var pathPattern = regexp.MustCompile("^/(sub|happ)/[A-Za-z0-9_-]{1,128}$")
var layout = template.Must(template.New("setup").Parse(page))

type lookupIP func(context.Context, string, string) ([]net.IP, error)

func ipProfiles(ctx context.Context, body []byte, lookup lookupIP) (string, error) {
	raw := strings.TrimSpace(string(body))
	if !strings.HasPrefix(raw, "vless://") {
		decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "="))
		if err != nil {
			return "", err
		}
		raw = strings.TrimSpace(string(decoded))
	}
	lines := strings.Split(raw, "\n")
	if len(lines) > 64 {
		return "", errors.New("too many profiles")
	}
	resolved := make(map[string]string)
	for i, line := range lines {
		u, err := url.Parse(strings.TrimSpace(line))
		if err != nil || u.Scheme != "vless" || u.User == nil || u.Hostname() == "" || u.Port() == "" {
			return "", errors.New("invalid VLESS subscription")
		}
		host := u.Hostname()
		if net.ParseIP(host) == nil {
			ip := resolved[host]
			if ip == "" {
				addrs, err := lookup(ctx, "ip", host)
				if err != nil || len(addrs) == 0 {
					return "", errors.New("endpoint lookup failed")
				}
				ip = addrs[0].String()
				for _, addr := range addrs {
					if addr.To4() != nil {
						ip = addr.String()
						break
					}
				}
				resolved[host] = ip
			}
			// TLS uses the original hostname when the URI has no explicit SNI.
			query := u.Query()
			security := query.Get("security")
			if (security == "tls" || security == "reality") && query.Get("sni") == "" {
				query.Set("sni", host)
				u.RawQuery = query.Encode()
			}
			u.Host = net.JoinHostPort(ip, u.Port())
		}
		lines[i] = u.String()
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n"))), nil
}

func browserRequest(r *http.Request) bool {
	if strings.Contains(strings.ToLower(r.UserAgent()), "v2raytun") {
		return false
	}
	if r.Header.Get("Sec-Fetch-Mode") == "navigate" {
		return true
	}
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		media, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && media == "text/html" && params["q"] != "0" {
			return true
		}
	}
	return false
}

type service struct {
	publicBase   string
	upstream     string
	upstreamHost string
	happOrigin   string
	apkPath      string
	client       *http.Client
}

func (s service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Accept, Sec-Fetch-Mode, User-Agent")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.EscapedPath() {
	case "/icons/happ.png", "/icons/v2raytun.png":
		http.FileServer(http.FS(icons)).ServeHTTP(w, r)
		return
	case "/downloads/Happ.apk":
		w.Header().Set("Content-Type", "application/vnd.android.package-archive")
		w.Header().Set("Content-Disposition", `attachment; filename="Happ.apk"`)
		http.ServeFile(w, r, s.apkPath)
		return
	}
	if !pathPattern.MatchString(r.URL.EscapedPath()) {
		http.NotFound(w, r)
		return
	}
	isHapp := strings.HasPrefix(r.URL.Path, "/happ/")
	origin := s.upstream
	if isHapp {
		origin = s.happOrigin
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+r.URL.Path, nil)
	if err != nil {
		http.Error(w, "Subscription unavailable", 502)
		return
	}
	if !isHapp {
		req.Host = s.upstreamHost
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "v2RayTun")
	resp, err := s.client.Do(req)
	if err != nil {
		http.Error(w, "Subscription unavailable", 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := http.StatusBadGateway
		switch resp.StatusCode {
		case 401, 403, 404, 410, 429:
			status = resp.StatusCode
		}
		http.Error(w, "Subscription unavailable", status)
		return
	}
	if isHapp {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		for _, name := range []string{
			"Routing", "Profile-Title", "Subscription-Userinfo", "Profile-Update-Interval",
			"Ping-Type", "Check-Url-Via-Proxy",
		} {
			if value := resp.Header.Get(name); value != "" {
				w.Header().Set(name, value)
			}
		}
		if r.Method == http.MethodGet {
			_, _ = io.Copy(w, resp.Body)
		}
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(body) > maxSize {
		http.Error(w, "Subscription unavailable", 502)
		return
	}
	profiles, err := ipProfiles(ctx, body, net.DefaultResolver.LookupIP)
	if err != nil {
		http.Error(w, "Subscription unavailable", 502)
		return
	}
	if browserRequest(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			_ = layout.Execute(w, appLinks{
				Happ:     template.URL("happ://add/" + s.publicBase + "/happ/" + strings.TrimPrefix(r.URL.Path, "/sub/")),
				V2RayTun: template.URL("v2raytun://import/" + s.publicBase + r.URL.Path),
			})
		}
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, key := range []string{"Subscription-Userinfo", "Profile-Update-Interval", "Profile-Title"} {
		if v := resp.Header.Get(key); v != "" {
			w.Header().Set(key, v)
		}
	}
	if w.Header().Get("Profile-Title") == "" {
		w.Header().Set("Profile-Title", "VPN")
	}
	if w.Header().Get("Profile-Update-Interval") == "" {
		w.Header().Set("Profile-Update-Interval", "1")
	}
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, profiles)
	}
}

func main() {
	publicBase := os.Getenv("SETUP_PUBLIC_URL")
	upstream := os.Getenv("SETUP_UPSTREAM_URL")
	happOrigin := os.Getenv("SETUP_HAPP_URL")
	for _, raw := range []string{publicBase, upstream, happOrigin} {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			log.Fatal("subscription service origins must be HTTP(S) origins")
		}
	}
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	handler := service{publicBase: publicBase, upstream: upstream, upstreamHost: os.Getenv("SETUP_UPSTREAM_HOST"),
		happOrigin: happOrigin, apkPath: os.Getenv("SETUP_APK_PATH"), client: client}
	s := http.Server{Addr: os.Getenv("SETUP_LISTEN"), Handler: handler, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	if s.Addr == "" {
		s.Addr = "127.0.0.1:8080"
	}
	log.Fatal(s.ListenAndServe())
}
