package policy

import (
	"net/url"
	"strings"
)

// TrustedOrigin is an explicitly configured origin whose API-hosted stream
// routes are allowed even when the origin resolves to a loopback or private
// address (for example a co-hosted AniVexa API during local development).
//
// Trusted origins are intentionally narrow: only the configured path prefixes
// bypass the blocked-hostname/port/DNS checks, and everything else keeps the
// full SSRF policy.
type TrustedOrigin struct {
	Scheme       string
	Host         string
	Port         string
	PathPrefixes []string
}

// anivexaStreamPrefixes are the API-hosted playback routes. They return
// manifests and segments that the proxy must fetch from the AniVexa origin,
// which may be localhost or a private-network address.
var anivexaStreamPrefixes = []string{
	"/stream/animesalt",
	"/stream/pahenime",
	"/stream/reanime",
}

// AnivexaTrustedOrigins returns the trusted-origin rules for the configured
// AniVexa API base. It returns nil when the base is not a valid http(s) origin.
func AnivexaTrustedOrigins(base string) []TrustedOrigin {
	t, ok := NewTrustedOrigin(base, anivexaStreamPrefixes...)
	if !ok {
		return nil
	}
	return []TrustedOrigin{t}
}

// NewTrustedOrigin parses rawBase as an http(s) origin and restricts it to
// pathPrefixes. A prefix matches the exact path and any child path, so
// "/stream/pahenime" matches "/stream/pahenime" but not "/stream/pahenimex".
func NewTrustedOrigin(rawBase string, pathPrefixes ...string) (TrustedOrigin, bool) {
	u, err := url.Parse(strings.TrimSpace(rawBase))
	if err != nil || u.Host == "" {
		return TrustedOrigin{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return TrustedOrigin{}, false
	}
	port := u.Port()
	if port == "" {
		port = defaultPort(scheme)
	}
	return TrustedOrigin{
		Scheme:       scheme,
		Host:         canonicalHost(u.Hostname()),
		Port:         port,
		PathPrefixes: pathPrefixes,
	}, true
}

// IsTrustedURL reports whether rawURL matches one of the trusted origins and
// one of its configured path prefixes.
func IsTrustedURL(rawURL string, trusted []TrustedOrigin) bool {
	if len(trusted) == 0 {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return isTrusted(u, trusted)
}

func isTrusted(u *url.URL, trusted []TrustedOrigin) bool {
	for _, origin := range trusted {
		if origin.matches(u) {
			return true
		}
	}
	return false
}

func (t TrustedOrigin) matches(u *url.URL) bool {
	if u == nil || strings.ToLower(u.Scheme) != t.Scheme {
		return false
	}
	if canonicalHost(u.Hostname()) != t.Host {
		return false
	}
	port := u.Port()
	if port == "" {
		port = defaultPort(t.Scheme)
	}
	if port != t.Port {
		return false
	}
	return matchPathPrefix(u.Path, t.PathPrefixes)
}

func matchPathPrefix(path string, prefixes []string) bool {
	// Reject dot segments so "/stream/animesalt/../admin" cannot use the
	// trusted-origin exception to reach a non-stream API path.
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	for _, prefix := range prefixes {
		if prefix == "" {
			continue
		}
		base := strings.TrimSuffix(prefix, "/")
		if path == base || strings.HasPrefix(path, base+"/") {
			return true
		}
	}
	return false
}

// canonicalHost treats the loopback spellings as the same host so
// ANIVEXA_BASE=http://localhost:9189 also trusts 127.0.0.1:9189 and [::1]:9189.
func canonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return "localhost"
	}
	return h
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}
