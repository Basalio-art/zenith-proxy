package policy

import (
	"errors"
	"testing"
)

func TestAnivexaTrustedOriginsAllowHostedStreamRoutes(t *testing.T) {
	trusted := AnivexaTrustedOrigins("http://localhost:9189")

	tests := []struct {
		name    string
		rawURL  string
		wantErr error
	}{
		{
			name:   "animesalt manifest",
			rawURL: "http://localhost:9189/stream/animesalt/one-piece-1071/sub?lang=Japanese",
		},
		{
			name:   "animesalt loopback ip spelling",
			rawURL: "http://127.0.0.1:9189/stream/animesalt/one-piece-1071/sub",
		},
		{
			name:   "animesalt ipv6 loopback",
			rawURL: "http://[::1]:9189/stream/animesalt/one-piece-1071/sub",
		},
		{
			name:   "pahenime manifest and segments",
			rawURL: "http://localhost:9189/stream/pahenime?episode=abc12345&quality=1080p&audioIndex=0&serverIndex=0",
		},
		{
			name:   "reanime stream route",
			rawURL: "http://localhost:9189/stream/reanime/16498/sub/1",
		},
		{
			name:    "other api route stays blocked",
			rawURL:  "http://localhost:9189/episodes/16498",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "path prefix must be a real boundary",
			rawURL:  "http://localhost:9189/stream/pahenimex",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "different port stays blocked",
			rawURL:  "http://localhost:9190/stream/animesalt/foo/sub",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "dot segment cannot escape the stream prefix",
			rawURL:  "http://localhost:9189/stream/animesalt/../admin",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "encoded dot segment cannot escape the stream prefix",
			rawURL:  "http://localhost:9189/stream/animesalt/%2e%2e/admin",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "different scheme stays blocked",
			rawURL:  "https://localhost:9189/stream/animesalt/foo/sub",
			wantErr: ErrBlockedHostname,
		},
		{
			name:    "untrusted private address stays blocked",
			rawURL:  "http://10.0.0.5/stream/animesalt/foo/sub",
			wantErr: ErrPrivateIP,
		},
		{
			name:    "non http scheme stays blocked",
			rawURL:  "ftp://localhost:9189/stream/animesalt/foo/sub",
			wantErr: ErrBlockedScheme,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateURLWithTrusted(tc.rawURL, nil, false, trusted)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected trusted URL to pass, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestTrustedOriginsBypassTokenAllowlistEnforcement(t *testing.T) {
	trusted := AnivexaTrustedOrigins("http://localhost:9189/")
	allowlist := NewAllowlist() // intentionally empty

	if _, err := ValidateURLWithTrusted(
		"http://localhost:9189/stream/pahenime?episode=abc12345&quality=720p",
		allowlist, true, trusted,
	); err != nil {
		t.Fatalf("expected trusted API stream to bypass allowlist enforcement, got %v", err)
	}
}

func TestNewTrustedOriginRejectsInvalidBase(t *testing.T) {
	for _, base := range []string{"", "localhost:9189", "ftp://localhost:9189", "http://"} {
		if _, ok := NewTrustedOrigin(base, "/stream/animesalt"); ok {
			t.Fatalf("expected %q to be rejected", base)
		}
	}
}

func TestIsTrustedURL(t *testing.T) {
	trusted := AnivexaTrustedOrigins("http://localhost:9189")
	if !IsTrustedURL("http://localhost:9189/stream/animesalt/foo/sub", trusted) {
		t.Fatal("expected animesalt stream URL to be trusted")
	}
	if IsTrustedURL("http://localhost:9189/watch/animesalt/16498/sub/animesalt-foo", trusted) {
		t.Fatal("expected watch route to be untrusted")
	}
	if IsTrustedURL("http://localhost:9189/stream/animesalt/foo/sub", nil) {
		t.Fatal("expected nil trusted origins to reject the URL")
	}
}
