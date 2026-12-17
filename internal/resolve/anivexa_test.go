package resolve

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"stream-proxy/internal/config"
)

func TestGetWatchAcceptsFlexibleEpisodeNumbers(t *testing.T) {
	tests := []struct {
		name      string
		response  string
		wantValue float64
	}{
		{
			name:      "decimal number",
			response:  `{"anilistId":16498,"episode":1.5,"audio":"sub","streams":[]}`,
			wantValue: 1.5,
		},
		{
			name:      "numeric string",
			response:  `{"anilistId":16498,"episode":"12","audio":"sub","streams":[]}`,
			wantValue: 12,
		},
		{
			name:      "null",
			response:  `{"anilistId":16498,"episode":null,"audio":"sub","streams":[]}`,
			wantValue: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.response))
			}))
			defer srv.Close()

			client := NewAnivexaClient(&config.Config{AnivexaBase: srv.URL})
			wr, err := client.GetWatch(context.Background(), "anihq", 16498, "sub", "1.5")
			if err != nil {
				t.Fatalf("GetWatch returned error: %v", err)
			}
			if got := float64(wr.Episode); got != tc.wantValue {
				t.Fatalf("episode = %v, want %v", got, tc.wantValue)
			}

			encoded, err := json.Marshal(wr.Episode)
			if err != nil {
				t.Fatalf("marshal episode: %v", err)
			}
			if got := string(encoded); got != jsonNumber(tc.wantValue) {
				t.Fatalf("marshaled episode = %s, want %s", got, jsonNumber(tc.wantValue))
			}
		})
	}
}

func jsonNumber(v float64) string {
	encoded, _ := json.Marshal(v)
	return string(encoded)
}

func TestWatchResponseResolvedEpisode(t *testing.T) {
	tests := []struct {
		name string
		wr   WatchResponse
		want EpisodeNumber
	}{
		{name: "episode field", wr: WatchResponse{Episode: 1.5}, want: 1.5},
		{name: "reanime ep field", wr: WatchResponse{Ep: 7}, want: 7},
		{name: "episode wins", wr: WatchResponse{Episode: 3, Ep: 7}, want: 3},
		{name: "zero", wr: WatchResponse{Episode: 0, Ep: 0}, want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.wr.ResolvedEpisode(); got != tc.want {
				t.Fatalf("ResolvedEpisode = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGetWatchPreservesProviderEpisodeIDs(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		audio    string
		ep       string
		wantPath string
	}{
		{
			name:     "animesalt slug",
			provider: "animesalt",
			audio:    "sub",
			ep:       "one-piece-1071",
			wantPath: "/watch/animesalt/16498/sub/animesalt-one-piece-1071",
		},
		{
			name:     "anihq decimal",
			provider: "anihq",
			audio:    "sub",
			ep:       "1.5",
			wantPath: "/watch/anihq/16498/sub/anihq-1.5",
		},
		{
			name:     "standard numeric",
			provider: "kaa",
			audio:    "dub",
			ep:       "12",
			wantPath: "/watch/kaa/16498/dub/kaa-12",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"anilistId": 16498,
					"episode":   1,
					"audio":     "sub",
					"streams":   []any{},
				})
			}))
			defer srv.Close()

			client := NewAnivexaClient(&config.Config{AnivexaBase: srv.URL})
			if _, err := client.GetWatch(context.Background(), tc.provider, 16498, tc.audio, tc.ep); err != nil {
				t.Fatalf("GetWatch returned error: %v", err)
			}
			if gotPath != tc.wantPath {
				t.Fatalf("route = %q, want %q", gotPath, tc.wantPath)
			}
		})
	}
}
