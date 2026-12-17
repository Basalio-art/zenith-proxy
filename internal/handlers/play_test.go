package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"stream-proxy/internal/config"
)

func TestPlayStreamsTrustedAnivexaHLS(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream/pahenime" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("resource") == "" {
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
			fmt.Fprintf(w, "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\nhttp://%s/stream/pahenime?episode=abc12345&quality=1080p&resource=Zm9v\n", r.Host)
			return
		}

		// Pahenime segments are fMP4 in production, but this test uses a short
		// MPEG-TS body so the content-type correction is observable.
		w.Header().Set("Content-Type", "application/octet-stream")
		segment := make([]byte, 189)
		segment[0] = 0x47
		segment[188] = 0x47
		_, _ = w.Write(segment)
	}))
	defer api.Close()

	cfg := config.Load()
	cfg.AnivexaBase = config.NormalizeBaseURL(api.URL)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/stream/proxy", Play(cfg))

	masterURL := api.URL + "/stream/pahenime?episode=abc12345&quality=1080p"
	masterPath := "/stream/proxy?" + url.Values{"url": {masterURL}}.Encode()
	masterReq := httptest.NewRequest(http.MethodGet, masterPath, nil)
	masterRec := httptest.NewRecorder()
	router.ServeHTTP(masterRec, masterReq)

	if masterRec.Code != http.StatusOK {
		t.Fatalf("master status = %d, body = %s", masterRec.Code, masterRec.Body.String())
	}
	if ct := masterRec.Header().Get("Content-Type"); !strings.Contains(ct, "mpegurl") {
		t.Fatalf("master content-type = %q", ct)
	}

	var segmentPath string
	for _, line := range strings.Split(masterRec.Body.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "/stream/proxy?") {
			segmentPath = line
			break
		}
	}
	if segmentPath == "" {
		t.Fatalf("rewritten manifest has no proxy segment URL:\n%s", masterRec.Body.String())
	}

	segmentReq := httptest.NewRequest(http.MethodGet, segmentPath, nil)
	segmentRec := httptest.NewRecorder()
	router.ServeHTTP(segmentRec, segmentReq)

	if segmentRec.Code != http.StatusOK {
		t.Fatalf("segment status = %d, body = %s", segmentRec.Code, segmentRec.Body.String())
	}
	if ct := segmentRec.Header().Get("Content-Type"); ct != "video/mp2t" {
		t.Fatalf("segment content-type = %q, want video/mp2t", ct)
	}
	if segmentRec.Body.Len() != 189 {
		t.Fatalf("segment length = %d, want 189", segmentRec.Body.Len())
	}
}

func TestPlayRejectsUntrustedLoopbackPath(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	cfg := config.Load()
	cfg.AnivexaBase = config.NormalizeBaseURL(api.URL)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/stream/proxy", Play(cfg))

	target := api.URL + "/not-a-stream"
	req := httptest.NewRequest(http.MethodGet, "/stream/proxy?"+url.Values{"url": {target}}.Encode(), nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
}
