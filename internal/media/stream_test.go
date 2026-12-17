package media

import "testing"

func TestDetectKindMPEGTS(t *testing.T) {
	body := make([]byte, 189)
	body[0] = 0x47
	body[188] = 0x47

	if got := DetectKind(body, "application/octet-stream"); got != MediaKindHLS {
		t.Fatalf("DetectKind = %v, want MediaKindHLS", got)
	}
	if got := DetectKind(body, "video/mp2t"); got != MediaKindHLS {
		t.Fatalf("DetectKind(video/mp2t) = %v, want MediaKindHLS", got)
	}
}

func TestCorrectContentTypeMPEGTS(t *testing.T) {
	body := make([]byte, 189)
	body[0] = 0x47
	body[188] = 0x47

	if got := correctContentType(body, "application/octet-stream"); got != "video/mp2t" {
		t.Fatalf("correctContentType = %q, want video/mp2t", got)
	}
}

func TestCorrectContentTypeShortMPEGTSDoesNotPanic(t *testing.T) {
	body := make([]byte, 188)
	body[0] = 0x47

	if got := correctContentType(body, "application/octet-stream"); got != "application/octet-stream" {
		t.Fatalf("correctContentType = %q, want upstream content type", got)
	}
}

func TestCorrectContentTypeFMP4(t *testing.T) {
	body := []byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p'}

	if got := correctContentType(body, "application/octet-stream"); got != "video/mp4" {
		t.Fatalf("correctContentType = %q, want video/mp4", got)
	}
}


// --- Challenge / HTML misclassification guards ---

func tsBody(n int) []byte {
	b := make([]byte, n)
	for i := 0; i < len(b); i += 188 {
		b[i] = 0x47
	}
	return b
}

// nekotube (AniKoto) serves real MPEG-TS with a disguised Content-Type that
// used to trip the Cloudflare challenge heuristic -> 502 on every segment.
func TestIsChallengeResponseDisguisedTSNotChallenge(t *testing.T) {
	body := tsBody(512)
	for _, ct := range []string{
		"text/vnd.trolltech.linguist; charset=utf-8",
		"text/html",
		"image/jpeg",
		"",
	} {
		if isChallengeResponse(body, ct) {
			t.Fatalf("isChallengeResponse(TS, %q) = true, want false", ct)
		}
	}
}

func TestIsChallengeResponseStillDetectsHTMLChallenge(t *testing.T) {
	html := []byte("<!DOCTYPE html><html><title>Just a moment...</title>cdn-cgi/challenge-platform</html>")
	if !isChallengeResponse(html, "text/html; charset=utf-8") {
		t.Fatal("isChallengeResponse(challenge HTML) = false, want true")
	}
	// Disguised CT must not hide a genuine challenge page either.
	if !isChallengeResponse(html, "text/vnd.trolltech.linguist") {
		t.Fatal("isChallengeResponse(challenge HTML, disguised CT) = false, want true")
	}
}

func TestIsChallengeResponseEncryptedSegmentNotChallenge(t *testing.T) {
	// FlixCloud segments are AES-encrypted high-entropy bytes with no
	// recognizable signature; they must never be treated as challenges.
	body := make([]byte, 512)
	for i := range body {
		body[i] = byte(i*31 + 7)
	}
	if isChallengeResponse(body, "image/png") {
		t.Fatal("isChallengeResponse(encrypted segment, image/png) = true, want false")
	}
}

func TestIsHTMLResponse(t *testing.T) {
	if !isHTMLResponse([]byte("<!DOCTYPE html><html><body>embed page</body></html>"), "text/html") {
		t.Fatal("isHTMLResponse(HTML page, text/html) = false, want true")
	}
	if !isHTMLResponse([]byte("<html lang=\"eng\">  "), "application/xhtml+xml") {
		t.Fatal("isHTMLResponse(HTML body, xhtml ct) = false, want true")
	}
	if isHTMLResponse(tsBody(512), "text/html") {
		t.Fatal("isHTMLResponse(TS mislabeled text/html) = true, want false")
	}
	if isHTMLResponse([]byte("#EXTM3U\n#EXT-X-VERSION:3\n"), "text/html") {
		t.Fatal("isHTMLResponse(m3u8 mislabeled text/html) = true, want false")
	}
	if isHTMLResponse([]byte{}, "video/mp4") {
		t.Fatal("isHTMLResponse(empty, video/mp4) = true, want false")
	}
}

func TestLooksLikeMedia(t *testing.T) {
	cases := []struct {
		name string
		body []byte
		want bool
	}{
		{"m3u8", []byte("#EXTM3U\n#EXT-X-STREAM-INF\n"), true},
		{"ftyp", []byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p'}, true},
		{"ts", tsBody(189), true},
		{"mpd", []byte("<?xml version=\"1.0\"?><MPD></MPD>"), true},
		{"webm", []byte{0x1a, 0x45, 0xdf, 0xa3, 0x00}, true},
		{"html", []byte("<!DOCTYPE html><html>"), false},
		{"json", []byte(`{"error":"nope"}`), false},
		{"short", []byte{0x47}, false},
	}
	for _, tc := range cases {
		if got := looksLikeMedia(tc.body); got != tc.want {
			t.Errorf("looksLikeMedia(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}


// --- Disguised image Content-Type ---

// FlixCloud serves AES-encrypted TS segments as image/webp; the proxy must
// not forward the image type for a non-image body.
func TestCorrectContentTypeDisguisedImage(t *testing.T) {
	body := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	if got := correctContentType(body, "image/webp"); got != "application/octet-stream" {
		t.Fatalf("correctContentType(encrypted, image/webp) = %q, want application/octet-stream", got)
	}
	// A real JPEG body keeps its type.
	jpeg := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46}
	if got := correctContentType(jpeg, "image/jpeg"); got != "image/jpeg" {
		t.Fatalf("correctContentType(real jpeg) = %q, want image/jpeg", got)
	}
	// Non-image types are unaffected.
	if got := correctContentType(body, "video/mp2t"); got != "video/mp2t" {
		t.Fatalf("correctContentType(encrypted, video/mp2t) = %q, want video/mp2t", got)
	}
}