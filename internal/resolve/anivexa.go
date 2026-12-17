package resolve

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"stream-proxy/internal/config"
	"stream-proxy/internal/policy"
)

type AnivexaClient struct {
	baseURL    string
	httpClient *http.Client
}

func NewAnivexaClient(cfg *config.Config) *AnivexaClient {
	return &AnivexaClient{
		baseURL: config.NormalizeBaseURL(cfg.AnivexaBase),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}
}

type EpisodeSource struct {
	ID       string `json:"id"`
	Number   int    `json:"number"`
	Title    string `json:"title,omitempty"`
	Audio    string `json:"audio"`
	Duration int    `json:"duration,omitempty"`
}

type WatchResponse struct {
	AnilistID int           `json:"anilistId"`
	Episode   EpisodeNumber `json:"episode"`
	// ReAnime reports the numeric episode as "ep" instead of "episode".
	Ep       EpisodeNumber `json:"ep,omitempty"`
	Audio    string        `json:"audio"`
	Streams  []Stream      `json:"streams"`
	Sources  []Source      `json:"sources,omitempty"`
	Error    string        `json:"error,omitempty"`
	RawError string        `json:"Raw-ERROR,omitempty"`
}

// ResolvedEpisode returns the episode number regardless of which field the
// provider used.
func (wr *WatchResponse) ResolvedEpisode() EpisodeNumber {
	if wr == nil {
		return 0
	}
	if wr.Episode != 0 || wr.Ep == 0 {
		return wr.Episode
	}
	return wr.Ep
}

// EpisodeNumber is a JSON number that also accepts numeric strings. AniVexa
// providers are inconsistent: AniHQ/Pahenime emit decimal numbers (1.5) while
// Anikoto echoes the route string ("1"). MarshalJSON always emits a JSON number
// so the proxy response stays numeric.
type EpisodeNumber float64

func (n *EpisodeNumber) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		*n = 0
		return nil
	}
	if strings.HasPrefix(raw, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		raw = strings.TrimSpace(s)
		if raw == "" {
			*n = 0
			return nil
		}
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return fmt.Errorf("invalid episode number %q: %w", raw, err)
	}
	*n = EpisodeNumber(v)
	return nil
}

func (n EpisodeNumber) MarshalJSON() ([]byte, error) {
	v := float64(n)
	if math.IsNaN(v) || math.IsInf(v, 0) {
		v = 0
	}
	return []byte(strconv.FormatFloat(v, 'f', -1, 64)), nil
}

func (n EpisodeNumber) String() string {
	return strconv.FormatFloat(float64(n), 'f', -1, 64)
}

type Stream struct {
	URL                string            `json:"url"`
	Type               string            `json:"type"`
	Server             string            `json:"server,omitempty"`
	Referer            string            `json:"referer,omitempty"`
	EmbedURL           string            `json:"embed,omitempty"`
	Headers            map[string]string `json:"headers,omitempty"`
	Subtitles          []Subtitle        `json:"subtitles,omitempty"`
	Priority           float64           `json:"priority,omitempty"`
	IsActive           bool              `json:"isActive,omitempty"`
	PlaylistKey        string            `json:"playlist_key,omitempty"`
	Key                string            `json:"key,omitempty"`
	ThumbnailsVTT      string            `json:"thumbnails_vtt,omitempty"`
	VideoTitle         string            `json:"video_title,omitempty"`
	Intro              *Chapter          `json:"intro,omitempty"`
	Outro              *Chapter          `json:"outro,omitempty"`
	Language           string            `json:"language,omitempty"`
	LanguageCode       string            `json:"languageCode,omitempty"`
	AvailableLanguages []LanguageInfo    `json:"availableLanguages,omitempty"`
	Proxied            bool              `json:"proxied,omitempty"`
	Quality            string            `json:"quality,omitempty"`
	AudioTrack         string            `json:"audioTrack,omitempty"`
}

// LanguageInfo accepts both shapes emitted by AniVexa:
//   - a plain string (e.g. "English")
//   - an object (e.g. {"name":"English","code":"en"})
type LanguageInfo struct {
	Name string `json:"name,omitempty"`
	Code string `json:"code,omitempty"`
}

func (l *LanguageInfo) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		l.Name = name
		l.Code = ""
		return nil
	}
	type languageInfo LanguageInfo
	var out languageInfo
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*l = LanguageInfo(out)
	return nil
}

type Source struct {
	Name          string            `json:"name"`
	URL           string            `json:"url"`
	ExtractedURL  string            `json:"extractedUrl,omitempty"`
	ExtractedType string            `json:"extractedType,omitempty"`
	Type          string            `json:"type"`
	Headers       map[string]string `json:"headers,omitempty"`
	Priority      float64           `json:"priority,omitempty"`
	Downloads     *Download         `json:"downloads,omitempty"`
}

type Download struct {
	SourceName  string `json:"sourceName"`
	DownloadURL string `json:"downloadUrl"`
}

type Subtitle struct {
	URL     string `json:"url"`
	Label   string `json:"label"`
	Srclang string `json:"srclang"`
	Format  string `json:"format,omitempty"`
	Default bool   `json:"default,omitempty"`
	Source  string `json:"source,omitempty"`
}

type Chapter struct {
	Start int    `json:"start"`
	End   int    `json:"end"`
	Title string `json:"title,omitempty"`
}

func (c *AnivexaClient) GetWatch(ctx context.Context, provider string, anilistID int, audio string, ep string) (*WatchResponse, error) {
	// Map provider to anivexa route
	route := c.buildWatchRoute(provider, anilistID, audio, ep)
	if route == "" {
		return nil, fmt.Errorf("unknown provider: %s", provider)
	}

	reqURL := c.baseURL + route
	req, err := http.NewRequestWithContext(ctx, "GET", reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var wr WatchResponse
	if err := json.NewDecoder(resp.Body).Decode(&wr); err != nil {
		return nil, err
	}

	// Don't error on non-200 if we got a parseable response with error info
	// Let NormalizeSources classify it (no_source vs upstream_error)
	return &wr, nil
}

func (c *AnivexaClient) buildWatchRoute(provider string, anilistID int, audio string, ep string) string {
	// Episode IDs are not always numeric: AnimeSalt uses slugs and AniHQ /
	// Pahenime allow decimal episode numbers, so keep the caller's value intact.
	ep = url.PathEscape(strings.TrimSpace(ep))
	// Standard pattern: /watch/<provider>/<anilistID>/<audio>/<provider>-<ep>
	return fmt.Sprintf("/watch/%s/%d/%s/%s-%s", provider, anilistID, audio, provider, ep)
}

type NormalizedSource struct {
	ID                 string
	Kind               string // hls, mp4, dash, embed, json
	Server             string
	URL                string
	Headers            map[string]string
	Referer            string
	Subtitles          []Subtitle
	Priority           float64
	IsActive           bool
	Expiry             time.Time
	Codec              string // flixcloud-b64-xor, none
	PlaylistKey        string
	ThumbnailsVTT      string
	VideoTitle         string
	Intro              *Chapter
	Outro              *Chapter
	Provider           string
	ErrorClass         string // ok, no_source, upstream_error
	RawError           string
	Language           string         `json:"Language,omitempty"`
	LanguageCode       string         `json:"LanguageCode,omitempty"`
	AvailableLanguages []LanguageInfo `json:"AvailableLanguages,omitempty"`
	Proxied            bool           `json:"Proxied,omitempty"`
	Quality            string         `json:"Quality,omitempty"`
	AudioTrack         string         `json:"AudioTrack,omitempty"`
}

func NormalizeSources(wr *WatchResponse, provider string) []NormalizedSource {
	if wr == nil {
		return nil
	}

	var out []NormalizedSource

	// Process streams
	for _, s := range wr.Streams {
		if s.URL == "" {
			continue
		}
		kind := inferKind(s.URL, s.Type)
		headers := s.Headers
		if headers == nil {
			headers = make(map[string]string)
		}
		if s.Referer != "" {
			headers["Referer"] = s.Referer
		}

		ns := NormalizedSource{
			ID:                 fmt.Sprintf("%s-%s-%s", provider, s.Server, wr.ResolvedEpisode().String()),
			Kind:               kind,
			Server:             s.Server,
			URL:                s.URL,
			Headers:            headers,
			Referer:            s.Referer,
			Subtitles:          s.Subtitles,
			Priority:           s.Priority,
			IsActive:           s.IsActive,
			Codec:              inferCodec(provider, s.URL),
			PlaylistKey:        s.PlaylistKey,
			ThumbnailsVTT:      s.ThumbnailsVTT,
			VideoTitle:         s.VideoTitle,
			Intro:              s.Intro,
			Outro:              s.Outro,
			Provider:           provider,
			ErrorClass:         "ok",
			Language:           s.Language,
			LanguageCode:       s.LanguageCode,
			AvailableLanguages: s.AvailableLanguages,
			Proxied:            s.Proxied,
			Quality:            s.Quality,
			AudioTrack:         s.AudioTrack,
		}
		out = append(out, ns)
	}

	// Process legacy `sources` entries (name/url/extractedUrl shape)
	for _, s := range wr.Sources {
		url := s.ExtractedURL
		if url == "" {
			url = s.URL
		}
		if url == "" {
			continue
		}
		kind := inferKind(url, s.ExtractedType)
		if kind == "" {
			kind = inferKind(url, s.Type)
		}
		headers := s.Headers
		if headers == nil {
			headers = make(map[string]string)
		}

		ns := NormalizedSource{
			ID:         fmt.Sprintf("%s-%s-%s", provider, s.Name, strings.ReplaceAll(s.Type, "/", "-")),
			Kind:       kind,
			Server:     s.Name,
			URL:        url,
			Headers:    headers,
			Priority:   s.Priority,
			Codec:      inferCodec(provider, url),
			Provider:   provider,
			ErrorClass: "ok",
		}
		out = append(out, ns)
	}

	// Handle error responses
	if wr.Error != "" && len(out) == 0 {
		errClass := "upstream_error"
		msg := strings.ToLower(wr.Error)
		if strings.Contains(msg, "match not found") || strings.Contains(msg, "not found") || strings.Contains(msg, "404") {
			errClass = "no_source"
		}
		out = append(out, NormalizedSource{
			Provider:   provider,
			ErrorClass: errClass,
			RawError:   wr.Error,
		})
	}

	return out
}

func inferKind(urlStr, explicitType string) string {
	// Infer from URL first for direct stream patterns
	u := strings.ToLower(urlStr)
	if strings.Contains(u, ".m3u8") || strings.Contains(u, "mpegurl") || strings.Contains(u, "master.m3u8") || strings.Contains(u, "playlist.m3u8") {
		return "hls"
	}
	if strings.Contains(u, ".mpd") || strings.Contains(u, "manifest.mpd") {
		return "dash"
	}
	if strings.Contains(u, ".mp4") || strings.Contains(u, "video.mp4") {
		return "mp4"
	}

	// Then check explicit type
	if explicitType != "" {
		switch explicitType {
		case "hls", "m3u8":
			return "hls"
		case "mp4":
			return "mp4"
		case "dash", "mpd":
			return "dash"
		case "embed", "iframe":
			return "embed"
		}
	}

	// Fallback URL patterns for embed
	if strings.Contains(u, "embed") || strings.Contains(u, "iframe") || strings.Contains(u, "/e/") || strings.Contains(u, "ok.ru") || strings.Contains(u, "streamlare") || strings.Contains(u, "streamsb") {
		return "embed"
	}
	return "unknown"
}

func inferCodec(provider, urlStr string) string {
	if provider == "reanime" && strings.Contains(urlStr, "flixcloud") {
		return "flixcloud-b64-xor"
	}
	return "none"
}

// ValidateRedirectFunc for upstream client
func ValidateRedirectFunc(allowlist *policy.Allowlist) func(*url.URL) error {
	return func(u *url.URL) error {
		host := u.Hostname()
		if host == "" {
			return policy.ErrInvalidURL
		}
		if !allowlist.IsAllowed(host) {
			return policy.ErrHostNotAllowed
		}
		return nil
	}
}
