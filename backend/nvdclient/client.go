package nvdclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client

	mu    sync.RWMutex
	cache map[string]float64
}

func New(baseURL, apiKey string) *Client {
	resolvedBaseURL := strings.TrimSpace(baseURL)
	if resolvedBaseURL == "" {
		resolvedBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}

	return &Client{
		baseURL: strings.TrimRight(resolvedBaseURL, "/"),
		apiKey:  strings.TrimSpace(apiKey),
		httpClient: &http.Client{
			Timeout: 8 * time.Second,
		},
		cache: make(map[string]float64),
	}
}

func (c *Client) LookupScores(ctx context.Context, cveIDs []string) map[string]float64 {
	results := make(map[string]float64)

	uniqueIDs := make(map[string]struct{}, len(cveIDs))
	for _, cveID := range cveIDs {
		normalized := normalizeCVEID(cveID)
		if normalized == "" {
			continue
		}
		uniqueIDs[normalized] = struct{}{}
	}

	for cveID := range uniqueIDs {
		if cached, ok := c.cachedScore(cveID); ok {
			results[cveID] = cached
			continue
		}

		score, ok, err := c.fetchScore(ctx, cveID)
		if err != nil || !ok {
			continue
		}

		c.setCachedScore(cveID, score)
		results[cveID] = score
	}

	return results
}

func (c *Client) fetchScore(ctx context.Context, cveID string) (float64, bool, error) {
	endpoint := c.baseURL + "?cveId=" + url.QueryEscape(cveID)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, false, err
	}
	request.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		request.Header.Set("apiKey", c.apiKey)
	}

	response, err := c.httpClient.Do(request)
	if err != nil {
		return 0, false, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("nvd api status %d", response.StatusCode)
	}

	var payload nvdResponse
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		return 0, false, err
	}

	for _, vulnerability := range payload.Vulnerabilities {
		score, ok := extractBaseScore(vulnerability.CVE.Metrics)
		if ok {
			return score, true, nil
		}
	}

	return 0, false, nil
}

func extractBaseScore(metrics nvdMetrics) (float64, bool) {
	if len(metrics.CVSSMetricV31) > 0 {
		return metrics.CVSSMetricV31[0].CVSSData.BaseScore, true
	}
	if len(metrics.CVSSMetricV30) > 0 {
		return metrics.CVSSMetricV30[0].CVSSData.BaseScore, true
	}
	if len(metrics.CVSSMetricV2) > 0 {
		return metrics.CVSSMetricV2[0].CVSSData.BaseScore, true
	}
	return 0, false
}

func (c *Client) cachedScore(cveID string) (float64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	score, ok := c.cache[cveID]
	return score, ok
}

func (c *Client) setCachedScore(cveID string, score float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache[cveID] = score
}

func normalizeCVEID(cveID string) string {
	trimmed := strings.TrimSpace(strings.ToUpper(cveID))
	if !strings.HasPrefix(trimmed, "CVE-") {
		return ""
	}
	return trimmed
}

type nvdResponse struct {
	Vulnerabilities []nvdVulnerability `json:"vulnerabilities"`
}

type nvdVulnerability struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID      string     `json:"id"`
	Metrics nvdMetrics `json:"metrics"`
}

type nvdMetrics struct {
	CVSSMetricV31 []nvdMetricV3 `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdMetricV3 `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdMetricV2 `json:"cvssMetricV2"`
}

type nvdMetricV3 struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdMetricV2 struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	BaseScore float64 `json:"baseScore"`
}
