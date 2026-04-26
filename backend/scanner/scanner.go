package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"trivy-uo/backend/nvdclient"
	"trivy-uo/backend/parser"
	"trivy-uo/backend/store"
)

var imageNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9/._:@-]+$`)

var (
	ErrInvalidImageName  = errors.New("invalid image name")
	ErrInvalidAuthURL    = errors.New("invalid auth url")
	ErrScanCommandFailed = errors.New("scan command failed")
	ErrReportParseFailed = errors.New("failed to parse trivy report")
)

type scanError struct {
	kind error
	err  error
}

func (e *scanError) Error() string {
	return e.err.Error()
}

func (e *scanError) Unwrap() error {
	return errors.Join(e.kind, e.err)
}

func wrapScanError(kind error, err error) error {
	if err == nil {
		return nil
	}
	return &scanError{kind: kind, err: err}
}

func IsInvalidInput(err error) bool {
	return errors.Is(err, ErrInvalidImageName) || errors.Is(err, ErrInvalidAuthURL)
}

func IsUpstreamFailure(err error) bool {
	return errors.Is(err, ErrScanCommandFailed)
}

func IsParseFailure(err error) bool {
	return errors.Is(err, ErrReportParseFailed)
}

type Service struct {
	TrivyServerURL      string
	nvdClient           *nvdclient.Client
	allowedAuthURLHosts map[string]struct{}
}

type ImageScanOptions struct {
	Image    string
	Username string
	Password string
	AuthURL  string
}

func New(trivyServerURL string, nvd *nvdclient.Client) *Service {
	allowedHosts := make(map[string]struct{})
	for _, host := range strings.Split(strings.TrimSpace(os.Getenv("TRIVY_ALLOWED_AUTH_HOSTS")), ",") {
		trimmed := strings.ToLower(strings.TrimSpace(host))
		if trimmed == "" {
			continue
		}
		allowedHosts[trimmed] = struct{}{}
	}

	return &Service{TrivyServerURL: trivyServerURL, nvdClient: nvd, allowedAuthURLHosts: allowedHosts}
}

func (s *Service) ValidateImageName(image string) error {
	if image == "" {
		return fmt.Errorf("%w: image cannot be empty", ErrInvalidImageName)
	}
	if !imageNameRegex.MatchString(image) {
		return fmt.Errorf("%w: %s", ErrInvalidImageName, image)
	}
	return nil
}

func (s *Service) ValidateAuthURL(raw string) error {
	authURL := strings.TrimSpace(raw)
	if authURL == "" {
		return nil
	}
	if len(s.allowedAuthURLHosts) == 0 {
		return fmt.Errorf("%w: authUrl is disabled", ErrInvalidAuthURL)
	}

	parsed, err := url.Parse(authURL)
	if err != nil {
		return fmt.Errorf("%w: invalid URL", ErrInvalidAuthURL)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("%w: only https authUrl is allowed", ErrInvalidAuthURL)
	}
	hostname := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if hostname == "" {
		return fmt.Errorf("%w: missing authUrl host", ErrInvalidAuthURL)
	}
	if ip := net.ParseIP(hostname); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalMulticast() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("%w: private or local authUrl host is not allowed", ErrInvalidAuthURL)
		}
	}
	if hostname == "localhost" || strings.HasSuffix(hostname, ".local") {
		return fmt.Errorf("%w: local hostname is not allowed", ErrInvalidAuthURL)
	}
	if _, ok := s.allowedAuthURLHosts[hostname]; !ok {
		return fmt.Errorf("%w: host not allowlisted", ErrInvalidAuthURL)
	}
	return nil
}

func (s *Service) ScanImage(ctx context.Context, image string) (store.ScanResult, error) {
	return s.scanImage(ctx, ImageScanOptions{Image: image}, true)
}

func (s *Service) ScanImageWithOptions(ctx context.Context, options ImageScanOptions) (store.ScanResult, error) {
	return s.scanImage(ctx, options, false)
}

func (s *Service) scanImage(ctx context.Context, options ImageScanOptions, includeSBOM bool) (store.ScanResult, error) {
	if err := s.ValidateImageName(options.Image); err != nil {
		return store.ScanResult{}, err
	}
	if err := s.ValidateAuthURL(options.AuthURL); err != nil {
		return store.ScanResult{}, err
	}

	start := time.Now()
	log.Printf("trivy scan start image=%q trivy_server=%q username_set=%t auth_url_set=%t", options.Image, s.TrivyServerURL, strings.TrimSpace(options.Username) != "", strings.TrimSpace(options.AuthURL) != "")

	vulnReportRaw, stderrText, err := s.runTrivy(ctx, options, []string{"image", "--server", s.TrivyServerURL, "--format", "json", options.Image})
	if err != nil {
		log.Printf("trivy scan failed image=%q duration_ms=%d err=%v stderr=%q", options.Image, time.Since(start).Milliseconds(), err, truncate(stderrText, 1200))
		return store.ScanResult{}, wrapScanError(ErrScanCommandFailed, fmt.Errorf("scan command failed: %w: %s", err, stderrText))
	}

	report, err := parser.ParseReport(vulnReportRaw)
	if err != nil {
		log.Printf("trivy parse failed image=%q duration_ms=%d err=%v", options.Image, time.Since(start).Milliseconds(), err)
		return store.ScanResult{}, wrapScanError(ErrReportParseFailed, fmt.Errorf("failed to parse trivy report: %w", err))
	}

	scannedImage := report.ArtifactName
	if scannedImage == "" {
		scannedImage = options.Image
	}

	vulnerabilities := parser.FlattenVulnerabilities(report)
	vulnerabilities = s.enrichCVSS(ctx, vulnerabilities)

	sbomFormat := ""
	sbomSpecVersion := ""
	sbomComponents := []parser.SBOMComponent{}

	if includeSBOM {
		sbomRaw, sbomStderr, sbomErr := s.runTrivy(ctx, options, []string{"image", "--server", s.TrivyServerURL, "--scanners", "vuln", "--format", "cyclonedx", options.Image})
		if sbomErr != nil {
			log.Printf("trivy sbom generation failed image=%q duration_ms=%d err=%v stderr=%q", options.Image, time.Since(start).Milliseconds(), sbomErr, truncate(sbomStderr, 1200))
		} else {
			doc, parseErr := parser.ParseCycloneDX(sbomRaw)
			if parseErr != nil {
				log.Printf("trivy sbom parse failed image=%q duration_ms=%d err=%v", options.Image, time.Since(start).Milliseconds(), parseErr)
			} else {
				sbomFormat = strings.TrimSpace(doc.BOMFormat)
				sbomSpecVersion = strings.TrimSpace(doc.SpecVersion)
				sbomComponents = parser.NormalizeCycloneDX(doc, vulnerabilities)
			}
		}
	}

	result := store.ScanResult{
		Image:           scannedImage,
		ScannedAt:       time.Now().UTC(),
		Vulnerabilities: vulnerabilities,
		SBOMFormat:      sbomFormat,
		SBOMSpecVersion: sbomSpecVersion,
		SBOMComponents:  sbomComponents,
	}

	log.Printf("trivy scan completed image=%q duration_ms=%d vulnerabilities=%d", result.Image, time.Since(start).Milliseconds(), len(result.Vulnerabilities))
	return result, nil
}

func (s *Service) enrichCVSS(ctx context.Context, vulnerabilities []parser.DetectedVulnerability) []parser.DetectedVulnerability {
	if len(vulnerabilities) == 0 || s.nvdClient == nil {
		return vulnerabilities
	}

	missing := make([]string, 0, len(vulnerabilities))
	for _, vulnerability := range vulnerabilities {
		if vulnerability.CVSSScore != nil {
			continue
		}
		missing = append(missing, vulnerability.VulnerabilityID)
	}

	if len(missing) == 0 {
		return vulnerabilities
	}

	scores := s.nvdClient.LookupScores(ctx, missing)
	if len(scores) == 0 {
		return vulnerabilities
	}

	for idx := range vulnerabilities {
		if vulnerabilities[idx].CVSSScore != nil {
			continue
		}
		if score, ok := scores[strings.ToUpper(strings.TrimSpace(vulnerabilities[idx].VulnerabilityID))]; ok {
			resolved := score
			vulnerabilities[idx].CVSSScore = &resolved
		}
	}

	return vulnerabilities
}

func (s *Service) runTrivy(ctx context.Context, options ImageScanOptions, args []string) ([]byte, string, error) {
	finalArgs := append([]string(nil), args...)
	if username := strings.TrimSpace(options.Username); username != "" {
		if len(finalArgs) > 0 {
			last := finalArgs[len(finalArgs)-1]
			finalArgs = append(finalArgs[:len(finalArgs)-1], "--username", username, last)
		} else {
			finalArgs = append(finalArgs, "--username", username)
		}
	}

	cmd := exec.CommandContext(ctx, "trivy", finalArgs...)
	cmd.Env = os.Environ()
	if strings.TrimSpace(options.Password) != "" {
		cmd.Env = append(cmd.Env, "TRIVY_PASSWORD="+options.Password)
	}
	if authURL := strings.TrimSpace(options.AuthURL); authURL != "" {
		cmd.Env = append(cmd.Env, "TRIVY_AUTH_URL="+authURL)
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	return stdout.Bytes(), strings.TrimSpace(stderr.String()), err
}

func truncate(value string, maxLen int) string {
	if maxLen <= 0 || len(value) <= maxLen {
		return value
	}
	return value[:maxLen] + "..."
}
