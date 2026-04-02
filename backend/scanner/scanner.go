package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"trivy-uo/backend/parser"
	"trivy-uo/backend/store"
)

var imageNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9/._:@-]+$`)

var (
	ErrInvalidImageName  = errors.New("invalid image name")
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
	return errors.Is(err, ErrInvalidImageName)
}

func IsUpstreamFailure(err error) bool {
	return errors.Is(err, ErrScanCommandFailed)
}

func IsParseFailure(err error) bool {
	return errors.Is(err, ErrReportParseFailed)
}

type Service struct {
	TrivyServerURL string
}

type ImageScanOptions struct {
	Image    string
	Username string
	Password string
	AuthURL  string
}

func New(trivyServerURL string) *Service {
	return &Service{TrivyServerURL: trivyServerURL}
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

func (s *Service) ScanImage(ctx context.Context, image string) (store.ScanResult, error) {
	return s.ScanImageWithOptions(ctx, ImageScanOptions{Image: image})
}

func (s *Service) ScanImageWithOptions(ctx context.Context, options ImageScanOptions) (store.ScanResult, error) {
	if err := s.ValidateImageName(options.Image); err != nil {
		return store.ScanResult{}, err
	}

	start := time.Now()
	log.Printf("trivy scan start image=%q trivy_server=%q username_set=%t auth_url_set=%t", options.Image, s.TrivyServerURL, strings.TrimSpace(options.Username) != "", strings.TrimSpace(options.AuthURL) != "")

	args := []string{"image", "--server", s.TrivyServerURL, "--format", "json"}
	if username := strings.TrimSpace(options.Username); username != "" {
		args = append(args, "--username", username)
	}
	args = append(args, options.Image)
	cmd := exec.CommandContext(ctx, "trivy", args...)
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

	if err := cmd.Run(); err != nil {
		stderrText := strings.TrimSpace(stderr.String())
		log.Printf("trivy scan failed image=%q duration_ms=%d err=%v stderr=%q", options.Image, time.Since(start).Milliseconds(), err, truncate(stderrText, 1200))
		return store.ScanResult{}, wrapScanError(ErrScanCommandFailed, fmt.Errorf("scan command failed: %w: %s", err, stderrText))
	}

	report, err := parser.ParseReport(stdout.Bytes())
	if err != nil {
		log.Printf("trivy parse failed image=%q duration_ms=%d err=%v", options.Image, time.Since(start).Milliseconds(), err)
		return store.ScanResult{}, wrapScanError(ErrReportParseFailed, fmt.Errorf("failed to parse trivy report: %w", err))
	}

	scannedImage := report.ArtifactName
	if scannedImage == "" {
		scannedImage = options.Image
	}

	result := store.ScanResult{
		Image:           scannedImage,
		ScannedAt:       time.Now().UTC(),
		Vulnerabilities: parser.FlattenVulnerabilities(report),
	}

	log.Printf("trivy scan completed image=%q duration_ms=%d vulnerabilities=%d", result.Image, time.Since(start).Milliseconds(), len(result.Vulnerabilities))
	return result, nil
}

func truncate(value string, maxLen int) string {
	if maxLen <= 0 || len(value) <= maxLen {
		return value
	}
	return value[:maxLen] + "..."
}
