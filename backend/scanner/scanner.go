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
	return s.scanImage(ctx, ImageScanOptions{Image: image}, true)
}

func (s *Service) ScanImageWithOptions(ctx context.Context, options ImageScanOptions) (store.ScanResult, error) {
	return s.scanImage(ctx, options, false)
}

func (s *Service) scanImage(ctx context.Context, options ImageScanOptions, includeSBOM bool) (store.ScanResult, error) {
	if err := s.ValidateImageName(options.Image); err != nil {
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
