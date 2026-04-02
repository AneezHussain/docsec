package metrics

import (
	"net/http"
	"strings"

	"trivy-uo/backend/store"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Service struct {
	registry *prometheus.Registry

	vulnerabilitiesTotal        *prometheus.GaugeVec
	cveCountBySeverity          *prometheus.GaugeVec
	cvePresenceBySeverity       *prometheus.GaugeVec
	fixableVulnerabilitiesTotal *prometheus.GaugeVec
	willNotFixTotal             *prometheus.GaugeVec
	fixDeferredTotal            *prometheus.GaugeVec
	lastScanTimestampSeconds    *prometheus.GaugeVec
}

type resultAggregation struct {
	severityCounts    map[string]int
	fixableBySeverity map[string]int
	seenCVEBySeverity map[string]map[string]struct{}
	willNotFix        int
	fixDeferred       int
}

func New() *Service {
	registry := prometheus.NewRegistry()

	s := &Service{
		registry: registry,
		vulnerabilitiesTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_vulnerabilities_total",
			Help: "Vulnerability count by image, severity and status.",
		}, []string{"image", "severity", "status"}),
		cveCountBySeverity: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_cve_count_by_severity",
			Help: "Total CVE count by image and severity.",
		}, []string{"image", "severity"}),
		cvePresenceBySeverity: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_cve_presence_by_severity",
			Help: "Presence (1) of a unique CVE by image, severity and cve_id.",
		}, []string{"image", "severity", "cve_id"}),
		fixableVulnerabilitiesTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_fixable_vulnerabilities_total",
			Help: "Total fixable vulnerabilities by image and severity.",
		}, []string{"image", "severity"}),
		willNotFixTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_will_not_fix_total",
			Help: "Total vulnerabilities marked as will_not_fix by image.",
		}, []string{"image"}),
		fixDeferredTotal: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_fix_deferred_total",
			Help: "Total vulnerabilities marked as fix_deferred or end_of_life by image.",
		}, []string{"image"}),
		lastScanTimestampSeconds: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "trivy_last_scan_timestamp_seconds",
			Help: "Unix timestamp of the last scan by image.",
		}, []string{"image"}),
	}

	registry.MustRegister(
		s.vulnerabilitiesTotal,
		s.cveCountBySeverity,
		s.cvePresenceBySeverity,
		s.fixableVulnerabilitiesTotal,
		s.willNotFixTotal,
		s.fixDeferredTotal,
		s.lastScanTimestampSeconds,
	)

	return s
}

func (s *Service) Handler() http.Handler {
	return promhttp.HandlerFor(s.registry, promhttp.HandlerOpts{Registry: s.registry})
}

func (s *Service) Rebuild(results []store.ScanResult) {
	s.vulnerabilitiesTotal.Reset()
	s.cveCountBySeverity.Reset()
	s.cvePresenceBySeverity.Reset()
	s.fixableVulnerabilitiesTotal.Reset()
	s.willNotFixTotal.Reset()
	s.fixDeferredTotal.Reset()
	s.lastScanTimestampSeconds.Reset()

	for _, result := range results {
		agg := s.aggregateResult(result)
		s.applyResultAggregation(result, agg)
	}
}

func (s *Service) aggregateResult(result store.ScanResult) resultAggregation {
	agg := resultAggregation{
		severityCounts:    map[string]int{},
		fixableBySeverity: map[string]int{},
		seenCVEBySeverity: map[string]map[string]struct{}{},
	}

	for _, vulnerability := range result.Vulnerabilities {
		severity := normalizeSeverity(vulnerability.Severity)
		status := normalizeStatus(vulnerability.Status)
		cveID := normalizeCVEID(vulnerability.VulnerabilityID)

		agg.severityCounts[severity]++
		s.vulnerabilitiesTotal.WithLabelValues(result.Image, severity, status).Add(1)

		if _, ok := agg.seenCVEBySeverity[severity]; !ok {
			agg.seenCVEBySeverity[severity] = map[string]struct{}{}
		}
		agg.seenCVEBySeverity[severity][cveID] = struct{}{}

		if status == "fixed" && strings.TrimSpace(vulnerability.FixedVersion) != "" {
			agg.fixableBySeverity[severity]++
		}
		if status == "will_not_fix" {
			agg.willNotFix++
		}
		if status == "fix_deferred" || status == "end_of_life" {
			agg.fixDeferred++
		}
	}

	return agg
}

func (s *Service) applyResultAggregation(result store.ScanResult, agg resultAggregation) {
	for severity, count := range agg.severityCounts {
		s.cveCountBySeverity.WithLabelValues(result.Image, severity).Set(float64(count))
	}

	for severity, cveIDs := range agg.seenCVEBySeverity {
		for cveID := range cveIDs {
			s.cvePresenceBySeverity.WithLabelValues(result.Image, severity, cveID).Set(1)
		}
	}

	for severity, count := range agg.fixableBySeverity {
		s.fixableVulnerabilitiesTotal.WithLabelValues(result.Image, severity).Set(float64(count))
	}

	s.willNotFixTotal.WithLabelValues(result.Image).Set(float64(agg.willNotFix))
	s.fixDeferredTotal.WithLabelValues(result.Image).Set(float64(agg.fixDeferred))
	s.lastScanTimestampSeconds.WithLabelValues(result.Image).Set(float64(result.ScannedAt.Unix()))
}

func normalizeSeverity(in string) string {
	if strings.TrimSpace(in) == "" {
		return "UNKNOWN"
	}
	return strings.ToUpper(strings.TrimSpace(in))
}

func normalizeStatus(in string) string {
	if strings.TrimSpace(in) == "" {
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(in))
}

func normalizeCVEID(in string) string {
	id := strings.TrimSpace(in)
	if id == "" {
		return "UNKNOWN-CVE"
	}
	return strings.ToUpper(id)
}
