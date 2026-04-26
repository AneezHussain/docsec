package parser

import (
	"encoding/json"
)

// Report captures the subset of Trivy JSON report fields needed by the backend.
type Report struct {
	SchemaVersion int      `json:"SchemaVersion"`
	ArtifactName  string   `json:"ArtifactName"`
	Results       []Result `json:"Results"`
}

type Result struct {
	Target          string                  `json:"Target"`
	Class           string                  `json:"Class"`
	Type            string                  `json:"Type"`
	Vulnerabilities []DetectedVulnerability `json:"Vulnerabilities"`
}

type DetectedVulnerability struct {
	VulnerabilityID  string               `json:"VulnerabilityID"`
	PkgName          string               `json:"PkgName"`
	InstalledVersion string               `json:"InstalledVersion"`
	FixedVersion     string               `json:"FixedVersion"`
	Status           string               `json:"Status"`
	Severity         string               `json:"Severity"`
	Title            string               `json:"Title"`
	PrimaryURL       string               `json:"PrimaryURL"`
	CVSS             map[string]TrivyCVSS `json:"CVSS,omitempty"`
	CVSSScore        *float64             `json:"CVSSScore,omitempty"`
}

type TrivyCVSS struct {
	V3Score float64 `json:"V3Score"`
	V2Score float64 `json:"V2Score"`
}

func ParseReport(data []byte) (Report, error) {
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return Report{}, err
	}
	return report, nil
}

func FlattenVulnerabilities(report Report) []DetectedVulnerability {
	var vulnerabilities []DetectedVulnerability
	for _, result := range report.Results {
		for _, vulnerability := range result.Vulnerabilities {
			if vulnerability.CVSSScore == nil {
				if score, ok := fallbackScore(vulnerability.CVSS); ok {
					fallback := score
					vulnerability.CVSSScore = &fallback
				}
			}
			vulnerability.CVSS = nil
			vulnerabilities = append(vulnerabilities, vulnerability)
		}
	}
	return vulnerabilities
}

func fallbackScore(cvss map[string]TrivyCVSS) (float64, bool) {
	if len(cvss) == 0 {
		return 0, false
	}

	best := 0.0
	found := false
	for _, score := range cvss {
		if score.V3Score > best {
			best = score.V3Score
			found = true
		}
	}
	if found {
		return best, true
	}

	for _, score := range cvss {
		if score.V2Score > best {
			best = score.V2Score
			found = true
		}
	}

	return best, found
}
