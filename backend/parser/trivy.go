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
	VulnerabilityID  string      `json:"VulnerabilityID"`
	PkgName          string      `json:"PkgName"`
	InstalledVersion string      `json:"InstalledVersion"`
	FixedVersion     string      `json:"FixedVersion"`
	Status           string      `json:"Status"`
	Severity         string      `json:"Severity"`
	Title            string      `json:"Title"`
	PrimaryURL       string      `json:"PrimaryURL"`
	CVSSScore        interface{} `json:"CVSS"`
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
		vulnerabilities = append(vulnerabilities, result.Vulnerabilities...)
	}
	return vulnerabilities
}
