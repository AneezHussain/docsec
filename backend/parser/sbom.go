package parser

import (
	"encoding/json"
	"strings"
)

type CycloneDX struct {
	BOMFormat       string                   `json:"bomFormat"`
	SpecVersion     string                   `json:"specVersion"`
	Version         int                      `json:"version"`
	Components      []CycloneDXComponent     `json:"components"`
	Vulnerabilities []CycloneDXVulnerability `json:"vulnerabilities"`
}

type CycloneDXComponent struct {
	Type     string                    `json:"type"`
	Name     string                    `json:"name"`
	Version  string                    `json:"version"`
	PURL     string                    `json:"purl"`
	Licenses []CycloneDXLicenseWrapper `json:"licenses"`
}

type CycloneDXLicenseWrapper struct {
	License CycloneDXLicense `json:"license"`
}

type CycloneDXLicense struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type CycloneDXVulnerability struct {
	ID      string                      `json:"id"`
	Affects []CycloneDXVulnerabilityRef `json:"affects"`
}

type CycloneDXVulnerabilityRef struct {
	Ref string `json:"ref"`
}

type SBOMComponent struct {
	Type                  string   `json:"type"`
	Name                  string   `json:"name"`
	Version               string   `json:"version"`
	PackageManager        string   `json:"packageManager"`
	License               string   `json:"license"`
	PURL                  string   `json:"purl"`
	LinkedVulnerabilities []string `json:"linkedVulnerabilities,omitempty"`
}

func ParseCycloneDX(data []byte) (CycloneDX, error) {
	var doc CycloneDX
	if err := json.Unmarshal(data, &doc); err != nil {
		return CycloneDX{}, err
	}
	return doc, nil
}

func NormalizeCycloneDX(doc CycloneDX, vulnerabilities []DetectedVulnerability) []SBOMComponent {
	vulnsByComponent := mapVulnerabilitiesByComponent(doc, vulnerabilities)
	components := make([]SBOMComponent, 0, len(doc.Components))

	for _, component := range doc.Components {
		name := strings.TrimSpace(component.Name)
		if name == "" {
			continue
		}

		purl := strings.TrimSpace(component.PURL)
		manager := inferPackageManagerFromPURL(purl)
		license := firstLicense(component.Licenses)

		links := vulnsByComponent[componentKey(name, purl)]
		components = append(components, SBOMComponent{
			Type:                  strings.TrimSpace(component.Type),
			Name:                  name,
			Version:               strings.TrimSpace(component.Version),
			PackageManager:        manager,
			License:               license,
			PURL:                  purl,
			LinkedVulnerabilities: links,
		})
	}

	return components
}

func mapVulnerabilitiesByComponent(doc CycloneDX, vulnerabilities []DetectedVulnerability) map[string][]string {
	out := map[string][]string{}

	purlByName := make(map[string]string, len(doc.Components))
	for _, component := range doc.Components {
		name := strings.ToLower(strings.TrimSpace(component.Name))
		if name == "" {
			continue
		}
		purlByName[name] = strings.TrimSpace(component.PURL)
	}

	seen := map[string]map[string]struct{}{}
	for _, vuln := range vulnerabilities {
		pkgName := strings.ToLower(strings.TrimSpace(vuln.PkgName))
		if pkgName == "" {
			continue
		}

		key := componentKey(pkgName, purlByName[pkgName])
		if _, ok := seen[key]; !ok {
			seen[key] = map[string]struct{}{}
		}

		id := strings.TrimSpace(vuln.VulnerabilityID)
		if id == "" {
			continue
		}
		if _, exists := seen[key][id]; exists {
			continue
		}
		seen[key][id] = struct{}{}
		out[key] = append(out[key], id)
	}

	return out
}

func componentKey(name, purl string) string {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	trimmedPURL := strings.TrimSpace(purl)
	if trimmedPURL == "" {
		return lowerName
	}
	return lowerName + "::" + strings.ToLower(trimmedPURL)
}

func inferPackageManagerFromPURL(purl string) string {
	trimmed := strings.TrimSpace(purl)
	if !strings.HasPrefix(trimmed, "pkg:") {
		return "unknown"
	}
	rest := strings.TrimPrefix(trimmed, "pkg:")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(parts[0]))
}

func firstLicense(licenses []CycloneDXLicenseWrapper) string {
	for _, item := range licenses {
		if value := strings.TrimSpace(item.License.ID); value != "" {
			return value
		}
		if value := strings.TrimSpace(item.License.Name); value != "" {
			return value
		}
	}
	return ""
}
