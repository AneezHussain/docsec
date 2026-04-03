package store

import (
	"sync"
	"time"

	"trivy-uo/backend/parser"
)

type ScanResult struct {
	Image           string                         `json:"image"`
	ScannedAt       time.Time                      `json:"scannedAt"`
	Vulnerabilities []parser.DetectedVulnerability `json:"vulnerabilities"`
	SBOMFormat      string                         `json:"sbomFormat,omitempty"`
	SBOMSpecVersion string                         `json:"sbomSpecVersion,omitempty"`
	SBOMComponents  []parser.SBOMComponent         `json:"sbomComponents,omitempty"`
}

type Store struct {
	mu      sync.RWMutex
	results map[string]ScanResult
}

func New() *Store {
	return &Store{results: make(map[string]ScanResult)}
}

func (s *Store) Set(result ScanResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results[result.Image] = result
}

func (s *Store) Get(image string) (ScanResult, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result, ok := s.results[image]
	return result, ok
}

func (s *Store) Snapshot() []ScanResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]ScanResult, 0, len(s.results))
	for _, result := range s.results {
		items = append(items, result)
	}
	return items
}

func (s *Store) Retain(images []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	keep := make(map[string]struct{}, len(images))
	for _, image := range images {
		keep[image] = struct{}{}
	}

	changed := false
	for image := range s.results {
		if _, ok := keep[image]; ok {
			continue
		}
		delete(s.results, image)
		changed = true
	}

	return changed
}
