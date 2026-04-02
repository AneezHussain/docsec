package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"trivy-uo/backend/parser"
)

var ErrManualReportNotFound = errors.New("manual report not found")

type ManualReport struct {
	ID              string                         `json:"id"`
	Image           string                         `json:"image"`
	Registry        string                         `json:"registry"`
	ScannedAt       time.Time                      `json:"scannedAt"`
	Vulnerabilities []parser.DetectedVulnerability `json:"vulnerabilities"`
	Saved           bool                           `json:"saved"`
	SavedAt         *time.Time                     `json:"savedAt,omitempty"`
}

type ManualState struct {
	ActiveReport *ManualReport  `json:"activeReport,omitempty"`
	SavedReports []ManualReport `json:"savedReports"`
}

type manualDiskState struct {
	SavedReports []ManualReport `json:"savedReports"`
}

type ManualReportStore struct {
	mu       sync.RWMutex
	filePath string
	saved    map[string]ManualReport
	active   *ManualReport
}

func NewManualReportStore(dir string) (*ManualReportStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	manualStore := &ManualReportStore{
		filePath: filepath.Join(dir, "manual-reports.json"),
		saved:    make(map[string]ManualReport),
	}

	if err := manualStore.load(); err != nil {
		return nil, err
	}

	return manualStore, nil
}

func (s *ManualReportStore) SetActive(report ManualReport) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clone := cloneManualReport(report)
	clone.Saved = false
	clone.SavedAt = nil
	s.active = &clone
}

func (s *ManualReportStore) State() ManualState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	state := ManualState{
		SavedReports: make([]ManualReport, 0, len(s.saved)),
	}
	if s.active != nil {
		clone := cloneManualReport(*s.active)
		state.ActiveReport = &clone
	}

	for _, report := range s.saved {
		state.SavedReports = append(state.SavedReports, cloneManualReport(report))
	}

	sort.Slice(state.SavedReports, func(i, j int) bool {
		return state.SavedReports[i].ScannedAt.After(state.SavedReports[j].ScannedAt)
	})

	return state
}

func (s *ManualReportStore) Save(id string) (ManualReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active == nil || s.active.ID != id {
		if report, ok := s.saved[id]; ok {
			return cloneManualReport(report), nil
		}
		return ManualReport{}, ErrManualReportNotFound
	}

	now := time.Now().UTC()
	report := cloneManualReport(*s.active)
	report.Saved = true
	report.SavedAt = &now
	s.saved[id] = report
	s.active = nil

	if err := s.persistLocked(); err != nil {
		return ManualReport{}, err
	}

	return cloneManualReport(report), nil
}

func (s *ManualReportStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active != nil && s.active.ID == id {
		s.active = nil
		return nil
	}

	if _, ok := s.saved[id]; !ok {
		return ErrManualReportNotFound
	}

	delete(s.saved, id)
	return s.persistLocked()
}

func (s *ManualReportStore) CleanupUnsaved() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.active == nil {
		return false
	}

	s.active = nil
	return true
}

func (s *ManualReportStore) load() error {
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}

	var disk manualDiskState
	if err := json.Unmarshal(data, &disk); err != nil {
		return err
	}

	for _, report := range disk.SavedReports {
		report.Saved = true
		s.saved[report.ID] = cloneManualReport(report)
	}

	return nil
}

func (s *ManualReportStore) persistLocked() error {
	state := manualDiskState{
		SavedReports: make([]ManualReport, 0, len(s.saved)),
	}
	for _, report := range s.saved {
		state.SavedReports = append(state.SavedReports, cloneManualReport(report))
	}

	sort.Slice(state.SavedReports, func(i, j int) bool {
		return state.SavedReports[i].ScannedAt.After(state.SavedReports[j].ScannedAt)
	})

	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	tmpPath := s.filePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return err
	}

	return os.Rename(tmpPath, s.filePath)
}

func cloneManualReport(report ManualReport) ManualReport {
	clone := report
	clone.Vulnerabilities = append([]parser.DetectedVulnerability(nil), report.Vulnerabilities...)
	return clone
}
