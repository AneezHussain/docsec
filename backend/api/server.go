package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trivy-uo/backend/dockerclient"
	"trivy-uo/backend/metrics"
	"trivy-uo/backend/parser"
	"trivy-uo/backend/scanner"
	"trivy-uo/backend/store"
)

type Server struct {
	docker         *dockerclient.Service
	scanner        *scanner.Service
	metrics        *metrics.Service
	store          *store.Store
	manual         *store.ManualReportStore
	auth           AuthConfig
	allowedOrigins map[string]struct{}
	loginLimiter   *loginRateLimiter

	mu          sync.Mutex
	knownImages map[string]struct{}
}

type loginLimiterState struct {
	windowStart  time.Time
	attemptCount int
	blockedUntil time.Time
}

type loginRateLimiter struct {
	mu          sync.Mutex
	window      time.Duration
	maxAttempts int
	blockFor    time.Duration
	states      map[string]loginLimiterState
}

type manualScanRequest struct {
	Image    string `json:"image"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	AuthURL  string `json:"authUrl,omitempty"`
}

type sbomResponse struct {
	Rows     []sbomRow `json:"rows"`
	RowCount int       `json:"rowCount"`
}

type sbomRow struct {
	Image                    string    `json:"image"`
	Images                   []string  `json:"images,omitempty"`
	ScannedAt                time.Time `json:"scannedAt"`
	Type                     string    `json:"type"`
	Name                     string    `json:"name"`
	Version                  string    `json:"version"`
	PackageManager           string    `json:"packageManager"`
	License                  string    `json:"license"`
	PURL                     string    `json:"purl"`
	LinkedVulnerabilities    []string  `json:"linkedVulnerabilities,omitempty"`
	LinkedVulnerabilityCount int       `json:"linkedVulnerabilityCount"`
}

type sbomImageSummary struct {
	Image          string    `json:"image"`
	ScannedAt      time.Time `json:"scannedAt"`
	ComponentCount int       `json:"componentCount"`
}

const methodNotAllowedMessage = "method not allowed"

const (
	maxManualScanBodyBytes = 64 * 1024
	maxLoginBodyBytes      = 8 * 1024
)

type ctxKey int

const requestIDKey ctxKey = iota

type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
	bytesSent  int
}

func (w *loggingResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *loggingResponseWriter) Write(data []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	bytesWritten, err := w.ResponseWriter.Write(data)
	w.bytesSent += bytesWritten
	return bytesWritten, err
}

func NewServer(docker *dockerclient.Service, scannerService *scanner.Service, metricService *metrics.Service, resultStore *store.Store, manualStore *store.ManualReportStore, authConfig AuthConfig, corsAllowedOrigins []string) *Server {
	allowedOrigins := make(map[string]struct{}, len(corsAllowedOrigins))
	for _, origin := range corsAllowedOrigins {
		trimmed := strings.TrimSpace(origin)
		if trimmed == "" {
			continue
		}
		allowedOrigins[trimmed] = struct{}{}
	}

	return &Server{
		docker:         docker,
		scanner:        scannerService,
		metrics:        metricService,
		store:          resultStore,
		manual:         manualStore,
		auth:           authConfig,
		allowedOrigins: allowedOrigins,
		loginLimiter:   newLoginRateLimiter(5*time.Minute, 10, 15*time.Minute),
		knownImages:    make(map[string]struct{}),
	}
}

func (s *Server) Router() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/auth/login", s.withLoginRateLimit(http.HandlerFunc(s.handleAuthLogin)))
	mux.HandleFunc("/api/containers", s.handleContainers)
	mux.HandleFunc("/api/images", s.handleImages)
	mux.HandleFunc("/api/manual-scans/cleanup-unsaved", s.handleManualCleanupUnsaved)
	mux.HandleFunc("/api/manual-scans/", s.handleManualScanByID)
	mux.HandleFunc("/api/manual-scans", s.handleManualScans)
	mux.HandleFunc("/api/sbom", s.handleSBOM)
	mux.HandleFunc("/api/sbom/images", s.handleSBOMImages)
	mux.HandleFunc("/api/vulnerabilities", s.handleVulnerabilities)
	mux.HandleFunc("/api/vulnerabilities/all", s.handleAllVulnerabilities)
	mux.HandleFunc("/health", s.handleHealth)
	return s.withRequestLogging(s.withCORS(s.withAPIAuth(mux)))
}

func (s *Server) RunScheduledScanCycle(ctx context.Context) error {
	images, err := s.scannableImages(ctx)
	if err != nil {
		return err
	}

	removed := s.store.Retain(images)
	if removed {
		s.metrics.Rebuild(s.store.Snapshot())
	}

	if len(images) == 0 {
		log.Printf("no scannable images found during automated scan cycle")
		return nil
	}

	newImages := s.reconcileKnownImages(images)
	if len(newImages) > 0 {
		log.Printf("detected %d new image(s): %s", len(newImages), strings.Join(newImages, ", "))
	}

	for _, image := range images {
		if err := s.scanAndPersist(ctx, image); err != nil {
			log.Printf("automated scan failed for %s: %v", image, err)
		}
	}
	log.Printf("automated scan cycle completed for %d image(s)", len(images))
	return nil
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	items, err := s.docker.ListContainers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleImages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	items, err := s.docker.ListImages(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleManualScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.manual.State())
	case http.MethodPost:
		var req manualScanRequest
		if err := decodeJSONBody(w, r, maxManualScanBodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body"))
			return
		}

		start := time.Now()
		image := strings.TrimSpace(req.Image)
		username := strings.TrimSpace(req.Username)
		authURL := strings.TrimSpace(req.AuthURL)
		requestID := requestIDFromContext(r.Context())
		log.Printf("manual scan start request_id=%q image=%q username_set=%t password_set=%t auth_url_set=%t", requestID, image, username != "", strings.TrimSpace(req.Password) != "", authURL != "")

		// Create a context with timeout for manual scan.
		scanCtx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()

		result, err := s.scanner.ScanImageWithOptions(scanCtx, scanner.ImageScanOptions{
			Image:    image,
			Username: username,
			Password: req.Password,
			AuthURL:  authURL,
		})
		if err != nil {
			status := manualScanErrorStatus(err)
			log.Printf("manual scan failed request_id=%q image=%q duration_ms=%d status=%d err=%v", requestID, image, time.Since(start).Milliseconds(), status, err)
			writeError(w, status, err)
			return
		}

		report := store.ManualReport{
			ID:              newManualReportID(),
			Image:           result.Image,
			Registry:        registryFromImage(result.Image),
			ScannedAt:       result.ScannedAt,
			Vulnerabilities: append([]parser.DetectedVulnerability(nil), result.Vulnerabilities...),
			Saved:           false,
		}
		s.manual.SetActive(report)
		log.Printf("manual scan completed request_id=%q image=%q duration_ms=%d vulnerabilities=%d", requestID, result.Image, time.Since(start).Milliseconds(), len(result.Vulnerabilities))
		writeJSON(w, http.StatusCreated, report)
	default:
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleManualScanByID(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/manual-scans/"), "/")
	if path == "" {
		http.NotFound(w, r)
		return
	}

	if strings.HasSuffix(path, "/save") {
		if r.Method != http.MethodPost {
			http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
			return
		}

		id := strings.Trim(strings.TrimSuffix(path, "/save"), "/")
		report, err := s.manual.Save(id)
		if err != nil {
			handleManualStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, report)
		return
	}

	if r.Method != http.MethodDelete {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	if err := s.manual.Delete(path); err != nil {
		handleManualStoreError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleManualCleanupUnsaved(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"cleaned": s.manual.CleanupUnsaved()})
}

func (s *Server) handleVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	image := strings.TrimSpace(r.URL.Query().Get("image"))
	if image == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("image query parameter is required"))
		return
	}

	result, ok := s.store.Get(image)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Errorf("no scan result found for image %s", image))
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleAllVulnerabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.store.Snapshot())
}

func (s *Server) handleSBOM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	query := r.URL.Query()
	filters := sbomQueryFilters{
		image:    strings.TrimSpace(query.Get("image")),
		search:   strings.ToLower(strings.TrimSpace(query.Get("search"))),
		types:    parseCSVLower(query.Get("type")),
		managers: parseCSVLower(query.Get("manager")),
		licenses: parseCSVLower(query.Get("license")),
		sortBy:   strings.ToLower(strings.TrimSpace(query.Get("sortBy"))),
		sortDir:  strings.ToLower(strings.TrimSpace(query.Get("sortDir"))),
		page:     parseQueryInt(query.Get("page"), 0),
		pageSize: parseQueryInt(query.Get("pageSize"), 25),
	}

	rows := s.buildSBOMRows(filters)
	rowCount := len(rows)
	start, end := paginateRows(rowCount, filters.page, filters.pageSize)

	writeJSON(w, http.StatusOK, sbomResponse{
		Rows:     rows[start:end],
		RowCount: rowCount,
	})
}

type sbomQueryFilters struct {
	image    string
	search   string
	types    []string
	managers []string
	licenses []string
	sortBy   string
	sortDir  string
	page     int
	pageSize int
}

func (s *Server) buildSBOMRows(filters sbomQueryFilters) []sbomRow {
	if filters.page < 0 {
		filters.page = 0
	}
	if filters.pageSize <= 0 {
		filters.pageSize = 25
	}
	if filters.pageSize > 200 {
		filters.pageSize = 200
	}

	grouped := make(map[string]*sbomRow)
	for _, result := range s.store.Snapshot() {
		if filters.image != "" && !strings.EqualFold(result.Image, filters.image) {
			continue
		}
		for _, component := range result.SBOMComponents {
			s.addSBOMComponent(grouped, result, component)
		}
	}

	rows := make([]sbomRow, 0, len(grouped))
	for _, row := range grouped {
		row.Images = sortedUniqueStrings(row.Images)
		if len(row.Images) > 0 {
			row.Image = row.Images[0]
		}
		if !matchesSBOMRowFilters(*row, filters.search, filters.types, filters.managers, filters.licenses) {
			continue
		}
		rows = append(rows, *row)
	}

	sortSBOMRows(rows, filters.sortBy, filters.sortDir)
	return rows
}

func (s *Server) addSBOMComponent(grouped map[string]*sbomRow, result store.ScanResult, component parser.SBOMComponent) {
	key := sbomRowGroupKey(component)
	row, ok := grouped[key]
	if !ok {
		uniqueVulnerabilities := sortedUniqueStrings(component.LinkedVulnerabilities)
		grouped[key] = &sbomRow{
			Image:                    result.Image,
			ScannedAt:                result.ScannedAt,
			Type:                     component.Type,
			Name:                     component.Name,
			Version:                  component.Version,
			PackageManager:           component.PackageManager,
			License:                  component.License,
			PURL:                     component.PURL,
			LinkedVulnerabilities:    uniqueVulnerabilities,
			LinkedVulnerabilityCount: len(uniqueVulnerabilities),
			Images:                   []string{result.Image},
		}
		return
	}

	row.ScannedAt = maxTime(row.ScannedAt, result.ScannedAt)
	row.LinkedVulnerabilities = mergeUniqueStrings(row.LinkedVulnerabilities, component.LinkedVulnerabilities)
	row.LinkedVulnerabilityCount = len(row.LinkedVulnerabilities)
	row.Images = mergeUniqueStrings(row.Images, []string{result.Image})
}

func paginateRows(rowCount, page, pageSize int) (int, int) {
	if page < 0 {
		page = 0
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	start := page * pageSize
	if start > rowCount {
		start = rowCount
	}
	end := start + pageSize
	if end > rowCount {
		end = rowCount
	}
	return start, end
}

func (s *Server) handleSBOMImages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	summary := make([]sbomImageSummary, 0)
	for _, result := range s.store.Snapshot() {
		summary = append(summary, sbomImageSummary{
			Image:          result.Image,
			ScannedAt:      result.ScannedAt,
			ComponentCount: len(result.SBOMComponents),
		})
	}

	sort.Slice(summary, func(i, j int) bool {
		if summary[i].ScannedAt.Equal(summary[j].ScannedAt) {
			return summary[i].Image < summary[j].Image
		}
		return summary[i].ScannedAt.After(summary[j].ScannedAt)
	})

	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, methodNotAllowedMessage, http.StatusMethodNotAllowed)
		return
	}

	var req authLoginRequest
	if err := decodeJSONBody(w, r, maxLoginBodyBytes, &req); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("invalid request body"))
		return
	}

	if !s.validateCredentials(req.Username, req.Password) {
		writeError(w, http.StatusUnauthorized, errors.New("invalid credentials"))
		return
	}

	token, expiresAt, err := s.issueAccessToken(strings.TrimSpace(req.Username))
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("failed to issue access token"))
		return
	}

	writeJSON(w, http.StatusOK, authLoginResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresAt:   expiresAt.Format(time.RFC3339),
	})
}

func (s *Server) scannableImages(ctx context.Context) ([]string, error) {
	return s.docker.ListScannableImageRefs(ctx)
}

func (s *Server) scanAndPersist(ctx context.Context, image string) error {
	result, err := s.scanOnly(ctx, image)
	if err != nil {
		return err
	}
	s.persistAutomatedResult(result)
	return nil
}

func (s *Server) scanOnly(ctx context.Context, image string) (store.ScanResult, error) {
	return s.scanner.ScanImage(ctx, image)
}

func (s *Server) persistAutomatedResult(result store.ScanResult) {
	s.store.Set(result)
	s.metrics.Rebuild(s.store.Snapshot())
}

func (s *Server) reconcileKnownImages(images []string) []string {
	current := make(map[string]struct{}, len(images))
	for _, image := range images {
		current[image] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	newImages := make([]string, 0)
	for image := range current {
		if _, ok := s.knownImages[image]; !ok {
			newImages = append(newImages, image)
		}
	}

	s.knownImages = current
	return newImages
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			if _, ok := s.allowedOrigins[origin]; !ok {
				writeError(w, http.StatusForbidden, errors.New("origin not allowed"))
				return
			}
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withLoginRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := loginRateLimitKey(r)
		if !s.loginLimiter.Allow(key) {
			writeError(w, http.StatusTooManyRequests, errors.New("too many login attempts"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func loginRateLimitKey(r *http.Request) string {
	remoteIP := strings.TrimSpace(r.RemoteAddr)
	host, _, err := net.SplitHostPort(remoteIP)
	if err == nil {
		remoteIP = host
	}
	if remoteIP == "" {
		remoteIP = "unknown"
	}
	return "login:" + remoteIP
}

func (s *Server) withAPIAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions || r.URL.Path == "/health" || r.URL.Path == "/api/auth/login" {
			next.ServeHTTP(w, r)
			return
		}

		if err := s.authorizeRequest(r); err != nil {
			writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		log.Printf("metrics auth debug path=%q auth_header=%q basic_ok=%t basic_user=%q", r.URL.Path, r.Header.Get("Authorization"), ok, username)
		if ok {
			if s.validateCredentials(username, password) {
				next.ServeHTTP(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}

		if err := s.authorizeRequest(r); err != nil {
			writeError(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) withRequestLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if requestID == "" {
			requestID = newRequestID()
		}

		wrapped := &loggingResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		wrapped.Header().Set("X-Request-ID", requestID)

		req := r.WithContext(context.WithValue(r.Context(), requestIDKey, requestID))
		next.ServeHTTP(wrapped, req)

		duration := time.Since(start).Milliseconds()
		query := r.URL.RawQuery
		if query != "" {
			query = "?" + query
		}
		log.Printf("http request_id=%q method=%s path=%q status=%d duration_ms=%d bytes=%d remote=%q ua=%q", requestID, r.Method, r.URL.Path+query, wrapped.statusCode, duration, wrapped.bytesSent, r.RemoteAddr, r.UserAgent())
	})
}

func parseQueryInt(raw string, fallback int) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	value, err := strconv.Atoi(trimmed)
	if err != nil {
		return fallback
	}
	return value
}

func parseCSVLower(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.ToLower(strings.TrimSpace(part))
		if value == "" {
			continue
		}
		out = append(out, value)
	}
	return out
}

func sbomRowGroupKey(component parser.SBOMComponent) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(component.Type)),
		strings.ToLower(strings.TrimSpace(component.Name)),
		strings.ToLower(strings.TrimSpace(component.Version)),
		strings.ToLower(strings.TrimSpace(component.PackageManager)),
		strings.ToLower(strings.TrimSpace(component.License)),
		strings.ToLower(strings.TrimSpace(component.PURL)),
	}
	return strings.Join(parts, "|")
}

func mergeUniqueStrings(existing, incoming []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	merged := make([]string, 0, len(existing)+len(incoming))
	for _, value := range existing {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, trimmed)
	}
	for _, value := range incoming {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, trimmed)
	}
	return merged
}

func sortedUniqueStrings(values []string) []string {
	result := mergeUniqueStrings(nil, values)
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i]) < strings.ToLower(result[j])
	})
	return result
}

func maxTime(left, right time.Time) time.Time {
	if right.After(left) {
		return right
	}
	return left
}

func matchesSBOMRowFilters(row sbomRow, search string, typeFilters, managerFilters, licenseFilters []string) bool {
	if len(typeFilters) > 0 && !containsExactLower(typeFilters, row.Type) {
		return false
	}
	if len(managerFilters) > 0 && !containsExactLower(managerFilters, row.PackageManager) {
		return false
	}
	if len(licenseFilters) > 0 && !containsPartialLower(licenseFilters, row.License) {
		return false
	}
	if search == "" {
		return true
	}
	searchableParts := []string{row.Image, row.Name, row.Version, row.PackageManager, row.License, row.PURL}
	searchableParts = append(searchableParts, row.Images...)
	searchable := strings.ToLower(strings.Join(searchableParts, " "))
	return strings.Contains(searchable, search)
}

func containsExactLower(values []string, candidate string) bool {
	target := strings.ToLower(strings.TrimSpace(candidate))
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsPartialLower(values []string, candidate string) bool {
	target := strings.ToLower(strings.TrimSpace(candidate))
	for _, value := range values {
		if strings.Contains(target, value) {
			return true
		}
	}
	return false
}

func sortSBOMRows(rows []sbomRow, sortBy, sortDir string) {
	desc := sortDir != "asc"

	compare := func(a, b string) int {
		return strings.Compare(strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b)))
	}

	sort.Slice(rows, func(i, j int) bool {
		left := rows[i]
		right := rows[j]

		cmp := 0
		switch sortBy {
		case "image":
			cmp = compare(left.Image, right.Image)
		case "name":
			cmp = compare(left.Name, right.Name)
		case "version":
			cmp = compare(left.Version, right.Version)
		case "type":
			cmp = compare(left.Type, right.Type)
		case "manager":
			cmp = compare(left.PackageManager, right.PackageManager)
		case "license":
			cmp = compare(left.License, right.License)
		case "cvecount":
			cmp = left.LinkedVulnerabilityCount - right.LinkedVulnerabilityCount
		default:
			cmp = right.LinkedVulnerabilityCount - left.LinkedVulnerabilityCount
		}

		if cmp == 0 {
			nameCmp := compare(left.Name, right.Name)
			if nameCmp != 0 {
				return nameCmp < 0
			}
			return compare(left.Image, right.Image) < 0
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func handleManualStoreError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrManualReportNotFound) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeError(w, http.StatusInternalServerError, err)
}

func newManualReportID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("manual-%d", time.Now().UnixNano())
	}
	return fmt.Sprintf("manual-%x", buf)
}

func registryFromImage(image string) string {
	parts := strings.Split(strings.TrimSpace(image), "/")
	if len(parts) == 0 || parts[0] == "" {
		return "docker.io"
	}
	first := parts[0]
	if strings.Contains(first, ".") || strings.Contains(first, ":") || first == "localhost" {
		return first
	}
	return "docker.io"
}

func requestIDFromContext(ctx context.Context) string {
	value, ok := ctx.Value(requestIDKey).(string)
	if !ok {
		return ""
	}
	return value
}

func manualScanErrorStatus(err error) int {
	if err == nil {
		return http.StatusInternalServerError
	}
	if errors.Is(err, context.Canceled) {
		return http.StatusRequestTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	if scanner.IsInvalidInput(err) {
		return http.StatusBadRequest
	}
	if scanner.IsUpstreamFailure(err) {
		return http.StatusBadGateway
	}
	if scanner.IsParseFailure(err) {
		return http.StatusInternalServerError
	}
	return http.StatusInternalServerError
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, out any) error {
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	if contentType := strings.TrimSpace(r.Header.Get("Content-Type")); contentType != "" && !strings.HasPrefix(strings.ToLower(contentType), "application/json") {
		return errors.New("unsupported content type")
	}

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func newLoginRateLimiter(window time.Duration, maxAttempts int, blockFor time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		window:      window,
		maxAttempts: maxAttempts,
		blockFor:    blockFor,
		states:      make(map[string]loginLimiterState),
	}
}

func (l *loginRateLimiter) Allow(key string) bool {
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	state := l.states[key]
	if state.blockedUntil.After(now) {
		return false
	}
	if state.windowStart.IsZero() || now.Sub(state.windowStart) > l.window {
		state.windowStart = now
		state.attemptCount = 0
	}

	state.attemptCount++
	if state.attemptCount > l.maxAttempts {
		state.blockedUntil = now.Add(l.blockFor)
		l.states[key] = state
		return false
	}

	state.blockedUntil = time.Time{}
	l.states[key] = state
	return true
}

func newRequestID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "req-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return fmt.Sprintf("req-%x", buf)
}
