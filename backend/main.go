package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"trivy-uo/backend/api"
	"trivy-uo/backend/dockerclient"
	"trivy-uo/backend/metrics"
	"trivy-uo/backend/scanner"
	"trivy-uo/backend/scheduler"
	"trivy-uo/backend/store"
)

func main() {
	addr := envOrDefault("BACKEND_ADDR", ":8081")
	trivyServerURL := envOrDefault("TRIVY_SERVER", "http://localhost:8080")
	manualReportsDir := envOrDefault("MANUAL_REPORTS_DIR", "/data/manual-reports")
	scanInterval := durationOrDefault("SCAN_INTERVAL", 15*time.Minute)

	dockerSvc, err := dockerclient.New()
	if err != nil {
		log.Fatalf("failed to initialize docker client: %v", err)
	}

	storeSvc := store.New()
	manualStoreSvc, err := store.NewManualReportStore(manualReportsDir)
	if err != nil {
		log.Fatalf("failed to initialize manual report store: %v", err)
	}
	metricSvc := metrics.New()
	scannerSvc := scanner.New(trivyServerURL)
	authConfig := api.AuthConfig{
		Username:  envOrDefault("AUTH_USERNAME", "admin"),
		Password:  envOrDefault("AUTH_PASSWORD", "admin"),
		JWTSecret: envOrDefault("AUTH_JWT_SECRET", "dev-only-change-me"),
		TokenTTL:  durationOrDefault("AUTH_TOKEN_TTL", 1*time.Hour),
		Issuer:    envOrDefault("AUTH_JWT_ISSUER", "trivy-uo"),
	}
	apiServer := api.NewServer(dockerSvc, scannerSvc, metricSvc, storeSvc, manualStoreSvc, authConfig)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mux := http.NewServeMux()
	mux.Handle("/", apiServer.Router())
	mux.Handle("/metrics", apiServer.RequireAuth(metricSvc.Handler()))

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       600 * time.Second,
		WriteTimeout:      600 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	schedulerSvc := scheduler.New(scanInterval, apiServer.RunScheduledScanCycle)
	go schedulerSvc.Start(ctx)

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown failed: %v", err)
		}
	}()

	log.Printf("backend listening on %s", addr)
	log.Printf("trivy server target: %s", trivyServerURL)
	log.Printf("manual reports dir: %s", manualReportsDir)
	log.Printf("automated scan interval: %s", scanInterval)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http server failed: %v", err)
	}
}

func envOrDefault(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}

func durationOrDefault(key string, fallback time.Duration) time.Duration {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		log.Printf("invalid duration for %s=%q, using default %s", key, value, fallback)
		return fallback
	}
	return duration
}
