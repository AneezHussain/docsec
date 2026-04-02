package scheduler

import (
	"context"
	"log"
	"time"
)

// JobFunc runs one full scheduled scan cycle.
type JobFunc func(context.Context) error

type Service struct {
	interval time.Duration
	job      JobFunc
}

func New(interval time.Duration, job JobFunc) *Service {
	return &Service{interval: interval, job: job}
}

func (s *Service) Start(ctx context.Context) {
	runCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	if err := s.job(runCtx); err != nil {
		log.Printf("initial automated scan cycle failed: %v", err)
	}
	cancel()

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
			if err := s.job(runCtx); err != nil {
				log.Printf("scheduled scan cycle failed: %v", err)
			}
			cancel()
		}
	}
}
