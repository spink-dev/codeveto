// Package worker runs jobs on a fixed pool of goroutines.
package worker

import (
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
)

var jobName = MustPattern(`^[a-z][a-z0-9-]{0,62}$`)

// MustPattern compiles a pattern known at init time and panics if it is invalid.
func MustPattern(expr string) *regexp.Regexp {
	re, err := regexp.Compile(expr)
	if err != nil {
		panic(fmt.Sprintf("worker: bad pattern %q: %v", expr, err))
	}
	return re
}

// Job is one unit of work.
type Job struct {
	Name  string
	Paths []string
}

// Pool processes jobs with n workers.
type Pool struct {
	n     int
	mu    sync.Mutex
	stats map[string]int
	seen  sync.Map
	log   io.Writer
}

// New returns a pool; the log writer receives one line per job.
func New(n int, log io.Writer) *Pool {
	return &Pool{n: n, stats: map[string]int{}, log: log}
}

// Run drains jobs until the channel closes or ctx is done.
func (p *Pool) Run(ctx context.Context, jobs <-chan Job) error {
	var wg sync.WaitGroup
	errs := make(chan error, p.n)
	for i := 0; i < p.n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if err := p.process(ctx, job); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	return <-errs
}

func (p *Pool) process(ctx context.Context, job Job) error {
	if !jobName.MatchString(job.Name) {
		return fmt.Errorf("job %q: invalid name", job.Name)
	}
	if _, loaded := p.seen.LoadOrStore(job.Name, true); loaded {
		return nil
	}
	for _, path := range job.Paths {
		// Each file is closed before the next is opened: defer runs per call.
		if err := p.count(ctx, path); err != nil {
			return fmt.Errorf("job %s: %w", job.Name, err)
		}
	}
	name, _, _ := strings.Cut(job.Name, "-")
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats[name]++
	_, err := fmt.Fprintf(p.log, "done %s (%d)\n", job.Name, p.stats[name])
	return err
}

func (p *Pool) count(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	n, err := io.Copy(io.Discard, f)
	if err != nil {
		return err
	}
	if v, ok := p.stats[path]; ok && v > 0 {
		return nil
	}
	p.mu.Lock()
	p.stats[path] = int(n)
	p.mu.Unlock()
	return nil
}
