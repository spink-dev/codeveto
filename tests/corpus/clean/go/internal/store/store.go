// Package store keeps short-lived sessions in memory with expiry.
package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrNotFound is returned for a missing or expired session.
var ErrNotFound = errors.New("session not found")

// Session is one signed-in user.
type Session struct {
	ID        string
	UserID    int64
	ExpiresAt time.Time
}

// Store is safe for concurrent use.
type Store struct {
	mu       sync.RWMutex
	sessions map[string]Session
	now      func() time.Time
}

// New returns an empty store that reads the time from now.
func New(now func() time.Time) *Store {
	return &Store{sessions: make(map[string]Session), now: now}
}

// Put stores a session for ttl.
func (s *Store) Put(id string, userID int64, ttl time.Duration) (Session, error) {
	if id == "" {
		return Session{}, fmt.Errorf("put session: %w", errors.New("empty id"))
	}
	session := Session{ID: id, UserID: userID, ExpiresAt: s.now().Add(ttl)}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = session
	return session, nil
}

// Get returns a live session.
func (s *Store) Get(id string) (Session, error) {
	s.mu.RLock()
	session, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok || !s.now().Before(session.ExpiresAt) {
		return Session{}, ErrNotFound
	}
	return session, nil
}

// Sweep removes expired sessions until ctx is done.
func (s *Store) Sweep(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.removeExpired()
		}
	}
}

func (s *Store) removeExpired() {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
}
