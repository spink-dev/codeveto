package store

import (
	"errors"
	"testing"
	"time"
)

func TestPutAndGet(t *testing.T) {
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := New(func() time.Time { return clock })
	if _, err := s.Put("abc", 7, time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get("abc")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.UserID != 7 {
		t.Errorf("UserID = %d, want 7", got.UserID)
	}
}

func TestExpired(t *testing.T) {
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := New(func() time.Time { return clock })
	if _, err := s.Put("abc", 7, time.Second); err != nil {
		t.Fatalf("Put: %v", err)
	}
	clock = clock.Add(2 * time.Second)
	if _, err := s.Get("abc"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get after expiry: err = %v, want ErrNotFound", err)
	}
}
