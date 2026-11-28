// Package files serves uploads and runs maintenance commands without a shell.
package files

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// Store keeps upload metadata.
type Store struct {
	db   *sql.DB
	root string
}

// Lookup reads one upload by name with a bound parameter.
func (s *Store) Lookup(ctx context.Context, name string) (*sql.Row, error) {
	row := s.db.QueryRowContext(ctx, "SELECT id, size FROM uploads WHERE name = $1", name)
	return row, row.Err()
}

// Serve sends a file from the upload root, reduced to its base name.
func (s *Store) Serve(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	http.ServeFile(w, r, filepath.Join(s.root, name))
}

// Compress runs gzip on a file with an argument list.
func Compress(ctx context.Context, path string) error {
	return exec.CommandContext(ctx, "gzip", "--keep", path).Run()
}

// Token returns a random hex token from crypto/rand.
func Token() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Digest hashes a payload with SHA-256.
func Digest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// TLSConfig requires TLS 1.2 and verifies certificates.
func TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// Save writes a file readable by the owner only.
func (s *Store) Save(name string, data []byte) error {
	if err := os.MkdirAll(s.root, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.root, filepath.Base(name)), data, 0o600)
}

// Scratch creates a private temporary file.
func Scratch() (*os.File, error) {
	return os.CreateTemp("", "upload-*.bin")
}
