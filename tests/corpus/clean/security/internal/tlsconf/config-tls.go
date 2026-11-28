package tlsconf

import (
	"crypto/sha256"
	"crypto/tls"

	"golang.org/x/crypto/ssh"
)

// Client returns the TLS settings shared by every outgoing connection.
func Client() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

// SSH pins the deploy host's key.
func SSH(user string, hostKey ssh.PublicKey) *ssh.ClientConfig {
	return &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(hostKey)}
}

// Fingerprint identifies an artifact in logs.
func Fingerprint(data []byte) [32]byte {
	return sha256.Sum256(data)
}
