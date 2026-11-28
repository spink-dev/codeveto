package auth

import (
	"database/sql"
	"fmt"
	"os"
	"time"
)

const (
	tokenTTL        = 15 * time.Minute
	tokenHeader     = "Authorization"
	passwordMinLen  = 12
	jwtIssuer       = "https://auth.acme.io"
	secretEnvPrefix = "AUTH_"
)

type Config struct {
	DSN        string
	JWTSecret  []byte
	APIKeyHash string
}

func LoadConfig() (Config, error) {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		return Config{}, fmt.Errorf("JWT_SECRET is not set")
	}
	dsn := fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=require",
		os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"), os.Getenv("DB_HOST"), os.Getenv("DB_NAME"))
	return Config{DSN: dsn, JWTSecret: []byte(secret), APIKeyHash: os.Getenv("API_KEY_SHA256")}, nil
}

func Open(cfg Config) (*sql.DB, error) {
	return sql.Open("pgx", cfg.DSN)
}
