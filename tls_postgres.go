package pop

import (
	"crypto/tls"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Klawu CNSA-2.0-aligned profile (klawu branch): internal PostgreSQL TLS is
// TLS 1.3 with pure ML-KEM-1024 key establishment only. pgconn has no
// sslgroups DSN parameter and Go clients do not offer pure MLKEM1024 by
// default, so pop pins CurvePreferences on every TLS config parsed from the
// DSN. Plaintext (sslmode=disable) is left untouched: whether TLS is
// required is the caller's DSN decision, but a TLS connection must never
// negotiate a classical or hybrid group, and a plaintext fallback
// (sslmode=prefer) must never downgrade a TLS primary.
var klawuCurvePreferences = []tls.CurveID{tls.MLKEM1024}

func pinKlawuTLS(c *tls.Config) *tls.Config {
	if c == nil {
		return nil
	}
	c = c.Clone()
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = klawuCurvePreferences
	return c
}

func pinKlawuConnConfig(conf *pgx.ConnConfig) {
	if conf == nil || conf.TLSConfig == nil {
		return
	}
	conf.TLSConfig = pinKlawuTLS(conf.TLSConfig)
	fallbacks := conf.Fallbacks[:0]
	for _, f := range conf.Fallbacks {
		if f.TLSConfig == nil {
			// Fail closed: no plaintext downgrade from a TLS primary.
			continue
		}
		f.TLSConfig = pinKlawuTLS(f.TLSConfig)
		fallbacks = append(fallbacks, f)
	}
	conf.Fallbacks = fallbacks
}

func parseKlawuPGConfig(dsn string) (*pgx.ConnConfig, error) {
	conf, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	pinKlawuConnConfig(conf)
	return conf, nil
}

func parseKlawuPGPoolConfig(dsn string) (*pgxpool.Config, error) {
	conf, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	pinKlawuConnConfig(conf.ConnConfig)
	return conf, nil
}
