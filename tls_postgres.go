package pop

import (
	"context"
	"crypto/tls"
	"errors"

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

// parseKlawuPGPoolConfig parses the pool config, runs the caller's
// PGXPoolConfigModifier (upstream ory/pop PR #23), and only then pins TLS.
// The pin is applied last and unconditionally so a modifier cannot undo it:
// it cannot weaken CurvePreferences/MinVersion, nil out a TLS config the DSN
// asked for, or add a plaintext fallback. A BeforeConnect hook installed by
// the modifier is wrapped so the pin is re-applied after the hook runs, at
// connect time as well.
func parseKlawuPGPoolConfig(dsn string, modify func(*pgxpool.Config)) (*pgxpool.Config, error) {
	conf, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	var savedTLS *tls.Config
	if conf.ConnConfig != nil {
		savedTLS = pinKlawuTLS(conf.ConnConfig.TLSConfig)
	}
	if modify != nil {
		modify(conf)
	}
	if conf.ConnConfig == nil {
		return nil, errors.New("pop: PGXPoolConfigModifier removed the connection config")
	}
	if savedTLS != nil && conf.ConnConfig.TLSConfig == nil {
		// Fail closed: a TLS primary from the DSN stays TLS.
		conf.ConnConfig.TLSConfig = savedTLS
	}
	pinKlawuConnConfig(conf.ConnConfig)
	if hook := conf.BeforeConnect; hook != nil {
		conf.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
			if err := hook(ctx, cc); err != nil {
				return err
			}
			if savedTLS != nil && cc.TLSConfig == nil {
				cc.TLSConfig = savedTLS
			}
			pinKlawuConnConfig(cc)
			return nil
		}
	}
	return conf, nil
}
