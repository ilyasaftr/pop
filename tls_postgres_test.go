package pop

import (
	"context"
	"crypto/tls"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestKlawuTLS_PinMLKEM1024(t *testing.T) {
	conf, err := parseKlawuPGConfig("postgres://user:pass@localhost:5432/db?sslmode=require")
	require.NoError(t, err)
	require.NotNil(t, conf.TLSConfig)
	require.Equal(t, uint16(tls.VersionTLS13), conf.TLSConfig.MinVersion)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.TLSConfig.CurvePreferences)
	for _, f := range conf.Fallbacks {
		require.NotNil(t, f.TLSConfig, "plaintext fallback must be dropped")
	}
}

func TestKlawuTLS_PreferDropsPlaintextFallback(t *testing.T) {
	conf, err := parseKlawuPGConfig("postgres://user:pass@localhost:5432/db?sslmode=prefer")
	require.NoError(t, err)
	if conf.TLSConfig != nil {
		require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.TLSConfig.CurvePreferences)
		for _, f := range conf.Fallbacks {
			require.NotNil(t, f.TLSConfig)
		}
	}
}

func TestKlawuTLS_DisableUntouched(t *testing.T) {
	conf, err := parseKlawuPGConfig("postgres://user:pass@localhost:5432/db?sslmode=disable")
	require.NoError(t, err)
	require.Nil(t, conf.TLSConfig)
}

func TestKlawuTLS_PoolConfigPinned(t *testing.T) {
	conf, err := parseKlawuPGPoolConfig("postgres://user:pass@localhost:5432/db?sslmode=require&pool_min_conns=1", nil)
	require.NoError(t, err)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.ConnConfig.TLSConfig.CurvePreferences)
}

func TestKlawuTLS_PoolModifierCannotUndoPin(t *testing.T) {
	dsn := "postgres://user:pass@localhost:5432/db?sslmode=require&pool_min_conns=1"

	// Modifier tries every downgrade: classical curves, TLS 1.2 floor,
	// plaintext fallback, and a BeforeConnect hook doing the same again.
	conf, err := parseKlawuPGPoolConfig(dsn, func(c *pgxpool.Config) {
		c.ConnConfig.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		c.ConnConfig.TLSConfig.MinVersion = tls.VersionTLS12
		c.ConnConfig.Fallbacks = append(c.ConnConfig.Fallbacks, &pgconn.FallbackConfig{})
		c.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
			cc.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519}
			cc.TLSConfig.MinVersion = tls.VersionTLS12
			cc.Fallbacks = append(cc.Fallbacks, &pgconn.FallbackConfig{})
			return nil
		}
	})
	require.NoError(t, err)
	require.Equal(t, uint16(tls.VersionTLS13), conf.ConnConfig.TLSConfig.MinVersion)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.ConnConfig.TLSConfig.CurvePreferences)
	for _, f := range conf.ConnConfig.Fallbacks {
		require.NotNil(t, f.TLSConfig, "plaintext fallback added by modifier must be dropped")
		require.Equal(t, []tls.CurveID{tls.MLKEM1024}, f.TLSConfig.CurvePreferences)
	}

	// The wrapped BeforeConnect hook re-pins at connect time.
	cc := conf.ConnConfig.Copy()
	require.NoError(t, conf.BeforeConnect(context.Background(), cc))
	require.Equal(t, uint16(tls.VersionTLS13), cc.TLSConfig.MinVersion)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, cc.TLSConfig.CurvePreferences)
	for _, f := range cc.Fallbacks {
		require.NotNil(t, f.TLSConfig, "plaintext fallback added by hook must be dropped")
	}
}

func TestKlawuTLS_PoolModifierCannotStripTLS(t *testing.T) {
	dsn := "postgres://user:pass@localhost:5432/db?sslmode=require&pool_min_conns=1"
	conf, err := parseKlawuPGPoolConfig(dsn, func(c *pgxpool.Config) {
		c.ConnConfig.TLSConfig = nil
		c.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
			cc.TLSConfig = nil
			return nil
		}
	})
	require.NoError(t, err)
	require.NotNil(t, conf.ConnConfig.TLSConfig, "modifier must not strip TLS from a TLS DSN")
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.ConnConfig.TLSConfig.CurvePreferences)

	cc := conf.ConnConfig.Copy()
	require.NoError(t, conf.BeforeConnect(context.Background(), cc))
	require.NotNil(t, cc.TLSConfig, "hook must not strip TLS at connect time")
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, cc.TLSConfig.CurvePreferences)
}
