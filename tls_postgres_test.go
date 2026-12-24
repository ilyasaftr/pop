package pop

import (
	"crypto/tls"
	"testing"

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
	conf, err := parseKlawuPGPoolConfig("postgres://user:pass@localhost:5432/db?sslmode=require&pool_min_conns=1")
	require.NoError(t, err)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.ConnConfig.TLSConfig.CurvePreferences)
}
