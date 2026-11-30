package relaygrant_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
)

const (
	engineID = "AAAAAAAAAAAAAAAAAAAAAA"
	host     = "db.abcdefghijklmnopqrst.supabase.co"
)

func TestParseReadsTheContractsFields(t *testing.T) {
	t.Parallel()
	p := relaygranttest.For(engineID, host, 5432)
	token := relaygranttest.Token(t, p)
	g, err := relaygrant.Parse(token)
	require.NoError(t, err)
	require.Equal(t, "db-relay-us.basaltvault.app", g.RelayHost)
	require.Equal(t, engineID, g.EngineID)
	require.Equal(t, host, g.Host)
	require.Equal(t, 5432, g.Port)
	require.Equal(t, p.GrantID, g.GrantID)
	require.Equal(t, 3, g.Limits.OpenConnections)
	require.Equal(t, p.ExpiresAt, g.ExpiresAt.Format("2006-01-02T15:04:05Z07:00"))
}

func TestParseRefusesWhatTheSchemaRefuses(t *testing.T) {
	t.Parallel()
	edit := func(f func(*relaygranttest.Payload)) relaygranttest.Payload {
		p := relaygranttest.For(engineID, host, 5432)
		f(&p)
		return p
	}
	cases := map[string]relaygranttest.Payload{
		"another format":       edit(func(p *relaygranttest.Payload) { p.Format = 2 }),
		"a relay not compiled": edit(func(p *relaygranttest.Payload) { p.RelayHost = "relay.attacker.example" }),
		"a look-alike relay":    edit(func(p *relaygranttest.Payload) { p.RelayHost = "db-relay-us.basaltvault.app.evil" }),
		"a short engine id":    edit(func(p *relaygranttest.Payload) { p.EngineID = "abc" }),
		"an uppercase host":    edit(func(p *relaygranttest.Payload) { p.Host = strings.ToUpper(host) }),
		"no host":              edit(func(p *relaygranttest.Payload) { p.Host = "" }),
		"port 5433":            edit(func(p *relaygranttest.Payload) { p.Port = 5433 }),
		"no account":           edit(func(p *relaygranttest.Payload) { p.AccountID = "" }),
		"an email account":     edit(func(p *relaygranttest.Payload) { p.AccountID = "a@b.example" }),
		"a bad grant id":       edit(func(p *relaygranttest.Payload) { p.GrantID = "not-a-uuid" }),
		"a bad expiry":         edit(func(p *relaygranttest.Payload) { p.ExpiresAt = "tomorrow" }),
		"no connections":       edit(func(p *relaygranttest.Payload) { p.Limits.OpenConnections = 0 }),
	}
	for name, p := range cases {
		_, err := relaygrant.Parse(relaygranttest.Token(t, p))
		require.ErrorIs(t, err, relaygrant.ErrInvalid, name)
	}

	raw, err := json.Marshal(relaygranttest.For(engineID, host, 5432))
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	m["sslmode"] = "disable"
	extra, err := json.Marshal(m)
	require.NoError(t, err)
	_, err = relaygrant.Parse(relaygranttest.RawToken(t, extra))
	require.ErrorIs(t, err, relaygrant.ErrInvalid, "an unknown field")
	delete(m, "sslmode")
	delete(m, "limits")
	missing, err := json.Marshal(m)
	require.NoError(t, err)
	_, err = relaygrant.Parse(relaygranttest.RawToken(t, missing))
	require.ErrorIs(t, err, relaygrant.ErrInvalid, "no limits")

	good := relaygranttest.Token(t, relaygranttest.For(engineID, host, 5432))
	for name, token := range map[string]string{
		"another prefix":     strings.Replace(good, "grant.1.", "grant.2.", 1),
		"no signature":       good[:strings.LastIndex(good, ".")],
		"a short signature":  good[:len(good)-2],
		"padding":            strings.Replace(good, ".", "=.", 2),
		"not base64":         relaygrant.Prefix + "!!!." + good[len(good)-86:],
		"two JSON documents": relaygranttest.RawToken(t, append(append([]byte{}, raw...), raw...)),
	} {
		_, err := relaygrant.Parse(token)
		require.ErrorIs(t, err, relaygrant.ErrInvalid, name)
	}
}

func TestMatchesComparesTheCanonicalHostAndThePort(t *testing.T) {
	t.Parallel()
	g := relaygranttest.Grant(t, relaygranttest.For(engineID, host, 5432))
	require.True(t, g.Matches(host, 5432))
	require.True(t, g.Matches(strings.ToUpper(host)+".", 5432))
	require.False(t, g.Matches(host, 6543))
	require.False(t, g.Matches("db.zzzzzzzzzzzzzzzzzzzz.supabase.co", 5432))
}
