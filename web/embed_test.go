package web_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/web"
)

var connectSrc = regexp.MustCompile(`connect-src ([^;"]+)`)

// The approve, revert and plugin pages of a short link read the request from the
// engine and post the signature back (same origin), so their meta CSP must
// allow connect-src 'self'; a browser blocks the fetch otherwise. On the
// portal the approve, revert and plugin pages reach the engine through the Vault
// instead, so theirs adds wss://relay.basaltvault.app, and the console API,
// which they ask on the portal who is signed in (CONTRACT.md, The portal's
// account check). The registration page posts the passkey back to basalt
// init when init serves it, and adds the console API alone.
func TestPageCSPConnectSrc(t *testing.T) {
	cases := map[string]string{
		"approve/index.html":  "'self' wss://relay.basaltvault.app https://console-api.basaltvault.app",
		"revert/index.html":   "'self' wss://relay.basaltvault.app https://console-api.basaltvault.app",
		"plugin/index.html":   "'self' wss://relay.basaltvault.app https://console-api.basaltvault.app",
		"register/index.html": "'self' https://console-api.basaltvault.app",
		// The setup page posts the job to the engine's own setup routes.
		"setup/index.html": "'self'",
		// The pin page reaches only the address it checks, which the
		// portal's edge function adds for that request.
		// The connect page reaches the connect service and nothing else.
		"connect/index.html": "https://connect.basaltvault.app",
	}
	for page, want := range cases {
		t.Run(page, func(t *testing.T) {
			body, err := web.Files.ReadFile(page)
			require.NoError(t, err)
			m := connectSrc.FindSubmatch(body)
			require.NotNil(t, m, "page has no connect-src in its CSP")
			require.Equal(t, want, string(m[1]))
		})
	}
}

// make portal-build (run before the tests in make ci) must publish exactly
// the embedded files plus the Pages config, so a new embedded page cannot be
// missing from the portal and no test or Go file can slip in.
func TestPortalBuildMatchesEmbed(t *testing.T) {
	const dist = "../dist/portal"
	if _, err := os.Stat(dist); err != nil {
		t.Skip("run make portal-build first")
	}
	want := []string{"_headers", "_redirects", "_routes.json"}
	require.NoError(t, fs.WalkDir(web.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			want = append(want, p)
		}
		return err
	}))
	var got []string
	require.NoError(t, filepath.WalkDir(dist, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, rerr := filepath.Rel(dist, p)
			require.NoError(t, rerr)
			got = append(got, filepath.ToSlash(rel))
		}
		return err
	}))
	require.ElementsMatch(t, want, got)
}

// Signing is "sign with your passkey", never a brand's biometric name, and
// every signing page says the biometrics stay on the device.
func TestSigningPagesSayBiometricsStayOnTheDevice(t *testing.T) {
	const line = "Your fingerprint, face or device password never leaves this device; BasaltDB only receives a signature."
	require.NoError(t, fs.WalkDir(web.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (!strings.HasSuffix(p, ".html") && !strings.HasSuffix(p, ".js")) {
			return err
		}
		body, rerr := web.Files.ReadFile(p)
		require.NoError(t, rerr)
		require.NotContains(t, strings.ToLower(string(body)), "touch id", p)
		return nil
	}))
	for _, page := range []string{"approve", "revert", "plugin", "register", "connect", "setup"} {
		body, err := web.Files.ReadFile(page + "/index.html")
		require.NoError(t, err)
		require.Contains(t, string(body), line, page)
	}
}

// web/portal.sha256, the release manifest that
// `basalt portal verify` checks the binary's pages against) lists exactly
// the embedded files with their SHA-256. Run make web-sri after editing web/.
func TestManifestMatchesEmbed(t *testing.T) {
	manifest, err := os.ReadFile("portal.sha256")
	require.NoError(t, err)
	want := map[string]string{}
	require.NoError(t, fs.WalkDir(web.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := web.Files.ReadFile(p)
		sum := sha256.Sum256(b)
		want[p] = hex.EncodeToString(sum[:])
		return rerr
	}))
	got := map[string]string{}
	lines := strings.Split(strings.TrimSuffix(string(manifest), "\n"), "\n")
	order := make([]string, 0, len(lines))
	for _, l := range lines {
		h, p, ok := strings.Cut(l, "  ")
		require.True(t, ok, l)
		got[p] = h
		order = append(order, p)
	}
	require.True(t, sort.StringsAreSorted(order), "manifest is sorted by path")
	require.Equal(t, want, got, "web/portal.sha256 is out of date; run make web-sri")
}

// brandOf says which name a page's markup starts with: the engine's own home
// page is only served on localhost and is fixed to BasaltDB; the portal's
// front page and its "no page" page carry no script and are fixed to
// BasaltVault; every other page starts with no name and its script picks one
// from the address (showBrand in lib/page.js).
func brandOf(page string) string {
	switch page {
	case "home/index.html":
		return "db"
	case "index.html", "404.html":
		return "vault"
	}
	return ""
}

// Every page names the product with a lockup in its top bar: BasaltDB on the
// engine's local pages, BasaltVault on the hosted portal. The lockup holds
// the wordmark once and both suffixes; the stylesheet shows the suffix of the
// name on the body, and neither until a name is set, so the wrong
// name never flashes. The name is never typed beside the lockup, and its
// colors come from the stylesheet.
func TestEveryPageShowsTheLockup(t *testing.T) {
	const (
		dbLogo    = `<svg class="logo" width="126" height="34" viewBox="0 0 357 96" role="img" aria-label="BasaltDB">`
		vaultLogo = `<svg class="logo" width="141" height="34" viewBox="0 0 398 96" role="img" aria-label="BasaltVault">`
	)
	pages := 0
	require.NoError(t, fs.WalkDir(web.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		pages++
		b, rerr := web.Files.ReadFile(p)
		html := string(b)
		logo := vaultLogo
		switch brandOf(p) {
		case "db":
			logo = dbLogo
			require.Contains(t, html, `<body class="db">`, p)
		case "vault":
			require.Contains(t, html, `<body class="vault">`, p)
		default:
			for _, set := range []string{`class="db"`, `class="vault"`, ` db">`, ` vault">`} {
				require.NotContains(t, html, set, p)
			}
		}
		require.Equal(t, 1, strings.Count(html, `<svg class="logo" `), p)
		require.Contains(t, html, logo, p)
		require.Equal(t, 1, strings.Count(html, `<path class="word" d="`), p)
		require.Equal(t, 1, strings.Count(html, `<path class="suffix for-db" d="`), p)
		require.Equal(t, 1, strings.Count(html, `<path class="suffix for-vault" d="`), p)
		require.NotContains(t, html, `class="brand"`, p)
		require.NotContains(t, html, ` fill="`, p)
		return rerr
	}))
	require.Positive(t, pages)

	css, err := web.Files.ReadFile("style.css")
	require.NoError(t, err)
	for _, rule := range []string{
		".logo .word { fill: var(--logo-word); }",
		".logo .suffix { fill: var(--logo-suffix); }",
		".for-db, .for-vault { display: none; }",
		".db .for-db, .vault .for-vault { display: inline; }",
	} {
		require.Contains(t, string(css), rule)
	}
}

// Every page ends with one line that says how BasaltDB and BasaltVault
// relate, written from the name the page shows. The line is the last thing
// in the page's column, and no page says anything about price.
func TestEveryPageSaysHowBasaltDBAndBasaltVaultRelate(t *testing.T) {
	const line = `<footer class="about">` +
		`<span class="for-db">BasaltDB is the open source engine. BasaltVault is the hosted cloud service from the makers of BasaltDB.</span>` +
		`<span class="for-vault">BasaltVault is the hosted cloud service for BasaltDB, the open source engine.</span>` +
		`</footer>`
	pages := 0
	require.NoError(t, fs.WalkDir(web.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		pages++
		b, rerr := web.Files.ReadFile(p)
		html := string(b)
		require.Equal(t, 1, strings.Count(html, "<footer"), p)
		require.Equal(t, 1, strings.Count(html, line+"\n  </div>\n"), p)
		return rerr
	}))
	require.Positive(t, pages)

	css, err := web.Files.ReadFile("style.css")
	require.NoError(t, err)
	require.Contains(t, string(css), ".about { color: var(--ui-text-2); font-size: 12px; text-align: center; }")
}
