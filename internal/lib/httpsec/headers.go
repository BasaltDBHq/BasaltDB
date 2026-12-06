package httpsec

import "net/http"

const (
	cspPolicy      = "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	frameOptions   = "DENY"
	referrerPolicy = "no-referrer"
	contentTypeOpt = "nosniff"
	// The pages open no other windows and none is meant to reach them: the
	// passkey calls are same-origin WebAuthn in the page itself.
	openerPolicy = "same-origin"
)

// Headers sets browser hardening headers on every response.
func Headers() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", cspPolicy)
			w.Header().Set("X-Frame-Options", frameOptions)
			w.Header().Set("Referrer-Policy", referrerPolicy)
			w.Header().Set("X-Content-Type-Options", contentTypeOpt)
			w.Header().Set("Cross-Origin-Opener-Policy", openerPolicy)
			next.ServeHTTP(w, r)
		})
	}
}

// ExpectedPortal is the header set the portal must serve its pages with:
// Expected's, with the portal's policy csp (web/_headers; a test fails on
// drift). That policy is the engine's own plus connect-src naming the Vault
// (CONTRACT.md, Page relay channel, The page's socket) and, planned, the
// console API, which the approval, revert, plugin approval and passkey
// registration pages ask whether the signed-in account owns the request's
// access (CONTRACT.md, Approvals, The portal's account check); each page's
// <meta> policy decides which page may. The portal pages never fetch their
// own origin, so connect-src lists no 'self'. The engine's own pages keep
// cspPolicy: they fetch only their own origin and never open the Vault or
// call BasaltVault.
func ExpectedPortal(csp string) http.Header {
	h := Expected()
	h.Set("Content-Security-Policy", csp)
	return h
}

// ExpectedConnectPage is the header set the portal must serve the connect
// page with: Expected's, with the connect page's policy csp, and never
// stored. That policy is the pages' policy with connect-src naming the
// connect service, its one other origin (CONTRACT.md, The connect page);
// the portal's edge function serves it (web/edge/portal.js CONNECT_CSP; a
// test fails on drift). The engine never serves the connect page.
func ExpectedConnectPage(csp string) http.Header {
	h := Expected()
	h.Set("Content-Security-Policy", csp)
	h.Set("Cache-Control", "no-store")
	return h
}

// Expected is the header set Headers sends. The hosted portal serves the
// same, with its own CSP (ExpectedPortal).
func Expected() http.Header {
	return http.Header{
		"Content-Security-Policy":    {cspPolicy},
		"X-Frame-Options":            {frameOptions},
		"Referrer-Policy":            {referrerPolicy},
		"X-Content-Type-Options":     {contentTypeOpt},
		"Cross-Origin-Opener-Policy": {openerPolicy},
	}
}
