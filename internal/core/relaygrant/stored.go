package relaygrant

// Stored is what an agent's grant file keeps (CONTRACT.md, Accounts on the
// connect service, A grant for a direct access): the grant's token, the
// renewal refusal that ended its access, and, once the connect service no
// longer accepted the grant and the engine deleted it, the database it was
// for, so a restart or a reload keeps the agent's ACCESS_UNLINKED warning.
type Stored struct {
	// Token is the grant, "" for none.
	Token string
	// Refused is REVOKED or ACCOUNT_DELETED once a renewal ended the
	// access, "" otherwise.
	Refused string
	// Unlinked is the deleted grant's database, nil when none was deleted.
	// It is kept only without a token.
	Unlinked *Unlinked
	// Path is "DIRECT" while the engine reaches a relay grant's database
	// directly because the network is no longer web-only, "" on the relay
	// path (CONTRACT.md, A relay access on the direct path).
	Path string
}

// Unlinked is the database of a grant the connect service no longer
// accepted.
type Unlinked struct {
	Host string
	Port int
	// Relay: the deleted grant was a relay grant (on the direct path), so
	// the engine still checks its database's network; WebOnly is set once
	// that check found the network web-only again, which needs the relay.
	Relay   bool
	WebOnly bool
	// Reason is the refusal that deleted it: GRANT_INVALID or
	// GRANT_TOO_OLD.
	Reason string
}
