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
}

// Unlinked is the database of a grant the connect service no longer
// accepted.
type Unlinked struct {
	Host string
	Port int
}
