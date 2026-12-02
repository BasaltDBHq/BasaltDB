package mcpserver

// RestartingMessage is the message of the Unavailable answer to a call the
// engine did not run because it is restarting onto an upgraded binary
// (CONTRACT.md, Next steps, Engine restarts). Nothing was run for it, so
// the shim sends it again, once, to the engine that comes back.
const RestartingMessage = "the basalt engine is restarting onto the upgraded basalt binary and did not run this call. " +
	"Nothing was run for it: call again in a few seconds"

// Gate admits the calls a server runs. Begin is called before each call and
// false means the call is answered Unavailable and not run; End is called
// after each admitted call is answered.
type Gate interface {
	Begin() bool
	End()
}
