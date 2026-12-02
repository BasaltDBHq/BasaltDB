package mcpserver

import (
	"fmt"
)

// Protocol versions of the link between `basalt mcp` (the shim) and the
// engine. The version is an integer, raised only when a change would make
// an older shim or engine misbehave (CONTRACT.md, Next steps, The engine link).
// Protocol 2 is the ConnectRPC link; 1 and older spoke JSON-RPC lines.
const (
	// ShimProtocol is the version this build speaks.
	ShimProtocol = 2
	// MinShimProtocol is the oldest shim this build's engine serves.
	MinShimProtocol = 2
	// MinEngineProtocol is the oldest engine this build's shim works with.
	MinEngineProtocol = 2
)

// Headers of the link: the shim's protocol on every request, and the
// engine's instance on every answer, so the shim says hello again and
// reloads the tools after the engine restarted.
const (
	HeaderShimProtocol   = "basalt-shim-protocol"
	HeaderEngineInstance = "basalt-engine-instance"
)

// Hello is one side's version: the shim's in its hello, the engine's in
// the answer.
type Hello struct {
	Protocol int
	Build    string
}

// ShimTooOldMessage is what an agent is told when its shim is older than
// the engine serves.
func ShimTooOldMessage(shim, engine Hello, need int) string {
	return fmt.Sprintf("this basalt mcp (build %s, protocol %d) is too old for the basalt engine (build %s), which needs protocol %d or newer. "+
		"BasaltDB was upgraded while this MCP server was running. Reconnect the MCP server so the client starts the upgraded `basalt mcp` "+
		"(reconnect basalt in your client's MCP settings, or restart the agent client), then call again. Nothing was run for this call",
		orUnknown(shim.Build), shim.Protocol, orUnknown(engine.Build), need)
}

// EngineTooOldMessage is what an agent is told when its engine is older
// than the shim needs.
func EngineTooOldMessage(shim, engine Hello, need int) string {
	return fmt.Sprintf("the basalt engine (build %s, protocol %d) is older than this basalt mcp (build %s), which needs protocol %d or newer. "+
		"The engine was not restarted after BasaltDB was upgraded. Ask the person to restart the basalt engine (or its service) so it runs "+
		"the installed version, then call again",
		orUnknown(engine.Build), engine.Protocol, orUnknown(shim.Build), need)
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
