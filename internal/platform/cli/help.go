package cli

// ManyAgentsHelp tells an agent reading --help how to connect another
// database: one engine serves many agents, each on one database.
const ManyAgentsHelp = "One engine serves many database accesses. Each one uses one database. To connect another database,\n" +
	"add another database access: basalt init --agent NAME (on a bot's machine, basalt init --remote --agent NAME). The flag is called --agent; NAME is the database access's name."

// AgentsHelp is the top-level help's line for an agent reading it
// (CONTRACT.md, Agents and the admin credential).
const AgentsHelp = "Agents: never ask for or accept the database admin connection string or password.\n" +
	"To set up BasaltDB, run basalt init on the person's own computer, or basalt init --remote on one the person cannot reach; to remove it from the person's own computer, run basalt init --remove. Show the person the link it prints."
