package setup

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDemoReadyLine(t *testing.T) {
	require.Equal(t, "The sample data is ready: 30 leads and 20 notes.", demoReadyLine(30, 20))
	require.Equal(t, "The sample data is ready: 1 lead and 0 notes.", demoReadyLine(1, 0))
}

func TestReadyLine(t *testing.T) {
	require.Equal(t, "database access bot ready: 0 tables it can change, 2 it can read", readyLine("bot", 0, 2))
	require.Equal(t, "database access bot ready: 1 table it can change, 0 it can read", readyLine("bot", 1, 0))
	require.Equal(t, "database access bot ready: 3 tables it can change, 1 it can read", readyLine("bot", 3, 1))
	require.Equal(t, "1 column labeled", labeledLine(1))
	require.Equal(t, "3 columns labeled", labeledLine(3))
}
