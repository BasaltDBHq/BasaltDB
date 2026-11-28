package setup

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDemoReadyLine(t *testing.T) {
	require.Equal(t, "The sample data is ready: 30 leads and 20 notes.", demoReadyLine(30, 20))
	require.Equal(t, "The sample data is ready: 1 lead and 0 notes.", demoReadyLine(1, 0))
}
