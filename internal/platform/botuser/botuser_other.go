//go:build !linux

package botuser

import (
	"context"
	"errors"
	"io"
)

// errLinuxOnly: only Linux has bot computers with no service manager
// (launchd always runs on macOS).
var errLinuxOnly = errors.New("a bot user is made only on Linux")

func Lookup(string) (Account, bool, error) { return Account{}, false, nil }
func HasConfig(string, string) bool        { return false }
func Prepare(context.Context, string, string, bool, io.Writer) (Account, error) {
	return Account{}, errLinuxOnly
}
func Become(Account, string, []string) error { return errLinuxOnly }
