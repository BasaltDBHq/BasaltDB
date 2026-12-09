//go:build !linux

package botuser

import (
	"context"
	"errors"
)

// errLinuxOnly: only Linux has bot computers with no service manager
// (launchd always runs on macOS).
var errLinuxOnly = errors.New("a bot user is made only on Linux")

func Lookup(string) (Account, bool, error)            { return Account{}, false, nil }
func Ensure(context.Context, string) (Account, error) { return Account{}, errLinuxOnly }
func HasConfig(Account) bool                          { return false }
func Become(Account, []string, bool) error            { return errLinuxOnly }
