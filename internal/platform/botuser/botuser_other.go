//go:build !linux

package botuser

import (
	"context"
	"errors"
	"io"
)

// errLinuxOnly: a root bot sets up as its own OS user only on Linux.
var errLinuxOnly = errors.New("a bot user is made only on Linux")

func HasConfig(string, string) bool { return false }
func Prepare(context.Context, string, string, bool, io.Writer) (Account, error) {
	return Account{}, errLinuxOnly
}
func Become(Account, string, []string) error { return errLinuxOnly }
