//go:build !unix

package bothost

import (
	"errors"
	"runtime"
)

var errNoFacts = errors.New("no bot computer facts on this system")

// osFacts recognize nothing off unix: GOOS is never Linux.
type osFacts struct{}

func (osFacts) GOOS() string { return runtime.GOOS }

func (osFacts) Euid() int { return -1 }

func (osFacts) Lstat(string) (Stat, error) { return Stat{}, errNoFacts }

func (osFacts) ReadFile(string) ([]byte, error) { return nil, errNoFacts }

func (osFacts) Executable() (Stat, error) { return Stat{}, errNoFacts }
