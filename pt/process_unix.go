//go:build unix && !linux

package pt

import "syscall"

// processAttributes keeps Ctrl-C in a terminal from the program. The client gets it, and
// ends the program itself.
func processAttributes() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }
