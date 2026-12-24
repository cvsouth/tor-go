package pt

import "syscall"

// processAttributes keeps Ctrl-C in a terminal from the program. The client gets it, and
// ends the program itself. If the client is killed, the system tells the program to end,
// even if that does not notice that its input is closed. C Tor does the same.
func processAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}
