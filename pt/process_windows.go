package pt

import "syscall"

// processAttributes keeps a console window from opening if the client has none.
func processAttributes() *syscall.SysProcAttr {
	const createNoWindow = 0x08000000
	return &syscall.SysProcAttr{CreationFlags: createNoWindow}
}
