//go:build race

package link

import "syscall"

// The race detector takes it that a write to a connection comes before the read that gets
// the data, but it only knows this of syscall.Write and not of SendmsgN. Without this it
// reports races in programs that are both ends of a link, such as tests.
func init() {
	beforeSend = func(fd int) { _, _ = syscall.Write(fd, nil) }
}
