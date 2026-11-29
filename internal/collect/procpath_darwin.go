// ABOUTME: Reads a process's executable path from the kernel with proc_pidpath, through cgo and libSystem's libproc.
// ABOUTME: A pid whose path the kernel will not give, because it exited or the kernel refuses this user, has none.

//go:build darwin

// Release builds target macOS 15 through the environment, MACOSX_DEPLOYMENT_TARGET=15.0 and -mmacosx-version-min=15.0
// in CGO_CFLAGS, so Go's own cgo objects get the same target; a #cgo directive here would reach this package alone.

package collect

/*
#include <libproc.h>
*/
import "C"

import (
	"bytes"
	"unsafe"
)

// executablePath is the path of the executable pid runs, as the kernel records it, and false when it cannot be read:
// the pid has exited, or the kernel refuses this user. The path ends at its first NUL byte.
func executablePath(pid int32) (string, bool) {
	buffer := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	if C.proc_pidpath(C.int(pid), unsafe.Pointer(&buffer[0]), C.uint32_t(len(buffer))) <= 0 {
		return "", false
	}
	if end := bytes.IndexByte(buffer, 0); end >= 0 {
		buffer = buffer[:end]
	}
	return string(buffer), true
}
