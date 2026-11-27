// ABOUTME: Holds what every command shares about the data folder: its errors, its file names and whole-file writes.
// ABOUTME: The data folder check and the locks live beside it, one file each, since each OS does them differently.
package store

import (
	"fmt"
	"os"
	"strings"
)

// UsageError is a wrong command line or a data folder the program refuses; the command exits 2.
type UsageError struct {
	Message string
}

func (e *UsageError) Error() string { return e.Message }

// DataError is a state file that is unreadable or malformed; the command exits 1.
type DataError struct {
	Message string
}

func (e *DataError) Error() string { return e.Message }

// ScanBusyError is a scan refused because another scan holds the lock; the command exits 3.
type ScanBusyError struct {
	Lock string
}

func (e *ScanBusyError) Error() string {
	return fmt.Sprintf("bloodhounds: another scan is already running (it holds %s). Wait for it to finish.", e.Lock)
}

// isPythonSpace reports whether Python's str.strip() strips r: Unicode's White_Space characters and the four ASCII
// separators U+001C to U+001F, which Python counts as whitespace and Go's unicode.IsSpace does not.
func isPythonSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// Join names a file in the folder as Python's os.path.join does: it adds a slash only when the folder does not end in
// one and cleans nothing, so a message names a file under the data folder as the user wrote it, ./data/scan.lock.
func Join(folder, name string) string {
	if strings.HasSuffix(folder, "/") {
		return folder + name
	}
	return folder + "/" + name
}

// WriteText writes the file whole or not at all, with mode 0600: it writes <path>.<pid>.partial, then renames it over
// path, so a reader never sees half of it. When a step fails it removes the partial file and returns the error.
func WriteText(path, text string) error {
	partial := fmt.Sprintf("%s.%d.partial", path, os.Getpid())
	handle, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = handle.WriteString(text)
	if closeErr := handle.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(partial, path)
	}
	if err != nil {
		if removeErr := os.Remove(partial); removeErr != nil && !os.IsNotExist(removeErr) {
			return fmt.Errorf("%w; and could not remove %s: %v", err, partial, removeErr)
		}
	}
	return err
}
