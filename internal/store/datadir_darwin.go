// ABOUTME: Finds the data folder from the environment or --data-dir, creates it and makes it private before any
// ABOUTME: command uses it. The daily scan runs code from it, so a folder another user owns, or one that keeps an
// ABOUTME: ACL, is refused.
package store

/*
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
*/
import "C"

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"claude-bloodhounds/internal/pyvalue"
)

// DataDir returns the data folder BLOODHOUNDS_DATA_DIR names, or else option (the --data-dir value, "" when not given),
// or else CLAUDE_PLUGIN_DATA (an empty variable counts as unset), after creating it and making it private. It returns a
// *UsageError when none of the three names a folder, when another user owns the folder, when its access control list
// cannot be read, or when entries stay after chmod -N. When the folder cannot be created (its path names a file, say),
// stat'ed or chmod'ed, it returns the OS error as it is; when /bin/chmod -N cannot be run, it returns that error wrapped.
// Neither is a *UsageError.
func DataDir(env map[string]string, option string) (string, error) {
	path := ConfiguredDataDir(env, option)
	if path == "" {
		return "", &UsageError{"bloodhounds: no data folder. Set BLOODHOUNDS_DATA_DIR, or run it from Claude Code, which sets CLAUDE_PLUGIN_DATA."}
	}
	if err := PrivateDirectory(path); err != nil {
		return "", err
	}
	return path, nil
}

// ConfiguredDataDir selects the data folder without creating or changing anything.
func ConfiguredDataDir(env map[string]string, option string) string {
	for _, path := range []string{env["BLOODHOUNDS_DATA_DIR"], option, env["CLAUDE_PLUGIN_DATA"]} {
		if path != "" {
			return path
		}
	}
	return ""
}

// PrivateDirectory creates path and enforces the data folder's ownership, mode and ACL rules.
func PrivateDirectory(path string) error {
	if err := makeFolder(path); err != nil {
		return err
	}
	return makePrivate(path)
}

// makeFolder creates the folder with mode 0700 and any missing parents with mode 0777 (both less the umask), as Python's
// os.makedirs(path, 0o700, exist_ok=True) does, also when the path ends in a slash. A folder that already exists is
// left as it is.
func makeFolder(path string) error {
	if err := os.MkdirAll(filepath.Dir(strings.TrimRight(path, "/")), 0o777); err != nil {
		return err
	}
	err := os.Mkdir(path, 0o700)
	if err == nil {
		return nil
	}
	if info, statErr := os.Stat(path); statErr == nil && info.IsDir() {
		return nil
	}
	return err
}

// makePrivate refuses a folder another user owns, sets mode 0700, and clears any access control list, which chmod
// leaves in place. It checks the owner before it changes anything.
func makePrivate(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if uid := os.Getuid(); int(stat.Uid) != uid {
		return &UsageError{fmt.Sprintf("bloodhounds: the data folder %s belongs to uid %d, not to you (uid %d). The daily "+
			"scan runs code from it, so it must be yours: set BLOODHOUNDS_DATA_DIR to a folder you own.", path, stat.Uid, uid)}
	}
	if stat.Mode&0o7777 != 0o700 {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	listed, err := hasACL(path)
	if err != nil || !listed {
		return err
	}
	said, err := clearACL(path)
	if err != nil {
		return err
	}
	if listed, err = hasACL(path); err != nil || !listed {
		return err
	}
	return &UsageError{fmt.Sprintf("bloodhounds: the data folder %s keeps access control list entries after chmod -N, which "+
		"said: %s. The daily scan runs code from it, so no one else may have access: remove them, or set "+
		"BLOODHOUNDS_DATA_DIR to another folder.", path, said)}
}

// clearACL runs /bin/chmod -N on the folder and returns what it printed, stripped, for the error that follows when the
// entries stay: its stderr, or its stdout when stderr is empty, or "nothing". Its exit code is not read; hasACL decides.
func clearACL(path string) (string, error) {
	var stdout, stderr bytes.Buffer
	chmod := exec.Command("/bin/chmod", "-N", path)
	chmod.Stdout = &stdout
	chmod.Stderr = &stderr
	if err := chmod.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return "", fmt.Errorf("could not run /bin/chmod -N %s: %w", path, err)
		}
	}
	said := stderr.String()
	if said == "" {
		said = stdout.String()
	}
	if said = pyvalue.Strip(said); said == "" {
		said = "nothing"
	}
	return said, nil
}

// hasACL reports whether the file has access control list entries, read with acl_get_file(3), which fails with ENOENT
// when the file has no list.
func hasACL(path string) (bool, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	acl, err := C.acl_get_file(cpath, C.ACL_TYPE_EXTENDED)
	if acl == nil {
		if errors.Is(err, syscall.ENOENT) {
			return false, nil
		}
		// cgo returns errno as a syscall.Errno, or nil when it is 0; strerror words it as Python's os.strerror does.
		code, _ := err.(syscall.Errno)
		return false, &UsageError{fmt.Sprintf("bloodhounds: cannot read the access control list of %s: %s", path,
			C.GoString(C.strerror(C.int(code))))}
	}
	defer C.acl_free(unsafe.Pointer(acl))
	var entry C.acl_entry_t
	return C.acl_get_entry(acl, C.ACL_FIRST_ENTRY, &entry) == 0, nil
}
