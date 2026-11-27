// ABOUTME: Finds the data folder from the environment, creates it and makes it private before any command uses it.
// ABOUTME: The daily scan runs code from it, so a folder another user owns, or one that keeps an ACL, is refused.
package store

/*
#include <stdlib.h>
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
)

// DataDir returns the data folder BLOODHOUNDS_DATA_DIR names, or else CLAUDE_PLUGIN_DATA (an empty value counts as unset),
// after creating it and making it private. A missing or refused folder is a *UsageError.
func DataDir(env map[string]string) (string, error) {
	for _, name := range []string{"BLOODHOUNDS_DATA_DIR", "CLAUDE_PLUGIN_DATA"} {
		path := env[name]
		if path == "" {
			continue
		}
		if err := makeFolder(path); err != nil {
			return "", err
		}
		if err := makePrivate(path); err != nil {
			return "", err
		}
		return path, nil
	}
	return "", &UsageError{"bloodhounds: no data folder. Set BLOODHOUNDS_DATA_DIR, or run it from Claude Code, which sets CLAUDE_PLUGIN_DATA."}
}

// makeFolder creates the folder with mode 0700 and any missing parents with mode 0777 (both less the umask), as Python's
// os.makedirs(path, 0o700, exist_ok=True) does. A folder that already exists is left as it is.
func makeFolder(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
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
	if said = strings.TrimFunc(said, isPythonSpace); said == "" {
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
		return false, &UsageError{fmt.Sprintf("bloodhounds: cannot read the access control list of %s: %v", path, err)}
	}
	defer C.acl_free(unsafe.Pointer(acl))
	var entry C.acl_entry_t
	return C.acl_get_entry(acl, C.ACL_FIRST_ENTRY, &entry) == 0, nil
}
