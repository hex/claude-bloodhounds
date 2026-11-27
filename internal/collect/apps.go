// ABOUTME: Lists the apps in the Applications folders, one level of subfolders deep, with each bundle's id and version
// ABOUTME: from its Info.plist. A bundle whose Info.plist cannot be read, or whose text hides characters, is left out.
package collect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// unreadableShown is how many bundles the unreadable Info.plist error names.
const unreadableShown = 20

type valueKind int

const (
	valueMissing valueKind = iota
	valueText
	valueInteger
	valueReal
	valueBoolean
	valueOther
)

// infoValue is one value of an Info.plist dictionary. A value of another kind (data, a date, an array, a dictionary)
// keeps its type's name and whether it is empty, which is all Python's truth test reads of it.
type infoValue struct {
	kind     valueKind
	text     string
	integer  int64
	real     float64
	boolean  bool
	typeName string
	empty    bool
}

// truthy is Python's truth test of the value: false for a missing value, "", 0, 0.0, false and an empty container.
func (v infoValue) truthy() bool {
	switch v.kind {
	case valueMissing:
		return false
	case valueText:
		return v.text != ""
	case valueInteger:
		return v.integer != 0
	case valueReal:
		return v.real != 0
	case valueBoolean:
		return v.boolean
	case valueOther:
		return !v.empty
	}
	panic(fmt.Sprintf("unknown Info.plist value kind %d", v.kind))
}

// pythonText is the value as Python's str() writes it. A value of another kind, whose Python text this scan does not
// write, is an error, so its bundle counts as unreadable.
func (v infoValue) pythonText() (string, error) {
	switch v.kind {
	case valueText:
		return v.text, nil
	case valueInteger:
		return strconv.FormatInt(v.integer, 10), nil
	case valueReal:
		return pythonFloat(v.real), nil
	case valueBoolean:
		if v.boolean {
			return "True", nil
		}
		return "False", nil
	case valueOther:
		return "", fmt.Errorf("holds %s, not text, a number or a boolean", v.typeName)
	}
	panic(fmt.Sprintf("no text for the Info.plist value kind %d", v.kind))
}

// bundleInfo are the values of an Info.plist the apps collector reads.
type bundleInfo struct {
	bundleID     infoValue
	shortVersion infoValue
	version      infoValue
}

// readBundle reads the bundle's Contents/Info.plist, or its WrappedBundle/Info.plist when the first does not exist.
// found is false when neither exists. Any other failure to read the file is an error, so the bundle counts as
// unreadable.
func readBundle(bundle string) (info bundleInfo, found bool, err error) {
	for _, relative := range []string{"Contents/Info.plist", "WrappedBundle/Info.plist"} {
		path := store.Join(bundle, relative)
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return bundleInfo{}, false, err
		}
		info, err := parseInfoPlist(data)
		if err != nil {
			return bundleInfo{}, false, fmt.Errorf("%s: %w", relative, err)
		}
		return info, true, nil
	}
	return bundleInfo{}, false, nil
}

// appBundle is an app bundle's path and its path inside its Applications folder.
type appBundle struct {
	path     string
	relative string
}

// bundlesIn lists the bundles of one Applications folder in name order: each entry whose name ends in .app, and each
// .app inside a folder whose name does not start with a dot.
func bundlesIn(root string, errs *errorList) []appBundle {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		errs.add("apps", fmt.Sprintf("cannot list %s: %v", root, err))
		return nil
	}
	var bundles []appBundle
	for _, entry := range entries {
		name, path := entry.Name(), store.Join(root, entry.Name())
		if strings.HasSuffix(name, ".app") {
			bundles = append(bundles, appBundle{path, name})
			continue
		}
		// os.path.isdir follows a symbolic link and reads any failure as not a folder.
		if info, err := os.Stat(path); strings.HasPrefix(name, ".") || err != nil || !info.IsDir() {
			continue
		}
		// A folder that cannot be listed is passed over without an error, as the Python passed it over.
		inner, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		for _, entry := range inner {
			if strings.HasSuffix(entry.Name(), ".app") {
				bundles = append(bundles, appBundle{store.Join(path, entry.Name()), name + "/" + entry.Name()})
			}
		}
	}
	return bundles
}

// collectApps reads every bundle in the Applications folders. Its bundle id is the identifier's text, or "" when that
// is missing or false; its version the short version string's text, or the bundle version's when the first is missing
// or false, or nil when that is missing.
func collectApps(sources Sources, errs *errorList) []snapshot.App {
	apps, unreadable, hidden := []snapshot.App{}, []string{}, 0
	for _, root := range sources.AppDirs {
		for _, bundle := range bundlesIn(root, errs) {
			if feeds.HidesCharacters(bundle.relative) {
				hidden++
				continue
			}
			app, read, err := appOf(bundle.path)
			if err != nil {
				unreadable = append(unreadable, baseName(bundle.path))
				continue
			}
			if !read {
				continue
			}
			version := ""
			if app.Version != nil {
				version = *app.Version
			}
			if feeds.HidesCharacters(app.BundleID + version) {
				hidden++
				continue
			}
			apps = append(apps, app)
		}
	}
	if len(unreadable) > 0 {
		errs.add("apps", "unreadable Info.plist in: "+strings.Join(unreadable[:min(len(unreadable), unreadableShown)], ", "))
	}
	if hidden > 0 {
		count := "1 app"
		if hidden > 1 {
			count = fmt.Sprintf("%d apps", hidden)
		}
		errs.add("apps", "skipped "+count+" whose folder name, bundle id or version holds a control or invisible character")
	}
	return apps
}

func baseName(path string) string {
	return path[strings.LastIndex(path, "/")+1:]
}

// appOf reads the bundle at path as an app; found is false when it has no Info.plist.
func appOf(path string) (app snapshot.App, found bool, err error) {
	info, found, err := readBundle(path)
	if err != nil || !found {
		return snapshot.App{}, found, err
	}
	app = snapshot.App{Name: strings.TrimSuffix(baseName(path), ".app"), Path: path}
	if info.bundleID.truthy() {
		if app.BundleID, err = info.bundleID.pythonText(); err != nil {
			return snapshot.App{}, false, fmt.Errorf("CFBundleIdentifier %w", err)
		}
	}
	version := info.shortVersion
	if !version.truthy() {
		version = info.version
	}
	if version.kind != valueMissing {
		text, err := version.pythonText()
		if err != nil {
			return snapshot.App{}, false, fmt.Errorf("the version %w", err)
		}
		app.Version = &text
	}
	return app, true, nil
}
