// ABOUTME: Reads the three app bundle fields the collector needs from an Info.plist.
// ABOUTME: The shared CoreFoundation reader supplies plistlib's value types.

//go:build darwin

package collect

import "claude-bloodhounds/internal/plist"

func parseInfoPlist(data []byte) (bundleInfo, error) {
	const id, shortVersion, version = "CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion"
	values, err := plist.Values(data, id, shortVersion, version)
	if err != nil {
		return bundleInfo{}, err
	}
	return bundleInfo{bundleID: values[id], shortVersion: values[shortVersion], version: values[version]}, nil
}
