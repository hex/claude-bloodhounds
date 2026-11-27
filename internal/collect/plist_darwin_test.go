// ABOUTME: Tests that an Info.plist CoreFoundation reads as OpenStep is refused, whether its first bytes already say it is
// ABOUTME: neither XML nor binary or claim the binary format, and that the error names the format.

//go:build darwin

package collect

import "testing"

func TestAnOpenStepInfoPlistIsRefusedWithAnErrorNamingItsFormat(t *testing.T) {
	cases := []struct {
		infoPlist, want string
	}{
		{"{\n    CFBundleIdentifier = \"com.example.old\";\n}\n", "it is neither an XML nor a binary property list"},
		{"bplist00 = x;\nCFBundleIdentifier = com.example.binarystart;\n",
			"it starts as a binary property list but CoreFoundation read it as an OpenStep property list"},
	}
	for _, c := range cases {
		if _, err := parseInfoPlist([]byte(c.infoPlist)); err == nil || err.Error() != c.want {
			t.Errorf("parseInfoPlist(%q) error = %v, want %q", c.infoPlist, err, c.want)
		}
	}
}
