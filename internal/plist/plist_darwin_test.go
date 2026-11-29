// ABOUTME: Exercises typed property-list reads from files through CoreFoundation.
// ABOUTME: Checks the contents and the distinct failures a schedule caller must report.

package plist

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writePlist(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.plist")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func xmlPlist(body string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">` + body + `</plist>`)
}

func TestReadNamedStringFields(t *testing.T) {
	path := writePlist(t, xmlPlist(`<dict>
		<key>Args</key><array><string>one &amp; two</string><string>雪</string></array>
		<key>Env</key><dict><key>DATA</key><string>café</string></dict>
		<key>Ignored</key><integer>42</integer>
	</dict>`))
	args, env, err := Read(path, "Args", "Env")
	if err != nil || !reflect.DeepEqual(args, []string{"one & two", "雪"}) ||
		!reflect.DeepEqual(env, map[string]string{"DATA": "café"}) {
		t.Fatalf("Read = %q, %q, %v, want [one & two 雪], map[DATA:café], nil", args, env, err)
	}

	args, env, err = Read(path, "MissingArgs", "MissingEnv")
	if err != nil || args != nil || env != nil {
		t.Fatalf("Read missing keys = %#v, %#v, %v, want nil, nil, nil", args, env, err)
	}
}

func TestReadBinaryStringWithNUL(t *testing.T) {
	// A binary plist with the root dictionary {"Args": ["a\x00b"]}.
	data, err := hex.DecodeString("62706c6973743030d101025441726773a10353610062" +
		"080b1012" + "0000000000000101000000000000000400000000000000000000000000000016")
	if err != nil {
		t.Fatal(err)
	}
	args, _, err := Read(writePlist(t, data), "Args", "Env")
	if err != nil || !reflect.DeepEqual(args, []string{"a\x00b"}) {
		t.Fatalf("Read = %q, %v, want [\"a\\x00b\"], nil", args, err)
	}
}

func TestReadPropertyListErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.plist")
	_, _, err := Read(missing, "Args", "Env")
	want := "read property list: open " + missing + ": no such file or directory"
	if err == nil || err.Error() != want {
		t.Fatalf("Read missing path = %v, want %q", err, want)
	}
	for _, test := range []struct{ name, data, reason string }{
		{"not a plist", "not a property list", "it is neither an XML nor a binary property list"},
		{"root array", `<array/>`, "it holds a CFArray, not a dictionary"},
		{"wrong array field", `<dict><key>Args</key><string>wrong</string></dict>`, "Args holds CFString, want CFArray"},
		{"wrong dictionary field", `<dict><key>Env</key><array/></dict>`, "Env holds CFArray, want CFDictionary"},
		{"wrong array element", `<dict><key>Args</key><array><true/></array></dict>`, "Args[0] holds CFBoolean, want CFString"},
		{"wrong dictionary value", `<dict><key>Env</key><dict><key>DATA</key><integer>2</integer></dict></dict>`,
			`Env["DATA"] holds CFNumber, want CFString`},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := []byte(test.data)
			if test.name != "not a plist" {
				data = xmlPlist(test.data)
			}
			path := writePlist(t, data)
			_, _, err := Read(path, "Args", "Env")
			want := fmt.Sprintf("property list %q: %s", path, test.reason)
			if err == nil || err.Error() != want {
				t.Fatalf("Read = %v, want %q", err, want)
			}
		})
	}
}
