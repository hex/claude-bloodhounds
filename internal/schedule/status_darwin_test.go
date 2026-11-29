// ABOUTME: Checks schedule status against the persisted plist and the runtime copy bytes.
// ABOUTME: All launchd responses come from the temporary home's fake launchctl.

package schedule

import (
	"path/filepath"
	"testing"
)

func TestScheduleStatusNamesTheAgentsFolderAndCopyState(t *testing.T) {
	f := newScheduleFixture(t)
	other := filepath.Join(f.m.Home, "other data")
	makeRecordFolder(t, other)
	if got, err := f.m.Status(f.data, f.root); got != "the daily scan is not installed" || err != nil {
		t.Fatalf("Status without an agent = %q, %v", got, err)
	}
	f.calls()
	f.goAgent(other, InstallRecord{Path: f.root})
	wantStart := "the daily scan is installed at " + f.agentPath() + "; loaded: no; runs at 09:00 and at login; data folder: " + other + "; copy of the CLI: "
	wantEnd := "; logs: " + filepath.Join(f.m.Home, "Library", "Logs", "claude-bloodhounds")
	for _, test := range []struct{ bytes, state string }{
		{"", "missing"}, {"stale copy", "differs from this plugin's binary"}, {"current executable", "current"},
	} {
		if test.bytes != "" {
			f.put(RuntimePath(f.m.Home), test.bytes, 0700)
		}
		got, err := f.m.Status(f.data, f.root)
		want := wantStart + test.state + wantEnd
		if got != want || err != nil {
			t.Fatalf("Status = %q, %v; want %q, nil", got, err, want)
		}
		f.calls("print gui/702/com.github.hex.claude-bloodhounds")
	}
	f.contents(RuntimePath(f.m.Home), "current executable")
}

func TestScheduleStatusShowsPythonNoticeAndMalformedAgentError(t *testing.T) {
	f := newScheduleFixture(t)
	f.pythonAgent(f.data)
	got, err := f.m.Status(f.data, f.root)
	want := "the daily scan is installed at " + f.agentPath() + "; loaded: no; runs at 09:00 and at login; data folder: " + f.data +
		"; copy of the CLI: missing; logs: " + LogsFolder(f.m.Home) + "\n" +
		"the daily scan still runs the old Python command; run /claude-bloodhounds:schedule install"
	if got != want || err != nil {
		t.Fatalf("Status before migration = %q, %v; want %q, nil", got, err, want)
	}
	f.calls("print gui/702/com.github.hex.claude-bloodhounds")
	f.put(f.agentPath(), "bad plist", 0600)
	got, err = f.m.Status(f.data, f.root)
	want = "property list \"" + f.agentPath() + "\": it is neither an XML nor a binary property list"
	if got != "" || err == nil || err.Error() != want {
		t.Fatalf("Status with malformed agent = %q, %v; want empty, %q", got, err, want)
	}
	f.calls()
}
