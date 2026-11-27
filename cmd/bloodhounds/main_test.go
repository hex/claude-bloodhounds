// ABOUTME: Tests how main turns the process environment into the map run reads.
// ABOUTME: It follows Python's os.environ, which the Python command line read.
package main

import (
	"reflect"
	"testing"
)

func TestEnvironmentKeepsTheFirstEntryForAKeyAndSkipsEntriesWithNoEquals(t *testing.T) {
	got := environment([]string{"HOME=/Users/alice", "NOEQUALS", "HOME=/Users/bob", "EMPTY=", "A=b=c"})
	want := map[string]string{"HOME": "/Users/alice", "EMPTY": "", "A": "b=c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("environment = %v, want %v", got, want)
	}
}
