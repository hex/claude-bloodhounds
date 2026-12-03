// ABOUTME: Takes the snapshot: runs each collector and records why a section it could not read stays unknown, or which
// ABOUTME: items it skipped. A collector that fails or times out never reports its section as clean.
package collect

import (
	"errors"
	"fmt"
	"time"

	"claude-bloodhounds/internal/run"
	"claude-bloodhounds/internal/snapshot"
)

// tailLimit is how many characters of a command's output an error quotes.
const tailLimit = 300

// errorList collects why collectors left their sections unknown, and which items they skipped, in the order they met
// each.
type errorList struct {
	items []snapshot.CollectorError
}

// add records a failure that leaves the collector's section, or part of it, unknown.
func (e *errorList) add(collector, message string) {
	e.items = append(e.items, snapshot.CollectorError{Collector: collector, Message: message})
}

// addUnsupportedFormat records a failure that a file in a format version this scan does not read yet caused.
func (e *errorList) addUnsupportedFormat(collector, message string) {
	e.items = append(e.items, snapshot.CollectorError{Collector: collector, Message: message, UnsupportedFormat: true})
}

// addPartial records an item the collector skipped, or read in part as unknown, while it still filled its section.
func (e *errorList) addPartial(collector, message string) {
	e.items = append(e.items, snapshot.CollectorError{Collector: collector, Message: message, Partial: true})
}

// command runs a tool. A command that could not start or timed out is recorded against the collector and gives ok false;
// any other failure to run it is returned, since it is not about the command.
func command(tool run.Tool, collector string, errs *errorList, args ...string) (result run.Result, ok bool, err error) {
	result, err = run.Command(tool, args...)
	var failed *run.Error
	if errors.As(err, &failed) {
		errs.add(collector, failed.Message)
		return result, false, nil
	}
	return result, err == nil, err
}

// outputOf runs the source's tool and returns its output, or ok false after recording why it gave no usable answer:
// it could not run, or it exited with a code other than 0.
func outputOf(tool run.Tool, name, collector string, errs *errorList, args ...string) (result run.Result, ok bool, err error) {
	result, ok, err = command(tool, collector, errs, args...)
	if !ok || err != nil {
		return result, false, err
	}
	if result.Code != 0 {
		errs.add(collector, fmt.Sprintf("%s exited %d: %s", name, result.Code, tail(errOrOut(result.Stderr, result.Stdout), tailLimit)))
		return result, false, nil
	}
	return result, true, nil
}

// Take reads this Mac through the sources and returns the snapshot taken at now.
func Take(sources Sources, now time.Time) (snapshot.Snapshot, error) {
	errs := &errorList{items: []snapshot.CollectorError{}}
	snap := snapshot.Snapshot{
		Schema:  snapshot.Schema,
		TakenAt: now.UTC().Format(snapshot.TimeFormat),
	}
	var err error
	if snap.OS, err = collectOS(sources, errs); err != nil {
		return snap, err
	}
	if snap.PendingUpdates, err = collectPendingUpdates(sources, errs); err != nil {
		return snap, err
	}
	if snap.Posture, err = collectPosture(sources, errs); err != nil {
		return snap, err
	}
	if snap.Management, err = collectManagement(sources, errs); err != nil {
		return snap, err
	}
	if snap.Sharing, err = collectSharing(sources, errs); err != nil {
		return snap, err
	}
	if snap.Listeners, err = collectListeners(sources, errs); err != nil {
		return snap, err
	}
	snap.Apps = collectApps(sources, errs)
	if snap.Brew, err = collectBrew(sources, errs); err != nil {
		return snap, err
	}
	snap.ClaudePlugins = collectPlugins(sources, errs)
	snap.Errors = errs.items
	return snap, nil
}
