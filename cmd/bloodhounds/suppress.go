// ABOUTME: The suppress command: reads its arguments as cli.py's argparse parser did, then hides one finding of the last
// ABOUTME: scan for the days given and prints when the rule ends.
package main

import (
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"time"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/store"
	"claude-bloodhounds/internal/suppress"
)

// suppressOptions are the options parseSuppress reads, each with one value. dataDirOption takes --data-dir out first.
var suppressOptions = []string{"--reason", "--days"}

// negativeNumber is argparse's test for an argument that reads as a value though it starts with "-". Python's $ also
// matches before a final newline, which the caller strips.
var negativeNumber = regexp.MustCompile(`^-\p{Nd}+$|^-\p{Nd}*\.\p{Nd}+$`)

// suppressArgument is one argument as argparse classifies it: a value, an option with the value it carries after "=",
// if any, or "--", after which every argument is a value.
type suppressArgument struct {
	value     string
	option    string
	explicit  *string
	separator bool
}

// classify reads one argument as argparse's _parse_optional does for a parser whose options are suppressOptions:
// an option by its whole name, its name and "=value", or an unambiguous prefix of its name; a value when it does not
// start with "-", is "-", reads as a negative number or holds a space. Anything else is an unknown option, an error.
func classify(argument string) (suppressArgument, error) {
	refused := fmt.Errorf("the argument %q is not an option of suppress", argument)
	if argument == "" || argument[0] != '-' || argument == "-" {
		return suppressArgument{value: argument}, nil
	}
	for _, option := range suppressOptions {
		if argument == option {
			return suppressArgument{option: option}, nil
		}
	}
	name, value, hasValue := strings.Cut(argument, "=")
	for _, option := range suppressOptions {
		if hasValue && name == option {
			return suppressArgument{option: option, explicit: &value}, nil
		}
	}
	if strings.HasPrefix(argument, "--") {
		var matches []string
		for _, option := range suppressOptions {
			if strings.HasPrefix(option, name) {
				matches = append(matches, option)
			}
		}
		switch len(matches) {
		case 1:
			if hasValue {
				return suppressArgument{option: matches[0], explicit: &value}, nil
			}
			return suppressArgument{option: matches[0]}, nil
		case 2:
			return suppressArgument{}, refused
		}
	}
	if negativeNumber.MatchString(strings.TrimSuffix(argument, "\n")) || strings.Contains(argument, " ") {
		return suppressArgument{value: argument}, nil
	}
	return suppressArgument{}, refused
}

// parseSuppress reads the fingerprint, the reason and the days from args as argparse did: options and the fingerprint
// in any order, an option's value after it or after "=", the last of an option given twice, and "--" before a
// fingerprint that starts with "-". The days read as Python's int() reads text. Anything else, a missing argument, or
// an option's value given as "=--", is an error.
func parseSuppress(args []string) (string, string, *big.Int, error) {
	var classified []suppressArgument
	for i, argument := range args {
		if argument == "--" {
			classified = append(classified, suppressArgument{separator: true})
			for _, rest := range args[i+1:] {
				classified = append(classified, suppressArgument{value: rest})
			}
			break
		}
		next, err := classify(argument)
		if err != nil {
			return "", "", nil, err
		}
		classified = append(classified, next)
	}
	var fingerprint *string
	values := map[string]string{}
	for i := 0; i < len(classified); i++ {
		argument := classified[i]
		switch {
		case argument.separator:
		case argument.option == "":
			if fingerprint != nil {
				return "", "", nil, fmt.Errorf("a second fingerprint %q", argument.value)
			}
			fingerprint = &argument.value
		case argument.explicit != nil:
			// argparse drops a value of "--", which leaves the option an empty list that suppress.py fails on.
			if *argument.explicit == "--" {
				return "", "", nil, fmt.Errorf("%s=-- gives %s no value", argument.option, argument.option)
			}
			values[argument.option] = *argument.explicit
		default:
			// The value is the next argument; argparse does not let an option's value follow "--".
			if i+1 >= len(classified) || classified[i+1].option != "" || classified[i+1].separator {
				return "", "", nil, fmt.Errorf("%s has no value", argument.option)
			}
			i++
			values[argument.option] = classified[i].value
		}
	}
	reason, hasReason := values["--reason"]
	daysText, hasDays := values["--days"]
	if fingerprint == nil || !hasReason || !hasDays {
		return "", "", nil, fmt.Errorf("a fingerprint, --reason and --days are each required")
	}
	digits, err := pyvalue.IntText(daysText)
	if err != nil {
		return "", "", nil, fmt.Errorf("--days %w", err)
	}
	days, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		panic(fmt.Sprintf("pyvalue.IntText gave %q, which is not decimal digits", digits))
	}
	return *fingerprint, reason, days, nil
}

// suppressCommand hides one finding of the last scan for the days given, from now, and prints when the rule ends. Bad
// arguments print the usage and exit 2.
func suppressCommand(args []string, env map[string]string, stdout, stderr io.Writer, now time.Time) int {
	args, option, ok := dataDirOption(args)
	if !ok {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	fingerprint, reason, days, err := parseSuppress(args)
	if err != nil {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env, option)
	if err != nil {
		return failure(err, stderr)
	}
	until, err := suppress.Add(dataDir, fingerprint, reason, days, now)
	if err != nil {
		return failure(err, stderr)
	}
	fmt.Fprintf(stdout, "bloodhounds: %s suppressed until %s.\n", fingerprint, until)
	return 0
}
