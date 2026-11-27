// ABOUTME: Tests Python's bool() of the values the guard, the brew collector and the apps collector test for truth.
// ABOUTME: Expected values are Python's results, written out.
package pytruth

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"testing"
)

func TestValuesAreTrueOrFalseAsPythonsBoolReadsThem(t *testing.T) {
	huge, _ := new(big.Int).SetString("18446744073709551615", 10)
	cases := []struct {
		value any
		want  bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"0", true}, {json.Number("0"), false},
		{json.Number("-0"), false}, {json.Number("0.0"), false}, {json.Number("1e-400"), false}, {json.Number("0.5"), true},
		{json.Number("1e400"), true}, {json.Number("-3"), true}, {[]any{}, false}, {[]any{nil}, true},
		{map[string]any{}, false}, {map[string]any{"a": nil}, true}, {big.NewInt(0), false}, {big.NewInt(-1), true},
		{huge, true}, {0.0, false}, {math.Copysign(0, -1), false}, {math.NaN(), true}, {math.Inf(-1), true},
		{Container{"data", 0}, false}, {Container{"array", 2}, true}, {Object{"CFDate"}, true},
	}
	for _, c := range cases {
		if got := Of(c.value); got != c.want {
			t.Errorf("bool(%s) = %v, want %v", fmt.Sprintf("%#v", c.value), got, c.want)
		}
	}
}
