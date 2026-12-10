package netutil

import "testing"

func TestParseTargets(t *testing.T) {
	cases := map[string]int{
		"10.0.0.0/24":             254,
		"10.0.0.5":                1,
		"10.0.0.5-10.0.0.9":       5,
		"10.0.0.5-9":              5,
		"10.0.0.0/30,10.0.0.1":    2,
		"192.168.1.1,192.168.1.2": 2,
	}
	for in, want := range cases {
		got, err := ParseTargets(in)
		if err != nil || len(got) != want {
			t.Errorf("%q: got %d (%v), want %d", in, len(got), err, want)
		}
	}
	if _, err := ParseTargets("nonsense"); err == nil {
		t.Error("expected error")
	}
}
