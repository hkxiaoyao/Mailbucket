package app

import "testing"

func TestWildcardProbeDomain(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"528.us.ci", "528.us.ci"},
		{"*.528.us.ci", "mb-wild-probe.528.us.ci"},
		{"*.sub.example.com", "mb-wild-probe.sub.example.com"},
		{"*.", "*."},
	}
	for _, tc := range cases {
		if got := wildcardProbeDomain(tc.in); got != tc.want {
			t.Errorf("wildcardProbeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
