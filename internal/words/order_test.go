package words

import (
	"slices"
	"testing"
)

func TestCompare(t *testing.T) {
	want := []string{"", "-1", "9", "10", "010a", "192.0.2.9", "192.0.2.10", "50001", "a", "host9", "host10", "host10b", "王"}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortStableFunc(got, Compare)
	if !slices.Equal(got, want) {
		t.Errorf("得到 %q", got)
	}
}
