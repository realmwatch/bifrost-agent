package debversion

import "testing"

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.1", 1},
		{"3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.1", 0},
		{"0:3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.1", 0},
		{"1:1.0-1", "2.0-1", 1},
		{"3.0.14-1", "1:3.0.13-1", -1},
		{"2:1.0", "10:0.1", -1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0-1", "1.0-1ubuntu1", -1},
		{"1.0", "1.0-0", 0},
		{"1.0-1.1", "1.0.1-1", -1},
		{"8.5.0-2ubuntu10.5", "8.5.0-2ubuntu10.10", -1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}
