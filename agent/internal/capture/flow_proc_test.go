//go:build !windows

package capture

import "testing"

func TestProcEndpoint(t *testing.T) {
	if procEndpoint("0100007F:01BB").String() != "127.0.0.1:443" {
		t.Fatal("socket")
	}
}
