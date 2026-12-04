package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestHelpAndArgumentOrder(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := Run([]string{"add", "--help"}, strings.NewReader(""), &out, &errOut); err != nil || !strings.Contains(out.String(), "govault add FILE") {
		t.Fatalf("command help: %v, %q", err, out.String())
	}
	out.Reset()
	if err := Run([]string{"add", "sample.bin", "--vault", "vault"}, strings.NewReader("passphrase\n"), &out, &errOut); err == nil || !strings.Contains(err.Error(), "open vault metadata") {
		t.Fatalf("flags after positional argument not parsed: %v", err)
	}
}
