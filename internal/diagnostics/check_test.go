package diagnostics

import (
	"context"
	"os"
	"testing"
)

func TestOfflineInstallationChecks(t *testing.T) {
	helper := os.Getenv("WORKBENCH_HELPER")
	if helper == "" {
		t.Fatal("WORKBENCH_HELPER required")
	}
	for _, c := range Run(context.Background(), helper, t.TempDir()) {
		if !c.OK {
			t.Errorf("%s: %s", c.Name, c.Detail)
		}
	}
}
