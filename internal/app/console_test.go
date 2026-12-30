package app_test

import (
	"os/exec"
	"testing"
)

func console(t *testing.T, scenario string, variants ...string) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node unavailable")
	}
	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			if out, err := exec.Command("node", "testdata/console.mjs", scenario, variant).CombinedOutput(); err != nil {
				t.Fatalf("%s: %.700s", scenario, out)
			}
		})
	}
}

func TestC01(t *testing.T) { console(t, "C01", "offline", "invalid") }
func TestC09(t *testing.T) { console(t, "C09", "preview") }
func TestM20(t *testing.T) { console(t, "M20", "list", "detail", "prefix") }
func TestM21(t *testing.T) { console(t, "M21", "detail", "source", "single", "batch", "clear") }
