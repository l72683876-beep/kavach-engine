package kcl

import (
	"os"
	"path/filepath"
	"testing"
)

// ParseFile is the path real users take: a file on disk, not a string.
func TestParseFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kavach.kcl")
	if err := os.WriteFile(path, []byte("# a comment\nseats 100\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	if cfg == nil {
		t.Fatal("ParseFile returned no config")
	}
	if _, err := ParseFile(filepath.Join(dir, "missing.kcl")); err == nil {
		t.Fatal("a missing file must be an error")
	}
}
