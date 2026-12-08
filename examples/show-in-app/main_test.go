package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDocuments(t *testing.T) {
	got := parseDocuments(" aa=Board minutes, bb , =nothing, cc=Q4 = forecast ")
	want := []document{{"aa", "Board minutes"}, {"bb", "Document 2"}, {"cc", "Q4 = forecast"}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestLoadEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(p, []byte("# a comment\nSIA_A=one\nexport SIA_B=\"two words\"\nSIA_C='three'\nSIA_SET=from file\nnot a setting\n"), 0o600)
	t.Setenv("SIA_SET", "from environment")
	for _, k := range []string{"SIA_A", "SIA_B", "SIA_C"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	loadEnv(filepath.Join(t.TempDir(), "missing"), p)
	for k, want := range map[string]string{"SIA_A": "one", "SIA_B": "two words", "SIA_C": "three", "SIA_SET": "from environment"} {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}
