package llm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samogod/samoscout/pkg/deps"
)

func stubModel(t *testing.T, script string) *Model {
	t.Helper()
	py, err := deps.PythonCommand("")
	if err != nil {
		t.Skip("no Python 3 interpreter available")
	}
	path := filepath.Join(t.TempDir(), "stub.py")
	if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Model{scriptPath: path, python: py, modelPath: "m.pt", tokenizerPath: "t.json", device: "auto"}
}

func TestGenerateDomainsIgnoresStderrWarnings(t *testing.T) {
	m := stubModel(t, `import sys, json
req = json.loads(sys.stdin.read())
assert req["model_path"] == "m.pt" and req["tokenizer_path"] == "t.json" and req["device"] == "auto"
print("UserWarning: something noisy from transformers", file=sys.stderr)
print("progress line on stdout that is not JSON")
print(json.dumps({"predictions": [s + "." + req["apex"] for s in req["subdomains"]]}))
`)
	got, err := m.GenerateDomains(context.Background(), []string{"api", "dev"}, "example.com", 10, 10, 0, nil)
	if err != nil {
		t.Fatalf("GenerateDomains: %v", err)
	}
	if strings.Join(got, ",") != "api.example.com,dev.example.com" {
		t.Fatalf("unexpected predictions %v", got)
	}
}

func TestGenerateDomainsReportsScriptFailure(t *testing.T) {
	m := stubModel(t, `import sys
print("ModuleNotFoundError: No module named 'torch'", file=sys.stderr)
sys.exit(1)
`)
	_, err := m.GenerateDomains(context.Background(), []string{"api"}, "example.com", 10, 10, 0, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "No module named 'torch'") || !strings.Contains(err.Error(), "samoscout doctor") {
		t.Fatalf("error should carry stderr and point at doctor, got: %v", err)
	}
}

func TestGenerateDomainsReportsInferenceError(t *testing.T) {
	m := stubModel(t, `import json
print(json.dumps({"error": "CUDA out of memory"}))
`)
	_, err := m.GenerateDomains(context.Background(), []string{"api"}, "example.com", 10, 10, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "CUDA out of memory") {
		t.Fatalf("expected inference error, got %v", err)
	}
}
