package config

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, yaml string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewManager(path)
	if err := m.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return m.GetConfig()
}

func TestOldConfigWithoutLLMSectionGetsDefaults(t *testing.T) {
	cfg := load(t, "api_keys:\n  virustotal: \"k\"\ndefault_settings:\n  timeout: 5\n")
	llm := cfg.LLMEnumeration
	if llm.NumPredictions != 500 || llm.MaxRecursion != 5 || llm.MaxTokens != 10 || !llm.RunAfterPassive || llm.Device != "auto" {
		t.Fatalf("LLM defaults not applied: %+v", llm)
	}
	if cfg.DefaultSettings.Timeout != 5 {
		t.Errorf("explicit timeout overwritten: %d", cfg.DefaultSettings.Timeout)
	}
	if cfg.APIKeys.VirusTotal != "k" {
		t.Errorf("api key lost")
	}
}

func TestZeroAndEmptyValuesFallBack(t *testing.T) {
	cfg := load(t, "default_settings:\n  timeout: 0\nllm_enumeration:\n  num_predictions: 0\n  device: \"\"\nactive_enumeration:\n  output_dir: \"\"\n")
	if cfg.DefaultSettings.Timeout != 10 {
		t.Errorf("timeout 0 should fall back to 10, got %d", cfg.DefaultSettings.Timeout)
	}
	if cfg.LLMEnumeration.NumPredictions != 500 || cfg.LLMEnumeration.Device != "auto" {
		t.Errorf("llm zero values not defaulted: %+v", cfg.LLMEnumeration)
	}
	if cfg.ActiveEnumeration.OutputDir != ".samoscout_active" {
		t.Errorf("output_dir not defaulted: %q", cfg.ActiveEnumeration.OutputDir)
	}
}

func TestEmptyFileWorks(t *testing.T) {
	cfg := load(t, "")
	if cfg.DefaultSettings.Timeout != 10 || cfg.Elasticsearch.Enabled {
		t.Errorf("unexpected defaults for empty file: %+v", cfg)
	}
}

func TestMissingFileIsCreatedFromTemplate(t *testing.T) {
	DefaultTemplate = []byte("default_settings:\n  timeout: 7\n")
	defer func() { DefaultTemplate = nil }()
	path := filepath.Join(t.TempDir(), "sub", "config.yaml")
	m := NewManager(path)
	if err := m.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if m.GetConfig().DefaultSettings.Timeout != 7 {
		t.Errorf("template not used")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("config file not written: %v", err)
	}
}
