package llm

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/samogod/samoscout/pkg/config"
)

//go:embed llm_inference.py gpt_model.py
var pythonScripts embed.FS

type Model struct {
	scriptPath    string
	config        *ModelConfig
	modelPath     string
	tokenizerPath string
	device        string
	python        []string
}

func extractPythonScripts() (string, error) {
	scriptsDir := filepath.Join(config.GetCacheDir(), "python_scripts")

	if err := os.MkdirAll(scriptsDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create scripts directory: %w", err)
	}

	scripts := []string{"llm_inference.py", "gpt_model.py"}

	for _, scriptName := range scripts {
		scriptPath := filepath.Join(scriptsDir, scriptName)

		content, err := pythonScripts.ReadFile(scriptName)
		if err != nil {
			return "", fmt.Errorf("failed to read embedded script %s: %w", scriptName, err)
		}

		if err := os.WriteFile(scriptPath, content, 0755); err != nil {
			return "", fmt.Errorf("failed to write script %s: %w", scriptName, err)
		}
	}

	return filepath.Join(scriptsDir, "llm_inference.py"), nil
}

func LoadModel(modelPath, tokenizerPath string, device string, python []string) (*Model, error) {
	configPath := filepath.Join(filepath.Dir(modelPath), ConfigFile)
	downloader := NewDownloader()
	config, err := downloader.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load model config: %w", err)
	}

	scriptPath, err := extractPythonScripts()
	if err != nil {
		return nil, fmt.Errorf("failed to extract Python scripts: %w", err)
	}

	return &Model{
		scriptPath:    scriptPath,
		config:        config,
		modelPath:     modelPath,
		tokenizerPath: tokenizerPath,
		device:        device,
		python:        python,
	}, nil
}

func (m *Model) Close() error {
	return nil
}

type InferenceRequest struct {
	ModelPath      string   `json:"model_path"`
	TokenizerPath  string   `json:"tokenizer_path"`
	Device         string   `json:"device"`
	Subdomains     []string `json:"subdomains"`
	Apex           string   `json:"apex"`
	NumPredictions int      `json:"num_predictions"`
	MaxTokens      int      `json:"max_tokens"`
	Temperature    float64  `json:"temperature"`
	Blocked        []string `json:"blocked"`
}

type InferenceResponse struct {
	Predictions []string `json:"predictions"`
	Error       string   `json:"error,omitempty"`
}

func (m *Model) GenerateDomains(
	ctx context.Context,
	subdomains []string,
	apex string,
	numPredictions int,
	maxTokens int,
	temperature float64,
	blocked []string,
) ([]string, error) {
	req := InferenceRequest{
		ModelPath:      m.modelPath,
		TokenizerPath:  m.tokenizerPath,
		Device:         m.device,
		Subdomains:     subdomains,
		Apex:           apex,
		NumPredictions: numPredictions,
		MaxTokens:      maxTokens,
		Temperature:    temperature,
		Blocked:        blocked,
	}

	reqJSON, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	args := append(append([]string{}, m.python[1:]...), m.scriptPath)
	cmd := exec.CommandContext(ctx, m.python[0], args...)
	cmd.Stdin = strings.NewReader(string(reqJSON))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	output := lastJSONLine(stdout.String())
	var resp InferenceResponse
	if err := json.Unmarshal([]byte(output), &resp); err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("LLM inference with '%s' failed: %w\n%s\nRun 'samoscout doctor' to check the Python setup", strings.Join(m.python, " "), runErr, tail(stderr.String(), 1500))
		}
		return nil, fmt.Errorf("failed to parse LLM response: %w (stdout: %s)", err, tail(stdout.String(), 500))
	}

	if resp.Error != "" {
		return nil, fmt.Errorf("inference error: %s", resp.Error)
	}

	return resp.Predictions, nil
}

func lastJSONLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "{") {
			return l
		}
	}
	return strings.TrimSpace(out)
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}

func (m *Model) GetConfig() *ModelConfig {
	return m.config
}
