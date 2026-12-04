package deps

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Check struct {
	Name    string
	NeedBy  string
	OK      bool
	Path    string
	Detail  string
	Fix     string
	AutoFix bool
}

func exe(name string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name + ".exe"
	}
	return name
}

func goBinDirs() []string {
	var dirs []string
	if gobin := os.Getenv("GOBIN"); gobin != "" {
		dirs = append(dirs, gobin)
	}
	if gopath := os.Getenv("GOPATH"); gopath != "" {
		for _, p := range filepath.SplitList(gopath) {
			dirs = append(dirs, filepath.Join(p, "bin"))
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "go", "bin"))
	}
	return dirs
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func FindBinary(name string, verify func(path string) bool) (string, error) {
	var candidates []string
	for _, dir := range goBinDirs() {
		candidates = append(candidates, filepath.Join(dir, exe(name)))
	}
	if p, err := exec.LookPath(name); err == nil {
		candidates = append(candidates, p)
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates, filepath.Join("/usr/local/bin", name), filepath.Join("/usr/bin", name))
	}

	seen := map[string]bool{}
	var rejected []string
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			abs = c
		}
		if seen[strings.ToLower(abs)] || !isFile(abs) {
			continue
		}
		seen[strings.ToLower(abs)] = true
		if verify == nil || verify(abs) {
			return abs, nil
		}
		rejected = append(rejected, abs)
	}
	if len(rejected) > 0 {
		return "", fmt.Errorf("%s found at %s but it is not the expected tool", name, strings.Join(rejected, ", "))
	}
	return "", fmt.Errorf("%s not found", name)
}

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func HasGo() bool {
	_, err := exec.LookPath("go")
	return err == nil
}

func MassDNSPath() (string, error) {
	return FindBinary("massdns", nil)
}

func PureDNSPath() (string, error) {
	return FindBinary("puredns", nil)
}

func massdnsFix() string {
	switch runtime.GOOS {
	case "darwin":
		return "brew install massdns"
	case "windows":
		return "massdns has no native Windows build. Run --active/--llm from WSL (Ubuntu):\n" +
			"  wsl --install -d Ubuntu   then inside WSL: sudo apt install -y build-essential git &&\n" +
			"  git clone https://github.com/blechschmidt/massdns && cd massdns && make && sudo make install"
	default:
		return "sudo apt install -y massdns   (or build it: git clone https://github.com/blechschmidt/massdns && cd massdns && make && sudo make install)"
	}
}

func CheckMassDNS(needBy string) Check {
	c := Check{Name: "massdns", NeedBy: needBy, Fix: massdnsFix()}
	if p, err := MassDNSPath(); err == nil {
		c.OK, c.Path = true, p
	} else {
		c.Detail = err.Error()
	}
	return c
}

func CheckPureDNS(needBy string) Check {
	c := Check{Name: "puredns", NeedBy: needBy, AutoFix: true,
		Fix: "go install github.com/d3mondev/puredns/v2@latest"}
	if p, err := PureDNSPath(); err == nil {
		c.OK, c.Path = true, p
	} else {
		c.Detail = err.Error()
		if !HasGo() {
			c.AutoFix = false
			c.Fix = "install Go (https://go.dev/dl/) and run: " + c.Fix
		}
	}
	return c
}

func isProjectDiscoveryHttpx(path string) bool {
	out, _ := run(20*time.Second, path, "-version")
	lower := strings.ToLower(out)
	return strings.Contains(lower, "projectdiscovery") || strings.Contains(lower, "current version") ||
		strings.Contains(lower, "httpx version")
}

func HttpxPath() (string, error) {
	return FindBinary("httpx", isProjectDiscoveryHttpx)
}

func CheckHttpx(needBy string) Check {
	c := Check{Name: "httpx (projectdiscovery)", NeedBy: needBy, AutoFix: true,
		Fix: "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"}
	if p, err := HttpxPath(); err == nil {
		c.OK, c.Path = true, p
	} else {
		c.Detail = err.Error()
		if strings.Contains(err.Error(), "not the expected tool") {
			c.Detail += " (that is probably the Python httpx package)"
		}
		if !HasGo() {
			c.AutoFix = false
			c.Fix = "install Go (https://go.dev/dl/) and run: " + c.Fix
		}
	}
	return c
}

var LLMPythonModules = []string{"torch", "transformers", "huggingface_hub"}

func PythonCommand(override string) ([]string, error) {
	if override = strings.TrimSpace(override); override != "" {
		return strings.Fields(override), nil
	}
	tries := [][]string{{"python3"}, {"python"}}
	if runtime.GOOS == "windows" {
		tries = [][]string{{"python"}, {"py", "-3"}, {"python3"}}
	}
	for _, t := range tries {
		p, err := exec.LookPath(t[0])
		if err != nil {
			continue
		}

		if strings.Contains(strings.ToLower(p), "windowsapps") {
			continue
		}
		args := append(append([]string{}, t[1:]...), "-c", "import sys; print(sys.version_info[0])")
		if out, err := run(20*time.Second, p, args...); err == nil && strings.TrimSpace(out) == "3" {
			return append([]string{p}, t[1:]...), nil
		}
	}
	return nil, fmt.Errorf("no Python 3 interpreter found (tried python3, python%s)", map[bool]string{true: ", py -3", false: ""}[runtime.GOOS == "windows"])
}

func pipFix(python []string) string {
	py := "python3"
	if runtime.GOOS == "windows" {
		py = "python"
	}
	if len(python) > 0 {
		py = strings.Join(python, " ")
	}
	return py + " -m pip install --index-url https://download.pytorch.org/whl/cpu torch\n" +
		"  " + py + " -m pip install transformers huggingface_hub\n" +
		"  (CPU wheel shown; drop --index-url for the CUDA build)"
}

func CheckPython(override, needBy string) Check {
	c := Check{Name: "python3 + torch/transformers", NeedBy: needBy}
	py, err := PythonCommand(override)
	if err != nil {
		c.Detail = err.Error()
		c.Fix = "install Python 3.9+ (https://www.python.org/downloads/), then:\n  " + pipFix(nil)
		return c
	}
	c.Path = strings.Join(py, " ")

	script := "import importlib.util,sys\nmissing=[m for m in sys.argv[1:] if importlib.util.find_spec(m) is None]\nprint(','.join(missing))"
	args := append(append([]string{}, py[1:]...), append([]string{"-c", script}, LLMPythonModules...)...)
	out, err := run(60*time.Second, py[0], args...)
	missing := strings.TrimSpace(out)
	if err != nil {
		c.Detail = "could not query Python modules: " + strings.TrimSpace(out)
		c.Fix = pipFix(py)
		return c
	}
	if missing != "" {
		c.Detail = "missing Python modules: " + strings.ReplaceAll(missing, ",", ", ")
		c.Fix = pipFix(py)
		return c
	}
	c.OK = true
	return c
}

type Needs struct {
	Active bool
	LLM    bool
	Httpx  bool
	Python string
}

func Preflight(n Needs) []Check {
	var checks []Check
	var resolveUsers []string
	if n.Active {
		resolveUsers = append(resolveUsers, "--active")
	}
	if n.LLM {
		resolveUsers = append(resolveUsers, "--llm")
	}
	if len(resolveUsers) > 0 {
		need := strings.Join(resolveUsers, ", ")
		checks = append(checks, CheckMassDNS(need), CheckPureDNS(need))
	}
	if n.LLM {
		checks = append(checks, CheckPython(n.Python, "--llm"))
	}
	if n.Httpx {
		checks = append(checks, CheckHttpx("--httpx"))
	}
	return checks
}

func (c Check) Blocking() bool {
	return !c.OK && !c.AutoFix
}
