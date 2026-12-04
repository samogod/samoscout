package cmd

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/fatih/color"
	"github.com/samogod/samoscout/pkg/config"
	"github.com/samogod/samoscout/pkg/deps"
	src "github.com/samogod/samoscout/pkg/sources"
	"github.com/spf13/cobra"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check the setup: config, API keys and the tools --active/--llm/--httpx need",
	Run:   runDoctor,
}

func init() {
	rootCmd.AddCommand(doctorCmd)
}

func runDoctor(cmd *cobra.Command, args []string) {
	fmt.Printf("samoscout %s on %s/%s\n\n", Version, runtime.GOOS, runtime.GOARCH)

	mgr := config.NewManager(configFile)
	if err := mgr.LoadConfig(); err != nil {
		color.Red("[x] config: %v", err)
		os.Exit(1)
	}
	cfg := mgr.GetConfig()
	color.Green("[ok] config: %s", cfg.Path)

	keyless, keyed, locked, disabled := 0, 0, 0, 0
	for _, def := range src.All() {
		switch {
		case !def.Default():
			disabled++
		case def.Key == src.RequiredKey && cfg.APIKeys.Get(def.Name) == "":
			locked++
		case cfg.APIKeys.Get(def.Name) != "":
			keyed++
		default:
			keyless++
		}
	}
	color.Green("[ok] passive: %d sources ready (%d keyless, %d with your keys)", keyless+keyed, keyless, keyed)
	if locked > 0 {
		fmt.Printf("     %d more unlock with API keys - see 'samoscout sources'\n", locked)
	}
	if disabled > 0 {
		fmt.Printf("     %d disabled by default (upstream down or not worth a default slot) - see 'samoscout sources'\n", disabled)
	}
	fmt.Println()

	fmt.Println("Optional stages (passive enumeration needs none of these):")
	checks := []deps.Check{
		deps.CheckMassDNS("--active, --llm"),
		deps.CheckPureDNS("--active, --llm"),
		deps.CheckPython(cfg.LLMEnumeration.Python, "--llm"),
		deps.CheckHttpx("--httpx"),
	}
	if !deps.HasGo() {
		color.Yellow("[!] go toolchain not found: puredns and httpx cannot be auto-installed")
	}
	failed := printChecks(os.Stdout, checks, true)
	fmt.Println()
	if failed == 0 {
		color.Green("All good: every stage can run.")
	} else {
		color.Yellow("%d check(s) need attention; the stages listed next to them will be skipped until fixed.", failed)
	}
}

func printChecks(w io.Writer, checks []deps.Check, showOK bool) int {
	green, yellow, red := color.New(color.FgGreen), color.New(color.FgYellow), color.New(color.FgRed)
	failed := 0
	for _, c := range checks {
		switch {
		case c.OK:
			if showOK {
				green.Fprintf(w, "[ok] %-30s %s\n", c.Name, c.Path)
			}
		case c.AutoFix:
			yellow.Fprintf(w, "[~] %-30s missing - will be installed automatically on first use (needed by %s)\n", c.Name, c.NeedBy)
		default:
			failed++
			red.Fprintf(w, "[x] %-30s %s (needed by %s)\n", c.Name, c.Detail, c.NeedBy)
			for i, line := range strings.Split(c.Fix, "\n") {
				prefix := "     fix: "
				if i > 0 {
					prefix = "          "
				}
				fmt.Fprintln(w, prefix+strings.TrimSpace(line))
			}
		}
	}
	return failed
}
