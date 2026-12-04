package cmd

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/fatih/color"
	"github.com/samogod/samoscout/pkg/config"
	src "github.com/samogod/samoscout/pkg/sources"
	"github.com/spf13/cobra"
)

var sourcesCmd = &cobra.Command{
	Use:   "sources",
	Short: "List passive sources, whether they need an API key, and whether they will run",
	Run:   runSources,
}

func init() {
	rootCmd.AddCommand(sourcesCmd)
}

func runSources(cmd *cobra.Command, args []string) {
	mgr := config.NewManager(configFile)
	if err := mgr.LoadConfig(); err != nil {
		color.Red("Failed to load config: %v", err)
		os.Exit(1)
	}
	cfg := mgr.GetConfig()

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SOURCE\tAPI KEY\tSTATUS")
	running := 0
	all := src.All()
	for _, def := range all {
		hasKey := cfg.APIKeys.Get(def.Name) != ""
		status := "runs"
		switch {
		case !def.Default():
			status = "off by default: " + def.Disabled
		case def.Key == src.RequiredKey && !hasKey:
			status = "needs key: api_keys." + def.Name
		case hasKey:
			status = "runs (key set)"
		}
		if def.Default() && (def.Key != src.RequiredKey || hasKey) {
			running++
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", def.Name, def.Key, status)
	}
	w.Flush()
	fmt.Printf("\n%d of %d sources run with this config (%s)\n", running, len(all), cfg.Path)
}
