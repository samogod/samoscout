package main

import (
	_ "embed"

	"github.com/samogod/samoscout/cmd"
	"github.com/samogod/samoscout/pkg/config"
)

//go:embed config/config.yaml
var defaultConfig []byte

func main() {
	config.DefaultTemplate = defaultConfig
	cmd.Execute()
}
