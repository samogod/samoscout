package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/samogod/samoscout/pkg/active"
	"github.com/samogod/samoscout/pkg/config"
	"github.com/samogod/samoscout/pkg/database"
	"github.com/samogod/samoscout/pkg/deps"
	"github.com/samogod/samoscout/pkg/elastic"
	"github.com/samogod/samoscout/pkg/llm"
	"github.com/samogod/samoscout/pkg/session"
	"github.com/samogod/samoscout/pkg/sources"

	"github.com/sirupsen/logrus"
)

var DebugLog func(string, ...interface{})

func belongsToTargetDomain(hostname, targetDomain string) bool {
	hostname = strings.TrimSpace(strings.ToLower(hostname))
	targetDomain = strings.TrimSpace(strings.ToLower(targetDomain))

	if hostname == targetDomain {
		return true
	}

	return strings.HasSuffix(hostname, "."+targetDomain)
}

type Orchestrator struct {
	config        *config.Config
	configManager *config.Manager
	logger        *logrus.Logger
	db            *database.DB
}

type Engine struct {
	Sources []sources.Source
	Session *session.Session
	Logger  *logrus.Logger
}

type ScanOptions struct {
	Domain         string
	JSONFormat     bool
	Stats          bool
	Sources        string
	ExcludeSources string
	ActiveEnum     bool
	DeepEnum       bool
	LLMEnum        bool
	HttpxProbe     bool
	WordlistPath   string

	DisableActive bool
	DisableLLM    bool
	DisableHttpx  bool
}

type SourceStat struct {
	Name     string
	Duration time.Duration
	Results  int
	Errors   int
	Skipped  bool
}

type ScanResult struct {
	Domain            string
	StartTime         time.Time
	EndTime           time.Time
	Duration          time.Duration
	TotalSubdomains   int
	Success           bool
	Errors            []error
	Subdomains        []string
	SubdomainSources  map[string]string
	SourceStats       []SourceStat
	ActiveWebServices []string
}

type customFormatter struct{}

func (f *customFormatter) Format(entry *logrus.Entry) ([]byte, error) {
	var levelText string
	switch entry.Level {
	case logrus.InfoLevel:
		levelText = "[INF]"
	case logrus.WarnLevel:
		levelText = "[WARN]"
	case logrus.ErrorLevel:
		levelText = "[ERR]"
	case logrus.DebugLevel:
		levelText = "[DBG]"
	default:
		levelText = "[???]"
	}
	return []byte(fmt.Sprintf("%s %s\n", levelText, entry.Message)), nil
}

func NewOrchestrator(configPath string) (*Orchestrator, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)
	logger.SetFormatter(&customFormatter{})

	configManager := config.NewManager(configPath)
	if err := configManager.LoadConfig(); err != nil {
		return nil, fmt.Errorf("failed to load configuration: %w", err)
	}

	cfg := configManager.GetConfig()

	db, err := database.New(&cfg.Database)
	if err != nil {
		logger.Warnf("Database initialization failed: %v", err)
	}

	return &Orchestrator{
		config:        cfg,
		configManager: configManager,
		logger:        logger,
		db:            db,
	}, nil
}

func NewEngine(s *session.Session, logger *logrus.Logger, selectedSources string, excludedSources string) *Engine {
	if selectedSources != "" && excludedSources != "" {
		logger.Warn("Both -s (sources) and --es (exclude sources) given. Using -s and ignoring exclusions.")
		excludedSources = ""
	}

	parse := func(list string) map[string]bool {
		set := map[string]bool{}
		for _, name := range strings.Split(list, ",") {
			name = strings.TrimSpace(strings.ToLower(name))
			if name == "" {
				continue
			}
			if _, ok := sources.Lookup(name); !ok {
				logger.Warnf("Unknown source: %s (run 'samoscout sources' for the list)", name)
				continue
			}
			set[name] = true
		}
		return set
	}

	selected := parse(selectedSources)
	excluded := parse(excludedSources)
	if selectedSources != "" && len(selected) == 0 {
		logger.Warn("No valid sources specified, using the default set")
	}

	configHint := "config.yaml"
	if s.Config != nil && s.Config.Path != "" {
		configHint = s.Config.Path
	}

	sourceList := []sources.Source{}
	keyless, keyed, missingKeys := 0, 0, 0
	for _, def := range sources.All() {
		explicit := selected[def.Name]
		switch {
		case len(selected) > 0 && !explicit:
			continue
		case excluded[def.Name]:
			continue
		case len(selected) == 0 && !def.Default():
			continue
		}

		key := s.Keys.Get(def.Name)
		if def.Key == sources.RequiredKey && key == "" {
			missingKeys++
			if explicit {
				logger.Warnf("Skipping %s: it needs an API key (set api_keys.%s in %s)", def.Name, def.Name, configHint)
			}
			continue
		}
		if explicit && !def.Default() {
			logger.Warnf("Running %s although it is disabled by default: %s", def.Name, def.Disabled)
		}

		if key != "" {
			keyed++
		} else {
			keyless++
		}
		sourceList = append(sourceList, def.New())
	}

	if len(selected) > 0 {
		names := make([]string, 0, len(sourceList))
		for _, src := range sourceList {
			names = append(names, src.Name())
		}
		logger.Infof("Running with selected sources: %d enabled", len(sourceList))
		if len(names) > 0 {
			logger.Infof("Enabled sources: %s", strings.Join(names, ", "))
		}
	} else {
		logger.Infof("Running %d passive sources (%d keyless, %d with your API keys)", len(sourceList), keyless, keyed)
		if missingKeys > 0 {
			logger.Infof("%d more sources unlock with API keys (see 'samoscout sources')", missingKeys)
		}
	}

	return &Engine{
		Sources: sourceList,
		Session: s,
		Logger:  logger,
	}
}

type EnumerationResult struct {
	Result sources.Result
	Stats  map[string]*SourceStat
}

func (e *Engine) RunPassiveEnumeration(ctx context.Context, domain string, collectStats bool) <-chan EnumerationResult {
	results := make(chan EnumerationResult)
	wg := &sync.WaitGroup{}

	stats := make(map[string]*SourceStat)
	statsMutex := &sync.Mutex{}

	for _, source := range e.Sources {
		wg.Add(1)
		go func(s sources.Source) {
			defer wg.Done()

			sourceName := s.Name()
			startTime := time.Now()
			resultCount := 0
			errorCount := 0

			agentResults := s.Run(ctx, domain, e.Session)

			for result := range agentResults {
				if result.Error != nil {
					errorCount++
					continue
				}
				resultCount++

				select {
				case results <- EnumerationResult{Result: result, Stats: nil}:
				case <-ctx.Done():
					return
				}
			}

			if collectStats {
				duration := time.Since(startTime)
				statsMutex.Lock()
				stats[sourceName] = &SourceStat{
					Name:     sourceName,
					Duration: duration,
					Results:  resultCount,
					Errors:   errorCount,
					Skipped:  false,
				}
				statsMutex.Unlock()
			}
		}(source)
	}

	go func() {
		wg.Wait()
		if collectStats {
			results <- EnumerationResult{Result: sources.Result{}, Stats: stats}
		}
		close(results)
	}()

	return results
}

type Stages struct {
	Active bool
	LLM    bool
	Httpx  bool
}

func (o *Orchestrator) Stages(options ScanOptions) Stages {
	return Stages{
		Active: (options.ActiveEnum || o.config.ActiveEnumeration.Enabled) && !options.DisableActive,
		LLM:    (options.LLMEnum || o.config.LLMEnumeration.Enabled) && !options.DisableLLM,
		Httpx:  options.HttpxProbe && !options.DisableHttpx,
	}
}

func (o *Orchestrator) Preflight(options ScanOptions) (ScanOptions, []deps.Check) {
	st := o.Stages(options)
	checks := deps.Preflight(deps.Needs{
		Active: st.Active,
		LLM:    st.LLM,
		Httpx:  st.Httpx,
		Python: o.config.LLMEnumeration.Python,
	})
	for _, c := range checks {
		if !c.Blocking() {
			continue
		}
		for _, flag := range strings.Split(c.NeedBy, ",") {
			switch strings.TrimSpace(flag) {
			case "--active":
				options.DisableActive = true
			case "--llm":
				options.DisableLLM = true
			case "--httpx":
				options.DisableHttpx = true
			}
		}
	}
	return options, checks
}

func (o *Orchestrator) RunScan(options ScanOptions) (*ScanResult, error) {
	startTime := time.Now()

	result := &ScanResult{
		Domain:    options.Domain,
		StartTime: startTime,
		Success:   false,
		Errors:    []error{},
	}

	if err := o.runPassiveReconWithEngine(options.Domain, result, options.JSONFormat, options.Stats, options.Sources, options.ExcludeSources); err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("passive reconnaissance failed: %w", err))
	}

	stages := o.Stages(options)

	llmAfterActive := stages.LLM && stages.Active && o.config.LLMEnumeration.RunAfterActive
	llmAfterPassive := stages.LLM && (o.config.LLMEnumeration.RunAfterPassive || !llmAfterActive)

	if llmAfterPassive {
		if err := o.runLLMEnumeration(options.Domain, result, options.JSONFormat); err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("LLM enumeration failed: %w", err))
			o.logger.Errorf("LLM enumeration error: %v", err)
		}
	}

	if stages.Active {
		if err := o.runActiveEnumeration(options.Domain, result, options.JSONFormat, options.DeepEnum, options.WordlistPath); err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("active enumeration failed: %w", err))
			o.logger.Errorf("Active enumeration error: %v", err)
		}
	}

	if llmAfterActive {
		if err := o.runLLMEnumeration(options.Domain, result, options.JSONFormat); err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("LLM enumeration failed: %w", err))
			o.logger.Errorf("LLM enumeration error: %v", err)
		}
	}

	endTime := time.Now()
	result.EndTime = endTime
	result.Duration = endTime.Sub(startTime)
	result.Success = len(result.Errors) == 0 || result.TotalSubdomains > 0

	if stages.Httpx && len(result.Subdomains) > 0 {
		if err := o.runHTTPProbing(options.Domain, result); err != nil {
			if DebugLog != nil {
				DebugLog("HTTP probing failed: %v", err)
			}
		}
	}

	if o.db != nil && o.db.IsEnabled() {
		if err := o.db.TrackSubdomains(options.Domain, result.Subdomains); err != nil {
			o.logger.Warnf("Failed to track subdomains in database: %v", err)
		}
	}

	return result, nil
}

type SubdomainResult struct {
	Host   string `json:"host"`
	Input  string `json:"input"`
	Source string `json:"source"`
}

func (o *Orchestrator) runPassiveReconWithEngine(domain string, result *ScanResult, jsonFormat bool, collectStats bool, sources string, excludeSources string) error {
	sess, err := session.New(o.config)
	if err != nil {
		return fmt.Errorf("failed to create session: %w", err)
	}

	engine := NewEngine(sess, o.logger, sources, excludeSources)

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(o.config.DefaultSettings.Timeout)*time.Minute)
	defer cancel()

	passiveResults := engine.RunPassiveEnumeration(ctx, domain, collectStats)

	found := make(map[string]struct{})
	var allSubdomains []string
	subdomainSources := make(map[string]string)
	var sourceStats []SourceStat

	for enumResult := range passiveResults {
		if enumResult.Stats != nil {
			for _, stat := range enumResult.Stats {
				sourceStats = append(sourceStats, *stat)
			}
			continue
		}

		subdomain := enumResult.Result.Value

		if !belongsToTargetDomain(subdomain, domain) {
			continue
		}

		if _, ok := found[subdomain]; !ok {
			found[subdomain] = struct{}{}
			allSubdomains = append(allSubdomains, subdomain)
			subdomainSources[subdomain] = enumResult.Result.Source

			if DebugLog != nil {
				DebugLog("found subdomain: %s [%s]", subdomain, enumResult.Result.Source)
			}

			if jsonFormat {
				jsonResult := SubdomainResult{
					Host:   subdomain,
					Input:  domain,
					Source: enumResult.Result.Source,
				}
				jsonBytes, _ := json.Marshal(jsonResult)
				fmt.Println(string(jsonBytes))
			} else {
				fmt.Println(subdomain)
			}
		}
	}

	result.TotalSubdomains = len(allSubdomains)
	result.Subdomains = allSubdomains
	result.SubdomainSources = subdomainSources
	result.SourceStats = sourceStats

	return nil
}

func (o *Orchestrator) GetConfig() *config.Config {
	return o.config
}

func (o *Orchestrator) GetDB() *database.DB {
	return o.db
}

func (o *Orchestrator) runActiveEnumeration(domain string, result *ScanResult, jsonFormat bool, deepEnum bool, wordlistPath string) error {
	if len(result.Subdomains) == 0 {
		if DebugLog != nil {
			DebugLog("no passive subdomains found, skipping active enumeration")
		}
		return nil
	}

	if DebugLog != nil {
		DebugLog("starting active enumeration with %d passive subdomains", len(result.Subdomains))
	}

	pipelineConfig := active.PipelineConfig{
		Domain:             domain,
		PassiveSubdomains:  result.Subdomains,
		OutputDir:          o.config.ActiveEnumeration.OutputDir,
		DsieveTop:          o.config.ActiveEnumeration.DsieveTop,
		DsieveFactor:       o.config.ActiveEnumeration.DsieveFactor,
		Verbose:            DebugLog != nil,
		DeepEnum:           deepEnum,
		CustomWordlistPath: wordlistPath,
	}

	pipelineResult, err := active.RunActivePipeline(pipelineConfig)
	if err != nil {
		return fmt.Errorf("active pipeline failed: %w", err)
	}

	activeSubdomains := pipelineResult.ActiveSubdomains

	allSubdomains := active.MergeAndDeduplicate(
		result.Subdomains,
		activeSubdomains,
	)

	initialCount := len(result.Subdomains)
	result.Subdomains = allSubdomains
	result.TotalSubdomains = len(allSubdomains)

	passiveSet := make(map[string]bool)
	for _, sub := range result.Subdomains[:initialCount] {
		passiveSet[strings.ToLower(sub)] = true
	}

	for _, subdomain := range activeSubdomains {
		if !passiveSet[strings.ToLower(subdomain)] {
			if jsonFormat {
				jsonResult := SubdomainResult{
					Host:   subdomain,
					Input:  domain,
					Source: "active",
				}
				jsonBytes, _ := json.Marshal(jsonResult)
				fmt.Println(string(jsonBytes))
			} else {
				fmt.Println(subdomain)
			}
		}
	}

	if DebugLog != nil {
		DebugLog("active enumeration completed: found %d new subdomains in %v",
			pipelineResult.TotalNewSubdomains, pipelineResult.Duration)
	}

	return nil
}

func (o *Orchestrator) writeSubdomainsToFile(filePath string, subdomains []string) error {
	content := strings.Join(subdomains, "\n")
	if content != "" {
		content += "\n"
	}
	return os.WriteFile(filePath, []byte(content), 0644)
}

func (o *Orchestrator) runLLMEnumeration(
	domain string,
	result *ScanResult,
	jsonFormat bool,
) error {
	if len(result.Subdomains) == 0 {
		if DebugLog != nil {
			DebugLog("no subdomains to seed LLM, skipping")
		}
		return nil
	}

	if DebugLog != nil {
		DebugLog("starting LLM enumeration with %d seed domains", len(result.Subdomains))
	}

	domainDir := filepath.Join(o.config.ActiveEnumeration.OutputDir, domain)
	if err := os.MkdirAll(domainDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	llmConfig := &llm.Config{
		NumPredictions:    o.config.LLMEnumeration.NumPredictions,
		MaxRecursion:      o.config.LLMEnumeration.MaxRecursion,
		MaxTokens:         o.config.LLMEnumeration.MaxTokens,
		Temperature:       o.config.LLMEnumeration.Temperature,
		ResolutionThreads: 150,
		Device:            o.config.LLMEnumeration.Device,
		Python:            o.config.LLMEnumeration.Python,
		OutputDir:         domainDir,
		Verbose:           DebugLog != nil,
	}

	llmEngine, err := llm.New(llmConfig)
	if err != nil {
		return fmt.Errorf("failed to initialize LLM: %w", err)
	}
	defer llmEngine.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		time.Duration(o.config.DefaultSettings.Timeout)*time.Minute,
	)
	defer cancel()

	predictions, err := llmEngine.Enumerate(ctx, result.Subdomains, domain)
	if err != nil {
		return fmt.Errorf("LLM enumeration failed: %w", err)
	}

	passiveSet := make(map[string]bool)
	for _, sub := range result.Subdomains {
		passiveSet[strings.ToLower(sub)] = true
	}

	newCount := 0
	for _, pred := range predictions {
		if !passiveSet[strings.ToLower(pred)] {
			result.Subdomains = append(result.Subdomains, pred)
			result.SubdomainSources[pred] = "llm"
			newCount++

			if jsonFormat {
				jsonResult := SubdomainResult{
					Host:   pred,
					Input:  domain,
					Source: "llm",
				}
				jsonBytes, _ := json.Marshal(jsonResult)
				fmt.Println(string(jsonBytes))
			} else {
				fmt.Println(pred)
			}
		}
	}

	result.TotalSubdomains = len(result.Subdomains)

	return nil
}

func (o *Orchestrator) runHTTPProbing(domain string, result *ScanResult) error {
	if len(result.Subdomains) == 0 {
		return nil
	}

	domainDir := filepath.Join(o.config.ActiveEnumeration.OutputDir, domain)
	if err := os.MkdirAll(domainDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	subdomainsToProbe := result.Subdomains

	if len(result.ActiveWebServices) > 0 {
		if DebugLog != nil {
			DebugLog("active enumeration already probed some subdomains, checking for new ones")
		}

		alreadyProbed := make(map[string]bool)
		for _, url := range result.ActiveWebServices {
			host := strings.TrimPrefix(url, "https://")
			host = strings.TrimPrefix(host, "http://")
			host = strings.Split(host, "/")[0]
			alreadyProbed[strings.ToLower(host)] = true
		}

		var newSubdomains []string
		for _, sub := range result.Subdomains {
			if !alreadyProbed[strings.ToLower(sub)] {
				newSubdomains = append(newSubdomains, sub)
			}
		}

		if len(newSubdomains) == 0 {
			if DebugLog != nil {
				DebugLog("all subdomains already probed, skipping HTTP probing")
			}
			return nil
		}

		if DebugLog != nil {
			DebugLog("found %d new subdomains to probe", len(newSubdomains))
		}
		subdomainsToProbe = newSubdomains
	}

	if DebugLog != nil {
		DebugLog("running HTTP probing on %d subdomains", len(subdomainsToProbe))
	}

	_, activeURLs, err := active.ProbeHTTP(subdomainsToProbe, domainDir, "", DebugLog != nil)
	if err != nil {
		return fmt.Errorf("HTTP probing failed: %w", err)
	}

	if len(result.ActiveWebServices) > 0 {
		result.ActiveWebServices = append(result.ActiveWebServices, activeURLs...)
	} else {
		result.ActiveWebServices = activeURLs
	}

	if o.config.Elasticsearch.Enabled {
		esCfg := o.config.Elasticsearch
		idx := esCfg.Index
		if strings.TrimSpace(idx) == "" {
			idx = "samoscout_httpx"
		}
		client, err := elastic.New(elastic.Config{
			URL:      esCfg.URL,
			Username: esCfg.Username,
			Password: esCfg.Password,
			Index:    idx,
		})
		if err == nil {
			jsonlPath := filepath.Join(domainDir, "httpx_results.json")
			if _, statErr := os.Stat(jsonlPath); statErr != nil {
				jsonlPath = ""
			}
			if jsonlPath == "" && DebugLog != nil {
				DebugLog("no httpx JSONL file found for elasticsearch indexing")
			}
			if jsonlPath != "" {
				if err := client.IndexJSONLinesFile(context.Background(), jsonlPath); err != nil {
					fmt.Fprintf(os.Stderr, "[ES] Indexing into %s failed: %v\n     (set elasticsearch.enabled: false in %s if you don't run Elasticsearch)\n",
						esCfg.URL, err, o.config.Path)
					if DebugLog != nil {
						DebugLog("elasticsearch indexing failed: %v", err)
					}
				} else {
					fmt.Fprintf(os.Stderr, "[ES] Indexed %s into index '%s'\n", filepath.Base(jsonlPath), idx)
					if DebugLog != nil {
						DebugLog("indexed httpx JSONL to elasticsearch index '%s'", idx)
					}
				}
			}
		} else {
			fmt.Fprintf(os.Stderr, "[ES] skipped: %v\n     (set elasticsearch.enabled: false in %s if you don't run Elasticsearch)\n", err, o.config.Path)
		}
	}

	return nil
}
