package config

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var DebugLog func(string, ...interface{})

type Config struct {
	APIKeys           APIKeys           `yaml:"api_keys"`
	DefaultSettings   DefaultSettings   `yaml:"default_settings"`
	ActiveEnumeration ActiveEnumeration `yaml:"active_enumeration"`
	LLMEnumeration    LLMEnumeration    `yaml:"llm_enumeration"`
	Database          Database          `yaml:"database"`
	Elasticsearch     Elasticsearch     `yaml:"elasticsearch"`

	Path string `yaml:"-"`
}

type APIKeys struct {
	Chaos           string `yaml:"chaos"`
	Censys          string `yaml:"censys"`
	VirusTotal      string `yaml:"virustotal"`
	SecurityTrails  string `yaml:"securitytrails"`
	Shodan          string `yaml:"shodan"`
	GitHub          string `yaml:"github"`
	BeVigil         string `yaml:"bevigil"`
	BufferOver      string `yaml:"bufferover"`
	BuiltWith       string `yaml:"builtwith"`
	C99             string `yaml:"c99"`
	CertSpotter     string `yaml:"certspotter"`
	Chinaz          string `yaml:"chinaz"`
	Cloudflare      string `yaml:"cloudflare"`
	DigitalYama     string `yaml:"digitalyama"`
	DNSDB           string `yaml:"dnsdb"`
	DNSDumpster     string `yaml:"dnsdumpster"`
	DNSRepo         string `yaml:"dnsrepo"`
	DNSArchive      string `yaml:"dnsarchive"`
	Driftnet        string `yaml:"driftnet"`
	Fofa            string `yaml:"fofa"`
	FullHunt        string `yaml:"fullhunt"`
	GitLab          string `yaml:"gitlab"`
	Hunter          string `yaml:"hunter"`
	JSMon           string `yaml:"jsmon"`
	Netlas          string `yaml:"netlas"`
	PugRecon        string `yaml:"pugrecon"`
	Quake           string `yaml:"quake"`
	RedHuntLabs     string `yaml:"redhuntlabs"`
	Robtex          string `yaml:"robtex"`
	RSECloud        string `yaml:"rsecloud"`
	SubdomainCenter string `yaml:"subdomaincenter"`
	ThreatBook      string `yaml:"threatbook"`
	URLScan         string `yaml:"urlscan"`
	WhoisXMLAPI     string `yaml:"whoisxmlapi"`
	Windvane        string `yaml:"windvane"`
	ZoomEyeAPI      string `yaml:"zoomeyeapi"`

	ActiveDNS      string `yaml:"activedns"`
	CIRCL          string `yaml:"circl"`
	CrtName        string `yaml:"crtname"`
	DeepInfo       string `yaml:"deepinfo"`
	DomainsProject string `yaml:"domainsproject"`
	HunterIO       string `yaml:"hunterio"`
	IntelX         string `yaml:"intelx"`
	LeakIX         string `yaml:"leakix"`
	MerkleMap      string `yaml:"merklemap"`
	Onyphe         string `yaml:"onyphe"`
	OtiLabs        string `yaml:"otilabs"`
	Profundis      string `yaml:"profundis"`
	Pulsedive      string `yaml:"pulsedive"`
	Reconeer       string `yaml:"reconeer"`
	SOCRadar       string `yaml:"socradar"`
	SubdomainRadar string `yaml:"subdomainradar"`
	Trickest       string `yaml:"trickest"`
	ZETAlytics     string `yaml:"zetalytics"`
}

func (k APIKeys) Get(source string) string {
	source = strings.ToLower(strings.TrimSpace(source))
	v := reflect.ValueOf(k)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		if strings.Split(t.Field(i).Tag.Get("yaml"), ",")[0] == source {
			return strings.TrimSpace(v.Field(i).String())
		}
	}
	return ""
}

type DefaultSettings struct {
	Timeout int `yaml:"timeout"`
}

type ActiveEnumeration struct {
	Enabled      bool   `yaml:"enabled"`
	DsieveTop    int    `yaml:"dsieve_top"`
	DsieveFactor int    `yaml:"dsieve_factor"`
	OutputDir    string `yaml:"output_dir"`
}

type Database struct {
	Enabled  bool   `yaml:"enabled"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
}

type Elasticsearch struct {
	Enabled  bool   `yaml:"enabled"`
	URL      string `yaml:"url"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Index    string `yaml:"index"`
}

type LLMEnumeration struct {
	Enabled         bool    `yaml:"enabled"`
	Device          string  `yaml:"device"`
	NumPredictions  int     `yaml:"num_predictions"`
	MaxRecursion    int     `yaml:"max_recursion"`
	MaxTokens       int     `yaml:"max_tokens"`
	Temperature     float32 `yaml:"temperature"`
	RunAfterPassive bool    `yaml:"run_after_passive"`
	RunAfterActive  bool    `yaml:"run_after_active"`

	Python string `yaml:"python"`
}

type Manager struct {
	config     *Config
	configPath string
}

const defaultConfigURL = "https://raw.githubusercontent.com/samogod/samoscout/main/config/config.yaml"

var DefaultTemplate []byte

func Defaults() Config {
	return Config{
		DefaultSettings: DefaultSettings{Timeout: 10},
		ActiveEnumeration: ActiveEnumeration{
			DsieveTop:    50,
			DsieveFactor: 4,
			OutputDir:    ".samoscout_active",
		},
		LLMEnumeration: LLMEnumeration{
			Device:          "auto",
			NumPredictions:  500,
			MaxRecursion:    5,
			MaxTokens:       10,
			Temperature:     0,
			RunAfterPassive: true,
		},
		Database: Database{Host: "localhost", Port: 5432, User: "postgres", Password: "postgres"},
		Elasticsearch: Elasticsearch{
			URL:      "http://127.0.0.1:9200",
			Username: "elastic",
			Index:    "samoscout_httpx",
		},
	}
}

func NewManager(configPath string) *Manager {
	return &Manager{
		configPath: configPath,
	}
}

func (m *Manager) LoadConfig() error {
	if m.configPath == "" {
		m.configPath = m.findConfigFile()
	}

	if DebugLog != nil {
		DebugLog("loading provider config from %s", m.configPath)
	}

	cfg := Defaults()

	if _, err := os.Stat(m.configPath); os.IsNotExist(err) {
		if createErr := m.createDefaultConfig(); createErr != nil {
			fmt.Fprintf(os.Stderr, "[WARN] could not create %s (%v); using built-in defaults\n", m.configPath, createErr)
			cfg.Path = m.configPath
			m.config = &cfg
			return nil
		}
		if DebugLog != nil {
			DebugLog("created default config file at %s", m.configPath)
		}
	}

	data, err := os.ReadFile(m.configPath)
	if err != nil {
		return fmt.Errorf("failed to read config file %s: %w", m.configPath, err)
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("config file %s is not valid YAML: %w (delete it to regenerate a default one)", m.configPath, err)
	}

	applyDefaults(&cfg)
	cfg.Path = m.configPath

	if DebugLog != nil {
		m.logFoundAPIKeys(&cfg.APIKeys)
	}

	m.config = &cfg
	return nil
}

func applyDefaults(cfg *Config) {
	d := Defaults()
	if cfg.DefaultSettings.Timeout <= 0 {
		cfg.DefaultSettings.Timeout = d.DefaultSettings.Timeout
	}
	if cfg.ActiveEnumeration.DsieveTop <= 0 {
		cfg.ActiveEnumeration.DsieveTop = d.ActiveEnumeration.DsieveTop
	}
	if cfg.ActiveEnumeration.DsieveFactor <= 0 {
		cfg.ActiveEnumeration.DsieveFactor = d.ActiveEnumeration.DsieveFactor
	}
	if strings.TrimSpace(cfg.ActiveEnumeration.OutputDir) == "" {
		cfg.ActiveEnumeration.OutputDir = d.ActiveEnumeration.OutputDir
	}
	llm := &cfg.LLMEnumeration
	if llm.NumPredictions <= 0 {
		llm.NumPredictions = d.LLMEnumeration.NumPredictions
	}
	if llm.MaxRecursion <= 0 {
		llm.MaxRecursion = d.LLMEnumeration.MaxRecursion
	}
	if llm.MaxTokens <= 0 {
		llm.MaxTokens = d.LLMEnumeration.MaxTokens
	}
	if llm.Temperature < 0 {
		llm.Temperature = 0
	}
	if strings.TrimSpace(llm.Device) == "" {
		llm.Device = d.LLMEnumeration.Device
	}
	if cfg.Database.Port <= 0 {
		cfg.Database.Port = d.Database.Port
	}
	if strings.TrimSpace(cfg.Elasticsearch.Index) == "" {
		cfg.Elasticsearch.Index = d.Elasticsearch.Index
	}
}

func (m *Manager) logFoundAPIKeys(apiKeys *APIKeys) {
	v := reflect.ValueOf(*apiKeys)
	t := reflect.TypeOf(*apiKeys)

	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		fieldType := t.Field(i)

		yamlTag := fieldType.Tag.Get("yaml")
		if yamlTag == "" {
			yamlTag = strings.ToLower(fieldType.Name)
		}

		if field.Kind() == reflect.String && field.String() != "" {
			DebugLog("api key(s) found for %s.", yamlTag)
		}
	}
}

func (m *Manager) GetConfig() *Config {
	return m.config
}

func (m *Manager) findConfigFile() string {
	if _, err := os.Stat("config.yaml"); err == nil {
		return "config.yaml"
	}

	if _, err := os.Stat("config/config.yaml"); err == nil {
		return "config/config.yaml"
	}

	platformConfigPath := GetDefaultConfigPath()
	if _, err := os.Stat(platformConfigPath); err == nil {
		return platformConfigPath
	}

	return platformConfigPath
}

func (m *Manager) createDefaultConfig() error {
	configDir := filepath.Dir(m.configPath)
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	configData := DefaultTemplate
	if len(configData) == 0 {
		var err error
		configData, err = m.downloadDefaultConfig()
		if err != nil {
			return fmt.Errorf("failed to download default config: %w", err)
		}
	}

	if err := os.WriteFile(m.configPath, configData, 0644); err != nil {
		return fmt.Errorf("failed to write default config: %w", err)
	}

	return nil
}

func (m *Manager) downloadDefaultConfig() ([]byte, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
	}

	resp, err := client.Get(defaultConfigURL)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch config from %s: %w", defaultConfigURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to download config, status code: %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read config data: %w", err)
	}

	return data, nil
}

func (m *Manager) SetAPIKey(service, key string) error {
	if m.config == nil {
		return fmt.Errorf("configuration not loaded")
	}

	switch service {
	case "chaos":
		m.config.APIKeys.Chaos = key
	case "censys":
		m.config.APIKeys.Censys = key
	case "virustotal":
		m.config.APIKeys.VirusTotal = key
	case "securitytrails":
		m.config.APIKeys.SecurityTrails = key
	case "shodan":
		m.config.APIKeys.Shodan = key
	case "github":
		m.config.APIKeys.GitHub = key
	default:
		return fmt.Errorf("unknown service: %s", service)
	}

	return nil
}
