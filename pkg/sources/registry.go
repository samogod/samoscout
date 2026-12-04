package sources

import (
	"sort"
	"strings"
)

type KeyRequirement int

const (
	NoKey KeyRequirement = iota

	OptionalKey

	RequiredKey
)

func (k KeyRequirement) String() string {
	switch k {
	case NoKey:
		return "none"
	case OptionalKey:
		return "optional"
	default:
		return "required"
	}
}

type Definition struct {
	Name string
	Key  KeyRequirement

	Disabled string
	New      func() Source
}

func (d Definition) Default() bool {
	return d.Disabled == ""
}

const (
	deadDNS        = "upstream domain no longer resolves (checked 2026-12-03)"
	deadCloudflare = "upstream answers with a Cloudflare/bot challenge (checked 2026-12-03)"
)

var registry = []Definition{
	{Name: "alienvault", Key: NoKey, New: func() Source { return &AlienVault{} }},
	{Name: "anubis", Key: NoKey, New: func() Source { return &Anubis{} }},
	{Name: "commoncrawl", Key: NoKey, New: func() Source { return &CommonCrawl{} }},
	{Name: "crtsh", Key: NoKey, New: func() Source { return &Crtsh{} }},
	{Name: "hackertarget", Key: NoKey, New: func() Source { return &HackerTarget{} }},
	{Name: "hudsonrock", Key: NoKey, New: func() Source { return &HudsonRock{} }},
	{Name: "myssl", Key: NoKey, New: func() Source { return &MySSL{} }},
	{Name: "netcraft", Key: NoKey, New: func() Source { return &Netcraft{} }},
	{Name: "racent", Key: NoKey, New: func() Source { return &Racent{} }},
	{Name: "rapiddns", Key: NoKey, New: func() Source { return &RapidDNS{} }},
	{Name: "scanmalware", Key: NoKey, New: func() Source { return &ScanMalware{} }},
	{Name: "thc", Key: NoKey, New: func() Source { return &THC{} }},
	{Name: "waybackarchive", Key: NoKey, New: func() Source { return &WaybackArchive{} }},

	{Name: "certspotter", Key: OptionalKey, New: func() Source { return &CertSpotter{} }},
	{Name: "crtname", Key: OptionalKey, New: func() Source { return &CrtName{} }},
	{Name: "subdomaincenter", Key: OptionalKey, New: func() Source { return &SubdomainCenter{} }},
	{Name: "urlscan", Key: OptionalKey, New: func() Source { return &URLScan{} }},

	{Name: "maltiverse", Key: NoKey, Disabled: "anonymous quota is 20 requests/day and it added no resolving names in testing (checked 2026-12-03)", New: func() Source { return &Maltiverse{} }},
	{Name: "abuseipdb", Key: NoKey, Disabled: deadCloudflare, New: func() Source { return &AbuseIPDB{} }},
	{Name: "cebaidu", Key: NoKey, Disabled: deadDNS, New: func() Source { return &Cebaidu{} }},
	{Name: "digicert", Key: NoKey, Disabled: deadCloudflare, New: func() Source { return &DigiCert{} }},
	{Name: "digitorus", Key: NoKey, Disabled: deadCloudflare, New: func() Source { return &Digitorus{} }},
	{Name: "dnsgrep", Key: NoKey, Disabled: deadCloudflare, New: func() Source { return &Dnsgrep{} }},
	{Name: "reconcloud", Key: NoKey, Disabled: deadDNS, New: func() Source { return &ReconCloud{} }},
	{Name: "shrewdeye", Key: NoKey, Disabled: deadDNS, New: func() Source { return &ShrewdEye{} }},
	{Name: "sitedossier", Key: NoKey, Disabled: "upstream answers 403 Forbidden (checked 2026-12-03)", New: func() Source { return &SiteDossier{} }},
	{Name: "threatcrowd", Key: NoKey, Disabled: deadDNS, New: func() Source { return &ThreatCrowd{} }},
	{Name: "threatminer", Key: NoKey, Disabled: "upstream answers Cloudflare 522 (checked 2026-12-03)", New: func() Source { return &ThreatMiner{} }},

	{Name: "bevigil", Key: RequiredKey, New: func() Source { return &BeVigil{} }},
	{Name: "bufferover", Key: RequiredKey, New: func() Source { return &BufferOver{} }},
	{Name: "builtwith", Key: RequiredKey, New: func() Source { return &BuiltWith{} }},
	{Name: "c99", Key: RequiredKey, New: func() Source { return &C99{} }},
	{Name: "censys", Key: RequiredKey, New: func() Source { return &Censys{} }},
	{Name: "chaos", Key: RequiredKey, New: func() Source { return &Chaos{} }},
	{Name: "chinaz", Key: RequiredKey, New: func() Source { return &Chinaz{} }},
	{Name: "cloudflare", Key: RequiredKey, New: func() Source { return &Cloudflare{} }},
	{Name: "digitalyama", Key: RequiredKey, New: func() Source { return &DigitalYama{} }},
	{Name: "dnsarchive", Key: RequiredKey, New: func() Source { return &DNSArchive{} }},
	{Name: "dnsdb", Key: RequiredKey, New: func() Source { return &DNSDB{} }},
	{Name: "dnsdumpster", Key: RequiredKey, New: func() Source { return &DNSDumpster{} }},
	{Name: "dnsrepo", Key: RequiredKey, New: func() Source { return &DNSRepo{} }},
	{Name: "driftnet", Key: RequiredKey, New: func() Source { return &Driftnet{} }},
	{Name: "fofa", Key: RequiredKey, New: func() Source { return &Fofa{} }},
	{Name: "fullhunt", Key: RequiredKey, New: func() Source { return &FullHunt{} }},
	{Name: "gitlab", Key: RequiredKey, New: func() Source { return &GitLab{} }},
	{Name: "hunter", Key: RequiredKey, New: func() Source { return &Hunter{} }},
	{Name: "jsmon", Key: RequiredKey, New: func() Source { return &JSMon{} }},
	{Name: "netlas", Key: RequiredKey, New: func() Source { return &Netlas{} }},
	{Name: "pugrecon", Key: RequiredKey, New: func() Source { return &PugRecon{} }},
	{Name: "quake", Key: RequiredKey, New: func() Source { return &Quake{} }},
	{Name: "redhuntlabs", Key: RequiredKey, New: func() Source { return &RedHuntLabs{} }},
	{Name: "robtex", Key: RequiredKey, New: func() Source { return &Robtex{} }},
	{Name: "rsecloud", Key: RequiredKey, Disabled: "upstream answers Cloudflare 522 (reported by subfinder #2021)", New: func() Source { return &RSECloud{} }},
	{Name: "securitytrails", Key: RequiredKey, New: func() Source { return &SecurityTrails{} }},
	{Name: "shodan", Key: RequiredKey, New: func() Source { return &Shodan{} }},
	{Name: "threatbook", Key: RequiredKey, New: func() Source { return &ThreatBook{} }},
	{Name: "virustotal", Key: RequiredKey, New: func() Source { return &VirusTotal{} }},
	{Name: "whoisxmlapi", Key: RequiredKey, New: func() Source { return &WhoisXMLAPI{} }},
	{Name: "windvane", Key: RequiredKey, New: func() Source { return &Windvane{} }},
	{Name: "zoomeyeapi", Key: RequiredKey, New: func() Source { return &ZoomEyeAPI{} }},

	{Name: "activedns", Key: RequiredKey, New: func() Source { return &ActiveDNS{} }},
	{Name: "domainsproject", Key: RequiredKey, New: func() Source { return &DomainsProject{} }},
	{Name: "github", Key: RequiredKey, New: func() Source { return &GitHub{} }},
	{Name: "intelx", Key: RequiredKey, New: func() Source { return &IntelX{} }},
	{Name: "leakix", Key: RequiredKey, New: func() Source { return &LeakIX{} }},
	{Name: "merklemap", Key: RequiredKey, New: func() Source { return &MerkleMap{} }},
	{Name: "onyphe", Key: RequiredKey, New: func() Source { return &Onyphe{} }},
	{Name: "profundis", Key: RequiredKey, New: func() Source { return &Profundis{} }},
	{Name: "reconeer", Key: RequiredKey, New: func() Source { return &Reconeer{} }},

	{Name: "circl", Key: RequiredKey, New: func() Source { return &CIRCL{} }},
	{Name: "deepinfo", Key: RequiredKey, New: func() Source { return &DeepInfo{} }},
	{Name: "hunterio", Key: RequiredKey, New: func() Source { return &HunterIO{} }},
	{Name: "otilabs", Key: RequiredKey, New: func() Source { return &OtiLabs{} }},
	{Name: "pulsedive", Key: RequiredKey, New: func() Source { return &Pulsedive{} }},
	{Name: "socradar", Key: RequiredKey, New: func() Source { return &SOCRadar{} }},
	{Name: "subdomainradar", Key: RequiredKey, New: func() Source { return &SubdomainRadar{} }},
	{Name: "trickest", Key: RequiredKey, New: func() Source { return &Trickest{} }},
	{Name: "zetalytics", Key: RequiredKey, New: func() Source { return &ZETAlytics{} }},
}

func All() []Definition {
	out := make([]Definition, len(registry))
	copy(out, registry)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func Lookup(name string) (Definition, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, d := range registry {
		if d.Name == name {
			return d, true
		}
	}
	return Definition{}, false
}
