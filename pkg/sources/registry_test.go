package sources

import (
	"reflect"
	"strings"
	"testing"

	"github.com/samogod/samoscout/pkg/config"
)

func TestRegistryNamesAreUniqueAndMatchSources(t *testing.T) {
	seen := map[string]bool{}
	for _, def := range All() {
		if seen[def.Name] {
			t.Errorf("duplicate source name %q", def.Name)
		}
		seen[def.Name] = true
		if got := def.New().Name(); got != def.Name {
			t.Errorf("registry name %q but source reports %q", def.Name, got)
		}
	}
}

func TestEveryKeyedSourceHasAConfigField(t *testing.T) {
	fields := map[string]bool{}
	typ := reflect.TypeOf(config.APIKeys{})
	for i := 0; i < typ.NumField(); i++ {
		fields[strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]] = true
	}
	for _, def := range All() {
		if def.Key != NoKey && !fields[def.Name] {
			t.Errorf("source %q needs a key but config.APIKeys has no yaml:%q field", def.Name, def.Name)
		}
	}
}

func TestAPIKeysGetByName(t *testing.T) {
	keys := config.APIKeys{VirusTotal: " vt ", IntelX: "2.intelx.io:k"}
	if got := keys.Get("virustotal"); got != "vt" {
		t.Errorf("Get(virustotal) = %q", got)
	}
	if got := keys.Get("IntelX"); got != "2.intelx.io:k" {
		t.Errorf("Get(IntelX) = %q", got)
	}
	if got := keys.Get("nope"); got != "" {
		t.Errorf("Get(nope) = %q", got)
	}
}

func TestExtractSubdomains(t *testing.T) {
	text := `{"a":"https://WWW.Example.com/x","b":"%2Fapi.example.com","c":"*.dev.example.com",` +
		`"d":"https:\/\/cdn.example.com\/","e":"notexample.com","f":"mail.example.com:443","g":"2fa.example.com"}`
	got := map[string]bool{}
	for _, h := range extractSubdomains(text, "example.com") {
		got[h] = true
	}
	for _, want := range []string{"www.example.com", "api.example.com", "dev.example.com", "cdn.example.com", "mail.example.com", "2fa.example.com"} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	for _, bad := range []string{"2fapi.example.com", "notexample.com"} {
		if got[bad] {
			t.Errorf("unexpected %q", bad)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"https://user:pw@A.Example.com:8443/p?q": "a.example.com",
		"*.x.example.com.":                       "x.example.com",
		"example.com":                            "example.com",
		"evil.com":                               "",
		"a..example.com":                         "",
		"bad host.example.com":                   "",
	}
	for in, want := range cases {
		if got := normalizeHost(in, "example.com"); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}
