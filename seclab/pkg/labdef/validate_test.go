package labdef

import (
	"testing"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// validDef returns a definition that passes validation. Tests mutate it
// per rule.
func validDef() *Definition {
	return &Definition{
		APIVersion: APIVersion,
		Name:       "myapp",
		Source:     Source{Kind: SourceImages},
		Start:      Start{Compose: "compose.yaml", Project: "myapp"},
		Health: []HealthGate{{
			Name:    "http-up",
			From:    "vantage:client",
			HTTP:    &HTTPGate{URL: "http://app:8080/healthz", Status: 200, Timeout: 10 * time.Second},
			Timeout: time.Minute,
		}},
		Vantages: map[string]Vantage{
			"client": {Image: "curlimages/curl", Networks: []string{"edge"}},
		},
		Networks: map[string]Network{"edge": {}},
		Network:  NetworkConfig{Mode: NetIsolate},
		OAST:     OASTConfig{Mode: OASTInBox},
	}
}

func expectErr(t *testing.T, def *Definition, path string) {
	t.Helper()
	err := def.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}

func TestValidateAcceptsValid(t *testing.T) {
	t.Parallel()
	assert.NoError(t, validDef().Validate())
}

func TestValidateAPIVersion(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.APIVersion = "seclab/v2"
	expectErr(t, def, "apiVersion")
}

func TestValidateName(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"myapp":  true,
		"app-1":  true,
		"App":    false,
		"-x":     false,
		"my app": false,
		"":       false,
	}
	for name, ok := range cases {
		def := validDef()
		def.Name = name
		if ok {
			require.NoError(t, def.Validate(), "name %q", name)
		} else {
			expectErr(t, def, "name")
		}
	}
}

func TestValidateSourceKinds(t *testing.T) {
	t.Parallel()

	t.Run("local dir requires path and copy", func(t *testing.T) {
		def := validDef()
		def.Source = Source{Kind: SourceLocalDir, Path: ".", Copy: []string{"src"}}
		require.NoError(t, def.Validate())

		def = validDef()
		def.Source = Source{Kind: SourceLocalDir, Copy: []string{"src"}}
		expectErr(t, def, "source.path")

		def = validDef()
		def.Source = Source{Kind: SourceLocalDir, Path: "."}
		expectErr(t, def, "source.copy")
	})

	t.Run("git requires path", func(t *testing.T) {
		def := validDef()
		def.Source = Source{Kind: SourceGit, Path: "https://example.com/app.git"}
		require.NoError(t, def.Validate())

		def = validDef()
		def.Source = Source{Kind: SourceGit}
		expectErr(t, def, "source.path")
	})

	t.Run("images requires nothing else", func(t *testing.T) {
		def := validDef()
		def.Source = Source{Kind: SourceImages}
		assert.NoError(t, def.Validate())
	})

	t.Run("unknown kind", func(t *testing.T) {
		def := validDef()
		def.Source.Kind = "tarball"
		expectErr(t, def, "source.kind")
	})

	t.Run("copy entries cannot escape", func(t *testing.T) {
		def := validDef()
		def.Source = Source{Kind: SourceLocalDir, Path: ".", Copy: []string{"../etc"}}
		expectErr(t, def, "source.copy[0]")
	})
}

func TestValidateStartComposeRequired(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Start.Compose = ""
	expectErr(t, def, "start.compose")
}

func TestValidateHealth(t *testing.T) {
	t.Parallel()

	t.Run("at least one gate", func(t *testing.T) {
		def := validDef()
		def.Health = nil
		expectErr(t, def, "health")
	})

	t.Run("from must reference a vantage", func(t *testing.T) {
		def := validDef()
		def.Health[0].From = "vantage:missing"
		expectErr(t, def, "health[0].from")

		def = validDef()
		def.Health[0].From = "client"
		expectErr(t, def, "health[0].from")
	})

	t.Run("gate needs http or script", func(t *testing.T) {
		def := validDef()
		def.Health[0].HTTP = nil
		expectErr(t, def, "health[0]")
	})

	t.Run("http and script are exclusive", func(t *testing.T) {
		def := validDef()
		def.Health[0].Script = "scripts/check.sh"
		expectErr(t, def, "health[0]")
	})

	t.Run("http url scheme", func(t *testing.T) {
		def := validDef()
		def.Health[0].HTTP.URL = "ftp://app:80/"
		expectErr(t, def, "health[0].http.url")
	})

	t.Run("duplicate gate names", func(t *testing.T) {
		def := validDef()
		def.Health = append(def.Health, def.Health[0])
		expectErr(t, def, "health[1].name")
	})

	t.Run("script cannot escape lab src", func(t *testing.T) {
		def := validDef()
		def.Health[0].HTTP = nil
		def.Health[0].Script = "../etc/passwd"
		expectErr(t, def, "health[0].script")
	})
}

func TestValidateVantages(t *testing.T) {
	t.Parallel()

	t.Run("at least one", func(t *testing.T) {
		def := validDef()
		def.Vantages = nil
		expectErr(t, def, "vantages")
	})

	t.Run("image required", func(t *testing.T) {
		def := validDef()
		def.Vantages["client"] = Vantage{Networks: []string{"edge"}}
		expectErr(t, def, "vantages.client.image")
	})

	t.Run("network must be declared or tooling", func(t *testing.T) {
		def := validDef()
		def.Vantages["client"] = Vantage{Image: "curl", Networks: []string{"nowhere"}}
		expectErr(t, def, "vantages.client.networks[0]")

		def = validDef()
		def.Vantages["client"] = Vantage{Image: "curl", Networks: []string{ToolingNetwork}}
		assert.NoError(t, def.Validate())
	})

	t.Run("placement accepts default only", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.Box = "default"
		def.Vantages["client"] = v
		require.NoError(t, def.Validate())

		v.Box = "box2"
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.box")
	})
}

func TestValidateNetworks(t *testing.T) {
	t.Parallel()

	t.Run("tooling is reserved", func(t *testing.T) {
		def := validDef()
		def.Networks["tooling"] = Network{}
		expectErr(t, def, "networks.tooling")
	})

	t.Run("placement accepts default only", func(t *testing.T) {
		def := validDef()
		def.Networks["edge"] = Network{Box: "box2"}
		expectErr(t, def, "networks.edge.box")
	})
}

func TestValidateAccounts(t *testing.T) {
	t.Parallel()

	t.Run("valid account", func(t *testing.T) {
		def := validDef()
		def.Accounts = map[string]Account{
			"admin": {Create: AccountCreate{Service: "app", Run: "./scripts/make-admin.sh"}, Tier: "admin"},
		}
		assert.NoError(t, def.Validate())
	})

	t.Run("missing fields", func(t *testing.T) {
		def := validDef()
		def.Accounts = map[string]Account{"admin": {}}
		err := def.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "accounts.admin.create.service")
		assert.Contains(t, err.Error(), "accounts.admin.create.run")
		assert.Contains(t, err.Error(), "accounts.admin.tier")
	})
}

func TestValidateIntentional(t *testing.T) {
	t.Parallel()

	entry := Intentional{
		ID:          "debug-flag",
		Tier:        TierWeakening,
		Description: "APP_DEBUG=true",
		Apply:       Apply{Op: "set_env", Service: "app", Env: map[string]string{"APP_DEBUG": "true"}},
	}

	t.Run("valid entry", func(t *testing.T) {
		def := validDef()
		def.Intentional = []Intentional{entry}
		assert.NoError(t, def.Validate())
	})

	t.Run("op must be in vocabulary", func(t *testing.T) {
		def := validDef()
		bad := entry
		bad.Apply.Op = "rm_rf"
		def.Intentional = []Intentional{bad}
		expectErr(t, def, "intentional[0].apply.op")
	})

	t.Run("tier must be known", func(t *testing.T) {
		def := validDef()
		bad := entry
		bad.Tier = "secret"
		def.Intentional = []Intentional{bad}
		expectErr(t, def, "intentional[0].tier")
	})

	t.Run("duplicate ids", func(t *testing.T) {
		def := validDef()
		def.Intentional = []Intentional{entry, entry}
		expectErr(t, def, "intentional[1].id")
	})

	t.Run("set_env needs service and env", func(t *testing.T) {
		def := validDef()
		bad := entry
		bad.Apply.Service = ""
		def.Intentional = []Intentional{bad}
		expectErr(t, def, "intentional[0].apply.service")

		def = validDef()
		bad = entry
		bad.Apply.Env = nil
		def.Intentional = []Intentional{bad}
		expectErr(t, def, "intentional[0].apply.env")
	})
}

func TestValidateNetworkConfig(t *testing.T) {
	t.Parallel()

	t.Run("mode", func(t *testing.T) {
		def := validDef()
		def.Network.Mode = "airgap"
		expectErr(t, def, "network.mode")
	})

	t.Run("allow accepts cidr and ip", func(t *testing.T) {
		def := validDef()
		def.Network.Allow = []string{"10.0.0.0/8", "192.168.1.4"}
		assert.NoError(t, def.Validate())
	})

	t.Run("allow rejects hostnames", func(t *testing.T) {
		def := validDef()
		def.Network.Allow = []string{"example.com"}
		expectErr(t, def, "network.allow[0]")
	})
}

func TestValidateOASTMode(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.OAST.Mode = "relay"
	expectErr(t, def, "oast.mode")
}

func TestValidatePublish(t *testing.T) {
	t.Parallel()

	t.Run("valid entries", func(t *testing.T) {
		def := validDef()
		def.Publish = []string{"app:8080"}
		assert.NoError(t, def.Validate())
	})

	t.Run("rejects bad shapes", func(t *testing.T) {
		for _, raw := range []string{"app", ":80", "app:", "app:0", "app:99999", "app:http"} {
			def := validDef()
			def.Publish = []string{raw}
			expectErr(t, def, "publish[0]")
		}
	})

	t.Run("rejects duplicates", func(t *testing.T) {
		def := validDef()
		def.Publish = []string{"app:80", "app:80"}
		expectErr(t, def, "publish[1]")
	})
}

func TestValidateVantageCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("valid values pass", func(t *testing.T) {
		def := validDef()
		def.Vantages["client"] = Vantage{
			Image: "curl", Networks: []string{"edge"},
			Caps:     []string{"NET_ADMIN"},
			Devices:  []string{"/dev/net/tun"},
			Env:      map[string]string{"OVPN_CONFIG": "/lab/src/vpn.conf"},
			DNS:      "100.100.100.100",
			Hostname: "vpn-client",
		}
		assert.NoError(t, def.Validate())
	})

	t.Run("bad cap", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.Caps = []string{"net_admin"}
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.caps[0]")
	})

	t.Run("non dev device", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.Devices = []string{"net/tun"}
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.devices[0]")
	})

	t.Run("bad env key", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.Env = map[string]string{"BAD KEY": "x"}
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.env.BAD KEY")
	})

	t.Run("dns hostname", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.DNS = "dns.lab"
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.dns")
	})

	t.Run("bad hostname", func(t *testing.T) {
		def := validDef()
		v := def.Vantages["client"]
		v.Hostname = "-nope-"
		def.Vantages["client"] = v
		expectErr(t, def, "vantages.client.hostname")
	})
}

func TestValidatePublishProto(t *testing.T) {
	t.Parallel()

	t.Run("same port tcp and udp allowed", func(t *testing.T) {
		def := validDef()
		def.Publish = []string{"app:53/tcp", "dns:53/udp"}
		assert.NoError(t, def.Validate())
	})

	t.Run("duplicate service port proto rejected", func(t *testing.T) {
		def := validDef()
		def.Publish = []string{"app:53/udp", "dns:53/udp"}
		expectErr(t, def, "publish[1]")
	})

	t.Run("bad suffix rejected", func(t *testing.T) {
		def := validDef()
		def.Publish = []string{"app:53/sctp"}
		expectErr(t, def, "publish[0]")
	})
}

func TestValidateArtifacts(t *testing.T) {
	t.Parallel()

	t.Run("accepts globs under root", func(t *testing.T) {
		def := validDef()
		def.Artifacts = []string{"/var/log/app/**"}
		assert.NoError(t, def.Validate())
	})

	t.Run("rejects relative and traversal", func(t *testing.T) {
		def := validDef()
		def.Artifacts = []string{"var/log/app"}
		expectErr(t, def, "artifacts[0]")

		def = validDef()
		def.Artifacts = []string{"/var/../etc/**"}
		expectErr(t, def, "artifacts[0]")
	})
}

func TestValidateExamples(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Examples = []string{"./docs/walkthrough.md"}
	require.NoError(t, def.Validate())

	def = validDef()
	def.Examples = []string{"/etc/passwd"}
	expectErr(t, def, "examples[0]")
}

func TestValidatePlacement(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Placement.Box = "default"
	require.NoError(t, def.Validate())

	def = validDef()
	def.Placement.Box = "box9"
	expectErr(t, def, "placement.box")
}

func TestValidateOASTPublicUnderIsolate(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.OAST.Mode = OASTPublic
	expectErr(t, def, "oast.mode")

	def.Network.Mode = NetOpen
	assert.NoError(t, def.Validate())
}

func TestValidateBaselineComposeOverrideRejected(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Intentional = []Intentional{{
		ID:          "override",
		Tier:        TierBaseline,
		Description: "x",
		Apply:       Apply{Op: operator.OpComposeOverride},
	}}
	expectErr(t, def, "intentional[0].apply.op")

	def.Intentional[0].Tier = TierWeakening
	assert.NoError(t, def.Validate())
}

func TestValidateDuplicatePublishPortAcrossServices(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Publish = []string{"app:8080", "api:8080"}
	expectErr(t, def, "publish[1]")

	def.Publish = []string{"app:8080", "api:9090"}
	assert.NoError(t, def.Validate())
}

func TestValidateIntentionalServicePattern(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Intentional = []Intentional{{
		ID:          "env",
		Tier:        TierBaseline,
		Description: "x",
		Apply:       Apply{Op: operator.OpSetEnv, Service: `bad service`, Env: map[string]string{"K": "v"}},
	}}
	expectErr(t, def, "intentional[0].apply.service")

	def.Intentional[0].Apply.Service = "app.main"
	assert.NoError(t, def.Validate())
}

func TestValidateComposePathTraversal(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Start.Compose = "../escape.yaml"
	expectErr(t, def, "start.compose")
}

func TestValidateDefaultRouteAllowRejected(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Network.Allow = []string{"0.0.0.0/0"}
	expectErr(t, def, "network.allow[0]")

	def.Network.Mode = NetOpen
	assert.NoError(t, def.Validate())
}

func TestValidateZonedAddressRejected(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Network.Allow = []string{"fe80::1%eth0"}
	expectErr(t, def, "network.allow[0]")
}

func TestValidateSourceCopyUnderImagesRejected(t *testing.T) {
	t.Parallel()

	def := validDef()
	def.Source = Source{Kind: SourceImages, Copy: []string{"app"}}
	expectErr(t, def, "source.copy")
}

func TestParseRejectsMultiDocument(t *testing.T) {
	t.Parallel()

	valid := []byte("apiVersion: seclab/v1\nname: myapp\nstart:\n  compose: compose.yaml\n")
	_, err := Parse(append(valid, []byte("\n---\nname: other\n")...))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "single YAML document")
}
