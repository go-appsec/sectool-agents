package labdef

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalLabdef = `
apiVersion: seclab/v1
name: myapp
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:8080/healthz", status: 200 }
vantages:
  client:
    image: curlimages/curl
    networks: [edge]
networks:
  edge: {}
`

func parseForTest(t *testing.T, data string) (*Definition, error) {
	t.Helper()
	return Parse([]byte(data))
}

func TestParseValidMinimal(t *testing.T) {
	t.Parallel()

	def, err := parseForTest(t, minimalLabdef)
	require.NoError(t, err)

	assert.Equal(t, APIVersion, def.APIVersion)
	assert.Equal(t, "myapp", def.Name)
	assert.Equal(t, SourceImages, def.Source.Kind)
	assert.Equal(t, "compose.yaml", def.Start.Compose)
	require.Len(t, def.Health, 1)
	assert.Equal(t, "vantage:client", def.Health[0].From)
	require.NotNil(t, def.Health[0].HTTP)
	assert.Equal(t, "http://app:8080/healthz", def.Health[0].HTTP.URL)
}

func TestParseFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "labdef.yaml")
	require.NoError(t, os.WriteFile(path, []byte(minimalLabdef), 0o644))

	def, err := ParseFile(path)
	require.NoError(t, err)
	assert.Equal(t, "myapp", def.Name)

	_, err = ParseFile(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
}

func TestParseDefaults(t *testing.T) {
	t.Parallel()

	def, err := parseForTest(t, minimalLabdef)
	require.NoError(t, err)

	assert.Equal(t, "myapp", def.Start.Project, "project defaults to the name")
	assert.Equal(t, NetIsolate, def.Network.Mode)
	assert.Equal(t, OASTInBox, def.OAST.Mode)
	assert.Equal(t, DefaultGateTimeout, def.Health[0].Timeout)
	assert.Equal(t, DefaultHTTPStatus, def.Health[0].HTTP.Status)
	assert.Equal(t, DefaultHTTPTimeout, def.Health[0].HTTP.Timeout)
}

func TestParseOASTDefaultFollowsNetworkMode(t *testing.T) {
	t.Parallel()

	cases := []struct {
		network NetworkMode
		want    OASTMode
	}{
		{NetIsolate, OASTInBox},
		{NetPreRun, OASTInBox},
		{NetOpen, OASTPublic},
	}
	for _, tc := range cases {
		data := fmtLabdefNetworkMode(string(tc.network))
		def, err := parseForTest(t, data)
		require.NoError(t, err)
		assert.Equal(t, tc.want, def.OAST.Mode)
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data string
		path string
	}{
		{
			name: "unknown top level key",
			data: minimalLabdef + "\nfakes: {}\n",
			path: "fakes",
		},
		{
			name: "unknown nested key",
			data: `
apiVersion: seclab/v1
name: myapp
source:
  kind: images
  nope: x
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:80/" }
vantages:
  client: { image: curl, networks: [edge] }
`,
			path: "source.nope",
		},
		{
			name: "unknown vantage key",
			data: `
apiVersion: seclab/v1
name: myapp
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:80/" }
vantages:
  client: { image: curl, networks: [edge], replicas: 2 }
`,
			path: "vantages.client.replicas",
		},
		{
			name: "wrong api version",
			data: replace(minimalLabdef, "seclab/v1", "seclab/v2"),
			path: "apiVersion",
		},
		{
			name: "duplicate field",
			data: `
apiVersion: seclab/v1
name: myapp
name: other
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:80/" }
vantages:
  client: { image: curl, networks: [edge] }
`,
			path: "name",
		},
		{
			name: "bad duration",
			data: replace(minimalLabdef, "status: 200", "status: 200, timeout: soon"),
			path: "health[0].http.timeout",
		},
		{
			name: "wrong scalar type",
			data: replace(minimalLabdef, "name: myapp", "name: 123"),
			path: "name",
		},
		{
			name: "null document",
			data: "",
			path: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseForTest(t, tc.data)
			require.Error(t, err)
			if tc.path != "" {
				assert.Contains(t, err.Error(), tc.path)
			}
		})
	}
}

func TestParseReportsMultipleErrors(t *testing.T) {
	t.Parallel()

	// Parse errors short-circuit validation, these are cross-field only
	data := `
apiVersion: seclab/v1
name: myapp
source:
  kind: images
start:
  compose: compose.yaml
`
	_, err := parseForTest(t, data)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "health")
	assert.Contains(t, err.Error(), "vantages")
}

func TestParseDuration(t *testing.T) {
	t.Parallel()

	data := replace(minimalLabdef, "status: 200", "status: 200, timeout: 90s")
	def, err := parseForTest(t, data)
	require.NoError(t, err)
	assert.Equal(t, 90*time.Second, def.Health[0].HTTP.Timeout)
}

func TestParsePreAccountsFlag(t *testing.T) {
	t.Parallel()

	data := replace(minimalLabdef,
		"http: { url: \"http://app:8080/healthz\", status: 200 }",
		"http: { url: \"http://app:8080/healthz\" }\n    pre_accounts: true",
	)
	def, err := parseForTest(t, data)
	require.NoError(t, err)
	assert.True(t, def.Health[0].PreAccounts)
	assert.Equal(t, DefaultHTTPStatus, def.Health[0].HTTP.Status)
}

func TestParseAccountsAndIntentional(t *testing.T) {
	t.Parallel()

	data := minimalLabdef + `
accounts:
  admin:
    create: { service: app, run: ./scripts/make-admin.sh }
    tier: admin
intentional:
  - id: debug-flag
    tier: weakening
    description: APP_DEBUG=true exposes stack traces
    apply: { op: set_env, service: app, env: { APP_DEBUG: "true" } }
`
	def, err := parseForTest(t, data)
	require.NoError(t, err)

	admin, ok := def.Accounts["admin"]
	require.True(t, ok)
	assert.Equal(t, "app", admin.Create.Service)
	assert.Equal(t, "admin", admin.Tier)

	require.Len(t, def.Intentional, 1)
	assert.Equal(t, "debug-flag", def.Intentional[0].ID)
	assert.Equal(t, TierWeakening, def.Intentional[0].Tier)
	assert.Equal(t, map[string]string{"APP_DEBUG": "true"}, def.Intentional[0].Apply.Env)
}

func TestParsePublishEntries(t *testing.T) {
	t.Parallel()

	data := minimalLabdef + `
publish:
  - app:8080
  - admin:9090
`
	def, err := parseForTest(t, data)
	require.NoError(t, err)

	entries, err := def.PublishEntries()
	require.NoError(t, err)
	assert.Equal(t, []PublishEntry{
		{Service: "app", Port: 8080, Proto: "tcp"},
		{Service: "admin", Port: 9090, Proto: "tcp"},
	}, entries)
}

func TestParseVantageCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("round trip", func(t *testing.T) {
		data := `
apiVersion: seclab/v1
name: myapp
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:8080/healthz", status: 200 }
vantages:
  client:
    image: curlimages/curl
    networks: [edge]
    caps: [NET_ADMIN, SYS_ADMIN]
    devices: ["/dev/net/tun"]
    env:
      OVPN_CONFIG: "/lab/src/vpn.conf"
    dns: "100.100.100.100"
    hostname: vpn-client
networks:
  edge: {}
`
		def, err := parseForTest(t, data)
		require.NoError(t, err)

		v, ok := def.Vantages["client"]
		require.True(t, ok)
		assert.Equal(t, []string{"NET_ADMIN", "SYS_ADMIN"}, v.Caps)
		assert.Equal(t, []string{"/dev/net/tun"}, v.Devices)
		assert.Equal(t, map[string]string{"OVPN_CONFIG": "/lab/src/vpn.conf"}, v.Env)
		assert.Equal(t, "100.100.100.100", v.DNS)
		assert.Equal(t, "vpn-client", v.Hostname)
	})

	t.Run("unknown key rejected", func(t *testing.T) {
		data := replace(minimalLabdef, "client:\n    image: curlimages/curl\n    networks: [edge]", "client:\n    image: curlimages/curl\n    networks: [edge]\n    privileged: true")
		_, err := parseForTest(t, data)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "vantages.client.privileged")
	})

	t.Run("wrong types rejected", func(t *testing.T) {
		data := replace(minimalLabdef, "client:\n    image: curlimages/curl\n    networks: [edge]", "client:\n    image: curlimages/curl\n    networks: [edge]\n    caps: NET_ADMIN")
		_, err := parseForTest(t, data)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "vantages.client.caps")
	})
}

func TestParsePublishProto(t *testing.T) {
	t.Parallel()

	t.Run("suffixes parse", func(t *testing.T) {
		data := minimalLabdef + `
publish:
  - app:8080
  - dns:53/udp
  - dns2:53/tcp
`
		def, err := parseForTest(t, data)
		require.NoError(t, err)

		entries, err := def.PublishEntries()
		require.NoError(t, err)
		assert.Equal(t, []PublishEntry{
			{Service: "app", Port: 8080, Proto: "tcp"},
			{Service: "dns", Port: 53, Proto: "udp"},
			{Service: "dns2", Port: 53, Proto: "tcp"},
		}, entries)
	})

	t.Run("invalid suffix rejected", func(t *testing.T) {
		data := minimalLabdef + `
publish:
  - app:8080/sctp
`
		_, err := parseForTest(t, data)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "protocol must be tcp or udp")
	})
}

// replace is a tiny helper keeping fixture mutations readable.
func replace(s, old, new string) string {
	return strings.Replace(s, old, new, 1)
}

func fmtLabdefNetworkMode(mode string) string {
	return replace(minimalLabdef, "\nnetworks:\n  edge: {}", "\nnetwork:\n  mode: "+mode+"\nnetworks:\n  edge: {}")
}
