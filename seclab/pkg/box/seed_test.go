package box

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// cloudConfig is the subset of cloud-init YAML the tests assert on.
type cloudConfig struct {
	Packages      []string          `yaml:"packages"`
	Users         []cloudUser       `yaml:"users"`
	WriteFiles    []cloudWriteFile  `yaml:"write_files"`
	Bootcmd       [][]any           `yaml:"bootcmd"`
	Runcmd        []any             `yaml:"runcmd"`
	PowerState    map[string]any    `yaml:"power_state"`
	SSHAuthorized map[string]string `yaml:"ssh_authorized_keys"`
}

type cloudUser struct {
	Name              string   `yaml:"name"`
	Sudo              string   `yaml:"sudo"`
	SSHAuthorizedKeys []string `yaml:"ssh_authorized_keys"`
}

type cloudWriteFile struct {
	Path        string `yaml:"path"`
	Permissions string `yaml:"permissions"`
	Content     string `yaml:"content"`
}

func parseCloudConfig(t *testing.T, userData string) cloudConfig {
	t.Helper()
	require.True(t, strings.HasPrefix(userData, "#cloud-config"), "user-data must start with the cloud-config header")
	var cfg cloudConfig
	require.NoError(t, yaml.Unmarshal([]byte(userData), &cfg))
	return cfg
}

// renderCmdLines renders cloud-init command entries (strings or
// sh -c lists) into one string for substring assertions.
func renderCmdLines(t *testing.T, cmds []any) string {
	t.Helper()
	var parts []string
	for _, cmd := range cmds {
		switch v := cmd.(type) {
		case string:
			parts = append(parts, v)
		case []any:
			words := make([]string, 0, len(v))
			for _, w := range v {
				words = append(words, fmt.Sprint(w))
			}
			parts = append(parts, strings.Join(words, " "))
		default:
			parts = append(parts, fmt.Sprint(v))
		}
	}
	return strings.Join(parts, "\n")
}

func TestBuildBakeSeed(t *testing.T) {
	t.Parallel()

	userData, metaData, err := BuildBakeSeed("ssh-ed25519 AAAA test@bake")
	require.NoError(t, err)

	t.Run("renders parseable yaml", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		assert.Empty(t, cfg.Bootcmd)
	})

	t.Run("installs docker dnsmasq conntrack nft", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		for _, pkg := range []string{"docker.io", "docker-compose", "dnsmasq", "conntrack", "nftables", "netcat-openbsd"} {
			assert.Contains(t, cfg.Packages, pkg)
		}
	})

	t.Run("rewrites resolver to slirp dns", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		lines := renderCmdLines(t, cfg.Runcmd)
		assert.Contains(t, lines, "systemctl disable --now systemd-resolved")
		assert.Contains(t, lines, "nameserver "+SlirpDNS)
		assert.Contains(t, lines, "systemctl restart dnsmasq")
	})

	t.Run("enables nftables service", func(t *testing.T) {
		// The ruleset must load on every boot, not only the bake boot.
		// The deny exists before the controller does anything.
		assert.Contains(t, userData, "systemctl enable nftables")
	})

	t.Run("creates seclab user with passwordless sudo", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		require.Len(t, cfg.Users, 1)
		assert.Equal(t, "seclab", cfg.Users[0].Name)
		assert.Equal(t, "ALL=(ALL) NOPASSWD:ALL", cfg.Users[0].Sudo)
	})

	t.Run("installs bootstrap key", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		require.Len(t, cfg.Users, 1)
		assert.Contains(t, cfg.Users[0].SSHAuthorizedKeys, "ssh-ed25519 AAAA test@bake")
	})

	t.Run("stages first boot ruleset outside conffile path", func(t *testing.T) {
		// dpkg replaces an unowned pre-existing /etc/nftables.conf with the
		// package conffile, so the ruleset is staged in /etc/nftables.d and
		// installed by runcmd after the nftables package exists.
		cfg := parseCloudConfig(t, userData)
		var ruleset *cloudWriteFile
		for i := range cfg.WriteFiles {
			if cfg.WriteFiles[i].Path == "/etc/nftables.d/seclab-firstboot.nft" {
				ruleset = &cfg.WriteFiles[i]
			}
		}
		require.NotNil(t, ruleset)
		assert.Contains(t, ruleset.Content, aliasDenyRuleFragment)
		assert.Contains(t, ruleset.Content, "table inet seclab")
		for _, f := range cfg.WriteFiles {
			assert.NotEqual(t, "/etc/nftables.conf", f.Path)
		}
		runcmd := renderCmdLines(t, cfg.Runcmd)
		assert.Contains(t, runcmd, "install -m 0644 /etc/nftables.d/seclab-firstboot.nft /etc/nftables.conf")
		assert.Contains(t, runcmd, "nft -f /etc/nftables.conf")
	})

	t.Run("pins host keys across boots", func(t *testing.T) {
		// The image must be self-sufficient: a drop-in stops cc_ssh from
		// deleting or regenerating the pinned key on any boot.
		cfg := parseCloudConfig(t, userData)
		var dropIn *cloudWriteFile
		for i := range cfg.WriteFiles {
			if cfg.WriteFiles[i].Path == "/etc/cloud/cloud.cfg.d/99-seclab-hostkeys.cfg" {
				dropIn = &cfg.WriteFiles[i]
			}
		}
		require.NotNil(t, dropIn)
		assert.Contains(t, dropIn.Content, "ssh_deletekeys: false")
		assert.Contains(t, dropIn.Content, "ssh_genkeytypes: [ed25519]")
	})

	t.Run("docker waits for the data mount", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		var dropIn *cloudWriteFile
		for i := range cfg.WriteFiles {
			if cfg.WriteFiles[i].Path == "/etc/systemd/system/docker.service.d/10-seclab.conf" {
				dropIn = &cfg.WriteFiles[i]
			}
		}
		require.NotNil(t, dropIn)
		assert.Contains(t, dropIn.Content, "RequiresMountsFor=/var/lib/docker")
	})

	t.Run("creates lab dir at bake", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		assert.Contains(t, renderCmdLines(t, cfg.Runcmd), "mkdir -p /lab && chown seclab:seclab /lab")
	})

	t.Run("powers off after bake", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		assert.Equal(t, "poweroff", cfg.PowerState["mode"])
		assert.Equal(t, "now", cfg.PowerState["delay"])
	})

	t.Run("fstab entry for data disk by label", func(t *testing.T) {
		assert.Contains(t, userData, "/dev/disk/by-label/seclab-data /var/lib/docker ext4")
		assert.NotContains(t, userData, "'/dev/vdb /var/lib/docker")
	})

	t.Run("meta data pins instance id", func(t *testing.T) {
		assert.Contains(t, metaData, "instance-id: seclab-bake")
	})

	t.Run("deterministic", func(t *testing.T) {
		againUser, againMeta, err := BuildBakeSeed("ssh-ed25519 AAAA test@bake")
		require.NoError(t, err)
		assert.Equal(t, userData, againUser)
		assert.Equal(t, metaData, againMeta)
	})
}

func TestBuildRunSeed(t *testing.T) {
	t.Parallel()

	userData, metaData, err := BuildRunSeed("ssh-ed25519 AAAA run@key", "abc123")
	require.NoError(t, err)

	t.Run("renders parseable yaml", func(t *testing.T) {
		parseCloudConfig(t, userData)
	})

	t.Run("run key present", func(t *testing.T) {
		cfg := parseCloudConfig(t, userData)
		require.Len(t, cfg.Users, 1)
		assert.Contains(t, cfg.Users[0].SSHAuthorizedKeys, "ssh-ed25519 AAAA run@key")
	})

	t.Run("bootcmd formats data disk and mounts without docker restart", func(t *testing.T) {
		assert.Contains(t, userData, "mkfs.ext4 -F -L seclab-data /dev/vdb")
		assert.Contains(t, userData, "/dev/disk/by-label/seclab-data")
		assert.Contains(t, userData, "mount /var/lib/docker")
		assert.NotContains(t, userData, "restart docker", "bootcmd must never restart docker (deadlock)")
	})

	t.Run("run seed keeps host keys stable", func(t *testing.T) {
		assert.Contains(t, userData, "ssh_deletekeys: false")
	})

	t.Run("meta data carries run instance id", func(t *testing.T) {
		assert.Contains(t, metaData, "instance-id: seclab-abc123")
	})
}

func TestWriteSeedISO(t *testing.T) {
	t.Parallel()

	if FindISOTool() == "" {
		t.Skip("no genisoimage or xorriso on PATH")
	}

	out := filepath.Join(t.TempDir(), "seed.iso")
	err := WriteSeedISO(t.Context(), out, []seedFile{
		{Name: "user-data", Content: "#cloud-config\n"},
		{Name: "meta-data", Content: "instance-id: x\n"},
	})
	require.NoError(t, err)
	info, err := os.Stat(out)
	require.NoError(t, err)
	assert.Positive(t, info.Size())
}

func TestWriteSeedISOValidation(t *testing.T) {
	t.Parallel()

	err := WriteSeedISO(t.Context(), filepath.Join(t.TempDir(), "seed.iso"), nil)
	assert.Error(t, err)
}

func TestFindISOTool(t *testing.T) {
	t.Parallel()

	// Report what the host has without asserting. The doctor gate owns
	// the failure path.
	t.Logf("iso tool: %q", FindISOTool())
}
