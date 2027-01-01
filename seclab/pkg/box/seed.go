package box

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/template"
)

// cidataVolumeLabel is the NoCloud datasource volume label.
const cidataVolumeLabel = "cidata"

type seedFile struct {
	Name    string
	Content string
}

// buildSeed validates the NoCloud seed file names. The ISO itself is
// produced by WriteSeedISO.
func buildSeed(files []seedFile) ([]seedFile, error) {
	for _, f := range files {
		if f.Name != "user-data" && f.Name != "meta-data" {
			return nil, fmt.Errorf("seed: unexpected file %q", f.Name)
		}
	}
	return files, nil
}

const bakeUserDataTmpl = `#cloud-config
package_update: true
packages:
  - docker.io
  - docker-compose
  - dnsmasq
  - conntrack
  - iptables
  - nftables
  - netcat-openbsd
users:
  - name: seclab
    gecos: seclab controller user
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - {{.SSHPubKey}}
write_files:
  - path: /etc/nftables.d/seclab-firstboot.nft
    permissions: "0644"
    content: |
{{.NFTConf | indent 6}}
  - path: /etc/cloud/cloud.cfg.d/99-seclab-hostkeys.cfg
    permissions: "0644"
    content: |
      ssh_deletekeys: false
      ssh_genkeytypes: [ed25519]
  - path: /etc/systemd/system/docker.service.d/10-seclab.conf
    permissions: "0644"
    content: |
      [Unit]
      RequiresMountsFor=/var/lib/docker
runcmd:
  - grep -q '^/dev/disk/by-label/seclab-data ' /etc/fstab || echo '/dev/disk/by-label/seclab-data /var/lib/docker ext4 defaults,nofail 0 2' >> /etc/fstab
  - mkdir -p /lab && chown seclab:seclab /lab
  - install -m 0644 /etc/nftables.d/seclab-firstboot.nft /etc/nftables.conf
  - mkdir -p /etc/nftables.d && touch /etc/nftables.d/seclab.nft && echo 'include "/etc/nftables.d/seclab.nft"' >> /etc/nftables.conf
  - nft -f /etc/nftables.conf
  - systemctl enable nftables
  - systemctl disable --now systemd-resolved || true
  - rm -f /etc/resolv.conf && echo 'nameserver {{.GuestDNS}}' > /etc/resolv.conf
  - systemctl restart dnsmasq
power_state:
  mode: poweroff
  message: seclab bake complete
  delay: now
`

const bakeMetaDataTmpl = `instance-id: seclab-bake
local-hostname: seclab-bake
`

const runUserDataTmpl = `#cloud-config
users:
  - name: seclab
    ssh_authorized_keys:
      - {{.SSHPubKey}}
ssh_deletekeys: false
bootcmd:
  - [ sh, -c, "blkid /dev/disk/by-label/seclab-data >/dev/null 2>&1 || { mkfs.ext4 -F -L seclab-data /dev/vdb && udevadm trigger --action=add /sys/class/block/vdb && udevadm settle; }" ]
  - [ sh, -c, "mountpoint -q /var/lib/docker || mount /var/lib/docker" ]
`

const runMetaDataTmpl = `instance-id: {{.InstanceID}}
local-hostname: {{.InstanceID}}
`

// indentTplFunc indents every line of a block, for embedding the
// generated nftables ruleset inside the cloud-config YAML. The width
// comes first so the value can be piped in as the final argument.
func indentTplFunc(width int, s string) string {
	pad := strings.Repeat(" ", width)
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, line := range lines {
		lines[i] = pad + line
	}
	return strings.Join(lines, "\n")
}

func renderSeed(tmpl string, data any) (string, error) {
	t, err := template.New("seed").Funcs(template.FuncMap{
		"indent": indentTplFunc,
	}).Parse(tmpl)
	if err != nil {
		return "", fmt.Errorf("seed template: %w", err)
	}
	var b strings.Builder
	if err := t.Execute(&b, data); err != nil {
		return "", fmt.Errorf("seed render: %w", err)
	}
	return b.String(), nil
}

// BuildBakeSeed renders the user-data and meta-data used to bake the
// golden image. The first-boot nftables ruleset is staged at
// /etc/nftables.d/seclab-firstboot.nft and installed by runcmd after
// the nftables package exists, so dpkg never replaces a pre-owned
// /etc/nftables.conf conffile. /etc/nftables.conf also includes
// /etc/nftables.d/seclab.nft (created empty so the include cannot fail)
// so a reboot without the controller still loads whatever the
// controller applied last. nftables.service is enabled, host keys
// are pinned to ed25519 and never regenerated, and dockerd waits for
// the data-disk mount via the RequiresMountsFor drop-in.
func BuildBakeSeed(bootstrapPubKey string) (userData, metaData string, err error) {
	rules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetWarm})
	if err != nil {
		return "", "", fmt.Errorf("seed: first-boot ruleset: %w", err)
	}
	userData, err = renderSeed(bakeUserDataTmpl, map[string]any{
		"SSHPubKey": bootstrapPubKey,
		"NFTConf":   rules,
		"GuestDNS":  SlirpDNS,
	})
	if err != nil {
		return "", "", err
	}
	metaData, err = renderSeed(bakeMetaDataTmpl, nil)
	if err != nil {
		return "", "", err
	}
	if _, err := buildSeed([]seedFile{{"user-data", userData}, {"meta-data", metaData}}); err != nil {
		return "", "", err
	}
	return userData, metaData, nil
}

// BuildRunSeed renders the per-run user-data and meta-data. The run
// public key is installed by cloud-init on every boot because a fresh
// boot overlay carries only the golden image state.
// ssh_deletekeys stays false so the pinned golden host key survives
// every boot. bootcmd formats the data disk when it has no labeled
// filesystem and mounts it before dockerd starts. Dockerd waits for
// the mount through the baked RequiresMountsFor drop-in, so bootcmd
// never restarts it.
func BuildRunSeed(runPubKey, runID string) (userData, metaData string, err error) {
	userData, err = renderSeed(runUserDataTmpl, map[string]any{
		"SSHPubKey": runPubKey,
	})
	if err != nil {
		return "", "", err
	}
	metaData, err = renderSeed(runMetaDataTmpl, map[string]any{
		"InstanceID": "seclab-" + runID,
	})
	if err != nil {
		return "", "", err
	}
	if _, err := buildSeed([]seedFile{{"user-data", userData}, {"meta-data", metaData}}); err != nil {
		return "", "", err
	}
	return userData, metaData, nil
}

// FindISOTool returns the path to an ISO generator, preferring
// genisoimage. Empty when none is installed.
func FindISOTool() string {
	for _, name := range []string{"genisoimage", "mkisofs", "xorriso"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

// WriteSeedISO builds the NoCloud seed ISO from rendered files using the
// host ISO tool. The output lands at isoPath with the cidata volume
// label cloud-init requires.
func WriteSeedISO(ctx context.Context, isoPath string, files []seedFile) error {
	tool := FindISOTool()
	if tool == "" {
		return errors.New("seed iso: no genisoimage or xorriso on PATH")
	}
	if len(files) == 0 {
		return errors.New("seed iso: no seed files")
	}
	tmpDir, err := os.MkdirTemp(filepath.Dir(isoPath), ".seed-*")
	if err != nil {
		return fmt.Errorf("seed iso: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	args := []string{"-as", "mkisofs", "-output", isoPath, "-volid", cidataVolumeLabel, "-joliet", "-rock"}
	if filepath.Base(tool) != "xorriso" {
		args = args[2:]
	}
	for _, f := range files {
		path := filepath.Join(tmpDir, f.Name)
		if err := os.WriteFile(path, []byte(f.Content), 0o600); err != nil {
			return fmt.Errorf("seed iso: %w", err)
		}
		args = append(args, path)
	}
	cmd := exec.CommandContext(ctx, tool, args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("seed iso: %s: %w: %s", filepath.Base(tool), err, strings.TrimSpace(string(out)))
	}
	return nil
}
