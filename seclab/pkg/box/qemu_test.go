package box

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLaunchConfigValidate(t *testing.T) {
	t.Parallel()

	valid := LaunchConfig{
		Arch:      "amd64",
		BootDisk:  "boot.qcow2",
		SeedISO:   "seed.iso",
		SerialLog: "serial.log",
		PIDFile:   "box.pid",
		RunID:     "run",
		BoxName:   "box1",
		MemoryMB:  2048,
		CPUs:      2,
		SSHPort:   2222,
	}
	require.NoError(t, valid.Validate())

	for _, mutate := range []struct {
		name string
		set  func(c *LaunchConfig)
	}{
		{"missing arch", func(c *LaunchConfig) { c.Arch = "" }},
		{"missing boot disk", func(c *LaunchConfig) { c.BootDisk = "" }},
		{"missing seed", func(c *LaunchConfig) { c.SeedISO = "" }},
		{"zero memory", func(c *LaunchConfig) { c.MemoryMB = 0 }},
		{"zero cpus", func(c *LaunchConfig) { c.CPUs = 0 }},
		{"zero ssh port", func(c *LaunchConfig) { c.SSHPort = 0 }},
	} {
		broken := valid
		mutate.set(&broken)
		assert.Error(t, broken.Validate(), mutate.name)
	}
}

func TestLaunchConfigBuildArgs(t *testing.T) {
	t.Parallel()

	cfg := LaunchConfig{
		Arch:      "amd64",
		MemoryMB:  2048,
		CPUs:      2,
		BootDisk:  "/run/disks/box1-boot.qcow2",
		DataDisk:  "/run/disks/box1-data.qcow2",
		SeedISO:   "/run/disks/box1-seed.iso",
		SSHPort:   2222,
		Published: []PublishedPort{{Host: 8080, Guest: 80}},
		SerialLog: "/run/evidence/serial-box1.log",
		PIDFile:   "/run/disks/box1.pid",
		RunID:     "abc",
		BoxName:   "box1",
	}
	args := cfg.BuildArgs()
	joined := strings.Join(args, " ")

	t.Run("uses kvm acceleration", func(t *testing.T) {
		assert.Contains(t, joined, "-accel kvm")
		assert.Contains(t, joined, "-cpu host")
	})

	t.Run("no tcg fallback", func(t *testing.T) {
		assert.NotContains(t, joined, "tcg")
	})

	t.Run("hostfwd only on loopback", func(t *testing.T) {
		assert.Contains(t, joined, "hostfwd=tcp:127.0.0.1:2222-:22")
		assert.Contains(t, joined, "hostfwd=tcp:127.0.0.1:8080-:80")
		assert.Equal(t, 2, strings.Count(joined, "hostfwd=tcp:127.0.0.1:"))
		assert.NotContains(t, joined, "hostfwd=tcp:0.0.0.0")
	})

	t.Run("restrict off", func(t *testing.T) {
		assert.Contains(t, joined, "restrict=off")
	})

	t.Run("serial log and pidfile", func(t *testing.T) {
		assert.Contains(t, joined, "-chardev file,id=seclabser,path=/run/evidence/serial-box1.log,append=on")
		assert.Contains(t, joined, "-serial chardev:seclabser")
		assert.Contains(t, joined, "-pidfile /run/disks/box1.pid")
	})

	t.Run("commas in paths are escaped", func(t *testing.T) {
		comma := cfg
		comma.SerialLog = "/run/evi,dence/serial-box1.log"
		comma.BootDisk = "/run/dis,ks/box1-boot.qcow2"
		comma.PIDFile = "/run/pi,dfile/box1.pid"
		args := comma.BuildArgs()
		joined := strings.Join(args, " ")
		assert.Contains(t, joined, "path=/run/evi,,dence/serial-box1.log,append=on")
		assert.Contains(t, joined, "file=/run/dis,,ks/box1-boot.qcow2,if=virtio,format=qcow2")
		assert.Contains(t, joined, "-pidfile /run/pi,dfile/box1.pid")
		assert.NotContains(t, joined, "pi,,dfile")
	})

	t.Run("daemonize with no display", func(t *testing.T) {
		assert.Contains(t, joined, "-daemonize")
		assert.Contains(t, joined, "-display none")
	})

	t.Run("drives are virtio qcow2", func(t *testing.T) {
		assert.Contains(t, joined, "file=/run/disks/box1-boot.qcow2,if=virtio,format=qcow2")
		assert.Contains(t, joined, "file=/run/disks/box1-data.qcow2,if=virtio,format=qcow2")
	})

	t.Run("seed is cdrom", func(t *testing.T) {
		assert.Contains(t, joined, "file=/run/disks/box1-seed.iso,if=virtio,media=cdrom,format=raw")
	})

	t.Run("snapshot", func(t *testing.T) {
		assertSnapshot(t, strings.Join(args, "\n"), "qemu", QEMUMachine(cfg.Arch)+".args")
	})

	t.Run("no data disk omits second drive", func(t *testing.T) {
		bare := cfg
		bare.DataDisk = ""
		assert.NotContains(t, strings.Join(bare.BuildArgs(), " "), "data.qcow2")
	})
}

func TestQEMUMachine(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "pc", QEMUMachine("amd64"))
	assert.Equal(t, "virt", QEMUMachine("arm64"))
}

func TestNetdevArgUdp(t *testing.T) {
	t.Parallel()

	cfg := LaunchConfig{
		Arch:      "amd64",
		MemoryMB:  2048,
		CPUs:      2,
		BootDisk:  "boot.qcow2",
		SeedISO:   "seed.iso",
		SerialLog: "serial.log",
		PIDFile:   "box.pid",
		RunID:     "run",
		BoxName:   "box1",
		SSHPort:   2222,
		Published: []PublishedPort{
			{Host: 8080, Guest: 80},
			{Host: 5353, Guest: 53, Proto: "udp"},
		},
	}
	joined := strings.Join(cfg.BuildArgs(), " ")
	assert.Contains(t, joined, "hostfwd=tcp:127.0.0.1:8080-:80")
	assert.Contains(t, joined, "hostfwd=udp:127.0.0.1:5353-:53")
}

func TestQEMUBin(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "qemu-system-amd64", QEMUBin("amd64"))
}

func TestHostArch(t *testing.T) {
	t.Parallel()

	// The pinned base images define the supported set.
	assert.Contains(t, []string{"amd64", "arm64", "i386", "arm", "riscv64", "ppc64le", "s390x"}, HostArch())
}

func TestTryReadPIDFile(t *testing.T) {
	t.Parallel()

	t.Run("reads a recorded pid", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "box.pid")
		require.NoError(t, os.WriteFile(path, []byte("4242\n"), 0o644))
		pid, ok := tryReadPIDFile(path)
		assert.True(t, ok)
		assert.Equal(t, 4242, pid)
	})

	t.Run("missing file reports false", func(t *testing.T) {
		_, ok := tryReadPIDFile(filepath.Join(t.TempDir(), "absent.pid"))
		assert.False(t, ok)
	})

	t.Run("garbage and non-positive pids report false", func(t *testing.T) {
		for _, content := range []string{"not-a-pid", "", "0", "-3"} {
			path := filepath.Join(t.TempDir(), "box.pid")
			require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
			_, ok := tryReadPIDFile(path)
			assert.False(t, ok, content)
		}
	})
}
