package box

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunDoctor(t *testing.T) {
	t.Parallel()

	results := RunDoctor(DoctorOptions{})
	require.Len(t, results, 9)

	byName := make(map[string]DoctorResult, len(results))
	for _, r := range results {
		byName[r.Check] = r
	}

	// This environment decides what passes. Assert the check set is
	// stable and errors name the missing item.
	assert.Contains(t, byName, "kvm")
	assert.Contains(t, byName, "qemu-"+HostArch())
	assert.Contains(t, byName, "qemu-img")
	assert.Contains(t, byName, "iso-tool")
	assert.Contains(t, byName, "host-arch-supported")
	assert.Contains(t, byName, "sectool")
	assert.Contains(t, byName, "interactsh-srv")
	// Host docker and the toolkit are advisory: present either way, never
	// a hard gate.
	for _, name := range []string{"docker", "toolkit-image"} {
		assert.True(t, byName[name].Advisory, name)
	}
	if err := byName["toolkit-image"].Err; err != nil && !byName["docker"].OK() {
		assert.Contains(t, err.Error(), "skipped")
	}

	if err := byName["kvm"].Err; err != nil {
		assert.Contains(t, err.Error(), "/dev/kvm")
	}
}

func TestDoctorResultOK(t *testing.T) {
	t.Parallel()

	assert.True(t, DoctorResult{Check: "x"}.OK())
	assert.False(t, DoctorResult{Check: "x", Err: assert.AnError}.OK())
}

func TestCheckBaseImagePinned(t *testing.T) {
	t.Parallel()

	require.NoError(t, checkBaseImagePinned("amd64"))
	require.Error(t, checkBaseImagePinned("arm64"))
	require.Error(t, checkBaseImagePinned("mips"))
}

func TestCheckHostDocker(t *testing.T) {
	t.Parallel()

	found := func(string) (string, error) { return "/usr/bin/docker", nil }
	missing := func(string) (string, error) { return "", assert.AnError }

	t.Run("missing binary", func(t *testing.T) {
		err := checkHostDocker(missing, func(string) error { return nil })
		require.Error(t, err)
		assert.Contains(t, err.Error(), "docker not found on PATH")
	})

	t.Run("daemon unreachable", func(t *testing.T) {
		err := checkHostDocker(found, func(string) error { return errors.New("cannot connect") })
		require.Error(t, err)
		assert.Contains(t, err.Error(), "daemon unreachable")
		assert.Contains(t, err.Error(), "cannot connect")
	})

	t.Run("ready", func(t *testing.T) {
		assert.NoError(t, checkHostDocker(found, func(bin string) error {
			assert.Equal(t, "/usr/bin/docker", bin)
			return nil
		}))
	})
}

func TestCheckToolkitImage(t *testing.T) {
	t.Parallel()

	t.Run("skipped without docker", func(t *testing.T) {
		err := checkToolkitImage(errors.New("no docker"), func(string) error { return nil })
		require.Error(t, err)
		assert.Contains(t, err.Error(), "skipped")
	})

	t.Run("missing image names the build", func(t *testing.T) {
		var inspected string
		err := checkToolkitImage(nil, func(image string) error {
			inspected = image
			return errors.New("no such image")
		})
		require.Error(t, err)
		assert.Equal(t, ToolkitImage, inspected)
		assert.Contains(t, err.Error(), "docker build -t "+ToolkitImage)
	})

	t.Run("present", func(t *testing.T) {
		assert.NoError(t, checkToolkitImage(nil, func(string) error { return nil }))
	})
}
