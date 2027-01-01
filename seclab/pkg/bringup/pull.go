package bringup

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// stepPullImages gathers every image the rest of the replay needs while
// the network is still warm: the resolved compose images plus the
// labdef vantage images. The box image store lives on the per-run data
// disk, so a recreated box starts empty and the later steps run with
// --pull never. Under pre-run nothing may be pulled: every image is
// seeded from the host docker daemon instead (docker save, push, docker
// load), so the box uses no network. In the pulling modes a failed pull
// falls back to the host seed for that image, so a locally built image
// such as seclab/toolkit:latest, which exists in no registry, works
// without the labdef having to ask for pre-run.
func (e *Executor) stepPullImages(ctx context.Context, log *stepLog) (string, error) {
	cfg, err := e.resolveComposeConfig(ctx, log)
	if err != nil {
		return "", err
	}
	images := bulk.SliceToSetBy(func(s composeServiceConfig) string { return s.Image },
		bulk.MapValuesSlice(cfg.Services))
	bulk.SliceIntoSetBy(images, func(v labdef.Vantage) string { return v.Image },
		bulk.MapValuesSlice(e.Def.Vantages))
	delete(images, "") // unset image fields
	sorted := slices.Sorted(maps.Keys(images))
	if e.Policy.Mode == labdef.NetPreRun {
		return e.seedImagesFromHost(ctx, log, sorted)
	}
	var seeded []string
	for _, image := range sorted {
		// One inspect-or-pull per distinct image: present images never
		// touch the registry, missing ones pull, and a pull that fails
		// (no registry copy, no egress) seeds from the host daemon.
		if _, err := e.runSudo(ctx, log, "docker image inspect "+shellx.Quote(image)+" >/dev/null 2>&1 || docker pull "+shellx.Quote(image)); err != nil {
			e.logf("pull %s: %v; seeding from the host docker daemon", image, err)
			if _, serr := e.seedImagesFromHost(ctx, log, []string{image}); serr != nil {
				return "", fmt.Errorf("%w; host seed fallback: %w", err, serr)
			}
			seeded = append(seeded, image)
		}
	}
	if len(seeded) > 0 {
		return fmt.Sprintf("%d images, %d seeded from host", len(images), len(seeded)), nil
	}
	return fmt.Sprintf("%d images", len(images)), nil
}

// guestSeedDir is the in-box staging directory image seeds push through.
// It is bind-mounted from guestSeedDataDir on the /var/lib/docker data
// disk: image tars are gigabyte-scale and would overflow the small
// golden-image root fs under /home, and the SFTP user cannot traverse
// docker's 0710 data directory directly.
const guestSeedDir = "/home/seclab/.seclab/stage"

// guestSeedDataDir is the data-disk directory bound at guestSeedDir.
const guestSeedDataDir = "/var/lib/docker/.seclab-stage"

// seedImagesFromHost copies every missing image from the host docker
// daemon into the box: docker save on the host, the tar pushed over
// SFTP, docker load in the box. No network is used inside the box.
func (e *Executor) seedImagesFromHost(ctx context.Context, log *stepLog, images []string) (string, error) {
	if len(images) == 0 {
		return "seeded 0 images", nil
	}
	// Both directories are seclab-owned: the bind mount's visible root
	// is the source inode, so the source must be writable too.
	if _, err := e.runSudo(ctx, log, "mkdir -p "+guestSeedDataDir+" && chown seclab:seclab "+guestSeedDataDir+" && chmod 700 "+guestSeedDataDir+
		" && mkdir -p "+guestSeedDir+" && chown seclab:seclab "+guestSeedDir+" && chmod 700 "+guestSeedDir+
		" && (mountpoint -q "+guestSeedDir+" || mount --bind "+guestSeedDataDir+" "+guestSeedDir+")"); err != nil {
		return "", fmt.Errorf("stage dir: %w", err)
	}
	var seeded int
	for _, image := range images {
		res, err := e.Box.ExecSudo(ctx, "docker image inspect "+shellx.Quote(image)+" >/dev/null 2>&1")
		if err == nil && !res.Failed() {
			continue
		}
		if e.DockerSave == nil {
			return "", errors.New("host docker save is not wired")
		}
		tmp, err := os.CreateTemp(e.State.Dir(), "seed-*.tar")
		if err != nil {
			return "", err
		}
		hostTar := tmp.Name()
		if err := tmp.Close(); err != nil {
			_ = os.Remove(hostTar)
			return "", err
		}
		defer func() { _ = os.Remove(hostTar) }()
		if err := e.DockerSave(ctx, image, hostTar); err != nil {
			e.logf("host docker save %s: %v", image, err)
			return "", fmt.Errorf("image %s is in neither the registry nor the host docker daemon; docker pull or build it once on the host", image)
		}
		guestTar := guestSeedDir + "/" + seedTarName(image)
		if err := e.Box.PushFile(ctx, hostTar, guestTar, 0o644); err != nil {
			return "", fmt.Errorf("push %s: %w", guestTar, err)
		}
		// docker load detects the gzip layer, so one command covers
		// compressed and plain archives.
		if _, err := e.runSudo(ctx, log, "docker load -i "+shellx.Quote(guestTar)+" && rm -f "+shellx.Quote(guestTar)); err != nil {
			return "", err
		}
		seeded++
		log.printf("seeded %s from the host daemon\n", image)
	}
	return fmt.Sprintf("seeded %d images", seeded), nil
}

// seedTarName sanitizes an image reference into a safe archive name.
// DockerSave writes a gzip-compressed archive, hence the .tar.gz.
func seedTarName(image string) string {
	var b strings.Builder
	for _, r := range image {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	return b.String() + ".tar.gz"
}
