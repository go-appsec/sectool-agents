package bringup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// In-box sectool defaults.
const (
	DefaultSectoolBin        = "/usr/local/bin/sectool"
	DefaultSectoolConfigPath = "/lab/sectool.json"
	DefaultSectoolLogPath    = "/lab/sectool-mcp.log"
	DefaultSectoolFlowsDir   = "/lab/flows"
	DefaultSectoolMCPPort    = 8877
	DefaultSectoolProxyPort  = 8878
	DefaultSectoolWorkflow   = "multi"

	// sectoolStartWait bounds the launch verification poll and
	// sectoolStopWait bounds the stale-process stop before a launch.
	sectoolStartWait = 10 * time.Second
	sectoolStopWait  = 10 * time.Second
)

// SectoolConfig is the in-box sectool MCP wiring.
type SectoolConfig struct {
	Bin        string // in-box binary path
	ConfigPath string // in-box config file written by the controller
	MCPPort    int    // in-box MCP listener port
	ProxyPort  int    // in-box proxy listener port
	Workflow   string // sectool workflow flag
	LogPath    string // in-box log, pulled to evidence/sectool.log
	FlowsDir   string // in-box flow storage, pulled to evidence/flows
}

// withDefaults returns the config with defaults filled.
func (c SectoolConfig) withDefaults() SectoolConfig {
	out := c
	if out.Bin == "" {
		out.Bin = DefaultSectoolBin
	}
	if out.ConfigPath == "" {
		out.ConfigPath = DefaultSectoolConfigPath
	}
	if out.MCPPort == 0 {
		out.MCPPort = DefaultSectoolMCPPort
	}
	if out.ProxyPort == 0 {
		out.ProxyPort = DefaultSectoolProxyPort
	}
	if out.Workflow == "" {
		out.Workflow = DefaultSectoolWorkflow
	}
	if out.LogPath == "" {
		out.LogPath = DefaultSectoolLogPath
	}
	if out.FlowsDir == "" {
		out.FlowsDir = DefaultSectoolFlowsDir
	}
	return out
}

// DefaultSectoolConfig returns the standard in-box sectool wiring.
func DefaultSectoolConfig() SectoolConfig {
	return SectoolConfig{}.withDefaults()
}

// sectoolConfigFile is the JSON shape of the in-box config.
type sectoolConfigFile struct {
	InteractshServerURL string `json:"interactsh_server_url,omitempty"`
	MCPPort             int    `json:"mcp_port"`
	ProxyPort           int    `json:"proxy_port"`
}

// RenderSectoolConfig renders the in-box config JSON. interactshURL is
// empty under public OAST mode, leaving sectool's default.
func RenderSectoolConfig(cfg SectoolConfig, interactshURL string) ([]byte, error) {
	out, err := json.Marshal(sectoolConfigFile{
		InteractshServerURL: interactshURL,
		MCPPort:             cfg.MCPPort,
		ProxyPort:           cfg.ProxyPort,
	})
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// stepResolverOAST stands up the resolver, the in-box OAST server, and
// sectool. The docker networks already exist
// by the time this runs, so the bridge gateway IPs are known.
func (e *Executor) stepResolverOAST(ctx context.Context, log *stepLog) (string, error) {
	// Container DNS goes to the bridge gateway IPs where dnsmasq listens
	daemon, err := oast.DaemonDNS(e.gateways)
	if err != nil {
		return "", err
	}
	if err := e.writeGuestFile(ctx, log, "/etc/docker/daemon.json", daemon, 0o644); err != nil {
		return "", err
	}
	if _, err := e.runSudo(ctx, log, "systemctl restart docker"); err != nil {
		return "", err
	}

	// Resolver config, written before the stub zone is known and
	// rewritten once the OAST server IP resolves.
	resolver := oast.ResolverConfig{ListenAddrs: e.gateways, Upstream: oast.SlirpDNS}
	conf, err := resolver.Render()
	if err != nil {
		return "", err
	}
	if err := e.writeGuestFile(ctx, log, oast.DnsmasqConfPath, []byte(conf), 0o644); err != nil {
		return "", err
	}
	if _, err := e.runSudo(ctx, log, "systemctl restart dnsmasq"); err != nil {
		return "", err
	}

	detail := "dnsmasq and dockerd dns on " + strings.Join(e.gateways, ",")

	var interactshURL string
	if e.OAST.InBox {
		ip, err := e.launchOAST(ctx, log)
		if err != nil {
			return "", err
		}
		e.oastIP = ip
		resolver.OASTDomain = e.OAST.Domain
		resolver.OASTIP = ip
		conf, err = resolver.Render()
		if err != nil {
			return "", err
		}
		if err := e.writeGuestFile(ctx, log, oast.DnsmasqConfPath, []byte(conf), 0o644); err != nil {
			return "", err
		}
		if _, err := e.runSudo(ctx, log, "systemctl restart dnsmasq"); err != nil {
			return "", err
		}
		interactshURL = e.OAST.InteractshURL(ip)
		detail = fmt.Sprintf("oast at %s, dnsmasq stub %s", ip, e.OAST.Domain)
	}

	// sectool config and launch, with interactsh_server_url pointing at
	// the in-box server.
	config, err := RenderSectoolConfig(e.Sectool, interactshURL)
	if err != nil {
		return "", err
	}
	if err := e.writeGuestFile(ctx, log, e.Sectool.ConfigPath, config, 0o644); err != nil {
		return "", err
	}
	if err := e.launchSectool(ctx, log); err != nil {
		return "", err
	}
	return detail, nil
}

// launchOAST imports the pushed interactsh-srv binary as an image,
// starts the server, and health-checks its registration endpoint.
func (e *Executor) launchOAST(ctx context.Context, log *stepLog) (string, error) {
	libs, err := e.oastSharedObjects(ctx, log)
	if err != nil {
		return "", err
	}
	if _, err := e.runSudo(ctx, log, e.OAST.ImportCommand(libs)); err != nil {
		return "", err
	}
	// Remove any stale container left by a failed start
	if _, err := e.runSudo(ctx, log, "docker rm -f "+shellx.Quote(e.OAST.Container)+" 2>/dev/null || true"); err != nil {
		return "", err
	}
	if _, err := e.runSudo(ctx, log, e.OAST.RunCommand(oast.SlirpGuestIP)); err != nil {
		return "", err
	}
	for _, cmd := range e.OAST.ConnectCommands() {
		if _, err := e.runSudo(ctx, log, cmd); err != nil {
			return "", err
		}
	}

	res, err := e.runSudo(ctx, log, e.OAST.InspectIPsCommand())
	if err != nil {
		return "", err
	}
	ips := oast.ParseNetworkIPs(res.Stdout)
	if len(ips) == 0 {
		// An exited container leaves no network IPs: surface its logs
		// instead of the cryptic empty-map error.
		logs, logErr := e.runSudo(ctx, log, "docker logs "+shellx.Quote(e.OAST.Container)+" 2>&1 | tail -5")
		detail := strings.TrimSpace(logs.Stdout)
		if logErr != nil || detail == "" {
			detail = "no container logs"
		}
		return "", fmt.Errorf("oast container %s is not running (crashed at start): %s", e.OAST.Container, detail)
	}
	ip, err := oast.ResolveIP(e.OAST, ips)
	if err != nil {
		return "", err
	}

	if err := e.waitRegistration(ctx, log, ip); err != nil {
		return "", err
	}
	return ip, nil
}

// oastSharedObjects lists the pushed interactsh-srv's shared objects in
// the box so the base-layer-free import can carry them. ldd exits zero
// for a static binary too, printing no paths.
func (e *Executor) oastSharedObjects(ctx context.Context, log *stepLog) ([]string, error) {
	res, err := e.runSudo(ctx, log, e.OAST.LddCommand())
	if err != nil {
		return nil, err
	}
	return oast.ParseLddPaths(res.Stdout), nil
}

// waitRegistration polls the registration endpoint until it accepts
// connections.
func (e *Executor) waitRegistration(ctx context.Context, log *stepLog, ip string) error {
	wait := e.OASTWait
	if wait <= 0 {
		wait = DefaultOASTWait
	}
	deadline := time.Now().Add(wait)
	probe := e.OAST.RegistrationProbeCommand(ip)
	var lastErr error
	for {
		_, err := e.run(ctx, log, probe)
		if err == nil {
			log.printf("oast registration endpoint live at %s:%d\n", ip, e.OAST.HTTPPort)
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("oast registration endpoint at %s:%d never came up: %w",
				ip, e.OAST.HTTPPort, lastErr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.PollInterval):
		}
	}
}

// launchSectool stops any sectool a previous same-box replay left behind,
// starts the in-box MCP server under nohup with its output to the in-box
// log, then verifies the process is alive. The stale process must be gone
// before the launch, or it would satisfy the liveness probe and mask a
// dead new launch.
func (e *Executor) launchSectool(ctx context.Context, log *stepLog) error {
	if _, err := e.run(ctx, log, "pkill -x sectool 2>/dev/null || true"); err != nil {
		return err
	}
	if err := e.waitSectoolGone(ctx, log); err != nil {
		return err
	}
	if _, err := e.run(ctx, log, fmt.Sprintf(
		"nohup %s mcp --config %s --workflow=%s >>%s 2>&1 &",
		e.Sectool.Bin, e.Sectool.ConfigPath, e.Sectool.Workflow, e.Sectool.LogPath)); err != nil {
		return err
	}
	return e.waitSectoolUp(ctx, log)
}

// waitSectoolGone polls until no sectool process remains.
func (e *Executor) waitSectoolGone(ctx context.Context, log *stepLog) error {
	deadline := time.Now().Add(sectoolStopWait)
	for {
		if _, err := e.run(ctx, log, "pgrep -x sectool"); err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return errors.New("stale sectool mcp did not stop")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.PollInterval):
		}
	}
}

// waitSectoolUp polls until a sectool process is alive.
func (e *Executor) waitSectoolUp(ctx context.Context, log *stepLog) error {
	deadline := time.Now().Add(sectoolStartWait)
	for {
		_, err := e.run(ctx, log, "pgrep -x sectool")
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("sectool mcp did not start: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.PollInterval):
		}
	}
}
