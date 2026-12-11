package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Derrors/ohmynet/internal/agentd"
	"github.com/Derrors/ohmynet/internal/core/version"

	frpversion "github.com/fatedier/frp/pkg/util/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := strings.TrimSpace(os.Args[1])
	switch sub {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ohmynet-agent serve error: %v\n", err)
			os.Exit(1)
		}
	case "pair-code":
		if err := runPairCode(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ohmynet-agent pair-code error: %v\n", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		if err := runVersion(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ohmynet-agent version error: %v\n", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", sub)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: ohmynet-agent <command> [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  serve      Run the HTTPS-only ohmynet-agent daemon with embedded frps")
	fmt.Fprintln(os.Stderr, "  pair-code  Generate a new one-time pairing code (invalidates previous code)")
	fmt.Fprintln(os.Stderr, "  version    Print agent version, embedded frp version, and probe flag status")
}

type selfAddrList []netip.Addr

func (s *selfAddrList) String() string {
	parts := make([]string, 0, len(*s))
	for _, a := range *s {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, ",")
}

func (s *selfAddrList) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		addr, err := agentd.ParseSelfAddr(part)
		if err != nil {
			return err
		}
		*s = append(*s, addr)
	}
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var (
		dataDir             string
		listenAddr          string
		frpsBindAddr        string
		allowPrivateTargets bool
		selfAddrs           selfAddrList
	)
	fs.StringVar(&dataDir, "data", "./agent-data", "directory for agent state file (0700)")
	fs.StringVar(&listenAddr, "listen", "0.0.0.0:9443", "HTTPS TLS 1.3 listen address")
	fs.StringVar(&frpsBindAddr, "frps-bind-addr", "0.0.0.0", "bind address for embedded frps (not modifiable via API)")
	fs.BoolVar(&allowPrivateTargets, "allow-private-probe-targets", false, "TEST ONLY: allow probing private/loopback targets")
	fs.Var(&selfAddrs, "self-addr", "VPS own public IP address(es) to exclude from probes and expose in /v1/info (repeatable; required in Docker bridge deployments)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, err := agentd.NewServer(agentd.ServerConfig{
		DataDir:             dataDir,
		ListenAddr:          listenAddr,
		FRPSBindAddr:        frpsBindAddr,
		Version:             version.Version,
		AllowPrivateTargets: allowPrivateTargets,
		SelfAddrs:           selfAddrs,
		Logger:              logger,
	})
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}

	fmt.Printf("ohmynet-agent %s (frp %s) listening on https://%s\n", version.Version, frpversion.Full(), srv.Addr())
	fmt.Printf("SPKI_SHA256=%s\n", srv.SPKIFingerprint())
	if allowPrivateTargets {
		fmt.Printf("WARNING: allow_private_probe_targets=true (FOR ISOLATED TEST ENVIRONMENTS ONLY)\n")
	}
	if srv.InContainer() && !srv.SelfAddrConfigured() {
		fmt.Printf("WARNING: running in container without --self-addr; pass --self-addr <VPS_PUBLIC_IP> to prevent hairpin self-probing\n")
	}
	if code := srv.InitialPairCode(); code != "" {
		fmt.Printf("PAIR_CODE=%s\n", code)
		fmt.Printf("PAIR_CODE_EXPIRES_IN=15m\n")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	signal.Stop(sigCh)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Close(ctx)
}

func runPairCode(args []string) error {
	fs := flag.NewFlagSet("pair-code", flag.ContinueOnError)
	var dataDir string
	fs.StringVar(&dataDir, "data", "./agent-data", "directory for agent state file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	spki, code, exp, err := agentd.GenerateNewPairCode(dataDir, time.Now)
	if err != nil {
		return err
	}
	fmt.Printf("SPKI_SHA256=%s\n", spki)
	fmt.Printf("PAIR_CODE=%s\n", code)
	fmt.Printf("PAIR_CODE_EXPIRES_AT=%s\n", exp.UTC().Format(time.RFC3339))
	return nil
}

func runVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	var allowPrivateTargets bool
	fs.BoolVar(&allowPrivateTargets, "allow-private-probe-targets", false, "display private probe target flag status")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Printf("ohmynet-agent version=%s commit=%s build_time=%s frp=%s allow_private_probe_targets=%t\n",
		version.Version, version.Commit, version.BuildTime, frpversion.Full(), allowPrivateTargets)
	return nil
}
