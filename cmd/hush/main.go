// Command hush is the CLI client for the hush-hush secret store.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const usage = `hush — CLI for the hush-hush secret store.

Usage:
  hush <command> [flags]

Commands:
  login    Save URL + token to the local config (0600)
  health   Verify the server is reachable and the token works
  help     Show this message

Global flags (accepted by network commands):
  --url    Server base URL  (overrides config / HUSH_URL)
  --token  Bearer token     (overrides config / HUSH_TOKEN)

Config resolution: flag > env (HUSH_URL/HUSH_TOKEN) > config file.
Config file: $HUSH_CONFIG_DIR/config.json, else the OS user config dir
under hush/config.json (e.g. ~/.config/hush/config.json on Linux).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "login":
		err = cmdLogin(args)
	case "health":
		err = cmdHealth(ctx, args)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	url := fs.String("url", "", "Server base URL (required)")
	token := fs.String("token", "", "Bearer token (required)")
	_ = fs.Parse(args)
	if *url == "" || *token == "" {
		return fmt.Errorf("login: --url and --token are required")
	}
	if err := saveConfigFile(Config{URL: *url, Token: *token}); err != nil {
		return err
	}
	p, _ := configPath()
	fmt.Printf("config saved to %s (mode 0600)\n", p)
	return nil
}

func cmdHealth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("health", flag.ExitOnError)
	flagURL := fs.String("url", "", "Server base URL (overrides config / HUSH_URL)")
	flagToken := fs.String("token", "", "Bearer token (overrides config / HUSH_TOKEN)")
	_ = fs.Parse(args)

	cfg, err := resolveConfig(*flagURL, *flagToken)
	if err != nil {
		return err
	}
	if cfg.URL == "" {
		return fmt.Errorf("no URL configured (set via --url, HUSH_URL, or 'hush login')")
	}

	c := newClient(cfg.URL, cfg.Token)
	if err := c.Health(ctx); err != nil {
		return fmt.Errorf("reachability check failed: %w", err)
	}
	fmt.Printf("%s: reachable\n", cfg.URL)

	if cfg.Token == "" {
		fmt.Println("auth: skipped (no token configured)")
		return nil
	}
	if err := c.AuthCheck(ctx); err != nil {
		return fmt.Errorf("auth check failed: %w", err)
	}
	fmt.Println("auth: ok")
	return nil
}
