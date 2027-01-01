// Command auto is the A.U.T.O hub (Autonomous Upkeep & Troubleshooting Officer).
//
//	auto serve            run the hub (the container's default)
//	auto passwd           set Wizard's password (reads it from stdin)
//	auto code [stick]     make a join code (or a USB stick key) and print it
//	auto dockergate       the cut-down Docker socket (the image runs it as root)
//
// With AUTO_LOCAL_AGENT=<agent.yaml>, serve also runs this machine's own agent
// (/auto-agent) as a child process, so Unraid needs only one A.U.T.O container
// (plus the Docker socket proxy).
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wizard815/auto/internal/dockergate"
	"github.com/wizard815/auto/internal/gateway"
	"github.com/wizard815/auto/internal/hub"
	"github.com/wizard815/auto/internal/hub/brain"
	"github.com/wizard815/auto/internal/hub/db"
	"github.com/wizard815/auto/internal/rules"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if cmd == "dockergate" {
		// The image's entrypoint runs this as root, next to the hub and agent.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := dockergate.Serve(ctx, env("AUTO_GATE_ADDR", "127.0.0.1:2375"), env("AUTO_GATE_SOCKET", "/var/run/docker.sock"), dockergate.AgentRules, slog.Default()); err != nil {
			log.Fatal(err)
		}
		return
	}
	data := env("AUTO_DATA", "/data")
	d, err := db.Open(filepath.Join(data, "auto.db"))
	if err != nil {
		log.Fatalf("can't open the database in %s: %v", data, err)
	}
	h := newHub(d)
	ctx := context.Background()
	switch cmd {
	case "serve":
		if err := h.LoadModelCalls(ctx, strings.EqualFold(env("AUTO_MODEL_CALLS", ""), "off")); err != nil {
			log.Fatal(err)
		}
		if !h.ModelCallsOn() {
			log.Print("model calls are switched off (Model calls switch on the page)")
		}
		serve(h)
	case "passwd":
		fmt.Fprint(os.Stderr, "New password for "+h.Set.Owner+" (12 characters or more): ")
		pw, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if _, err := h.Auth.SetPassword(ctx, h.Set.Owner, strings.TrimRight(pw, "\r\n")); err != nil {
			log.Fatal(err)
		}
		fmt.Fprintln(os.Stderr, "Done. Every old session is signed out.")
	case "code":
		kind := "once"
		if len(os.Args) > 2 && os.Args[2] == "stick" {
			kind = "stick"
		}
		code, err := h.NewCode(ctx, kind, "from the command line")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(code)
	default:
		fmt.Fprintln(os.Stderr, "usage: auto [serve|passwd|code [stick]]")
		os.Exit(2)
	}
}

func newHub(d *db.DB) *hub.Hub {
	b := &brain.Brain{
		Models:   &brain.Models{URL: env("AUTO_ARGOS_URL", ""), APIKey: env("AUTO_ARGOS_KEY", ""), Timeout: 3 * time.Minute, Switch: &brain.Switch{}},
		Decide:   env("AUTO_DECIDE_MODEL", "auto-decide"),
		Chat:     env("AUTO_CHAT_MODEL", "auto-chat"),
		Fallback: env("AUTO_FALLBACK_MODEL", "auto-fallback"),
	}
	if c, err := strconv.ParseFloat(env("AUTO_MIN_CONFIDENCE", "0.6"), 64); err == nil {
		b.MinConfidence = c
	}
	days, _ := strconv.Atoi(env("AUTO_SAMPLE_DAYS", "90"))
	pub := env("AUTO_PUBLIC_URL", "")
	s := hub.Settings{
		Owner: env("AUTO_OWNER", "wizard"), ReadToken: env("AUTO_READ_TOKEN", ""), MCPToken: env("AUTO_MCP_TOKEN", ""),
		PublicURL: pub, LANURL: env("AUTO_LAN_URL", ""), SampleDays: days,
		Overseer: hub.Overseer{URL: env("AUTO_OVERSEER_URL", ""), Token: env("AUTO_OVERSEER_TOKEN", ""), ReadToken: env("AUTO_OVERSEER_READ_TOKEN", "")},
		Ntfy:     hub.Ntfy{URL: env("AUTO_NTFY_URL", ""), Token: env("AUTO_NTFY_TOKEN", "")},
		Dist:     env("AUTO_DIST", "/dist"),
		Secure:   env("AUTO_SECURE_COOKIE", boolStr(strings.HasPrefix(pub, "https://") && env("AUTO_LAN_URL", "") == "")) == "1",
		Limits:   rules.Limits{},
		Map: hub.MapSettings{File: env("AUTO_MAP_FILE", ""), Token: env("AUTO_MAP_TOKEN", ""),
			Frame: strings.Fields(strings.ReplaceAll(env("AUTO_MAP_FRAME", ""), ",", " ")),
			Titan: &gateway.Client{BaseURL: env("AUTO_TITAN_URL", ""), Key: env("AUTO_TITAN_KEY", ""), HTTP: &http.Client{Timeout: 20 * time.Second}}},
	}
	s.Map.EngineURL = strings.TrimSuffix(strings.TrimRight(b.Models.URL, "/"), "/v1")
	s.Map.EngineKey = b.Models.APIKey
	h := hub.New(d, b, s, log.New(os.Stderr, "auto ", log.LstdFlags))
	h.Screen.ArgosURL = env("AUTO_SCREEN_ARGOS_URL", strings.TrimSuffix(strings.TrimRight(b.Models.URL, "/"), "/v1"))
	h.Screen.ArgosKey = b.Models.APIKey
	h.Screen.WorkshopURL, h.Screen.WorkshopKey = env("AUTO_WORKSHOP_URL", ""), env("AUTO_WORKSHOP_READ_TOKEN", "")
	h.Screen.Nodes, h.Screen.Aliases = hub.ParseScreenNames(env("AUTO_SCREEN_NODES", ""), env("AUTO_SCREEN_ALIASES", ""))
	keys, err := gateway.KeysFromEnv("AUTO")
	if err != nil {
		log.Fatalf("run gateway: %v", err)
	}
	h.Gateway = gateway.New(gateway.Options{App: "auto"}, keys, &hub.GatewayBackend{H: h})
	return h
}

// syslogKey is the key for user-name pseudonyms in firewall logs, made
// once and kept in the hub's database so a name maps the same way for years.
func syslogKey(ctx context.Context, h *hub.Hub) []byte {
	if v, ok, err := h.DB.Setting(ctx, "syslog_key"); err == nil && ok {
		if k, err := hex.DecodeString(v); err == nil && len(k) == 32 {
			return k
		}
	}
	k := make([]byte, 32)
	rand.Read(k)
	if err := h.DB.SetSetting(ctx, "syslog_key", hex.EncodeToString(k)); err != nil {
		log.Printf("syslog key: %v", err)
	}
	return k
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func serve(h *hub.Hub) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if h.DB.CountUsers(ctx) == 0 {
		pw := os.Getenv("AUTO_FIRST_PASSWORD")
		if pw == "" {
			log.Fatal("No account yet. Set AUTO_FIRST_PASSWORD (12+ characters) for the first start, or run `auto passwd`.")
		}
		if _, err := h.Auth.SetPassword(ctx, h.Set.Owner, pw); err != nil {
			log.Fatalf("AUTO_FIRST_PASSWORD: %v", err)
		}
		log.Printf("made the %s account; you can remove AUTO_FIRST_PASSWORD now", h.Set.Owner)
	}
	if h.Brain.Models.URL == "" {
		log.Printf("AUTO_ARGOS_URL isn't set: problems go straight to the page, no models")
	}
	if addr := env("AUTO_SYSLOG_ADDR", ""); addr != "" {
		// Sophos firewalls' syslog (docs/sophos.md).
		from, err := hub.ParseSyslogFrom(env("AUTO_SYSLOG_FROM", ""))
		if err != nil {
			log.Fatal(err)
		}
		h.Syslog = &hub.Syslog{Addr: addr, From: from, Key: syslogKey(ctx, h)}
		go func() {
			if err := h.Syslog.Serve(ctx, log.Printf); err != nil {
				log.Printf("syslog: %v", err)
			}
		}()
		log.Printf("syslog for %s on %s (udp and tcp)", strings.Join(h.Syslog.Names(), ", "), addr)
	}
	h.Start(ctx)
	if cfg := env("AUTO_LOCAL_AGENT", ""); cfg != "" {
		// The Unraid box's own agent, in this container (docker-compose.yml).
		a := &localAgent{Bin: env("AUTO_LOCAL_AGENT_BIN", "/auto-agent"), Config: cfg, Pause: 30 * time.Second, Log: log.Default()}
		go a.run(ctx)
	}
	addr := env("AUTO_ADDR", ":8140")
	srv := &http.Server{Addr: addr, Handler: h.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		h.Gateway.Shutdown()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("A.U.T.O hub on %s", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
