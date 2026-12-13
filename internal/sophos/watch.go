package sophos

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// Config is one firewall in agent.yaml's `sophos:` list. Give it the XML
// API, SNMP, both, or neither (logs only: the hub's syslog findings then
// show up on this machine).
type Config struct {
	Name        string        `yaml:"name"`         // shows up as plugin sophos-<name>, and must match AUTO_SYSLOG_FROM on the hub
	URL         string        `yaml:"url"`          // https://<firewall>:4444
	User        string        `yaml:"user"`         // a read-only API user
	PasswordEnv string        `yaml:"password_env"` // the env var with its password
	TLSSHA256   string        `yaml:"tls_sha256"`   // the firewall's certificate fingerprint (it is self-signed)
	CAFile      string        `yaml:"ca_file"`      // or a CA that signed it
	SNMP        *SNMPConfig   `yaml:"snmp"`
	WAN         []string      `yaml:"wan"`      // ports to treat as internet links; default: the API's WAN zone
	Services    []string      `yaml:"services"` // must be running; default network, database, garner, dns, ips
	Every       time.Duration `yaml:"every"`    // default 5m
	Limits      HealthLimits  `yaml:"limits"`
}

// HealthLimits: warn above these. Zero means the default.
type HealthLimits struct {
	MemPct     float64 `yaml:"mem_pct"`     // 90
	DiskPct    float64 `yaml:"disk_pct"`    // 85
	SwapPct    float64 `yaml:"swap_pct"`    // 60
	TempC      float64 `yaml:"temp_c"`      // 85
	LicenceDay int     `yaml:"licence_day"` // 30: warn this many days before a subscription ends
}

func (l HealthLimits) fill() HealthLimits {
	def := func(v *float64, d float64) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MemPct, 90)
	def(&l.DiskPct, 85)
	def(&l.SwapPct, 60)
	def(&l.TempC, 85)
	if l.LicenceDay <= 0 {
		l.LicenceDay = 30
	}
	return l
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)

var DefaultServices = []string{"network", "database", "garner", "dns", "ips"}

// Check says what's wrong with the config, in plain words.
func (c Config) Check() []string {
	var p []string
	if !nameRe.MatchString(c.Name) {
		p = append(p, "sophos: name "+fmt.Sprintf("%q", c.Name)+" must be lower-case letters, digits, - or _")
	}
	if c.URL != "" {
		if !strings.HasPrefix(c.URL, "https://") {
			p = append(p, "sophos "+c.Name+": url must start with https:// (the web admin port, usually 4444)")
		}
		if c.User == "" || c.PasswordEnv == "" {
			p = append(p, "sophos "+c.Name+": url needs user and password_env (the name of an env var, never the password)")
		}
		if c.TLSSHA256 == "" && c.CAFile == "" {
			p = append(p, "sophos "+c.Name+": set tls_sha256 to the firewall certificate's fingerprint (see docs/sophos.md), or ca_file")
		}
	}
	for _, s := range c.Services {
		if !known(s) {
			p = append(p, "sophos "+c.Name+": service "+s+" isn't one of "+strings.Join(services[1:], ", "))
		}
	}
	return p
}

func known(s string) bool {
	for _, k := range services[1:] {
		if k == s {
			return true
		}
	}
	return false
}

// HTTPClient is a client that trusts only the firewall's certificate.
func (c Config) HTTPClient() (*http.Client, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case c.TLSSHA256 != "":
		want := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(c.TLSSHA256))
		if len(want) != 64 {
			return nil, errors.New("sophos " + c.Name + ": tls_sha256 must be the 64 hex digits of a SHA-256 fingerprint")
		}
		// The pin is the check; the name on a self-signed certificate never matches.
		t.InsecureSkipVerify = true
		t.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the firewall sent no certificate")
			}
			got := sha256.Sum256(raw[0])
			if hex.EncodeToString(got[:]) != want {
				return fmt.Errorf("the firewall's certificate changed (sha256 %s); if you renewed it, update tls_sha256", hex.EncodeToString(got[:]))
			}
			return nil
		}
	case c.CAFile != "":
		b, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("sophos " + c.Name + ": ca_file has no PEM certificate")
		}
		t.RootCAs = pool
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: t, Proxy: nil}}, nil
}

// Prober looks at one firewall and remembers the last answer for Every.
type Prober struct {
	Cfg    Config
	Getenv func(string) string
	// Dial opens SNMP; nil uses Cfg.SNMP.Dial. Tests and the demo swap it.
	Dial func() (SNMP, error)
	HTTP *http.Client // nil: Cfg.HTTPClient()
	Now  func() time.Time

	mu   sync.Mutex
	last report.Plugin
}

func (p *Prober) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// Result returns the last look, taking a new one when it's due.
func (p *Prober) Result(ctx context.Context) report.Plugin {
	every := p.Cfg.Every
	if every <= 0 {
		every = 5 * time.Minute
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.last.At.IsZero() && p.now().Sub(p.last.At) < every && !unreachable(p.last) {
		return p.last
	}
	p.last = p.Look(ctx)
	return p.last
}

// unreachable says the last look couldn't reach the API or SNMP. Such a
// look isn't kept: the next round looks again, so "sustain 2" means two
// failed looks in a row, not one failed look repeated from the cache.
func unreachable(r report.Plugin) bool {
	for _, f := range r.Problems {
		if f.Key == "down" || f.Key == "api" || f.Key == "snmp" {
			return true
		}
	}
	return false
}

// Look reads the firewall now.
func (p *Prober) Look(ctx context.Context) report.Plugin {
	c := p.Cfg
	lim := c.Limits.fill()
	getenv := p.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	now := p.now()
	out := report.Plugin{Name: "sophos-" + c.Name, Metrics: map[string]float64{}, At: now.UTC()}
	add := func(f report.Finding) {
		f.Summary = c.Name + ": " + f.Summary
		if f.Sustain == 0 {
			f.Sustain = 1
		}
		out.Problems = append(out.Problems, f)
	}
	if c.URL == "" && c.SNMP == nil {
		// Logs only: the hub's syslog findings ride on this plugin.
		out.Metrics["logs_only"] = 1
		return out
	}
	var apiErr, snmpErr error
	var ifaces []Record
	wan := map[string]bool{}
	for _, w := range c.WAN {
		wan[strings.ToLower(w)] = true
	}

	if c.URL != "" {
		hc := p.HTTP
		if hc == nil {
			hc, apiErr = c.HTTPClient()
		}
		if apiErr == nil && getenv(c.PasswordEnv) == "" {
			apiErr = fmt.Errorf("%s is empty in the agent's environment: set it to the API user's password", c.PasswordEnv)
		}
		if apiErr == nil {
			api := &API{URL: c.URL, User: c.User, Password: getenv(c.PasswordEnv), HTTP: hc}
			var ver string
			ifaces, ver, apiErr = api.Get(ctx, "Interface")
			if apiErr == nil {
				out.Metrics["api_up"] = 1
				_ = ver
				for _, r := range ifaces {
					hw := strings.ToLower(first(r["Hardware"], r["Name"]))
					if len(c.WAN) == 0 && strings.EqualFold(r["NetworkZone"], "WAN") {
						wan[hw] = true
					}
				}
				if bk, _, err := api.Get(ctx, "BackupRestore"); err == nil && len(bk) > 0 {
					mode, freq := bk[0]["ScheduleBackup/BackupMode"], bk[0]["ScheduleBackup/BackupFrequency"]
					if freq == "" || strings.EqualFold(freq, "Never") || strings.EqualFold(mode, "None") || mode == "" {
						add(report.Finding{Key: "backup", Check: "firewall", Severity: report.Info,
							Summary:  "the firewall has no scheduled config backup",
							Evidence: "Backup & firmware > Backup & restore: pick Local, FTP or Email and a frequency, so a dead disk doesn't take the rules with it."})
					}
				}
			} else {
				out.Metrics["api_up"] = 0
			}
		}
	}

	var h *Health
	if c.SNMP != nil {
		dial := p.Dial
		if dial == nil {
			dial = func() (SNMP, error) { return c.SNMP.Dial(getenv, 5*time.Second) }
		}
		var s SNMP
		s, snmpErr = dial()
		if snmpErr == nil {
			var hh Health
			hh, snmpErr = ReadHealth(s)
			Close(s)
			if snmpErr == nil {
				h = &hh
			}
		}
		out.Metrics["snmp_up"] = b2f(snmpErr == nil)
	}

	switch {
	case (c.URL == "" || apiErr != nil) && (c.SNMP == nil || snmpErr != nil):
		ev := []string{}
		if apiErr != nil {
			ev = append(ev, "API: "+apiErr.Error())
		}
		if snmpErr != nil {
			ev = append(ev, "SNMP: "+snmpErr.Error())
		}
		add(report.Finding{Key: "down", Check: "firewall", Severity: report.Crit, Summary: "the firewall isn't answering", Evidence: strings.Join(ev, "; "), Sustain: 2})
		out.Metrics["up"] = 0
		return out
	case apiErr != nil:
		add(report.Finding{Key: "api", Check: "firewall", Severity: report.Warn, Summary: "the firewall's API isn't answering (SNMP is)", Evidence: apiErr.Error(), Sustain: 2})
	case snmpErr != nil:
		add(report.Finding{Key: "snmp", Check: "firewall", Severity: report.Warn, Summary: "the firewall's SNMP isn't answering (the API is)", Evidence: snmpErr.Error(), Sustain: 2})
	}
	out.Metrics["up"] = 1

	// Internet links: SNMP's real link state when there is one, else the API's.
	seen := map[string]bool{}
	if h != nil {
		for _, pt := range h.Ports {
			n := strings.ToLower(pt.Name)
			if !wan[n] && wan[strings.ToLower(pt.Alias)] {
				n = strings.ToLower(pt.Alias)
			}
			if !wan[n] || !pt.HasState {
				continue
			}
			seen[n] = true
			out.Metrics["wan_"+metricName(pt.Name)+"_up"] = b2f(pt.OperUp)
			if pt.AdminUp && !pt.OperUp {
				add(report.Finding{Key: "wan:" + n, Check: "firewall", Severity: report.Crit, Summary: "internet port " + pt.Name + " has no link",
					Evidence: "SNMP ifOperStatus is down while the port is turned on: check the cable and the modem.", Sustain: 2})
			}
		}
	}
	for _, r := range ifaces {
		hw := first(r["Hardware"], r["Name"])
		n := strings.ToLower(hw)
		if !wan[n] || seen[n] {
			continue
		}
		up := strings.EqualFold(r["InterfaceStatus"], "ON") || strings.EqualFold(r["InterfaceStatus"], "Connected")
		out.Metrics["wan_"+metricName(hw)+"_up"] = b2f(up)
		if !up {
			add(report.Finding{Key: "wan:" + n, Check: "firewall", Severity: report.Crit, Summary: "internet port " + hw + " is down",
				Evidence: "The API says " + r["Name"] + " is " + first(r["InterfaceStatus"], "off") + ".", Sustain: 2})
		}
	}

	if h != nil {
		healthFindings(*h, c, lim, now, add, out.Metrics)
	}
	sort.SliceStable(out.Problems, func(i, j int) bool { return out.Problems[i].Key < out.Problems[j].Key })
	// Two tunnels or ports with the same name must not open the same problem twice.
	var dedup []report.Finding
	for i, f := range out.Problems {
		if i == 0 || f.Key != out.Problems[i-1].Key {
			dedup = append(dedup, f)
		}
	}
	out.Problems = dedup
	return out
}

func healthFindings(h Health, c Config, lim HealthLimits, now time.Time, add func(report.Finding), m map[string]float64) {
	m["mem_pct"], m["disk_pct"], m["swap_pct"] = h.MemPct, h.DiskPct, h.SwapPct
	m["uptime_h"] = float64(h.UptimeS) / 3600
	if h.CPUTempC > 0 {
		m["cpu_temp_c"] = h.CPUTempC
	}
	ver := strings.TrimSpace(h.Model + " " + h.Firmware)
	limit := func(key, what string, v, max float64) {
		if v >= max {
			add(report.Finding{Key: key, Check: "firewall", Severity: report.Warn, Sustain: 3,
				Summary: fmt.Sprintf("the firewall's %s is %.0f%% used", what, v), Evidence: fmt.Sprintf("warns at %.0f%%. %s", max, ver)})
		}
	}
	limit("mem", "memory", h.MemPct, lim.MemPct)
	limit("disk", "disk", h.DiskPct, lim.DiskPct)
	limit("swap", "swap", h.SwapPct, lim.SwapPct)
	if h.CPUTempC >= lim.TempC {
		add(report.Finding{Key: "temp", Check: "firewall", Severity: report.Warn, Sustain: 3,
			Summary: fmt.Sprintf("the firewall's CPU is at %.0f °C", h.CPUTempC)})
	}
	if h.UptimeS > 0 && h.UptimeS < 15*60 {
		add(report.Finding{Key: "restarted", Check: "firewall", Severity: report.Info,
			Summary: fmt.Sprintf("the firewall restarted %d minutes ago", h.UptimeS/60), Evidence: ver})
	}

	must := c.Services
	if len(must) == 0 {
		must = DefaultServices
	}
	running := 0
	for k, st := range h.Services {
		if st == 3 {
			running++
		}
		name := serviceState[min(max(st, 0), len(serviceState)-1)]
		switch {
		case st == 5 || st == 6:
			add(report.Finding{Key: "service:" + k, Check: "firewall", Severity: report.Crit, Sustain: 2,
				Summary: "firewall service " + k + " is " + name})
		case st != 3 && st != 2 && contains(must, k):
			add(report.Finding{Key: "service:" + k, Check: "firewall", Severity: report.Crit, Sustain: 2,
				Summary: "firewall service " + k + " is " + name, Evidence: "It's on the list that must run (services: in agent.yaml)."})
		}
	}
	m["services_running"] = float64(running)

	for _, l := range h.Licences {
		key := "licence:" + metricName(l.Name)
		switch {
		case l.State == 4 && l.Name == "Base Firewall":
			add(report.Finding{Key: key, Check: "firewall", Severity: report.Crit, Summary: "the firewall's base licence has run out",
				Evidence: "Home edition: renew the free licence at the Sophos licensing portal."})
		case l.State == 4 && l.Name != "Enhanced Support" && l.Name != "Enhanced Plus Support":
			add(report.Finding{Key: key, Check: "firewall", Severity: report.Warn, Summary: l.Name + " subscription has run out"})
		case (l.State == 1 || l.State == 3) && !l.Expires.IsZero():
			days := int(l.Expires.Sub(now).Hours() / 24)
			m["licence_days_"+metricName(l.Name)] = float64(days)
			if days <= lim.LicenceDay {
				add(report.Finding{Key: key, Check: "firewall", Severity: report.Warn,
					Summary: fmt.Sprintf("%s subscription ends in %d days", l.Name, max(days, 0)), Evidence: "Ends " + l.Expires.Format("2006-01-02")})
			}
		}
	}

	up := 0
	for _, t := range h.Tunnels {
		if t.Status == 1 {
			up++
		}
		if !t.Activated {
			continue
		}
		switch t.Status {
		case 0:
			add(report.Finding{Key: "vpn:" + t.Name, Check: "firewall", Severity: report.Warn, Sustain: 2,
				Summary: "IPsec tunnel " + t.Name + " is down", Evidence: "It's switched on but no tunnel is up."})
		case 2:
			add(report.Finding{Key: "vpn:" + t.Name, Check: "firewall", Severity: report.Info, Sustain: 3,
				Summary: "IPsec tunnel " + t.Name + " is only partly up"})
		}
	}
	if len(h.Tunnels) > 0 {
		m["vpn_up"] = float64(up)
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

var metricBad = regexp.MustCompile(`[^a-z0-9_]+`)

func metricName(s string) string {
	return strings.Trim(metricBad.ReplaceAllString(strings.ToLower(s), "_"), "_")
}

// Fingerprint connects to addr (host:port) and returns the SHA-256 of the
// certificate it shows, for tls_sha256. Check it against the web console's
// certificate page before trusting it.
func Fingerprint(ctx context.Context, addr string) (sum, subject string, err error) {
	d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", "", errors.New("no certificate")
	}
	s := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(s[:]), certs[0].Subject.String(), nil
}
