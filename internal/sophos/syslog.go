// Package sophos watches a Sophos Firewall (SFOS, Home or business
// edition, any box or VM): its read-only XML API and SNMP from an agent,
// and its syslog at the hub. It only reads. Nothing here sends a <Set>.
package sophos

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// Line is one Sophos log line, as far as we read it.
type Line struct {
	At        time.Time         `json:"at"`
	Device    string            `json:"device,omitempty"`
	Type      string            `json:"log_type,omitempty"`
	Component string            `json:"log_component,omitempty"`
	Subtype   string            `json:"log_subtype,omitempty"`
	Status    string            `json:"status,omitempty"`
	Severity  int               `json:"severity"` // 0 emergency .. 7 debug, 6 when the line doesn't say
	Message   string            `json:"message,omitempty"`
	Src       string            `json:"src_ip,omitempty"`
	Dst       string            `json:"dst_ip,omitempty"`
	User      string            `json:"user,omitempty"`
	Rule      string            `json:"rule,omitempty"`
	Threat    string            `json:"threat,omitempty"`
	Fields    map[string]string `json:"-"`
}

var kv = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=(?:"((?:[^"\\]|\\.)*)"|(\S*))`)

var sevNames = map[string]int{"emergency": 0, "emerg": 0, "alert": 1, "critical": 2, "crit": 2, "error": 3, "err": 3,
	"warning": 4, "warn": 4, "notice": 5, "information": 6, "informational": 6, "info": 6, "debug": 7}

// Parse reads one line in either Sophos layout: the older "device standard"
// one (priority=, date= time=) or the newer one (severity=, timestamp=). A
// syslog header in front is skipped. ok is false for lines with no log_type
// or log_component, which aren't Sophos logs.
func Parse(raw string, now time.Time) (Line, bool) {
	f := map[string]string{}
	for _, m := range kv.FindAllStringSubmatch(raw, 300) {
		v := m[3]
		if strings.HasPrefix(m[0][len(m[1])+1:], `"`) {
			v = strings.ReplaceAll(m[2], `\"`, `"`)
		}
		if _, dup := f[m[1]]; !dup {
			f[m[1]] = v
		}
	}
	l := Line{Fields: f, Severity: 6, At: now}
	l.Type, l.Component, l.Subtype = f["log_type"], f["log_component"], f["log_subtype"]
	if l.Type == "" && l.Component == "" {
		return l, false
	}
	l.Device = first(f["device_name"], f["device"], f["device_id"])
	l.Status = f["status"]
	l.Message = first(f["message"], f["msg"], f["reason"])
	l.Src = first(f["src_ip"], f["src"])
	l.Dst = first(f["dst_ip"], f["dst"], f["url"], f["domain"])
	l.User = first(f["user_name"], f["user"])
	l.Rule = first(f["fw_rule_name"], f["fw_rule_id"], f["rule_name"], f["signature_msg"])
	l.Threat = first(f["threatname"], f["virus"], f["signature_msg"], f["malware"], f["classification"])
	if s, ok := sevNames[strings.ToLower(first(f["severity"], f["priority"]))]; ok {
		l.Severity = s
	} else if n, err := strconv.Atoi(first(f["severity"], f["priority"])); err == nil && n >= 0 && n <= 7 {
		l.Severity = n
	}
	if t, ok := parseStamp(f["timestamp"]); ok {
		l.At = t
	} else if t, err := time.ParseInLocation("2006-01-02 15:04:05", f["date"]+" "+f["time"], time.Local); err == nil {
		l.At = t
	}
	if d := l.At.Sub(now); d > 24*time.Hour || d < -24*time.Hour {
		l.At = now // a firewall clock that's far off: trust ours
	}
	return l, true
}

// parseStamp reads SFOS's timestamp, which may carry "-0500" instead of "-05:00".
func parseStamp(s string) (time.Time, bool) {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02T15:04:05.999999999-0700", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func first(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// Kinds a line is counted under.
const (
	KAllowed     = "allowed"
	KDenied      = "denied"
	KIPS         = "ips"
	KATP         = "atp"
	KMalware     = "malware"
	KWebBlocked  = "web_blocked"
	KLoginFailed = "login_failed"
	KAdminLogin  = "admin_login"
	KVPN         = "vpn"
	KGateway     = "gateway"
	KHealth      = "health"
	KEvent       = "event"
	KOther       = "other"
)

// Kinds is every kind, for metrics.
var Kinds = []string{KAllowed, KDenied, KIPS, KATP, KMalware, KWebBlocked, KLoginFailed, KAdminLogin, KVPN, KGateway, KHealth, KEvent, KOther}

func has(s string, subs ...string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// Kind sorts a line into one kind.
func Kind(l Line) string {
	t, c, st := strings.ToLower(l.Type), strings.ToLower(l.Component), strings.ToLower(l.Subtype)
	failed := has(l.Status, "fail", "denied") || has(st, "fail") || has(l.Message, "failed", "invalid credentials", "wrong credentials")
	switch {
	case t == "atp" || has(c, "atp"):
		return KATP
	case t == "idp" || t == "ips" || has(t, "intrusion") || c == "idp" || c == "ips":
		return KIPS
	case has(t, "anti-virus", "antivirus", "anti-spam", "sandstorm", "zero-day"):
		if has(st, "clean", "allowed") {
			return KOther
		}
		return KMalware
	case failed && (has(st, "auth") || has(l.Message, "login", "log in", "sign in", "authenticat")):
		return KLoginFailed // a VPN, portal or admin sign-in that failed
	case has(t, "authentication") || has(c, "authentication", "admin", "gui", "ssh", "console", "login"):
		admin := has(c, "admin", "gui", "ssh", "console", "webadmin") || has(st, "admin")
		switch {
		case failed:
			return KLoginFailed
		case admin:
			return KAdminLogin
		case has(c, "vpn"):
			return KVPN
		}
		return KEvent
	case has(c, "gateway", "dgd") || has(l.Message, "gateway"):
		return KGateway
	case has(c, "vpn", "ipsec", "l2tp", "pptp") || has(t, "vpn"):
		return KVPN
	case has(t, "system health") || has(c, "cpu", "memory", "disk", "interface", "system health"):
		return KHealth
	case t == "firewall" || has(c, "firewall rule", "invalid traffic", "local acl", "dos attack", "icmp"):
		if has(st, "denied", "drop", "deny") || has(l.Status, "deny") || has(c, "invalid traffic", "dos attack") {
			return KDenied
		}
		return KAllowed
	case has(t, "content filtering", "web filter", "waf") || has(c, "web filter", "application"):
		if has(st, "denied", "block") || has(l.Status, "deny", "block") {
			return KWebBlocked
		}
		return KAllowed
	case has(t, "event"):
		return KEvent
	}
	return KOther
}

// Limits are when a log pattern becomes a problem. Zero means the default.
type Limits struct {
	Silent      time.Duration `yaml:"silent"`       // no line for this long: warn (default 10m)
	DenyBurst   int           `yaml:"deny_burst"`   // denies from one home device in 5 minutes (default 500)
	LoginFailed int           `yaml:"login_failed"` // failed sign-ins from one address in 15 minutes (default 5)
	IPSInbound  int           `yaml:"ips_inbound"`  // IPS hits from the internet in 15 minutes (default 0: just counted)
}

func (l Limits) fill() Limits {
	if l.Silent <= 0 {
		l.Silent = 10 * time.Minute
	}
	if l.DenyBurst <= 0 {
		l.DenyBurst = 500
	}
	if l.LoginFailed <= 0 {
		l.LoginFailed = 5
	}
	return l
}

// Home says whether an address is inside the house (private, loopback,
// link-local or CGNAT). Hits from the internet are mostly noise; the same
// hit from a home device is a problem.
func Home(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

type hit struct {
	at  time.Time
	sev string
	sum string
	ev  string
}

// Watch keeps what one firewall's syslog said lately: counts for metrics,
// notable lines for Overseer, and the state the findings come from. Safe
// for use from several goroutines.
type Watch struct {
	Name   string
	Limits Limits

	mu       sync.Mutex
	started  time.Time
	last     time.Time
	counts   map[string]int
	notable  []Line
	dropped  int
	gwDown   map[string]hit
	vpnDown  map[string]hit
	hits     map[string][]hit // finding key -> recent hits
	denies   map[string][]time.Time
	loginBad map[string][]time.Time
	admins   map[string]bool
}

// MaxNotable is how many notable lines wait for Overseer at once.
const MaxNotable = 2000

// maxTracked caps how many addresses each pattern remembers, so a spray
// from thousands of addresses can't grow memory without end.
const maxTracked = 5000

// maxEach is how many findings of one kind (one per address) show before
// they fold into one "N addresses" finding.
const maxEach = 5

func NewWatch(name string, lim Limits, now time.Time) *Watch {
	return &Watch{Name: name, Limits: lim.fill(), started: now, counts: map[string]int{}, gwDown: map[string]hit{}, vpnDown: map[string]hit{},
		hits: map[string][]hit{}, denies: map[string][]time.Time{}, loginBad: map[string][]time.Time{}, admins: map[string]bool{}}
}

var (
	reDown   = regexp.MustCompile(`(?i)\b(down|dead|disconnected|failed|unreachable|inactive|lost)\b`)
	reUp     = regexp.MustCompile(`(?i)\b(up|alive|connected|established|active|restored|reachable)\b`)
	reGWName = regexp.MustCompile(`(?i)gateway\s+(?:name\s*)?["'(]?([A-Za-z0-9_.:-]+)`)
	reVPN    = regexp.MustCompile(`(?i)(?:connection|tunnel)\s+["'(]?([A-Za-z0-9_.:-]+)`)
)

// Add takes one parsed line.
func (w *Watch) Add(l Line, now time.Time) {
	k := Kind(l)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last = now
	w.counts[k]++
	if k != KAllowed && k != KDenied && k != KWebBlocked && k != KOther && (k != KEvent || l.Severity <= 4) {
		if len(w.notable) < MaxNotable {
			w.notable = append(w.notable, l)
		} else {
			w.dropped++
		}
	}
	text := first(l.Message, l.Subtype, l.Component)
	switch k {
	case KGateway:
		name := "gateway"
		if m := reGWName.FindStringSubmatch(l.Message); m != nil && !reDown.MatchString(m[1]) && !reUp.MatchString(m[1]) {
			name = m[1]
		}
		if reDown.MatchString(text) || has(l.Status, "down", "dead") {
			w.gwDown[name] = hit{at: now, ev: text}
		} else if reUp.MatchString(text) || has(l.Status, "up", "alive") {
			delete(w.gwDown, name)
		}
	case KVPN:
		if !has(l.Component, "ipsec") && !has(l.Message, "ipsec") {
			break // remote-access users come and go; only site tunnels count
		}
		name := first(l.Fields["connectionname"], l.Fields["connection_name"])
		if m := reVPN.FindStringSubmatch(l.Message); name == "" && m != nil {
			name = m[1]
		}
		if name == "" {
			name = "ipsec"
		}
		if reDown.MatchString(text) {
			w.vpnDown[name] = hit{at: now, ev: text}
		} else if reUp.MatchString(text) {
			delete(w.vpnDown, name)
		}
	case KATP, KMalware:
		who := first(l.Src, "a device")
		w.add("threat:"+who, hit{at: now, sev: report.Crit,
			sum: fmt.Sprintf("%s: %s reached for something known bad (%s)", strings.ToUpper(k), who, first(l.Threat, l.Dst, l.Message, "no name given")),
			ev:  line(l)})
	case KIPS:
		if Home(l.Src) {
			w.add("ips:"+l.Src, hit{at: now, sev: report.Warn,
				sum: fmt.Sprintf("home device %s set off the IPS (%s)", l.Src, first(l.Threat, l.Rule, l.Message)), ev: line(l)})
		} else if w.Limits.IPSInbound > 0 {
			w.add("ips:inbound", hit{at: now, sev: report.Warn, sum: "IPS hits from the internet", ev: line(l)})
		}
	case KDenied:
		if _, ok := w.denies[l.Src]; Home(l.Src) && (ok || len(w.denies) < maxTracked) {
			w.denies[l.Src] = append(trimTimes(w.denies[l.Src], now, 5*time.Minute), now)
		}
	case KLoginFailed:
		src := first(l.Src, "unknown")
		if _, ok := w.loginBad[src]; ok || len(w.loginBad) < maxTracked {
			w.loginBad[src] = append(trimTimes(w.loginBad[src], now, 15*time.Minute), now)
		}
	case KAdminLogin:
		if l.Src != "" && !w.admins[l.Src] && len(w.admins) < maxTracked {
			w.admins[l.Src] = true
			sev := report.Info
			if !Home(l.Src) {
				sev = report.Warn
			}
			w.add("admin:"+l.Src, hit{at: now, sev: sev, sum: "admin sign-in to the firewall from " + l.Src + " (first time seen)", ev: line(l)})
		}
	}
	if l.Severity <= 3 && (k == KHealth || k == KEvent || k == KOther) {
		sev := report.Warn
		if l.Severity <= 2 {
			sev = report.Crit
		}
		w.add("log:"+strings.ToLower(first(l.Component, l.Type, "system")), hit{at: now, sev: sev,
			sum: fmt.Sprintf("firewall logged a %s: %s", sevWord(l.Severity), trimTo(text, 120)), ev: line(l)})
	}
}

func (w *Watch) add(key string, h hit) {
	if _, ok := w.hits[key]; !ok && len(w.hits) >= maxTracked {
		return
	}
	hs := append(w.hits[key], h)
	if len(hs) > 20 {
		hs = hs[len(hs)-20:]
	}
	w.hits[key] = hs
}

func trimTimes(ts []time.Time, now time.Time, d time.Duration) []time.Time {
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > d {
		i++
	}
	return ts[i:]
}

func sevWord(s int) string {
	return [...]string{"emergency", "alert", "critical error", "error", "warning", "notice", "note", "debug line"}[min(max(s, 0), 7)]
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// line is a short readable form of a log line, for evidence.
func line(l Line) string {
	parts := []string{l.At.UTC().Format("15:04:05"), l.Type + "/" + l.Component}
	for _, p := range [][2]string{{"subtype", l.Subtype}, {"status", l.Status}, {"src", l.Src}, {"dst", l.Dst}, {"rule", l.Rule}, {"threat", l.Threat}, {"msg", l.Message}} {
		if p[1] != "" {
			parts = append(parts, p[0]+"="+trimTo(p[1], 100))
		}
	}
	return strings.Join(parts, " ")
}

// Findings is what the logs say is wrong now. Keys start with
// "sophos:<name>:" so they never clash with a machine's own.
func (w *Watch) Findings(now time.Time) []report.Finding {
	w.mu.Lock()
	defer w.mu.Unlock()
	pre := "sophos:" + w.Name + ":"
	var out []report.Finding
	switch {
	case w.last.IsZero() && now.Sub(w.started) > w.Limits.Silent:
		out = append(out, report.Finding{Key: pre + "silent", Check: "firewall", Severity: report.Warn,
			Summary:  w.Name + ": no logs have come from the firewall since the hub started",
			Evidence: "Check the syslog server on the firewall (System services > Log settings) points at the hub's syslog port, and that AUTO_SYSLOG_FROM lists the firewall's address."})
	case !w.last.IsZero() && now.Sub(w.last) > w.Limits.Silent:
		out = append(out, report.Finding{Key: pre + "silent", Check: "firewall", Severity: report.Warn,
			Summary:  fmt.Sprintf("%s: no logs from the firewall for %s", w.Name, now.Sub(w.last).Round(time.Minute)),
			Evidence: "Last line at " + w.last.UTC().Format(time.RFC3339) + ". Either logging broke or the firewall is down."})
	}
	for name, h := range w.gwDown {
		out = append(out, report.Finding{Key: pre + "gateway:" + name, Check: "firewall", Severity: report.Crit,
			Summary: fmt.Sprintf("%s: gateway %s went down", w.Name, name), Evidence: h.at.UTC().Format(time.RFC3339) + " " + h.ev})
	}
	for name, h := range w.vpnDown {
		out = append(out, report.Finding{Key: pre + "vpn:" + name, Check: "firewall", Severity: report.Warn,
			Summary: fmt.Sprintf("%s: IPsec tunnel %s is down", w.Name, name), Evidence: h.at.UTC().Format(time.RFC3339) + " " + h.ev})
	}
	keep := map[string]time.Duration{"threat": time.Hour, "ips": 15 * time.Minute, "admin": time.Hour, "log": time.Hour}
	for key, hs := range w.hits {
		ttl := keep[strings.SplitN(key, ":", 2)[0]]
		var live []hit
		for _, h := range hs {
			if now.Sub(h.at) <= ttl {
				live = append(live, h)
			}
		}
		if len(live) == 0 {
			delete(w.hits, key)
			continue
		}
		w.hits[key] = live
		last := live[len(live)-1]
		sev := last.sev
		for _, h := range live {
			if severity(h.sev) > severity(sev) {
				sev = h.sev
			}
		}
		sum := w.Name + ": " + last.sum
		if len(live) > 1 {
			sum += fmt.Sprintf(" (%d times)", len(live))
		}
		out = append(out, report.Finding{Key: pre + key, Check: "firewall", Severity: sev, Summary: sum, Evidence: last.ev})
	}
	for src, ts := range w.denies {
		ts = trimTimes(ts, now, 5*time.Minute)
		w.denies[src] = ts
		if len(ts) == 0 {
			delete(w.denies, src)
		} else if len(ts) >= w.Limits.DenyBurst {
			out = append(out, report.Finding{Key: pre + "denies:" + src, Check: "firewall", Severity: report.Warn,
				Summary:  fmt.Sprintf("%s: home device %s was blocked %d times in 5 minutes", w.Name, src, len(ts)),
				Evidence: "Something on it keeps trying to reach a blocked place: malware, a stuck app, or a rule that's too tight."})
		}
	}
	for src, ts := range w.loginBad {
		ts = trimTimes(ts, now, 15*time.Minute)
		w.loginBad[src] = ts
		if len(ts) == 0 {
			delete(w.loginBad, src)
		} else if len(ts) >= w.Limits.LoginFailed {
			sev := report.Warn
			if !Home(src) && src != "unknown" {
				sev = report.Crit
			}
			out = append(out, report.Finding{Key: pre + "logins:" + src, Check: "firewall", Severity: sev,
				Summary: fmt.Sprintf("%s: %d failed sign-ins from %s in 15 minutes", w.Name, len(ts), src)})
		}
	}
	out = fold(out, pre, w.Name)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// fold turns more than maxEach per-address findings of one kind into one,
// so a spray from many addresses is one problem, not hundreds.
func fold(fs []report.Finding, pre, name string) []report.Finding {
	words := map[string]string{"logins": "addresses guessing sign-ins", "denies": "home devices being blocked a lot",
		"threat": "devices reaching for known-bad places", "ips": "home devices setting off the IPS", "admin": "new admin sign-in addresses"}
	groups := map[string][]report.Finding{}
	var out []report.Finding
	for _, f := range fs {
		cat := strings.SplitN(strings.TrimPrefix(f.Key, pre), ":", 2)[0]
		if _, ok := words[cat]; ok {
			groups[cat] = append(groups[cat], f)
			continue
		}
		out = append(out, f)
	}
	for cat, g := range groups {
		if len(g) <= maxEach {
			out = append(out, g...)
			continue
		}
		sort.Slice(g, func(i, j int) bool { return severity(g[i].Severity) > severity(g[j].Severity) })
		var ev []string
		for i, f := range g {
			if i == 10 {
				ev = append(ev, fmt.Sprintf("and %d more", len(g)-10))
				break
			}
			ev = append(ev, strings.TrimPrefix(f.Summary, name+": "))
		}
		out = append(out, report.Finding{Key: pre + cat + ":many", Check: "firewall", Severity: g[0].Severity,
			Summary: fmt.Sprintf("%s: %d %s", name, len(g), words[cat]), Evidence: strings.Join(ev, "; ")})
	}
	return out
}

func severity(s string) int {
	switch s {
	case report.Crit:
		return 2
	case report.Warn:
		return 1
	}
	return 0
}

// Drain hands over the counts since the last call and the notable lines
// waiting for Overseer, and starts again.
func (w *Watch) Drain() (counts map[string]int, notable []Line, dropped int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	counts, notable, dropped = w.counts, w.notable, w.dropped
	w.counts, w.notable, w.dropped = map[string]int{}, nil, 0
	return
}

// Last is when the last line came in (zero: none yet).
func (w *Watch) Last() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}
