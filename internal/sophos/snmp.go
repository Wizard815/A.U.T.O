package sophos

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// SNMP reads OIDs. The real one is gosnmp; tests and the demo use a map.
// Values come back as int64 for numbers and string for everything else.
type SNMP interface {
	Get(oids []string) (map[string]any, error)
	Walk(root string) (map[string]any, error)
}

// SNMPConfig is how to reach the firewall's SNMP agent (System >
// Administration > SNMP). v3 with auth and privacy is best; v2c works.
type SNMPConfig struct {
	Host         string `yaml:"host"`
	Port         uint16 `yaml:"port"`    // 161
	Version      string `yaml:"version"` // "2c" (default) or "3"
	CommunityEnv string `yaml:"community_env"`
	User         string `yaml:"user"`     // v3
	AuthProto    string `yaml:"auth"`     // v3: SHA (default), SHA256, SHA512, MD5
	AuthEnv      string `yaml:"auth_env"` // v3: the env var with the auth password
	PrivProto    string `yaml:"priv"`     // v3: AES (default), AES256, DES; "none" for auth only
	PrivEnv      string `yaml:"priv_env"`
}

// Dial opens an SNMP session. getenv reads the secrets.
func (c SNMPConfig) Dial(getenv func(string) string, timeout time.Duration) (SNMP, error) {
	g := &gosnmp.GoSNMP{Target: c.Host, Port: c.Port, Timeout: timeout, Retries: 1, MaxOids: 30, MaxRepetitions: 20}
	if g.Port == 0 {
		g.Port = 161
	}
	switch c.Version {
	case "", "2c", "2":
		g.Version = gosnmp.Version2c
		g.Community = getenv(c.CommunityEnv)
		if g.Community == "" {
			return nil, fmt.Errorf("snmp: %s is empty; set it to the community string", firstOr(c.CommunityEnv, "community_env"))
		}
	case "3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		p := &gosnmp.UsmSecurityParameters{UserName: c.User, AuthenticationPassphrase: getenv(c.AuthEnv), PrivacyPassphrase: getenv(c.PrivEnv)}
		switch strings.ToUpper(c.AuthProto) {
		case "", "SHA":
			p.AuthenticationProtocol = gosnmp.SHA
		case "SHA256":
			p.AuthenticationProtocol = gosnmp.SHA256
		case "SHA512":
			p.AuthenticationProtocol = gosnmp.SHA512
		case "MD5":
			p.AuthenticationProtocol = gosnmp.MD5
		default:
			return nil, fmt.Errorf("snmp: auth %q isn't one of SHA, SHA256, SHA512, MD5", c.AuthProto)
		}
		g.MsgFlags = gosnmp.AuthPriv
		switch strings.ToUpper(c.PrivProto) {
		case "", "AES":
			p.PrivacyProtocol = gosnmp.AES
		case "AES256":
			p.PrivacyProtocol = gosnmp.AES256
		case "DES":
			p.PrivacyProtocol = gosnmp.DES
		case "NONE":
			g.MsgFlags = gosnmp.AuthNoPriv
		default:
			return nil, fmt.Errorf("snmp: priv %q isn't one of AES, AES256, DES, none", c.PrivProto)
		}
		if c.User == "" || p.AuthenticationPassphrase == "" || (g.MsgFlags == gosnmp.AuthPriv && p.PrivacyPassphrase == "") {
			return nil, fmt.Errorf("snmp v3 needs user, and auth_env (and priv_env) set to env vars that hold the passwords")
		}
		g.SecurityParameters = p
	default:
		return nil, fmt.Errorf("snmp: version %q isn't 2c or 3", c.Version)
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp: %v", err)
	}
	return &goSNMP{g}, nil
}

func firstOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

type goSNMP struct{ g *gosnmp.GoSNMP }

func value(p gosnmp.SnmpPDU) any {
	switch p.Type {
	case gosnmp.OctetString:
		b, _ := p.Value.([]byte)
		return strings.TrimSpace(string(b))
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		return nil
	}
	if n := gosnmp.ToBigInt(p.Value); n != nil {
		return n.Int64()
	}
	return fmt.Sprint(p.Value)
}

func (s *goSNMP) Get(oids []string) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i < len(oids); i += 20 {
		r, err := s.g.Get(oids[i:min(i+20, len(oids))])
		if err != nil {
			return out, fmt.Errorf("snmp: %v", err)
		}
		for _, p := range r.Variables {
			if v := value(p); v != nil {
				out[strings.TrimPrefix(p.Name, ".")] = v
			}
		}
	}
	return out, nil
}

func (s *goSNMP) Walk(root string) (map[string]any, error) {
	out := map[string]any{}
	err := s.g.BulkWalk(root, func(p gosnmp.SnmpPDU) error {
		if v := value(p); v != nil {
			out[strings.TrimPrefix(p.Name, ".")] = v
		}
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("snmp: %v", err)
	}
	return out, nil
}

// Close ends the session.
func Close(s SNMP) {
	if g, ok := s.(*goSNMP); ok && g.g.Conn != nil {
		g.g.Conn.Close()
	}
}

// The SFOS-FIREWALL-MIB (enterprises.2604.5.1), as published by Sophos.
const base = "1.3.6.1.4.1.2604.5.1"

var (
	oidName     = base + ".1.1.0"
	oidModel    = base + ".1.2.0"
	oidFirmware = base + ".1.3.0"
	oidIPSVer   = base + ".1.6.0"
	oidUptime   = base + ".2.2.0" // TimeTicks, 1/100 s
	oidDiskPct  = base + ".2.4.2.0"
	oidMemPct   = base + ".2.5.2.0"
	oidSwapPct  = base + ".2.5.4.0"
	oidCPUTemp  = base + ".9.2.0" // tenths of °C; 0 on most VMs
	oidVPNTable = base + ".6.1.1.1"

	// Services: index -> key. State: 0 untouched, 1 stopped, 2 initializing,
	// 3 running, 4 exiting, 5 dead, 6 frozen, 7 unregistered.
	services = []string{"", "pop3", "imap", "smtp", "ftp", "http", "av", "antispam", "dns", "ha", "ips", "apache",
		"ntp", "tomcat", "sslvpn", "ipsec", "database", "network", "garner", "drouting", "sshd", "dgd"}
	serviceState = []string{"untouched", "stopped", "initializing", "running", "exiting", "dead", "frozen", "unregistered"}

	// Licences: index -> name. Status at .5.<i>.1.0, expiry at .5.<i>.2.0.
	// Status: 0 none, 1 evaluating, 2 not subscribed, 3 subscribed, 4 expired, 5 deactivated.
	licences = []string{"", "Base Firewall", "Network Protection", "Web Protection", "Email Protection", "Web Server Protection",
		"Zero-Day Protection", "Enhanced Support", "Enhanced Plus Support", "Central Orchestration"}

	// IF-MIB: the real link state of each port.
	oidIfDescr = "1.3.6.1.2.1.2.2.1.2"
	oidIfName  = "1.3.6.1.2.1.31.1.1.1.1" // ifXTable; some agents put the short port name only here
	oidIfAdmin = "1.3.6.1.2.1.2.2.1.7"
	oidIfOper  = "1.3.6.1.2.1.2.2.1.8"
)

// Health is what SNMP says about the firewall.
type Health struct {
	Name, Model, Firmware, IPSVersion string
	UptimeS                           int64
	DiskPct, MemPct, SwapPct          float64
	CPUTempC                          float64
	Services                          map[string]int // key -> state
	Licences                          []Licence
	Tunnels                           []Tunnel
	Ports                             []Port
}

type Licence struct {
	Name    string
	State   int
	Expires time.Time // zero when the firewall doesn't say
}

type Tunnel struct {
	Name      string
	Status    int // 0 inactive, 1 active, 2 partly active
	Activated bool
}

type Port struct {
	Name     string // ifName when the agent has it, else ifDescr
	Alias    string // ifDescr when Name came from ifName
	AdminUp  bool
	OperUp   bool
	HasState bool
}

func num(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(x), "%"), 64)
		return f
	}
	return 0
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

// ReadHealth reads everything the watch uses over SNMP.
func ReadHealth(s SNMP) (Health, error) {
	oids := []string{oidName, oidModel, oidFirmware, oidIPSVer, oidUptime, oidDiskPct, oidMemPct, oidSwapPct, oidCPUTemp}
	for i := 1; i < len(services); i++ {
		oids = append(oids, fmt.Sprintf("%s.3.%d.0", base, i))
	}
	for i := 1; i < len(licences); i++ {
		oids = append(oids, fmt.Sprintf("%s.5.%d.1.0", base, i), fmt.Sprintf("%s.5.%d.2.0", base, i))
	}
	v, err := s.Get(oids)
	if err != nil && len(v) == 0 {
		return Health{}, err
	}
	h := Health{Name: str(v[oidName]), Model: str(v[oidModel]), Firmware: str(v[oidFirmware]), IPSVersion: str(v[oidIPSVer]),
		UptimeS: int64(num(v[oidUptime]) / 100), DiskPct: num(v[oidDiskPct]), MemPct: num(v[oidMemPct]), SwapPct: num(v[oidSwapPct]),
		CPUTempC: num(v[oidCPUTemp]) / 10, Services: map[string]int{}}
	for i := 1; i < len(services); i++ {
		if x, ok := v[fmt.Sprintf("%s.3.%d.0", base, i)]; ok {
			h.Services[services[i]] = int(num(x))
		}
	}
	for i := 1; i < len(licences); i++ {
		st, ok := v[fmt.Sprintf("%s.5.%d.1.0", base, i)]
		if !ok {
			continue
		}
		l := Licence{Name: licences[i], State: int(num(st))}
		l.Expires = parseExpiry(str(v[fmt.Sprintf("%s.5.%d.2.0", base, i)]))
		h.Licences = append(h.Licences, l)
	}
	if t, err := s.Walk(oidVPNTable); err == nil {
		h.Tunnels = tunnels(t)
	}
	if d, err := s.Walk(oidIfDescr); err == nil {
		names, _ := s.Walk(oidIfName)
		ad, _ := s.Walk(oidIfAdmin)
		op, _ := s.Walk(oidIfOper)
		for oid, name := range d {
			idx := strings.TrimPrefix(oid, oidIfDescr+".")
			p := Port{Name: str(name)}
			if n := str(names[oidIfName+"."+idx]); n != "" {
				p.Alias = p.Name
				p.Name = n
			}
			a, okA := ad[oidIfAdmin+"."+idx]
			o, okO := op[oidIfOper+"."+idx]
			p.HasState = okA && okO
			p.AdminUp, p.OperUp = num(a) == 1, num(o) == 1
			h.Ports = append(h.Ports, p)
		}
	}
	return h, nil
}

// parseExpiry reads "Dec 31 2999" (SFOS's form); anything else is zero.
func parseExpiry(s string) time.Time {
	s = strings.Join(strings.Fields(s), " ")
	for _, f := range []string{"Jan 2 2006", "2006-01-02", "02 Jan 2006"} {
		if t, err := time.Parse(f, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// tunnels reads sfosIPSecVpnTunnelTable: column 2 name, 9 status, 10 activated.
func tunnels(t map[string]any) []Tunnel {
	rows := map[string]*Tunnel{}
	var order []string
	for oid, v := range t {
		rest := strings.TrimPrefix(oid, oidVPNTable+".")
		col, idx, ok := strings.Cut(rest, ".")
		if !ok {
			continue
		}
		r := rows[idx]
		if r == nil {
			r = &Tunnel{}
			rows[idx] = r
			order = append(order, idx)
		}
		switch col {
		case "2":
			r.Name = str(v)
		case "9":
			r.Status = int(num(v))
		case "10":
			r.Activated = num(v) == 1
		}
	}
	var out []Tunnel
	for _, idx := range order {
		if rows[idx].Name != "" {
			out = append(out, *rows[idx])
		}
	}
	return out
}
