package sophos

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Fake is a pretend SFOS firewall for tests and the demo: its XML API (an
// http.Handler), its SNMP (Fake.SNMP) and its syslog lines (Fake.Line).
// It refuses any request that isn't a <Get>, like a read-only API user.
type Fake struct {
	User, Password string

	mu       sync.Mutex
	WANDown  bool
	MemPct   float64
	DiskPct  float64
	Services map[string]int // key -> state (3 running)
	Tunnels  []Tunnel
	Backup   string // BackupFrequency; "" or "Never" means none
	Sets     int    // <Set> requests seen (must stay 0)
	Calls    int
}

func NewFake() *Fake {
	f := &Fake{User: "auto-reader", Password: "fake-password-1", MemPct: 41, DiskPct: 6, Backup: "Weekly", Services: map[string]int{}}
	for _, s := range services[1:] {
		f.Services[s] = 3
	}
	f.Services["pop3"], f.Services["imap"], f.Services["ha"] = 1, 1, 1
	f.Tunnels = []Tunnel{{Name: "home-to-cabin", Status: 1, Activated: true}}
	return f
}

// Set changes the fake under its lock.
func (f *Fake) Set(fn func(f *Fake)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls++
	if r.URL.Path != "/webconsole/APIController" || r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	body := r.FormValue("reqxml")
	var req struct {
		Login struct{ Username, Password string }
		Get   *struct {
			Inner []struct{ XMLName xml.Name } `xml:",any"`
		}
		Set *struct{}
	}
	w.Header().Set("Content-Type", "text/xml")
	if err := xml.Unmarshal([]byte(body), &req); err != nil {
		fmt.Fprint(w, `<Response><Status code="500">bad request</Status></Response>`)
		return
	}
	if req.Set != nil || strings.Contains(body, "<Set") || strings.Contains(body, "<Remove") {
		f.Sets++
	}
	if req.Login.Username != f.User || req.Login.Password != f.Password {
		fmt.Fprint(w, `<Response APIVersion="2105.1"><Login><status>Authentication Failure</status></Login></Response>`)
		return
	}
	var b strings.Builder
	b.WriteString(`<Response APIVersion="2105.1" IPS_CAT_VER="1"><Login><status>Authentication Successful</status></Login>`)
	if req.Get != nil {
		for _, t := range req.Get.Inner {
			switch t.XMLName.Local {
			case "Interface":
				wan := "ON"
				if f.WANDown {
					wan = "OFF"
				}
				for _, i := range [][4]string{{"Port1", "LAN", "ON", "Port1"}, {"Port2", "LAN", "ON", "Port2"}, {"Port9", "DMZ", "ON", "Port9"}, {"Port10", "WAN", wan, "Port10"}} {
					fmt.Fprintf(&b, `<Interface transactionid=""><Name>%s</Name><Hardware>%s</Hardware><NetworkZone>%s</NetworkZone><InterfaceStatus>%s</InterfaceStatus></Interface>`, i[0], i[3], i[1], i[2])
				}
			case "BackupRestore":
				fmt.Fprintf(&b, `<BackupRestore transactionid=""><ScheduleBackup><BackupMode>Local</BackupMode><BackupFrequency>%s</BackupFrequency></ScheduleBackup></BackupRestore>`, f.Backup)
			default:
				fmt.Fprintf(&b, `<%s><Status code="529">not in the fake</Status></%s>`, t.XMLName.Local, t.XMLName.Local)
			}
		}
	}
	b.WriteString(`</Response>`)
	fmt.Fprint(w, b.String())
}

// MapSNMP answers from a map; Walk returns every key under the root.
type MapSNMP map[string]any

func (m MapSNMP) Get(oids []string) (map[string]any, error) {
	out := map[string]any{}
	for _, o := range oids {
		if v, ok := m[o]; ok {
			out[o] = v
		}
	}
	return out, nil
}

func (m MapSNMP) Walk(root string) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range m {
		if strings.HasPrefix(k, root+".") {
			out[k] = v
		}
	}
	return out, nil
}

// SNMP is the fake's SNMP agent as it stands now.
func (f *Fake) SNMP() (SNMP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := MapSNMP{oidName: "FellasWall", oidModel: "SFVH", oidFirmware: "SFOS 21.5.1 MR-1-Build261", oidIPSVer: "9.17.48",
		oidUptime: int64(20 * 3600 * 100), oidDiskPct: int64(f.DiskPct), oidMemPct: int64(f.MemPct), oidSwapPct: int64(0), oidCPUTemp: int64(0)}
	for i, s := range services {
		if i > 0 {
			m[fmt.Sprintf("%s.3.%d.0", base, i)] = int64(f.Services[s])
		}
	}
	for i := range licences {
		if i == 0 {
			continue
		}
		st, exp := int64(3), time.Now().AddDate(0, 7, 0).Format("Jan 2 2006")
		if strings.Contains(licences[i], "Support") || licences[i] == "Central Orchestration" || licences[i] == "Email Protection" {
			st, exp = 2, "fail"
		}
		m[fmt.Sprintf("%s.5.%d.1.0", base, i)], m[fmt.Sprintf("%s.5.%d.2.0", base, i)] = st, exp
	}
	for i, t := range f.Tunnels {
		idx := fmt.Sprint(i + 1)
		m[oidVPNTable+".2."+idx], m[oidVPNTable+".9."+idx] = t.Name, int64(t.Status)
		m[oidVPNTable+".10."+idx] = int64(b2i(t.Activated))
	}
	for i, p := range []string{"Port1", "Port2", "Port9", "Port10"} {
		idx := fmt.Sprint(i + 1)
		oper := int64(1)
		if p == "Port10" && f.WANDown {
			oper = 2
		}
		m[oidIfDescr+"."+idx], m[oidIfAdmin+"."+idx], m[oidIfOper+"."+idx] = p, int64(1), oper
	}
	return m, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Line is a syslog line the fake would send, in SFOS 21.5's layout, for
// one of: allowed, denied, ips, atp, login_failed, admin_login, gateway_down,
// gateway_up, vpn_down, health. src is the device it's about.
func (f *Fake) Line(kind, src string, at time.Time) string {
	head := fmt.Sprintf(`<30>%s FellasWall device_name="SFVH" timestamp="%s" device_model="SFVH" device_serial_id="C01001ABCDEF" `,
		at.UTC().Format("Jan 02 15:04:05"), at.UTC().Format(time.RFC3339))
	switch kind {
	case "allowed":
		return head + fmt.Sprintf(`log_id="010101600001" log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" log_version=1 severity="Information" fw_rule_id="5" fw_rule_name="LAN to WAN" src_ip="%s" dst_ip="142.250.72.14" protocol="TCP" dst_port=443`, src)
	case "denied":
		return head + fmt.Sprintf(`log_id="010101600002" log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied" log_version=1 severity="Information" fw_rule_id="0" src_ip="%s" dst_ip="203.0.113.50" protocol="TCP" dst_port=23`, src)
	case "ips":
		return head + fmt.Sprintf(`log_id="020603501001" log_type="IDP" log_component="Signatures" log_subtype="Drop" log_version=1 severity="Warning" src_ip="%s" dst_ip="198.51.100.7" signature_id=58201 signature_msg="MALWARE-CNC Win.Trojan beacon" classification="A Network Trojan was detected"`, src)
	case "atp":
		return head + fmt.Sprintf(`log_id="086304418010" log_type="ATP" log_component="Firewall" log_subtype="Drop" log_version=1 severity="Warning" threatname="C2/Generic-A" src_ip="%s" dst_ip="198.51.100.66" url="bad.example"`, src)
	case "login_failed":
		return head + fmt.Sprintf(`log_id="062910617701" log_type="Event" log_component="GUI" log_subtype="Admin" log_version=1 severity="Notice" status="Failed" user_name="admin" src_ip="%s" message="User admin failed to login to Web Admin console from %s because of wrong credentials"`, src, src)
	case "admin_login":
		return head + fmt.Sprintf(`log_id="062910617703" log_type="Event" log_component="GUI" log_subtype="Admin" log_version=1 severity="Information" status="Successful" user_name="admin" src_ip="%s" message="User admin logged in successfully to Web Admin console"`, src)
	case "gateway_down":
		return head + `log_id="063411660020" log_type="Event" log_component="Gateway" log_subtype="System" log_version=1 severity="Critical" message="Gateway WAN_GW is Down"`
	case "gateway_up":
		return head + `log_id="063411660021" log_type="Event" log_component="Gateway" log_subtype="System" log_version=1 severity="Information" message="Gateway WAN_GW is Up"`
	case "vpn_down":
		return head + `log_id="064911660017" log_type="Event" log_component="IPSec" log_subtype="System" log_version=1 severity="Warning" connectionname="home-to-cabin" message="IPsec connection home-to-cabin disconnected"`
	case "health":
		return head + `log_id="105211660040" log_type="System Health" log_component="Disk" log_subtype="Usage" log_version=1 severity="Error" message="Disk usage on /var above threshold"`
	}
	return head + `log_type="Event" log_component="System" severity="Information" message="hello"`
}
