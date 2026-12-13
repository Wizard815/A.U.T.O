// Command firewall runs A.U.T.O's pretend Sophos firewall (internal/sophos's
// Fake) on its own, for labs that run the real hub and agents: the XML API
// over HTTPS with a self-signed certificate (pin it with auto-agent
// sophos-pin), syslog lines sent to the hub from -from, and a plain-HTTP
// control page for the lab. It refuses every <Set>, like a read-only user.
// SNMP isn't served.
//
//	go run ./demo/firewall -api 127.0.0.3:4444 -control 127.0.0.3:4480 -syslog 127.0.0.1:5140 -from 127.0.0.3
//
// Control (plain HTTP):
//
//	POST /lab/wan?down=1|0       the internet link drops or comes back (sends gateway_down/up)
//	POST /lab/vpn?down=1|0       the IPsec tunnel drops or comes back (vpn_down)
//	POST /lab/disk?pct=N         disk use
//	POST /lab/send?kind=K&src=IP one syslog line (kinds: see sophos.Fake.Line)
//	GET  /lab/state              calls, Sets (must stay 0), WAN, tunnels
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/wizard815/auto/internal/sophos"
)

func main() {
	api := flag.String("api", "127.0.0.3:4444", "the XML API (HTTPS)")
	control := flag.String("control", "127.0.0.3:4480", "the lab's control page (HTTP)")
	hub := flag.String("syslog", "", "the hub's syslog address (UDP); empty is off")
	from := flag.String("from", "127.0.0.3", "the address syslog is sent from")
	every := flag.Duration("every", 15*time.Second, "how often a line of ordinary traffic is sent")
	internet := flag.String("internet", "", "a TCP address that stands for the internet: it listens only while the WAN is up (for a tcp check)")
	flag.Parse()
	f := sophos.NewFake()
	if p := os.Getenv("FIREWALL_PASSWORD"); p != "" {
		f.Password = p
	}
	if u := os.Getenv("FIREWALL_USER"); u != "" {
		f.User = u
	}

	var conn *net.UDPConn
	if *hub != "" {
		raddr, err := net.ResolveUDPAddr("udp", *hub)
		if err != nil {
			log.Fatal(err)
		}
		conn, err = net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(*from)}, raddr)
		if err != nil {
			log.Fatal(err)
		}
	}
	send := func(kind, src string) {
		if conn == nil {
			return
		}
		if src == "" {
			src = "192.0.2.10"
		}
		conn.Write([]byte(f.Line(kind, src, time.Now())))
	}
	go func() {
		for range time.Tick(*every) {
			send("allowed", "192.0.2.10")
		}
	}()

	var inet net.Listener
	wan := func(up bool) {
		if *internet == "" {
			return
		}
		if !up && inet != nil {
			inet.Close()
			inet = nil
		}
		if up && inet == nil {
			l, err := net.Listen("tcp", *internet)
			if err != nil {
				log.Printf("internet stand-in: %v", err)
				return
			}
			inet = l
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
		}
	}
	wan(true)

	m := http.NewServeMux()
	m.HandleFunc("POST /lab/wan", func(w http.ResponseWriter, r *http.Request) {
		down := r.URL.Query().Get("down") == "1"
		f.Set(func(f *sophos.Fake) { f.WANDown = down })
		wan(!down)
		send(map[bool]string{true: "gateway_down", false: "gateway_up"}[down], "")
		w.WriteHeader(204)
	})
	m.HandleFunc("POST /lab/vpn", func(w http.ResponseWriter, r *http.Request) {
		down := r.URL.Query().Get("down") == "1"
		f.Set(func(f *sophos.Fake) {
			for i := range f.Tunnels {
				f.Tunnels[i].Status = map[bool]int{true: 0, false: 1}[down]
			}
		})
		if down {
			send("vpn_down", "")
		}
		w.WriteHeader(204)
	})
	m.HandleFunc("POST /lab/disk", func(w http.ResponseWriter, r *http.Request) {
		pct, _ := strconv.ParseFloat(r.URL.Query().Get("pct"), 64)
		f.Set(func(f *sophos.Fake) { f.DiskPct = pct })
		w.WriteHeader(204)
	})
	m.HandleFunc("POST /lab/send", func(w http.ResponseWriter, r *http.Request) {
		send(r.URL.Query().Get("kind"), r.URL.Query().Get("src"))
		w.WriteHeader(204)
	})
	m.HandleFunc("GET /lab/state", func(w http.ResponseWriter, r *http.Request) {
		var out map[string]any
		f.Set(func(f *sophos.Fake) {
			out = map[string]any{"calls": f.Calls, "sets": f.Sets, "wan_down": f.WANDown, "disk_pct": f.DiskPct, "tunnels": f.Tunnels}
		})
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	})
	go func() { log.Fatal(http.ListenAndServe(*control, m)) }()

	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	s := &http.Server{Addr: *api, Handler: f, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	log.Printf("pretend firewall: API https://%s (user %s), control http://%s, syslog to %q from %s", *api, f.User, *control, *hub, *from)
	log.Fatal(s.ListenAndServeTLS("", ""))
}

func selfSigned() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Sophos_CA_lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), DNSNames: []string{"fellaswall"}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}
