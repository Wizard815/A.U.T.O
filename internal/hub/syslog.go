package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wizard815/auto/internal/report"
	"github.com/wizard815/auto/internal/sophos"
)

// Syslog takes Sophos firewalls' syslog, UDP and TCP, from the addresses
// in From only. The agents never listen, so this lives in the hub. Lines
// become findings on the machine whose agent watches that firewall
// (sophos: in its agent.yaml, same name), counts for Overseer every
// minute, and the notable lines for Overseer to keep.
type Syslog struct {
	Addr   string                // ":5140"
	From   map[netip.Addr]string // source address -> firewall name
	Limits sophos.Limits
	// MaxPerSec caps lines parsed per firewall per second; the rest are only counted.
	MaxPerSec int

	mu      sync.Mutex
	watches map[string]*sophos.Watch
	second  map[string]int
	secAt   int64
	skipped map[string]int
	refused int
	seq     uint64 // numbers the lines sent to Overseer, so two alike never share an id
	startNs int64
	// Key makes user-name pseudonyms; keep it the same across restarts.
	Key []byte
	now func() time.Time
}

// ParseSyslogFrom reads AUTO_SYSLOG_FROM: "fellaswall=192.168.20.1,lab=10.0.0.1".
func ParseSyslogFrom(s string) (map[netip.Addr]string, error) {
	out := map[netip.Addr]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, ip, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("AUTO_SYSLOG_FROM: %q should be name=address, like fellaswall=192.168.20.1", part)
		}
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return nil, fmt.Errorf("AUTO_SYSLOG_FROM: %q isn't an IP address", ip)
		}
		if (sophos.Config{Name: strings.TrimSpace(name), SNMP: &sophos.SNMPConfig{}}).Check() != nil {
			return nil, fmt.Errorf("AUTO_SYSLOG_FROM: name %q must be lower-case letters, digits, - or _", name)
		}
		out[a.Unmap()] = strings.TrimSpace(name)
	}
	if len(out) == 0 {
		return nil, errors.New("AUTO_SYSLOG_FROM is empty: list the firewalls that may send, like fellaswall=192.168.20.1")
	}
	return out, nil
}

func (s *Syslog) init() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watches != nil {
		return
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.MaxPerSec <= 0 {
		s.MaxPerSec = 2000
	}
	s.watches, s.second, s.skipped = map[string]*sophos.Watch{}, map[string]int{}, map[string]int{}
	s.startNs = s.now().UnixNano()
	seen := map[string]bool{}
	for _, name := range s.From {
		if !seen[name] {
			seen[name] = true
			s.watches[name] = sophos.NewWatch(name, s.Limits, s.now())
		}
	}
	if s.Key == nil {
		s.Key = make([]byte, 32)
		rand.Read(s.Key)
	}
}

// Handle takes one line from src. Lines from anywhere else are dropped.
func (s *Syslog) Handle(src netip.Addr, raw string) bool {
	s.init()
	name, ok := s.From[src.Unmap()]
	if !ok {
		s.mu.Lock()
		s.refused++
		s.mu.Unlock()
		return false
	}
	now := s.now()
	s.mu.Lock()
	if sec := now.Unix(); sec != s.secAt {
		s.secAt, s.second = sec, map[string]int{}
	}
	s.second[name]++
	over := s.second[name] > s.MaxPerSec
	if over {
		s.skipped[name]++
	}
	w := s.watches[name]
	s.mu.Unlock()
	if over {
		return true
	}
	if len(raw) > 8192 {
		raw = raw[:8192]
	}
	if l, ok := sophos.Parse(raw, now); ok {
		w.Add(l, now)
	}
	return true
}

// Findings is what one firewall's logs say now; nil when it doesn't send here.
func (s *Syslog) Findings(name string) []report.Finding {
	if s == nil {
		return nil
	}
	s.init()
	s.mu.Lock()
	w := s.watches[name]
	s.mu.Unlock()
	if w == nil {
		return nil
	}
	return w.Findings(s.now())
}

// Names are the firewalls that may send.
func (s *Syslog) Names() []string {
	s.init()
	var out []string
	for n := range s.watches {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (s *Syslog) pseudo(user string) string {
	m := hmac.New(sha256.New, s.Key)
	m.Write([]byte(strings.ToLower(user)))
	return "user-" + hex.EncodeToString(m.Sum(nil))[:8]
}

// Records drains the counts and notable lines into Overseer records:
// counts as "metrics" (telemetry, kept for years), lines as readable
// "firewall" records with user names swapped for pseudonyms.
func (s *Syslog) Records() []map[string]any {
	s.init()
	now := s.now().UTC()
	ts := now.Format(time.RFC3339)
	var recs []map[string]any
	for _, name := range s.Names() {
		s.mu.Lock()
		w, skipped := s.watches[name], s.skipped[name]
		s.skipped[name] = 0
		s.mu.Unlock()
		counts, lines, dropped := w.Drain()
		l := map[string]string{"firewall": name}
		var samples []map[string]any
		for _, k := range sophos.Kinds {
			samples = append(samples, map[string]any{"name": "sophos_log_" + k, "labels": l, "value": counts[k]})
		}
		samples = append(samples, map[string]any{"name": "sophos_log_skipped", "labels": l, "value": skipped + dropped})
		if last := w.Last(); !last.IsZero() {
			samples = append(samples, map[string]any{"name": "sophos_log_age_s", "labels": l, "value": int(now.Sub(last).Seconds())})
		}
		recs = append(recs, map[string]any{"id": "sophos-" + name + "-" + ts, "ts": ts, "kind": "metrics", "data": map[string]any{"samples": samples}})
		for _, ln := range lines {
			msg := ln.Message
			user := ""
			if ln.User != "" {
				user = s.pseudo(ln.User)
				msg = strings.ReplaceAll(msg, ln.User, user)
			}
			text := fmt.Sprintf("%s firewall %s: %s %s/%s", ln.At.UTC().Format(time.RFC3339), name, sophos.Kind(ln), ln.Type, ln.Component)
			for _, p := range [][2]string{{"subtype", ln.Subtype}, {"status", ln.Status}, {"src", ln.Src}, {"dst", ln.Dst}, {"user", user}, {"rule", ln.Rule}, {"threat", ln.Threat}, {"message", msg}} {
				if p[1] != "" {
					text += " " + p[0] + "=" + p[1]
				}
			}
			s.mu.Lock()
			s.seq++
			id := fmt.Sprintf("sophos-%s-%d-%d", name, s.startNs, s.seq)
			s.mu.Unlock()
			recs = append(recs, map[string]any{"id": id, "ts": ln.At.UTC().Format(time.RFC3339),
				"kind": "firewall", "text": text, "data": map[string]any{"firewall": name, "kind": sophos.Kind(ln), "log_type": ln.Type,
					"log_component": ln.Component, "log_subtype": ln.Subtype, "severity": ln.Severity, "src_ip": ln.Src, "dst_ip": ln.Dst, "user": user}})
		}
	}
	return recs
}

// Serve listens on Addr (UDP and TCP) until ctx ends.
func (s *Syslog) Serve(ctx context.Context, logf func(string, ...any)) error {
	s.init()
	pc, err := net.ListenPacket("udp", s.Addr)
	if err != nil {
		return fmt.Errorf("syslog udp %s: %v", s.Addr, err)
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("syslog tcp %s: %v", s.Addr, err)
	}
	go func() {
		<-ctx.Done()
		pc.Close()
		ln.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() == nil {
					logf("syslog udp: %v", err)
				}
				return
			}
			src, _ := netip.ParseAddrPort(addr.String())
			for _, l := range bytes.Split(buf[:n], []byte{'\n'}) {
				if len(bytes.TrimSpace(l)) > 0 {
					s.Handle(src.Addr(), string(l))
				}
			}
		}
	}()
	conns := map[netip.Addr]int{}
	var cmu sync.Mutex
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			logf("syslog tcp: %v", err)
			time.Sleep(time.Second)
			continue
		}
		ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		src := ap.Addr().Unmap()
		cmu.Lock()
		_, allowed := s.From[src]
		if !allowed || conns[src] >= 8 {
			cmu.Unlock()
			if !allowed {
				s.mu.Lock()
				s.refused++
				s.mu.Unlock()
			}
			c.Close()
			continue
		}
		conns[src]++
		cmu.Unlock()
		go func() {
			defer func() {
				c.Close()
				cmu.Lock()
				conns[src]--
				cmu.Unlock()
			}()
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 64<<10), 64<<10)
			sc.Split(splitSyslog)
			for {
				c.SetReadDeadline(time.Now().Add(15 * time.Minute))
				if !sc.Scan() {
					return
				}
				if t := strings.TrimSpace(sc.Text()); t != "" {
					s.Handle(src, t)
				}
			}
		}()
	}
}

// splitSyslog reads TCP syslog framed either way RFC 6587 allows: a
// length and a space before each message, or a newline after it.
func splitSyslog(data []byte, atEOF bool) (int, []byte, error) {
	if len(data) == 0 {
		return 0, nil, nil
	}
	if data[0] >= '1' && data[0] <= '9' {
		if sp := bytes.IndexByte(data, ' '); sp > 0 && sp <= 6 {
			if n, err := strconv.Atoi(string(data[:sp])); err == nil && sp+1 < len(data) && data[sp+1] == '<' {
				if len(data) >= sp+1+n {
					return sp + 1 + n, data[sp+1 : sp+1+n], nil
				}
				if !atEOF {
					return 0, nil, nil
				}
			}
		}
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, bytes.TrimRight(data[:i], "\r"), nil
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}
