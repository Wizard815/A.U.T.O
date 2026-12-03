// Package db is the hub's SQLite store: machines, samples, findings and
// the decisions on them, proposals, jobs, incidents and the event feed.
package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/wizard815/auto/internal/report"
)

var ErrNotFound = errors.New("not found")

type DB struct{ *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, hash TEXT NOT NULL, failed INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, name TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS machines (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, os TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '',
  serial_hash TEXT NOT NULL DEFAULT '', live INTEGER NOT NULL DEFAULT 0, token_hash TEXT NOT NULL UNIQUE,
  joined_at INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0, interval_s INTEGER NOT NULL DEFAULT 60,
  agent TEXT NOT NULL DEFAULT '', actions TEXT NOT NULL DEFAULT '[]', snapshot TEXT NOT NULL DEFAULT '{}',
  note TEXT NOT NULL DEFAULT '', auto_fix TEXT NOT NULL DEFAULT '[]', hub TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS codes (hash TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, expires INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS samples (machine_id TEXT NOT NULL, ts INTEGER NOT NULL, cpu REAL, mem REAL, swap REAL, load5 REAL,
  disk_max REAL, temp_max REAL, bench TEXT NOT NULL DEFAULT '', extra TEXT NOT NULL DEFAULT '', pushed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (machine_id, ts));
CREATE INDEX IF NOT EXISTS samples_push ON samples(pushed, ts);
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id TEXT NOT NULL, key TEXT NOT NULL,
  check_ TEXT NOT NULL, severity TEXT NOT NULL, summary TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '', fixes TEXT NOT NULL DEFAULT '[]',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, streak INTEGER NOT NULL DEFAULT 1, sustain INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'open', layer TEXT NOT NULL DEFAULT '', verdict TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0, decided_sev TEXT NOT NULL DEFAULT '', incident_id INTEGER NOT NULL DEFAULT 0, resolved_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS findings_open ON findings(machine_id, status, key);
CREATE TABLE IF NOT EXISTS proposals (id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, finding_id INTEGER NOT NULL DEFAULT 0,
  incident_id INTEGER NOT NULL DEFAULT 0, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', why TEXT NOT NULL DEFAULT '',
  by_ TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'waiting', created INTEGER NOT NULL, decided INTEGER NOT NULL DEFAULT 0, job_id TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, machine_id TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '',
  look INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'queued', created INTEGER NOT NULL, sent_at INTEGER NOT NULL DEFAULT 0,
  done_at INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL DEFAULT 0, output TEXT NOT NULL DEFAULT '', err TEXT NOT NULL DEFAULT '',
  proposal_id TEXT NOT NULL DEFAULT '', by_ TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(machine_id, status);
CREATE TABLE IF NOT EXISTS incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id TEXT NOT NULL, finding_id INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', created INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, role TEXT NOT NULL,
  content TEXT NOT NULL, ts INTEGER NOT NULL, meta TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, machine TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, text TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}', timeline INTEGER NOT NULL DEFAULT 0, pushed INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS events_push ON events(pushed, id);
CREATE TABLE IF NOT EXISTS offline (id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
  ts INTEGER NOT NULL, summary TEXT NOT NULL, added INTEGER NOT NULL);
`

func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	d, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1)
	if _, err := d.Exec(schema); err != nil {
		return nil, fmt.Errorf("setting up %s: %v", path, err)
	}
	// Columns added after the first release.
	d.Exec(`ALTER TABLE samples ADD COLUMN extra TEXT NOT NULL DEFAULT ''`)
	return &DB{d}, nil
}

func now() int64 { return time.Now().Unix() }

// ---- users and sessions ----

type User struct {
	Name        string
	Hash        string
	Failed      int
	LockedUntil int64
}

func (d *DB) AddUser(ctx context.Context, name, hash string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO users(name, hash) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET hash=excluded.hash, failed=0, locked_until=0`, name, hash)
	return err
}

func (d *DB) GetUser(ctx context.Context, name string) (*User, error) {
	u := &User{}
	err := d.QueryRowContext(ctx, `SELECT name, hash, failed, locked_until FROM users WHERE name=?`, name).Scan(&u.Name, &u.Hash, &u.Failed, &u.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

func (d *DB) CountUsers(ctx context.Context) (n int) {
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return
}

func (d *DB) SetFailed(ctx context.Context, name string, failed int, until int64) error {
	_, err := d.ExecContext(ctx, `UPDATE users SET failed=?, locked_until=? WHERE name=?`, failed, until, name)
	return err
}

func (d *DB) AddSession(ctx context.Context, hash, name string, exp time.Time) error {
	d.ExecContext(ctx, `DELETE FROM sessions WHERE expires < ?`, now())
	_, err := d.ExecContext(ctx, `INSERT INTO sessions(hash, name, expires) VALUES(?, ?, ?)`, hash, name, exp.Unix())
	return err
}

func (d *DB) SessionUser(ctx context.Context, hash string) (*User, error) {
	var name string
	err := d.QueryRowContext(ctx, `SELECT name FROM sessions WHERE hash=? AND expires > ?`, hash, now()).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return d.GetUser(ctx, name)
}

func (d *DB) DropSession(ctx context.Context, hash string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM sessions WHERE hash=?`, hash)
	return err
}

func (d *DB) DropSessionsOf(ctx context.Context, name string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM sessions WHERE name=?`, name)
	return err
}

// ---- join codes ----

type Code struct {
	Hash    string `json:"-"`
	Kind    string `json:"kind"` // once | stick
	Label   string `json:"label"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	Uses    int    `json:"uses"`
	Revoked bool   `json:"revoked"`
	ID      string `json:"id"` // first 8 of the hash, to revoke it
}

func (d *DB) AddCode(ctx context.Context, c Code) error {
	_, err := d.ExecContext(ctx, `INSERT INTO codes(hash, kind, label, created, expires) VALUES(?,?,?,?,?)`, c.Hash, c.Kind, c.Label, now(), c.Expires)
	return err
}

// UseCode checks a code and counts the use. A "once" code works one time.
func (d *DB) UseCode(ctx context.Context, hash string) (*Code, error) {
	c := &Code{Hash: hash}
	var rev int
	err := d.QueryRowContext(ctx, `SELECT kind, label, created, expires, uses, revoked FROM codes WHERE hash=?`, hash).Scan(&c.Kind, &c.Label, &c.Created, &c.Expires, &c.Uses, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if rev == 1 || c.Expires < now() || (c.Kind == "once" && c.Uses > 0) {
		return nil, ErrNotFound
	}
	res, err := d.ExecContext(ctx, `UPDATE codes SET uses=uses+1 WHERE hash=? AND (kind != 'once' OR uses = 0)`, hash)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return c, nil
}

func (d *DB) Codes(ctx context.Context) ([]Code, error) {
	rows, err := d.QueryContext(ctx, `SELECT hash, kind, label, created, expires, uses, revoked FROM codes WHERE expires > ? AND revoked = 0 AND NOT (kind='once' AND uses>0) ORDER BY created DESC`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Code
	for rows.Next() {
		var c Code
		var rev int
		rows.Scan(&c.Hash, &c.Kind, &c.Label, &c.Created, &c.Expires, &c.Uses, &rev)
		c.Revoked, c.ID = rev == 1, c.Hash[:8]
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) RevokeCode(ctx context.Context, id string) error {
	if len(id) != 8 {
		return ErrNotFound
	}
	res, err := d.ExecContext(ctx, `UPDATE codes SET revoked=1 WHERE substr(hash,1,8)=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- machines ----

type Machine struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	OS        string          `json:"os"`
	Model     string          `json:"model,omitempty"`
	Serial    string          `json:"-"`
	Live      bool            `json:"live"`
	JoinedAt  int64           `json:"joined_at"`
	LastSeen  int64           `json:"last_seen"`
	IntervalS int             `json:"interval_s"`
	Agent     string          `json:"agent"`
	Actions   []report.Action `json:"actions"`
	Snapshot  report.Snapshot `json:"snapshot"`
	Note      string          `json:"note,omitempty"`
	AutoFix   []string        `json:"auto_fix"`
	Hub       string          `json:"hub,omitempty"`
}

const machineCols = `id, name, os, model, serial_hash, live, joined_at, last_seen, interval_s, agent, actions, snapshot, note, auto_fix, hub`

func scanMachine(sc interface{ Scan(...any) error }) (*Machine, error) {
	m := &Machine{}
	var live int
	var acts, snap, af string
	if err := sc.Scan(&m.ID, &m.Name, &m.OS, &m.Model, &m.Serial, &live, &m.JoinedAt, &m.LastSeen, &m.IntervalS, &m.Agent, &acts, &snap, &m.Note, &af, &m.Hub); err != nil {
		return nil, err
	}
	m.Live = live == 1
	json.Unmarshal([]byte(acts), &m.Actions)
	json.Unmarshal([]byte(snap), &m.Snapshot)
	json.Unmarshal([]byte(af), &m.AutoFix)
	if m.AutoFix == nil {
		m.AutoFix = []string{}
	}
	return m, nil
}

func (d *DB) AddMachine(ctx context.Context, m *Machine, tokenHash string) error {
	live := 0
	if m.Live {
		live = 1
	}
	_, err := d.ExecContext(ctx, `INSERT INTO machines(id, name, os, model, serial_hash, live, token_hash, joined_at) VALUES(?,?,?,?,?,?,?,?)`,
		m.ID, m.Name, m.OS, m.Model, m.Serial, live, tokenHash, now())
	return err
}

// Rejoin gives an existing machine (a live boot of the same PC) a new token.
func (d *DB) Rejoin(ctx context.Context, id, tokenHash string) error {
	_, err := d.ExecContext(ctx, `UPDATE machines SET token_hash=? WHERE id=?`, tokenHash, id)
	return err
}

func (d *DB) MachineByToken(ctx context.Context, tokenHash string) (*Machine, error) {
	m, err := scanMachine(d.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE token_hash=?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

func (d *DB) Machine(ctx context.Context, id string) (*Machine, error) {
	m, err := scanMachine(d.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE id=? OR name=?`, id, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

func (d *DB) MachineBySerial(ctx context.Context, serial string) (*Machine, error) {
	if serial == "" {
		return nil, ErrNotFound
	}
	m, err := scanMachine(d.QueryRowContext(ctx, `SELECT `+machineCols+` FROM machines WHERE serial_hash=? ORDER BY joined_at LIMIT 1`, serial))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return m, err
}

func (d *DB) NameTaken(ctx context.Context, name string) bool {
	var n int
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM machines WHERE name=?`, name).Scan(&n)
	return n > 0
}

func (d *DB) Machines(ctx context.Context) ([]*Machine, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+machineCols+` FROM machines ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Machine
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (d *DB) Seen(ctx context.Context, id string, r report.Report, interval int, hub string) error {
	acts, _ := json.Marshal(r.Actions)
	snap, _ := json.Marshal(r.Snapshot)
	_, err := d.ExecContext(ctx, `UPDATE machines SET last_seen=?, agent=?, actions=?, snapshot=?, interval_s=?, os=?, model=CASE WHEN ?='' THEN model ELSE ? END, hub=? WHERE id=?`,
		now(), r.Agent, string(acts), string(snap), interval, r.Snapshot.Host.OS, r.Snapshot.Host.Model, r.Snapshot.Host.Model, hub, id)
	return err
}

func (d *DB) SetMachine(ctx context.Context, id, note string, autoFix []string) error {
	af, _ := json.Marshal(autoFix)
	_, err := d.ExecContext(ctx, `UPDATE machines SET note=?, auto_fix=? WHERE id=?`, note, string(af), id)
	return err
}

func (d *DB) RemoveMachine(ctx context.Context, id string) error {
	for _, q := range []string{`DELETE FROM samples WHERE machine_id=?`, `DELETE FROM jobs WHERE machine_id=?`, `UPDATE proposals SET status='expired' WHERE machine_id=? AND status='waiting'`, `DELETE FROM machines WHERE id=?`} {
		if _, err := d.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

// ---- samples ----

type Sample struct {
	Machine string          `json:"machine"`
	TS      int64           `json:"ts"`
	CPU     float64         `json:"cpu"`
	Mem     float64         `json:"mem"`
	Swap    float64         `json:"swap"`
	Load5   float64         `json:"load5"`
	DiskMax float64         `json:"disk_max"`
	TempMax float64         `json:"temp_max"`
	Bench   *report.Bench   `json:"bench,omitempty"`
	Extra   []report.Metric `json:"extra,omitempty"`
}

func SampleOf(machineID string, s report.Snapshot) Sample {
	out := Sample{Machine: machineID, TS: s.TakenAt.Unix(), CPU: s.CPU.UsedPct, Mem: s.Mem.UsedPct, Swap: s.Mem.SwapUsedPct, Load5: s.CPU.Load5, Bench: s.Bench}
	for _, d := range s.Disks {
		out.DiskMax = max(out.DiskMax, d.UsedPct)
	}
	for _, t := range s.Temps {
		out.TempMax = max(out.TempMax, t.C)
	}
	out.Extra = Extra(s)
	return out
}

// Extra is the numbers beyond the fixed ones: Unraid drives, distro
// updates and plugins, each named for Overseer.
func Extra(s report.Snapshot) []report.Metric {
	var out []report.Metric
	if u := s.Unraid; u != nil {
		for _, d := range u.Disks {
			if d.TempC > 0 {
				out = append(out, report.Metric{Name: "auto_unraid_disk_temp_c", Labels: map[string]string{"disk": d.Name}, Value: float64(d.TempC)})
			}
			out = append(out, report.Metric{Name: "auto_unraid_disk_errors", Labels: map[string]string{"disk": d.Name}, Value: float64(d.Errors)})
		}
		if u.ParityRunning {
			out = append(out, report.Metric{Name: "auto_unraid_parity_pct", Value: u.ParityPct})
		}
	}
	if l := s.Linux; l != nil {
		out = append(out, report.Metric{Name: "auto_linux_updates", Value: float64(l.Updates)},
			report.Metric{Name: "auto_linux_security_updates", Value: float64(l.SecurityUpdates)},
			report.Metric{Name: "auto_linux_journal_errors_1h", Value: float64(l.JournalErrors)},
			report.Metric{Name: "auto_linux_oom_kills_1h", Value: float64(l.OOMKills)})
	}
	for _, p := range s.Plugins {
		for k, v := range p.Metrics {
			out = append(out, report.Metric{Name: "auto_plugin_" + k, Labels: map[string]string{"plugin": p.Name}, Value: v})
		}
	}
	return out
}

func (d *DB) AddSample(ctx context.Context, s Sample) error {
	b := ""
	if s.Bench != nil {
		j, _ := json.Marshal(s.Bench)
		b = string(j)
	}
	x := ""
	if len(s.Extra) > 0 {
		j, _ := json.Marshal(s.Extra)
		x = string(j)
	}
	_, err := d.ExecContext(ctx, `INSERT OR IGNORE INTO samples(machine_id, ts, cpu, mem, swap, load5, disk_max, temp_max, bench, extra) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		s.Machine, s.TS, s.CPU, s.Mem, s.Swap, s.Load5, s.DiskMax, s.TempMax, b, x)
	return err
}

func (d *DB) scanSamples(rows *sql.Rows, err error) ([]Sample, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sample
	for rows.Next() {
		var s Sample
		var b, x string
		rows.Scan(&s.Machine, &s.TS, &s.CPU, &s.Mem, &s.Swap, &s.Load5, &s.DiskMax, &s.TempMax, &b, &x)
		if x != "" {
			json.Unmarshal([]byte(x), &s.Extra)
		}
		if b != "" {
			s.Bench = &report.Bench{}
			json.Unmarshal([]byte(b), s.Bench)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

const sampleCols = `machine_id, ts, cpu, mem, swap, load5, disk_max, temp_max, bench, extra`

func (d *DB) Samples(ctx context.Context, machine string, since int64) ([]Sample, error) {
	return d.scanSamples(d.QueryContext(ctx, `SELECT `+sampleCols+` FROM samples WHERE machine_id=? AND ts>=? ORDER BY ts`, machine, since))
}

// Benches are the last n benchmarks, newest first, not counting the one at skipTS.
func (d *DB) Benches(ctx context.Context, machine string, n int, skipTS int64) ([]report.Bench, error) {
	ss, err := d.scanSamples(d.QueryContext(ctx, `SELECT `+sampleCols+` FROM samples WHERE machine_id=? AND bench != '' AND ts != ? ORDER BY ts DESC LIMIT ?`, machine, skipTS, n))
	var out []report.Bench
	for _, s := range ss {
		out = append(out, *s.Bench)
	}
	return out, err
}

func (d *DB) UnpushedSamples(ctx context.Context, n int) ([]Sample, error) {
	return d.scanSamples(d.QueryContext(ctx, `SELECT `+sampleCols+` FROM samples WHERE pushed=0 ORDER BY ts LIMIT ?`, n))
}

func (d *DB) MarkSamplesPushed(ctx context.Context, ss []Sample) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, s := range ss {
		tx.ExecContext(ctx, `UPDATE samples SET pushed=1 WHERE machine_id=? AND ts=?`, s.Machine, s.TS)
	}
	return tx.Commit()
}

// Prune drops samples older than days, and pushed events older than days.
func (d *DB) Prune(ctx context.Context, days int) {
	cut := time.Now().AddDate(0, 0, -days).Unix()
	d.ExecContext(ctx, `DELETE FROM samples WHERE ts < ? AND (pushed=1 OR ts < ?)`, cut, cut-30*86400)
	d.ExecContext(ctx, `DELETE FROM events WHERE ts < ? AND (pushed=1 OR ts < ?)`, cut, cut-30*86400)
}

// Setting reads one saved setting; ok is false when it was never saved.
func (d *DB) Setting(ctx context.Context, key string) (value string, ok bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

// SetSetting saves one setting.
func (d *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}
