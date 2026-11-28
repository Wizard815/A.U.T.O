package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/wizard815/auto/internal/report"
)

// ---- findings ----

type Finding struct {
	ID         int64        `json:"id"`
	Machine    string       `json:"machine"`
	Key        string       `json:"key"`
	Check      string       `json:"check"`
	Severity   string       `json:"severity"`
	Summary    string       `json:"summary"`
	Evidence   string       `json:"evidence,omitempty"`
	Fixes      []report.Fix `json:"fixes,omitempty"`
	FirstSeen  int64        `json:"first_seen"`
	LastSeen   int64        `json:"last_seen"`
	Streak     int          `json:"streak"`
	Sustain    int          `json:"sustain"`
	Status     string       `json:"status"`
	Layer      string       `json:"layer,omitempty"` // rule, memory, decide, chat, wizard
	Verdict    string       `json:"verdict,omitempty"`
	Reason     string       `json:"reason,omitempty"`
	Model      string       `json:"model,omitempty"`
	DecidedAt  int64        `json:"decided_at,omitempty"`
	DecidedSev string       `json:"-"`
	Incident   int64        `json:"incident,omitempty"`
	ResolvedAt int64        `json:"resolved_at,omitempty"`
}

const findingCols = `id, machine_id, key, check_, severity, summary, evidence, fixes, first_seen, last_seen, streak, sustain, status, layer, verdict, reason, model, decided_at, decided_sev, incident_id, resolved_at`

func scanFindings(rows *sql.Rows, err error) ([]Finding, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		var fx string
		if err := rows.Scan(&f.ID, &f.Machine, &f.Key, &f.Check, &f.Severity, &f.Summary, &f.Evidence, &fx, &f.FirstSeen, &f.LastSeen, &f.Streak, &f.Sustain, &f.Status, &f.Layer, &f.Verdict, &f.Reason, &f.Model, &f.DecidedAt, &f.DecidedSev, &f.Incident, &f.ResolvedAt); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(fx), &f.Fixes)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (d *DB) OpenFindings(ctx context.Context, machine string) ([]Finding, error) {
	if machine == "" {
		return scanFindings(d.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE status='open' ORDER BY last_seen DESC`))
	}
	return scanFindings(d.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE status='open' AND machine_id=? ORDER BY key`, machine))
}

func (d *DB) RecentFindings(ctx context.Context, machine string, since int64, limit int) ([]Finding, error) {
	return scanFindings(d.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE (machine_id=? OR ?='') AND last_seen>=? ORDER BY last_seen DESC LIMIT ?`, machine, machine, since, limit))
}

func (d *DB) Finding(ctx context.Context, id int64) (*Finding, error) {
	fs, err := scanFindings(d.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if len(fs) == 0 {
		return nil, ErrNotFound
	}
	return &fs[0], nil
}

// LastDecision is the newest decided finding with this key on this machine
// within since, so a known problem reuses its decision.
func (d *DB) LastDecision(ctx context.Context, machine, key string, since int64) (*Finding, error) {
	fs, err := scanFindings(d.QueryContext(ctx, `SELECT `+findingCols+` FROM findings WHERE machine_id=? AND key=? AND decided_at>=? AND layer!='' ORDER BY decided_at DESC LIMIT 1`, machine, key, since))
	if err != nil || len(fs) == 0 {
		return nil, ErrNotFound
	}
	return &fs[0], nil
}

func (d *DB) CountKey(ctx context.Context, machine, key string, since int64) (n int) {
	d.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE machine_id=? AND key=? AND first_seen>=?`, machine, key, since).Scan(&n)
	return
}

func (d *DB) AddFinding(ctx context.Context, machine string, f report.Finding, at int64) (int64, error) {
	fx, _ := json.Marshal(f.Fixes)
	sustain := max(f.Sustain, 1)
	res, err := d.ExecContext(ctx, `INSERT INTO findings(machine_id, key, check_, severity, summary, evidence, fixes, first_seen, last_seen, sustain) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		machine, f.Key, f.Check, f.Severity, f.Summary, f.Evidence, string(fx), at, at, sustain)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) TouchFinding(ctx context.Context, id int64, f report.Finding, at int64) error {
	fx, _ := json.Marshal(f.Fixes)
	_, err := d.ExecContext(ctx, `UPDATE findings SET severity=?, summary=?, evidence=?, fixes=?, last_seen=?, streak=streak+1 WHERE id=?`,
		f.Severity, f.Summary, f.Evidence, string(fx), at, id)
	return err
}

func (d *DB) Decide(ctx context.Context, id int64, layer, verdict, reason, model, sev string) error {
	_, err := d.ExecContext(ctx, `UPDATE findings SET layer=?, verdict=?, reason=?, model=?, decided_at=?, decided_sev=? WHERE id=?`, layer, verdict, reason, model, now(), sev, id)
	return err
}

func (d *DB) SetFindingIncident(ctx context.Context, id, incident int64) error {
	_, err := d.ExecContext(ctx, `UPDATE findings SET incident_id=? WHERE id=?`, incident, id)
	return err
}

func (d *DB) Resolve(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE findings SET status='resolved', resolved_at=? WHERE id=?`, now(), id)
	return err
}

// Layers counts decided findings by who decided, since a time.
func (d *DB) Layers(ctx context.Context, since int64) (map[string]int, error) {
	rows, err := d.QueryContext(ctx, `SELECT layer, COUNT(*) FROM findings WHERE layer!='' AND decided_at>=? GROUP BY layer`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var l string
		var n int
		rows.Scan(&l, &n)
		out[l] = n
	}
	return out, rows.Err()
}

// ---- proposals ----

type Proposal struct {
	ID       string `json:"id"`
	Machine  string `json:"machine"`
	Finding  int64  `json:"finding,omitempty"`
	Incident int64  `json:"incident,omitempty"`
	Action   string `json:"action"`
	Target   string `json:"target,omitempty"`
	Why      string `json:"why"`
	By       string `json:"by"` // decide, chat, wizard
	Status   string `json:"status"`
	Created  int64  `json:"created"`
	Decided  int64  `json:"decided,omitempty"`
	Job      string `json:"job,omitempty"`
}

const propCols = `id, machine_id, finding_id, incident_id, action, target, why, by_, status, created, decided, job_id`

func scanProps(rows *sql.Rows, err error) ([]Proposal, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Proposal
	for rows.Next() {
		var p Proposal
		rows.Scan(&p.ID, &p.Machine, &p.Finding, &p.Incident, &p.Action, &p.Target, &p.Why, &p.By, &p.Status, &p.Created, &p.Decided, &p.Job)
		out = append(out, p)
	}
	return out, rows.Err()
}

// AddProposal skips a duplicate of one already waiting.
func (d *DB) AddProposal(ctx context.Context, p Proposal) (Proposal, bool, error) {
	ps, _ := scanProps(d.QueryContext(ctx, `SELECT `+propCols+` FROM proposals WHERE machine_id=? AND action=? AND target=? AND status='waiting'`, p.Machine, p.Action, p.Target))
	if len(ps) > 0 {
		return ps[0], false, nil
	}
	p.Status, p.Created = "waiting", now()
	_, err := d.ExecContext(ctx, `INSERT INTO proposals(`+propCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, p.ID, p.Machine, p.Finding, p.Incident, p.Action, p.Target, p.Why, p.By, p.Status, p.Created, 0, "")
	return p, true, err
}

func (d *DB) Proposal(ctx context.Context, id string) (*Proposal, error) {
	ps, err := scanProps(d.QueryContext(ctx, `SELECT `+propCols+` FROM proposals WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, ErrNotFound
	}
	return &ps[0], nil
}

func (d *DB) Proposals(ctx context.Context, status string, limit int) ([]Proposal, error) {
	return scanProps(d.QueryContext(ctx, `SELECT `+propCols+` FROM proposals WHERE status=? OR ?='' ORDER BY created DESC LIMIT ?`, status, status, limit))
}

// SetProposal moves a proposal on, only from the state it is expected in.
func (d *DB) SetProposal(ctx context.Context, id, from, to, job string) error {
	res, err := d.ExecContext(ctx, `UPDATE proposals SET status=?, decided=CASE WHEN decided=0 THEN ? ELSE decided END, job_id=CASE WHEN ?='' THEN job_id ELSE ? END WHERE id=? AND status=?`, to, now(), job, job, id, from)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ExpireProposals drops waiting ones older than age.
func (d *DB) ExpireProposals(ctx context.Context, age time.Duration) {
	d.ExecContext(ctx, `UPDATE proposals SET status='expired' WHERE status='waiting' AND created < ?`, time.Now().Add(-age).Unix())
}

// ---- jobs ----

type Job struct {
	ID       string `json:"id"`
	Machine  string `json:"machine"`
	Action   string `json:"action"`
	Target   string `json:"target,omitempty"`
	Look     bool   `json:"look"`
	Status   string `json:"status"`
	Created  int64  `json:"created"`
	SentAt   int64  `json:"sent_at,omitempty"`
	DoneAt   int64  `json:"done_at,omitempty"`
	OK       bool   `json:"ok"`
	Output   string `json:"output,omitempty"`
	Err      string `json:"err,omitempty"`
	Proposal string `json:"proposal,omitempty"`
	By       string `json:"by,omitempty"`
}

const jobCols = `id, machine_id, action, target, look, status, created, sent_at, done_at, ok, output, err, proposal_id, by_`

func scanJobs(rows *sql.Rows, err error) ([]Job, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		var look, ok int
		rows.Scan(&j.ID, &j.Machine, &j.Action, &j.Target, &look, &j.Status, &j.Created, &j.SentAt, &j.DoneAt, &ok, &j.Output, &j.Err, &j.Proposal, &j.By)
		j.Look, j.OK = look == 1, ok == 1
		out = append(out, j)
	}
	return out, rows.Err()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (d *DB) AddJob(ctx context.Context, j Job) error {
	_, err := d.ExecContext(ctx, `INSERT INTO jobs(id, machine_id, action, target, look, created, proposal_id, by_) VALUES(?,?,?,?,?,?,?,?)`,
		j.ID, j.Machine, j.Action, j.Target, b2i(j.Look), now(), j.Proposal, j.By)
	return err
}

// TakeJobs hands out queued jobs and marks them sent. Jobs sent but not
// answered in 10 minutes are sent again (the agent drops duplicates by
// cooldown for changing actions).
func (d *DB) TakeJobs(ctx context.Context, machine string) ([]Job, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	js, err := scanJobs(tx.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE machine_id=? AND (status='queued' OR (status='sent' AND look=1 AND sent_at < ?)) AND created > ? ORDER BY created LIMIT 10`,
		machine, now()-600, now()-86400))
	if err != nil {
		return nil, err
	}
	for _, j := range js {
		tx.ExecContext(ctx, `UPDATE jobs SET status='sent', sent_at=? WHERE id=?`, now(), j.ID)
	}
	return js, tx.Commit()
}

func (d *DB) FinishJob(ctx context.Context, machine string, r report.Result) (*Job, error) {
	status := "done"
	if !r.OK {
		status = "failed"
	}
	res, err := d.ExecContext(ctx, `UPDATE jobs SET status=?, done_at=?, ok=?, output=?, err=? WHERE id=? AND machine_id=? AND status IN ('queued','sent')`,
		status, now(), b2i(r.OK), r.Output, r.Err, r.ID, machine)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return d.Job(ctx, r.ID)
}

func (d *DB) Job(ctx context.Context, id string) (*Job, error) {
	js, err := scanJobs(d.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if len(js) == 0 {
		return nil, ErrNotFound
	}
	return &js[0], nil
}

func (d *DB) Jobs(ctx context.Context, machine string, limit int) ([]Job, error) {
	return scanJobs(d.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE machine_id=? OR ?='' ORDER BY created DESC LIMIT ?`, machine, machine, limit))
}

// ---- incidents ----

type Incident struct {
	ID       int64     `json:"id"`
	Machine  string    `json:"machine"`
	Finding  int64     `json:"finding,omitempty"`
	Title    string    `json:"title"`
	Status   string    `json:"status"`
	Created  int64     `json:"created"`
	Closed   int64     `json:"closed,omitempty"`
	Messages []Message `json:"messages,omitempty"`
}

type Message struct {
	ID      int64  `json:"id"`
	Role    string `json:"role"` // wizard, auto, tool, note
	Content string `json:"content"`
	TS      int64  `json:"ts"`
	Meta    string `json:"meta,omitempty"`
}

func (d *DB) AddIncident(ctx context.Context, machine string, finding int64, title string) (int64, error) {
	res, err := d.ExecContext(ctx, `INSERT INTO incidents(machine_id, finding_id, title, created) VALUES(?,?,?,?)`, machine, finding, title, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) Incident(ctx context.Context, id int64) (*Incident, error) {
	i := &Incident{}
	err := d.QueryRowContext(ctx, `SELECT id, machine_id, finding_id, title, status, created, closed FROM incidents WHERE id=?`, id).Scan(&i.ID, &i.Machine, &i.Finding, &i.Title, &i.Status, &i.Created, &i.Closed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.QueryContext(ctx, `SELECT id, role, content, ts, meta FROM messages WHERE incident_id=? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m Message
		rows.Scan(&m.ID, &m.Role, &m.Content, &m.TS, &m.Meta)
		i.Messages = append(i.Messages, m)
	}
	return i, rows.Err()
}

func (d *DB) Incidents(ctx context.Context, status string, limit int) ([]Incident, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, machine_id, finding_id, title, status, created, closed FROM incidents WHERE status=? OR ?='' ORDER BY created DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		var i Incident
		rows.Scan(&i.ID, &i.Machine, &i.Finding, &i.Title, &i.Status, &i.Created, &i.Closed)
		out = append(out, i)
	}
	return out, rows.Err()
}

func (d *DB) OpenIncidentFor(ctx context.Context, machine string, finding int64) (int64, bool) {
	var id int64
	err := d.QueryRowContext(ctx, `SELECT id FROM incidents WHERE machine_id=? AND finding_id=? AND status='open'`, machine, finding).Scan(&id)
	return id, err == nil
}

func (d *DB) CloseIncident(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE incidents SET status='closed', closed=? WHERE id=? AND status='open'`, now(), id)
	return err
}

func (d *DB) AddMessage(ctx context.Context, incident int64, role, content, meta string) error {
	_, err := d.ExecContext(ctx, `INSERT INTO messages(incident_id, role, content, ts, meta) VALUES(?,?,?,?,?)`, incident, role, content, now(), meta)
	return err
}

// ---- events ----

type Event struct {
	ID       int64          `json:"id"`
	TS       int64          `json:"ts"`
	Machine  string         `json:"machine,omitempty"`
	Kind     string         `json:"kind"` // finding, decision, fix, incident, joined, offline, back, note
	Text     string         `json:"text"`
	Data     map[string]any `json:"data,omitempty"`
	Timeline bool           `json:"timeline,omitempty"`
}

func (d *DB) AddEvent(ctx context.Context, e Event) error {
	if e.TS == 0 {
		e.TS = now()
	}
	b, _ := json.Marshal(e.Data)
	_, err := d.ExecContext(ctx, `INSERT INTO events(ts, machine, kind, text, data, timeline) VALUES(?,?,?,?,?,?)`, e.TS, e.Machine, e.Kind, e.Text, string(b), b2i(e.Timeline))
	return err
}

func scanEvents(rows *sql.Rows, err error) ([]Event, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var data string
		var tl int
		rows.Scan(&e.ID, &e.TS, &e.Machine, &e.Kind, &e.Text, &data, &tl)
		json.Unmarshal([]byte(data), &e.Data)
		e.Timeline = tl == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

func (d *DB) Events(ctx context.Context, machine string, limit int) ([]Event, error) {
	return scanEvents(d.QueryContext(ctx, `SELECT id, ts, machine, kind, text, data, timeline FROM events WHERE machine=? OR ?='' ORDER BY id DESC LIMIT ?`, machine, machine, limit))
}

func (d *DB) UnpushedEvents(ctx context.Context, n int) ([]Event, error) {
	return scanEvents(d.QueryContext(ctx, `SELECT id, ts, machine, kind, text, data, timeline FROM events WHERE pushed=0 ORDER BY id LIMIT ?`, n))
}

func (d *DB) MarkEventsPushed(ctx context.Context, upTo int64) error {
	_, err := d.ExecContext(ctx, `UPDATE events SET pushed=1 WHERE pushed=0 AND id<=?`, upTo)
	return err
}

// ---- offline reports ----

type Offline struct {
	ID      int64  `json:"id"`
	Machine string `json:"machine,omitempty"`
	Name    string `json:"name"`
	TS      int64  `json:"ts"`
	Summary string `json:"summary"`
	Added   int64  `json:"added"`
}

func (d *DB) AddOffline(ctx context.Context, o Offline) (int64, error) {
	res, err := d.ExecContext(ctx, `INSERT INTO offline(machine_id, name, ts, summary, added) VALUES(?,?,?,?,?)`, o.Machine, o.Name, o.TS, o.Summary, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (d *DB) Offlines(ctx context.Context, limit int) ([]Offline, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, machine_id, name, ts, summary, added FROM offline ORDER BY added DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Offline
	for rows.Next() {
		var o Offline
		rows.Scan(&o.ID, &o.Machine, &o.Name, &o.TS, &o.Summary, &o.Added)
		out = append(out, o)
	}
	return out, rows.Err()
}
