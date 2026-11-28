// Package report holds what an agent sends the hub and what the hub sends
// back. Both sides import it, so the wire format lives in one place.
package report

import "time"

// Version is the wire version. The hub refuses reports from a newer one.
const Version = 1

// Snapshot is one look at a machine. Probes that fail leave their part
// empty and add a line to Errors; a report is never refused for that.
type Snapshot struct {
	TakenAt    time.Time   `json:"taken_at"`
	Host       Host        `json:"host"`
	CPU        CPU         `json:"cpu"`
	Mem        Mem         `json:"mem"`
	Disks      []Disk      `json:"disks,omitempty"`
	Temps      []Temp      `json:"temps,omitempty"`
	SMART      []Smart     `json:"smart,omitempty"`
	Failed     []string    `json:"failed_services,omitempty"`
	Containers []Container `json:"containers,omitempty"`
	Net        []NetIf     `json:"net,omitempty"`
	Reach      []Reach     `json:"reach,omitempty"`
	Bench      *Bench      `json:"bench,omitempty"`
	Unraid     *Unraid     `json:"unraid,omitempty"`
	Linux      *Linux      `json:"linux,omitempty"`
	Plugins    []Plugin    `json:"plugins,omitempty"`
	Errors     []string    `json:"errors,omitempty"`
}

// Unraid is the array as Unraid itself sees it (emhttp's var.ini and
// disks.ini), so no plugin or privileged container is needed.
type Unraid struct {
	ArrayState    string       `json:"array_state"` // STARTED, STOPPED, ...
	ParityRunning bool         `json:"parity_running,omitempty"`
	ParityPct     float64      `json:"parity_pct,omitempty"`
	ParityErrors  int64        `json:"parity_errors,omitempty"` // from the last check
	ParityAt      int64        `json:"parity_at,omitempty"`     // when the last check ended (unix)
	Disks         []UnraidDisk `json:"disks,omitempty"`
}

type UnraidDisk struct {
	Name   string `json:"name"` // parity, disk1, cache, ...
	Device string `json:"device,omitempty"`
	Status string `json:"status"` // DISK_OK, DISK_DSBL, DISK_INVALID, ...
	TempC  int64  `json:"temp_c,omitempty"`
	Errors int64  `json:"errors,omitempty"`
	Type   string `json:"type,omitempty"`
}

// Linux is what a normal distro adds: updates, reboots, memory kills, log errors.
type Linux struct {
	Distro          string `json:"distro,omitempty"` // apt, dnf, pacman
	Updates         int    `json:"updates"`
	SecurityUpdates int    `json:"security_updates"`
	UpdatesAt       int64  `json:"updates_at,omitempty"`
	RebootNeeded    bool   `json:"reboot_needed,omitempty"`
	RebootWhy       string `json:"reboot_why,omitempty"`
	OOMKills        int    `json:"oom_kills_1h"`
	JournalErrors   int    `json:"journal_errors_1h"`
	LastErrors      string `json:"last_errors,omitempty"` // a few recent error lines, secrets removed
}

// Plugin is one plugin's last answer.
type Plugin struct {
	Name     string             `json:"name"`
	Metrics  map[string]float64 `json:"metrics,omitempty"`
	Problems []Finding          `json:"problems,omitempty"`
	Err      string             `json:"err,omitempty"`
	At       time.Time          `json:"at"`
}

// Metric is one extra number with labels, for Overseer.
type Metric struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

type Host struct {
	Name     string `json:"name"`
	OS       string `json:"os"`       // linux, windows, darwin
	Platform string `json:"platform"` // e.g. "unraid 7.2", "ubuntu 24.04", "Microsoft Windows 11 Pro"
	Kernel   string `json:"kernel,omitempty"`
	Arch     string `json:"arch"`
	Model    string `json:"model,omitempty"` // DMI vendor + product, for live boots
	Serial   string `json:"serial,omitempty"`
	UptimeS  uint64 `json:"uptime_s"`
	Virtual  string `json:"virtual,omitempty"` // "docker", "kvm", ...
	Live     bool   `json:"live,omitempty"`    // booted from the A.U.T.O USB stick
}

type CPU struct {
	Model   string  `json:"model,omitempty"`
	Cores   int     `json:"cores"`
	Threads int     `json:"threads"`
	UsedPct float64 `json:"used_pct"`
	Load1   float64 `json:"load1"`
	Load5   float64 `json:"load5"`
	Load15  float64 `json:"load15"`
}

type Mem struct {
	TotalMB     uint64  `json:"total_mb"`
	UsedPct     float64 `json:"used_pct"`
	SwapTotalMB uint64  `json:"swap_total_mb"`
	SwapUsedPct float64 `json:"swap_used_pct"`
}

type Disk struct {
	Mount         string  `json:"mount"`
	Device        string  `json:"device,omitempty"`
	FS            string  `json:"fs,omitempty"`
	TotalGB       float64 `json:"total_gb"`
	UsedPct       float64 `json:"used_pct"`
	InodesUsedPct float64 `json:"inodes_used_pct,omitempty"`
}

type Temp struct {
	Sensor string  `json:"sensor"`
	C      float64 `json:"c"`
	HighC  float64 `json:"high_c,omitempty"`
}

// Smart is one drive's health from smartctl. Err is set when smartctl ran
// but couldn't read the drive.
type Smart struct {
	Device      string `json:"device"`
	Model       string `json:"model,omitempty"`
	Passed      bool   `json:"passed"`
	Reallocated int64  `json:"reallocated,omitempty"`
	Pending     int64  `json:"pending,omitempty"`
	PowerOnH    int64  `json:"power_on_h,omitempty"`
	TempC       int64  `json:"temp_c,omitempty"`
	WearPct     int64  `json:"wear_pct,omitempty"` // NVMe percentage used
	Err         string `json:"err,omitempty"`
}

type Container struct {
	Name     string `json:"name"`
	State    string `json:"state"`            // running, exited, restarting, ...
	Health   string `json:"health,omitempty"` // healthy, unhealthy, starting
	ExitCode int    `json:"exit_code,omitempty"`
	Restarts int    `json:"restarts,omitempty"`
}

type NetIf struct {
	Name  string   `json:"name"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs,omitempty"`
}

type Reach struct {
	Target string  `json:"target"`
	OK     bool    `json:"ok"`
	Ms     float64 `json:"ms,omitempty"`
	Err    string  `json:"err,omitempty"`
}

// Bench is a quick performance check: a few seconds of CPU hashing, a
// memory copy and a 256 MB write and read in the agent's work folder.
type Bench struct {
	At          time.Time `json:"at"`
	CPUScore    float64   `json:"cpu_score"`     // MB/s of SHA-256 on one core
	CPUAllScore float64   `json:"cpu_all_score"` // the same on every core
	MemMBs      float64   `json:"mem_mbs"`
	DiskWriteMB float64   `json:"disk_write_mbs"`
	DiskReadMB  float64   `json:"disk_read_mbs"`
	DiskPath    string    `json:"disk_path,omitempty"`
}

// Action is a fix (or a look) the agent will run, from its own list.
type Action struct {
	Name    string   `json:"name"`
	Targets []string `json:"targets,omitempty"` // services or containers it may touch; empty = no target
	Changes bool     `json:"changes"`           // false for looks (logs, benchmark, recheck)
}

// Report is what the agent posts every round.
type Report struct {
	Version  int       `json:"version"`
	Agent    string    `json:"agent"` // agent build, e.g. "0.1.0"
	Snapshot Snapshot  `json:"snapshot"`
	Actions  []Action  `json:"actions"`
	Results  []Result  `json:"results,omitempty"`
	Spooled  bool      `json:"spooled,omitempty"` // sent late, from the offline spool
	Findings []Finding `json:"findings,omitempty"`
	Hub      string    `json:"hub,omitempty"` // which hub URL got through
}

// Finding is one problem a rule saw.
type Finding struct {
	Key      string   `json:"key"`   // stable id, e.g. "disk:/mnt/cache"
	Check    string   `json:"check"` // disk, inodes, memory, cpu, temp, smart, service, container, reach, bench, probe, offline
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	Evidence string   `json:"evidence,omitempty"`
	Fixes    []Fix    `json:"fixes,omitempty"` // what might help, before the agent's list is applied
	Sustain  int      `json:"sustain,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// Fix names an action and its target.
type Fix struct {
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
}

// Severities.
const (
	Info = "info"
	Warn = "warn"
	Crit = "crit"
)

// Job is an action the hub hands the agent: a look, or a fix Wizard said Yes to.
type Job struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
}

// Result is how a job went.
type Result struct {
	ID     string    `json:"id"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	OK     bool      `json:"ok"`
	Output string    `json:"output,omitempty"`
	Err    string    `json:"err,omitempty"`
	At     time.Time `json:"at"`
}

// JoinRequest is the agent's first call.
type JoinRequest struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	OS    string `json:"os"`
	Model string `json:"model,omitempty"`
	// Serial is hashed before it's stored. A live boot uses it to come back
	// as the same machine next time.
	Serial string `json:"serial,omitempty"`
	Live   bool   `json:"live,omitempty"`
}

type JoinReply struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token"`
}

// ReportReply tells the agent when to come back and what to do now.
type ReportReply struct {
	NextS int   `json:"next_s"`
	Jobs  []Job `json:"jobs,omitempty"`
	Bench bool  `json:"bench,omitempty"` // run a benchmark in the next round
}
