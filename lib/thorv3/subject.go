package thorv3

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	thorlog "github.com/NextronSystems/jsonlog/thorlog/v3"
)

// Aurora event IDs (see lib/provider/ebpf and lib/provider/syslog).
const (
	eventProcessCreation   = 1
	eventNetworkConnection = 3
	eventFile              = 11
	eventBPF               = 100
	eventAudit             = 200
	eventSyslog            = 300
)

// subject is the THOR object an event is rendered as.
type subject struct {
	obj       thorlog.ObservedObject
	ancestors thorlog.Ancestors
	// field returns a pointer to the part of obj that holds the event field,
	// or nil when the event field has no place in obj.
	field func(eventField string) any
}

// buildSubject maps an Aurora event onto a THOR object. The subject types of
// the THOR log are fixed, so each event source picks the closest one:
//
//	process creation  -> process
//	network connection -> process with one connection
//	file creation     -> file, the creating process as its ancestor
//	eBPF program load -> eBPF program, the loading process as its ancestor
//	auditd-style record, anything else -> audit log entry
//	syslog line       -> log line
func buildSubject(eventID uint16, f map[string]string, at time.Time) subject {
	switch eventID {
	case eventProcessCreation:
		return processSubject(f, at)
	case eventNetworkConnection:
		return networkSubject(f, at)
	case eventFile:
		return fileSubject(f, at)
	case eventBPF:
		return bpfSubject(f, at)
	case eventSyslog:
		return syslogSubject(f)
	default:
		return auditSubject(f)
	}
}

func atoi32(s string) int32 {
	n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 32)
	return int32(n)
}

func atou32(s string) uint32 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	return uint32(n)
}

// imageFile describes a process's executable. The THOR schema requires an
// image object, so a process whose executable is unknown (one that has already
// exited, for example) gets a file with an empty path, not null.
func imageFile(p string) *thorlog.File {
	file := thorlog.NewFile(p)
	file.Exists = thorlog.ExistenceUnknown
	return file
}

// newProcess fills what process creation, network and ancestor processes share.
// created is the process's start time, or the zero time when the event does
// not tell it: only a process creation event happens at the process's start.
func newProcess(f map[string]string, created time.Time) *thorlog.Process {
	process := thorlog.NewProcess(atoi32(f["ProcessId"]))
	process.Name = path.Base(f["Image"])
	if f["Image"] == "" {
		process.Name = ""
	}
	process.Cmdline = f["CommandLine"]
	process.User = f["User"]
	process.Image = imageFile(f["Image"])
	process.ParentInfo.Pid = atoi32(f["ParentProcessId"])
	process.ParentInfo.Exe = f["ParentImage"]
	process.ParentInfo.CommandLine = f["ParentCommandLine"]
	process.Created = created
	process.Session = f["LogonId"]
	process.Handles = []thorlog.ProcessHandle{}
	process.Threads = []thorlog.Thread{}
	process.Connections = []thorlog.ProcessConnection{}
	return process
}

func processSubject(f map[string]string, at time.Time) subject {
	process := newProcess(f, at)
	return subject{
		obj: process,
		field: func(name string) any {
			switch name {
			case "Image":
				if process.Image != nil {
					return &process.Image.Path
				}
			case "CommandLine":
				return &process.Cmdline
			case "User":
				return &process.User
			case "ProcessId":
				return &process.Pid
			case "ParentImage":
				return &process.ParentInfo.Exe
			case "ParentCommandLine":
				return &process.ParentInfo.CommandLine
			case "ParentProcessId":
				return &process.ParentInfo.Pid
			case "LogonId":
				return &process.Session
			}
			return nil
		},
	}
}

func networkSubject(f map[string]string, _ time.Time) subject {
	process := newProcess(f, time.Time{})
	// Aurora reports an outbound connection when the handshake starts and an
	// inbound one when accept() returns it.
	status := "ESTABLISHED"
	if f["Initiated"] == "true" {
		status = "SYN_SENT"
	}
	// As in Sysmon, Source is the end that opened the connection: for an
	// inbound connection (Initiated "false") that is the remote client, and
	// Destination is the local listener. THOR's ip and port are always the
	// local end.
	inbound := f["Initiated"] == "false"
	localIP, localPort, remoteIP, remotePort := "SourceIp", "SourcePort", "DestinationIp", "DestinationPort"
	if inbound {
		localIP, localPort, remoteIP, remotePort = remoteIP, remotePort, localIP, localPort
	}
	process.Connections = []thorlog.ProcessConnection{{
		Status:     status,
		Ip:         f[localIP],
		Port:       atou32(f[localPort]),
		RemoteIp:   f[remoteIP],
		RemotePort: atou32(f[remotePort]),
		Protocol:   f["Protocol"],
	}}
	process.ConnectionCount = 1
	return subject{
		obj: process,
		field: func(name string) any {
			conn := &process.Connections[0]
			switch name {
			case "Image":
				if process.Image != nil {
					return &process.Image.Path
				}
			case "ProcessId":
				return &process.Pid
			case localIP:
				return &conn.Ip
			case localPort:
				return &conn.Port
			case remoteIP:
				return &conn.RemoteIp
			case remotePort:
				return &conn.RemotePort
			case "Protocol":
				return &conn.Protocol
			}
			return nil
		},
	}
}

// actorAncestor describes the process behind a file or eBPF event.
func actorAncestor(f map[string]string, per string) thorlog.Ancestors {
	if f["Image"] == "" && f["ProcessId"] == "" {
		return nil
	}
	return thorlog.Ancestors{{
		Per:      per,
		TopLevel: true,
		Distance: 1,
		Object:   newProcess(f, time.Time{}),
	}}
}

func fileSubject(f map[string]string, _ time.Time) subject {
	file := thorlog.NewFile(f["TargetFilename"])
	file.Exists = thorlog.ExistenceUnknown
	return subject{
		obj:       file,
		ancestors: actorAncestor(f, "file creation"),
		field: func(name string) any {
			if name == "TargetFilename" {
				return &file.Path
			}
			return nil
		},
	}
}

func bpfSubject(f map[string]string, at time.Time) subject {
	prog := thorlog.NewEBPFProgram()
	prog.Name = f["BpfProgramName"]
	prog.User = f["User"]
	prog.ProgramType = f["BpfProgramType"]
	prog.LoadTime = at
	prog.Maps = []string{}
	prog.Functions = []string{}
	return subject{
		obj:       prog,
		ancestors: actorAncestor(f, bpfAction(f["BpfCommand"])),
		field: func(name string) any {
			switch name {
			case "BpfProgramName":
				return &prog.Name
			case "User":
				return &prog.User
			case "BpfProgramType":
				return &prog.ProgramType
			}
			return nil
		},
	}
}

// bpfAction describes what the loading process did: the program's
// link_type is where it is attached, which a bpf() call does not tell, so the
// command goes into the ancestor's "per" instead.
func bpfAction(command string) string {
	if command == "" {
		return "eBPF program load"
	}
	return "bpf(" + command + ")"
}

func syslogSubject(f map[string]string) subject {
	line := thorlog.NewLogLine()
	line.Line = f["raw"]
	if line.Line == "" {
		line.Line = f["message"]
	}
	return subject{
		obj: line,
		field: func(name string) any {
			if name == "raw" || name == "message" {
				return &line.Line
			}
			return nil
		},
	}
}

// auditSubject keeps every field of the record: an audit log entry is a list
// of key/value pairs, so no event field is without a place.
func auditSubject(f map[string]string) subject {
	entry := thorlog.NewAuditLogEntry()
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		entry.Entry = append(entry.Entry, thorlog.KeyValue{Key: k, Value: f[k]})
	}
	return subject{
		obj: entry,
		field: func(name string) any {
			if p := entry.Entry.Find(name); p != nil {
				return p
			}
			return nil
		},
	}
}
