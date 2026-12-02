package ebpf

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nextron-Labs/aurora-linux/lib/consumer/sigma"
	"github.com/Nextron-Labs/aurora-linux/lib/logging"
	"github.com/Nextron-Labs/aurora-linux/lib/provider"
	log "github.com/sirupsen/logrus"
)

func processEvent(cmdline, parentCmdline string) *ebpfEvent {
	return &ebpfEvent{
		id:     provider.EventIdentifier{ProviderName: ProviderName, EventID: EventIDProcessCreation},
		source: SourceProcessExec,
		fields: buildExecFieldsMap(4243, 4242, 0, "/usr/bin/x", "/usr/bin/x", cmdline, false,
			"/root", "", "root", "/usr/bin/bash", parentCmdline),
	}
}

func recordOfType(t *testing.T, events []provider.Event, typ string) *ebpfEvent {
	t.Helper()
	for _, e := range events {
		if e.Value("type").String == typ {
			return e.(*ebpfEvent)
		}
	}
	t.Fatalf("no %s record", typ)
	return nil
}

func TestKeywordValuesPerEventType(t *testing.T) {
	p := processEvent("sleep 1", "bash -c python3 -m http.server 8001 & sleep 1")
	if got := p.KeywordValues(); len(got) != 1 || got[0] != "sleep 1" {
		t.Fatalf("process keyword values = %q, want only its own command line", got)
	}

	f := &ebpfEvent{id: provider.EventIdentifier{EventID: EventIDFileEvent},
		fields: buildFileFieldsMap(1, 0, "/etc/ld.so.preload", "/usr/bin/bash", "root", 0)}
	if got := f.KeywordValues(); len(got) != 1 || got[0] != "/etc/ld.so.preload" {
		t.Fatalf("file keyword values = %q", got)
	}

	n := &ebpfEvent{id: provider.EventIdentifier{EventID: EventIDNetworkConnection},
		fields: buildNetFieldsMap(&netProcess{pid: 1, image: "/usr/bin/curl", user: "root"},
			netConn{srcIP: "10.0.0.2", srcPort: 40000, dstIP: "10.0.0.1", dstPort: 443, dstHostname: "example.com", initiated: true})}
	if got := n.KeywordValues(); len(got) != 0 {
		t.Fatalf("network keyword values = %q, want none", got)
	}

	// Root's exec: the SYSCALL record's uid=0, pid=4242 and exe are its own;
	// EXECVE and PATH records only offer theirs.
	recs := auditRecordsForExec(execProc("/usr/bin/run-parts", "run-parts", 0), "/usr/bin/run-parts",
		[]string{"run-parts", "--lsbsysinit", "--list", "/lib/lsb/init-functions.d"})
	execve := strings.Join(recordOfType(t, recs, "EXECVE").KeywordValues(), "|")
	for _, v := range []string{"run-parts", "--list", "/lib/lsb/init-functions.d", "run-parts --lsbsysinit --list /lib/lsb/init-functions.d"} {
		if !strings.Contains("|"+execve+"|", "|"+v+"|") {
			t.Errorf("EXECVE keyword values %q lack %q", execve, v)
		}
	}
	for _, v := range []string{"0", "4242", "/usr/bin/run-parts"} {
		if strings.Contains("|"+execve+"|", "|"+v+"|") {
			t.Errorf("EXECVE keyword values %q contain the SYSCALL field value %q", execve, v)
		}
	}
	path := strings.Join(recordOfType(t, recs, "PATH").KeywordValues(), "|")
	if !strings.Contains(path, "/usr/bin/run-parts") || strings.Contains("|"+path+"|", "|4242|") {
		t.Errorf("PATH keyword values = %q", path)
	}
	syscall := strings.Join(recordOfType(t, recs, "SYSCALL").KeywordValues(), "|")
	if !strings.Contains("|"+syscall+"|", "|4242|") || !strings.Contains("|"+syscall+"|", "|0|") {
		t.Errorf("SYSCALL keyword values = %q, want its own pid and uid", syscall)
	}
}

// Rules modelled on the shipped ones that raised false positives.
var keywordTestRules = map[string]string{
	// lnx_shell_susp_commands: logsource product only.
	"shell.yml": `title: Test Shell Keyword
id: 00000000-0000-0000-0000-000000000001
logsource:
    product: linux
detection:
    keywords:
        - '-m http.server'
    condition: keywords
level: high
`,
	// lnx_file_copy: two keyword lists.
	"copy.yml": `title: Test Remote File Copy
id: 00000000-0000-0000-0000-000000000002
logsource:
    product: linux
detection:
    tools:
        - 'rsync '
    filter:
        - ':'
    condition: tools and filter
level: low
`,
	// lnx_auditd_system_shutdown_reboot
	"shutdown.yml": `title: Test Shutdown
id: 00000000-0000-0000-0000-000000000003
logsource:
    product: linux
    service: auditd
detection:
    execve:
        type: 'EXECVE'
    shutdowncmd:
        - 'shutdown'
    init:
        - 'init'
    initselection:
        - 0
        - 6
    condition: execve and (shutdowncmd or (init and initselection))
level: informational
`,
}

func keywordTestConsumer(t *testing.T) (*sigma.SigmaConsumer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range keywordTestRules {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	logger := log.New()
	logger.SetOutput(&out)
	logger.SetFormatter(&logging.JSONFormatter{})
	c := sigma.New(sigma.Config{Logger: logger, MinLevel: "info", NoCollapseWS: true, LogsourceServices: []string{"auditd"}})
	if err := c.InitializeWithRules([]string{dir}); err != nil {
		t.Fatal(err)
	}
	return c, &out
}

func matchedTitles(t *testing.T, c *sigma.SigmaConsumer, out *bytes.Buffer, events ...provider.Event) []string {
	t.Helper()
	out.Reset()
	for _, e := range events {
		if err := c.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	var titles []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad output line %q: %v", line, err)
		}
		if s, ok := m["sigma_title"].(string); ok {
			titles = append(titles, s)
		}
	}
	return titles
}

func TestKeywordRulesMatchOncePerCommand(t *testing.T) {
	c, out := keywordTestConsumer(t)
	parent := "bash -c python3 -m http.server 8001 & sleep 1; id"
	execs := func(cmdline, parentCmdline, image string, argv ...string) []provider.Event {
		evs := []provider.Event{processEvent(cmdline, parentCmdline)}
		return append(evs, auditRecordsForExec(execProc(image, argv[0], 0), image, argv)...)
	}

	// The shell command itself matches once (process event; its EXECVE record
	// is skipped by rules without service), its children not at all.
	var events []provider.Event
	events = append(events, execs(parent, "bash /scripts/run.sh", "/usr/bin/bash", "bash", "-c", "python3 -m http.server 8001 & sleep 1; id")...)
	events = append(events, execs("sleep 1", parent, "/usr/bin/sleep", "sleep", "1")...)
	events = append(events, execs("id", parent, "/usr/bin/id", "id")...)
	if got := matchedTitles(t, c, out, events...); strings.Join(got, ",") != "Test Shell Keyword" {
		t.Fatalf("matches = %v, want one Test Shell Keyword", got)
	}

	// "rsync " from the parent's command line and ":" from the child's own
	// must not combine.
	if got := matchedTitles(t, c, out, processEvent("/usr/bin/dpkg --configure liblzma5:arm64", "apt-get install -y rsync lsof")); len(got) != 0 {
		t.Fatalf("cross-field keyword match: %v", got)
	}
	// A real remote copy still matches.
	if got := matchedTitles(t, c, out, processEvent("rsync -a /etc/ backup@host:/srv/", "bash")); strings.Join(got, ",") != "Test Remote File Copy" {
		t.Fatalf("rsync to a remote host = %v", got)
	}
}

func TestIntegerKeywordsIgnoreSyscallFieldsOnExecve(t *testing.T) {
	c, out := keywordTestConsumer(t)
	exec := func(argv ...string) []provider.Event {
		return auditRecordsForExec(execProc("/usr/bin/"+argv[0], argv[0], 0), "/usr/bin/"+argv[0], argv)
	}
	// Root's EXECVE with "init" in an argument: uid=0 is not an argument.
	for _, argv := range [][]string{
		{"run-parts", "--lsbsysinit", "--list", "/lib/lsb/init-functions.d"},
		{"runc", "init"},
		{"sh", "/etc/init.d/cron", "stop"},
	} {
		if got := matchedTitles(t, c, out, exec(argv...)...); len(got) != 0 {
			t.Errorf("%v matched %v", argv, got)
		}
	}
	for _, argv := range [][]string{{"init", "0"}, {"telinit", "6"}, {"shutdown", "-h", "now"}} {
		if got := matchedTitles(t, c, out, exec(argv...)...); strings.Join(got, ",") != "Test Shutdown" {
			t.Errorf("%v matched %v, want Test Shutdown once", argv, got)
		}
	}
}
