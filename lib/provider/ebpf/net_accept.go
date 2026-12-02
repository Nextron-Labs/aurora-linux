package ebpf

import (
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	log "github.com/sirupsen/logrus"
)

// The programs of net_accept.c, in order of preference: fentry on
// security_sock_graft sees every accept path (TCP, MPTCP, io_uring), also for
// threads already blocked in accept() when it is attached; fexit on
// inet_accept is the fallback where the kernel has no security_sock_graft.
const (
	netGraftProgram  = "net_sock_graft"
	netAcceptProgram = "net_inet_accept"
)

// initNetAccept loads the optional accept() hook (net_accept.c) into the
// network monitor's ring buffer and attaches it. Once it is attached, the
// inet_sock_set_state tracepoint stops reporting inbound connections
// (net_config) and the hook reports them with the accepting process instead.
// Where it cannot attach (no fentry/fexit, e.g. arm64 before 6.0), the
// tracepoint keeps reporting inbound connections without a process.
func (l *Listener) initNetAccept(objs *netMonitorObjects) {
	fallback := func(err error, msg string) {
		entry := log.NewEntry(log.StandardLogger())
		if err != nil {
			entry = entry.WithError(err)
		}
		entry.Info(msg + "; inbound connections are reported without the accepting process")
	}
	spec, err := loadNetAccept()
	if err != nil {
		fallback(err, "Network accept hook unavailable")
		return
	}
	pruneMissingAttachTargets(spec, "net_accept")
	name, hook := selectNetAcceptProgram(spec)
	if name == "" {
		fallback(nil, "Network accept hook target missing in this kernel")
		return
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		MapReplacements: map[string]*ebpf.Map{
			"net_events":      objs.NetEvents,
			"net_lost_events": objs.NetLostEvents,
			"self_pids":       objs.SelfPids,
		},
	})
	if err != nil {
		fallback(classifyBPFError(err, "net_accept"), "Network accept hook unavailable")
		return
	}
	lnk, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name], AttachType: spec.Programs[name].AttachType})
	if err != nil {
		coll.Close()
		fallback(err, "Network accept hook could not attach")
		return
	}
	// Only now: until the hook is live, the tracepoint keeps reporting.
	if err := objs.NetConfig.Put(uint32(0), uint32(1)); err != nil {
		lnk.Close()
		coll.Close()
		fallback(err, "Network accept hook could not be enabled")
		return
	}
	l.netAcceptColl, l.netAcceptLink = coll, lnk
	entry := log.WithField("hook", hook)
	if name == netAcceptProgram {
		entry.Warn("Network accept hook attached through inet_accept (the kernel has no security_sock_graft): inbound connections to MPTCP listeners on kernel 6.5+ are missed")
		return
	}
	entry.Info("Network accept hook attached; inbound connections are attributed to the accepting process")
}

// selectNetAcceptProgram keeps the preferred program the kernel supports in
// spec and removes the other one. It returns the program and its hook, or ""
// if the kernel has neither.
func selectNetAcceptProgram(spec *ebpf.CollectionSpec) (name, hook string) {
	for _, n := range []string{netGraftProgram, netAcceptProgram} {
		if p, ok := spec.Programs[n]; ok && name == "" {
			name, hook = n, p.AttachTo
			continue
		}
		delete(spec.Programs, n)
	}
	return name, hook
}

// closeNetAccept detaches the accept hook.
func (l *Listener) closeNetAccept() {
	if l.netAcceptLink != nil {
		l.netAcceptLink.Close()
		l.netAcceptLink = nil
	}
	if l.netAcceptColl != nil {
		l.netAcceptColl.Close()
		l.netAcceptColl = nil
	}
}
