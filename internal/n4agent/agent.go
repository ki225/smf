// Package n4agent owns the shared N4 VIP inside an SMF Set member's pod.
//
// The agent runs in a sidecar container that shares the pod's network
// namespace and has NET_ADMIN. The SMF in the same pod connects over a Unix
// socket. The agent installs the VIP only while the SMF holds a valid Lease
// term, and withdraws it as soon as that term ends or the SMF process exits.
// When the SMF exits while it still holds the Lease, the agent releases the
// Lease so that the standby can take over without waiting for it to expire.
package n4agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Message types sent by the SMF.
const (
	// TypeHello identifies the SMF process and its Lease.
	TypeHello = "hello"
	// TypeLease reports the end of the current Lease term. Zero ends it now.
	TypeLease = "lease"
	// TypeAssign asks the agent to install the VIP for the given term.
	TypeAssign = "assign"
)

// Message is one newline-delimited JSON request from the SMF.
type Message struct {
	Type           string `json:"type"`
	Identity       string `json:"identity,omitempty"`
	LeaseNamespace string `json:"leaseNamespace,omitempty"`
	LeaseName      string `json:"leaseName,omitempty"`
	// ValidUntil is the end of the Lease term in Unix nanoseconds.
	ValidUntil int64 `json:"validUntil,omitempty"`
}

// Reply answers hello and assign.
type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// VIP changes the pod's network namespace.
type VIP interface {
	// Present reports whether the VIP is installed.
	Present() (bool, error)
	// Install adds the VIP. It must be idempotent.
	Install() error
	// Withdraw removes the VIP if it is installed.
	Withdraw() error
	// Announce sends gratuitous ARP for the VIP.
	Announce()
}

// LeaseReleaser releases the Lease if identity still holds it.
type LeaseReleaser interface {
	Release(ctx context.Context, namespace, name, identity string) (bool, error)
}

// Logger is the subset of logrus used by the agent.
type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// Agent serves one SMF connection at a time.
type Agent struct {
	vip      VIP
	releaser LeaseReleaser
	log      Logger
	now      func() time.Time

	// CheckInterval is how often the agent checks for the end of the term.
	CheckInterval time.Duration
	// HelloTimeout bounds the wait for the first message of a connection.
	HelloTimeout time.Duration
	// ReleaseTimeout bounds the Lease release after the SMF disconnects.
	ReleaseTimeout time.Duration

	mu         sync.Mutex
	installed  bool
	validUntil time.Time
}

// New returns an agent. releaser may be nil when the agent cannot reach the
// Kubernetes API; the Lease then expires on its own.
func New(vip VIP, releaser LeaseReleaser, log Logger) *Agent {
	return &Agent{
		vip: vip, releaser: releaser, log: log, now: time.Now,
		CheckInterval: 20 * time.Millisecond, HelloTimeout: 10 * time.Second, ReleaseTimeout: 2 * time.Second,
	}
}

// Cleanup withdraws a VIP left by a previous SMF process or agent.
func (a *Agent) Cleanup() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.withdrawLocked("agent cleanup")
}

// Serve handles connections until ctx is cancelled. A connection that is open
// when ctx ends is still served until the SMF disconnects, so that its exit
// can release the Lease; the caller bounds that wait by closing the listener
// and the connection.
func (a *Agent) Serve(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		a.Handle(conn)
	}
}

// Handle serves one SMF process until it disconnects.
func (a *Agent) Handle(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	encoder := json.NewEncoder(conn)

	if err := conn.SetReadDeadline(a.now().Add(a.HelloTimeout)); err != nil {
		a.log.Warnf("Set hello deadline: %v", err)
		return
	}
	hello, err := readMessage(reader)
	if err != nil || hello.Type != TypeHello || hello.Identity == "" {
		a.log.Warnf("Rejected SMF connection without a valid hello: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	// A new SMF process starts as a standby: any VIP left behind is stale.
	if err := a.Cleanup(); err != nil {
		_ = encoder.Encode(Reply{Error: err.Error()})
		return
	}
	if err := encoder.Encode(Reply{OK: true}); err != nil {
		return
	}
	a.log.Infof("SMF %s connected", hello.Identity)

	watchCtx, stopWatch := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() { defer close(watched); a.watchTerm(watchCtx) }()

serve:
	for {
		msg, err := readMessage(reader)
		if err != nil {
			break
		}
		switch msg.Type {
		case TypeLease:
			a.setTerm(msg.ValidUntil)
		case TypeAssign:
			reply := Reply{OK: true}
			if err := a.assign(msg.ValidUntil); err != nil {
				reply = Reply{Error: err.Error()}
			}
			if encoder.Encode(reply) != nil {
				break serve
			}
		default:
			a.log.Warnf("Ignored SMF message of type %q", msg.Type)
		}
	}
	stopWatch()
	<-watched
	a.disconnected(hello)
}

func readMessage(reader *bufio.Reader) (Message, error) {
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return Message{}, err
	}
	var msg Message
	if err := json.Unmarshal(line, &msg); err != nil {
		return Message{}, fmt.Errorf("decode SMF message: %w", err)
	}
	return msg, nil
}

func (a *Agent) setTerm(validUntil int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.validUntil = time.Unix(0, validUntil)
	if validUntil == 0 {
		a.validUntil = time.Time{}
	}
	a.expireLocked()
}

func (a *Agent) assign(validUntil int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if validUntil != 0 {
		a.validUntil = time.Unix(0, validUntil)
	}
	if !a.now().Before(a.validUntil) {
		return errors.New("the Lease term has already ended")
	}
	if err := a.vip.Install(); err != nil {
		// A partial install must not outlive this request.
		_ = a.vip.Withdraw()
		return fmt.Errorf("install VIP: %w", err)
	}
	a.installed = true
	go a.vip.Announce()
	a.log.Infof("Installed the N4 VIP for a Lease term ending at %s", a.validUntil.Format(time.RFC3339Nano))
	return nil
}

func (a *Agent) watchTerm(ctx context.Context) {
	ticker := time.NewTicker(a.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.mu.Lock()
			a.expireLocked()
			a.mu.Unlock()
		}
	}
}

// expireLocked withdraws the VIP at the end of the term. The SMF stops N4 I/O
// at the same instant (validUntil), well before another member can acquire
// the Lease (leaseDuration after the last renewal).
func (a *Agent) expireLocked() {
	if a.installed && !a.now().Before(a.validUntil) {
		if err := a.withdrawLocked("Lease term ended"); err != nil {
			a.log.Errorf("Withdraw the N4 VIP: %v", err)
		}
	}
}

func (a *Agent) withdrawLocked(reason string) error {
	present, err := a.vip.Present()
	if err != nil {
		return fmt.Errorf("check VIP: %w", err)
	}
	if present {
		if err := a.vip.Withdraw(); err != nil {
			return fmt.Errorf("withdraw VIP: %w", err)
		}
		a.log.Infof("Withdrew the N4 VIP: %s", reason)
	}
	a.installed = false
	return nil
}

// disconnected runs after the SMF process closed its connection, which
// happens only when that process exits. The VIP goes first, so the next
// active never shares the address with this pod.
func (a *Agent) disconnected(hello Message) {
	a.mu.Lock()
	err := a.withdrawLocked("SMF disconnected")
	a.validUntil = time.Time{}
	a.mu.Unlock()
	if err != nil {
		// Releasing the Lease now could let the next active install the VIP
		// while this pod still answers for it; let the Lease expire instead.
		a.log.Errorf("SMF %s disconnected and the N4 VIP could not be withdrawn: %v", hello.Identity, err)
		return
	}
	if a.releaser == nil || hello.LeaseName == "" {
		a.log.Infof("SMF %s disconnected", hello.Identity)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.ReleaseTimeout)
	defer cancel()
	released, err := a.releaser.Release(ctx, hello.LeaseNamespace, hello.LeaseName, hello.Identity)
	switch {
	case err != nil:
		a.log.Warnf("SMF %s disconnected; Lease release failed, it will expire: %v", hello.Identity, err)
	case released:
		a.log.Infof("SMF %s disconnected; released its Lease", hello.Identity)
	default:
		a.log.Infof("SMF %s disconnected without holding the Lease", hello.Identity)
	}
}
