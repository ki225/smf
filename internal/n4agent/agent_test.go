package n4agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeVIP struct {
	mu         sync.Mutex
	present    bool
	installErr error
	events     []string
	announced  chan struct{}
}

func newFakeVIP() *fakeVIP { return &fakeVIP{announced: make(chan struct{}, 8)} }

func (v *fakeVIP) Present() (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.present, nil
}

func (v *fakeVIP) Install() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.installErr != nil {
		return v.installErr
	}
	v.present = true
	v.events = append(v.events, "install")
	return nil
}

func (v *fakeVIP) Withdraw() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.present {
		v.events = append(v.events, "withdraw")
	}
	v.present = false
	return nil
}

func (v *fakeVIP) Announce() { v.announced <- struct{}{} }

func (v *fakeVIP) isPresent() bool {
	present, _ := v.Present()
	return present
}

func (v *fakeVIP) history() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.events...)
}

type fakeReleaser struct {
	mu       sync.Mutex
	calls    []string
	vip      *fakeVIP
	sawVIP   bool
	released chan struct{}
}

func (r *fakeReleaser) Release(_ context.Context, namespace, name, identity string) (bool, error) {
	r.mu.Lock()
	r.calls = append(r.calls, namespace+"/"+name+"/"+identity)
	r.sawVIP = r.vip.isPresent()
	r.mu.Unlock()
	r.released <- struct{}{}
	return true, nil
}

type testLog struct{ t *testing.T }

func (l testLog) Infof(f string, a ...interface{})  { l.t.Logf(f, a...) }
func (l testLog) Warnf(f string, a ...interface{})  { l.t.Logf(f, a...) }
func (l testLog) Errorf(f string, a ...interface{}) { l.t.Logf(f, a...) }

type smf struct {
	conn   net.Conn
	reader *bufio.Reader
}

func (s *smf) send(t *testing.T, msg Message) {
	t.Helper()
	line, err := json.Marshal(msg)
	require.NoError(t, err)
	_, err = s.conn.Write(append(line, '\n'))
	require.NoError(t, err)
}

func (s *smf) reply(t *testing.T) Reply {
	t.Helper()
	require.NoError(t, s.conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	line, err := s.reader.ReadBytes('\n')
	require.NoError(t, err)
	var reply Reply
	require.NoError(t, json.Unmarshal(line, &reply))
	return reply
}

// connect starts Handle on one end of a pipe and says hello on the other.
func connect(t *testing.T, agent *Agent) (*smf, chan struct{}) {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); agent.Handle(server) }()
	s := &smf{conn: client, reader: bufio.NewReader(client)}
	s.send(t, Message{Type: TypeHello, Identity: "smf-0/1", LeaseNamespace: "ns", LeaseName: "lease"})
	require.True(t, s.reply(t).OK)
	return s, done
}

func newTestAgent(t *testing.T) (*Agent, *fakeVIP, *fakeReleaser) {
	vip := newFakeVIP()
	releaser := &fakeReleaser{vip: vip, released: make(chan struct{}, 1)}
	agent := New(vip, releaser, testLog{t})
	agent.CheckInterval = time.Millisecond
	return agent, vip, releaser
}

func TestHelloWithdrawsStaleVIP(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	vip.present = true // left by a killed SMF container in the same pod

	s, done := connect(t, agent)
	require.False(t, vip.isPresent())
	require.NoError(t, s.conn.Close())
	<-done
}

func TestAssignInstallsAndAnnouncesWithinTerm(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	s, done := connect(t, agent)

	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	require.True(t, s.reply(t).OK)
	require.True(t, vip.isPresent())
	<-vip.announced

	require.NoError(t, s.conn.Close())
	<-done
}

func TestAssignRefusesEndedTerm(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	s, done := connect(t, agent)

	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(-time.Millisecond).UnixNano()})
	reply := s.reply(t)
	require.False(t, reply.OK)
	require.NotEmpty(t, reply.Error)
	require.False(t, vip.isPresent())

	require.NoError(t, s.conn.Close())
	<-done
}

func TestFailedInstallLeavesNoVIP(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	s, done := connect(t, agent)
	vip.installErr = errors.New("RTNETLINK answers: Operation not permitted")

	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	require.False(t, s.reply(t).OK)
	require.False(t, vip.isPresent())

	require.NoError(t, s.conn.Close())
	<-done
}

// A paused SMF cannot withdraw the VIP itself. The agent withdraws it when
// the term the SMF last reported ends, which is before the Lease can expire.
func TestTermEndWithdrawsVIPWithoutTheSMF(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	s, done := connect(t, agent)

	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(50 * time.Millisecond).UnixNano()})
	require.True(t, s.reply(t).OK)
	require.Eventually(t, func() bool { return !vip.isPresent() }, 2*time.Second, time.Millisecond)

	require.NoError(t, s.conn.Close())
	<-done
}

func TestRenewalExtendsTheTerm(t *testing.T) {
	agent, vip, _ := newTestAgent(t)
	s, done := connect(t, agent)

	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(80 * time.Millisecond).UnixNano()})
	require.True(t, s.reply(t).OK)
	s.send(t, Message{Type: TypeLease, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	time.Sleep(200 * time.Millisecond)
	require.True(t, vip.isPresent())

	// Losing leadership reports a zero term.
	s.send(t, Message{Type: TypeLease})
	require.Eventually(t, func() bool { return !vip.isPresent() }, 2*time.Second, time.Millisecond)

	require.NoError(t, s.conn.Close())
	<-done
}

// When the SMF process dies, the VIP goes first and the Lease second, so the
// next active never installs the VIP while this pod still has it.
func TestDisconnectWithdrawsVIPThenReleasesLease(t *testing.T) {
	agent, vip, releaser := newTestAgent(t)
	s, done := connect(t, agent)
	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	require.True(t, s.reply(t).OK)

	require.NoError(t, s.conn.Close())
	<-done
	<-releaser.released
	require.False(t, vip.isPresent())
	require.False(t, releaser.sawVIP, "the Lease was released while the VIP was still installed")
	require.Equal(t, []string{"ns/lease/smf-0/1"}, releaser.calls)
	require.Equal(t, []string{"install", "withdraw"}, vip.history())
}

type failingWithdrawVIP struct{ *fakeVIP }

func (v failingWithdrawVIP) Withdraw() error { return errors.New("device busy") }

func TestDisconnectKeepsLeaseWhenVIPCannotBeWithdrawn(t *testing.T) {
	vip := newFakeVIP()
	releaser := &fakeReleaser{vip: vip, released: make(chan struct{}, 1)}
	agent := New(failingWithdrawVIP{vip}, releaser, testLog{t})
	s, done := connect(t, agent)
	s.send(t, Message{Type: TypeAssign, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	require.True(t, s.reply(t).OK)

	require.NoError(t, s.conn.Close())
	<-done
	require.Empty(t, releaser.calls)
}

func TestHelloIsRequired(t *testing.T) {
	agent, vip, releaser := newTestAgent(t)
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); agent.Handle(server) }()
	line, err := json.Marshal(Message{Type: TypeAssign, ValidUntil: time.Now().Add(time.Hour).UnixNano()})
	require.NoError(t, err)
	_, err = client.Write(append(line, '\n'))
	require.NoError(t, err)
	<-done
	require.False(t, vip.isPresent())
	require.Empty(t, releaser.calls)
}

func TestContainsAddress(t *testing.T) {
	out := "3: n4    inet 10.116.200.31/24 brd 10.116.200.255 scope global n4\\       valid_lft forever\n" +
		"3: n4    inet 10.116.200.32/24 scope global secondary n4\\       valid_lft forever\n"
	require.True(t, containsAddress(out, netip.MustParseAddr("10.116.200.32")))
	require.False(t, containsAddress(out, netip.MustParseAddr("10.116.200.3")))
}
