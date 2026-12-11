package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/smf/internal/n4agent"
)

const (
	n4VIPAgentDialInterval = 200 * time.Millisecond
	n4VIPAgentWriteTimeout = 500 * time.Millisecond
	n4VIPAgentReplyTimeout = 3 * time.Second
)

// n4VIPAgent is the SMF side of the pod-local agent connection. The
// connection lives as long as this process: the agent treats its closure as
// the SMF's exit, withdraws the VIP and releases the Lease.
type n4VIPAgent struct {
	mu     sync.Mutex
	conn   net.Conn
	reader *bufio.Reader
}

// dialN4VIPAgent waits for the agent and identifies this SMF process.
func dialN4VIPAgent(ctx context.Context, socket string, hello n4agent.Message) (*n4VIPAgent, error) {
	hello.Type = n4agent.TypeHello
	var dialer net.Dialer
	for {
		conn, err := dialer.DialContext(ctx, "unix", socket)
		if err == nil {
			agent := &n4VIPAgent{conn: conn, reader: bufio.NewReader(conn)}
			if err = agent.request(hello); err == nil {
				return agent, nil
			}
			_ = conn.Close()
			return nil, fmt.Errorf("identify to the N4 VIP agent: %w", err)
		}
		logger.InitLog.Debugf("Waiting for the N4 VIP agent at %s: %v", socket, err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(n4VIPAgentDialInterval):
		}
	}
}

func (a *n4VIPAgent) write(msg n4agent.Message) error {
	line, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if err := a.conn.SetWriteDeadline(time.Now().Add(n4VIPAgentWriteTimeout)); err != nil {
		return err
	}
	_, err = a.conn.Write(append(line, '\n'))
	return err
}

// request sends a message the agent answers.
func (a *n4VIPAgent) request(msg n4agent.Message) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.write(msg); err != nil {
		return err
	}
	if err := a.conn.SetReadDeadline(time.Now().Add(n4VIPAgentReplyTimeout)); err != nil {
		return err
	}
	line, err := a.reader.ReadBytes('\n')
	if err != nil {
		return err
	}
	var reply n4agent.Reply
	if err := json.Unmarshal(line, &reply); err != nil {
		return err
	}
	if !reply.OK {
		return errors.New(reply.Error)
	}
	return nil
}

// reportTerm tells the agent when the current Lease term ends. A zero time
// ends it now. The agent does not answer, so this never waits for it.
func (a *n4VIPAgent) reportTerm(until time.Time) error {
	msg := n4agent.Message{Type: n4agent.TypeLease}
	if !until.IsZero() {
		msg.ValidUntil = until.UnixNano()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.write(msg)
}

// assign installs the VIP for the term that ends at until.
func (a *n4VIPAgent) assign(until time.Time) error {
	return a.request(n4agent.Message{Type: n4agent.TypeAssign, ValidUntil: until.UnixNano()})
}

func (a *n4VIPAgent) close() error {
	return a.conn.Close()
}

// connectN4VIPAgent connects before the election, so that this member never
// leads without a way to install and withdraw the VIP.
func (a *SmfApp) connectN4VIPAgent(socket string) bool {
	namespace, name := a.setLease.leaseMeta()
	agent, err := dialN4VIPAgent(a.ctx, socket, n4agent.Message{
		Identity: a.setLease.identity(), LeaseNamespace: namespace, LeaseName: name,
	})
	if err != nil {
		if a.ctx.Err() == nil {
			logger.MainLog.Errorf("Connect to the N4 VIP agent: %v", err)
		}
		return false
	}
	a.n4Agent = agent
	a.setLease.onTerm = func(until time.Time) {
		if err := agent.reportTerm(until); err != nil {
			// Without the agent, nothing withdraws the VIP when the term ends.
			logger.MainLog.Errorf("Report the Lease term to the N4 VIP agent: %v", err)
			a.cancel()
		}
	}
	logger.InitLog.Infof("Connected to the N4 VIP agent at %s", socket)
	return true
}

// assignN4VIP asks the agent to install the VIP for the current Lease term.
func (a *SmfApp) assignN4VIP() bool {
	until := a.setLease.validUntil.Load()
	if until == nil {
		return false
	}
	started := time.Now()
	if err := a.n4Agent.assign(*until); err != nil {
		logger.MainLog.Errorf("Install the shared N4 VIP through the agent: %v", err)
		return false
	}
	logger.MainLog.Infof("The N4 VIP agent installed the shared N4 VIP in %s",
		time.Since(started).Round(time.Millisecond))
	return true
}
