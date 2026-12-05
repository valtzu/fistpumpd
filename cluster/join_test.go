package cluster

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type slowTPM struct {
	*FakeTPM
	delay time.Duration
}

func (tpm slowTPM) Quote(nonce, signPub, tlsFP string) (Obj, error) {
	time.Sleep(tpm.delay)
	return tpm.FakeTPM.Quote(nonce, signPub, tlsFP)
}

func slowNode(t testing.TB, network *Network, name string) *testNode {
	joiner := newTestNode(t, network, name)
	joiner.cfg.TPM = slowTPM{joiner.tpm, 100 * time.Millisecond}
	return joiner
}

func TestConcurrentJoinsThroughDifferentSponsors(t *testing.T) {
	network := NewNetwork()
	members := makeCluster(t, network, 2)
	done := make(chan error, 2)
	for index, sponsor := range members {
		joiner := slowNode(t, network, fmt.Sprintf("c%d", index))
		go func() {
			_, err := admit(t, network, joiner, sponsor)
			done <- err
		}()
	}
	deadline := time.After(10 * time.Second)
	for range members {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-deadline:
			t.Fatal("concurrent joins did not finish")
		}
	}
}

func TestJoinAfterTheReplyWasLost(t *testing.T) {
	network := NewNetwork()
	members := makeCluster(t, network, 2)
	joiner := newTestNode(t, network, "late")
	network.Register(str(joiner.record, "addr"), NewCandidate(joiner.cfg))
	if _, err := members[0].Handle("join", Obj{"node": joiner.record, "facts": joiner.cfg.Facts}); err != nil {
		t.Fatal(err)
	}
	for _, sponsor := range members {
		if _, err := admit(t, network, joiner, sponsor); err != nil {
			t.Fatal(err)
		}
	}
}

func TestJoinReportsASlowSeedApartFromAnUnreachableOne(t *testing.T) {
	slow := newLive(t, func(string) string { return "" }, "slow")
	release := make(chan struct{})
	slow.switchH.Set(handlerFunc(func(string, Obj) (Obj, error) {
		<-release
		return Obj{}, nil
	}))
	defer close(release)
	joiner := newTestNode(t, nil, "patient")
	joiner.cfg.Transport = &HTTPSTransport{Timeout: func(string) time.Duration { return 500 * time.Millisecond }}
	silent := str(slow.node.record, "addr")
	closed := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	if _, err := NewCandidate(joiner.cfg).Join([]string{silent, closed}); err == nil || !strings.Contains(err.Error(), silent+": no reply within 500ms") {
		t.Errorf("silent seed: %v", err)
	}
	if _, err := NewCandidate(joiner.cfg).Join([]string{closed}); err == nil || !strings.Contains(err.Error(), "no seed answered") {
		t.Errorf("closed seed: %v", err)
	}
}
