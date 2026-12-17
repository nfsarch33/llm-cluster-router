package main

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const affModel = "qwen4-35b"

// affinityFleet is three Qwen4-like upstreams behind one alias at the
// production 2:2:1 weights, with session affinity switched on.
func affinityFleet(t *testing.T, fault func(name string) func(int64) upstreamBehavior) (*router, map[string]*programmableUpstream, map[string]*upstreamNode) {
	t.Helper()
	ups := map[string]*programmableUpstream{}
	nodes := map[string]*upstreamNode{}
	var list []*upstreamNode
	for _, n := range []struct {
		name   string
		weight int
	}{{"gpu-host-1", 2}, {"gpu-host-2", 2}, {"gpu-host-3", 1}} {
		f := always(upstreamBehavior{})
		if fault != nil {
			if ff := fault(n.name); ff != nil {
				f = ff
			}
		}
		up := newProgrammableUpstream(t, n.name, affModel, f)
		node := newTestNode(t, n.name, up.URL, "", 0, n.weight, []string{affModel}, 5, time.Minute, nil)
		ups[n.name], nodes[n.name] = up, node
		list = append(list, node)
	}
	r := newFailoverRouter(list, 5*time.Second)
	r.cfg.SessionAffinity = true
	return r, ups, nodes
}

// turn builds a chat body: the session's fixed opening plus `extra` later
// messages, the way a client re-sends the whole history each turn.
func turn(session string, extra int) string {
	msgs := []string{
		`{"role":"system","content":"You are a careful agent."}`,
		fmt.Sprintf(`{"role":"user","content":"task %s"}`, session),
	}
	for i := 0; i < extra; i++ {
		msgs = append(msgs,
			fmt.Sprintf(`{"role":"assistant","content":"step %d"}`, i),
			fmt.Sprintf(`{"role":"user","content":"continue %d"}`, i))
	}
	return fmt.Sprintf(`{"model":%q,"messages":[%s]}`, affModel, strings.Join(msgs, ","))
}

func affPost(r *router, body string, hdr map[string]string) (int, string) {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.handleProxy(w, req)
	return w.Code, w.Body.String()
}

func serve(t *testing.T, r *router, reqBody string, hdr map[string]string) string {
	t.Helper()
	code, body := affPost(r, reqBody, hdr)
	if code != http.StatusOK {
		t.Fatalf("want 200, got %d body=%s", code, body)
	}
	i := strings.Index(body, "ok-from-")
	if i < 0 {
		t.Fatalf("no ok-from marker in %s", body)
	}
	rest := body[i+len("ok-from-"):]
	return rest[:strings.IndexByte(rest, '"')]
}

// Scenario 1: three healthy Qwen4 nodes behind the alias; the same session
// sends a second turn that extends the first; both turns reach the same node.
func TestSessionAffinity_SecondTurnReachesSameNode(t *testing.T) {
	t.Parallel()
	r, _, _ := affinityFleet(t, nil)
	seen := map[string]int{}
	for s := 0; s < 30; s++ {
		session := fmt.Sprint(s)
		first := serve(t, r, turn(session, 0), nil)
		for extra := 1; extra <= 3; extra++ {
			if got := serve(t, r, turn(session, extra), nil); got != first {
				t.Fatalf("session %s turn %d went to %s, turn 1 went to %s", session, extra+1, got, first)
			}
		}
		seen[first]++
	}
	if len(seen) < 2 {
		t.Fatalf("30 sessions all pinned to one node %v: affinity is not spreading load", seen)
	}
}

// Scenario 2: the pinned node is unhealthy; the next turn fails over to
// another node and succeeds, and the session stays on that next node.
func TestSessionAffinity_FailsOverWhenPinnedNodeUnhealthy(t *testing.T) {
	t.Parallel()
	r, ups, nodes := affinityFleet(t, nil)
	pinned := serve(t, r, turn("s1", 0), nil)
	nodes[pinned].healthy.Store(false)
	before := ups[pinned].hits.Load()

	next := serve(t, r, turn("s1", 1), nil)
	if next == pinned {
		t.Fatalf("turn went to unhealthy pinned node %s", pinned)
	}
	if ups[pinned].hits.Load() != before {
		t.Fatalf("unhealthy node %s was still called", pinned)
	}
	if again := serve(t, r, turn("s1", 2), nil); again != next {
		t.Fatalf("after failover the session moved again: %s then %s", next, again)
	}
	nodes[pinned].healthy.Store(true)
	if back := serve(t, r, turn("s1", 3), nil); back != pinned {
		t.Fatalf("recovered node %s did not get its session back, got %s", pinned, back)
	}
}

// A pinned node that answers 502 mid-request is skipped by the in-request
// failover loop, which walks to the session's next-ranked node.
func TestSessionAffinity_FailsOverOn502WithinRequest(t *testing.T) {
	t.Parallel()
	probe, _, _ := affinityFleet(t, nil)
	pinned := serve(t, probe, turn("s2", 0), nil)

	r, ups, _ := affinityFleet(t, func(name string) func(int64) upstreamBehavior {
		if name == pinned {
			return always(upstreamBehavior{status: http.StatusBadGateway, body: `{"error":"down"}`})
		}
		return nil
	})
	got := serve(t, r, turn("s2", 1), nil)
	if got == pinned {
		t.Fatalf("502 node %s reported as server", pinned)
	}
	if ups[pinned].hits.Load() != 1 {
		t.Fatalf("pinned node should be tried once, got %d", ups[pinned].hits.Load())
	}
}

func TestSessionAffinity_HeaderOverridesBodyHash(t *testing.T) {
	t.Parallel()
	r, _, _ := affinityFleet(t, nil)
	hdr := map[string]string{"X-Session-Id": "agent-run-42"}
	first := serve(t, r, turn("a", 0), hdr)
	for s := 0; s < 10; s++ {
		if got := serve(t, r, turn(fmt.Sprint("b", s), 0), hdr); got != first {
			t.Fatalf("same X-Session-Id went to %s then %s", first, got)
		}
	}
}

func TestSessionAffinityKey(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	if k := sessionAffinityKey(h, affModel, []byte(`{"model":"m","prompt":"hi"}`)); k != "" {
		t.Fatalf("prompt-only body should get no key, got %q", k)
	}
	if k := sessionAffinityKey(h, affModel, []byte(`not json`)); k != "" {
		t.Fatalf("malformed body should get no key, got %q", k)
	}
	a := sessionAffinityKey(h, affModel, []byte(turn("x", 0)))
	if a == "" || a != sessionAffinityKey(h, affModel, []byte(turn("x", 4))) {
		t.Fatalf("a growing chat must keep its key")
	}
	if a == sessionAffinityKey(h, affModel, []byte(turn("y", 0))) {
		t.Fatalf("different first user messages must give different keys")
	}
	if a == sessionAffinityKey(h, "other-model", []byte(turn("x", 0))) {
		t.Fatalf("the model is part of the key")
	}
}

// Off by default: without session_affinity the router keeps its weighted
// round-robin, so repeated turns of one session spread over the nodes.
func TestSessionAffinity_OffKeepsRoundRobin(t *testing.T) {
	t.Parallel()
	r, _, _ := affinityFleet(t, nil)
	r.cfg.SessionAffinity = false
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		seen[serve(t, r, turn("s", i), nil)] = true
	}
	if len(seen) != 3 {
		t.Fatalf("round-robin over 2:2:1 should touch all 3 nodes in 5 turns, got %v", seen)
	}
}

// Weighted rendezvous keeps the configured weights across sessions, and
// dropping a node moves only the sessions that node held.
func TestRendezvousPick_WeightsAndMinimalMovement(t *testing.T) {
	t.Parallel()
	mk := func(name string, w int) *upstreamNode {
		return &upstreamNode{cfg: nodeConfig{Name: name, Weight: w}}
	}
	a, b, c := mk("a", 2), mk("b", 2), mk("c", 1)
	const n = 20000
	count := map[string]int{}
	for i := 0; i < n; i++ {
		key := fmt.Sprint("k", i)
		got := rendezvousPick([]*upstreamNode{a, b, c}, key)
		count[got.cfg.Name]++
		if got != c {
			if again := rendezvousPick([]*upstreamNode{a, b}, key); again != got {
				t.Fatalf("key %s moved from %s to %s when an unrelated node left", key, got.cfg.Name, again.cfg.Name)
			}
		}
	}
	for name, want := range map[string]float64{"a": 0.4, "b": 0.4, "c": 0.2} {
		if got := float64(count[name]) / n; math.Abs(got-want) > 0.02 {
			t.Fatalf("node %s share %.3f, want %.1f±0.02 (counts %v)", name, got, want, count)
		}
	}
}
