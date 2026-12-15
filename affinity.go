package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"strings"
)

// sessionAffinityKey names the conversation a request belongs to, so every
// turn of it can land on the same upstream and reuse that engine's prompt
// cache. An explicit X-Session-Id header wins. Otherwise the key is a hash
// of the model plus the first system and first user message, which stay the
// same as a chat grows turn by turn. A request with no user message (a bare
// completions prompt, a malformed body) gets no key and keeps round-robin.
func sessionAffinityKey(h http.Header, model string, body []byte) string {
	if id := strings.TrimSpace(h.Get("X-Session-Id")); id != "" {
		return "h:" + id
	}
	var req struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) != nil {
		return ""
	}
	var sys, user json.RawMessage
	for _, m := range req.Messages {
		if m.Role == "system" && sys == nil {
			sys = m.Content
		}
		if m.Role == "user" {
			user = m.Content
			break
		}
	}
	if user == nil {
		return ""
	}
	sum := sha256.New()
	sum.Write([]byte(model))
	sum.Write([]byte{0})
	sum.Write(sys)
	sum.Write([]byte{0})
	sum.Write(user)
	return "b:" + hex.EncodeToString(sum.Sum(nil)[:16])
}

// rendezvousPick is weighted rendezvous (highest random weight) hashing:
// each node scores -weight/ln(u), u being a uniform draw seeded by
// (key, node name), and the top score wins. Across many keys a node's share
// matches its weight, the same key always picks the same node while the set
// is unchanged, and when a node leaves only the keys it held move. That last
// property is the failover: a pinned node that is unhealthy, breaker-open or
// already tried is filtered out by the caller, and its sessions fall to
// their next-ranked node.
func rendezvousPick(nodes []*upstreamNode, key string) *upstreamNode {
	var best *upstreamNode
	bestScore := math.Inf(-1)
	for _, n := range nodes {
		h := sha256.Sum256([]byte(key + "\x00" + n.cfg.Name))
		u := (float64(binary.BigEndian.Uint64(h[:8])>>11) + 0.5) / (1 << 53)
		score := -float64(n.cfg.Weight) / math.Log(u)
		if score > bestScore {
			best, bestScore = n, score
		}
	}
	return best
}
