package dpop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"sync"
	"time"
)

// replayCache remembers the jti values of accepted proofs until the proofs
// are too old to be accepted anyway. It is per process: on its own, a
// captured proof can be replayed once per other instance within its
// lifetime (MaxAge). A shared ReplayStore (pgauthzd's state store) closes
// that; without one, a short MaxAge and load-balancer affinity on the token
// narrow it. Nonces do not. Entries are bucketed by expiry second so
// eviction never scans the whole set.
type replayCache struct {
	mu       sync.Mutex
	capacity int
	seen     map[string]struct{}
	buckets  map[int64][]string // expiry (unix second) -> keys
	swept    int64              // every bucket below this second is gone
}

type replayOutcome int

const (
	replayNew replayOutcome = iota
	replaySeen
	replayFull
)

func newReplayCache(capacity int) *replayCache {
	return &replayCache{capacity: capacity, seen: map[string]struct{}{}, buckets: map[int64][]string{}}
}

func (c *replayCache) add(key string, now, expires time.Time) replayOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now.Unix())
	if _, dup := c.seen[key]; dup {
		return replaySeen
	}
	// Fail closed: forgetting entries to make room would re-admit replays.
	// Only proofs that verified (with a valid access token) get here, so
	// the cache fills at the rate of legitimate traffic.
	if len(c.seen) >= c.capacity {
		return replayFull
	}
	c.seen[key] = struct{}{}
	at := expires.Unix()
	c.buckets[at] = append(c.buckets[at], key)
	return replayNew
}

func (c *replayCache) sweep(now int64) {
	if c.swept == 0 {
		c.swept = now
		return
	}
	// A clock that jumped far ahead would walk every second in between;
	// scanning the buckets is cheaper then.
	if now-c.swept > int64(len(c.buckets)) {
		for at, keys := range c.buckets {
			if at < now {
				for _, k := range keys {
					delete(c.seen, k)
				}
				delete(c.buckets, at)
			}
		}
		c.swept = now
		return
	}
	for ; c.swept < now; c.swept++ {
		for _, k := range c.buckets[c.swept] {
			delete(c.seen, k)
		}
		delete(c.buckets, c.swept)
	}
}

// nonceSource mints and checks server nonces without storing them (they stop
// proofs minted in advance; they are not replay protection): a nonce
// is its minting time and an HMAC over it, so every instance holding the
// keys accepts it for ttl. The first key mints; all verify.
type nonceSource struct {
	keys []string
	ttl  time.Duration
}

const nonceMACLen = 16

func (n *nonceSource) mac(key string, ts []byte) []byte {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte("pgauthzd-dpop-nonce\x00"))
	h.Write(ts)
	return h.Sum(nil)[:nonceMACLen]
}

func (n *nonceSource) mint(now time.Time) string {
	buf := make([]byte, 8, 8+nonceMACLen)
	binary.BigEndian.PutUint64(buf, uint64(now.Unix()))
	return base64.RawURLEncoding.EncodeToString(append(buf, n.mac(n.keys[0], buf)...))
}

// age returns how old a nonce is; ok is false for a nonce this deployment
// did not mint or one past its lifetime.
func (n *nonceSource) age(nonce string, now time.Time) (time.Duration, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(raw) != 8+nonceMACLen {
		return 0, false
	}
	ts, mac := raw[:8], raw[8:]
	valid := false
	for _, k := range n.keys {
		if hmac.Equal(mac, n.mac(k, ts)) {
			valid = true
		}
	}
	if !valid {
		return 0, false
	}
	age := now.Sub(time.Unix(int64(binary.BigEndian.Uint64(ts)), 0))
	if age < -leeway || age > n.ttl {
		return 0, false
	}
	return age, true
}
