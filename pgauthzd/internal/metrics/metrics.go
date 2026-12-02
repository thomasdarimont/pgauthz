// Package metrics is pgauthzd's Prometheus instrumentation (ADR 0010, Slice 1):
// HTTP RED, freshness verdict/fallback counters, build info, and pgx pool stats.
// Metrics are always collected (cheap); they are only EXPOSED when a metrics
// listener is configured (METRICS_LISTEN_ADDR) — never on the public client
// listener. Label cardinality is fixed here (no model-defined type/action labels).
package metrics

import (
	"net/http"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	// HTTPRequests / HTTPDuration are the RED baseline. `route` is the TEMPLATED
	// pattern (e.g. /stores/{store}/pgauthz/v1/check), so cardinality is bounded.
	HTTPRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_http_requests_total",
		Help: "HTTP requests handled, by templated route, method, and status.",
	}, []string{"route", "method", "status"})

	HTTPDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pgauthzd_http_request_duration_seconds",
		Help:    "HTTP request duration in seconds, by templated route and method.",
		Buckets: prometheus.DefBuckets,
	}, []string{"route", "method"})

	// FreshnessVerdicts is the replica-health signal (ADR 0009): a rising `stale`
	// ratio = a lagging replica; a `wrong_epoch` spike across readers = a failover.
	FreshnessVerdicts = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_freshness_verdicts_total",
		Help: "Freshness-token verdicts from assert_fresh (ADR 0009): fresh|stale|wrong_epoch|unknown.",
	}, []string{"verdict"})

	// FreshnessFallback counts reads transparently re-run on the primary because
	// the local replica wasn't fresh enough — read-scaling erosion if it climbs.
	FreshnessFallback = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_freshness_fallback_total",
		Help: "Reads transparently re-run on the primary due to insufficient replica freshness (ADR 0009).",
	})

	// FreshnessKeyVerified is the key-rotation DRAIN signal: which keyring entry
	// verified each presented token. Remove the retiring key once its kid
	// flatlines. Label values come only from the configured keyring (a token
	// with an unknown kid is rejected before counting), so cardinality is
	// bounded by keyring size.
	FreshnessKeyVerified = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_freshness_key_verifications_total",
		Help: "Successful freshness-token signature verifications by key id (rotation drain signal).",
	}, []string{"kid"})

	// FreshnessMinted / FreshnessMintFailures: read-your-writes availability on
	// the write path. A mint failure cannot fail the (already-committed) write,
	// so this pair — plus the X-PGAuthz-Revision-Status header — is what makes
	// the gap visible instead of silent.
	FreshnessMinted = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_freshness_tokens_minted_total",
		Help: "Freshness tokens successfully minted on writes (ADR 0009).",
	})
	FreshnessMintFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_freshness_mint_failures_total",
		Help: "Writes that committed but could not mint a freshness token (caller got X-PGAuthz-Revision-Status: unavailable).",
	})

	// OPAReadinessMode reports which readiness check an OPA-fronted instance is
	// actually running (review #9): deep = the callback_healthy rule (OPA eval →
	// callback → PostgreSQL), shallow = OPA /health only (rule absent from the
	// policy set). A silent downgrade to shallow is visible here even without
	// OPA_DEEP_READINESS_REQUIRED.
	OPAReadinessMode = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_opa_readiness_mode",
		Help: "Active OPA readiness mode (1 = active): deep (end-to-end via callback_healthy) or shallow (OPA /health only).",
	}, []string{"mode"})

	buildInfo = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_build_info",
		Help: "Build/runtime info; value is always 1, the labels carry the data.",
	}, []string{"version", "commit", "go_version", "profile", "opa_enabled", "freshness_enabled", "fallback_enabled"})

	// ── Slice 2 ─────────────────────────────────────────────────────────────
	// Decisions. `api` ∈ native|authzen (client surface); OPA-fronting is an
	// instance property (build_info.opa_enabled), not a per-request label.
	// NOTE: `store` is per-tenant — bounded in practice, but bucket the long tail
	// into "other" if you run very many tenants (ADR 0010 cardinality policy).
	CheckDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_check_decisions_total",
		Help: "Access-check decisions by store, decision (allow|deny|conditional|error), and api.",
	}, []string{"store", "decision", "api"})

	// Decision log lines (ADR 0013): logged | sampled_out | error — a silent
	// sink shows up here.
	DecisionLogLines = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_decision_log_lines_total",
		Help: "Decision-log lines by result (logged|sampled_out|error).",
	}, []string{"result"})

	// The postgres decision-log sink (ADR 0015): insert batches by result
	// and lines inserted — a sink that is down shows here before readiness.
	DecisionLogBatches = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_decision_log_batches_total",
		Help: "Decision-log postgres sink insert batches by result (ok|error).",
	}, []string{"result"})
	DecisionLogInserted = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_decision_log_inserted_lines_total",
		Help: "Decision-log lines inserted into the postgres sink.",
	})
	// Accepted lines the postgres sink lost: a failed batch could not be put
	// back because the queue was full while the sink was down. Alarm on it.
	DecisionLogDropped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_decision_log_dropped_lines_total",
		Help: "Decision-log lines accepted but lost by the postgres sink (failed batch, queue full).",
	})
	// Lines the postgres sink refused because they are older than
	// DECISION_LOG_RETENTION_DAYS (a delivery delayed past retention would
	// outlive the erasure tombstones that covered it).
	DecisionLogExpired = promauto.NewCounter(prometheus.CounterOpts{
		Name: "pgauthzd_decision_log_expired_lines_total",
		Help: "Decision-log lines refused by the postgres sink because they were older than the retention window.",
	})

	// Issuer bindings (ISSUERS_SOURCE=env+db): the revision of
	// authz.issuer_bindings this instance applies, and reload outcomes.
	IssuersRevision = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pgauthzd_issuers_revision",
		Help: "Revision of the database issuer bindings this instance applies (0 = environment only).",
	})
	IssuersReloads = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_issuers_reloads_total",
		Help: "Issuer binding reloads by result (applied|unchanged|error|rejected).",
	}, []string{"result"})

	// Search / graph enumeration.
	SearchRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_search_requests_total",
		Help: "Search requests by store, kind (objects|subjects|actions), and result (ok|error).",
	}, []string{"store", "kind", "result"})

	SearchResultSize = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pgauthzd_search_result_size",
		Help:    "Search result-set size by kind.",
		Buckets: []float64{0, 1, 5, 10, 50, 100, 500, 1000, 5000},
	}, []string{"kind"})

	// Auth / security signals.
	JWTFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_jwt_validation_failures_total",
		Help: "JWT validation failures by reason (missing|malformed|invalid_token; DPoP: dpop_proof|dpop_replay|dpop_nonce|dpop_binding|dpop_required|dpop_scheme|dpop_store).",
	}, []string{"reason"})

	AuthzDenied = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_authz_denied_total",
		Help: "Request-layer authorization denials by reason (writer_role|recorder_role|search_role|subject_override|store_binding|db_role_binding|forbidden_role).",
	}, []string{"reason"})

	// Action log (ADR 0012): events accepted by POST /pgauthz/v1/events, by
	// outcome — recorded (a new row) or duplicate (idempotent re-delivery).
	// Rejected batches surface as DBErrors{op="write"} + the 4xx/5xx status.
	EventsRecorded = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_events_recorded_total",
		Help: "Action-log events accepted via the native events endpoint, by result (recorded|duplicate).",
	}, []string{"result"})

	// Batches refused on /events and /events/reserve, by the class the handler
	// mapped the engine error to: invalid_request (undeclared action, bad
	// payload, out-of-bounds occurred_at — a dead-letter candidate for the
	// producer), forbidden (recorder allowlist / namespace / DB role), error.
	EventsRejected = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_events_rejected_total",
		Help: "Action-log batches rejected on the native events endpoints, by reason (invalid_request|forbidden|error).",
	}, []string{"reason"})

	// Ingestion lag of accepted events: recorded_at − occurred_at, per event of
	// an accepted batch (0 when the producer let occurred_at default). A stalled
	// outbox/queue shows up here long before a gate misbehaves; a gate can only
	// count what has arrived.
	EventLag = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pgauthzd_event_lag_seconds",
		Help:    "Ingestion lag (record time minus occurred_at) of accepted action-log events.",
		Buckets: []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 300, 900, 3600, 21600, 86400},
	}, []string{"kind"})

	// reserve_event outcomes (the strict tier), by the engine's reason.
	ReserveDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_reserve_decisions_total",
		Help: "reserve_event outcomes on the native endpoint, by result (allowed|gate_denied|graph_denied).",
	}, []string{"result"})

	// Temporal-gate clause outcomes pgauthzd can see — on the explain path and
	// in reserve_event results — by reason and whether the clause ran in shadow
	// mode. shadow=true with reason=gate_denied is the "what a gate WOULD deny"
	// signal for a gate being rolled out.
	GateClauses = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_gate_clauses_total",
		Help: "Temporal-gate clause outcomes observed via explain and reserve, by path (explain|reserve), reason, and shadow (true|false).",
	}, []string{"path", "reason", "shadow"})

	// Backend latency.
	DBQueryDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "pgauthzd_db_query_duration_seconds",
		Help:    "PostgreSQL query duration by op (check|list|explain|write|freshness) and pool (primary|replica|fallback).",
		Buckets: prometheus.DefBuckets,
	}, []string{"op", "pool"})

	DBErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_db_errors_total",
		Help: "PostgreSQL query errors by op and pool.",
	}, []string{"op", "pool"})

	OPARequestDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "pgauthzd_opa_request_duration_seconds",
		Help:    "OPA policy request round-trip from pgauthzd (network + OPA eval + the graph callback + PostgreSQL). Only when fronting OPA.",
		Buckets: prometheus.DefBuckets,
	})

	// OPARegoEvalDuration is OPA's own Rego query-evaluation time
	// (timer_rego_query_eval_ns via ?metrics=true) — excludes pgauthzd↔OPA
	// network + OPA HTTP framing, but INCLUDES the http.send graph callback +
	// PostgreSQL (that runs inside eval). Subtract db_query_duration on the
	// callback instance to reason about pure policy/hook logic.
	OPARegoEvalDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "pgauthzd_opa_rego_eval_duration_seconds",
		Help:    "OPA Rego query evaluation time (timer_rego_query_eval_ns); includes the graph callback, excludes network/HTTP framing.",
		Buckets: prometheus.DefBuckets,
	})

	OPARequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "pgauthzd_opa_requests_total",
		Help: "OPA policy requests by result (ok|error).",
	}, []string{"result"})

	// ── Slice 3: engine/tenant gauges (periodically sampled) ────────────────
	StoresTotal = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "pgauthzd_stores_total",
		Help: "Number of stores (tenants) in the engine.",
	})
	storeTuples = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_store_tuples",
		Help: "Tuple count per store (top-N by count; sampled — see ADR 0010).",
	}, []string{"store"})

	// Temporal-gate readiness (authz.events_readiness, review #11): sampled
	// per store that has gates. history_covers = 1 when the retained action
	// log reaches back at least the longest gate window; deficit = how much
	// history is missing (a young deployment or an aggressive retention
	// under-counts, which can only relax a cap).
	gatesTotal = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_gates_total",
		Help: "Temporal gates per store (sampled).",
	}, []string{"store"})
	gateHistoryCovers = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_gate_history_covers",
		Help: "1 when the retained action log covers the store's longest gate window, else 0 (sampled).",
	}, []string{"store"})
	gateHistoryDeficit = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_gate_history_deficit_seconds",
		Help: "History missing for the store's longest gate window, in seconds (0 when covered; sampled).",
	}, []string{"store"})
	eventsLastRecordedAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_events_last_recorded_age_seconds",
		Help: "Seconds since the store's most recent recorded event (sampled; absent when nothing was ever recorded).",
	}, []string{"store"})
	eventsRecordingDelayMax = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_events_recording_delay_max_seconds",
		Help: "Worst occurred→recorded delay among the store's events of the last hour (ingestion-lag proxy; sampled).",
	}, []string{"store"})
	eventsRecorders24h = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "pgauthzd_events_recorders_24h",
		Help: "Distinct recorder identities seen for the store in the last 24 hours (sampled).",
	}, []string{"store"})
)

// GateReadinessSample is the per-store input for SetGateReadiness.
type GateReadinessSample struct {
	Store             string
	Gates             float64
	Covers            bool
	DeficitSeconds    float64
	LastRecordedAge   *float64
	RecordingDelayMax *float64
	Recorders24h      float64
}

// SetGateReadiness refreshes the gate-readiness gauges from a sample. Only
// stores WITH gates are published (bounded cardinality); the vectors are
// reset first so a store that lost its gates does not linger.
func SetGateReadiness(samples []GateReadinessSample) {
	gatesTotal.Reset()
	gateHistoryCovers.Reset()
	gateHistoryDeficit.Reset()
	eventsLastRecordedAge.Reset()
	eventsRecordingDelayMax.Reset()
	eventsRecorders24h.Reset()
	for _, s := range samples {
		if s.Gates == 0 {
			continue
		}
		gatesTotal.WithLabelValues(s.Store).Set(s.Gates)
		covers := 0.0
		if s.Covers {
			covers = 1
		}
		gateHistoryCovers.WithLabelValues(s.Store).Set(covers)
		gateHistoryDeficit.WithLabelValues(s.Store).Set(s.DeficitSeconds)
		if s.LastRecordedAge != nil {
			eventsLastRecordedAge.WithLabelValues(s.Store).Set(*s.LastRecordedAge)
		}
		if s.RecordingDelayMax != nil {
			eventsRecordingDelayMax.WithLabelValues(s.Store).Set(*s.RecordingDelayMax)
		}
		eventsRecorders24h.WithLabelValues(s.Store).Set(s.Recorders24h)
	}
}

// SetStoreStats refreshes the engine/tenant gauges from a periodic sample. It
// resets the per-store gauge first so a store dropped from the top-N (or
// retired) does not linger as a stale series.
func SetStoreStats(tuplesByStore map[string]float64, storesTotal float64) {
	storeTuples.Reset()
	for store, n := range tuplesByStore {
		storeTuples.WithLabelValues(store).Set(n)
	}
	StoresTotal.Set(storesTotal)
}

// Decision label helpers keep the label vocabulary in one place.
const (
	APINative  = "native"
	APIAuthZEN = "authzen"
)

// SetBuildInfo records the process's build + config labels (value 1).
func SetBuildInfo(version, commit, goVersion, profile string, opa, freshness, fallback bool) {
	buildInfo.WithLabelValues(version, commit, goVersion, profile, yn(opa), yn(freshness), yn(fallback)).Set(1)
}

func yn(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// SetOPAReadinessMode records the active readiness mode as a one-hot gauge
// pair (deep=1/shallow=0 or the inverse), so dashboards can alert on a
// shallow downgrade.
func SetOPAReadinessMode(deep bool) {
	OPAReadinessMode.WithLabelValues("deep").Set(b2f(deep))
	OPAReadinessMode.WithLabelValues("shallow").Set(b2f(!deep))
}

func b2f(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

// InitFreshnessKeyIDs pre-initializes the per-kid verification series so every
// configured key exports a 0 immediately — the rotation runbook's "old kid has
// flatlined" check needs the series to exist even before its first hit. (The
// kid set is config-time data, so this can't live in init() like the fixed
// enums below.)
func InitFreshnessKeyIDs(kids []string) {
	for _, kid := range kids {
		FreshnessKeyVerified.WithLabelValues(kid)
	}
}

// PoolStat is the subset of *pgxpool.Stat this package reads, so metrics doesn't
// import pgx (structural typing — *pgxpool.Stat satisfies it).
type PoolStat interface {
	AcquiredConns() int32
	IdleConns() int32
	TotalConns() int32
	MaxConns() int32
}

var (
	poolMu       sync.Mutex
	poolStatFns  = map[string]func() PoolStat{}
	poolConnDesc = prometheus.NewDesc(
		"pgauthzd_db_pool_connections",
		"pgx connection-pool connections by pool (primary|replica|fallback) and state.",
		[]string{"pool", "state"}, nil,
	)
)

// RegisterPool registers a named pool whose live stats are read on each scrape.
func RegisterPool(name string, statFn func() PoolStat) {
	poolMu.Lock()
	defer poolMu.Unlock()
	poolStatFns[name] = statFn
}

type poolCollector struct{}

func (poolCollector) Describe(ch chan<- *prometheus.Desc) { ch <- poolConnDesc }

func (poolCollector) Collect(ch chan<- prometheus.Metric) {
	poolMu.Lock()
	defer poolMu.Unlock()
	for name, fn := range poolStatFns {
		s := fn()
		emit := func(v float64, state string) {
			ch <- prometheus.MustNewConstMetric(poolConnDesc, prometheus.GaugeValue, v, name, state)
		}
		emit(float64(s.AcquiredConns()), "acquired")
		emit(float64(s.IdleConns()), "idle")
		emit(float64(s.TotalConns()), "total")
		emit(float64(s.MaxConns()), "max")
	}
}

func init() {
	prometheus.MustRegister(poolCollector{})
	// Pre-initialize fixed-enum labelled series to 0 so they export before the
	// first occurrence — otherwise a CounterVec exports no series until a label
	// value is first observed, and rate()/alerts over a missing series are empty
	// rather than a clean 0. (Only fixed enums; route/status are unbounded.)
	for _, v := range []string{"fresh", "stale", "wrong_epoch", "unknown"} {
		FreshnessVerdicts.WithLabelValues(v)
	}
	// Slice-2 fixed-enum, store-independent series (store/pool-labelled ones are
	// left to first observation — they'd otherwise need unbounded pre-init).
	for _, r := range []string{"missing", "malformed", "invalid_token", "dpop_proof", "dpop_replay", "dpop_nonce", "dpop_binding", "dpop_required", "dpop_scheme", "dpop_store"} {
		JWTFailures.WithLabelValues(r)
	}
	for _, r := range []string{"writer_role", "recorder_role", "search_role", "store_binding", "db_role_binding", "subject_override"} {
		AuthzDenied.WithLabelValues(r)
	}
	for _, r := range []string{"recorded", "duplicate"} {
		EventsRecorded.WithLabelValues(r)
	}
	for _, r := range []string{"invalid_request", "forbidden", "error"} {
		EventsRejected.WithLabelValues(r)
	}
	for _, r := range []string{"allowed", "gate_denied", "graph_denied"} {
		ReserveDecisions.WithLabelValues(r)
	}
	for _, r := range []string{"gate_passed", "gate_denied", "gate_missing_context"} {
		GateClauses.WithLabelValues("reserve", r, "false")
		GateClauses.WithLabelValues("reserve", r, "true")
		GateClauses.WithLabelValues("explain", r, "false")
		GateClauses.WithLabelValues("explain", r, "true")
	}
	for _, r := range []string{"ok", "error"} {
		OPARequests.WithLabelValues(r)
	}
}

// Handler returns the Prometheus exposition handler (also serves the default
// Go/process collectors, e.g. process_start_time_seconds).
func Handler() http.Handler { return promhttp.Handler() }
