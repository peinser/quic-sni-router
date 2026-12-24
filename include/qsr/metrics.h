/*
 * qsr/metrics.h: dataplane counters and gauges, and the optional HTTP endpoint
 * that serves them (metrics.listen). The same values go to stderr on SIGUSR1
 * and at shutdown.
 */
#ifndef QSR_METRICS_H
#define QSR_METRICS_H

#include <stddef.h>
#include <stdint.h>

typedef struct qsr_metrics {
  uint64_t datagrams_in;
  uint64_t datagrams_out;
  uint64_t receive_truncations;
  uint64_t kernel_drops;
  uint64_t send_drops;
  uint64_t gso_batches;
  uint64_t flow_open_failures;
  uint64_t transparent_open_failures;
  uint64_t transparent_bind_conflicts;
  uint64_t transparent_family_mismatches;
  uint64_t flow_evictions;
  uint64_t session_evictions;
  uint64_t log_drops;
  /* Client datagrams dropped before a flow was chosen, by reason. */
  uint64_t parse_failures;
  uint64_t unknown_sni;
  uint64_t rate_limited;     /* over sessions.maxInitialsPerSource */
  uint64_t overload_drops;   /* over sessions.maxInitials */
  uint64_t pending_evictions; /* parts of a ClientHello, replaced before the rest arrived */
  uint64_t unknown_short;    /* no known connection, and too small to open one */
  uint64_t unknown_non_initial;
  uint64_t draining;
  uint64_t copies; /* extra copies of packets whose backend is unknown */
  /* Gauges, refreshed when the metrics are read. */
  uint64_t flows;
  uint64_t flow_capacity;
  uint64_t sessions;
  uint64_t session_capacity;
  uint64_t send_errors[256]; /* Linux errno values; final slot includes larger values. */
} qsr_metrics_t;

/* One "metrics: name=value ..." line, newline terminated. */
void qsr_metrics_format_log(const qsr_metrics_t *metrics, char *out, size_t size);

/* TCP listener for the metrics endpoint, or -1 with the reason on stderr. An empty host means all addresses. */
[[nodiscard]] int qsr_metrics_listen(const char *host, const char *port);

/* Answer one accepted connection and close it. Never blocks. */
void qsr_metrics_respond(int fd, const qsr_metrics_t *metrics);

#endif
