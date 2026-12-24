/*
 * qsr/config.h: runtime configuration loaded from a YAML file (or built from
 * defaults). Schema mirrors the chart's values.yaml 1:1: listen.udp, listen.fwmark,
 * sessions.idleTimeout, sessions.maxSessions, sessions.maxInitials, sessions.maxInitialsPerSource,
 * routes (SNI -> host:port), metrics.listen, logging.connections,
 * quicLb (draft-21 wire interoperability).
 * Backed by libyaml; see src/config.c for the loader.
 */
#ifndef QSR_CONFIG_H
#define QSR_CONFIG_H

#include "qsr/route_table.h"

typedef struct qsr_config {
  char listen_udp[QSR_MAX_LISTEN_ADDR_LEN];
  uint32_t fwmark; /* Linux SO_MARK on listener and upstream sockets; 0 disables. */
  bool transparent; /* Linux: preserve client IP and port on upstream UDP sockets. */
  uint32_t idle_timeout_seconds;
  size_t max_sessions;
  size_t max_initials;            /* per second, over all sources; 0 disables */
  size_t max_initials_per_source; /* per second and per IPv4 /24 or IPv6 /64; 0 disables */
  char metrics_listen[QSR_MAX_LISTEN_ADDR_LEN]; /* Linux: HTTP metrics address; empty disables */
  bool log_connections; /* logging.connections: one stderr line per flow open/close */
  qsr_route_table_t routes;
  qsr_quic_lb_t quic_lb;
} qsr_config_t;

void qsr_config_default(qsr_config_t *config);
[[nodiscard]] qsr_status_t qsr_config_load(const char *path, qsr_config_t *config);

#endif
