/*
 * qsr/route_table.h: bounded-capacity (QSR_MAX_ROUTES) SNI -> backend table
 * with open-addressed hash lookup. SNIs are normalized (lowercased, label-
 * validated) on insert and lookup so config and protocol forms compare equal.
 *
 * Backend hostnames are resolved once via getaddrinfo at startup and again
 * on every hot reload — the dataplane never blocks on DNS.
 *
 * Resolved backend addresses are also indexed, so qsr_route_table_has_backend
 * can be used on the dataplane hot path without scanning every route.
 */
#ifndef QSR_ROUTE_TABLE_H
#define QSR_ROUTE_TABLE_H

#include "qsr/common.h"
#include "qsr/quic_lb.h"

#include <netinet/in.h>

typedef struct qsr_route {
  char sni[QSR_MAX_HOSTNAME_LEN + 1U];
  char host[QSR_MAX_ADDR_LEN + 1U];
  uint16_t port;
  /*
   * server_id 0 means "no encoded-CID routing for this route". A non-zero
   * value is the byte the backend embeds in every server-issued CID; the
   * router decodes any short-header DCID and routes by this server_id
   * regardless of whether it has observed the CID during the handshake. See
   * docs/cid-routing.md.
   */
  uint8_t server_id;
  qsr_quic_lb_server_id_t quic_lb_ids[QSR_QUIC_LB_CONFIGS];
  bool backend_resolved;
  struct sockaddr_storage backend_addr;
  socklen_t backend_addr_len;
  /*
   * First resolved address of the other family. Only set in transparent mode,
   * where the backend must match the client's family; length 0 means none.
   */
  struct sockaddr_storage alternate_addr;
  socklen_t alternate_addr_len;
} qsr_route_t;

typedef struct qsr_route_table {
  qsr_route_t routes[QSR_MAX_ROUTES];
  size_t buckets[QSR_ROUTE_BUCKETS];
  size_t backend_buckets[QSR_BACKEND_BUCKETS];
  /*
   * server_id is 1..255 so a 256-entry direct table is the right shape; an
   * unset slot stores SIZE_MAX. Lookups are O(1) and used on the per-packet
   * hot path for encoded-CID routing.
   */
  size_t server_id_index[256];
  size_t quic_lb_index[QSR_QUIC_LB_CONFIGS][QSR_ROUTE_BUCKETS];
  size_t count;
} qsr_route_table_t;

void qsr_route_table_init(qsr_route_table_t *table);
[[nodiscard]] qsr_status_t qsr_route_table_add(qsr_route_table_t *table, const char *sni, const char *host,
                                               uint16_t port, uint8_t server_id);
[[nodiscard]] const qsr_route_t *qsr_route_table_lookup(const qsr_route_table_t *table, const char *sni);
[[nodiscard]] const qsr_route_t *qsr_route_table_lookup_by_server_id(const qsr_route_table_t *table, uint8_t server_id);

/*
 * Resolve every route's backend host. The first address the resolver returns
 * is used for all clients. With `transparent`, the first address of the other
 * family is kept as well.
 */
[[nodiscard]] qsr_status_t qsr_route_table_resolve(qsr_route_table_t *table, bool transparent);

/*
 * Copy the backend address to use for `client`: the one of the client's family
 * (IPv4-mapped IPv6 counts as IPv4) when the route has an alternate address,
 * the resolver's first choice otherwise. The route must be resolved.
 */
void qsr_route_select_backend(const qsr_route_t *route, const struct sockaddr_storage *client,
                              struct sockaddr_storage *backend, socklen_t *backend_len);

[[nodiscard]] qsr_status_t qsr_route_table_set_quic_lb_id(qsr_route_table_t *table, size_t route_index,
                                                         uint8_t config_id, const qsr_quic_lb_server_id_t *id);
[[nodiscard]] const qsr_route_t *qsr_route_table_lookup_quic_lb(const qsr_route_table_t *table, uint8_t config_id,
                                                               const qsr_quic_lb_server_id_t *id);

/*
 * Returns true iff `addr` (of length `addr_len`) is a resolved backend of
 * some route in `table`. Used on the dataplane path to classify packet
 * direction and at hot-reload time to decide whether a session's pinned
 * backend is still part of the configured set.
 */
[[nodiscard]] bool qsr_route_table_has_backend(const qsr_route_table_t *table,
                                               const struct sockaddr_storage *addr, socklen_t addr_len);

#endif
