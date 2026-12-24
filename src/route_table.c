#include "qsr/route_table.h"

#include "qsr/hash.h"

#include <netdb.h>
#include <stdio.h>
#include <string.h>

static uint64_t hash_string(const char *value) {
  /*
   * Route lookups happen once per Initial. Inputs are config-controlled
   * (operator only) so the keyed-hash defense is less critical than for the
   * session table, but using the same hash everywhere keeps the codebase
   * to a single implementation and side-steps any future "what if an
   * attacker can influence a route name" concern.
   */
  return qsr_hash_bytes(value, strlen(value));
}

static uint64_t hash_backend(const struct sockaddr_storage *addr, socklen_t addr_len) {
  uint8_t buf[1U + sizeof(*addr)];
  buf[0] = (uint8_t)addr_len;
  memcpy(buf + 1U, addr, addr_len);
  return qsr_hash_bytes(buf, 1U + addr_len);
}

static bool route_has_backend(const qsr_route_t *route, const struct sockaddr_storage *addr, socklen_t addr_len) {
  return route->backend_resolved &&
         ((route->backend_addr_len == addr_len && memcmp(&route->backend_addr, addr, addr_len) == 0) ||
          (route->alternate_addr_len == addr_len && memcmp(&route->alternate_addr, addr, addr_len) == 0));
}

static bool normalize_hostname(const char *input, char *out, size_t out_len) {
  const size_t len = input == NULL ? 0U : strlen(input);
  if (len == 0U || len >= out_len || input[0] == '.' || input[len - 1U] == '.') {
    return false;
  }
  size_t label_len = 0U;
  for (size_t i = 0U; i < len; i++) {
    const unsigned char c = (unsigned char)input[i];
    if (c == '.') {
      if (label_len == 0U || label_len > 63U || out[i - 1U] == '-') {
        return false;
      }
      label_len = 0U;
      out[i] = '.';
      continue;
    }
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) {
      return false;
    }
    if (label_len == 0U && c == '-') {
      return false;
    }
    out[i] = (char)(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
    label_len++;
  }
  if (label_len == 0U || label_len > 63U || out[len - 1U] == '-') {
    return false;
  }
  out[len] = '\0';
  return true;
}

void qsr_route_table_init(qsr_route_table_t *table) {
  if (table == nullptr) {
    return;
  }
  memset(table, 0, sizeof(*table));
  for (size_t i = 0U; i < QSR_ROUTE_BUCKETS; i++) {
    table->buckets[i] = SIZE_MAX;
    for (size_t c = 0; c < QSR_QUIC_LB_CONFIGS; c++) {
      table->quic_lb_index[c][i] = SIZE_MAX;
    }
  }
  for (size_t i = 0U; i < QSR_BACKEND_BUCKETS; i++) {
    table->backend_buckets[i] = SIZE_MAX;
  }
  for (size_t i = 0U; i < sizeof(table->server_id_index) / sizeof(table->server_id_index[0]); i++) {
    table->server_id_index[i] = SIZE_MAX;
  }
}

static qsr_status_t backend_index_put(qsr_route_table_t *table, size_t route_index,
                                      const struct sockaddr_storage *addr, socklen_t addr_len) {
  size_t bucket = (size_t)(hash_backend(addr, addr_len) % QSR_BACKEND_BUCKETS);
  for (size_t probes = 0U; probes < QSR_BACKEND_BUCKETS; probes++) {
    const size_t existing = table->backend_buckets[bucket];
    if (existing == SIZE_MAX) {
      table->backend_buckets[bucket] = route_index;
      return QSR_OK;
    }
    if (existing < table->count && route_has_backend(&table->routes[existing], addr, addr_len)) {
      return QSR_OK;
    }
    bucket = (bucket + 1U) % QSR_BACKEND_BUCKETS;
  }
  return QSR_ERR_FULL;
}

qsr_status_t qsr_route_table_add(qsr_route_table_t *table, const char *sni, const char *host, uint16_t port,
                                 uint8_t server_id) {
  if (table == nullptr || sni == nullptr || host == nullptr || port == 0U) {
    return QSR_ERR_INVALID;
  }
  if (table->count >= QSR_MAX_ROUTES) {
    return QSR_ERR_FULL;
  }
  char normalized[QSR_MAX_HOSTNAME_LEN + 1U] = {0};
  if (!normalize_hostname(sni, normalized, sizeof(normalized)) || strlen(host) > QSR_MAX_ADDR_LEN) {
    return QSR_ERR_INVALID;
  }

  if (qsr_route_table_lookup(table, normalized) != nullptr) {
    return QSR_ERR_INVALID;
  }
  /*
   * server_id is the byte backends embed in every server-issued CID. The
   * router stores routes in a fixed-size table indexed by it, so refuse to
   * install two routes with the same non-zero server_id — that would be a
   * silent misconfiguration where one route's CIDs land at another backend.
   */
  if (server_id != 0U && table->server_id_index[server_id] != SIZE_MAX) {
    return QSR_ERR_INVALID;
  }

  size_t bucket = (size_t)(hash_string(normalized) % QSR_ROUTE_BUCKETS);
  for (size_t probes = 0U; probes < QSR_ROUTE_BUCKETS; probes++) {
    if (table->buckets[bucket] == SIZE_MAX) {
      qsr_route_t *route = &table->routes[table->count];
      const size_t sni_len = strlen(normalized);
      const size_t host_len = strlen(host);
      memcpy(route->sni, normalized, sni_len);
      route->sni[sni_len] = '\0';
      memcpy(route->host, host, host_len);
      route->host[host_len] = '\0';
      route->port = port;
      route->server_id = server_id;
      table->buckets[bucket] = table->count;
      if (server_id != 0U) {
        table->server_id_index[server_id] = table->count;
      }
      table->count++;
      return QSR_OK;
    }
    bucket = (bucket + 1U) % QSR_ROUTE_BUCKETS;
  }
  return QSR_ERR_FULL;
}

const qsr_route_t *qsr_route_table_lookup_by_server_id(const qsr_route_table_t *table, uint8_t server_id) {
  if (table == nullptr || server_id == 0U) {
    return nullptr;
  }
  const size_t route_index = table->server_id_index[server_id];
  if (route_index == SIZE_MAX || route_index >= table->count) {
    return nullptr;
  }
  return &table->routes[route_index];
}

qsr_status_t qsr_route_table_set_quic_lb_id(qsr_route_table_t *table, size_t route_index,
                                           uint8_t config_id, const qsr_quic_lb_server_id_t *id) {
  if (table == nullptr || route_index >= table->count || config_id >= QSR_QUIC_LB_CONFIGS || id == nullptr ||
      id->len == 0 || id->len > QSR_QUIC_LB_MAX_SERVER_ID || table->routes[route_index].quic_lb_ids[config_id].len != 0) {
    return QSR_ERR_INVALID;
  }
  size_t bucket = (size_t)(qsr_hash_bytes(id->bytes, id->len) % QSR_ROUTE_BUCKETS);
  for (size_t probes = 0; probes < QSR_ROUTE_BUCKETS; probes++) {
    const size_t existing = table->quic_lb_index[config_id][bucket];
    if (existing == SIZE_MAX) {
      table->quic_lb_index[config_id][bucket] = route_index;
      table->routes[route_index].quic_lb_ids[config_id] = *id;
      return QSR_OK;
    }
    const qsr_quic_lb_server_id_t *other = &table->routes[existing].quic_lb_ids[config_id];
    if (other->len == id->len && memcmp(other->bytes, id->bytes, id->len) == 0) {
      return QSR_ERR_INVALID;
    }
    bucket = (bucket + 1U) % QSR_ROUTE_BUCKETS;
  }
  return QSR_ERR_FULL;
}

const qsr_route_t *qsr_route_table_lookup_quic_lb(const qsr_route_table_t *table, uint8_t config_id,
                                                 const qsr_quic_lb_server_id_t *id) {
  if (table == nullptr || config_id >= QSR_QUIC_LB_CONFIGS || id == nullptr || id->len == 0 ||
      id->len > QSR_QUIC_LB_MAX_SERVER_ID) {
    return nullptr;
  }
  size_t bucket = (size_t)(qsr_hash_bytes(id->bytes, id->len) % QSR_ROUTE_BUCKETS);
  for (size_t probes = 0; probes < QSR_ROUTE_BUCKETS; probes++) {
    const size_t index = table->quic_lb_index[config_id][bucket];
    if (index == SIZE_MAX) {
      return nullptr;
    }
    const qsr_route_t *route = &table->routes[index];
    const qsr_quic_lb_server_id_t *candidate = &route->quic_lb_ids[config_id];
    if (candidate->len == id->len && memcmp(candidate->bytes, id->bytes, id->len) == 0) {
      return route;
    }
    bucket = (bucket + 1U) % QSR_ROUTE_BUCKETS;
  }
  return nullptr;
}

const qsr_route_t *qsr_route_table_lookup(const qsr_route_table_t *table, const char *sni) {
  if (table == nullptr || sni == nullptr) {
    return nullptr;
  }
  char normalized[QSR_MAX_HOSTNAME_LEN + 1U] = {0};
  if (!normalize_hostname(sni, normalized, sizeof(normalized))) {
    return nullptr;
  }
  size_t bucket = (size_t)(hash_string(normalized) % QSR_ROUTE_BUCKETS);
  for (size_t probes = 0U; probes < QSR_ROUTE_BUCKETS; probes++) {
    const size_t route_index = table->buckets[bucket];
    if (route_index == SIZE_MAX) {
      return nullptr;
    }
    if (route_index < table->count && strcmp(table->routes[route_index].sni, normalized) == 0) {
      return &table->routes[route_index];
    }
    bucket = (bucket + 1U) % QSR_ROUTE_BUCKETS;
  }
  return nullptr;
}

bool qsr_route_table_has_backend(const qsr_route_table_t *table, const struct sockaddr_storage *addr,
                                 socklen_t addr_len) {
  if (table == nullptr || addr == nullptr || addr_len == 0U || addr_len > sizeof(*addr)) {
    return false;
  }
  size_t bucket = (size_t)(hash_backend(addr, addr_len) % QSR_BACKEND_BUCKETS);
  for (size_t probes = 0U; probes < QSR_BACKEND_BUCKETS; probes++) {
    const size_t route_index = table->backend_buckets[bucket];
    if (route_index == SIZE_MAX) {
      return false;
    }
    if (route_index < table->count && route_has_backend(&table->routes[route_index], addr, addr_len)) {
      return true;
    }
    bucket = (bucket + 1U) % QSR_BACKEND_BUCKETS;
  }
  return false;
}

void qsr_route_select_backend(const qsr_route_t *route, const struct sockaddr_storage *client,
                              struct sockaddr_storage *backend, socklen_t *backend_len) {
  const bool client_is_ipv4 = client->ss_family == AF_INET ||
                              (client->ss_family == AF_INET6 &&
                               IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)client)->sin6_addr));
  const sa_family_t family = client_is_ipv4 ? AF_INET : AF_INET6;
  if (route->alternate_addr_len != 0U && route->alternate_addr.ss_family == family) {
    *backend = route->alternate_addr;
    *backend_len = route->alternate_addr_len;
    return;
  }
  *backend = route->backend_addr;
  *backend_len = route->backend_addr_len;
}

qsr_status_t qsr_route_table_resolve(qsr_route_table_t *table, bool transparent) {
  if (table == nullptr) {
    return QSR_ERR_INVALID;
  }
  for (size_t i = 0U; i < QSR_BACKEND_BUCKETS; i++) {
    table->backend_buckets[i] = SIZE_MAX;
  }
  for (size_t i = 0U; i < table->count; i++) {
    qsr_route_t *route = &table->routes[i];
    char port[16] = {0};
    if (snprintf(port, sizeof(port), "%u", route->port) <= 0) {
      return QSR_ERR_INVALID;
    }

    struct addrinfo hints = {
        .ai_family = AF_UNSPEC,
        .ai_socktype = SOCK_DGRAM,
        .ai_flags = AI_ADDRCONFIG | AI_NUMERICSERV,
    };

    struct addrinfo *res = nullptr;
    const int gai = getaddrinfo(route->host, port, &hints, &res);
    if (gai != 0 || res == nullptr) {
      if (res != nullptr) {
        freeaddrinfo(res);
      }
      fprintf(stderr, "route resolve: %s: %s\n", route->host, gai_strerror(gai));
      return QSR_ERR_INVALID;
    }
    /*
     * Prefer the first result the resolver returned; on dual-stack hosts getaddrinfo's
     * default ordering follows RFC 6724 (matching IPv6 listener address scope first).
     * No retry loop here is intentional: configuration load is fail-closed so an
     * operator notices misconfiguration before the dataplane comes up.
     */
    if (res->ai_addrlen > sizeof(route->backend_addr)) {
      freeaddrinfo(res);
      return QSR_ERR_INVALID;
    }
    memset(&route->backend_addr, 0, sizeof(route->backend_addr));
    memcpy(&route->backend_addr, res->ai_addr, res->ai_addrlen);
    route->backend_addr_len = res->ai_addrlen;
    route->backend_resolved = true;

    memset(&route->alternate_addr, 0, sizeof(route->alternate_addr));
    route->alternate_addr_len = 0U;
    if (transparent) {
      const struct addrinfo *other = res->ai_next;
      while (other != nullptr && other->ai_family == res->ai_family) {
        other = other->ai_next;
      }
      if (other != nullptr && other->ai_addrlen <= sizeof(route->alternate_addr)) {
        memcpy(&route->alternate_addr, other->ai_addr, other->ai_addrlen);
        route->alternate_addr_len = other->ai_addrlen;
      }
    }
    freeaddrinfo(res);
  }
  for (size_t i = 0U; i < table->count; i++) {
    const qsr_route_t *route = &table->routes[i];
    qsr_status_t status = backend_index_put(table, i, &route->backend_addr, route->backend_addr_len);
    if (status == QSR_OK && route->alternate_addr_len != 0U) {
      status = backend_index_put(table, i, &route->alternate_addr, route->alternate_addr_len);
    }
    if (status != QSR_OK) {
      return status;
    }
  }
  return QSR_OK;
}
