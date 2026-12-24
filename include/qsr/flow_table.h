/*
 * qsr/flow_table.h: bounded table of per-client upstream flows. Each flow owns
 * a connected UDP socket used exclusively for one client tuple's traffic
 * toward one backend, so the backend sees a distinct router source port per
 * client and return datagrams arrive on the flow's own fd. That makes
 * backend-to-client demultiplexing exact for any number of concurrent QUIC
 * connections to the same backend, including clients that use zero-length or
 * rotated connection IDs (which carry no routable bits the router can see).
 *
 * A client tuple normally has one flow. It can have two, toward different
 * backends: the primary, which the tuple index points at, and its sibling. A
 * source address is not proof of anything, so a new flow never displaces an
 * existing one: it starts as the sibling, and becomes the primary only through
 * qsr_flow_table_promote or because the old primary went away.
 *
 * Slot stability: a live flow never moves between slots, so a slot index can
 * be carried as epoll user data for the lifetime of the flow's fd. Lookups go
 * through a separate open-addressed index keyed by client tuple; deletion
 * reinserts the index probe cluster (same approach as qsr/session_table.h)
 * without touching the slots themselves.
 *
 * Ownership: the table owns every stored fd. Eviction, expiry, filtered
 * eviction, and qsr_flow_table_free all close fds; closing an fd also removes
 * it from any epoll set it was registered with.
 */
#ifndef QSR_FLOW_TABLE_H
#define QSR_FLOW_TABLE_H

#include "qsr/common.h"

#include <netinet/in.h>
#include <time.h>

/*
 * Idle timeout of a flow whose client has not yet answered its backend. Spoofed
 * Initials never get past this state, so they hold a slot only briefly.
 */
enum : time_t { QSR_FLOW_UNVALIDATED_IDLE_SECONDS = 10 };

typedef struct qsr_flow {
  bool used;
  bool validated;         /* the client answered something the backend sent */
  bool replied;           /* the backend sent something */
  bool server_scid_known; /* server_scid holds the backend's latest long-header SCID, which may be empty */
  int fd; /* connected UDP socket toward the backend; -1 when unused */
  size_t sibling; /* slot + 1 of this client tuple's other flow; 0 = none */
  struct sockaddr_storage client_addr;
  socklen_t client_addr_len;
  struct sockaddr_storage local_addr; /* listener destination used by this client */
  unsigned local_ifindex;
  uint32_t rx_overflow;
  struct sockaddr_storage backend_addr;
  socklen_t backend_addr_len;
  time_t last_seen;
  /*
   * Monotonic generation id, assigned at creation and stable for the flow's
   * lifetime. Session-table entries reference their owning flow as
   * (slot, id); the id detects a recycled slot. Never 0 for a live flow.
   */
  uint64_t id;
  /*
   * Connection-log metadata, written once at flow creation and only read when
   * a flow opens or closes. Kept at the end of the struct so the hot path
   * (fd, addresses, last_seen) stays in the leading cache lines.
   */
  time_t opened_at;
  uint8_t server_scid_len;
  uint8_t server_scid[QSR_MAX_QUIC_CID_LEN];
  uint8_t scid_len;                    /* client's Initial SCID; 0 when unknown */
  uint8_t scid[QSR_MAX_QUIC_CID_LEN];
  char sni[QSR_MAX_HOSTNAME_LEN + 1U]; /* routed SNI; empty when unknown */
} qsr_flow_t;

/* Why a flow was removed; forwarded to the close callback. */
typedef enum qsr_flow_close_reason {
  QSR_FLOW_CLOSE_IDLE,     /* idle-timeout expiry sweep */
  QSR_FLOW_CLOSE_EVICTED,  /* capacity or fd-pressure LRU eviction */
  QSR_FLOW_CLOSE_FILTERED, /* qsr_flow_table_evict_if (hot-reload cutover) */
  QSR_FLOW_CLOSE_REMOVED,  /* explicit qsr_flow_table_remove */
  QSR_FLOW_CLOSE_SHUTDOWN, /* qsr_flow_table_free */
} qsr_flow_close_reason_t;

/*
 * Invoked for every removed flow, before its fd is closed. Runs at
 * connection-close rate only, never per packet. Must not call back into the
 * flow table.
 */
typedef void (*qsr_flow_close_fn)(const qsr_flow_t *flow, qsr_flow_close_reason_t reason, void *userdata);

typedef struct qsr_flow_table {
  qsr_flow_t *flows;  /* slot-stable array of capacity entries */
  size_t *index;      /* open-addressed map client tuple -> slot + 1; 0 = empty */
  size_t *free_slots; /* stack of unused slot ids */
  size_t free_count;
  size_t capacity;
  size_t index_capacity;
  size_t count;
  size_t expire_cursor; /* over the flows array, incremental idle sweep */
  size_t evict_cursor;  /* over the flows array, for oldest-scan eviction */
  qsr_flow_close_fn on_close; /* optional; see qsr_flow_close_fn */
  void *on_close_userdata;
  uint64_t next_id; /* next flow generation id; starts at 1 */
  time_t idle_timeout_seconds; /* set by the owner; validated flows live this long without traffic */
} qsr_flow_table_t;

[[nodiscard]] qsr_status_t qsr_flow_table_init(qsr_flow_table_t *table, size_t capacity);
void qsr_flow_table_free(qsr_flow_table_t *table);

/* The primary flow of a client tuple. */
[[nodiscard]] qsr_flow_t *qsr_flow_table_get(const qsr_flow_table_t *table, const struct sockaddr_storage *client,
                                             socklen_t client_len);

/* The flow of a client tuple toward one backend, primary or not. */
[[nodiscard]] qsr_flow_t *qsr_flow_table_get_backend(const qsr_flow_table_t *table,
                                                     const struct sockaddr_storage *client, socklen_t client_len,
                                                     const struct sockaddr_storage *backend, socklen_t backend_len);

/*
 * Insert a flow for `client` toward `backend` owning `fd`. A flow with the same
 * client and backend is updated in place (its previous fd is closed when
 * different). If the client only has a flow toward another backend, the new
 * flow becomes that flow's sibling. When the table is full, the flow closest to
 * its idle timeout is evicted to make room. Returns the stored flow, or nullptr
 * on invalid arguments or if the client already has two other flows; on nullptr
 * the caller keeps ownership of `fd`.
 */
[[nodiscard]] qsr_flow_t *qsr_flow_table_put(qsr_flow_table_t *table, const struct sockaddr_storage *client,
                                             socklen_t client_len, const struct sockaddr_storage *backend,
                                             socklen_t backend_len, int fd, time_t now);

/* Make `flow` the primary flow of its client tuple. */
void qsr_flow_table_promote(qsr_flow_table_t *table, const qsr_flow_t *flow);

/* Remove one flow and close its fd. `flow` must point into the table. */
void qsr_flow_table_remove(qsr_flow_table_t *table, const qsr_flow_t *flow);

/* Slot accessors for epoll dispatch. slot() returns nullptr for unused slots. */
[[nodiscard]] qsr_flow_t *qsr_flow_table_slot(const qsr_flow_table_t *table, size_t slot);
[[nodiscard]] size_t qsr_flow_table_slot_of(const qsr_flow_table_t *table, const qsr_flow_t *flow);

/* Evict the flow closest to its idle timeout (bounded scan), which prefers
 * unvalidated flows over active validated ones. Returns the number evicted (0 or 1). Used to reclaim an fd on EMFILE/ENFILE. */
size_t qsr_flow_table_evict_oldest(qsr_flow_table_t *table);

size_t qsr_flow_table_expire_incremental(qsr_flow_table_t *table, time_t now, size_t scan_budget);

/*
 * Walk all flows and remove (closing fds) every one for which pred returns
 * true. Used by hot reload to hard-cutover flows whose backend disappeared.
 * pred must not call back into the flow table.
 */
typedef bool (*qsr_flow_filter_fn)(const qsr_flow_t *flow, void *userdata);
size_t qsr_flow_table_evict_if(qsr_flow_table_t *table, qsr_flow_filter_fn pred, void *userdata);

#endif
