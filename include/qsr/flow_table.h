/*
 * qsr/flow_table.h: bounded table of per-client upstream flows. Each flow owns
 * a connected UDP socket used exclusively for one client tuple's traffic
 * toward one backend, so the backend sees a distinct router source port per
 * client and return datagrams arrive on the flow's own fd. That makes
 * backend-to-client demultiplexing exact for any number of concurrent QUIC
 * connections to the same backend, including clients that use zero-length or
 * rotated connection IDs (which carry no routable bits the router can see).
 *
 * A client tuple normally has one flow. A client that reaches several backends
 * from one socket has one flow per backend, up to QSR_FLOWS_PER_CLIENT, chained
 * through `next`. A source address is not proof of anything, so a new flow never
 * displaces an existing one unless the client is at that limit.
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

/*
 * Backends one client tuple can use at a time. This also bounds the copies made
 * of a packet whose backend is unknown (see forward_to_all in udp.c).
 */
enum : size_t { QSR_FLOWS_PER_CLIENT = 4U };

typedef struct qsr_cid {
  uint8_t len;
  uint8_t bytes[QSR_MAX_QUIC_CID_LEN];
} qsr_cid_t;

typedef struct qsr_flow {
  bool used;
  bool validated;         /* the client answered something the backend sent */
  bool replied;           /* the backend sent something */
  bool moved;             /* opened for a connection that already existed, not by a ClientHello */
  uint8_t server_cid_count; /* used entries of server_cids */
  int fd; /* connected UDP socket toward the backend; -1 when unused */
  size_t next; /* slot + 1 of this client tuple's next flow; 0 = none */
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
   * CIDs the backend chose, from its long headers: the first and the latest one.
   * For a moved flow the first is the CID that identified the connection.
   * Keeping the first means that a second connection attempt on this flow, which
   * may be spoofed, cannot hide the CID that the real client will answer with.
   */
  qsr_cid_t server_cids[2];
  qsr_cid_t client_dcid; /* DCID the client invented for its latest ClientHello; empty when unknown */
  /*
   * Connection-log metadata, written once at flow creation and only read when
   * a flow opens or closes. Kept at the end of the struct so the hot path
   * (fd, addresses, last_seen) stays in the leading cache lines.
   */
  time_t opened_at;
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

/* The first flow of a client tuple; follow qsr_flow_table_next for the others. */
[[nodiscard]] qsr_flow_t *qsr_flow_table_get(const qsr_flow_table_t *table, const struct sockaddr_storage *client,
                                             socklen_t client_len);

[[nodiscard]] qsr_flow_t *qsr_flow_table_next(const qsr_flow_table_t *table, const qsr_flow_t *flow);

/* The flow of a client tuple toward one backend. */
[[nodiscard]] qsr_flow_t *qsr_flow_table_get_backend(const qsr_flow_table_t *table,
                                                     const struct sockaddr_storage *client, socklen_t client_len,
                                                     const struct sockaddr_storage *backend, socklen_t backend_len);

/*
 * Insert a flow for `client` toward `backend` owning `fd`. A flow with the same
 * client and backend is updated in place (its previous fd is closed when
 * different). When the client is at QSR_FLOWS_PER_CLIENT, or the table is full,
 * the flow closest to its idle timeout is evicted to make room. Returns the
 * stored flow, or nullptr on invalid arguments; the caller then keeps ownership
 * of `fd`.
 */
[[nodiscard]] qsr_flow_t *qsr_flow_table_put(qsr_flow_table_t *table, const struct sockaddr_storage *client,
                                             socklen_t client_len, const struct sockaddr_storage *backend,
                                             socklen_t backend_len, int fd, time_t now);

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
