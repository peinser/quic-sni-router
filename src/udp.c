#include "qsr/udp.h"

#include "qsr/flow_table.h"
#include "qsr/hash.h"
#include "qsr/metrics.h"
#include "qsr/quic_crypto.h"
#include "qsr/quic_frames.h"
#include "qsr/quic_initial.h"
#include "qsr/runtime.h"
#include "qsr/session_table.h"
#include "qsr/tls_client_hello.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/resource.h>

#ifdef __linux__
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#else
#include <poll.h>
#include <sys/socket.h>
#endif

enum : int { QSR_EXPIRE_SWEEP_INTERVAL_SECONDS = 1 };
enum : unsigned { QSR_UDP_BATCH_SIZE = 64U };
/*
 * Per-recv-slot scratch buffer. Sized well above one Ethernet MTU so the
 * kernel can coalesce a burst from one peer tuple via UDP_GRO into a single
 * recvmmsg slot; the loop below splits the slot back into individual datagrams
 * via the SCM_UDP_GRO cmsg. Without GRO, only the first QSR_MAX_DATAGRAM_SIZE
 * bytes are used.
 */
enum : size_t { QSR_UDP_RECV_BUFFER_SIZE = 65536U };
enum : size_t { QSR_UDP_RECV_CMSG_SIZE = 256U };
enum : size_t { QSR_SESSION_EXPIRE_MIN_SCAN = 1024U };
enum : size_t { QSR_SESSION_EXPIRE_MAX_SCAN = 16384U };
enum : size_t { QSR_PENDING_INITIAL_CAPACITY = 64U };
enum : size_t { QSR_PENDING_INITIAL_MAX_PACKETS = 8U };
enum : time_t { QSR_PENDING_INITIAL_IDLE_SECONDS = 5 };
enum : size_t { QSR_SOURCE_BUCKETS = 65536U };
/* Non-flow fds need a few slots above the flow table: listen socket, epoll,
 * inotify, stdio, and the resolver's transient fds. */
enum : size_t { QSR_NOFILE_SLACK = 32U };

#ifdef __linux__
enum : int { QSR_EPOLL_MAX_EVENTS = 16 };
/* recvmmsg rounds per ready fd per wakeup. Level-triggered epoll re-reports
 * anything left, so this only bounds how long one fd can hog the loop. */
enum : unsigned { QSR_RECV_ROUNDS_PER_EVENT = 4U };
/* epoll user data: flow slot indices are < flow table capacity, so the top
 * values are free to tag the non-flow fds. */
enum : uint64_t {
  QSR_EPOLL_DATA_MAIN = UINT64_MAX,
  QSR_EPOLL_DATA_INOTIFY = UINT64_MAX - 1U,
  QSR_EPOLL_DATA_METRICS = UINT64_MAX - 2U,
};
#endif

/*
 * Queued datagram. The payload is a borrowed pointer into buffers that stay
 * valid until the next flush point (the recv batch buffers between recvmmsg
 * rounds, or a pending-Initial entry until it is removed); enqueue therefore
 * copies zero payload bytes. The destination is stored by value because it
 * may point into a flow slot, and a flow can be evicted (its slot zeroed) by
 * EMFILE recycling before the queue drains.
 */
typedef struct qsr_udp_send_item {
  const uint8_t *packet;
  size_t packet_len;
  struct sockaddr_storage dest;
  socklen_t dest_len;
  int fd;
  struct sockaddr_storage local_addr;
  unsigned local_ifindex;
} qsr_udp_send_item_t;

typedef struct qsr_udp_sender {
  qsr_udp_send_item_t items[QSR_UDP_BATCH_SIZE];
  size_t count;
  qsr_metrics_t *metrics;
#if defined(__linux__) && defined(UDP_SEGMENT)
  bool gso_disabled;
#endif
} qsr_udp_sender_t;

typedef struct qsr_pending_initial {
  bool used;
  struct sockaddr_storage source;
  socklen_t source_len;
  uint8_t dcid[QSR_MAX_QUIC_CID_LEN];
  size_t dcid_len;
  uint8_t scid[QSR_MAX_QUIC_CID_LEN];
  size_t scid_len;
  qsr_session_key_t cid_key;
  qsr_crypto_stream_t crypto;
  uint8_t packets[QSR_PENDING_INITIAL_MAX_PACKETS][QSR_MAX_DATAGRAM_SIZE];
  size_t packet_lens[QSR_PENDING_INITIAL_MAX_PACKETS];
  size_t packet_count;
  time_t last_seen;
} qsr_pending_initial_t;

typedef struct qsr_pending_initial_table {
  qsr_pending_initial_t entries[QSR_PENDING_INITIAL_CAPACITY];
  size_t next_evict;
} qsr_pending_initial_table_t;

/* Flow-opening packets in one second from the source prefixes that hash to this bucket. */
typedef struct qsr_source_bucket {
  time_t second;
  size_t packets;
} qsr_source_bucket_t;

/*
 * Everything one packet-handling call needs. Bundled so the per-direction
 * handlers and the flow machinery don't grow six-argument tails.
 */
typedef struct qsr_dataplane {
  qsr_runtime_t *runtime;
  qsr_pending_initial_table_t *pending_initials;
  qsr_source_bucket_t *source_buckets; /* QSR_SOURCE_BUCKETS entries */
  qsr_udp_sender_t sender;
  int main_fd;
  int epoll_fd; /* -1 on platforms without epoll */
  struct sockaddr_storage local_addr;
  unsigned local_ifindex;
  qsr_metrics_t metrics;
#ifdef __linux__
  uint32_t rx_overflow;
#endif
  int log_read_fd;
  int log_write_fd;
  pthread_t log_thread;
  bool log_started;
  uint64_t log_drops;
  time_t transparent_last_error_log[3];
  uint64_t transparent_suppressed[3];
} qsr_dataplane_t;

/* Bounded kernel pipe: slow stderr drops lifecycle logs instead of blocking
 * forwarding. A dedicated reader is necessary because stderr may be a pipe
 * or a regular file; O_NONBLOCK on a regular file does not prevent stalls. */
static void *connection_log_writer(void *userdata) {
  const qsr_dataplane_t *dp = userdata;
  char buffer[4096];
  for (;;) {
    const ssize_t n = read(dp->log_read_fd, buffer, sizeof(buffer));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return nullptr;
    }
    ssize_t offset = 0;
    while (offset < n) {
      const ssize_t written = write(STDERR_FILENO, buffer + offset, (size_t)(n - offset));
      if (written < 0 && errno == EINTR) {
        continue;
      }
      if (written <= 0) {
        return nullptr;
      }
      offset += written;
    }
  }
}

static void connection_log_start(qsr_dataplane_t *dp) {
  int fds[2];
  if (pipe(fds) < 0) {
    return;
  }
  (void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
  (void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
  if (fcntl(fds[1], F_SETFL, O_NONBLOCK) < 0) {
    (void)close(fds[0]);
    (void)close(fds[1]);
    return;
  }
  dp->log_read_fd = fds[0];
  dp->log_write_fd = fds[1];
  if (pthread_create(&dp->log_thread, nullptr, connection_log_writer, dp) != 0) {
    (void)close(fds[0]);
    (void)close(fds[1]);
    return;
  }
  dp->log_started = true;
}

static void connection_log_stop(qsr_dataplane_t *dp) {
  if (dp->log_started) {
    /* write(2) is a cancellation point: shutdown must not wait on a stalled
     * collector. Pending lifecycle records are best-effort on termination. */
    (void)pthread_cancel(dp->log_thread);
    (void)pthread_join(dp->log_thread, nullptr);
    (void)close(dp->log_read_fd);
    (void)close(dp->log_write_fd);
    dp->log_started = false;
  }
}

/* Callers format into at most 2048 bytes, below Linux PIPE_BUF. Keeping the
 * writer non-variadic also avoids C23 va_start analyzer/toolchain mismatches. */
static void connection_log(qsr_dataplane_t *dp, char *line) {
  const size_t len = strlen(line);
  if (len == 0) {
    return;
  }
  line[len - 1U] = '\n';
  ssize_t written;
  do {
    written = dp->log_started ? write(dp->log_write_fd, line, len) : -1;
  } while (written < 0 && dp->log_started && errno == EINTR);
  if (written != (ssize_t)len) {
    dp->log_drops++;
  }
}

/*
 * Set by SIGINT/SIGTERM handler; the dataplane loop checks it between
 * batches so an operator can drain the process cleanly. Single global is
 * acceptable here because the dataplane is single-process.
 */
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_report = 0;
static volatile sig_atomic_t g_drain = 0;

static void handle_signal(int sig) {
  if (sig == SIGUSR1) {
    g_report = 1;
  } else if (sig == SIGUSR2) {
    g_drain = 1;
  } else {
    g_stop = 1;
  }
}

static void install_signal_handlers(void) {
  struct sigaction sa = {.sa_handler = handle_signal};
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  (void)sigaction(SIGINT, &sa, nullptr);
  (void)sigaction(SIGTERM, &sa, nullptr);
  (void)sigaction(SIGUSR1, &sa, nullptr);
  (void)sigaction(SIGUSR2, &sa, nullptr);
  /*
   * Ignore SIGPIPE: a backend reset of an unrelated TCP connection on the
   * same process (e.g., DNS resolver bug) should not kill the dataplane.
   */
  struct sigaction sp = {.sa_handler = SIG_IGN};
  sigemptyset(&sp.sa_mask);
  (void)sigaction(SIGPIPE, &sp, nullptr);
}

static time_t monotonic_now(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    /* Fallback: wall clock. clock_gettime(CLOCK_MONOTONIC) never fails on Linux. */
    return time(nullptr);
  }
  return (time_t)ts.tv_sec;
}

[[nodiscard]] static qsr_status_t set_nonblocking(int fd) {
  const int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return QSR_ERR_INVALID;
  }
  return QSR_OK;
}

/*
 * One fd per client flow means the default soft RLIMIT_NOFILE (often 1024)
 * is the first scaling wall. Raise it to the hard limit; warn if even that
 * cannot cover the flow table, so the operator learns at startup rather than
 * from EMFILE-driven evictions under load.
 */
static void raise_nofile_limit(size_t flow_capacity) {
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
    return;
  }
  if (rl.rlim_cur < rl.rlim_max) {
    rl.rlim_cur = rl.rlim_max;
    (void)setrlimit(RLIMIT_NOFILE, &rl);
    (void)getrlimit(RLIMIT_NOFILE, &rl);
  }
  const unsigned long long limit = rl.rlim_cur;
  if (rl.rlim_cur != RLIM_INFINITY && limit < flow_capacity + QSR_NOFILE_SLACK) {
    (void)fprintf(stderr,
                  "quic-sni-router: RLIMIT_NOFILE %llu is below flow capacity %zu + %zu; concurrent connections "
                  "beyond the limit will evict the oldest flow (raise ulimit -n or lower sessions.maxSessions)\n",
                  limit, flow_capacity, QSR_NOFILE_SLACK);
  }
}

static void sender_init(qsr_udp_sender_t *sender) { memset(sender, 0, sizeof(*sender)); }

/*
 * Flush queued datagrams. Items are grouped into runs of consecutive equal
 * fds and each run goes out with one sendmmsg (Linux); a GRO burst from one
 * client therefore still leaves as a single batched syscall even though every
 * flow has its own upstream socket.
 */
static void sender_flush(qsr_udp_sender_t *sender) {
  if (sender->count == 0U) {
    return;
  }
#ifdef __linux__
  struct iovec iovecs[QSR_UDP_BATCH_SIZE] = {0};
  struct mmsghdr messages[QSR_UDP_BATCH_SIZE] = {0};
  alignas(struct cmsghdr)
      /* cppcheck-suppress constVariable ; CMSG aliases mutate this ancillary buffer. */
      uint8_t controls[QSR_UDP_BATCH_SIZE][CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(uint16_t))] = {0};
  size_t start = 0U;
  while (start < sender->count) {
    size_t end = start + 1U;
    while (end < sender->count && sender->items[end].fd == sender->items[start].fd) {
      end++;
    }
    for (size_t i = start; i < end; i++) {
      /* iovec cannot express const; the send path never writes through it. */
      iovecs[i].iov_base = (void *)sender->items[i].packet;
      iovecs[i].iov_len = sender->items[i].packet_len;
      messages[i].msg_hdr.msg_iov = &iovecs[i];
      messages[i].msg_hdr.msg_iovlen = 1U;
      messages[i].msg_hdr.msg_name = sender->items[i].dest_len == 0 ? nullptr : &sender->items[i].dest;
      messages[i].msg_hdr.msg_namelen = sender->items[i].dest_len;
      const qsr_udp_send_item_t *item = &sender->items[i];
      if (item->local_addr.ss_family == AF_INET || item->local_addr.ss_family == AF_INET6) {
        struct msghdr *msg = &messages[i].msg_hdr;
        msg->msg_control = controls[i];
        msg->msg_controllen = item->local_addr.ss_family == AF_INET ? CMSG_SPACE(sizeof(struct in_pktinfo))
                                                                    : CMSG_SPACE(sizeof(struct in6_pktinfo));
        struct cmsghdr *cm = CMSG_FIRSTHDR(msg);
        if (item->local_addr.ss_family == AF_INET) {
          cm->cmsg_level = IPPROTO_IP;
          cm->cmsg_type = IP_PKTINFO;
          cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
          const struct in_pktinfo info = {.ipi_spec_dst = ((const struct sockaddr_in *)&item->local_addr)->sin_addr,
                                          .ipi_ifindex = (int)item->local_ifindex};
          memcpy(CMSG_DATA(cm), &info, sizeof(info));
        } else {
          cm->cmsg_level = IPPROTO_IPV6;
          cm->cmsg_type = IPV6_PKTINFO;
          cm->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
          const struct in6_pktinfo info = {.ipi6_addr = ((const struct sockaddr_in6 *)&item->local_addr)->sin6_addr,
                                           .ipi6_ifindex = item->local_ifindex};
          memcpy(CMSG_DATA(cm), &info, sizeof(info));
        }
      }
    }
#ifdef UDP_SEGMENT
    bool compatible = !sender->gso_disabled && end - start > 1U;
    size_t total = 0;
    for (size_t i = start; i < end && compatible; i++) {
      const qsr_udp_send_item_t *a = &sender->items[start];
      const qsr_udp_send_item_t *b = &sender->items[i];
      compatible = a->packet_len == b->packet_len && a->dest_len == b->dest_len &&
                   memcmp(&a->dest, &b->dest, a->dest_len) == 0 &&
                   memcmp(&a->local_addr, &b->local_addr, sizeof(a->local_addr)) == 0 &&
                   a->local_ifindex == b->local_ifindex;
      total += b->packet_len;
    }
    if (compatible && total <= 65507U) {
      struct msghdr msg = messages[start].msg_hdr;
      const size_t original_control_len = msg.msg_controllen;
      msg.msg_control = controls[start];
      msg.msg_controllen += CMSG_SPACE(sizeof(uint16_t));
      struct cmsghdr *cm = (struct cmsghdr *)(controls[start] + original_control_len);
      cm->cmsg_level = SOL_UDP;
      cm->cmsg_type = UDP_SEGMENT;
      cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
      const uint16_t segment = (uint16_t)sender->items[start].packet_len;
      memcpy(CMSG_DATA(cm), &segment, sizeof(segment));
      msg.msg_iov = &iovecs[start];
      msg.msg_iovlen = end - start;
      ssize_t result;
      do {
        result = sendmsg(sender->items[start].fd, &msg, MSG_DONTWAIT);
      } while (result < 0 && errno == EINTR);
      if (result >= 0) {
        if (sender->metrics != nullptr) {
          sender->metrics->datagrams_out += end - start;
          sender->metrics->gso_batches++;
        }
        start = end;
        continue;
      }
      if (errno == ENOPROTOOPT || errno == EINVAL || errno == EIO || errno == EOPNOTSUPP) {
        sender->gso_disabled = true;
      }
      /* Unsupported offload, MTU restrictions, or queue pressure: retain the
       * original per-datagram messages and let sendmmsg report final errors. */
    }
#endif
    size_t sent = start;
    while (sent < end) {
      const int result = sendmmsg(sender->items[start].fd, &messages[sent], (unsigned int)(end - sent), MSG_DONTWAIT);
      if (result < 0) {
        if (errno == EINTR) {
          continue;
        }
        /*
         * EAGAIN/ENOBUFS on a saturated send queue is best treated as a drop:
         * QUIC has its own loss recovery and retransmits.
         */
        if (sender->metrics != nullptr) {
          sender->metrics->send_drops += end - sent;
          sender->metrics->send_errors[errno < 256 ? errno : 255]++;
        }
        break;
      }
      if (result == 0) {
        break;
      }
      sent += (size_t)result;
      if (sender->metrics != nullptr) {
        sender->metrics->datagrams_out += (unsigned)result;
      }
    }
    start = end;
  }
#else
  for (size_t i = 0U; i < sender->count; i++) {
    (void)sendto(sender->items[i].fd, sender->items[i].packet, sender->items[i].packet_len, 0,
                 sender->items[i].dest_len == 0 ? nullptr : (const struct sockaddr *)&sender->items[i].dest,
                 sender->items[i].dest_len);
  }
#endif
  sender->count = 0U;
}

static qsr_udp_send_item_t *sender_enqueue(qsr_udp_sender_t *sender, int fd, const uint8_t *packet, size_t packet_len,
                                           const struct sockaddr_storage *dest, socklen_t dest_len) {
  if (packet_len > QSR_MAX_DATAGRAM_SIZE) {
    return nullptr;
  }
  if (sender->count >= QSR_UDP_BATCH_SIZE) {
    sender_flush(sender);
  }
  qsr_udp_send_item_t *item = &sender->items[sender->count++];
  item->packet = packet;
  item->packet_len = packet_len;
  if (dest != nullptr) {
    item->dest = *dest;
  } else {
    memset(&item->dest, 0, sizeof(item->dest));
  }
  item->dest_len = dest_len;
  item->fd = fd;
  memset(&item->local_addr, 0, sizeof(item->local_addr));
  item->local_ifindex = 0;
  return item;
}

static void format_addr(const struct sockaddr_storage *addr, socklen_t addr_len, char *out, size_t out_len) {
  char host[INET6_ADDRSTRLEN] = {0};
  uint16_t port;
  if (addr != nullptr && addr->ss_family == AF_INET && addr_len >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
    (void)inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host));
    port = ntohs(sin->sin_port);
    (void)snprintf(out, out_len, "%s:%u", host, port);
  } else if (addr != nullptr && addr->ss_family == AF_INET6 && addr_len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
    port = ntohs(sin6->sin6_port);
    if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
      /* Dual-stack listener: IPv4 clients arrive as v4-mapped v6 addresses
       * ([::ffff:a.b.c.d]). Log them as the plain IPv4 they are. Display
       * only; the session/flow keys keep the raw sockaddr untouched. */
      struct in_addr v4;
      memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
      (void)inet_ntop(AF_INET, &v4, host, sizeof(host));
      (void)snprintf(out, out_len, "%s:%u", host, port);
      return;
    }
    (void)inet_ntop(AF_INET6, &sin6->sin6_addr, host, sizeof(host));
    (void)snprintf(out, out_len, "[%s]:%u", host, port);
  } else {
    (void)snprintf(out, out_len, "?");
  }
}

#ifdef QSR_ENABLE_PACKET_DEBUG
[[nodiscard]] static bool packet_debug_enabled(void) {
  static int cached = -1;
  if (cached < 0) {
    const char *value = getenv("QSR_DEBUG_PACKETS");
    cached = value != nullptr && value[0] != '\0' && strcmp(value, "0") != 0 ? 1 : 0;
  }
  return cached == 1;
}

[[nodiscard]] static const char *packet_kind(const uint8_t *packet, size_t packet_len) {
  if (packet_len == 0U) {
    return "empty";
  }
  if ((packet[0] & 0x80U) == 0U) {
    return (packet[0] & 0x40U) != 0U ? "short" : "short-no-fixed";
  }
  if ((packet[0] & 0x40U) == 0U) {
    return "long-no-fixed";
  }
  if (packet_len < 5U) {
    return "long-truncated";
  }
  const uint32_t version =
      ((uint32_t)packet[1] << 24U) | ((uint32_t)packet[2] << 16U) | ((uint32_t)packet[3] << 8U) | (uint32_t)packet[4];
  const uint8_t type_bits = packet[0] & 0x30U;
  if ((version == QSR_QUIC_V1 && type_bits == 0x00U) || (version == QSR_QUIC_V2 && type_bits == 0x10U)) {
    return "initial";
  }
  if ((version == QSR_QUIC_V1 && type_bits == 0x30U) || (version == QSR_QUIC_V2 && type_bits == 0x00U)) {
    return "retry";
  }
  if ((version == QSR_QUIC_V1 && type_bits == 0x20U) || (version == QSR_QUIC_V2 && type_bits == 0x30U)) {
    return "handshake";
  }
  return "long";
}

static void packet_debug_decision(const char *decision, const uint8_t *packet, size_t packet_len,
                                  const struct sockaddr_storage *source, socklen_t source_len,
                                  const struct sockaddr_storage *dest, socklen_t dest_len, bool source_is_backend,
                                  int status) {
  if (!packet_debug_enabled()) {
    return;
  }
  char src[INET6_ADDRSTRLEN + 16] = "?";
  char dst[INET6_ADDRSTRLEN + 16] = "?";
  format_addr(source, source_len, src, sizeof(src));
  if (dest != nullptr) {
    format_addr(dest, dest_len, dst, sizeof(dst));
  }
  (void)fprintf(stderr, "qsr packet decision=%s kind=%s len=%zu src=%s src_backend=%d dst=%s status=%d\n", decision,
                packet_kind(packet, packet_len), packet_len, src, source_is_backend ? 1 : 0, dst, status);
}

#define QSR_PACKET_DEBUG(...) packet_debug_decision(__VA_ARGS__)
#define QSR_PACKET_DECISION_VAR const char *packet_decision = "unclassified"
#define QSR_SET_PACKET_DECISION(value) (packet_decision = (value))
#define QSR_PACKET_DECISION packet_decision
#else
#define QSR_PACKET_DEBUG(...) ((void)0)
#define QSR_PACKET_DECISION_VAR ((void)0)
#define QSR_SET_PACKET_DECISION(value) ((void)0)
#define QSR_PACKET_DECISION "unclassified"
#endif

/*
 * Connection lifecycle logging (config logging.connections): one stderr line
 * when a backend flow is established and one when it is torn down. Everything
 * here runs at connection open/close rate only; the per-packet paths never
 * reach these functions, and when the flag is off the only cost is the flag
 * check at the open/close sites themselves.
 */
[[nodiscard]] static const char *flow_close_reason_name(qsr_flow_close_reason_t reason) {
  switch (reason) {
    case QSR_FLOW_CLOSE_IDLE:
      return "idle";
    case QSR_FLOW_CLOSE_EVICTED:
      return "evicted";
    case QSR_FLOW_CLOSE_FILTERED:
      return "reload";
    case QSR_FLOW_CLOSE_REMOVED:
      return "error";
    case QSR_FLOW_CLOSE_SHUTDOWN:
      return "shutdown";
  }
  return "unknown";
}

static void format_cid(const uint8_t *cid, size_t cid_len, char *out, size_t out_len) {
  static const char hex[] = "0123456789abcdef";
  if (cid_len == 0U || out_len < cid_len * 2U + 1U) {
    (void)snprintf(out, out_len, "-");
    return;
  }
  for (size_t i = 0U; i < cid_len; i++) {
    out[i * 2U] = hex[cid[i] >> 4U];
    out[i * 2U + 1U] = hex[cid[i] & 0x0fU];
  }
  out[cid_len * 2U] = '\0';
}

/*
 * Local address of the flow's connected upstream socket: the peer tuple the
 * backend sees, and the only key joining a backend log line back to `src`.
 * connect(2) fixes both the source address and the port, so getsockname(2)
 * reports the exact tuple. The close hook runs before close(2), so the fd is
 * valid at both log points. One syscall per logged event, off the packet path.
 */
static void format_upstream_addr(const qsr_flow_t *flow, char *out, size_t out_len) {
  struct sockaddr_storage local = {0};
  socklen_t local_len = sizeof(local);
  if (getsockname(flow->fd, (struct sockaddr *)&local, &local_len) != 0) {
    local_len = 0U; /* format_addr prints "?", like src/backend */
  }
  format_addr(&local, local_len, out, out_len);
}

static void conn_log_open(qsr_dataplane_t *dp, const qsr_flow_t *flow) {
  char src[INET6_ADDRSTRLEN + 16];
  char backend[INET6_ADDRSTRLEN + 16];
  char scid[QSR_MAX_QUIC_CID_LEN * 2U + 1U];
  format_addr(&flow->client_addr, flow->client_addr_len, src, sizeof(src));
  format_addr(&flow->backend_addr, flow->backend_addr_len, backend, sizeof(backend));
  format_cid(flow->scid, flow->scid_len, scid, sizeof(scid));
  char via[INET6_ADDRSTRLEN + 16];
  format_upstream_addr(flow, via, sizeof(via));
  char line[1024];
  (void)snprintf(line, sizeof(line), "conn: open src=%s sni=%s scid=%s backend=%s via=%s\n", src,
                 flow->sni[0] != '\0' ? flow->sni : "?", scid, backend, via);
  connection_log(dp, line);
}

static void conn_log_close(qsr_dataplane_t *dp, const qsr_flow_t *flow, const char *reason, time_t now) {
  char src[INET6_ADDRSTRLEN + 16];
  char backend[INET6_ADDRSTRLEN + 16];
  char scid[QSR_MAX_QUIC_CID_LEN * 2U + 1U];
  format_addr(&flow->client_addr, flow->client_addr_len, src, sizeof(src));
  format_addr(&flow->backend_addr, flow->backend_addr_len, backend, sizeof(backend));
  format_cid(flow->scid, flow->scid_len, scid, sizeof(scid));
  const long long duration = flow->opened_at > 0 && now >= flow->opened_at ? (long long)(now - flow->opened_at) : 0;
  char via[INET6_ADDRSTRLEN + 16];
  format_upstream_addr(flow, via, sizeof(via));
  char line[1024];
  (void)snprintf(line, sizeof(line), "conn: close src=%s sni=%s scid=%s backend=%s via=%s reason=%s duration=%llds\n",
                 src, flow->sni[0] != '\0' ? flow->sni : "?", scid, backend, via, reason, duration);
  connection_log(dp, line);
}

/* Registered as the flow table's on_close hook; fires for idle expiry,
 * eviction, reload cutover, and shutdown. */
static void conn_close_callback(const qsr_flow_t *flow, qsr_flow_close_reason_t reason, void *userdata) {
  qsr_dataplane_t *dp = userdata;
  /* The close hook runs before close(2): no queued descriptor may outlive it. */
  sender_flush(&dp->sender);
  if (reason == QSR_FLOW_CLOSE_EVICTED) {
    dp->metrics.flow_evictions++;
  }
  if (!dp->runtime->config.log_connections) {
    return;
  }
  conn_log_close(dp, flow, flow_close_reason_name(reason), monotonic_now());
}

/*
 * Stamp the metadata the connection log reads at close time. nullptr sni/scid
 * mean "not known on this path" and preserve whatever the slot already holds
 * (freshly created slots are zeroed by the flow table).
 */
static void flow_set_conn_metadata(qsr_flow_t *flow, const char *sni, const uint8_t *scid, size_t scid_len,
                                   time_t now) {
  flow->opened_at = now;
  if (sni != nullptr) {
    (void)snprintf(flow->sni, sizeof(flow->sni), "%s", sni);
  }
  if (scid != nullptr && scid_len > 0U && scid_len <= sizeof(flow->scid)) {
    memcpy(flow->scid, scid, scid_len);
    flow->scid_len = (uint8_t)scid_len;
  }
}

[[nodiscard]] static bool pending_initial_matches(const qsr_pending_initial_t *entry,
                                                  const struct sockaddr_storage *source, socklen_t source_len,
                                                  const qsr_quic_initial_t *initial) {
  return entry->used && entry->source_len == source_len && memcmp(&entry->source, source, source_len) == 0 &&
         entry->dcid_len == initial->dcid_len && entry->scid_len == initial->scid_len &&
         memcmp(entry->dcid, initial->dcid, initial->dcid_len) == 0 &&
         memcmp(entry->scid, initial->scid, initial->scid_len) == 0;
}

static qsr_pending_initial_t *pending_initial_get(qsr_pending_initial_table_t *table,
                                                  const struct sockaddr_storage *source, socklen_t source_len,
                                                  const qsr_quic_initial_t *initial, time_t now) {
  for (size_t i = 0U; i < QSR_PENDING_INITIAL_CAPACITY; i++) {
    if (pending_initial_matches(&table->entries[i], source, source_len, initial)) {
      table->entries[i].last_seen = now;
      return &table->entries[i];
    }
  }
  for (size_t i = 0U; i < QSR_PENDING_INITIAL_CAPACITY; i++) {
    if (!table->entries[i].used) {
      qsr_pending_initial_t *entry = &table->entries[i];
      memset(entry, 0, sizeof(*entry));
      entry->used = true;
      memcpy(&entry->source, source, sizeof(*source));
      entry->source_len = source_len;
      memcpy(entry->dcid, initial->dcid, initial->dcid_len);
      entry->dcid_len = initial->dcid_len;
      memcpy(entry->scid, initial->scid, initial->scid_len);
      entry->scid_len = initial->scid_len;
      entry->cid_key = qsr_session_cid_key(initial->dcid, initial->dcid_len, initial->scid, initial->scid_len);
      qsr_crypto_stream_init(&entry->crypto);
      entry->last_seen = now;
      return entry;
    }
  }

  qsr_pending_initial_t *entry = &table->entries[table->next_evict++ % QSR_PENDING_INITIAL_CAPACITY];
  memset(entry, 0, sizeof(*entry));
  entry->used = true;
  memcpy(&entry->source, source, sizeof(*source));
  entry->source_len = source_len;
  memcpy(entry->dcid, initial->dcid, initial->dcid_len);
  entry->dcid_len = initial->dcid_len;
  memcpy(entry->scid, initial->scid, initial->scid_len);
  entry->scid_len = initial->scid_len;
  entry->cid_key = qsr_session_cid_key(initial->dcid, initial->dcid_len, initial->scid, initial->scid_len);
  qsr_crypto_stream_init(&entry->crypto);
  entry->last_seen = now;
  return entry;
}

static void pending_initial_remove(qsr_pending_initial_table_t *table, const qsr_pending_initial_t *entry) {
  if (entry == nullptr) {
    return;
  }
  const size_t index = (size_t)(entry - table->entries);
  if (index < QSR_PENDING_INITIAL_CAPACITY) {
    memset(&table->entries[index], 0, sizeof(table->entries[index]));
  }
}

static void pending_initial_expire(qsr_pending_initial_table_t *table, time_t now) {
  for (size_t i = 0U; i < QSR_PENDING_INITIAL_CAPACITY; i++) {
    if (table->entries[i].used && now - table->entries[i].last_seen >= QSR_PENDING_INITIAL_IDLE_SECONDS) {
      memset(&table->entries[i], 0, sizeof(table->entries[i]));
    }
  }
}

static void pending_initial_append_packet(qsr_pending_initial_t *entry, const uint8_t *packet, size_t packet_len) {
  if (entry == nullptr || packet == nullptr || packet_len > QSR_MAX_DATAGRAM_SIZE) {
    return;
  }
  for (size_t i = 0U; i < entry->packet_count; i++) {
    if (entry->packet_lens[i] == packet_len && memcmp(entry->packets[i], packet, packet_len) == 0) {
      return;
    }
  }
  if (entry->packet_count >= QSR_PENDING_INITIAL_MAX_PACKETS) {
    return;
  }
  memcpy(entry->packets[entry->packet_count], packet, packet_len);
  entry->packet_lens[entry->packet_count] = packet_len;
  entry->packet_count++;
}

[[nodiscard]] static qsr_status_t split_listen(const char *listen, char *host, size_t host_len, char *port,
                                               size_t port_len) {
  const char *colon = strrchr(listen, ':');
  if (colon == nullptr) {
    return QSR_ERR_INVALID;
  }
  const size_t prefix_len = (size_t)(colon - listen);
  if (prefix_len >= host_len || strlen(colon + 1) >= port_len) {
    return QSR_ERR_INVALID;
  }
  if (listen[0] == '[') {
    if (prefix_len < 3U || listen[prefix_len - 1U] != ']') {
      return QSR_ERR_INVALID;
    }
    memcpy(host, listen + 1U, prefix_len - 2U);
    host[prefix_len - 2U] = '\0';
  } else if (prefix_len == 0U) {
    host[0] = '\0';
  } else {
    memcpy(host, listen, prefix_len);
    host[prefix_len] = '\0';
  }
  const size_t port_str_len = strlen(colon + 1);
  memcpy(port, colon + 1, port_str_len);
  port[port_str_len] = '\0';
  char *end;
  errno = 0;
  const unsigned long number = strtoul(port, &end, 10);
  if (port[0] < '0' || port[0] > '9' || errno != 0 || *end != '\0' || number == 0 || number > 65535) {
    return QSR_ERR_INVALID;
  }
  return QSR_OK;
}

[[nodiscard]] static qsr_status_t route_crypto_stream(const qsr_config_t *config, const qsr_crypto_stream_t *crypto,
                                                      const struct sockaddr_storage *source,
                                                      struct sockaddr_storage *backend, socklen_t *backend_len,
                                                      qsr_sni_t *sni_out) {
  const size_t contiguous_len = qsr_crypto_stream_contiguous_len(crypto);
  if (contiguous_len == 0U) {
    return QSR_ERR_TRUNCATED;
  }

  qsr_sni_t sni;
  qsr_status_t status = qsr_tls_client_hello_sni(crypto->data, contiguous_len, &sni);
  if (status != QSR_OK) {
    return status;
  }

  const qsr_route_t *route = qsr_route_table_lookup(&config->routes, sni.name);
  if (route == nullptr) {
    return QSR_ERR_NOT_FOUND;
  }
  if (!route->backend_resolved) {
    return QSR_ERR_INVALID;
  }
  qsr_route_select_backend(route, source, backend, backend_len);
  if (sni_out != nullptr) {
    *sni_out = sni;
  }
  return QSR_OK;
}

[[nodiscard]] static qsr_status_t
route_initial_datagram(const qsr_config_t *config, qsr_pending_initial_table_t *pending_initials, const uint8_t *packet,
                       size_t packet_len, const qsr_quic_initial_t *initial, const struct sockaddr_storage *source,
                       socklen_t source_len, time_t now, struct sockaddr_storage *backend, socklen_t *backend_len,
                       qsr_session_key_t *cid_key, qsr_pending_initial_t **pending_entry, qsr_sni_t *sni_out) {
  /* The caller already parsed the Initial header (it needed the CIDs for the
   * pair-alias lookup); reuse it instead of parsing the packet a second time. */
  if (cid_key != nullptr) {
    *cid_key = qsr_session_cid_key(initial->dcid, initial->dcid_len, initial->scid, initial->scid_len);
  }

  qsr_crypto_stream_t crypto;
  qsr_crypto_stream_init(&crypto);
  size_t offset = 0;
  qsr_quic_initial_t current = *initial;
  while (offset < packet_len) {
    if (offset != 0) {
      const qsr_status_t parsed = qsr_quic_parse_initial(packet + offset, packet_len - offset, &current);
      if (parsed != QSR_OK) {
        qsr_quic_long_header_t header;
        if (qsr_quic_parse_long_header(packet + offset, packet_len - offset, &header) != QSR_OK) {
          break; /* Short headers have no length and must be last. */
        }
        const uint8_t initial_type = header.version == QSR_QUIC_V1 ? 0x00 : 0x10;
        const uint8_t retry_type = header.version == QSR_QUIC_V1 ? 0x30 : 0x00;
        if (header.type_bits == initial_type) {
          return parsed;
        }
        if (header.type_bits == retry_type) {
          break; /* Retry is not length-delimited. */
        }
        if (header.version != initial->version || header.dcid_len != initial->dcid_len ||
            memcmp(header.dcid, initial->dcid, initial->dcid_len) != 0) {
          return QSR_ERR_INVALID;
        }
        uint64_t payload_len;
        size_t consumed;
        const size_t remaining = packet_len - offset - header.remainder_offset;
        if (qsr_quic_parse_varint(packet + offset + header.remainder_offset, remaining,
                                  &payload_len, &consumed) != QSR_OK || payload_len > remaining - consumed) {
          return QSR_ERR_TRUNCATED;
        }
        offset += header.remainder_offset + consumed + (size_t)payload_len;
        continue; /* Skip opaque 0-RTT/Handshake, then examine the next packet. */
      }
    }
    if (current.version != initial->version || current.dcid_len != initial->dcid_len ||
        current.scid_len != initial->scid_len || memcmp(current.dcid, initial->dcid, initial->dcid_len) != 0 ||
        memcmp(current.scid, initial->scid, initial->scid_len) != 0) {
      return QSR_ERR_INVALID;
    }
    const size_t size = current.packet_number_offset + current.payload_len;
    qsr_quic_plaintext_t plaintext;
    qsr_status_t status = qsr_quic_decrypt_initial(packet + offset, size, &current, &plaintext);
    if (status != QSR_OK) {
      return status;
    }
    status = qsr_quic_extract_crypto(plaintext.data, plaintext.len, &crypto);
    if (status != QSR_OK && status != QSR_ERR_NOT_FOUND) {
      return status;
    }
    offset += size;
  }

  qsr_pending_initial_t *entry = pending_initial_get(pending_initials, source, source_len, initial, now);
  pending_initial_append_packet(entry, packet, packet_len);
  qsr_crypto_stream_merge(&entry->crypto, &crypto);
  if (pending_entry != nullptr) {
    *pending_entry = entry;
  }
  if (cid_key != nullptr) {
    *cid_key = entry->cid_key;
  }
  return route_crypto_stream(config, &entry->crypto, source, backend, backend_len, sni_out);
}

/*
 * Insert an alias owned by a flow (slot + generation id), so the expiry sweep
 * keeps it alive while the flow still carries traffic. The first live owner of
 * a CID keeps it: another client cannot redirect it to a different backend.
 */
static void put_alias(qsr_runtime_t *runtime, const qsr_session_key_t *key, const qsr_flow_t *flow, time_t now) {
  if (!key->has_cids && !key->has_tuple) {
    return;
  }
  const qsr_session_t *existing = key->has_cids ? qsr_session_table_get(&runtime->sessions, key) : nullptr;
  if (existing != nullptr && existing->owner_flow_id != flow->id &&
      (existing->backend_addr_len != flow->backend_addr_len ||
       memcmp(&existing->backend_addr, &flow->backend_addr, flow->backend_addr_len) != 0)) {
    const qsr_flow_t *owner = qsr_flow_table_slot(&runtime->flows, existing->owner_slot);
    if (owner != nullptr && owner->id == existing->owner_flow_id) {
      return;
    }
  }
  (void)qsr_session_table_put_owned(&runtime->sessions, key, &flow->backend_addr, flow->backend_addr_len, now,
                                    qsr_flow_table_slot_of(&runtime->flows, flow), flow->id);
}

/* Remember the backend of a client tuple's primary flow, in case the flow itself gets evicted. */
static void put_tuple_alias(qsr_runtime_t *runtime, const qsr_flow_t *flow, time_t now) {
  const qsr_session_key_t key = qsr_session_tuple_key(&flow->client_addr, flow->client_addr_len);
  put_alias(runtime, &key, flow, now);
}

/*
 * Learn forward-routing aliases from a client long-header packet: the DCID
 * (the server's CID once the handshake is underway, or the Retry SCID on a
 * post-Retry Initial) and the DCID+SCID pair both map to the backend, so
 * Initial retransmissions and NAT-rebound packets can be routed without
 * another ClientHello decrypt. The client's own SCID is deliberately NOT
 * aliased: backend return traffic arrives on per-flow sockets and never needs
 * a client-CID lookup, and storing it would only widen the false-match
 * surface of the short-header length scan.
 */
static void learn_client_long_header_cids(qsr_runtime_t *runtime, const qsr_flow_t *flow, const uint8_t *packet,
                                          size_t packet_len, time_t now) {
  /*
   * Hot-path short-circuit: with QUIC-LB this is called for every client
   * packet, and the vast majority are short-header 1-RTT packets which can
   * never contain learnable CIDs anyway. Peek the long-header bit (and the fixed bit, which qsr_quic_parse_long_header would
   * also check) before paying the full parser invocation cost.
   */
  if (packet_len == 0U || (packet[0] & 0x80U) == 0U || (packet[0] & 0x40U) == 0U) {
    return;
  }
  qsr_quic_long_header_t header;
  if (qsr_quic_parse_long_header(packet, packet_len, &header) != QSR_OK) {
    return;
  }

  qsr_session_key_t dcid_key = qsr_session_single_cid_key(header.dcid, header.dcid_len);
  qsr_session_key_t pair_key = qsr_session_cid_key(header.dcid, header.dcid_len, header.scid, header.scid_len);
  put_alias(runtime, &dcid_key, flow, now);
  put_alias(runtime, &pair_key, flow, now);
}

/*
 * Learn the server-chosen SCID from a backend long-header packet (Initial,
 * Handshake, or Retry response) and alias it to the backend. A client's
 * subsequent packets carry that CID as their DCID, so this alias is what lets
 * short-header NAT rebinding and post-Retry Initials find the backend after
 * the client's tuple changed. The flow keeps it too: a client that uses it has
 * received the backend's reply, which a spoofed source cannot.
 */
static void learn_backend_scid(qsr_runtime_t *runtime, qsr_flow_t *flow, const uint8_t *packet, size_t packet_len,
                               time_t now) {
  if (packet_len == 0U || (packet[0] & 0x80U) == 0U || (packet[0] & 0x40U) == 0U) {
    return;
  }
  qsr_quic_long_header_t header;
  if (qsr_quic_parse_long_header(packet, packet_len, &header) != QSR_OK) {
    return;
  }
  memcpy(flow->server_scid, header.scid, header.scid_len);
  flow->server_scid_len = (uint8_t)header.scid_len;
  flow->server_scid_known = true;
  const qsr_session_key_t scid_key = qsr_session_single_cid_key(header.scid, header.scid_len);
  put_alias(runtime, &scid_key, flow, now);
}

/* Does this client packet carry the connection ID that the flow's backend chose? */
static bool flow_issued_dcid(const qsr_flow_t *flow, const uint8_t *packet, size_t packet_len) {
  const size_t scid_len = flow->server_scid_len;
  if (!flow->server_scid_known || packet_len == 0U) {
    return false;
  }
  if ((packet[0] & 0x80U) != 0U) {
    return packet_len >= 6U + scid_len && packet[5] == scid_len && memcmp(packet + 6U, flow->server_scid, scid_len) == 0;
  }
  /* A short header does not say how long its CID is, so an empty one identifies nothing. */
  return scid_len > 0U && packet_len > scid_len && memcmp(packet + 1U, flow->server_scid, scid_len) == 0;
}

/*
 * The flow for a client packet, judged by its tuple. With two flows on one
 * tuple, prefer the one whose backend chose the packet's CID, starting with one
 * that still has to be validated: that is how it takes over.
 */
static qsr_flow_t *select_client_flow(const qsr_flow_table_t *flows, const struct sockaddr_storage *source,
                                      socklen_t source_len, const uint8_t *packet, size_t packet_len) {
  qsr_flow_t *primary = qsr_flow_table_get(flows, source, source_len);
  if (primary == nullptr || primary->sibling == 0U) {
    return primary;
  }
  qsr_flow_t *sibling = qsr_flow_table_slot(flows, primary->sibling - 1U);
  if (sibling != nullptr && flow_issued_dcid(sibling, packet, packet_len) &&
      (!sibling->validated || !flow_issued_dcid(primary, packet, packet_len))) {
    return sibling;
  }
  return primary;
}

/* Bookkeeping for a client packet that is about to be forwarded on `flow`. */
static void flow_client_activity(qsr_dataplane_t *dp, qsr_flow_t *flow, const uint8_t *packet, size_t packet_len,
                                 time_t now) {
  flow->last_seen = now;
  flow->local_addr = dp->local_addr;
  flow->local_ifindex = dp->local_ifindex;
  if (flow->validated) {
    return;
  }
  if (flow_issued_dcid(flow, packet, packet_len)) {
    flow->validated = true;
    qsr_flow_table_promote(&dp->runtime->flows, flow);
    put_tuple_alias(dp->runtime, flow, now);
  } else if (flow->replied && !flow->server_scid_known) {
    /* An established connection that moved here: its backend no longer sends long headers. */
    flow->validated = true;
  }
}

[[nodiscard]] static qsr_session_t *lookup_long_header_request_dcid(const qsr_config_t *runtime_config,
                                                                    const qsr_session_table_t *sessions,
                                                                    const qsr_quic_initial_t *initial) {
  qsr_session_key_t dcid_key = qsr_session_single_cid_key(initial->dcid, initial->dcid_len);
  qsr_session_t *session = qsr_session_table_get(sessions, &dcid_key);
  if (session != nullptr &&
      qsr_route_table_has_backend(&runtime_config->routes, &session->backend_addr, session->backend_addr_len)) {
    return session;
  }
  return nullptr;
}

[[nodiscard]] static qsr_session_t *lookup_short_header_cid(const qsr_session_table_t *sessions, const uint8_t *packet,
                                                            size_t packet_len) {
  if (packet_len < 1U + QSR_MIN_LEARNED_CID_LEN || (packet[0] & 0x80U) != 0U || (packet[0] & 0x40U) == 0U) {
    return nullptr;
  }
  /*
   * Iterate from longest to shortest. The lower bound is QSR_MIN_LEARNED_CID_LEN
   * because qsr_session_single_cid_key rejects anything below that floor at
   * insertion time, so iterating shorter lengths can only false-match against
   * stale or attacker-planted aliases, both of which we close by refusing
   * the insert in the first place. Upper bound is the packet's available
   * bytes after the header byte, capped at 20 (QUIC v1 max).
   */
  const size_t max_cid_len = packet_len - 1U < QSR_MAX_QUIC_CID_LEN ? packet_len - 1U : QSR_MAX_QUIC_CID_LEN;
  const uint32_t learned_lengths = qsr_session_table_cid_len_mask(sessions);
  for (size_t cid_len = max_cid_len; cid_len >= QSR_MIN_LEARNED_CID_LEN; cid_len--) {
    if (learned_lengths != 0U && (learned_lengths & (1U << cid_len)) == 0U) {
      continue;
    }
    qsr_session_key_t key = qsr_session_single_cid_key(packet + 1U, cid_len);
    qsr_session_t *session = qsr_session_table_get(sessions, &key);
    if (session != nullptr) {
      return session;
    }
  }
  return nullptr;
}

[[nodiscard]] static qsr_session_t *lookup_long_header_dcid(const qsr_session_table_t *sessions, const uint8_t *packet,
                                                            size_t packet_len) {
  if (packet_len < 7U || (packet[0] & 0x80U) == 0U || (packet[0] & 0x40U) == 0U) {
    return nullptr;
  }
  const uint32_t version =
      ((uint32_t)packet[1] << 24U) | ((uint32_t)packet[2] << 16U) | ((uint32_t)packet[3] << 8U) | (uint32_t)packet[4];
  if (version != QSR_QUIC_V1 && version != QSR_QUIC_V2) {
    return nullptr;
  }
  const uint8_t dcid_len = packet[5];
  if (dcid_len < QSR_MIN_LEARNED_CID_LEN || dcid_len > QSR_MAX_QUIC_CID_LEN || 6U + (size_t)dcid_len >= packet_len) {
    return nullptr;
  }
  qsr_session_key_t dcid_key = qsr_session_single_cid_key(packet + 6U, dcid_len);
  return qsr_session_table_get(sessions, &dcid_key);
}

/*
 * Route by the server ID in a QUIC-LB connection ID. Returns false if QUIC-LB
 * is off, the DCID does not decode, or no resolved route has that ID.
 */
[[nodiscard]] static bool lookup_quic_lb_cid(const qsr_config_t *runtime_config, const uint8_t *packet,
                                             size_t packet_len, const struct sockaddr_storage *source,
                                             struct sockaddr_storage *backend, socklen_t *backend_len) {
  if (!runtime_config->quic_lb.enabled || packet_len < 2U) {
    return false;
  }
  const uint8_t *dcid = packet + 1U;
  size_t dcid_len = packet_len - 1U;
  if ((packet[0] & 0x80U) != 0) {
    /* RFC 8999 invariant fields: no version-specific type/fixed-bit check. */
    if (packet_len < 7U || packet[5] > QSR_MAX_QUIC_CID_LEN || 6U + (size_t)packet[5] >= packet_len) {
      return false;
    }
    dcid = packet + 6U;
    dcid_len = packet[5];
  } else if (dcid_len > QSR_MAX_QUIC_CID_LEN) {
    dcid_len = QSR_MAX_QUIC_CID_LEN;
  }
  uint8_t rotation;
  qsr_quic_lb_server_id_t server_id;
  if (qsr_quic_lb_decode(&runtime_config->quic_lb, dcid, dcid_len, &rotation, &server_id) != QSR_OK) {
    return false;
  }
  const qsr_route_t *route = qsr_route_table_lookup_quic_lb(&runtime_config->routes, rotation, &server_id);
  if (route == nullptr || !route->backend_resolved) {
    return false;
  }
  qsr_route_select_backend(route, source, backend, backend_len);
  return true;
}

static size_t session_expire_scan_budget(const qsr_session_table_t *sessions) {
  size_t budget = sessions->capacity / 60U;
  if (budget < QSR_SESSION_EXPIRE_MIN_SCAN) {
    budget = QSR_SESSION_EXPIRE_MIN_SCAN;
  }
  if (budget > QSR_SESSION_EXPIRE_MAX_SCAN) {
    budget = QSR_SESSION_EXPIRE_MAX_SCAN;
  }
  return budget;
}

static size_t flow_expire_scan_budget(const qsr_flow_table_t *flows) {
  /* Unvalidated flows expire quickly, so cover the table well within their timeout. */
  size_t budget = flows->capacity / 5U;
  if (budget < QSR_SESSION_EXPIRE_MIN_SCAN) {
    budget = QSR_SESSION_EXPIRE_MIN_SCAN;
  }
  if (budget > QSR_SESSION_EXPIRE_MAX_SCAN) {
    budget = QSR_SESSION_EXPIRE_MAX_SCAN;
  }
  return budget;
}

static qsr_status_t set_socket_mark(int fd, uint32_t mark, const char *role) {
  if (mark == 0) {
    return QSR_OK;
  }
#ifdef __linux__
  if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) == 0) {
    return QSR_OK;
  }
#else
  (void)fd;
  errno = ENOTSUP;
#endif
  const int saved = errno;
  (void)fprintf(stderr, "socket: %s SO_MARK failed for listen.fwmark=%lu: %s "
                        "(requires Linux and CAP_NET_ADMIN or, on Linux 5.17+, CAP_NET_RAW)\n",
                role, (unsigned long)mark, strerror(saved));
  errno = saved;
  return QSR_ERR_INVALID;
}

/*
 * Bind a per-flow upstream socket to the exact remote client tuple. A dual-stack
 * listener delivers IPv4 as v4-mapped IPv6, which needs normalizing when the
 * chosen backend is IPv4.
 */
[[nodiscard]] static int transparent_client_addr(const struct sockaddr_storage *client, socklen_t client_len,
                                                 sa_family_t family, struct sockaddr_storage *local,
                                                 socklen_t *local_len) {
  memset(local, 0, sizeof(*local));
  if (family == AF_INET && client->ss_family == AF_INET && client_len >= sizeof(struct sockaddr_in)) {
    memcpy(local, client, sizeof(struct sockaddr_in));
    *local_len = sizeof(struct sockaddr_in);
    return 0;
  }
  if (family == AF_INET && client->ss_family == AF_INET6 && client_len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)client;
    if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
      struct sockaddr_in *sin = (struct sockaddr_in *)local;
      sin->sin_family = AF_INET;
      sin->sin_port = sin6->sin6_port;
      memcpy(&sin->sin_addr, &sin6->sin6_addr.s6_addr[12], sizeof(sin->sin_addr));
      *local_len = sizeof(*sin);
      return 0;
    }
  }
  if (family == AF_INET6 && client->ss_family == AF_INET6 && client_len >= sizeof(struct sockaddr_in6) &&
      !IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)client)->sin6_addr)) {
    memcpy(local, client, sizeof(struct sockaddr_in6));
    *local_len = sizeof(struct sockaddr_in6);
    return 0;
  }
  errno = EAFNOSUPPORT;
  return -1;
}

static void set_reuse_addr(int fd, int enabled) {
  (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled, sizeof(enabled));
}

[[nodiscard]] static int set_socket_transparent(int fd, sa_family_t family) {
#ifdef __linux__
  const int one = 1;
  const int level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
  const int option = family == AF_INET ? IP_TRANSPARENT : IPV6_TRANSPARENT;
  if (setsockopt(fd, level, option, &one, sizeof(one)) == 0) {
    return 0;
  }
  /* Startup probes capabilities; a runtime failure is counted and rate-limited by the dataplane. */
#else
  (void)fd;
  (void)family;
  errno = ENOTSUP;
#endif
  return -1;
}

/*
 * Open the upstream socket for one flow. On fd exhaustion the oldest flow is
 * evicted (closing its fd) and the open is retried once, so a flood of new
 * connections degrades to LRU flow recycling instead of hard failure.
 */
[[nodiscard]] static int flow_socket_open(qsr_flow_table_t *flows, const struct sockaddr_storage *backend,
                                          socklen_t backend_len, uint32_t fwmark, bool transparent,
                                          const struct sockaddr_storage *client, socklen_t client_len) {
  const sa_family_t family = backend->ss_family;
  for (int attempt = 0; attempt < 2; attempt++) {
#ifdef __linux__
    const int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#else
    const int fd = socket(family, SOCK_DGRAM, 0);
#endif
    if (fd >= 0) {
      if (set_socket_mark(fd, fwmark, "upstream") != QSR_OK) {
        const int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
      }
#ifndef __linux__
      if (set_nonblocking(fd) != QSR_OK) {
        (void)close(fd);
        return -1;
      }
      (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
      /* No REUSEADDR: each upstream socket must own its reply tuple. The one
       * exception is a transparent client's second flow, which binds the same
       * client address as the first. Both are connected, to different backends,
       * so replies stay apart, and the option is set only during this bind:
       * a conflict with any other socket is still an error. */
      const qsr_flow_t *shared = transparent ? qsr_flow_table_get(flows, client, client_len) : nullptr;
      struct sockaddr_storage local = {0};
      socklen_t local_len = family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
      if (transparent) {
        if (transparent_client_addr(client, client_len, family, &local, &local_len) != 0 ||
            set_socket_transparent(fd, family) != 0) {
          const int saved = errno;
          (void)close(fd);
          errno = saved;
          return -1;
        }
      } else {
        local.ss_family = family;
      }
      if (shared != nullptr) {
        set_reuse_addr(shared->fd, 1);
        set_reuse_addr(fd, 1);
      }
      const bool opened = bind(fd, (const struct sockaddr *)&local, local_len) == 0 &&
                          connect(fd, (const struct sockaddr *)backend, backend_len) == 0;
      const int saved = errno;
      if (shared != nullptr) {
        set_reuse_addr(shared->fd, 0);
        set_reuse_addr(fd, 0);
      }
      if (!opened) {
        (void)close(fd);
        if (!transparent && (saved == EADDRINUSE || saved == EADDRNOTAVAIL) && attempt == 0 &&
            qsr_flow_table_evict_oldest(flows) == 1U) {
          continue;
        }
        errno = saved;
        return -1;
      }
#if defined(__linux__) && defined(UDP_GRO)
      /* Backend return traffic is the bulk direction; let the kernel coalesce
       * its bursts the same way the listen socket does. Best-effort. */
      int one = 1;
      (void)setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof(one));
      (void)setsockopt(fd, SOL_SOCKET, SO_RXQ_OVFL, &one, sizeof(one));
#endif
      return fd;
    }
    if ((errno == EMFILE || errno == ENFILE) && attempt == 0 && qsr_flow_table_evict_oldest(flows) == 1U) {
      continue;
    }
    return -1;
  }
  return -1;
}

/*
 * Transparent flow-open failures are per packet under load: one stderr line per
 * class per minute, with the full count in the SIGUSR1/shutdown metrics.
 */
static void transparent_report_failure(qsr_dataplane_t *dp, int error, time_t now) {
  enum { QSR_TRANSPARENT_LOG_INTERVAL = 60 };
  static const char *const labels[] = {"socket open failed", "bind conflict", "address family mismatch"};
  unsigned category = 0U;
  if (error == EADDRINUSE) {
    category = 1U;
    dp->metrics.transparent_bind_conflicts++;
  } else if (error == EAFNOSUPPORT || error == EINVAL) {
    category = 2U;
    dp->metrics.transparent_family_mismatches++;
  } else {
    dp->metrics.transparent_open_failures++;
  }
  if (dp->transparent_last_error_log[category] == 0 ||
      now - dp->transparent_last_error_log[category] >= QSR_TRANSPARENT_LOG_INTERVAL) {
    (void)fprintf(stderr, "transparent: %s: %s (suppressed=%llu)\n", labels[category], strerror(error),
                  (unsigned long long)dp->transparent_suppressed[category]);
    dp->transparent_last_error_log[category] = now;
    dp->transparent_suppressed[category] = 0U;
  } else {
    dp->transparent_suppressed[category]++;
  }
}

/*
 * Find or create the upstream flow from a client tuple to a backend. The flow's
 * connected socket gives this client a router source port of its own toward the
 * backend, which is what makes concurrent QUIC connections to one backend demux
 * exactly on the return path (the fd identifies the client; no CID inspection
 * needed). A tuple that already has a flow to another backend keeps it: the new
 * one becomes its sibling (see qsr/flow_table.h).
 * ponytail: two backends per client tuple, a third replaces the sibling.
 * Supporting more needs a list of flows instead of one sibling.
 */
[[nodiscard]] static qsr_flow_t *flow_acquire(qsr_dataplane_t *dp, const struct sockaddr_storage *client,
                                              socklen_t client_len, const struct sockaddr_storage *backend,
                                              socklen_t backend_len, time_t now, const char *sni, const uint8_t *scid,
                                              size_t scid_len) {
  qsr_flow_table_t *flows = &dp->runtime->flows;
  const bool log_connections = dp->runtime->config.log_connections;
  qsr_flow_t *flow = qsr_flow_table_get_backend(flows, client, client_len, backend, backend_len);
  if (flow != nullptr) {
    return flow;
  }
  const qsr_flow_t *primary = qsr_flow_table_get(flows, client, client_len);
  if (primary != nullptr && primary->sibling != 0U) {
    qsr_flow_table_remove(flows, qsr_flow_table_slot(flows, primary->sibling - 1U));
  }
  const int fd = flow_socket_open(flows, backend, backend_len, dp->runtime->config.fwmark,
                                  dp->runtime->config.transparent, client, client_len);
  if (fd < 0) {
    const int saved = errno;
    dp->metrics.flow_open_failures++;
    if (dp->runtime->config.transparent) {
      transparent_report_failure(dp, saved, now);
      /* Fail closed: never retry with the router IP when transparent bind fails. */
    }
    return nullptr;
  }
  flow = qsr_flow_table_put(flows, client, client_len, backend, backend_len, fd, now);
  if (flow == nullptr) {
    (void)close(fd);
    return nullptr;
  }
  flow_set_conn_metadata(flow, sni, scid, scid_len, now);
  flow->local_addr = dp->local_addr;
  flow->local_ifindex = dp->local_ifindex;
#ifdef __linux__
  struct epoll_event event = {.events = EPOLLIN, .data.u64 = (uint64_t)qsr_flow_table_slot_of(flows, flow)};
  if (epoll_ctl(dp->epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
    qsr_flow_table_remove(flows, flow);
    return nullptr;
  }
#endif
  if (flow->sibling == 0U) {
    put_tuple_alias(dp->runtime, flow, now);
  }
  if (log_connections) {
    conn_log_open(dp, flow);
  }
  return flow;
}

/*
 * Count a packet that may open a flow against its source prefix, and tell
 * whether that prefix is over its limit for this second.
 * ponytail: prefixes that hash to the same bucket share one limit, and a window
 * is one calendar second, so a burst across the boundary can reach twice the
 * limit. Exact limits need a keyed table with token buckets.
 */
[[nodiscard]] static bool source_over_limit(qsr_dataplane_t *dp, const struct sockaddr_storage *source, time_t now) {
  const size_t limit = dp->runtime->config.max_initials_per_source;
  if (limit == 0U) {
    return false;
  }
  const uint8_t *prefix = (const uint8_t *)&((const struct sockaddr_in *)source)->sin_addr;
  size_t prefix_len = 3U; /* IPv4 /24 */
  if (source->ss_family == AF_INET6) {
    const struct in6_addr *addr = &((const struct sockaddr_in6 *)source)->sin6_addr;
    const bool mapped = IN6_IS_ADDR_V4MAPPED(addr);
    prefix = mapped ? &addr->s6_addr[12] : addr->s6_addr;
    prefix_len = mapped ? 3U : 8U; /* IPv6 /64 */
  }
  qsr_source_bucket_t *bucket = &dp->source_buckets[qsr_hash_bytes(prefix, prefix_len) % QSR_SOURCE_BUCKETS];
  if (bucket->second != now) {
    *bucket = (qsr_source_bucket_t){.second = now};
  }
  bucket->packets++;
  return bucket->packets > limit;
}

/* Hand a client datagram to its flow. */
static void forward_to_backend(qsr_dataplane_t *dp, qsr_flow_t *flow, const uint8_t *packet, size_t packet_len,
                               time_t now) {
  flow_client_activity(dp, flow, packet, packet_len, now);
  sender_enqueue(&dp->sender, flow->fd, packet, packet_len, nullptr, 0);
}

/* Open the flow for a routed ClientHello, learn its CIDs, and forward every datagram it arrived in. */
static void open_connection(qsr_dataplane_t *dp, const uint8_t *packet, size_t packet_len,
                            const struct sockaddr_storage *source, socklen_t source_len,
                            const struct sockaddr_storage *backend, socklen_t backend_len,
                            const qsr_session_key_t *cid_key, const qsr_pending_initial_t *pending_entry,
                            const char *sni, time_t now) {
  qsr_flow_t *flow = flow_acquire(dp, source, source_len, backend, backend_len, now, sni, pending_entry->scid,
                                  pending_entry->scid_len);
  if (flow == nullptr) {
    QSR_PACKET_DEBUG("drop_no_flow", packet, packet_len, source, source_len, backend, backend_len, false, 0);
    return;
  }
  put_alias(dp->runtime, cid_key, flow, now);
  learn_client_long_header_cids(dp->runtime, flow, packet, packet_len, now);
  /* The entry includes the triggering datagram, which route_initial_datagram appended. */
  for (size_t i = 0U; i < pending_entry->packet_count; i++) {
    QSR_PACKET_DEBUG("fresh_sni", pending_entry->packets[i], pending_entry->packet_lens[i], source, source_len, backend,
                     backend_len, false, 0);
    forward_to_backend(dp, flow, pending_entry->packets[i], pending_entry->packet_lens[i], now);
  }
  /* The enqueued payloads point into the pending entry; flush before the
   * entry is zeroed. Fresh-connection rate, so the early flush is cheap. */
  sender_flush(&dp->sender);
  pending_initial_remove(dp->pending_initials, pending_entry);
}

/*
 * Find the backend of a packet that continues a connection, from the state
 * learned about its CIDs and tuple. Handles everything except the flow whose
 * backend chose the packet's CID, which the caller already tried.
 */
[[nodiscard]] static const qsr_session_t *lookup_learned_session(const qsr_runtime_t *runtime, const uint8_t *packet,
                                                                 size_t packet_len, const qsr_quic_initial_t *initial,
                                                                 const struct sockaddr_storage *source,
                                                                 socklen_t source_len) {
  const qsr_session_table_t *sessions = &runtime->sessions;
  if (initial != nullptr) {
    /*
     * Never by tuple: a client port reused for a new connection would follow
     * the old one. Retransmissions of an already-routed Initial match the
     * DCID+SCID pair; post-Retry Initials (DCID = the backend's Retry SCID)
     * match the DCID.
     */
    const qsr_session_key_t pair_key =
        qsr_session_cid_key(initial->dcid, initial->dcid_len, initial->scid, initial->scid_len);
    const qsr_session_t *session = qsr_session_table_get(sessions, &pair_key);
    return session != nullptr ? session : lookup_long_header_request_dcid(&runtime->config, sessions, initial);
  }
  /* The flow is gone, but its tuple may still be known. */
  const qsr_session_key_t tuple_key = qsr_session_tuple_key(source, source_len);
  const qsr_session_t *session = qsr_session_table_get(sessions, &tuple_key);
  if (session == nullptr) {
    /* NAT rebinding: the DCID is a server CID learned from the backend's long headers. */
    session = lookup_short_header_cid(sessions, packet, packet_len);
  }
  if (session == nullptr) {
    /*
     * A rebound Handshake or 0-RTT packet. Only honour aliases that point at a
     * configured backend; anything else would bounce a client's bytes toward
     * another client.
     */
    session = lookup_long_header_dcid(sessions, packet, packet_len);
    if (session != nullptr && !qsr_route_table_has_backend(&runtime->config.routes, &session->backend_addr,
                                                           session->backend_addr_len)) {
      session = nullptr;
    }
  }
  return session;
}

/*
 * Client-to-backend path: every datagram arriving on the listen socket.
 * Backend traffic never lands here (backends answer the per-flow sockets), so
 * classification only has to find the right backend, then hand the datagram
 * to this client's flow.
 */
static void handle_client_packet(qsr_dataplane_t *dp, const uint8_t *packet, size_t packet_len,
                                 const struct sockaddr_storage *source, socklen_t source_len, time_t now) {
  if (packet_len == 0U) {
    return;
  }
  const qsr_config_t *runtime_config = &dp->runtime->config;
  const bool long_header = (packet[0] & 0x80U) != 0U;

  /*
   * Fast path: established short-header (1-RTT) traffic, the overwhelming
   * majority of packets on a busy router. The flow already pins this client
   * tuple to its backend, so the flow lookup is the only hash probe on this
   * path. Long-header packets fall through: Initials must run the
   * port-reuse-safe classification, and other long headers want CID learning.
   * With QUIC-LB, the CID decides before any tuple state so active migration
   * keeps working (see docs/quic-lb.md).
   */
  qsr_flow_t *flow = select_client_flow(&dp->runtime->flows, source, source_len, packet, packet_len);
  if (flow != nullptr && !long_header && !runtime_config->quic_lb.enabled) {
    QSR_PACKET_DEBUG("flow_fast_path", packet, packet_len, source, source_len, &flow->backend_addr,
                     flow->backend_addr_len, false, 0);
    forward_to_backend(dp, flow, packet, packet_len, now);
    return;
  }

  QSR_PACKET_DECISION_VAR;
  qsr_quic_initial_t initial;
  const qsr_status_t initial_status = qsr_quic_parse_initial(packet, packet_len, &initial);
  const bool is_initial = initial_status == QSR_OK;
  const bool issued = flow != nullptr && flow_issued_dcid(flow, packet, packet_len);

  /*
   * QUIC-LB routing. Any server-issued CID decodes to the same server ID
   * regardless of which CID the client picked from its NEW_CONNECTION_ID pool,
   * so this is the lookup that survives active QUIC connection migration
   * (RFC 9000 section 9), a path the observed CIDs cannot follow because the
   * post-handshake NEW_CONNECTION_ID frames are encrypted in 1-RTT.
   *
   * These CIDs are not authenticated, so the random DCID of a client's first
   * Initial can decode to a server by accident. For an Initial the decoded
   * backend is therefore only the fallback, used once the packet turns out not
   * to open a connection.
   */
  struct sockaddr_storage backend;
  socklen_t backend_len = 0U;
  const bool decoded =
      !issued && lookup_quic_lb_cid(runtime_config, packet, packet_len, source, &backend, &backend_len);
  bool known = decoded && !is_initial;
  if (known) {
    QSR_SET_PACKET_DECISION("quic_lb");
  } else if (flow != nullptr && (issued || !is_initial)) {
    known = true;
    backend = flow->backend_addr;
    backend_len = flow->backend_addr_len;
    if (!issued && flow->sibling != 0U) {
      /* 0-RTT carries the client's own DCID, which was learned from its Initial. */
      const qsr_session_t *session = lookup_long_header_dcid(&dp->runtime->sessions, packet, packet_len);
      if (session != nullptr && qsr_flow_table_get_backend(&dp->runtime->flows, source, source_len,
                                                           &session->backend_addr, session->backend_addr_len)) {
        backend = session->backend_addr;
        backend_len = session->backend_addr_len;
      }
    }
    QSR_SET_PACKET_DECISION("flow");
  } else {
    const qsr_session_t *session =
        lookup_learned_session(dp->runtime, packet, packet_len, is_initial ? &initial : nullptr, source, source_len);
    if (session != nullptr) {
      known = true;
      backend = session->backend_addr;
      backend_len = session->backend_addr_len;
      QSR_SET_PACKET_DECISION("learned");
    }
  }

  /*
   * Unknown connection. RFC 9000 14.1: real clients pad datagrams with an
   * Initial to >= 1200 bytes. Anything shorter is a probe, a spoofed reflection
   * attempt, or belongs to a connection we do not know. Decide that without any
   * crypto, so an attacker cannot burn CPU on us for free.
   */
  if (!known && (!is_initial || packet_len < QSR_MIN_INITIAL_DATAGRAM_SIZE)) {
    if (!decoded) {
      if (packet_len < QSR_MIN_INITIAL_DATAGRAM_SIZE) {
        dp->metrics.unknown_short++;
      } else {
        dp->metrics.unknown_non_initial++;
      }
      QSR_PACKET_DEBUG("drop_unroutable", packet, packet_len, source, source_len, nullptr, 0, false,
                       (int)initial_status);
      return;
    }
    known = true;
  }
  if (!known && g_drain && !decoded) {
    dp->metrics.draining++;
    return;
  }
  /*
   * Everything that costs a decryption or can open a flow counts. That includes
   * packets with a known CID: one captured Initial can be replayed from any
   * number of spoofed addresses.
   */
  if ((!known || flow == nullptr || (is_initial && !issued)) && source_over_limit(dp, source, now)) {
    dp->metrics.rate_limited++;
    return;
  }
  if (!known) {
    struct sockaddr_storage sni_backend;
    socklen_t sni_backend_len = 0U;
    qsr_session_key_t cid_key;
    qsr_pending_initial_t *pending_entry = nullptr;
    qsr_sni_t sni;
    sni.name[0] = '\0';
    const qsr_status_t status =
        route_initial_datagram(runtime_config, dp->pending_initials, packet, packet_len, &initial, source, source_len,
                               now, &sni_backend, &sni_backend_len, &cid_key, &pending_entry, &sni);
    if (status == QSR_OK && g_drain) {
      dp->metrics.draining++;
      return;
    }
    if (status == QSR_OK) {
      open_connection(dp, packet, packet_len, source, source_len, &sni_backend, sni_backend_len, &cid_key,
                      pending_entry, sni.name, now);
      return;
    }
    if (status == QSR_ERR_NOT_FOUND) {
      dp->metrics.unknown_sni++;
    } else if (status != QSR_ERR_TRUNCATED && !decoded) {
      dp->metrics.parse_failures++;
    }
    if (status == QSR_ERR_NOT_FOUND || status == QSR_ERR_TRUNCATED || !decoded) {
      QSR_PACKET_DEBUG("buffer_initial", packet, packet_len, source, source_len, nullptr, 0, false, (int)status);
      return;
    }
    /* It does not decrypt with its own DCID: a later Initial, sent to the server's CID. */
  }

  flow = flow_acquire(dp, source, source_len, &backend, backend_len, now, nullptr, nullptr, 0U);
  if (flow == nullptr) {
    QSR_PACKET_DEBUG("drop_no_flow", packet, packet_len, source, source_len, &backend, backend_len, false, 0);
    return;
  }
  /*
   * Learning is cheap and idempotent: re-running here picks up CID rotations
   * on coalesced Initial+Handshake datagrams.
   */
  learn_client_long_header_cids(dp->runtime, flow, packet, packet_len, now);
  QSR_PACKET_DEBUG(QSR_PACKET_DECISION, packet, packet_len, source, source_len, &backend, backend_len, false, 0);
  forward_to_backend(dp, flow, packet, packet_len, now);
}

/*
 * Backend-to-client path: a datagram arriving on a flow's upstream socket.
 * The fd itself identifies the client, so this path does no session lookup at
 * all; it only learns the server's long-header SCID (for NAT-rebind recovery
 * on the client side) and relays the bytes from the listen socket so the
 * client keeps seeing the router's :443 tuple.
 */
static void handle_backend_packet(qsr_dataplane_t *dp, qsr_flow_t *flow, const uint8_t *packet, size_t packet_len,
                                  const struct sockaddr_storage *source, socklen_t source_len, time_t now) {
  flow->replied = true;
  if (flow->validated) {
    /* Until then only the client keeps the flow alive: a backend retransmits to spoofed addresses too. */
    flow->last_seen = now;
  }
  learn_backend_scid(dp->runtime, flow, packet, packet_len, now);
  QSR_PACKET_DEBUG("backend_flow", packet, packet_len, source, source_len, &flow->client_addr, flow->client_addr_len,
                   true, 0);
#ifndef QSR_ENABLE_PACKET_DEBUG
  (void)source;
  (void)source_len;
#endif
  qsr_udp_send_item_t *item =
      sender_enqueue(&dp->sender, dp->main_fd, packet, packet_len, &flow->client_addr, flow->client_addr_len);
  if (item != nullptr) {
    item->local_addr = flow->local_addr;
    item->local_ifindex = flow->local_ifindex;
  }
}

static void run_expiry_sweeps(qsr_dataplane_t *dp, time_t now) {
  qsr_runtime_t *runtime = dp->runtime;
  qsr_session_keepalive_ctx_t keepalive_ctx = {
      .flows = &runtime->flows,
      .now = now,
      .idle_timeout_seconds = (time_t)runtime->config.idle_timeout_seconds,
  };
  (void)qsr_session_table_expire_incremental(&runtime->sessions, now, (time_t)runtime->config.idle_timeout_seconds,
                                             session_expire_scan_budget(&runtime->sessions),
                                             qsr_runtime_session_keepalive, &keepalive_ctx);
  (void)qsr_flow_table_expire_incremental(&runtime->flows, now, flow_expire_scan_budget(&runtime->flows));
  pending_initial_expire(dp->pending_initials, now);
}

/* Refresh the values that live outside the counters. */
static const qsr_metrics_t *metrics_snapshot(qsr_dataplane_t *dp) {
  const qsr_runtime_t *runtime = dp->runtime;
  dp->metrics.flows = runtime->flows.count;
  dp->metrics.flow_capacity = runtime->flows.capacity;
  dp->metrics.sessions = runtime->sessions.count;
  dp->metrics.session_capacity = runtime->sessions.capacity;
  dp->metrics.session_evictions = runtime->sessions.evictions;
  dp->metrics.log_drops = dp->log_drops;
  return &dp->metrics;
}

static void report_live_metrics(qsr_dataplane_t *dp) {
  char line[2048];
  qsr_metrics_format_log(metrics_snapshot(dp), line, sizeof(line));
  connection_log(dp, line);
  for (unsigned error = 0; error < 256; error++) {
    if (dp->metrics.send_errors[error] != 0) {
      (void)snprintf(line, sizeof(line), "metrics: send_errno=%u count=%llu\n", error,
                     (unsigned long long)dp->metrics.send_errors[error]);
      connection_log(dp, line);
    }
  }
}

#ifdef __linux__
static void accept_metrics_client(qsr_dataplane_t *dp, int listener) {
  int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
  if (fd < 0 && (errno == EMFILE || errno == ENFILE) && qsr_flow_table_evict_oldest(&dp->runtime->flows) == 1U) {
    /* A health check must not fail because flows used up the descriptors. */
    fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
  }
  if (fd >= 0) {
    qsr_metrics_respond(fd, metrics_snapshot(dp));
  }
}

[[nodiscard]] static qsr_status_t configure_socket(int fd, const struct addrinfo *ai) {
  int one = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
    return QSR_ERR_INVALID;
  }
  const int buffer_size = 4 * 1024 * 1024;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size));
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buffer_size, sizeof(buffer_size));
  (void)setsockopt(fd, SOL_SOCKET, SO_RXQ_OVFL, &one, sizeof(one));
  /*
   * SO_REUSEPORT lets an operator scale by launching multiple router processes
   * bound to the same UDP port; the kernel hashes incoming flows across them.
   * Without this, the dataplane is capped to a single core.
   *
   * Not fatal if unavailable (older kernels): warn and continue.
   */
  if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) {
    fprintf(stderr, "quic-sni-router: SO_REUSEPORT unavailable: %s\n", strerror(errno));
  }
  if (ai->ai_family == AF_INET6) {
    int zero = 0;
    /*
     * Allow the IPv6 listener to receive IPv4-mapped traffic as well; without
     * this, an IPv6 bind only handles v6. Best-effort.
     */
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) < 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) < 0) {
      return QSR_ERR_INVALID;
    }
  } else if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) < 0) {
    return QSR_ERR_INVALID;
  }
  /*
   * UDP_GRO asks the kernel to coalesce consecutive same-flow datagrams into
   * a single recvmmsg slot, returning the per-segment size via a SCM_UDP_GRO
   * ancillary message. Cuts per-packet recv overhead on bursty flows; we
   * demultiplex the buffer on receive. Best-effort: older kernels lack it.
   */
#ifdef UDP_GRO
  (void)setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof(one));
#endif
  return QSR_OK;
}

typedef struct qsr_recv_batch {
  uint8_t *recv_buffers;
  uint8_t *cmsg_buffers;
  struct sockaddr_storage *sources;
  struct iovec *iovecs;
  struct mmsghdr *messages;
} qsr_recv_batch_t;

static void recv_batch_free(qsr_recv_batch_t *batch) {
  free(batch->messages);
  free(batch->iovecs);
  free(batch->sources);
  free(batch->cmsg_buffers);
  free(batch->recv_buffers);
  memset(batch, 0, sizeof(*batch));
}

[[nodiscard]] static qsr_status_t recv_batch_init(qsr_recv_batch_t *batch) {
  /*
   * Heap-allocated so the receive buffers can be sized larger than one
   * Ethernet MTU to give UDP_GRO room to coalesce same-flow bursts; stack
   * allocation at QSR_UDP_BATCH_SIZE * QSR_UDP_RECV_BUFFER_SIZE = 4 MiB
   * is too large to rely on across host environments.
   */
  batch->recv_buffers = calloc(QSR_UDP_BATCH_SIZE, QSR_UDP_RECV_BUFFER_SIZE);
  batch->cmsg_buffers = calloc(QSR_UDP_BATCH_SIZE, QSR_UDP_RECV_CMSG_SIZE);
  batch->sources = calloc(QSR_UDP_BATCH_SIZE, sizeof(*batch->sources));
  batch->iovecs = calloc(QSR_UDP_BATCH_SIZE, sizeof(*batch->iovecs));
  batch->messages = calloc(QSR_UDP_BATCH_SIZE, sizeof(*batch->messages));
  if (batch->recv_buffers == nullptr || batch->cmsg_buffers == nullptr || batch->sources == nullptr ||
      batch->iovecs == nullptr || batch->messages == nullptr) {
    recv_batch_free(batch);
    return QSR_ERR_FULL;
  }
  for (size_t i = 0U; i < QSR_UDP_BATCH_SIZE; i++) {
    batch->iovecs[i].iov_base = &batch->recv_buffers[i * QSR_UDP_RECV_BUFFER_SIZE];
    batch->iovecs[i].iov_len = QSR_UDP_RECV_BUFFER_SIZE;
    batch->messages[i].msg_hdr.msg_iov = &batch->iovecs[i];
    batch->messages[i].msg_hdr.msg_iovlen = 1U;
    batch->messages[i].msg_hdr.msg_name = &batch->sources[i];
    batch->messages[i].msg_hdr.msg_control = &batch->cmsg_buffers[i * QSR_UDP_RECV_CMSG_SIZE];
  }
  return QSR_OK;
}

/*
 * Drain one ready socket. `flow == nullptr` means the listen socket (client
 * direction); otherwise a flow's upstream socket (backend direction). Bounded
 * at QSR_RECV_ROUNDS_PER_EVENT batches; level-triggered epoll re-reports any
 * remainder, so a busy fd cannot starve the rest of the set.
 */
static void drain_socket(qsr_dataplane_t *dp, qsr_recv_batch_t *batch, int fd, qsr_flow_t *flow) {
  for (unsigned round = 0U; round < QSR_RECV_ROUNDS_PER_EVENT; round++) {
    for (size_t i = 0U; i < QSR_UDP_BATCH_SIZE; i++) {
      batch->messages[i].msg_len = 0U;
      batch->messages[i].msg_hdr.msg_namelen = sizeof(batch->sources[i]);
      batch->messages[i].msg_hdr.msg_controllen = QSR_UDP_RECV_CMSG_SIZE;
      batch->messages[i].msg_hdr.msg_flags = 0;
    }
    const int received_count = recvmmsg(fd, batch->messages, QSR_UDP_BATCH_SIZE, 0, nullptr);
    if (received_count < 0) {
      if (errno == EINTR) {
        continue;
      }
      return; /* EAGAIN: drained. Anything else: epoll will re-report or the fd is gone. */
    }
    const time_t now = monotonic_now();
    for (int i = 0; i < received_count; i++) {
      const size_t msg_len = batch->messages[i].msg_len;
      if (msg_len == 0U || msg_len > QSR_UDP_RECV_BUFFER_SIZE) {
        continue;
      }
      /*
       * The kernel sets MSG_TRUNC when a single datagram exceeded our receive
       * buffer. Splitting a truncated GRO burst would misalign the segments,
       * so drop the slot and rely on QUIC's loss recovery to retransmit.
       */
      if ((batch->messages[i].msg_hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        dp->metrics.receive_truncations++;
        continue;
      }
      const uint8_t *slot = &batch->recv_buffers[(size_t)i * QSR_UDP_RECV_BUFFER_SIZE];
      size_t segment_size = msg_len;
      memset(&dp->local_addr, 0, sizeof(dp->local_addr));
      dp->local_ifindex = 0;
      for (struct cmsghdr *cm = CMSG_FIRSTHDR(&batch->messages[i].msg_hdr); cm != nullptr;
           cm = CMSG_NXTHDR(&batch->messages[i].msg_hdr, cm)) {
#ifdef UDP_GRO
        if (cm->cmsg_level == SOL_UDP && cm->cmsg_type == UDP_GRO) {
          int gso = 0;
          if (cm->cmsg_len < CMSG_LEN(sizeof(gso))) {
            continue;
          }
          memcpy(&gso, CMSG_DATA(cm), sizeof(gso));
          if (gso > 0) {
            segment_size = (size_t)gso;
          }
        }
#endif
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO &&
            cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
          struct in_pktinfo info;
          memcpy(&info, CMSG_DATA(cm), sizeof(info));
          struct sockaddr_in *local = (struct sockaddr_in *)&dp->local_addr;
          local->sin_family = AF_INET;
          local->sin_addr = info.ipi_addr;
          dp->local_ifindex = (unsigned)info.ipi_ifindex;
        } else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO &&
                   cm->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
          struct in6_pktinfo info;
          memcpy(&info, CMSG_DATA(cm), sizeof(info));
          struct sockaddr_in6 *local = (struct sockaddr_in6 *)&dp->local_addr;
          local->sin6_family = AF_INET6;
          local->sin6_addr = info.ipi6_addr;
          dp->local_ifindex = info.ipi6_ifindex;
        } else if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SO_RXQ_OVFL &&
                   cm->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
          uint32_t total;
          memcpy(&total, CMSG_DATA(cm), sizeof(total));
          uint32_t *previous = flow == nullptr ? &dp->rx_overflow : &flow->rx_overflow;
          const uint32_t dropped = total - *previous; /* Counter wraps modulo 2^32. */
          dp->metrics.kernel_drops += dropped;
          *previous = total;
        }
      }
      /* Whether GRO applied or not, a single segment must fit a UDP datagram. */
      if (segment_size > QSR_MAX_DATAGRAM_SIZE) {
        continue;
      }
      for (size_t offset = 0U; offset < msg_len;) {
        const size_t remaining = msg_len - offset;
        const size_t chunk = remaining < segment_size ? remaining : segment_size;
        dp->metrics.datagrams_in++;
        if (flow == nullptr) {
          handle_client_packet(dp, slot + offset, chunk, &batch->sources[i], batch->messages[i].msg_hdr.msg_namelen,
                               now);
        } else {
          handle_backend_packet(dp, flow, slot + offset, chunk, &batch->sources[i],
                                batch->messages[i].msg_hdr.msg_namelen, now);
        }
        offset += chunk;
      }
    }
    /*
     * Queued payloads point into this round's recv buffers; drain them before
     * the next recvmmsg (here or in a later drain_socket call) overwrites the
     * slots. This keeps enqueue zero-copy: the payload bytes are only ever
     * touched by the kernel on receive and on send.
     */
    sender_flush(&dp->sender);
    if ((unsigned)received_count < QSR_UDP_BATCH_SIZE) {
      return;
    }
  }
}
#endif /* __linux__ */

qsr_status_t qsr_udp_run(const qsr_config_t *config, const char *config_path) {
  if (config == nullptr) {
    return QSR_ERR_INVALID;
  }

  install_signal_handlers();

  qsr_runtime_t runtime;
  qsr_status_t status = qsr_runtime_init(&runtime, config, config_path);
  if (status != QSR_OK) {
    return status;
  }
  status = qsr_route_table_resolve(&runtime.config.routes, runtime.config.transparent);
  if (status != QSR_OK) {
    fprintf(stderr, "failed to resolve configured route backend\n");
    qsr_runtime_free(&runtime);
    return status;
  }
  status = qsr_runtime_check_transparent(&runtime.config);
  if (status != QSR_OK) {
    qsr_runtime_free(&runtime);
    return status;
  }
  raise_nofile_limit(runtime.flows.capacity);

  char host[64] = {0};
  char port[16] = {0};
  status = split_listen(runtime.config.listen_udp, host, sizeof(host), port, sizeof(port));
  if (status != QSR_OK) {
    qsr_runtime_free(&runtime);
    return status;
  }

  struct addrinfo hints = {
      .ai_family = AF_UNSPEC,
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = AI_PASSIVE | AI_NUMERICSERV,
  };

  struct addrinfo *res = nullptr;
  const int gai = getaddrinfo(host[0] == '\0' ? nullptr : host, port, &hints, &res);
  if (gai != 0) {
    fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(gai));
    qsr_runtime_free(&runtime);
    return QSR_ERR_INVALID;
  }

  int fd = -1;
  /* Wildcard: try dual-stack IPv6 before IPv4, independent of resolver order. */
  for (int pass = 0; pass < 2 && fd < 0; pass++) {
    for (const struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
      if (host[0] == '\0' && ((pass == 0) != (ai->ai_family == AF_INET6))) {
        continue;
      }
      if (host[0] != '\0' && pass != 0) {
        break;
      }
      fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
      if (fd < 0) {
        continue;
      }
      if (set_socket_mark(fd, runtime.config.fwmark, "listener") != QSR_OK) {
        (void)close(fd);
        freeaddrinfo(res);
        qsr_runtime_free(&runtime);
        return QSR_ERR_INVALID;
      }
#ifdef __linux__
      if (configure_socket(fd, ai) != QSR_OK) {
        (void)close(fd);
        fd = -1;
        continue;
      }
#else
      int one = 1;
      (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
      if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
        break;
      }
      (void)close(fd);
      fd = -1;
    }
  }
  freeaddrinfo(res);

  if (fd < 0) {
    perror("bind");
    qsr_runtime_free(&runtime);
    return QSR_ERR_INVALID;
  }

  if (set_nonblocking(fd) != QSR_OK) {
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_INVALID;
  }

  qsr_pending_initial_table_t *pending_initials = calloc(1U, sizeof(*pending_initials));
  qsr_source_bucket_t *source_buckets = calloc(QSR_SOURCE_BUCKETS, sizeof(*source_buckets));
  if (pending_initials == nullptr || source_buckets == nullptr) {
    free(source_buckets);
    free(pending_initials);
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_FULL;
  }

  qsr_dataplane_t dp = {
      .runtime = &runtime,
      .pending_initials = pending_initials,
      .source_buckets = source_buckets,
      .main_fd = fd,
      .epoll_fd = -1,
  };
  sender_init(&dp.sender);
  dp.sender.metrics = &dp.metrics;
  int receive_buffer = 0;
  int send_buffer = 0;
  socklen_t option_len = sizeof(int);
  (void)getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, &option_len);
  option_len = sizeof(int);
  (void)getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &send_buffer, &option_len);
  (void)fprintf(stderr, "socket: effective SO_RCVBUF=%d SO_SNDBUF=%d (kernel accounting bytes)\n",
                receive_buffer, send_buffer);
  /* Terminations (idle expiry, eviction, reload cutover, shutdown) surface
   * through the flow table's close hook; opens are logged in flow_acquire. */
  runtime.flows.on_close = conn_close_callback;
  runtime.flows.on_close_userdata = &dp;

#ifdef __linux__
  int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
  if (epoll_fd < 0) {
    free(source_buckets);
    free(pending_initials);
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_INVALID;
  }
  dp.epoll_fd = epoll_fd;
  struct epoll_event event = {.events = EPOLLIN, .data.u64 = QSR_EPOLL_DATA_MAIN};
  if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
    (void)close(epoll_fd);
    free(source_buckets);
    free(pending_initials);
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_INVALID;
  }
  /*
   * The runtime owns the inotify fd; we just register it with our epoll set
   * so blocking epoll_wait wakes for config-dir events as well as UDP traffic.
   * A negative fd (no path passed, or watch setup failed) just means hot
   * reload is disabled, not fatal. The event itself is only a wakeup; the
   * qsr_runtime_poll call at the top of the loop does the draining, so a
   * failed registration degrades to polling on traffic/timeout wakeups.
   */
  const int inotify_fd = qsr_runtime_inotify_fd(&runtime);
  if (inotify_fd >= 0) {
    struct epoll_event iev = {.events = EPOLLIN, .data.u64 = QSR_EPOLL_DATA_INOTIFY};
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, inotify_fd, &iev) < 0) {
      fprintf(stderr, "inotify epoll_ctl: %s\n", strerror(errno));
    }
  }
  int metrics_fd = -1;
  if (runtime.config.metrics_listen[0] != '\0') {
    if (split_listen(runtime.config.metrics_listen, host, sizeof(host), port, sizeof(port)) == QSR_OK) {
      metrics_fd = qsr_metrics_listen(host, port);
    }
    struct epoll_event mev = {.events = EPOLLIN, .data.u64 = QSR_EPOLL_DATA_METRICS};
    if (metrics_fd < 0 || epoll_ctl(epoll_fd, EPOLL_CTL_ADD, metrics_fd, &mev) < 0) {
      (void)fprintf(stderr, "metrics: cannot serve metrics.listen %s\n", runtime.config.metrics_listen);
      if (metrics_fd >= 0) {
        (void)close(metrics_fd);
      }
      (void)close(epoll_fd);
      free(source_buckets);
      free(pending_initials);
      (void)close(fd);
      qsr_runtime_free(&runtime);
      return QSR_ERR_INVALID;
    }
  }
#endif

  fprintf(stderr, "quic-sni-router listening on udp %s with %zu route(s)\n", runtime.config.listen_udp,
          runtime.config.routes.count);
  qsr_runtime_log_routes("startup:", &runtime.config.routes);
#ifdef __linux__
  fprintf(stderr, "quic-sni-router dataplane: epoll + recvmmsg/sendmmsg, per-flow upstream sockets\n");
#else
  fprintf(stderr, "quic-sni-router dataplane: poll + recvfrom/sendto, per-flow upstream sockets\n");
#endif

  time_t last_expire = monotonic_now();

#ifdef __linux__
  qsr_recv_batch_t batch;
  if (recv_batch_init(&batch) != QSR_OK) {
    (void)close(epoll_fd);
    free(source_buckets);
    free(pending_initials);
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_FULL;
  }

  connection_log_start(&dp);
  while (!g_stop) {
    if (g_report) {
      g_report = 0;
      report_live_metrics(&dp);
    }
    if (g_drain && runtime.flows.count == 0) {
      break;
    }
    qsr_runtime_poll(&runtime);
    struct epoll_event events[QSR_EPOLL_MAX_EVENTS];
    const int ready = epoll_wait(epoll_fd, events, QSR_EPOLL_MAX_EVENTS, 1000);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      perror("epoll_wait");
      status = QSR_ERR_INVALID;
      break;
    }
    for (int e = 0; e < ready; e++) {
      const uint64_t tag = events[e].data.u64;
      if (tag == QSR_EPOLL_DATA_MAIN) {
        drain_socket(&dp, &batch, fd, nullptr);
      } else if (tag == QSR_EPOLL_DATA_INOTIFY) {
        /* Wakeup only; the qsr_runtime_poll at the loop top drains it. */
      } else if (tag == QSR_EPOLL_DATA_METRICS) {
        accept_metrics_client(&dp, metrics_fd);
      } else {
        /*
         * Re-resolve the slot at dispatch time: an earlier event in this
         * same batch may have evicted the flow (EMFILE recycling) or even
         * reused the slot for a new flow. Both are safe because we read the
         * slot's current state, not the state at epoll_wait time.
         */
        qsr_flow_t *flow = qsr_flow_table_slot(&runtime.flows, (size_t)tag);
        if (flow != nullptr) {
          drain_socket(&dp, &batch, flow->fd, flow);
        }
      }
    }
    sender_flush(&dp.sender);
    const time_t now = monotonic_now();
    if (now - last_expire >= QSR_EXPIRE_SWEEP_INTERVAL_SECONDS) {
      run_expiry_sweeps(&dp, now);
      last_expire = now;
    }
  }

  recv_batch_free(&batch);
  if (metrics_fd >= 0) {
    (void)close(metrics_fd);
  }
  (void)close(epoll_fd);
#else
  /*
   * Portable fallback (macOS dev environments): poll() over the listen socket
   * plus every live flow socket. Rebuilding the pollfd array per iteration is
   * O(flow capacity), acceptable for a development path that is not expected
   * to carry production traffic.
   */
  struct pollfd *pfds = calloc(1U + runtime.flows.capacity, sizeof(*pfds));
  size_t *pfd_slots = calloc(runtime.flows.capacity, sizeof(*pfd_slots));
  if (pfds == nullptr || pfd_slots == nullptr) {
    free(pfd_slots);
    free(pfds);
    free(source_buckets);
    free(pending_initials);
    (void)close(fd);
    qsr_runtime_free(&runtime);
    return QSR_ERR_FULL;
  }

  connection_log_start(&dp);
  while (!g_stop) {
    if (g_report) {
      g_report = 0;
      report_live_metrics(&dp);
    }
    if (g_drain && runtime.flows.count == 0) {
      break;
    }
    qsr_runtime_poll(&runtime);
    nfds_t nfds = 1;
    pfds[0].fd = fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    for (size_t slot = 0U; slot < runtime.flows.capacity; slot++) {
      const qsr_flow_t *flow = qsr_flow_table_slot(&runtime.flows, slot);
      if (flow != nullptr) {
        pfds[nfds].fd = flow->fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_slots[nfds - 1U] = slot;
        nfds++;
      }
    }
    const int ready = poll(pfds, nfds, 1000);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      perror("poll");
      status = QSR_ERR_INVALID;
      break;
    }
    const time_t now = monotonic_now();
    if ((pfds[0].revents & POLLIN) != 0) {
      for (unsigned i = 0U; i < QSR_UDP_BATCH_SIZE; i++) {
        uint8_t packet[QSR_MAX_DATAGRAM_SIZE];
        struct sockaddr_storage source = {0};
        socklen_t source_len = sizeof(source);
        const ssize_t received = recvfrom(fd, packet, sizeof(packet), 0, (struct sockaddr *)&source, &source_len);
        if (received <= 0) {
          break;
        }
        handle_client_packet(&dp, packet, (size_t)received, &source, source_len, now);
        /* The queued payload points at this loop's stack buffer; drain before
         * the next recvfrom overwrites it. */
        sender_flush(&dp.sender);
      }
    }
    for (nfds_t p = 1; p < nfds; p++) {
      if ((pfds[p].revents & POLLIN) == 0) {
        continue;
      }
      qsr_flow_t *flow = qsr_flow_table_slot(&runtime.flows, pfd_slots[p - 1U]);
      /* The flow may have been evicted (and its slot even reused) while
       * handling earlier fds in this pass; only drain if the fd still
       * belongs to the slot we polled. */
      if (flow == nullptr || flow->fd != pfds[p].fd) {
        continue;
      }
      for (unsigned i = 0U; i < QSR_UDP_BATCH_SIZE; i++) {
        uint8_t packet[QSR_MAX_DATAGRAM_SIZE];
        struct sockaddr_storage source = {0};
        socklen_t source_len = sizeof(source);
        const ssize_t received = recvfrom(flow->fd, packet, sizeof(packet), 0, (struct sockaddr *)&source, &source_len);
        if (received <= 0) {
          break;
        }
        handle_backend_packet(&dp, flow, packet, (size_t)received, &source, source_len, now);
        sender_flush(&dp.sender);
      }
    }
    sender_flush(&dp.sender);
    if (now - last_expire >= QSR_EXPIRE_SWEEP_INTERVAL_SECONDS) {
      run_expiry_sweeps(&dp, now);
      last_expire = now;
    }
  }

  free(pfd_slots);
  free(pfds);
#endif

  sender_flush(&dp.sender);
  fprintf(stderr, "quic-sni-router: shutting down\n");
  char metrics_line[2048];
  qsr_metrics_format_log(metrics_snapshot(&dp), metrics_line, sizeof(metrics_line));
  (void)fputs(metrics_line, stderr);
  for (unsigned error = 0; error < 256; error++) {
    if (dp.metrics.send_errors[error] != 0) {
      (void)fprintf(stderr, "metrics: send_errno=%u count=%llu\n", error,
                    (unsigned long long)dp.metrics.send_errors[error]);
    }
  }
  free(source_buckets);
  free(pending_initials);
  qsr_runtime_free(&runtime);
  connection_log_stop(&dp);
  (void)close(fd);
  return status;
}
