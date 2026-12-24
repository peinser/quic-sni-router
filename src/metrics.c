#include "qsr/metrics.h"

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

static const struct {
  const char *name;
  size_t offset;
  bool gauge;
} fields[] = {
    {"received", offsetof(qsr_metrics_t, datagrams_in), false},
    {"sent", offsetof(qsr_metrics_t, datagrams_out), false},
    {"flows", offsetof(qsr_metrics_t, flows), true},
    {"flow_capacity", offsetof(qsr_metrics_t, flow_capacity), true},
    {"sessions", offsetof(qsr_metrics_t, sessions), true},
    {"session_capacity", offsetof(qsr_metrics_t, session_capacity), true},
    {"kernel_drops", offsetof(qsr_metrics_t, kernel_drops), false},
    {"truncated", offsetof(qsr_metrics_t, receive_truncations), false},
    {"send_drops", offsetof(qsr_metrics_t, send_drops), false},
    {"flow_open_failures", offsetof(qsr_metrics_t, flow_open_failures), false},
    {"transparent_open_failures", offsetof(qsr_metrics_t, transparent_open_failures), false},
    {"transparent_bind_conflicts", offsetof(qsr_metrics_t, transparent_bind_conflicts), false},
    {"transparent_family_mismatches", offsetof(qsr_metrics_t, transparent_family_mismatches), false},
    {"flow_evictions", offsetof(qsr_metrics_t, flow_evictions), false},
    {"session_evictions", offsetof(qsr_metrics_t, session_evictions), false},
    {"parse_failures", offsetof(qsr_metrics_t, parse_failures), false},
    {"unknown_sni", offsetof(qsr_metrics_t, unknown_sni), false},
    {"rate_limited", offsetof(qsr_metrics_t, rate_limited), false},
    {"overload_drops", offsetof(qsr_metrics_t, overload_drops), false},
    {"pending_evictions", offsetof(qsr_metrics_t, pending_evictions), false},
    {"unknown_short", offsetof(qsr_metrics_t, unknown_short), false},
    {"unknown_non_initial", offsetof(qsr_metrics_t, unknown_non_initial), false},
    {"drain_drops", offsetof(qsr_metrics_t, draining), false},
    {"copies", offsetof(qsr_metrics_t, copies), false},
    {"gso_batches", offsetof(qsr_metrics_t, gso_batches), false},
    {"log_drops", offsetof(qsr_metrics_t, log_drops), false},
};

static unsigned long long field_value(const qsr_metrics_t *metrics, size_t index) {
  uint64_t value;
  memcpy(&value, (const uint8_t *)metrics + fields[index].offset, sizeof(value));
  return value;
}

void qsr_metrics_format_log(const qsr_metrics_t *metrics, char *out, size_t size) {
  size_t used = (size_t)snprintf(out, size, "metrics:");
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]) && used < size; i++) {
    used += (size_t)snprintf(out + used, size - used, " %s=%llu", fields[i].name, field_value(metrics, i));
  }
  if (used < size) {
    (void)snprintf(out + used, size - used, "\n");
  }
}

/* Prometheus text format. Returns the length written. */
static size_t format_prometheus(const qsr_metrics_t *metrics, char *out, size_t size) {
  size_t used = 0U;
  for (size_t i = 0U; i < sizeof(fields) / sizeof(fields[0]) && used < size; i++) {
    const char *suffix = fields[i].gauge ? "" : "_total";
    used += (size_t)snprintf(out + used, size - used, "# TYPE qsr_%s%s %s\nqsr_%s%s %llu\n", fields[i].name, suffix,
                             fields[i].gauge ? "gauge" : "counter", fields[i].name, suffix, field_value(metrics, i));
  }
  if (used < size) {
    used += (size_t)snprintf(out + used, size - used, "# TYPE qsr_send_errors_total counter\n");
  }
  for (size_t error = 0U; error < 256U && used < size; error++) {
    if (metrics->send_errors[error] != 0U) {
      used += (size_t)snprintf(out + used, size - used, "qsr_send_errors_total{errno=\"%zu\"} %llu\n", error,
                               (unsigned long long)metrics->send_errors[error]);
    }
  }
  return used < size ? used : size - 1U;
}

int qsr_metrics_listen(const char *host, const char *port) {
  const struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE};
  struct addrinfo *res = nullptr;
  const int gai = getaddrinfo(host[0] == '\0' ? nullptr : host, port, &hints, &res);
  if (gai != 0) {
    (void)fprintf(stderr, "metrics: getaddrinfo: %s\n", gai_strerror(gai));
    return -1;
  }
  int fd = -1;
#ifdef __linux__
  /* Try IPv6 first: its wildcard socket also accepts IPv4. */
  for (int pass = 0; pass < 2 && fd < 0; pass++) {
    for (const struct addrinfo *ai = res; ai != nullptr && fd < 0; ai = ai->ai_next) {
      if ((pass == 0) != (ai->ai_family == AF_INET6)) {
        continue;
      }
      fd = socket(ai->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0) {
        continue;
      }
      const int one = 1;
      (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      /* Hand over a connection once its request has arrived, so answering needs no per-connection state. */
      (void)setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one));
      if (bind(fd, ai->ai_addr, ai->ai_addrlen) < 0 || listen(fd, 16) < 0) {
        const int saved = errno;
        (void)close(fd);
        fd = -1;
        errno = saved;
      }
    }
  }
  if (fd < 0) {
    (void)fprintf(stderr, "metrics: cannot listen on port %s: %s\n", port, strerror(errno));
  }
#else
  (void)fprintf(stderr, "metrics: metrics.listen requires Linux\n");
#endif
  freeaddrinfo(res);
  return fd;
}

void qsr_metrics_respond(int fd, const qsr_metrics_t *metrics) {
  char request[4096];
  const ssize_t received = recv(fd, request, sizeof(request) - 1U, MSG_DONTWAIT);
  if (received <= 0) {
    (void)close(fd);
    return;
  }
  request[received] = '\0';
  char body[16384] = {0};
  size_t body_len = 0U;
  const char *status = "404 Not Found";
  if (strncmp(request, "GET /metrics ", 13U) == 0) {
    status = "200 OK";
    body_len = format_prometheus(metrics, body, sizeof(body));
  } else if (strncmp(request, "GET /healthz ", 13U) == 0) {
    /* The dataplane loop itself answers, so any answer means that it is running. */
    status = "200 OK";
    body_len = (size_t)snprintf(body, sizeof(body), "ok\n");
  }
  char response[sizeof(body) + 256U];
  const int header_len = snprintf(response, 256U,
                                  "HTTP/1.1 %s\r\nContent-Type: text/plain; version=0.0.4\r\n"
                                  "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                                  status, body_len);
  memcpy(response + header_len, body, body_len);
  /* A fresh socket's send buffer holds the whole response. */
  (void)send(fd, response, (size_t)header_len + body_len, MSG_DONTWAIT | MSG_NOSIGNAL);
  (void)close(fd);
}
