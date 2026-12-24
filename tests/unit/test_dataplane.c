/* Exercise the real packet handlers without exporting test-only production APIs. */
#include "../../src/udp.c" // NOLINT(bugprone-suspicious-include): test internal packet handlers.
#include "test_main.h"
#include <openssl/evp.h>
#include <poll.h>
#include <sys/wait.h>

static const char *seed_directory;
static qsr_source_bucket_t test_buckets[QSR_SOURCE_BUCKETS];

static void save_seed(const char *name, const uint8_t *data, size_t len) {
  if (seed_directory == nullptr) {
    return;
  }
  char path[4096];
  ASSERT_TRUE(snprintf(path, sizeof(path), "%s/%s", seed_directory, name) < (int)sizeof(path));
  FILE *file = fopen(path, "wb");
  ASSERT_TRUE(file != nullptr && fwrite(data, 1, len, file) == len && fclose(file) == 0);
}

static struct sockaddr_storage loopback(unsigned port) {
  struct sockaddr_storage addr = {0};
  struct sockaddr_in *v4 = (struct sockaddr_in *)&addr;
  v4->sin_family = AF_INET;
  v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  v4->sin_port = htons((uint16_t)port);
  return addr;
}

static socklen_t numeric_address(const char *host, const char *port, struct sockaddr_storage *addr) {
  const struct addrinfo hints = {.ai_socktype = SOCK_DGRAM, .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV};
  struct addrinfo *result = nullptr;
  ASSERT_TRUE(getaddrinfo(host, port, &hints, &result) == 0);
  memcpy(addr, result->ai_addr, result->ai_addrlen);
  const socklen_t len = result->ai_addrlen;
  freeaddrinfo(result);
  return len;
}

static int bound_socket(struct sockaddr_storage *addr) {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(fd >= 0);
  *addr = loopback(0);
  ASSERT_TRUE(bind(fd, (struct sockaddr *)addr, sizeof(struct sockaddr_in)) == 0);
  socklen_t len = sizeof(*addr);
  ASSERT_TRUE(getsockname(fd, (struct sockaddr *)addr, &len) == 0);
  return fd;
}

/* Real transparent binds need CAP_NET_RAW or CAP_NET_ADMIN; tests that bind skip without it. */
static bool transparent_capable(void) {
  const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(fd >= 0);
  const int enabled = 1;
  const bool capable = setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, &enabled, sizeof(enabled)) == 0;
  close(fd);
  return capable;
}

static void test_transparent_client_address(void) {
  struct sockaddr_storage local = {0};
  socklen_t local_len = 0;
  const struct sockaddr_storage client = loopback(43210);
  ASSERT_TRUE(transparent_client_addr(&client, sizeof(struct sockaddr_in), AF_INET, &local, &local_len) == 0);
  ASSERT_TRUE(local.ss_family == AF_INET && local_len == sizeof(struct sockaddr_in));
  ASSERT_TRUE(((struct sockaddr_in *)&local)->sin_port == htons(43210));
  ASSERT_TRUE(transparent_client_addr(&client, sizeof(struct sockaddr_in) - 1, AF_INET, &local, &local_len) < 0);
  struct sockaddr_storage mapped = {0};
  struct sockaddr_in6 *mapped6 = (struct sockaddr_in6 *)&mapped;
  mapped6->sin6_family = AF_INET6;
  mapped6->sin6_port = htons(43210);
  ASSERT_TRUE(inet_pton(AF_INET6, "::ffff:127.0.0.1", &mapped6->sin6_addr) == 1);
  ASSERT_TRUE(transparent_client_addr(&mapped, sizeof(*mapped6), AF_INET, &local, &local_len) == 0);
  ASSERT_TRUE(local.ss_family == AF_INET && ((struct sockaddr_in *)&local)->sin_port == htons(43210));
  ASSERT_TRUE(transparent_client_addr(&mapped, sizeof(*mapped6), AF_INET6, &local, &local_len) < 0);
  struct sockaddr_storage native6 = {0};
  struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&native6;
  sin6->sin6_family = AF_INET6;
  sin6->sin6_addr = in6addr_loopback;
  sin6->sin6_port = htons(43210);
  ASSERT_TRUE(transparent_client_addr(&native6, sizeof(*sin6), AF_INET6, &local, &local_len) == 0);
  ASSERT_TRUE(local.ss_family == AF_INET6 && ((struct sockaddr_in6 *)&local)->sin6_port == htons(43210));
  ASSERT_TRUE(transparent_client_addr(&native6, sizeof(*sin6), AF_INET, &local, &local_len) < 0);
  ASSERT_TRUE(transparent_client_addr(&native6, sizeof(*sin6) - 1, AF_INET6, &local, &local_len) < 0);
}

static void test_transparent_startup_probe(void) {
#ifdef __linux__
  qsr_config_t config;
  qsr_config_default(&config);
  ASSERT_TRUE(qsr_runtime_check_transparent(&config) == QSR_OK);
  config.transparent = true;
  if (transparent_capable()) {
    ASSERT_TRUE(qsr_runtime_check_transparent(&config) == QSR_OK);
  } else {
    ASSERT_TRUE(qsr_runtime_check_transparent(&config) != QSR_OK);
  }
  if (geteuid() == 0) {
    const pid_t child = fork();
    ASSERT_TRUE(child >= 0);
    if (child == 0) {
      /* No privileges: startup must reject transparent mode, not silently
       * accept connections that will all fail later. */
      if (setgid(65534) != 0 || setuid(65534) != 0) {
        _exit(77);
      }
      _exit(qsr_runtime_check_transparent(&config) == QSR_OK ? 1 : 0);
    }
    int status = 0;
    ASSERT_TRUE(waitpid(child, &status, 0) == child);
    ASSERT_TRUE(WIFEXITED(status));
    if (WEXITSTATUS(status) == 77) {
      (void)fprintf(stderr, "SKIP transparent no-capability negative test: cannot drop UID\n");
    } else {
      ASSERT_TRUE(WEXITSTATUS(status) == 0);
    }
  } else {
    (void)fprintf(stderr, "SKIP transparent UID-drop negative test: runner not root\n");
  }
#endif
}

static void test_transparent_fail_closed(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  runtime->config.transparent = true;
  qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  ASSERT_TRUE(dp.epoll_fd >= 0);
  struct sockaddr_storage backend = {0};
  const int receiver = bound_socket(&backend);
  const struct sockaddr_storage bad_client = loopback(40123);
  /* A truncated tuple must not silently switch to the router-IP transport. */
  ASSERT_TRUE(flow_acquire(&dp, &bad_client, sizeof(struct sockaddr_in) - 1, &backend, sizeof(struct sockaddr_in), 1,
                           nullptr, nullptr, 0) == nullptr);
  ASSERT_TRUE(runtime->flows.count == 0);
  ASSERT_TRUE(dp.metrics.flow_open_failures == 1);
  ASSERT_TRUE(dp.metrics.transparent_family_mismatches == 1);
  ASSERT_TRUE(flow_acquire(&dp, &bad_client, sizeof(struct sockaddr_in) - 1, &backend, sizeof(struct sockaddr_in), 2,
                           nullptr, nullptr, 0) == nullptr);
  ASSERT_TRUE(dp.metrics.transparent_family_mismatches == 2);
  ASSERT_TRUE(dp.transparent_suppressed[2] == 1);
  qsr_flow_table_free(&runtime->flows);
  close(receiver);
  close(dp.epoll_fd);
  free(runtime);
}

static void test_flow_lifetimes_and_sources(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr);
  ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  ASSERT_TRUE(qsr_session_table_init(&runtime->sessions, 1) == QSR_OK);
  qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  ASSERT_TRUE(dp.epoll_fd >= 0);
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage client;
  struct sockaddr_storage backend;
  struct sockaddr_storage attacker;
  int client_fd = bound_socket(&client);
  int backend_fd = bound_socket(&backend);
  int attacker_fd = bound_socket(&attacker);
  dp.main_fd = attacker_fd;
  qsr_flow_t *flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, sizeof(struct sockaddr_in),
                                 1, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  struct sockaddr_storage upstream = {0};
  socklen_t len = sizeof(upstream);
  ASSERT_TRUE(getsockname(flow->fd, (struct sockaddr *)&upstream, &len) == 0);
  ASSERT_TRUE(sendto(attacker_fd, "bad", 3, 0, (struct sockaddr *)&upstream, len) == 3);
  ASSERT_TRUE(sendto(backend_fd, "good", 4, 0, (struct sockaddr *)&upstream, len) == 4);
  char buffer[32];
  ASSERT_TRUE(recv(flow->fd, buffer, sizeof(buffer), 0) == 4 && memcmp(buffer, "good", 4) == 0);
  ASSERT_TRUE(recv(flow->fd, buffer, sizeof(buffer), 0) < 0 && errno == EAGAIN);

  /* Learning into a one-entry table used to clear the borrowed destination. */
  qsr_session_key_t tuple = qsr_session_tuple_key(&client, sizeof(struct sockaddr_in));
  ASSERT_TRUE(qsr_session_table_put(&runtime->sessions, &tuple, &backend, sizeof(struct sockaddr_in), 1) == QSR_OK);
  uint8_t handshake[23] = {0xe0,0,0,0,1,8,1,2,3,4,5,6,7,8,8,11,12,13,14,15,16,17,18};
  handle_client_packet(&dp, handshake, sizeof(handshake), &client, sizeof(struct sockaddr_in), 2);
  ASSERT_TRUE(dp.sender.count == 1 && dp.sender.items[0].dest_len == 0);
  ASSERT_TRUE(memcmp(&runtime->sessions.sessions[0].backend_addr, &backend, sizeof(backend)) == 0);
  int old_fd = flow->fd;
  qsr_flow_table_remove(&runtime->flows, flow);
  ASSERT_TRUE(dp.sender.count == 0); /* Must flush before the fd can be recycled. */
  ASSERT_TRUE(recv(backend_fd, buffer, sizeof(buffer), 0) == sizeof(handshake));
  ASSERT_TRUE(fcntl(old_fd, F_GETFD) < 0 && errno == EBADF);

  /* An address-family change must allocate a socket for the new backend. */
  flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, sizeof(struct sockaddr_in),
                      3, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  struct sockaddr_storage v6 = {0};
  struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&v6;
  s6->sin6_family = AF_INET6;
  s6->sin6_addr = in6addr_loopback;
  s6->sin6_port = htons(8443);
  flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &v6, sizeof(*s6), 4, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  len = sizeof(upstream);
  ASSERT_TRUE(getsockname(flow->fd, (struct sockaddr *)&upstream, &len) == 0 && upstream.ss_family == AF_INET6);
  qsr_flow_table_free(&runtime->flows);
  qsr_session_table_free(&runtime->sessions);
  close(dp.epoll_fd);
  close(client_fd);
  close(backend_fd);
  close(attacker_fd);
  free(runtime);
}

static void test_socket_marks(void) {
  /* Zero must not even call setsockopt; errors must preserve errno. */
  ASSERT_TRUE(set_socket_mark(-1, 0, "listener") == QSR_OK);
  /* QEMU may reject SO_MARK before checking the descriptor. */
  const uint32_t mark = 12345;
  ASSERT_TRUE(setsockopt(-1, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) == -1);
  const int saved = errno;
  ASSERT_TRUE(set_socket_mark(-1, mark, "listener") == QSR_ERR_INVALID && errno == saved);
  const int families[] = {AF_INET, AF_INET6};
  for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
    int listener = socket(families[i], SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_TRUE(listener >= 0);
    uint32_t actual = UINT32_MAX;
    socklen_t len = sizeof(actual);
    ASSERT_TRUE(set_socket_mark(listener, 0, "listener") == QSR_OK);
    if (getsockopt(listener, SOL_SOCKET, SO_MARK, &actual, &len) == 0) {
      ASSERT_TRUE(actual == 0);
    } else {
      ASSERT_TRUE(errno == ENOPROTOOPT); /* QEMU may not implement SO_MARK. */
    }
    const qsr_status_t marked = set_socket_mark(listener, UINT32_MAX, "listener");
    if (marked == QSR_OK) {
      ASSERT_TRUE(getsockopt(listener, SOL_SOCKET, SO_MARK, &actual, &len) == 0 && actual == UINT32_MAX);
    } else {
      ASSERT_TRUE(errno == EPERM || errno == EACCES || errno == ENOPROTOOPT);
    }
    close(listener);

    qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
    ASSERT_TRUE(runtime != nullptr);
    qsr_config_default(&runtime->config);
    runtime->config.fwmark = marked == QSR_OK ? UINT32_MAX : 12345;
    ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
    qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
    ASSERT_TRUE(dp.epoll_fd >= 0);
    struct sockaddr_storage backend = loopback(8443);
    socklen_t backend_len = sizeof(struct sockaddr_in);
    if (families[i] == AF_INET6) {
      memset(&backend, 0, sizeof(backend));
      struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&backend;
      v6->sin6_family = AF_INET6;
      v6->sin6_addr = in6addr_loopback;
      v6->sin6_port = htons(8443);
      backend_len = sizeof(*v6);
    }
    const struct sockaddr_storage client = loopback(40000);
    const qsr_flow_t *flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, backend_len,
                                          1, nullptr, nullptr, 0);
    if (marked == QSR_OK) {
      ASSERT_TRUE(flow != nullptr);
      ASSERT_TRUE(getsockopt(flow->fd, SOL_SOCKET, SO_MARK, &actual, &len) == 0 && actual == UINT32_MAX);
    } else {
      ASSERT_TRUE(flow == nullptr && runtime->flows.count == 0 && dp.metrics.flow_open_failures == 1);
      runtime->config.max_sessions = 4;
      strcpy(runtime->config.listen_udp, "127.0.0.1:8443");
      ASSERT_TRUE(qsr_udp_run(&runtime->config, nullptr) == QSR_ERR_INVALID);
    }
    qsr_flow_table_free(&runtime->flows);
    close(dp.epoll_fd);
    free(runtime);
  }
}

static void test_pressure_eviction(void) {
  qsr_session_table_t table;
  ASSERT_TRUE(qsr_session_table_init(&table, 1024) == QSR_OK);
  struct sockaddr_storage backend = loopback(8443);
  for (uint64_t i = 0; i < 923; i++) {
    qsr_session_key_t key = qsr_session_single_cid_key((uint8_t *)&i, sizeof(i));
    ASSERT_TRUE(qsr_session_table_put(&table, &key, &backend, sizeof(struct sockaddr_in), (time_t)i) == QSR_OK);
  }
  ASSERT_TRUE(table.count == 922 && table.evictions == 1);
  qsr_session_table_free(&table);
  qsr_flow_table_t flows;
  ASSERT_TRUE(qsr_flow_table_init(&flows, 8192) == QSR_OK);
  const struct sockaddr_storage client = loopback(40000);
  const int fd = open("/dev/null", O_RDONLY);
  ASSERT_TRUE(fd >= 0);
  ASSERT_TRUE(qsr_flow_table_put(&flows, &client, sizeof(struct sockaddr_in), &backend,
                                  sizeof(struct sockaddr_in), fd, 1) != nullptr);
  flows.evict_cursor = 4096; /* First sample is empty, but a reclaimable fd exists. */
  ASSERT_TRUE(qsr_flow_table_evict_oldest(&flows) == 1 && flows.count == 0);
  qsr_flow_table_free(&flows);
}

static void test_gro_and_gso(void) {
  struct sockaddr_storage destination;
  int receiver = bound_socket(&destination);
  int one = 1;
  ASSERT_TRUE(setsockopt(receiver, IPPROTO_UDP, UDP_GRO, &one, sizeof(one)) == 0);
  int source = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(source >= 0);
  uint8_t packet[1200];
  memset(packet, 0x40, sizeof(packet));
  qsr_metrics_t metrics = {0};
  qsr_udp_sender_t sender = {.metrics = &metrics};
  for (unsigned i = 0; i < 48; i++) {
    sender_enqueue(&sender, source, packet, sizeof(packet), &destination, sizeof(struct sockaddr_in));
  }
  sender_flush(&sender);
  ASSERT_TRUE(metrics.datagrams_out == 48 && metrics.gso_batches == 1);
  qsr_recv_batch_t batch;
  ASSERT_TRUE(recv_batch_init(&batch) == QSR_OK);
  batch.messages[0].msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
  batch.messages[0].msg_hdr.msg_controllen = QSR_UDP_RECV_CMSG_SIZE;
  ASSERT_TRUE(recvmmsg(receiver, batch.messages, 1, MSG_DONTWAIT, nullptr) == 1);
  ASSERT_TRUE(batch.messages[0].msg_len == 48U * sizeof(packet));
  ASSERT_TRUE((batch.messages[0].msg_hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) == 0);
  recv_batch_free(&batch);
  int zero = 0;
  ASSERT_TRUE(setsockopt(receiver, IPPROTO_UDP, UDP_GRO, &zero, sizeof(zero)) == 0);
  ASSERT_TRUE(connect(source, (struct sockaddr *)&destination, sizeof(struct sockaddr_in)) == 0);
  sender.gso_disabled = true;
  sender_enqueue(&sender, source, packet, sizeof(packet), nullptr, 0);
  sender_enqueue(&sender, source, packet, sizeof(packet), nullptr, 0);
  sender_flush(&sender);
  uint8_t received[1500];
  ASSERT_TRUE(recv(receiver, received, sizeof(received), 0) == sizeof(packet));
  ASSERT_TRUE(recv(receiver, received, sizeof(received), 0) == sizeof(packet));
  ASSERT_TRUE(metrics.datagrams_out == 50 && metrics.gso_batches == 1);
  sender_enqueue(&sender, -1, packet, sizeof(packet), nullptr, 0);
  sender_flush(&sender);
  ASSERT_TRUE(metrics.send_drops == 1 && metrics.send_errors[EBADF] == 1);
  close(receiver);
  close(source);
}

static void test_listen_addresses(void) {
  char host[64];
  char port[16];
  ASSERT_TRUE(split_listen("[::1]:8443", host, sizeof(host), port, sizeof(port)) == QSR_OK);
  ASSERT_TRUE(strcmp(host, "::1") == 0 && strcmp(port, "8443") == 0);
  ASSERT_TRUE(split_listen("[::1:8443", host, sizeof(host), port, sizeof(port)) == QSR_ERR_INVALID);
  ASSERT_TRUE(split_listen(":65536", host, sizeof(host), port, sizeof(port)) == QSR_ERR_INVALID);
}

static void test_reply_source_address(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr);
  ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  struct sockaddr_storage client;
  struct sockaddr_storage backend;
  struct sockaddr_storage listener = loopback(0);
  ((struct sockaddr_in *)&listener)->sin_addr.s_addr = INADDR_ANY;
  int client_fd = bound_socket(&client);
  int backend_fd = bound_socket(&backend);
  dp.main_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
  struct addrinfo ai = {.ai_family = AF_INET};
  ASSERT_TRUE(configure_socket(dp.main_fd, &ai) == QSR_OK);
  ASSERT_TRUE(bind(dp.main_fd, (struct sockaddr *)&listener, sizeof(struct sockaddr_in)) == 0);
  socklen_t len = sizeof(listener);
  ASSERT_TRUE(getsockname(dp.main_fd, (struct sockaddr *)&listener, &len) == 0);
  ((struct sockaddr_in *)&listener)->sin_addr.s_addr = htonl(0x7f000002U);
  qsr_flow_t *flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, sizeof(struct sockaddr_in),
                                 1, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  const uint8_t packet[] = {0x40, 1, 2, 3};
  ASSERT_TRUE(sendto(client_fd, packet, sizeof(packet), 0, (struct sockaddr *)&listener, len) == sizeof(packet));
  qsr_recv_batch_t batch;
  ASSERT_TRUE(recv_batch_init(&batch) == QSR_OK);
  drain_socket(&dp, &batch, dp.main_fd, nullptr);
  struct sockaddr_storage upstream = {0};
  len = sizeof(upstream);
  char buffer[32];
  ASSERT_TRUE(recvfrom(backend_fd, buffer, sizeof(buffer), 0, (struct sockaddr *)&upstream, &len) == sizeof(packet));
  ASSERT_TRUE(sendto(backend_fd, packet, sizeof(packet), 0, (struct sockaddr *)&upstream, len) == sizeof(packet));
  drain_socket(&dp, &batch, flow->fd, flow);
  struct sockaddr_in reply_source = {0};
  len = sizeof(reply_source);
  ASSERT_TRUE(recvfrom(client_fd, buffer, sizeof(buffer), 0, (struct sockaddr *)&reply_source, &len) == sizeof(packet));
  ASSERT_TRUE(reply_source.sin_addr.s_addr == htonl(0x7f000002U));
  recv_batch_free(&batch);
  qsr_flow_table_free(&runtime->flows);
  close(dp.main_fd);
  close(dp.epoll_fd);
  close(client_fd);
  close(backend_fd);
  free(runtime);
}

static bool reload_settled(qsr_runtime_t *runtime) {
  const struct timespec delay = {.tv_nsec = 10000000};
  for (unsigned i = 0; i < 200; i++) {
    qsr_runtime_poll(runtime);
    if (runtime->reload_job == nullptr && !runtime->reload_pending) {
      return true;
    }
    nanosleep(&delay, nullptr);
  }
  return false;
}

static void finish_reload(qsr_runtime_t *runtime) { ASSERT_TRUE(reload_settled(runtime)); }

/* Reload with stderr redirected into log. Assertions run only after stderr is restored. */
static void finish_reload_logged(qsr_runtime_t *runtime, char *log, size_t size) {
  int capture[2];
  ASSERT_TRUE(pipe2(capture, O_CLOEXEC) == 0);
  ASSERT_TRUE(fflush(stderr) == 0);
  const int saved = dup(STDERR_FILENO);
  ASSERT_TRUE(saved >= 0 && dup2(capture[1], STDERR_FILENO) == STDERR_FILENO);
  const bool settled = reload_settled(runtime);
  (void)fflush(stderr);
  ASSERT_TRUE(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
  close(saved);
  close(capture[1]);
  ASSERT_TRUE(settled);
  const ssize_t received = read(capture[0], log, size - 1U);
  ASSERT_TRUE(received >= 0);
  log[received] = '\0';
  close(capture[0]);
}

static void test_completed_reload(void) {
  char dir[] = "/tmp/qsr-reload-test-XXXXXX";
  ASSERT_TRUE(mkdtemp(dir) != nullptr);
  char path[256];
  char other[256];
  snprintf(path, sizeof(path), "%s/config.yaml", dir);
  snprintf(other, sizeof(other), "%s/unrelated", dir);
  const char config[] = "routes: {example.test: {host: 127.0.0.1, port: 8443}}\n";
  FILE *file = fopen(path, "w");
  ASSERT_TRUE(file != nullptr);
  ASSERT_TRUE(fputs(config, file) >= 0 && fclose(file) == 0);
  qsr_config_t *initial = malloc(sizeof(*initial));
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(initial != nullptr && runtime != nullptr);
  ASSERT_TRUE(qsr_config_load(path, initial) == QSR_OK);
  ASSERT_TRUE(qsr_runtime_init(runtime, initial, path) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_resolve(&runtime->config.routes, false) == QSR_OK);
  int editing = open(path, O_WRONLY | O_TRUNC);
  ASSERT_TRUE(editing >= 0);
  qsr_runtime_poll(runtime);
  ASSERT_TRUE(runtime->reload_job == nullptr && runtime->config.routes.count == 1);
  ASSERT_TRUE(write(editing, config, sizeof(config) - 1U) == sizeof(config) - 1U);
  qsr_runtime_poll(runtime);
  ASSERT_TRUE(runtime->reload_job == nullptr);
  close(editing);
  finish_reload(runtime);
  ASSERT_TRUE(runtime->config.routes.count == 1);
  file = fopen(other, "w");
  ASSERT_TRUE(file != nullptr);
  fclose(file);
  qsr_runtime_poll(runtime);
  ASSERT_TRUE(runtime->reload_job == nullptr);
  file = fopen(other, "w");
  ASSERT_TRUE(file != nullptr);
  ASSERT_TRUE(fputs("listen: {fwmark: 12345, transparent: true}\nsessions: {idleTimeout: 7s}\n"
                    "routes: {example.test: {host: 127.0.0.1, port: 8443}}\n",
                    file) >= 0);
  fclose(file);
  ASSERT_TRUE(rename(other, path) == 0);
  char log[4096];
  finish_reload_logged(runtime, log, sizeof(log));
  ASSERT_TRUE(runtime->config.idle_timeout_seconds == 7 && runtime->config.routes.count == 1);
  ASSERT_TRUE(runtime->config.fwmark == 0);
  ASSERT_TRUE(!runtime->config.transparent);
  ASSERT_TRUE(strstr(log, "reload: listen.transparent change ignored (requires restart): false -> true\n") != nullptr);
  /* The file's value is ignored, so it must not trigger warnings for a mode that is not running. */
  ASSERT_TRUE(strstr(log, "transparent route") == nullptr);
  /* Conversely, a running transparent router keeps warning when the file turns the option off. */
  runtime->config.transparent = true;
  file = fopen(other, "w");
  ASSERT_TRUE(file != nullptr);
  ASSERT_TRUE(fputs("listen: {transparent: false}\nsessions: {idleTimeout: 7s}\n"
                    "routes: {example.test: {host: 127.0.0.1, port: 8443}}\n",
                    file) >= 0);
  ASSERT_TRUE(fclose(file) == 0);
  ASSERT_TRUE(rename(other, path) == 0);
  finish_reload_logged(runtime, log, sizeof(log));
  ASSERT_TRUE(runtime->config.transparent);
  ASSERT_TRUE(strstr(log, "reload: listen.transparent change ignored (requires restart): true -> false\n") != nullptr);
  ASSERT_TRUE(strstr(log, "reload: transparent route example.test: IPv4 backend; IPv6 clients are incompatible") !=
              nullptr);
  runtime->config.transparent = false;
  file = fopen(path, "w");
  ASSERT_TRUE(file != nullptr);
  ASSERT_TRUE(fputs("routes: [broken", file) >= 0);
  fclose(file);
  finish_reload(runtime);
  ASSERT_TRUE(runtime->config.idle_timeout_seconds == 7 && runtime->config.routes.count == 1);
  qsr_runtime_free(runtime);
  free(runtime);
  free(initial);
  unlink(path);
  rmdir(dir);
}

static void test_kubernetes_symlink_reload(void) {
  char dir[] = "/tmp/qsr-configmap-test-XXXXXX";
  ASSERT_TRUE(mkdtemp(dir) != nullptr);
  const char *names[] = {"router.yaml", "version1", "version2", "..data", "..data_tmp"};
  char paths[5][256];
  for (size_t i = 0; i < 5; i++) {
    snprintf(paths[i], sizeof(paths[i]), "%s/%s", dir, names[i]);
  }
  for (unsigned i = 1; i <= 2; i++) {
    FILE *file = fopen(paths[i], "w");
    ASSERT_TRUE(file != nullptr);
    ASSERT_TRUE(fprintf(file, "sessions: {idleTimeout: %us, maxSessions: 16}\n"
                             "quicLb: {configurations: [{id: %u, serverIdLength: 3, nonceLength: 4}]}\n"
                             "routes: {example.test: {host: 127.0.0.1, port: 8443, quicLbServerIds: {%u: 'ed793a'}}}\n",
                        i * 7, i - 1U, i - 1U) > 0);
    ASSERT_TRUE(fclose(file) == 0);
  }
  ASSERT_TRUE(symlink("..data", paths[0]) == 0 && symlink("version1", paths[3]) == 0);
  qsr_config_t *config = malloc(sizeof(*config));
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(config != nullptr && runtime != nullptr);
  ASSERT_TRUE(qsr_config_load(paths[0], config) == QSR_OK);
  ASSERT_TRUE(qsr_runtime_init(runtime, config, paths[0]) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_resolve(&runtime->config.routes, false) == QSR_OK);
  ASSERT_TRUE(runtime->config.idle_timeout_seconds == 7);
  ASSERT_TRUE(runtime->config.quic_lb.configs[0].active && !runtime->config.quic_lb.configs[1].active);
  ASSERT_TRUE(symlink("version2", paths[4]) == 0 && rename(paths[4], paths[3]) == 0);
  finish_reload(runtime);
  ASSERT_TRUE(runtime->config.idle_timeout_seconds == 14 && runtime->config.routes.count == 1);
  ASSERT_TRUE(!runtime->config.quic_lb.configs[0].active && runtime->config.quic_lb.configs[1].active);
  const qsr_quic_lb_server_id_t sid = {.bytes = {0xed, 0x79, 0x3a}, .len = 3};
  ASSERT_TRUE(qsr_route_table_lookup_quic_lb(&runtime->config.routes, 0, &sid) == nullptr);
  ASSERT_TRUE(qsr_route_table_lookup_quic_lb(&runtime->config.routes, 1, &sid) != nullptr);
  qsr_runtime_free(runtime);
  free(runtime);
  free(config);
  for (size_t i = 0; i < 4; i++) {
    ASSERT_TRUE(unlink(paths[i]) == 0);
  }
  ASSERT_TRUE(rmdir(dir) == 0);
}

/* Two protected Initials in one 1200-byte UDP datagram, with SNI split across
 * their CRYPTO frames. Construct real AEAD/header protection, not parser mocks. */
static void protect_initial(uint8_t packet[600], uint32_t version, uint8_t cid_tag, uint8_t pn,
                            const uint8_t *fragment, uint8_t offset, uint8_t len) {
  memset(packet, 0, 600);
  packet[0] = version == QSR_QUIC_V1 ? 0xc3 : 0xd3;
  for (unsigned i = 0; i < 4; i++) {
    packet[1U + i] = (uint8_t)(version >> (24U - 8U * i));
  }
  packet[5] = 8;
  const uint8_t dcid[8] = {1, 2, 3, 4, 5, 6, 7, cid_tag};
  memcpy(packet + 6, dcid, sizeof(dcid));
  packet[14] = 8;
  const uint8_t scid[8] = {8, 7, 6, 5, 4, 3, 2, 1};
  memcpy(packet + 15, scid, sizeof(scid));
  packet[24] = 0x42;
  packet[25] = 0x3e; /* 574 = PN(4) + ciphertext(554) + tag(16) */
  packet[29] = pn;
  uint8_t plain[554] = {6, offset, len};
  size_t header_len = 3;
  if (len >= 64) {
    plain[2] = 0x40;
    plain[3] = len;
    header_len++;
  }
  memcpy(plain + header_len, fragment, len);
  save_seed("frames/crypto", plain, sizeof(plain));
  qsr_initial_keys_t keys;
  ASSERT_TRUE(qsr_quic_initial_client_keys(version, packet + 6, 8, &keys) == QSR_OK);
  keys.iv[11] ^= pn;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  ASSERT_TRUE(ctx != nullptr);
  int written = 0;
  ASSERT_TRUE(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), nullptr, keys.key, keys.iv) == 1);
  ASSERT_TRUE(EVP_EncryptUpdate(ctx, nullptr, &written, packet, 30) == 1);
  ASSERT_TRUE(EVP_EncryptUpdate(ctx, packet + 30, &written, plain, sizeof(plain)) == 1 && written == sizeof(plain));
  ASSERT_TRUE(EVP_EncryptFinal_ex(ctx, packet + 584, &written) == 1);
  ASSERT_TRUE(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, packet + 584) == 1);
  uint8_t mask[32];
  ASSERT_TRUE(EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, keys.hp, nullptr) == 1);
  ASSERT_TRUE(EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
  ASSERT_TRUE(EVP_EncryptUpdate(ctx, mask, &written, packet + 30, 16) == 1 && written == 16);
  packet[0] ^= mask[0] & 0x0f;
  for (unsigned i = 0; i < 4; i++) {
    packet[26U + i] ^= mask[1U + i];
  }
  EVP_CIPHER_CTX_free(ctx);
}

static void test_coalesced_initials(void) {
  uint8_t hello[77] = {1,0,0,73,3,3};
  const uint8_t tail[] = {0,0,2,0x13,1,1,0,0,30,0,0,0,26,0,24,0,0,21,
                          'r','v','r','-','a','.','f','l','i','g','h','t','d','e','c','k','.','t','e','s','t'};
  memcpy(hello + 38, tail, sizeof(tail));
  save_seed("tls/hello", hello, sizeof(hello));
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  qsr_pending_table_t *pending = calloc(1, sizeof(*pending));
  ASSERT_TRUE(runtime != nullptr && pending != nullptr);
  qsr_dataplane_t dp = {.runtime = runtime, .pending = pending};
  qsr_config_t *config = &runtime->config;
  qsr_config_default(config);
  ASSERT_TRUE(qsr_route_table_add(&config->routes, "rvr-a.flightdeck.test", "127.0.0.1", 8443) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_resolve(&config->routes, false) == QSR_OK);
  const uint32_t versions[] = {QSR_QUIC_V1, QSR_QUIC_V2};
  for (size_t v = 0; v < 2; v++) {
    uint8_t packet[1200];
    protect_initial(packet, versions[v], 8, 0, hello, 0, sizeof(hello));
    save_seed(v == 0 ? "initial/full-v1" : "initial/full-v2", packet, 600);
    protect_initial(packet, versions[v], 8, 0, hello, 0, 40);
    protect_initial(packet + 600, versions[v], 8, 1, hello + 40, 40, 37);
    save_seed(v == 0 ? "initial/v1" : "initial/v2", packet, sizeof(packet));
    qsr_quic_initial_t initial;
    ASSERT_TRUE(qsr_quic_parse_initial(packet, sizeof(packet), &initial) == QSR_OK);
    struct sockaddr_storage source = loopback(40000);
    const socklen_t source_len = sizeof(struct sockaddr_in);
    qsr_client_hello_t result;
    ASSERT_TRUE(route_initial_datagram(&dp, packet, sizeof(packet), &initial, &source, source_len, 1, &result) ==
                QSR_OK);
    ASSERT_TRUE(strcmp(result.sni.name, "rvr-a.flightdeck.test") == 0 && result.earlier_count == 0U);
    uint8_t interleaved[1244];
    memcpy(interleaved, packet, 600);
    memcpy(interleaved + 600, packet, 23);
    interleaved[600] = v == 0 ? 0xd0 : 0xe0; /* Opaque 0-RTT between Initials. */
    interleaved[623] = 20;
    memset(interleaved + 624, 0, 20);
    memcpy(interleaved + 644, packet + 600, 600);
    ASSERT_TRUE(route_initial_datagram(&dp, interleaved, sizeof(interleaved), &initial, &source, source_len, 1,
                                       &result) == QSR_OK);
    ASSERT_TRUE(strcmp(result.sni.name, "rvr-a.flightdeck.test") == 0);
    ASSERT_TRUE(pending->last_sequence == 0U); /* A complete ClientHello is never stored. */

    /* The same ClientHello in two datagrams, in either order, while many others are waiting too. */
    uint8_t halves[2][1200];
    for (uint8_t i = 0; i < 2; i++) {
      const uint8_t offset = i == 0 ? 0 : 40;
      const uint8_t len = i == 0 ? 40 : 37;
      protect_initial(halves[i], versions[v], 8, (uint8_t)(2 * i), hello + offset, offset, len);
      protect_initial(halves[i] + 600, versions[v], 8, (uint8_t)(2 * i + 1), hello + offset, offset, len);
    }
    for (size_t order = 0; order < 2; order++) {
      const uint8_t *early = halves[order];
      const uint8_t *late = halves[1 - order];
      ASSERT_TRUE(route_initial_datagram(&dp, early, 1200, &initial, &source, source_len, 10, &result) ==
                  QSR_ERR_TRUNCATED);
      for (unsigned port = 1; port <= 1000; port++) {
        const struct sockaddr_storage other = loopback(port);
        ASSERT_TRUE(route_initial_datagram(&dp, early, 1200, &initial, &other, source_len, 10, &result) ==
                    QSR_ERR_TRUNCATED);
      }
      ASSERT_TRUE(route_initial_datagram(&dp, late, 1200, &initial, &source, source_len, 14, &result) == QSR_OK);
      ASSERT_TRUE(strcmp(result.sni.name, "rvr-a.flightdeck.test") == 0 && result.earlier_count == 1U);
      ASSERT_TRUE(result.earlier[0]->packet_len == 1200 && memcmp(result.earlier[0]->packet, early, 1200) == 0);
      /* Too late: the first half is gone. */
      ASSERT_TRUE(route_initial_datagram(&dp, late, 1200, &initial, &source, source_len, 15, &result) ==
                  QSR_ERR_TRUNCATED);
      /* A datagram that has the SNI by itself still brings along the part that waited. */
      ASSERT_TRUE(route_initial_datagram(&dp, packet, 1200, &initial, &source, source_len, 16, &result) == QSR_OK);
      ASSERT_TRUE(result.earlier_count == 1U && memcmp(result.earlier[0]->packet, late, 1200) == 0);
      memset(pending, 0, sizeof(*pending));
    }
  }

  /* A full set gives up its oldest datagram, and only an unexpired one counts as an eviction. */
  for (size_t i = 0; i <= QSR_PENDING_SET_SIZE; i++) {
    const uint8_t content = (uint8_t)i;
    ASSERT_TRUE(pending_store(pending, 7, &content, 1, &content, 1, 20) == (i == QSR_PENDING_SET_SIZE));
  }
  qsr_pending_datagram_t *found[QSR_PENDING_SET_SIZE];
  ASSERT_TRUE(pending_find(pending, 7, 20, found) == QSR_PENDING_SET_SIZE);
  for (size_t i = 0; i < QSR_PENDING_SET_SIZE; i++) {
    ASSERT_TRUE(found[i]->packet[0] == i + 1U);
  }
  ASSERT_TRUE(pending_find(pending, 7 + QSR_PENDING_SETS, 20, found) == 0U);
  const uint8_t byte = 0;
  ASSERT_TRUE(!pending_store(pending, 7, &byte, 1, &byte, 1, 25));
  free(runtime);
  free(pending);
}

static void test_shared_socket_cross_backend(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  qsr_pending_table_t *pending = calloc(1, sizeof(*pending));
  ASSERT_TRUE(runtime != nullptr && pending != nullptr);
  qsr_config_default(&runtime->config);
  ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 8) == QSR_OK);
  ASSERT_TRUE(qsr_session_table_init(&runtime->sessions, 64) == QSR_OK);
  runtime->config.max_initials_per_source = 0;
  qsr_dataplane_t dp = {.runtime = runtime, .pending = pending, .source_buckets = test_buckets,
                        .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  ASSERT_TRUE(dp.epoll_fd >= 0);
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage client;
  struct sockaddr_storage backends[2];
  int client_fd = bound_socket(&client);
  int backend_fds[2] = {bound_socket(&backends[0]), bound_socket(&backends[1])};
  const char *names[] = {"rvr-a.flightdeck.test", "rvr-b.flightdeck.test"};
  for (size_t i = 0; i < 2; i++) {
    ASSERT_TRUE(qsr_route_table_add(&runtime->config.routes, names[i], "127.0.0.1",
                                    ntohs(((struct sockaddr_in *)&backends[i])->sin_port)) == QSR_OK);
  }
  ASSERT_TRUE(qsr_route_table_resolve(&runtime->config.routes, false) == QSR_OK);
  uint8_t hello[77] = {1,0,0,73,3,3};
  const uint8_t tail[] = {0,0,2,0x13,1,1,0,0,30,0,0,0,26,0,24,0,0,21,
                          'r','v','r','-','a','.','f','l','i','g','h','t','d','e','c','k','.','t','e','s','t'};
  memcpy(hello + 38, tail, sizeof(tail));
  uint8_t buffer[1200];
  for (uint8_t i = 0; i < 2; i++) {
    hello[60] = (uint8_t)('a' + i);
    uint8_t packet[1200];
    protect_initial(packet, QSR_QUIC_V1, i, 0, hello, 0, 40);
    protect_initial(packet + 600, QSR_QUIC_V1, i, 1, hello + 40, 40, 37);
    save_seed(i == 0 ? "initial/connection-a" : "initial/connection-b", packet, sizeof(packet));
    handle_client_packet(&dp, packet, sizeof(packet), &client, sizeof(struct sockaddr_in), i + 1);
    sender_flush(&dp.sender);
    ASSERT_TRUE(recv(backend_fds[i], buffer, sizeof(buffer), 0) == sizeof(packet));
    ASSERT_TRUE(memcmp(buffer, packet, sizeof(packet)) == 0);
  }
  const socklen_t len = sizeof(struct sockaddr_in);
  dp.main_fd = client_fd;
  uint8_t handshake[] = {0xe0, 0, 0, 0, 1, 1, 9, 8, 0xa0, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0};
  qsr_flow_t *flows[2];
  for (uint8_t i = 0; i < 2; i++) {
    flows[i] = qsr_flow_table_get_backend(&runtime->flows, &client, len, &backends[i], len);
    ASSERT_TRUE(flows[i] != nullptr);
    handshake[8] = (uint8_t)(0xa0U + i);
    handle_backend_packet(&dp, flows[i], handshake, sizeof(handshake), &backends[i], len, 3);
    /* So far the source may be spoofed, so nothing may be remembered about it. */
    ASSERT_TRUE(!flows[i]->validated && runtime->sessions.count == 0U);
  }

  /* CIDs chosen by a backend reach that backend only. Any other CID was agreed
   * upon in encrypted frames and reaches both: neither connection can lose it,
   * whoever opened the other one. The last two rows come from a new client
   * address, as after NAT rebinding. */
  const struct sockaddr_storage rebound = loopback(40011);
  const struct {
    const struct sockaddr_storage *source;
    uint8_t cid;
    bool expected[2];
    bool validated[2];
  } steps[] = {
      {&client, 0xbb, {true, true}, {false, false}},
      {&client, 0xa1, {false, true}, {false, true}},
      {&client, 0xbb, {true, true}, {false, true}},
      {&client, 0xa0, {true, false}, {true, true}},
      {&client, 0xbb, {true, true}, {true, true}},
      {&rebound, 0xa0, {true, false}, {true, true}},
      {&rebound, 0xa1, {false, true}, {true, true}},
  };
  uint8_t short_packet[] = {0x40, 0, 2, 3, 4, 5, 6, 7, 0, 0xff};
  for (size_t step = 0; step < sizeof(steps) / sizeof(steps[0]); step++) {
    short_packet[1] = steps[step].cid;
    handle_client_packet(&dp, short_packet, sizeof(short_packet), steps[step].source, len, 4);
    sender_flush(&dp.sender);
    for (size_t i = 0; i < 2; i++) {
      const ssize_t received = recv(backend_fds[i], buffer, sizeof(buffer), 0);
      ASSERT_TRUE(received == (steps[step].expected[i] ? (ssize_t)sizeof(short_packet) : -1));
      ASSERT_TRUE(flows[i]->validated == steps[step].validated[i]);
    }
  }
  ASSERT_TRUE(dp.metrics.copies == 3U && runtime->flows.count == 4U);
  /* The tuple and a CID for the first flow, a CID for the second. */
  ASSERT_TRUE(runtime->sessions.count == 3U);

  /* A client-chosen DCID that happens to decode as B's QUIC-LB server ID: the SNI, naming A, decides. */
  const qsr_quic_lb_server_id_t server_id = {.bytes = {2}, .len = 1};
  ASSERT_TRUE(qsr_quic_lb_config_init(&runtime->config.quic_lb, 0, 1, 4, nullptr) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_set_quic_lb_id(&runtime->config.routes, 1, 0, &server_id) == QSR_OK);
  struct sockaddr_storage other = loopback(40009);
  struct sockaddr_storage decoded;
  socklen_t decoded_len = 0;
  hello[60] = 'a';
  uint8_t initial[1200];
  protect_initial(initial, QSR_QUIC_V1, 2, 0, hello, 0, 40);
  protect_initial(initial + 600, QSR_QUIC_V1, 2, 1, hello + 40, 40, 37);
  ASSERT_TRUE(lookup_quic_lb_cid(&runtime->config, initial, sizeof(initial), &other, &decoded, &decoded_len));
  ASSERT_TRUE(memcmp(&decoded, &backends[1], sizeof(struct sockaddr_in)) == 0);
  handle_client_packet(&dp, initial, sizeof(initial), &other, sizeof(struct sockaddr_in), 6);
  sender_flush(&dp.sender);
  ASSERT_TRUE(recv(backend_fds[0], buffer, sizeof(buffer), 0) == sizeof(initial));
  /* An Initial that its DCID does not decrypt continues a connection, so there the server ID decides. */
  initial[13] = 77;
  other = loopback(40010);
  handle_client_packet(&dp, initial, sizeof(initial), &other, sizeof(struct sockaddr_in), 6);
  sender_flush(&dp.sender);
  ASSERT_TRUE(recv(backend_fds[1], buffer, sizeof(buffer), 0) == sizeof(initial));
  qsr_flow_table_free(&runtime->flows);
  qsr_session_table_free(&runtime->sessions);
  close(dp.epoll_fd);
  close(client_fd);
  close(backend_fds[0]);
  close(backend_fds[1]);
  free(pending);
  free(runtime);
}

static void test_new_connection_limits(void) {
  /* Two packets fit in a burst of 100 ms at 60 ms apart; later ones wait for their turn. */
  uint64_t next = 0;
  const uint64_t interval = 60000000U;
  ASSERT_TRUE(take_initial_slot(&next, 1000, interval));
  ASSERT_TRUE(take_initial_slot(&next, 1000, interval));
  ASSERT_TRUE(!take_initial_slot(&next, 1000, interval));
  ASSERT_TRUE(!take_initial_slot(&next, 1000 + interval / 4, interval));
  ASSERT_TRUE(take_initial_slot(&next, 1000 + interval, interval));
  ASSERT_TRUE(!take_initial_slot(&next, 1000 + interval, interval));

  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr);
  qsr_config_default(&runtime->config);
  runtime->config.max_initials_per_source = 2;
  runtime->config.max_initials = 0;
  memset(test_buckets, 0, sizeof(test_buckets));
  qsr_dataplane_t dp = {.runtime = runtime, .source_buckets = test_buckets};
  struct sockaddr_storage familiar;
  struct sockaddr_storage neighbour;
  struct sockaddr_storage stranger;
  (void)numeric_address("198.51.100.1", "1000", &familiar);
  (void)numeric_address("::ffff:198.51.100.200", "2000", &neighbour);
  (void)numeric_address("2001:db8::1", "3000", &stranger);
  ASSERT_TRUE(admit_new_connection(&dp, &familiar, 5) && admit_new_connection(&dp, &neighbour, 5));
  ASSERT_TRUE(!admit_new_connection(&dp, &familiar, 5) && dp.metrics.rate_limited == 1U);
  ASSERT_TRUE(admit_new_connection(&dp, &stranger, 5) && admit_new_connection(&dp, &familiar, 6));

  /* A client that answers its backend makes its network familiar, which gives it the reserved share. */
  ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 1) == QSR_OK);
  ASSERT_TRUE(qsr_session_table_init(&runtime->sessions, 16) == QSR_OK);
  qsr_flow_t *flow = qsr_flow_table_put(&runtime->flows, &familiar, sizeof(struct sockaddr_in), &stranger,
                                        sizeof(struct sockaddr_in6), open("/dev/null", O_RDONLY), 6);
  ASSERT_TRUE(flow != nullptr);
  const uint8_t reply[] = {0xe0, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4, 0, 0, 0, 0};
  const uint8_t answer[] = {0x40, 1, 2, 3, 4, 0};
  learn_backend_cid(runtime, flow, reply, sizeof(reply), 6);
  runtime->config.max_initials = 1000;
  dp.next_unfamiliar_initial_ns = UINT64_MAX;
  ASSERT_TRUE(!admit_new_connection(&dp, &neighbour, 7) && !admit_new_connection(&dp, &stranger, 7));
  ASSERT_TRUE(dp.metrics.overload_drops == 2U);
  flow_check_validated(&dp, flow, answer, sizeof(answer), 7);
  ASSERT_TRUE(flow->validated);
  ASSERT_TRUE(admit_new_connection(&dp, &neighbour, 8) && !admit_new_connection(&dp, &stranger, 8));
  ASSERT_TRUE(!admit_new_connection(&dp, &neighbour, 7 + QSR_FAMILIAR_SECONDS));
  qsr_flow_table_free(&runtime->flows);
  qsr_session_table_free(&runtime->sessions);
  free(runtime);
}

static void test_logging_backpressure(void) {
  int fds[2];
  ASSERT_TRUE(pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0);
  qsr_dataplane_t dp = {.log_started = true, .log_write_fd = fds[1]};
  /* A stopped collector must not stop forwarding or partially write records. */
  for (unsigned i = 0; i < 10000; i++) {
    char line[1024];
    (void)snprintf(line, sizeof(line), "conn: test backpressure record %u\n", i);
    connection_log(&dp, line);
  }
  ASSERT_TRUE(dp.log_drops > 0);
  close(fds[0]);
  close(fds[1]);
}

static void test_logging_upstream_addr(void) {
  /* via= must be the source tuple the backend actually observes, on both the
   * open and the close record, so backend logs can be joined to clients. */
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  runtime->config.log_connections = true;
  int fds[2];
  ASSERT_TRUE(pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0);
  qsr_dataplane_t dp = {
      .runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC), .log_started = true, .log_write_fd = fds[1]};
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage backend;
  const int receiver = bound_socket(&backend);
  const struct sockaddr_storage client = loopback(40001);
  const qsr_flow_t *flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, sizeof(struct sockaddr_in),
                                        1, "via.example", nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  const uint8_t packet[] = {0x40, 1, 2, 3};
  ASSERT_TRUE(send(flow->fd, packet, sizeof(packet), 0) == (ssize_t)sizeof(packet));
  uint8_t buffer[16];
  struct sockaddr_storage peer = {0};
  socklen_t peer_len = sizeof(peer);
  ASSERT_TRUE(recvfrom(receiver, buffer, sizeof(buffer), 0, (struct sockaddr *)&peer, &peer_len) == sizeof(packet));
  char peer_text[INET6_ADDRSTRLEN + 16];
  format_addr(&peer, peer_len, peer_text, sizeof(peer_text));
  char expect[INET6_ADDRSTRLEN + 32];
  (void)snprintf(expect, sizeof(expect), " via=%s", peer_text);
  const size_t expect_len = strlen(expect);
  qsr_flow_table_remove(&runtime->flows, flow);
  char log[2048] = {0};
  ASSERT_TRUE(read(fds[0], log, sizeof(log) - 1U) > 0);
  const char *open_line = strstr(log, "conn: open ");
  const char *close_line = strstr(log, "conn: close ");
  ASSERT_TRUE(open_line != nullptr && close_line != nullptr && open_line < close_line);
  const char *open_via = strstr(open_line, expect);
  const char *close_via = strstr(close_line, expect);
  ASSERT_TRUE(open_via != nullptr && open_via < close_line && open_via[expect_len] == '\n');
  ASSERT_TRUE(close_via != nullptr && close_via[expect_len] == ' ');
  qsr_flow_table_free(&runtime->flows);
  close(dp.epoll_fd);
  close(receiver);
  close(fds[0]);
  close(fds[1]);
  free(runtime);
}

static void test_transparent_via_and_reroute(void) {
#ifdef __linux__
  if (!transparent_capable()) {
    (void)fprintf(stderr, "SKIP transparent via/reroute: IP_TRANSPARENT capability unavailable\n");
    return;
  }
  const int enabled = 1;
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  runtime->config.transparent = true;
  runtime->config.log_connections = true;
  int fds[2];
  ASSERT_TRUE(pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0);
  qsr_dataplane_t dp = {
      .runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC), .log_started = true, .log_write_fd = fds[1]};
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage backend_a = {0};
  struct sockaddr_storage backend_b = {0};
  const int receiver_a = bound_socket(&backend_a);
  const int receiver_b = bound_socket(&backend_b);
  struct sockaddr_storage client = {0};
  struct sockaddr_in *sin = (struct sockaddr_in *)&client;
  sin->sin_family = AF_INET;
  sin->sin_port = htons(41119);
  ASSERT_TRUE(inet_pton(AF_INET, "198.51.100.19", &sin->sin_addr) == 1);
  qsr_flow_t *flow =
      flow_acquire(&dp, &client, sizeof(*sin), &backend_a, sizeof(struct sockaddr_in), 10, "via.example", nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  const qsr_flow_t *first = flow;
  const int old_fd = flow->fd;
  ASSERT_TRUE(send(flow->fd, "x", 1, 0) == 1);
  char payload[4] = {0};
  struct sockaddr_in peer = {0};
  socklen_t peer_len = sizeof(peer);
  ASSERT_TRUE(recvfrom(receiver_a, payload, sizeof(payload), 0, (struct sockaddr *)&peer, &peer_len) == 1);
  ASSERT_TRUE(peer.sin_port == sin->sin_port && peer.sin_addr.s_addr == sin->sin_addr.s_addr);
  flow =
      flow_acquire(&dp, &client, sizeof(*sin), &backend_b, sizeof(struct sockaddr_in), 11, "via.example", nullptr, 0);
  /* Both flows own the client's address at once, each connected to its own backend. */
  ASSERT_TRUE(flow != nullptr && runtime->flows.count == 2 && flow->fd != old_fd);
  ASSERT_TRUE(send(flow->fd, "y", 1, 0) == 1);
  peer_len = sizeof(peer);
  ASSERT_TRUE(recvfrom(receiver_b, payload, sizeof(payload), 0, (struct sockaddr *)&peer, &peer_len) == 1);
  ASSERT_TRUE(peer.sin_port == sin->sin_port && peer.sin_addr.s_addr == sin->sin_addr.s_addr);
  int reuse = 1;
  socklen_t reuse_len = sizeof(reuse);
  ASSERT_TRUE(getsockopt(old_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, &reuse_len) == 0 && reuse == 0);
  ASSERT_TRUE(getsockopt(flow->fd, SOL_SOCKET, SO_REUSEADDR, &reuse, &reuse_len) == 0 && reuse == 0);
  qsr_flow_table_remove(&runtime->flows, first);
  qsr_flow_table_remove(&runtime->flows, flow);
  char log[4096] = {0};
  ASSERT_TRUE(read(fds[0], log, sizeof(log) - 1U) > 0);
  /* getsockname(2) on a transparent socket reports the bound client tuple, which is what the backend saw. */
  ASSERT_TRUE(strstr(log, " via=198.51.100.19:41119\n") != nullptr);
  ASSERT_TRUE(dp.metrics.transparent_bind_conflicts == 0);
  /* A different process/socket can still own the spoofed tuple. Reject it
   * explicitly: no shared bind and no router-source-IP fallback. */
  const int blocker = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(blocker >= 0 && setsockopt(blocker, IPPROTO_IP, IP_TRANSPARENT, &enabled, sizeof(enabled)) == 0);
  ASSERT_TRUE(bind(blocker, (struct sockaddr *)sin, sizeof(*sin)) == 0);
  ASSERT_TRUE(flow_acquire(&dp, &client, sizeof(*sin), &backend_a, sizeof(struct sockaddr_in), 12, "via.example",
                           nullptr, 0) == nullptr);
  ASSERT_TRUE(dp.metrics.transparent_bind_conflicts == 1);
  ASSERT_TRUE(dp.metrics.flow_open_failures == 1);
  ASSERT_TRUE(runtime->flows.count == 0);
  close(blocker);
  qsr_flow_table_free(&runtime->flows);
  close(receiver_a);
  close(receiver_b);
  close(dp.epoll_fd);
  close(fds[0]);
  close(fds[1]);
  free(runtime);
#endif
}

/* IPV6_TRANSPARENT and v4-mapped dual-stack clients through real sockets; cross-family pairs fail closed. */
static void test_transparent_families(void) {
#ifdef __linux__
  if (!transparent_capable()) {
    (void)fprintf(stderr, "SKIP transparent families: IP_TRANSPARENT capability unavailable\n");
    return;
  }
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 8) == QSR_OK);
  runtime->config.transparent = true;
  qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  ASSERT_TRUE(dp.epoll_fd >= 0);
  char payload[4];

  struct sockaddr_storage backend6 = {0};
  struct sockaddr_in6 *b6 = (struct sockaddr_in6 *)&backend6;
  b6->sin6_family = AF_INET6;
  b6->sin6_addr = in6addr_loopback;
  const int receiver6 = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(receiver6 >= 0 && bind(receiver6, (struct sockaddr *)b6, sizeof(*b6)) == 0);
  socklen_t len = sizeof(*b6);
  ASSERT_TRUE(getsockname(receiver6, (struct sockaddr *)b6, &len) == 0);
  struct sockaddr_storage client6 = {0};
  struct sockaddr_in6 *c6 = (struct sockaddr_in6 *)&client6;
  c6->sin6_family = AF_INET6;
  c6->sin6_port = htons(41120);
  ASSERT_TRUE(inet_pton(AF_INET6, "2001:db8::19", &c6->sin6_addr) == 1);
  qsr_flow_t *flow = flow_acquire(&dp, &client6, sizeof(*c6), &backend6, sizeof(*b6), 1, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr && send(flow->fd, "6", 1, 0) == 1);
  struct sockaddr_in6 peer6 = {0};
  len = sizeof(peer6);
  ASSERT_TRUE(recvfrom(receiver6, payload, sizeof(payload), 0, (struct sockaddr *)&peer6, &len) == 1);
  ASSERT_TRUE(peer6.sin6_port == c6->sin6_port && IN6_ARE_ADDR_EQUAL(&peer6.sin6_addr, &c6->sin6_addr));

  /* A dual-stack listener reports IPv4 clients as v4-mapped; the IPv4 backend sees the plain IPv4 tuple. */
  struct sockaddr_storage backend4 = {0};
  const int receiver4 = bound_socket(&backend4);
  struct sockaddr_storage mapped = {0};
  struct sockaddr_in6 *m6 = (struct sockaddr_in6 *)&mapped;
  m6->sin6_family = AF_INET6;
  m6->sin6_port = htons(41121);
  ASSERT_TRUE(inet_pton(AF_INET6, "::ffff:198.51.100.20", &m6->sin6_addr) == 1);
  flow = flow_acquire(&dp, &mapped, sizeof(*m6), &backend4, sizeof(struct sockaddr_in), 2, nullptr, nullptr, 0);
  ASSERT_TRUE(flow != nullptr && send(flow->fd, "4", 1, 0) == 1);
  struct sockaddr_in peer4 = {0};
  len = sizeof(peer4);
  ASSERT_TRUE(recvfrom(receiver4, payload, sizeof(payload), 0, (struct sockaddr *)&peer4, &len) == 1);
  struct in_addr expected4;
  ASSERT_TRUE(inet_pton(AF_INET, "198.51.100.20", &expected4) == 1);
  ASSERT_TRUE(peer4.sin_port == m6->sin6_port && peer4.sin_addr.s_addr == expected4.s_addr);
  ASSERT_TRUE(runtime->flows.count == 2 && dp.metrics.flow_open_failures == 0);

  /* Native IPv6 client to an IPv4 backend, and v4-mapped client to an IPv6 backend. */
  c6->sin6_port = htons(41122);
  ASSERT_TRUE(flow_acquire(&dp, &client6, sizeof(*c6), &backend4, sizeof(struct sockaddr_in), 3, nullptr, nullptr, 0) ==
              nullptr);
  m6->sin6_port = htons(41123);
  ASSERT_TRUE(flow_acquire(&dp, &mapped, sizeof(*m6), &backend6, sizeof(*b6), 4, nullptr, nullptr, 0) == nullptr);
  ASSERT_TRUE(dp.metrics.transparent_family_mismatches == 2 && dp.metrics.flow_open_failures == 2);
  ASSERT_TRUE(runtime->flows.count == 2);
  ASSERT_TRUE(recv(receiver4, payload, sizeof(payload), 0) < 0 && recv(receiver6, payload, sizeof(payload), 0) < 0);

  qsr_flow_table_free(&runtime->flows);
  close(receiver4);
  close(receiver6);
  close(dp.epoll_fd);
  free(runtime);
#endif
}

static void test_descriptor_exhaustion(void) {
  /* Restrict only a child, never the test runner's resource limits. */
  const pid_t child = fork();
  ASSERT_TRUE(child >= 0);
  if (child == 0) {
    qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
    ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
    qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
    runtime->flows.on_close = conn_close_callback;
    runtime->flows.on_close_userdata = &dp;
    struct sockaddr_storage backend;
    const int receiver = bound_socket(&backend);
    const struct sockaddr_storage client = loopback(40000);
    const qsr_flow_t *flow = flow_acquire(&dp, &client, sizeof(struct sockaddr_in), &backend, sizeof(struct sockaddr_in),
                                   1, nullptr, nullptr, 0);
    ASSERT_TRUE(flow != nullptr);
    const uint8_t packet[] = {0x40, 1, 2, 3};
    sender_enqueue(&dp.sender, flow->fd, packet, sizeof(packet), &backend, sizeof(struct sockaddr_in));
    struct rlimit limit;
    ASSERT_TRUE(getrlimit(RLIMIT_NOFILE, &limit) == 0);
    limit.rlim_cur = 64;
    ASSERT_TRUE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
    int fillers[64];
    size_t count = 0;
    while (count < 64) {
      const int fd = open("/dev/null", O_RDONLY);
      if (fd < 0) {
        break;
      }
      fillers[count++] = fd;
    }
    ASSERT_TRUE(errno == EMFILE);
    const int replacement = flow_socket_open(&runtime->flows, &backend, sizeof(struct sockaddr_in), 0, false, &client,
                                             sizeof(struct sockaddr_in));
    ASSERT_TRUE(replacement >= 0 && runtime->flows.count == 0 && dp.sender.count == 0);
    uint8_t received[32];
    ASSERT_TRUE(recv(receiver, received, sizeof(received), 0) == sizeof(packet));
    ASSERT_TRUE(memcmp(packet, received, sizeof(packet)) == 0);
    for (size_t i = 0; i < count; i++) {
      close(fillers[i]);
    }
    close(replacement);
    close(receiver);
    close(dp.epoll_fd);
    qsr_flow_table_free(&runtime->flows);
    free(runtime);
    _exit(0);
  }
  int status = 0;
  ASSERT_TRUE(waitpid(child, &status, 0) == child);
  ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_ipv6_listener_and_drain(void) {
  struct sockaddr_storage backend;
  int backend_fd = bound_socket(&backend);
  int client_fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(client_fd >= 0);
  struct sockaddr_in6 destination = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  ASSERT_TRUE(bind(client_fd, (struct sockaddr *)&destination, sizeof(destination)) == 0);
  int reservation = socket(AF_INET6, SOCK_DGRAM, 0);
  ASSERT_TRUE(reservation >= 0 && bind(reservation, (struct sockaddr *)&destination, sizeof(destination)) == 0);
  socklen_t len = sizeof(destination);
  ASSERT_TRUE(getsockname(reservation, (struct sockaddr *)&destination, &len) == 0);
  qsr_config_t *config = malloc(sizeof(*config));
  ASSERT_TRUE(config != nullptr);
  qsr_config_default(config);
  config->idle_timeout_seconds = 1;
  config->max_sessions = 1024;
  snprintf(config->listen_udp, sizeof(config->listen_udp), ":%u", ntohs(destination.sin6_port));
  ASSERT_TRUE(qsr_route_table_add(&config->routes, "example.test", "127.0.0.1",
                                   ntohs(((struct sockaddr_in *)&backend)->sin_port)) == QSR_OK);
  const qsr_quic_lb_server_id_t server_id = {.bytes = {0xed, 0x79, 0x3a}, .len = 3};
  ASSERT_TRUE(qsr_quic_lb_config_init(&config->quic_lb, 0, 3, 4, nullptr) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_set_quic_lb_id(&config->routes, 0, 0, &server_id) == QSR_OK);
  const uint8_t packet[] = {0x40, 0, 0xed, 0x79, 0x3a, 1, 2, 3, 4, 0xaa};
  close(reservation);
  const pid_t child = fork();
  ASSERT_TRUE(child >= 0);
  if (child == 0) {
    close(client_fd);
    close(backend_fd);
    _exit(qsr_udp_run(config, nullptr) == QSR_OK ? 0 : 1);
  }
  const struct timespec delay = {.tv_nsec = 10000000};
  bool routed = false;
  struct sockaddr_storage upstream = {0};
  uint8_t received[128];
  for (unsigned i = 0; i < 200 && !routed; i++) {
    (void)sendto(client_fd, packet, sizeof(packet), 0, (struct sockaddr *)&destination, sizeof(destination));
    nanosleep(&delay, nullptr);
    len = sizeof(upstream);
    const ssize_t n = recvfrom(backend_fd, received, sizeof(received), 0, (struct sockaddr *)&upstream, &len);
    if (n == sizeof(packet)) {
      routed = memcmp(packet, received, sizeof(packet)) == 0;
    }
  }
  if (routed) {
    (void)sendto(backend_fd, packet, sizeof(packet), 0, (struct sockaddr *)&upstream, len);
    bool replied = false;
    for (unsigned i = 0; i < 100 && !replied; i++) {
      nanosleep(&delay, nullptr);
      replied = recv(client_fd, received, sizeof(received), 0) == sizeof(packet);
    }
    routed = replied;
  }
  (void)kill(child, SIGUSR1);
  (void)kill(child, routed ? SIGUSR2 : SIGTERM);
  int status = 0;
  bool exited = false;
  for (unsigned i = 0; i < 500 && !exited; i++) {
    exited = waitpid(child, &status, WNOHANG) == child;
    if (!exited) {
      nanosleep(&delay, nullptr);
    }
  }
  if (!exited) {
    (void)kill(child, SIGKILL);
    (void)waitpid(child, &status, 0);
  }
  close(client_fd);
  close(backend_fd);
  free(config);
  ASSERT_TRUE(routed && exited && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_quic_lb_routing(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr);
  qsr_config_default(&runtime->config);
  runtime->config.max_initials_per_source = 0;
  ASSERT_TRUE(qsr_flow_table_init(&runtime->flows, 16) == QSR_OK);
  ASSERT_TRUE(qsr_session_table_init(&runtime->sessions, 1024) == QSR_OK);
  qsr_dataplane_t dp = {.runtime = runtime, .source_buckets = test_buckets, .main_fd = -1,
                        .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  ASSERT_TRUE(dp.epoll_fd >= 0);
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage backend_a;
  struct sockaddr_storage backend_b;
  const int a = bound_socket(&backend_a);
  const int b = bound_socket(&backend_b);
  ASSERT_TRUE(qsr_route_table_add(&runtime->config.routes, "a.test", "127.0.0.1",
                                   ntohs(((struct sockaddr_in *)&backend_a)->sin_port)) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_add(&runtime->config.routes, "b.test", "127.0.0.1",
                                   ntohs(((struct sockaddr_in *)&backend_b)->sin_port)) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_resolve(&runtime->config.routes, false) == QSR_OK);
  const uint8_t key[16] = {0x8f, 0x95, 0xf0, 0x92, 0x45, 0x76, 0x5f, 0x80,
                           0x25, 0x69, 0x34, 0xe5, 0x0c, 0x66, 0x20, 0x7f};
  ASSERT_TRUE(qsr_quic_lb_config_init(&runtime->config.quic_lb, 0, 3, 4, key) == QSR_OK);
  ASSERT_TRUE(qsr_quic_lb_config_init(&runtime->config.quic_lb, 1, 3, 4, nullptr) == QSR_OK);
  const qsr_quic_lb_server_id_t id_a = {.bytes = {0xed, 0x79, 0x3a}, .len = 3};
  const qsr_quic_lb_server_id_t id_b = {.len = 3};
  ASSERT_TRUE(qsr_route_table_set_quic_lb_id(&runtime->config.routes, 0, 0, &id_a) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_set_quic_lb_id(&runtime->config.routes, 1, 1, &id_b) == QSR_OK);
  const uint8_t packet_a[] = {0x40, 0x07, 0x20, 0xb1, 0xd0, 0x7b, 0x35, 0x9d, 0x3c, 0xaa};
  /* No backend CID learning or ClientHello was involved. Rebinding must route
   * from the encrypted CID alone, preserving the original datagram. */
  uint8_t received[64];
  for (unsigned port = 40000; port <= 40001; port++) {
    const struct sockaddr_storage client = loopback(port);
    handle_client_packet(&dp, packet_a, sizeof(packet_a), &client, sizeof(struct sockaddr_in), 1);
    sender_flush(&dp.sender);
    ASSERT_TRUE(recv(a, received, sizeof(received), 0) == sizeof(packet_a));
    ASSERT_TRUE(memcmp(packet_a, received, sizeof(packet_a)) == 0);
  }
  const struct sockaddr_storage client = loopback(40000);
  /* Same tuple, another active configuration: CID routing must beat cached
   * flow/tuple state. Low first-octet bits and QUIC's fixed bit are not gates. */
  const uint8_t packet_b[] = {0x00, 0x3f, 0, 0, 0, 1, 2, 3, 4, 0xbb};
  handle_client_packet(&dp, packet_b, sizeof(packet_b), &client, sizeof(struct sockaddr_in), 2);
  sender_flush(&dp.sender);
  ASSERT_TRUE(recv(b, received, sizeof(received), 0) == sizeof(packet_b));
  ASSERT_TRUE(memcmp(packet_b, received, sizeof(packet_b)) == 0);
  /* Long-header extraction is version independent; SCID length follows DCID. */
  uint8_t long_packet[15] = {0x80, 0xaa, 0xbb, 0xcc, 0xdd, 8};
  memcpy(long_packet + 6, packet_a + 1, 8);
  handle_client_packet(&dp, long_packet, sizeof(long_packet), &client, sizeof(struct sockaddr_in), 3);
  sender_flush(&dp.sender);
  ASSERT_TRUE(recv(a, received, sizeof(received), 0) == sizeof(long_packet));
  ASSERT_TRUE(memcmp(long_packet, received, sizeof(long_packet)) == 0);

  struct sockaddr_storage decoded;
  socklen_t decoded_len = 0;
  long_packet[5] = 7; /* Explicit DCID length, not bytes of SCID/payload. */
  ASSERT_TRUE(!lookup_quic_lb_cid(&runtime->config, long_packet, sizeof(long_packet), &client, &decoded, &decoded_len));
  uint8_t unknown[10];
  memcpy(unknown, packet_b, sizeof(unknown));
  unknown[1] = 0xe0;
  ASSERT_TRUE(!lookup_quic_lb_cid(&runtime->config, unknown, sizeof(unknown), &client, &decoded, &decoded_len));
  unknown[1] = 0x40;
  ASSERT_TRUE(!lookup_quic_lb_cid(&runtime->config, unknown, sizeof(unknown), &client, &decoded, &decoded_len));
  unknown[1] = 0x20;
  unknown[2] = 1;
  ASSERT_TRUE(!lookup_quic_lb_cid(&runtime->config, unknown, sizeof(unknown), &client, &decoded, &decoded_len));
  /* One valid-size seed per decoder branch; ciphertext need not authenticate. */
  for (unsigned rotation = 0; rotation < 7; rotation++) {
    uint8_t seed[20] = {0};
    seed[0] = (uint8_t)(rotation << 5U);
    char name[32];
    (void)snprintf(name, sizeof(name), "quic_lb/config-%u", rotation);
    save_seed(name, seed, sizeof(seed));
  }
  qsr_flow_table_free(&runtime->flows);
  qsr_session_table_free(&runtime->sessions);
  close(a);
  close(b);
  close(dp.epoll_fd);
  free(runtime);
}

/* SNI and QUIC-LB routing must both pick the client's family, and one the transparent bind accepts. */
static void test_dual_stack_routing(void) {
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  qsr_pending_table_t *pending = calloc(1, sizeof(*pending));
  ASSERT_TRUE(runtime != nullptr && pending != nullptr);
  qsr_dataplane_t dp = {.runtime = runtime, .pending = pending};
  qsr_config_t *config = &runtime->config;
  qsr_config_default(config);
  ASSERT_TRUE(qsr_session_table_init(&runtime->sessions, 32) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_add(&config->routes, "rvr-a.flightdeck.test", "dual", 8443) == QSR_OK);
  qsr_route_t *route = &config->routes.routes[0];
  route->backend_resolved = true;
  route->backend_addr_len = numeric_address("fd00::2", "8443", &route->backend_addr);
  route->alternate_addr_len = numeric_address("127.0.0.2", "8443", &route->alternate_addr);

  uint8_t hello[77] = {1,0,0,73,3,3};
  const uint8_t tail[] = {0,0,2,0x13,1,1,0,0,30,0,0,0,26,0,24,0,0,21,
                          'r','v','r','-','a','.','f','l','i','g','h','t','d','e','c','k','.','t','e','s','t'};
  memcpy(hello + 38, tail, sizeof(tail));
  uint8_t packet[1200] = {0};
  protect_initial(packet, QSR_QUIC_V1, 0, 0, hello, 0, 40);
  protect_initial(packet + 600, QSR_QUIC_V1, 0, 1, hello + 40, 40, 37);
  qsr_quic_initial_t initial;
  ASSERT_TRUE(qsr_quic_parse_initial(packet, sizeof(packet), &initial) == QSR_OK);

  const qsr_quic_lb_server_id_t server_id = {.bytes = {0xed, 0x79, 0x3a}, .len = 3};
  ASSERT_TRUE(qsr_quic_lb_config_init(&config->quic_lb, 1, 3, 4, nullptr) == QSR_OK);
  ASSERT_TRUE(qsr_route_table_set_quic_lb_id(&config->routes, 0, 1, &server_id) == QSR_OK);
  const uint8_t quic_lb[] = {0x40, 0x3f, 0xed, 0x79, 0x3a, 1, 2, 3, 4, 0xbb};

  const struct {
    const char *client;
    const struct sockaddr_storage *backend;
    socklen_t backend_len;
  } cases[] = {
      {"198.51.100.19", &route->alternate_addr, route->alternate_addr_len},
      {"::ffff:198.51.100.19", &route->alternate_addr, route->alternate_addr_len},
      {"2001:db8::19", &route->backend_addr, route->backend_addr_len},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    struct sockaddr_storage client = {0};
    const socklen_t client_len = numeric_address(cases[i].client, "41000", &client);
    qsr_client_hello_t result;
    ASSERT_TRUE(route_initial_datagram(&dp, packet, sizeof(packet), &initial, &client, client_len, 1, &result) ==
                QSR_OK);
    struct sockaddr_storage backend = result.backend;
    socklen_t backend_len = result.backend_len;
    ASSERT_TRUE(backend_len == cases[i].backend_len && memcmp(&backend, cases[i].backend, backend_len) == 0);
    struct sockaddr_storage local;
    socklen_t local_len = 0;
    ASSERT_TRUE(transparent_client_addr(&client, client_len, backend.ss_family, &local, &local_len) == 0);

    backend_len = 0;
    ASSERT_TRUE(lookup_quic_lb_cid(config, quic_lb, sizeof(quic_lb), &client, &backend, &backend_len));
    ASSERT_TRUE(backend_len == cases[i].backend_len && memcmp(&backend, cases[i].backend, backend_len) == 0);
  }
  qsr_session_table_free(&runtime->sessions);
  free(pending);
  free(runtime);
}

/* Invoked by tests/e2e/transparent/netns.py with
 *   reply|silent CLIENT_IP CLIENT_PORT BACKEND_IP BACKEND_PORT LISTENER_IP LISTENER_PORT
 * The client and a remote backend run in other network namespaces; this
 * process owns the listener and the transparent flow socket. */
static int run_transparent_integration(char **args) {
  const bool expect_reply = strcmp(args[0], "reply") == 0;
  qsr_runtime_t *runtime = calloc(1, sizeof(*runtime));
  ASSERT_TRUE(runtime != nullptr && qsr_flow_table_init(&runtime->flows, 4) == QSR_OK);
  runtime->config.transparent = true;
  ASSERT_TRUE(qsr_runtime_check_transparent(&runtime->config) == QSR_OK);
  qsr_dataplane_t dp = {.runtime = runtime, .epoll_fd = epoll_create1(EPOLL_CLOEXEC)};
  runtime->flows.on_close = conn_close_callback;
  runtime->flows.on_close_userdata = &dp;
  struct sockaddr_storage client = {0};
  struct sockaddr_storage backend = {0};
  struct sockaddr_storage listener = {0};
  const socklen_t client_len = numeric_address(args[1], args[2], &client);
  const socklen_t backend_len = numeric_address(args[3], args[4], &backend);
  const socklen_t listener_len = numeric_address(args[5], args[6], &listener);
  dp.main_fd = socket(listener.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_TRUE(dp.main_fd >= 0);
  ASSERT_TRUE(bind(dp.main_fd, (struct sockaddr *)&listener, listener_len) == 0);
  dp.local_addr = listener;
  qsr_flow_t *flow =
      flow_acquire(&dp, &client, client_len, &backend, backend_len, 1, "transparent.example", nullptr, 0);
  ASSERT_TRUE(flow != nullptr);
  ASSERT_TRUE(send(flow->fd, "request", 7, 0) == 7);
  /* Upstream sockets are nonblocking: wait explicitly, otherwise recv() returns
   * EAGAIN at once and the negative probe would pass without proving anything. */
  struct pollfd wait_reply = {.fd = flow->fd, .events = POLLIN};
  const int ready = poll(&wait_reply, 1, 2000);
  char buf[32] = {0};
  const ssize_t received = ready == 1 ? recv(flow->fd, buf, sizeof(buf), 0) : -1;
  if (ready == 0) {
    errno = EAGAIN;
  }
  if (expect_reply) {
    ASSERT_TRUE(received == 5 && memcmp(buf, "reply", 5) == 0);
    handle_backend_packet(&dp, flow, (const uint8_t *)buf, (size_t)received, &backend, backend_len, 2);
    sender_flush(&dp.sender);
    ASSERT_TRUE(dp.metrics.send_drops == 0);
  } else {
    ASSERT_TRUE(received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    ASSERT_TRUE(dp.metrics.transparent_open_failures == 0);
  }
  qsr_flow_table_free(&runtime->flows);
  close(dp.main_fd);
  close(dp.epoll_fd);
  free(runtime);
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 9 && strcmp(argv[1], "--transparent-e2e") == 0) {
    return run_transparent_integration(&argv[2]);
  }
  seed_directory = argc == 2 ? argv[1] : nullptr;
  test_socket_marks();
  test_transparent_client_address();
  test_transparent_fail_closed();
  test_transparent_startup_probe();
  test_flow_lifetimes_and_sources();
  test_pressure_eviction();
  test_gro_and_gso();
  test_listen_addresses();
  test_reply_source_address();
  test_completed_reload();
  test_kubernetes_symlink_reload();
  test_coalesced_initials();
  test_shared_socket_cross_backend();
  test_new_connection_limits();
  test_logging_backpressure();
  test_logging_upstream_addr();
  test_transparent_via_and_reroute();
  test_transparent_families();
  test_descriptor_exhaustion();
  test_ipv6_listener_and_drain();
  test_quic_lb_routing();
  test_dual_stack_routing();
  return 0;
}
