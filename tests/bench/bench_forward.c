/*
 * Forwarding benchmark: runs the real router on loopback, with a client process
 * sending 1200-byte short-header datagrams and a backend counting them.
 *
 *   bench_forward ROUTER_BINARY INITIAL_FILE
 *
 * INITIAL_FILE is a protected Initial for SNI rvr-a.flightdeck.test, as written
 * by "qsr_dataplane_tests DIR" to DIR/initial/connection-a. It opens each flow.
 *
 * Loopback has no NIC and shares the machine between client, router and
 * backend, so compare runs on one machine; do not read them as line rate.
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>

enum : size_t { PACKET_SIZE = 1200U, BATCH = 64U, MAX_FLOWS = 1000U, PINGS = 20000U };
enum : uint64_t { WARMUP_NS = 500000000U, MEASURE_NS = 3000000000U };

static pid_t router_pid = -1;

static void fail(const char *what) {
  perror(what);
  if (router_pid > 0) {
    (void)kill(router_pid, SIGKILL);
  }
  exit(1);
}

static uint64_t nanos(void) {
  struct timespec ts;
  (void)clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000U + (uint64_t)ts.tv_nsec;
}

static int udp_socket(struct sockaddr_in *bound) {
  const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  const int buffer = 8 * 1024 * 1024;
  const struct timeval timeout = {.tv_sec = 1};
  *bound = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t len = sizeof(*bound);
  if (fd < 0 || bind(fd, (struct sockaddr *)bound, len) < 0 || getsockname(fd, (struct sockaddr *)bound, &len) < 0) {
    fail("udp socket");
  }
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  return fd;
}

static void start_router(const char *binary, char *config_path, const struct sockaddr_in *listener,
                         const struct sockaddr_in *backend) {
  FILE *config = fdopen(mkstemp(config_path), "w");
  if (config == nullptr ||
      fprintf(config,
              "listen: {udp: '127.0.0.1:%u'}\nsessions: {maxInitials: 0, maxInitialsPerSource: 0}\n"
              "routes: {rvr-a.flightdeck.test: {host: 127.0.0.1, port: %u}}\n",
              ntohs(listener->sin_port), ntohs(backend->sin_port)) < 0 ||
      fclose(config) != 0) {
    fail("router config");
  }
  router_pid = fork();
  if (router_pid == 0) {
    if (freopen("/dev/null", "w", stderr) == nullptr) {
      _exit(126);
    }
    (void)execl(binary, binary, config_path, (char *)nullptr);
    _exit(127);
  }
}

/* Open one flow per socket: the backend must receive the Initial of each. */
static void open_flows(int *clients, size_t count, const struct sockaddr_in *listener, int backend,
                       const uint8_t *initial) {
  uint8_t received[1500];
  for (size_t i = 0U; i < count; i++) {
    struct sockaddr_in bound;
    clients[i] = udp_socket(&bound);
    if (connect(clients[i], (const struct sockaddr *)listener, sizeof(*listener)) < 0) {
      fail("connect");
    }
    bool opened = false;
    for (int attempt = 0; attempt < 5 && !opened; attempt++) {
      (void)send(clients[i], initial, PACKET_SIZE, 0); /* Refused until the router is listening. */
      opened = recv(backend, received, sizeof(received), 0) == (ssize_t)PACKET_SIZE;
    }
    if (!opened) {
      fail("router did not forward the Initial");
    }
  }
}

static int compare(const void *a, const void *b) {
  const uint64_t x = *(const uint64_t *)a;
  const uint64_t y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

/* One request at a time from `client`, echoed by `backend`: round-trip latency without queueing. */
static void measure_latency(const char *name, int client, int backend) {
  static uint64_t samples[PINGS];
  uint8_t packet[PACKET_SIZE] = {0x40};
  struct sockaddr_in peer;
  for (size_t i = 0U; i < PINGS; i++) {
    socklen_t len = sizeof(peer);
    const uint64_t start = nanos();
    if (send(client, packet, sizeof(packet), 0) < 0 ||
        recvfrom(backend, packet, sizeof(packet), 0, (struct sockaddr *)&peer, &len) < 0 ||
        sendto(backend, packet, sizeof(packet), 0, (struct sockaddr *)&peer, len) < 0 ||
        recv(client, packet, sizeof(packet), 0) < 0) {
      fail("ping");
    }
    samples[i] = nanos() - start;
  }
  qsort(samples, PINGS, sizeof(samples[0]), compare);
  const size_t p50 = PINGS / 2U;
  const size_t p99 = PINGS * 99U / 100U;
  printf("%-28s p50 %7.1f us  p99 %7.1f us\n", name, (double)samples[p50] / 1000.0,
         (double)samples[p99] / 1000.0);
}

static double router_cpu_seconds(void) {
  clockid_t clock;
  struct timespec ts;
  if (clock_getcpuclockid(router_pid, &clock) != 0 || clock_gettime(clock, &ts) != 0) {
    fail("router cpu time");
  }
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Send as fast as possible, a batch per flow, until killed. */
static void send_forever(const int *clients, size_t flows) {
  uint8_t packet[PACKET_SIZE] = {0x40};
  struct iovec iov = {.iov_base = packet, .iov_len = sizeof(packet)};
  struct mmsghdr messages[BATCH] = {0};
  for (size_t i = 0U; i < BATCH; i++) {
    messages[i].msg_hdr.msg_iov = &iov;
    messages[i].msg_hdr.msg_iovlen = 1U;
  }
  const unsigned per_flow = flows >= BATCH ? 1U : BATCH;
  for (size_t i = 0U;; i = (i + 1U) % flows) {
    (void)sendmmsg(clients[i], messages, per_flow, 0);
  }
}

static uint64_t count_received(int backend, uint64_t duration) {
  uint8_t scratch[PACKET_SIZE] = {0}; /* Only the count matters, so all messages share it. */
  struct iovec iov = {.iov_base = scratch, .iov_len = PACKET_SIZE};
  struct mmsghdr messages[BATCH] = {0};
  for (size_t i = 0U; i < BATCH; i++) {
    messages[i].msg_hdr.msg_iov = &iov;
    messages[i].msg_hdr.msg_iovlen = 1U;
  }
  uint64_t count = 0U;
  const uint64_t end = nanos() + duration;
  while (nanos() < end) {
    const int received = recvmmsg(backend, messages, BATCH, MSG_WAITFORONE, nullptr);
    count += received > 0 ? (uint64_t)received : 0U;
  }
  return count;
}

static void measure_throughput(const int *clients, size_t flows, int backend) {
  const pid_t sender = fork();
  if (sender == 0) {
    send_forever(clients, flows);
  }
  if (sender < 0) {
    fail("fork");
  }
  (void)count_received(backend, WARMUP_NS);
  const double cpu = router_cpu_seconds();
  const uint64_t start = nanos();
  const uint64_t count = count_received(backend, MEASURE_NS);
  const double seconds = (double)(nanos() - start) / 1e9;
  const double used = router_cpu_seconds() - cpu;
  (void)kill(sender, SIGKILL);
  (void)waitpid(sender, nullptr, 0);
  (void)count_received(backend, WARMUP_NS); /* Drain what is still queued. */
  printf("forward, %4zu flow(s)         %9.0f packets/s  %6.2f Gbit/s  %5.2f us router CPU/packet\n", flows,
         (double)count / seconds, (double)count * PACKET_SIZE * 8.0 / seconds / 1e9, used * 1e6 / (double)count);
}

int main(int argc, char **argv) {
  if (argc != 3) {
    (void)fprintf(stderr, "usage: %s ROUTER_BINARY INITIAL_FILE\n", argv[0]);
    return 2;
  }
  uint8_t initial[PACKET_SIZE];
  FILE *file = fopen(argv[2], "rb");
  if (file == nullptr || fread(initial, 1U, sizeof(initial), file) != sizeof(initial)) {
    fail(argv[2]);
  }
  (void)fclose(file);
  struct rlimit limit = {.rlim_cur = 4096U, .rlim_max = 4096U};
  (void)setrlimit(RLIMIT_NOFILE, &limit);

  struct sockaddr_in backend_addr;
  const int backend = udp_socket(&backend_addr);
  struct sockaddr_in listener;
  const int reservation = udp_socket(&listener);
  struct sockaddr_in direct_addr;
  const int direct = udp_socket(&direct_addr);
  if (connect(direct, (struct sockaddr *)&backend_addr, sizeof(backend_addr)) < 0) {
    fail("connect");
  }
  measure_latency("round trip, direct", direct, backend);

  (void)close(reservation);
  char config_path[] = "/tmp/qsr-bench-XXXXXX";
  start_router(argv[1], config_path, &listener, &backend_addr);
  static int clients[MAX_FLOWS];
  open_flows(clients, MAX_FLOWS, &listener, backend, initial);
  measure_latency("round trip, through router", clients[0], backend);
  const size_t flow_counts[] = {1U, 100U, MAX_FLOWS};
  for (size_t i = 0U; i < sizeof(flow_counts) / sizeof(flow_counts[0]); i++) {
    measure_throughput(clients, flow_counts[i], backend);
  }
  (void)kill(router_pid, SIGTERM);
  (void)waitpid(router_pid, nullptr, 0);
  (void)unlink(config_path);
  return 0;
}
