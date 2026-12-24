#!/usr/bin/env python3
"""Transparent-mode return paths in throwaway network namespaces.

run.sh starts this inside `unshare -rnm`, so the current namespace plays the
router host and nothing here touches the real host network. The backend and
client namespaces are held by child processes and entered by PID; unlike
`ip netns`, that needs no /run or /sys mounts, so it also works in containers.

Each case installs one return-path recipe exactly as README.md documents it,
then checks the tuple the backend saw and where the client's reply came from.
The dual-stack test at the end runs the real router against a hostname with an
IPv4 and an IPv6 address.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

if os.environ.get('QSR_TRANSPARENT_NETNS') != '1':
    sys.exit('run tests/e2e/transparent/run.sh instead: this script rewrites routing in the current network namespace')

binary = sys.argv[1]
router_binary = sys.argv[2]

BACKEND = '''
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, port))
s.settimeout(6)
print('ready', flush=True)
packet, peer = s.recvfrom(4096)
print(peer[0], peer[1], packet.decode(), flush=True)
s.sendto(b'reply', peer)
'''

# Prints the first packet and its source, or nothing on timeout.
CLIENT = '''
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((host, port))
s.settimeout(4)
print('ready', flush=True)
try:
    packet, peer = s.recvfrom(4096)
    print(peer[0], peer[1], packet.decode(), flush=True)
except socket.timeout:
    pass
'''

# Answers every datagram on both backend addresses with "<backend> saw <peer> <port>".
DUAL_BACKEND = '''
import select, socket
sockets = []
for family, host in ((socket.AF_INET, '10.201.0.2'), (socket.AF_INET6, 'fd01::2')):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((host, 18443))
    sockets.append(s)
print('ready', flush=True)
while True:
    for s in select.select(sockets, [], [])[0]:
        peer = s.recvfrom(4096)[1]
        s.sendto(f'{s.getsockname()[0]} saw {peer[0]} {peer[1]}'.encode(), peer)
'''

# One fixed client tuple: sends each hex line from stdin, prints the reply or "timeout".
DUAL_CLIENT = '''
import socket, sys
client, listener = sys.argv[1:]
s = socket.socket(socket.AF_INET6 if ':' in client else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((client, 41000))
s.settimeout(2)
print('ready', flush=True)
for line in sys.stdin:
    s.sendto(bytes.fromhex(line), (listener, 18444))
    try:
        print(s.recv(4096).decode(), flush=True)
    except socket.timeout:
        print('timeout', flush=True)
'''


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=10)


def must(*args):
    result = run(*args)
    if result.returncode:
        raise RuntimeError(f'{" ".join(args)}: {result.stderr.strip()}')


def namespace():
    holder = subprocess.Popen(['unshare', '-n', 'sleep', '600'])
    own = os.readlink('/proc/self/ns/net')
    for _ in range(200):
        if os.readlink(f'/proc/{holder.pid}/ns/net') != own:
            return holder
        time.sleep(0.01)
    holder.kill()
    raise RuntimeError('network namespace holder did not start')


def inside(holder, *args):
    return ('nsenter', '-t', str(holder.pid), '-n', *args) if holder else args


def spawn(holder, code, *args):
    process = subprocess.Popen(list(inside(holder, 'python3', '-u', '-c', code, *map(str, args))),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if process.stdout.readline() != 'ready\n':
        process.kill()
        raise AssertionError(f'{args} did not start: {process.communicate()[1]}')
    return process


holders = []
try:
    backend_ns = namespace()
    holders.append(backend_ns)
    client_ns = namespace()
    holders.append(client_ns)
    for holder, router_if, peer_if, v4, v6 in ((backend_ns, 'qsr-rbe', 'be0', '10.201.0', 'fd01:'),
                                               (client_ns, 'qsr-rcl', 'cl0', '10.202.0', 'fd02:')):
        must('ip', 'link', 'add', 'name', router_if, 'type', 'veth', 'peer', 'name', peer_if)
        must('ip', 'link', 'set', peer_if, 'netns', str(holder.pid))
        must('ip', 'addr', 'add', f'{v4}.1/24', 'dev', router_if)
        must('ip', '-6', 'addr', 'add', f'{v6}:1/64', 'dev', router_if, 'nodad')
        must('ip', 'link', 'set', router_if, 'up')
        must(*inside(holder, 'ip', 'link', 'set', 'lo', 'up'))
        must(*inside(holder, 'ip', 'addr', 'add', f'{v4}.2/24', 'dev', peer_if))
        must(*inside(holder, 'ip', '-6', 'addr', 'add', f'{v6}:2/64', 'dev', peer_if, 'nodad'))
        must(*inside(holder, 'ip', 'link', 'set', peer_if, 'up'))
        # Replies to client addresses go back through the router host, as README.md requires of remote backends.
        must(*inside(holder, 'ip', 'route', 'add', 'default', 'via', f'{v4}.1'))
        must(*inside(holder, 'ip', '-6', 'route', 'add', 'default', 'via', f'{v6}:1'))
    must('ip', '-4', 'route', 'add', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', '100')
    must('ip', '-6', 'route', 'add', 'local', '::/0', 'dev', 'lo', 'table', '100')
    # Link-local addresses still run duplicate address detection after link-up,
    # and IPv6 neighbour discovery does not answer until they are usable.
    for _ in range(100):
        if all(not run(*inside(holder, 'ip', '-6', 'addr', 'show', 'tentative')).stdout.strip()
               for holder in (None, backend_ns, client_ns)):
            break
        time.sleep(0.1)
    else:
        raise RuntimeError('IPv6 addresses stayed tentative')
except (OSError, RuntimeError) as exc:
    print('SKIP: isolated network setup unavailable:', exc, file=sys.stderr)
    for holder in holders:
        holder.kill()
    sys.exit(77)

v4 = {'client': ('10.202.0.2', 41000), 'listener': ('10.202.0.1', 18444), 'backend': ('10.201.0.2', 18443)}
v6 = {'client': ('fd02::2', 41000), 'listener': ('fd02::1', 18444), 'backend': ('fd01::2', 18443)}
same_host = {**v4, 'backend': ('127.0.0.1', 18443)}


def source_rule(family, backend):
    return ([('ip', family, 'rule', 'add', 'pref', '90', 'from', backend, 'ipproto', 'udp', 'sport', '18443',
              'lookup', '100')],
            [('ip', family, 'rule', 'del', 'pref', '90')])


nft_socket_match = (
    [('nft', 'add', 'table', 'inet', 'qsr'),
     ('nft', 'add', 'chain', 'inet', 'qsr', 'prerouting', '{ type filter hook prerouting priority mangle; }'),
     ('nft', 'add', 'rule', 'inet', 'qsr', 'prerouting', 'ip', 'saddr', '10.201.0.2', 'udp', 'sport', '18443',
      'socket', 'transparent', '1', 'meta', 'mark', 'set', '0x100'),
     ('ip', '-4', 'rule', 'add', 'pref', '90', 'fwmark', '0x100', 'lookup', '100')],
    [('nft', 'delete', 'table', 'inet', 'qsr'), ('ip', '-4', 'rule', 'del', 'pref', '90')])

no_return_path = ([], [])

# name, addresses, backend namespace (None: router host), (setup, cleanup), reply expected
cases = [
    ('IPv4 backend, source rule', v4, backend_ns, source_rule('-4', '10.201.0.2'), True),
    ('IPv6 backend, source rule', v6, backend_ns, source_rule('-6', 'fd01::2'), True),
    ('same-host 127.0.0.1 backend, source rule', same_host, None, source_rule('-4', '127.0.0.1'), True),
    ('IPv4 backend, nft socket match', v4, backend_ns, nft_socket_match, True),
    ('IPv4 backend, no return path', v4, backend_ns, no_return_path, False),
    ('IPv6 backend, no return path', v6, backend_ns, no_return_path, False),
    ('same-host 127.0.0.1 backend, no return path', same_host, None, no_return_path, False),
]


def write(path, text):
    # In place: /etc/hosts and /etc/gai.conf are bind mounts of these files.
    with open(path, 'w') as file:
        file.write(text)


def prefer(path, family):
    """Make getaddrinfo return `family` first; `reload yes` applies it to a running router."""
    v4_precedence = 100 if family == 4 else 10
    write(path, f'reload yes\nprecedence ::/0 40\nprecedence ::ffff:0:0/96 {v4_precedence}\n')


class Router:
    """The real router, routing both SNIs in the captured Initials to the hostname dual.test."""

    def __init__(self, directory, transparent):
        self.directory = directory
        self.transparent = transparent
        self.write_config()
        self.log_path = os.path.join(directory, 'router.log')
        with open(self.log_path, 'w') as log:
            self.process = subprocess.Popen([router_binary, os.path.join(directory, 'config.yaml')], stderr=log)
        self.wait_for('dataplane:', 1)

    def write_config(self):
        staged = os.path.join(self.directory, 'staged')
        write(staged, f'listen: {{udp: ":18444", transparent: {str(self.transparent).lower()}}}\n'
                      'routes:\n'
                      '  rvr-a.flightdeck.test: {host: dual.test, port: 18443}\n'
                      '  rvr-b.flightdeck.test: {host: dual.test, port: 18443}\n')
        os.rename(staged, os.path.join(self.directory, 'config.yaml'))

    def log(self):
        with open(self.log_path) as file:
            return file.read()

    def wait_for(self, text, count):
        for _ in range(500):
            if self.log().count(text) >= count:
                return
            time.sleep(0.01)
        raise AssertionError(f'router did not log {text!r}: {self.log()}')

    def reload(self):
        done = self.log().count('reload: candidate completed')
        self.write_config()
        self.wait_for('reload: candidate completed', done + 1)

    def stop(self):
        self.process.kill()
        self.process.wait()


def dual_stack(seeds, directory):
    # Real client Initials. They need different connection IDs: the router pins a repeated ID pair to its backend.
    initial = {}
    for family, name in ((4, 'connection-a'), (6, 'connection-b')):
        with open(os.path.join(seeds, 'initial', name), 'rb') as file:
            initial[family] = file.read()
    short_header = b'\x40' + bytes(8)  # Forwarded only while the client's flow exists.
    own_backend = {4: '10.201.0.2 saw 10.202.0.2 41000', 6: 'fd01::2 saw fd02::2 41000'}
    hosts = os.path.join(directory, 'hosts')
    gai_conf = os.path.join(directory, 'gai.conf')
    both = '10.201.0.2 dual.test\nfd01::2 dual.test\n'
    write(hosts, both)
    prefer(gai_conf, 6)
    must('mount', '--bind', hosts, '/etc/hosts')
    must('mount', '--bind', gai_conf, '/etc/gai.conf')
    for family, backend in (('-4', '10.201.0.2'), ('-6', 'fd01::2')):
        for args in source_rule(family, backend)[0]:
            must(*args)

    backend = spawn(backend_ns, DUAL_BACKEND)
    clients = {4: spawn(client_ns, DUAL_CLIENT, '10.202.0.2', '10.202.0.1'),
               6: spawn(client_ns, DUAL_CLIENT, 'fd02::2', 'fd02::1')}

    def check(step, family, packet, expected):
        clients[family].stdin.write(packet.hex() + '\n')
        clients[family].stdin.flush()
        reply = clients[family].stdout.readline().strip()
        if not reply.startswith(expected):
            raise AssertionError(f'dual-stack {step}: IPv{family} client got {reply!r}, expected {expected!r}: '
                                 f'{router.log()}')

    router = None
    try:
        for first in (4, 6):
            prefer(gai_conf, first)
            router = Router(directory, transparent=True)
            for family in (4, 6):
                check(f'IPv{first} first', family, initial[family], own_backend[family])
            if 'clients are incompatible' in router.log():
                raise AssertionError(f'dual-stack route reported as single-family: {router.log()}')
            if first == 4:
                router.stop()
        print('PASS: transparent dual-stack hostname, either resolver order')

        prefer(gai_conf, 4)
        router.reload()
        for family in (4, 6):
            check('reversed order', family, short_header, own_backend[family])
        if 'reload: route summary: +0 ~0 -0 =2' not in router.log():
            raise AssertionError(f'reversed resolver order reported as a change: {router.log()}')
        print('PASS: transparent dual-stack reload, reversed resolver order')

        write(hosts, '10.201.0.2 dual.test\n')
        router.reload()
        check('IPv6 removed', 4, short_header, own_backend[4])
        check('IPv6 removed, existing flow', 6, short_header, 'timeout')
        check('IPv6 removed, new connection', 6, initial[6], 'timeout')
        if 'address family mismatch' not in router.log():
            raise AssertionError(f'IPv6 client was not rejected for its family: {router.log()}')
        router.stop()
        print('PASS: transparent dual-stack reload, IPv6 address removed')

        write(hosts, both)
        prefer(gai_conf, 6)
        router = Router(directory, transparent=False)
        for family in (4, 6):
            check('transparent off', family, initial[family], 'fd01::2 saw fd01::1 ')
        print('PASS: non-transparent dual-stack hostname uses the first address')
    finally:
        for process in (backend, *clients.values()):
            process.kill()
        if router:
            router.stop()


skipped = []
try:
    for name, addresses, backend_holder, (setup, cleanup), expect_reply in cases:
        try:
            for args in setup:
                must(*args)
        except (OSError, RuntimeError) as exc:
            for args in cleanup:
                if shutil.which(args[0]):
                    run(*args)
            if setup[0][0] != 'nft':
                raise
            # The nft `socket` expression needs the nft_socket module, which a user namespace cannot load.
            skipped.append(name)
            print(f'SKIP: transparent {name}: {exc}', file=sys.stderr)
            continue
        try:
            backend = spawn(backend_holder, BACKEND, *addresses['backend'])
            client = spawn(client_ns, CLIENT, *addresses['client'])
            endpoints = [str(part) for key in ('client', 'backend', 'listener') for part in addresses[key]]
            router = run(binary, '--transparent-e2e', 'reply' if expect_reply else 'silent', *endpoints)
            backend_out, backend_err = backend.communicate(timeout=10)
            client_out, client_err = client.communicate(timeout=10)
        finally:
            for args in cleanup:
                run(*args)
        client_ip, client_port = addresses['client']
        listener_ip, listener_port = addresses['listener']
        if router.returncode:
            raise AssertionError(f'{name}: router flow failed: {router.stderr} backend: {backend_out!r} {backend_err}')
        if backend_out.strip() != f'{client_ip} {client_port} request':
            raise AssertionError(f'{name}: backend did not see the client tuple: {backend_out!r} {backend_err}')
        from_listener = f'{listener_ip} {listener_port} '
        if expect_reply and client_out.strip() != from_listener + 'reply':
            raise AssertionError(f'{name}: client missed the reply through the listener: {client_out!r} {client_err}')
        if not expect_reply and from_listener in client_out:
            raise AssertionError(f'{name}: reply reached the client without a return path: {client_out!r}')
        print(f'PASS: transparent {name}')

    if os.path.exists('/etc/gai.conf'):
        with tempfile.TemporaryDirectory() as seeds, tempfile.TemporaryDirectory() as directory:
            os.mkdir(os.path.join(seeds, 'initial'))
            for name in ('frames', 'tls', 'quic_lb'):
                os.mkdir(os.path.join(seeds, name))
            must(binary, seeds)
            dual_stack(seeds, directory)
    else:
        skipped.append('dual-stack hostname')
        print('SKIP: transparent dual-stack hostname: no /etc/gai.conf to override', file=sys.stderr)
finally:
    for holder in holders:
        holder.kill()
if skipped:
    print(f'{len(skipped)} case(s) skipped', file=sys.stderr)
