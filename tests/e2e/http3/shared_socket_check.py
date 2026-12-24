"""One client UDP socket with a QUIC connection to each of four backends.

This process runs the four aioquic servers as well as the clients; the router in
between is configured by tests/e2e/flows/shared_socket.yaml. Every connection then switches to a connection ID that only appeared inside
encrypted frames, as quic-go does right after its handshake. The router cannot
know whose ID that is, and must still deliver to the right backend. A spoofed
Initial must not disturb any of them.
"""

import argparse
import datetime
import os
import select
import socket
import tempfile
import time

from aioquic.buffer import Buffer
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import pull_quic_header
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

NAMES = ["a.test", "b.test", "c.test", "d.test"]
FIRST_BACKEND_PORT = 8451


def bound(port: int = 0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    return sock


def write_certificate(directory: str) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    paths = os.path.join(directory, "cert.pem"), os.path.join(directory, "key.pem")
    with open(paths[0], "wb") as file:
        file.write(certificate.public_bytes(serialization.Encoding.PEM))
    with open(paths[1], "wb") as file:
        file.write(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    return paths


class Backend:
    """Answers each stream with its own name plus the request."""

    def __init__(self, name: str, port: int, configuration: QuicConfiguration):
        self.name = name
        self.sock = bound(port)
        self.configuration = configuration
        self.connections: list[tuple[QuicConnection, set[bytes]]] = []

    def receive(self) -> None:
        data, source = self.sock.recvfrom(4096)
        header = pull_quic_header(Buffer(data=data), host_cid_length=8)
        owner = None
        for connection, ids in self.connections:
            ids |= {cid.cid for cid in connection._host_cids}
            if header.destination_cid in ids:
                owner = connection
        if owner is None:
            if header.version is None or len(data) < 1200:
                return  # Another backend's connection ID.
            owner = QuicConnection(
                configuration=self.configuration,
                original_destination_connection_id=header.destination_cid,
            )
            self.connections.append((owner, {header.destination_cid}))
        owner.receive_datagram(data, source, now=time.time())
        while (event := owner.next_event()) is not None:
            if isinstance(event, StreamDataReceived):
                owner.send_stream_data(event.stream_id, f"{self.name}:".encode() + event.data, end_stream=True)

    def send(self) -> None:
        for connection, _ in self.connections:
            for data, address in connection.datagrams_to_send(now=time.time()):
                self.sock.sendto(data, address)


def client(name: str, router: tuple[str, int]) -> QuicConnection:
    configuration = QuicConfiguration(is_client=True, alpn_protocols=["x"], server_name=name, verify_mode=0)
    connection = QuicConnection(configuration=configuration)
    connection.connect(router, now=time.time())
    return connection


def resolve(host: str, port: int) -> tuple[str, int]:
    """The router starts after this process, because it resolves its backends at startup."""
    deadline = time.time() + 20
    while True:
        try:
            return socket.gethostbyname(host), port
        except socket.gaierror:
            if time.time() > deadline:
                raise
            time.sleep(0.2)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--router-host", required=True)
    parser.add_argument("--router-port", type=int, default=443)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        configuration = QuicConfiguration(is_client=False, alpn_protocols=["x"])
        configuration.load_cert_chain(*write_certificate(directory))
    backends = [Backend(name, FIRST_BACKEND_PORT + i, configuration) for i, name in enumerate(NAMES)]
    check(resolve(args.router_host, args.router_port), backends)


def check(router: tuple[str, int], backends: list[Backend]) -> None:
    sock = bound()
    clients = {name: client(name, router) for name in NAMES}
    sockets = {backend.sock: backend for backend in backends}

    def exchange(active: list[str], payload: bytes) -> None:
        """Every active client sends a request and gets the answer of its own backend."""
        streams = {}
        for name in active:
            streams[name] = clients[name].get_next_available_stream_id()
            clients[name].send_stream_data(streams[name], payload, end_stream=True)
        answers = {name: b"" for name in active}
        deadline = time.time() + 8
        while any(answers[name] != f"{name}:".encode() + payload for name in active):
            if time.time() > deadline:
                raise SystemExit(f"FAIL {payload!r}: got {answers}")
            for connection in clients.values():
                for data, _ in connection.datagrams_to_send(now=time.time()):
                    sock.sendto(data, router)
            for backend in backends:
                backend.send()
            for ready in select.select([sock, *sockets], [], [], 0.01)[0]:
                if ready is not sock:
                    sockets[ready].receive()
                    continue
                data, source = sock.recvfrom(4096)
                cid = pull_quic_header(Buffer(data=data), host_cid_length=8).destination_cid
                for name, connection in clients.items():
                    if cid in {entry.cid for entry in connection._host_cids}:
                        connection.receive_datagram(data, source, now=time.time())
                        while (event := connection.next_event()) is not None:
                            if isinstance(event, StreamDataReceived) and event.stream_id == streams.get(name):
                                answers[name] += event.data
            for connection in [*clients.values(), *(c for b in backends for c, _ in b.connections)]:
                timer = connection.get_timer()
                if timer is not None and timer <= time.time():
                    connection.handle_timer(now=time.time())

    for name in NAMES[:3]:
        exchange([name], b"handshake")
    exchange(NAMES[:3], b"parallel")
    for name in NAMES[:3]:
        clients[name].change_connection_id()
    exchange(NAMES[:3], b"rotated")
    # Same source address as the live connections: what a spoofer would send.
    sock.sendto(client(NAMES[3], router).datagrams_to_send(now=time.time())[0][0], router)
    exchange(NAMES[:3], b"after a spoofed Initial")
    exchange(NAMES, b"four backends")
    print("shared client socket ok", flush=True)


if __name__ == "__main__":
    main()
