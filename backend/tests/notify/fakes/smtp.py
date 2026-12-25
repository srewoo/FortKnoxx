"""A small SMTP server (RFC 5321, RFC 3207 STARTTLS, RFC 4954 AUTH) on localhost.

It records what it was sent. ``replies`` overrides the answer to a command, to
play the failures a real relay produces.
"""

from __future__ import annotations

import base64
import datetime as dt
import socket
import socketserver
import ssl
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOSTNAME = "smtp.example.com"


def certificate() -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """(server context, client context that trusts only this certificate)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOSTNAME)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOSTNAME)]), critical=False)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    pem = cert.public_bytes(serialization.Encoding.PEM)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "server.pem"
        path.write_bytes(pem + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()))  # fmt: skip
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(path)
    return server, ssl.create_default_context(cadata=pem.decode())


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        fake: FakeSMTP = self.server.fake  # type: ignore[attr-defined]
        sock = self.request
        if fake.implicit_tls:
            sock = fake.server_context.wrap_socket(sock, server_side=True)
        self._talk(fake, sock)

    def _talk(self, fake: FakeSMTP, sock: socket.socket) -> None:
        reader = sock.makefile("rb")

        def say(text: str) -> None:
            sock.sendall((text + "\r\n").encode())

        say("220 fake ready")
        secure = fake.implicit_tls
        while line := reader.readline().decode().rstrip("\r\n"):
            verb = line.split(" ", 1)[0].split(":", 1)[0].upper()
            fake.commands.append((verb, secure))
            if verb in fake.replies:
                say(fake.replies[verb])
            elif verb == "EHLO":
                extras = ["AUTH PLAIN LOGIN"] + (["STARTTLS"] if fake.starttls and not secure else [])
                say("\r\n".join(["250-fake", *[f"250-{e}" for e in extras], "250 OK"]))
            elif verb == "STARTTLS":
                say("220 go ahead")
                sock = fake.server_context.wrap_socket(sock, server_side=True)
                reader, secure = sock.makefile("rb"), True
            elif verb == "AUTH":
                fake.auth.append(base64.b64decode(line.split()[2]).split(b"\0")[1:])
                say("235 ok")
            elif verb == "RCPT":
                address = line.split(":", 1)[1].strip("<> ")
                say(fake.refuse.get(address, "250 ok"))
            elif verb == "DATA":
                say("354 send it")
                data = []
                while (part := reader.readline()) not in (b".\r\n", b""):
                    data.append(part)
                fake.messages.append(b"".join(data))
                say("250 queued")
            elif verb == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class FakeSMTP:
    def __init__(self, *, starttls: bool = True, implicit_tls: bool = False) -> None:
        self.server_context, self.client_context = certificate()
        self.starttls, self.implicit_tls = starttls, implicit_tls
        self.commands: list[tuple[str, bool]] = []
        self.messages: list[bytes] = []
        self.auth: list[list[bytes]] = []
        self.replies: dict[str, str] = {}
        self.refuse: dict[str, str] = {}
        self.dialled: list[tuple[str, int]] = []

    def dial(self, address: tuple[str, int], timeout: float, source: Any = None) -> socket.socket:
        """Stands in for socket.create_connection: notes the address asked for, connects to the fake."""
        self.dialled.append(address)
        return socket.create_connection(self.address, timeout)

    def __enter__(self) -> FakeSMTP:
        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self._server.daemon_threads = True
        self._server.fake = self  # type: ignore[attr-defined]
        self.address = self._server.server_address
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
