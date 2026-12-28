#!/usr/bin/env python3
"""Runs the host tests: makes the certificates with openssl, starts tests/server.py (HTTP on a
port, HTTPS on the next) and runs the test binary against it."""
import pathlib
import random
import socket
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent


def openssl(directory, *arguments):
    subprocess.run(["openssl", *arguments], cwd=directory, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)


def free_port():
    # Six ports in a row: plain, HTTPS, HTTPS with a client certificate, old-style TLS 1.2, one
    # that keeps the ClientHello, and a proxy. They are taken below the ephemeral range (32768 or 49152 up), where
    # the system puts the tests' own outgoing sockets, and those of any other run alongside
    for _ in range(50):
        port = random.randrange(20000, 32000 - 6)
        sockets = [socket.socket() for _ in range(6)]
        try:
            for offset, other in enumerate(sockets):
                other.bind(("127.0.0.1", port + offset))
            return port
        except OSError:
            continue
        finally:
            for other in sockets:
                other.close()
    raise RuntimeError("no six free ports in a row")


def start_server(directory, name):
    """tests/server.py with name's certificate and key: the process, and its first port. The ports are
    free when picked, but something else may take one before the server binds it; then the server stops,
    and another set is tried"""
    for _ in range(5):
        port = free_port()
        server = subprocess.Popen([sys.executable, "-I", str(HERE / "server.py"), str(port),
                                   str(directory / f"{name}.pem"), str(directory / f"{name}.key"),
                                   str(directory / "client.pem"), str(directory / f"{name}-hello.hex")],
                                  stdout=subprocess.PIPE, text=True)
        if server.stdout.readline().strip() == "ready":
            return server, port
        server.kill()
        server.wait()
    raise RuntimeError("the test server didn't start")


def add_store_roots(directory):
    """More roots after root.pem's, and site.pem, a certificate the last of them signed: it's past the
    first 32 (vitals-ssl's groups), and the one before it has its name but another key"""
    def root(name, key, out):
        openssl(directory, "req", "-x509", "-key", key, "-days", "2", "-subj", f"/CN={name}",
                "-addext", "basicConstraints=critical,CA:TRUE", "-out", out)
        with open(directory / "root.pem", "a") as bundle:
            bundle.write((directory / out).read_text())

    for number in range(36):
        root(f"vitals-http other root {number}", "root.key", "other.pem")
    root("vitals-http site root", "root.key", "other.pem")
    openssl(directory, "genrsa", "-out", "site-root.key", "2048")
    root("vitals-http site root", "site-root.key", "site-root.pem")
    openssl(directory, "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "site.key",
            "-out", "site.csr")
    (directory / "site.cnf").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n")
    openssl(directory, "x509", "-req", "-in", "site.csr", "-CA", "site-root.pem", "-CAkey", "site-root.key",
            "-set_serial", "1", "-days", "2", "-sha256", "-extfile", "site.cnf", "-out", "site.pem")


def main():
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as temporary:
        directory = pathlib.Path(temporary)
        # The server's own certificate, self-signed and not a CA
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "server.key", "-out", "server.pem")
        # The bundle has unrelated roots only, so the server is unknown until the test loads it
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=vitals-http test root", "-keyout", "root.key", "-out", "root.pem")
        # A client certificate, PEM, and its key as DER, as an app may give either
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=vitals-http client", "-keyout", "client.key", "-out", "client.pem")
        openssl(directory, "pkey", "-in", "client.key", "-outform", "DER", "-out", "client.der")
        # Host redirects: a host that doesn't exist, sent to this machine
        (directory / "redirects.txt").write_text("# test list\nold.vitals.test localhost\n")
        # A User-Agent suffix, after a comment and a blank line, with spaces and CRLF to trim
        (directory / "useragent.txt").write_text("# suffix\n\n  Custom/1.0 (Test) \r\nnot this\n")
        add_store_roots(directory)
        server, port = start_server(directory, "server")
        try:
            # Another, whose certificate the bundle's last root signed
            site, site_port = start_server(directory, "site")
        except RuntimeError:
            server.kill()
            server.wait()
            raise
        # URL rewrites, which need the ports: upgrades to https (a host that doesn't exist, all of it,
        # and one path of this machine's plain server), paths moved, and a downgrade
        with open(directory / "redirects.txt", "a") as redirects:
            redirects.write(f"http://upgrade.vitals.test:{port} https://127.0.0.1:{port + 1}\n"
                            f"http://127.0.0.1:{port}/only-this https://127.0.0.1:{port + 1}\n"
                            f"http://rewrite.vitals.test:{port}/old http://127.0.0.1:{port}/\n"
                            f"http://rewrite.vitals.test:{port}/secure https://127.0.0.1:{port + 1}/\n"
                            f"https://down.vitals.test:{port + 1} http://127.0.0.1:{port} downgrade\n")
        try:
            time.sleep(0.1)
            return subprocess.run([binary, str(port), str(directory / "server.pem"),
                                   str(directory / "root.pem"), str(directory / "client.pem"),
                                   str(directory / "client.der"), str(directory / "server-hello.hex"),
                                   str(directory / "redirects.txt"), str(directory / "useragent.txt"),
                                   str(site_port)],
                                  timeout=150).returncode
        finally:
            for process in (server, site):
                process.kill()
                process.wait()


sys.exit(main())
