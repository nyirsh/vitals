"""Runs test_burst.c (vitals_http_burst_tests, many HTTPS requests at once, with ThreadSanitizer):
makes a root and the server's certificate it signs (ECDSA P-256, with this machine's openssl), puts
the root in Mozilla's bundle in a directory standing for /dev_hdd0 (the repository's bundle, then
it), and an unrelated CA as the game's CA list, then starts an HTTPS server that takes each
connection on a thread of its own, handshake included, so the server never makes the handshakes
wait on each other, and runs the test against it."""
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
BUNDLE = HERE.parents[3] / "shared" / "assets" / "mozilla-certs.pem"
BODY = b"hello world"


def openssl(directory, *arguments):
    subprocess.run(["openssl", *arguments], cwd=directory, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)


def certificates(directory):
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl(directory, "req", "-x509", *ec, "-sha256", "-days", "2", "-subj", "/CN=vitals burst test root",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "root.key", "-out", "root.pem")
    openssl(directory, "req", *ec, "-subj", "/CN=127.0.0.1", "-keyout", "server.key", "-out", "server.csr")
    (directory / "server.ext").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                                          "basicConstraints=CA:FALSE\n")
    openssl(directory, "x509", "-req", "-in", "server.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-CAcreateserial", "-sha256", "-days", "2", "-extfile", "server.ext", "-out", "server.pem")
    # The game's own CA list: a CA that signed nothing here
    openssl(directory, "req", "-x509", *ec, "-sha256", "-days", "2", "-subj", "/CN=vitals burst game CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "game.key", "-out", "game.pem")


def serve(listener, context):
    def answer(connection):
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                request = b""
                while b"\r\n\r\n" not in request:
                    data = tls.recv(4096)
                    if not data:
                        return
                    request += data
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                            b"Connection: close\r\n\r\n%s" % (len(BODY), BODY))
        except (ssl.SSLError, OSError):
            pass

    while True:
        connection, _ = listener.accept()
        threading.Thread(target=answer, args=(connection,), daemon=True).start()


def main():
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as temporary:
        directory = pathlib.Path(temporary)
        certificates(directory)
        system = directory / "hdd" / "vitals" / "system"
        system.mkdir(parents=True)
        (system / "mozilla-certs.pem").write_text(BUNDLE.read_text() + "\n" + (directory / "root.pem").read_text())

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "server.pem", directory / "server.key")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        threading.Thread(target=serve, args=(listener, context), daemon=True).start()

        environment = {"VITALS_PROBE_HDD": str(directory / "hdd"),
                       "VITALS_BURST_PORT": str(listener.getsockname()[1]),
                       "VITALS_BURST_GAME_CA": str(directory / "game.pem"),
                       "TSAN_OPTIONS": "second_deadlock_stack=1", "PATH": "/usr/bin:/bin"}
        run = subprocess.run([binary], env=environment, timeout=300, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        print(run.stdout, end="")
        # Some Linux kernels randomise mappings more than ThreadSanitizer's runtime allows
        # (vm.mmap_rnd_bits), and a container can't turn that off: then it stops before the test runs
        if "ThreadSanitizer: unexpected memory mapping" in run.stdout or \
                "FATAL: ThreadSanitizer" in run.stdout and "Burst:" not in run.stdout:
            print("SKIP: ThreadSanitizer can't run on this machine")
            return 77
        return run.returncode


if __name__ == "__main__":
    sys.exit(main())
