"""Runs test_upgrade.c (vitals_http_upgrade_tests, the URL rewrites): makes the certificates with openssl, starts the
Vita's libhttp test server (psv/vitals-http/tests/server.py: HTTP on a port, HTTPS on the next),
writes /dev_hdd0/vitals/redirects.txt with the upgrades it tests in a directory standing for
/dev_hdd0, and runs the test with the port, the server's certificate as the game's CA list, and that
directory."""
import pathlib
import random
import socket
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
SERVER = HERE.parents[3] / "psv" / "vitals-http" / "tests" / "server.py"


def openssl(directory, *arguments):
    subprocess.run(["openssl", *arguments], cwd=directory, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)


def free_port():
    # The server takes six ports in a row, below the ephemeral range, as the Vita's tests pick them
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


def main():
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as temporary:
        directory = pathlib.Path(temporary)
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", "server.key", "-out", "server.pem")
        # The server's port for client certificates wants a CA for them, unused here
        openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                "-subj", "/CN=vitals client", "-keyout", "client.key", "-out", "client.pem")
        for _ in range(5):
            port = free_port()
            server = subprocess.Popen([sys.executable, "-I", str(SERVER), str(port), str(directory / "server.pem"),
                                       str(directory / "server.key"), str(directory / "client.pem"),
                                       str(directory / "hello.hex")], stdout=subprocess.PIPE, text=True)
            if server.stdout.readline().strip() == "ready":
                break
            server.kill()
            server.wait()
        else:
            raise RuntimeError("the test server didn't start")
        hdd = directory / "hdd"
        (hdd / "vitals").mkdir(parents=True)
        (hdd / "vitals" / "redirects.txt").write_text(
            "# test_upgrade.c's\n"
            f"http://upgrade.vitals.test:{port} https://127.0.0.1:{port + 1}\n"
            f"http://127.0.0.1:{port}/only-this https://127.0.0.1:{port + 1}\n"
            f"http://rewrite.vitals.test:{port}/old http://127.0.0.1:{port}/\n"
            f"http://rewrite.vitals.test:{port}/secure https://127.0.0.1:{port + 1}/\n"
            f"https://down.vitals.test:{port + 1} http://127.0.0.1:{port} downgrade\n")
        try:
            time.sleep(0.1)
            environment = {"VITALS_PROBE_HDD": str(hdd), "VITALS_UPGRADE_PORT": str(port),
                           "VITALS_UPGRADE_CA": str(directory / "server.pem"), "ASAN_OPTIONS": "detect_leaks=0",
                           "PATH": "/usr/bin:/bin"}
            return subprocess.run([binary], env=environment, timeout=120).returncode
        finally:
            server.kill()
            server.wait()


if __name__ == "__main__":
    sys.exit(main())
