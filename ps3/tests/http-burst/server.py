"""The burst's HTTPS server (tools/http_burst.sh): GET of anything answers "hello world", then closes
when the request said "Connection: close" (the burst with keep-alive off), and otherwise waits for
the next request on the same connection (keep-alive on: libhttp reuses it).
Each connection is taken on a thread of its own, its handshake included, so the server never makes
the burst's handshakes wait on each other:
    server.py <port> <certificate> <key> [legacy] [lan]
legacy also takes what Sony's libssl offers: TLS 1.0 up, and the old ciphers; lan listens on every
address, for a console on the network, instead of 127.0.0.1 alone"""
import socket
import ssl
import sys
import threading

BODY = b"hello world"


def answer(connection, context):
    try:
        with context.wrap_socket(connection, server_side=True) as tls:
            pending = b""
            while True:
                while b"\r\n\r\n" not in pending:
                    data = tls.recv(4096)
                    if not data:
                        return
                    pending += data
                head, pending = pending.split(b"\r\n\r\n", 1)
                closing = b"connection: close" in head.lower()
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                            b"Connection: %s\r\n\r\n%s" % (len(BODY), b"close" if closing else b"keep-alive", BODY))
                if closing:
                    return
    except (ssl.SSLError, OSError):
        pass


def main():
    port, certificate, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    if "legacy" in sys.argv[4:]:
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0" if "lan" in sys.argv[4:] else "127.0.0.1", port))
    listener.listen(128)
    print("ready", flush=True)
    while True:
        connection, _ = listener.accept()
        # As web servers set it on connections they keep: else Nagle holds the response back until
        # the TLS 1.3 session tickets sent before it are acknowledged, which a console delays by
        # ~200 ms; with keep-alive off the close after the response sends it at once anyway
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=answer, args=(connection, context), daemon=True).start()


if __name__ == "__main__":
    main()
