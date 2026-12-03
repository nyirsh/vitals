"""The burst's console side, for tools/http_burst.sh console, over FTP as tools/ps3_comms.py does:
    console.py put <tls folder> <self> <server address> [sony]
                    /dev_hdd0/vitals-burst/: the burst, server.txt (the server's address), game.pem (the
                    unrelated CA); the root added to /dev_hdd0/vitals/custom-certs.pem, which is kept in
                    build/http-burst/kept/ first. With sony, game.pem is the root instead, as Sony's
                    libssl has no bundle, and custom-certs.pem stays as it is
    console.py sony on|off
                    puts tls.off and http.off in /dev_hdd0/vitals/flags, so that Sony's libssl and libhttp
                    stay from the next boot, or takes them out again
    console.py settings <threads> <libssl's pool in KB> <libhttp's in KB> [keep-alive 0|1] | none
                    /dev_hdd0/vitals-burst/settings.txt, which the burst reads in place of its own (8,
                    512, 512)
    console.py run <out>
                    starts the burst through webMAN MOD (/play.ps3<path>), or asks for it to be started by
                    hand, then waits for its last line and copies burst.txt to <out>
    console.py restore
                    custom-certs.pem as it was, /dev_hdd0/vitals-burst/ gone"""
import ftplib
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ps3_comms  # noqa: E402

FOLDER = "/dev_hdd0/vitals-burst"
SELF = FOLDER + "/http-burst.self"
CUSTOM = "/dev_hdd0/vitals/custom-certs.pem"
KEPT = os.path.join(ROOT, "build", "http-burst", "kept")
KEPT_CUSTOM = os.path.join(KEPT, "console-custom-certs.pem")
NONE = os.path.join(KEPT, "console-custom-certs.none")


SWITCHES = ("/dev_hdd0/vitals/flags/tls.off", "/dev_hdd0/vitals/flags/http.off")


def sony(ftp, on):
    if on:
        ps3_comms.make_directory(ftp, "/dev_hdd0/vitals/flags")
        for switch in SWITCHES:
            if ps3_comms.read(ftp, switch) is not None:
                sys.exit(f"{switch} is there already: it's the console's own, take it out by hand if it should go")
        for switch in SWITCHES:
            ps3_comms.write(ftp, switch, b"")
    else:
        for switch in SWITCHES:
            ps3_comms.delete(ftp, switch)
    print(f"{', '.join(SWITCHES)}: {'there' if on else 'gone'}; a reboot applies it")


def settings(ftp, values):
    if values == ["none"]:
        ps3_comms.delete(ftp, FOLDER + "/settings.txt")
    else:
        ps3_comms.write(ftp, FOLDER + "/settings.txt", " ".join(values).encode() + b"\n")
    print(f"{FOLDER}/settings.txt: {' '.join(values)}")


def put(ftp, tls, burst, address, label=""):
    os.makedirs(KEPT, exist_ok=True)
    if label == "sony":
        ps3_comms.make_directory(ftp, FOLDER)
        ps3_comms.delete(ftp, FOLDER + "/burst.txt")
        ps3_comms.write(ftp, FOLDER + "/server.txt", address.encode() + b"\n")
        with open(os.path.join(tls, "root.pem"), "rb") as file:
            ps3_comms.write(ftp, FOLDER + "/game.pem", file.read())
        with open(burst, "rb") as file:
            ps3_comms.write(ftp, SELF, file.read())
        print(f"{FOLDER}: the burst, server.txt ({address}), game.pem (the root)")
        return
    if os.path.exists(KEPT_CUSTOM) or os.path.exists(NONE):
        sys.exit(f"{KEPT} still holds the console's custom-certs.pem from a run that wasn't restored: "
                 "console.py restore first")
    custom = ps3_comms.read(ftp, CUSTOM)
    if custom is None:
        open(NONE, "w").close()
        custom = b""
    else:
        with open(KEPT_CUSTOM, "wb") as file:
            file.write(custom)
    with open(os.path.join(tls, "root.pem"), "rb") as file:
        root = file.read()
    ps3_comms.make_directory(ftp, "/dev_hdd0/vitals")
    ps3_comms.write(ftp, CUSTOM, custom + (b"" if custom.endswith(b"\n") or not custom else b"\n") + root)
    ps3_comms.make_directory(ftp, FOLDER)
    ps3_comms.delete(ftp, FOLDER + "/burst.txt")
    ps3_comms.write(ftp, FOLDER + "/server.txt", address.encode() + b"\n")
    with open(os.path.join(tls, "game.pem"), "rb") as file:
        ps3_comms.write(ftp, FOLDER + "/game.pem", file.read())
    with open(burst, "rb") as file:
        ps3_comms.write(ftp, SELF, file.read())
    print(f"{FOLDER}: the burst, server.txt ({address}), game.pem; {CUSTOM}: the root added")


def run(out):
    url = (f"http://{ps3_comms.host()}:{os.environ.get('PS3_HTTP_PORT', '80')}/play.ps3"
           + urllib.parse.quote(SELF))

    def start():
        try:
            urllib.request.urlopen(url, timeout=15).read()
            print(f"{url}: asked webMAN MOD to start it", flush=True)
        except (urllib.error.URLError, OSError) as error:
            print(f"{url}: {error}", flush=True)

    # webMAN MOD drops the request while the console is still on its way back to the XMB from the
    # last run, so it's asked again every 30 seconds until the burst has started, 4 times at most
    start()
    asks = 1
    started = asked = answered = time.monotonic()
    text = b""
    frozen = False
    while time.monotonic() - started < 600:
        time.sleep(5)
        try:
            ftp = ps3_comms.connect()
            text = ps3_comms.read(ftp, FOLDER + "/burst.txt")
            ftp.quit()
            answered = time.monotonic()
        except ftplib.all_errors + (SystemExit,):
            # Busy starting it, or, when it has been silent for 90 seconds after the burst started,
            # frozen: what burst.txt had by then is kept
            if text and time.monotonic() - answered > 90:
                frozen = True
                break
            continue
        if text is None and time.monotonic() - asked > 30:
            asked = time.monotonic()
            asks += 1
            if asks <= 4:
                start()
            elif asks == 5:
                print(f"It hasn't started: start {SELF} by hand (webMAN MOD's file manager, or multiMAN)",
                      flush=True)
        text = text or b""
        lines = text.decode(errors="replace").splitlines()
        if lines and (lines[-1] == "done" or lines[-1].startswith("no ")):
            break
    with open(out, "wb") as file:
        file.write(text)
    sys.stdout.write(text.decode(errors="replace"))
    if frozen:
        print("FROZEN: the console stopped answering after the burst started", flush=True)
        sys.exit(3)
    if not text.decode(errors="replace").splitlines()[-1:] == ["done"]:
        sys.exit("the burst didn't finish")


def restore(ftp):
    if os.path.exists(KEPT_CUSTOM):
        with open(KEPT_CUSTOM, "rb") as file:
            ps3_comms.write(ftp, CUSTOM, file.read())
        os.remove(KEPT_CUSTOM)
        print(f"{CUSTOM}: as it was")
    elif os.path.exists(NONE):
        ps3_comms.delete(ftp, CUSTOM)
        os.remove(NONE)
        print(f"{CUSTOM}: deleted, as there was none")
    for name in ("http-burst.self", "server.txt", "game.pem", "burst.txt", "settings.txt"):
        ps3_comms.delete(ftp, f"{FOLDER}/{name}")
    try:
        ftp.rmd(FOLDER)
    except ftplib.error_perm:
        pass
    print(f"{FOLDER}: gone")


def main():
    ps3_comms.load_env()
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "run" and len(sys.argv) == 3:
        run(sys.argv[2])
        return
    if not (command == "put" and len(sys.argv) in (5, 6) and sys.argv[5:] in ([], ["sony"])
            or command == "restore" and len(sys.argv) == 2
            or command == "sony" and sys.argv[2:] in (["on"], ["off"])
            or command == "settings" and (sys.argv[2:] == ["none"]
                                          or len(sys.argv) in (5, 6) and all(v.isdigit() for v in sys.argv[2:]))):
        sys.exit(__doc__)
    ftp = ps3_comms.connect()
    try:
        if command == "put":
            put(ftp, *sys.argv[2:])
        elif command == "settings":
            settings(ftp, sys.argv[2:])
        elif command == "sony":
            sony(ftp, sys.argv[2] == "on")
        else:
            restore(ftp)
    finally:
        ftp.quit()


if __name__ == "__main__":
    main()
