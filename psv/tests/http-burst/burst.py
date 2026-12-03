"""The burst's Vita side, for tools/http_burst.sh: the same steps in Vita3K (its fs folder, on this
machine) or on a Vita (over VitaShell's FTP server, as tools/vita_comms.py):
    burst.py vita3k|vita put <tls folder> <server address> [sony]
                    ux0:data/vitals-burst/: server.txt (the server's address), game.pem (the unrelated
                    CA); the root added to ux0:data/vitals/custom-certs.pem, which is kept in
                    build/http-burst/kept/ first. With sony, game.pem is the root instead, as Sony's
                    libssl trusts no custom-certs.pem, and custom-certs.pem stays as it is
    burst.py vita3k|vita settings <threads> <libssl's pool in KB> <libhttp's in KB> [keep-alive 0|1] | none
                    ux0:data/vitals-burst/settings.txt, which the burst reads in place of its own (8,
                    512, 512)
    burst.py vita3k run <vpk> <out>
                    Vita3K installs the VPK and runs it in a plain window that closes with it; then
                    burst.txt is copied to <out>
    burst.py vita run <out>
                    waits for the burst, which is started by hand (its bubble, vitals burst), to write
                    its last line, then copies burst.txt to <out>
    burst.py vita upload <vpk>
                    the VPK as ux0:data/vitals-burst/vitals-burst.vpk, for VitaShell to install
    burst.py vita sony on|off
                    the Options' tls.off and http.off in ux0:data/vitals/flags, so that games get Sony's
                    libssl and libhttp, or takes them out again
    burst.py vita3k|vita restore
                    custom-certs.pem as it was, ux0:data/vitals-burst/ gone (the VPK too)
Vita3K's folder is VITA3K_FS, else macOS's default (~/Library/Application Support/Vita3K/Vita3K/fs);
its program VITA3K, else /Applications/Vita3K.app/Contents/MacOS/Vita3K"""
import ftplib
import io
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "..", "shared", "tools"))
import console_ftp  # noqa: E402

FOLDER = "ux0:data/vitals-burst"
CUSTOM = "ux0:data/vitals/custom-certs.pem"
SWITCHES = ("ux0:data/vitals/flags/tls.off", "ux0:data/vitals/flags/http.off")
KEPT = os.path.join(ROOT, "build", "http-burst", "kept")
TITLE = "VTLB00001"
NAMES = ("server.txt", "game.pem", "burst.txt", "settings.txt", "vitals-burst.vpk")


class Vita3K:
    """Vita3K's fs folder: ux0:data/x is <fs>/ux0/data/x"""

    name = "vita3k"

    def __init__(self):
        self.root = os.environ.get("VITA3K_FS") or os.path.expanduser(
            "~/Library/Application Support/Vita3K/Vita3K/fs")
        if not os.path.isdir(os.path.join(self.root, "ux0")):
            sys.exit(f"{self.root}: no Vita3K folder there (VITA3K_FS names another)")

    def local(self, path):
        device, rest = path.split(":", 1)
        return os.path.join(self.root, device, rest)

    def read(self, path):
        try:
            with open(self.local(path), "rb") as file:
                return file.read()
        except FileNotFoundError:
            return None

    def write(self, path, data):
        os.makedirs(os.path.dirname(self.local(path)), exist_ok=True)
        with open(self.local(path), "wb") as file:
            file.write(data)

    def delete(self, path):
        try:
            os.remove(self.local(path))
        except FileNotFoundError:
            pass

    def remove_folder(self, path):
        try:
            os.rmdir(self.local(path))
        except OSError:
            pass

    def close(self):
        pass


class Vita:
    """A Vita through VitaShell's FTP server: ux0:data/x is /ux0:/data/x, each command in its folder"""

    name = "vita"

    def __init__(self):
        console_ftp.load_env()
        self.ftp = console_ftp.connect(console_ftp.host("VITA_HOST", "the Vita"), int(os.environ.get("VITA_PORT", "1337")),
                                       "is VitaShell's FTP server on? SELECT in VitaShell starts it")

    @staticmethod
    def remote(path):
        device, rest = path.split(":", 1)
        return f"/{device}:/{rest}"

    def enter(self, path):
        folder, name = self.remote(path).rsplit("/", 1)
        self.ftp.cwd(folder)
        return name

    def read(self, path):
        data = io.BytesIO()
        try:
            self.ftp.retrbinary("RETR " + self.enter(path), data.write)
        except ftplib.error_perm:
            return None
        return data.getvalue()

    def write(self, path, data):
        console_ftp.make_directory(self.ftp, self.remote(path).rsplit("/", 1)[0])
        self.ftp.storbinary("STOR " + self.enter(path), io.BytesIO(data))

    # VitaShell's server answers a delete with 226, not 250, which ftplib takes for an error
    def delete(self, path):
        try:
            self.ftp.delete(self.enter(path))
        except (ftplib.error_perm, ftplib.error_reply):
            pass

    def remove_folder(self, path):
        folder, name = self.remote(path).rsplit("/", 1)
        try:
            self.ftp.cwd(folder)
            self.ftp.rmd(name)
        except (ftplib.error_perm, ftplib.error_reply):
            pass

    def close(self):
        try:
            self.ftp.quit()
        except ftplib.all_errors + (AttributeError,):
            pass  # closed already: quit leaves no socket for a second one


def kept(place):
    return os.path.join(KEPT, f"{place.name}-custom-certs.pem"), os.path.join(KEPT, f"{place.name}-custom-certs.none")


def put(place, tls, address, flavour=""):
    with open(os.path.join(tls, "root.pem" if flavour == "sony" else "game.pem"), "rb") as file:
        game = file.read()
    place.delete(FOLDER + "/burst.txt")
    place.write(FOLDER + "/server.txt", address.encode() + b"\n")
    place.write(FOLDER + "/game.pem", game)
    if flavour == "sony":
        print(f"{FOLDER}: server.txt ({address}), game.pem (the root)")
        return
    os.makedirs(KEPT, exist_ok=True)
    keep, none = kept(place)
    if os.path.exists(keep) or os.path.exists(none):
        sys.exit(f"{KEPT} still holds {place.name}'s custom-certs.pem from a run that wasn't restored: "
                 f"burst.py {place.name} restore first")
    custom = place.read(CUSTOM)
    if custom is None:
        open(none, "w").close()
        custom = b""
    else:
        with open(keep, "wb") as file:
            file.write(custom)
    with open(os.path.join(tls, "root.pem"), "rb") as file:
        root = file.read()
    place.write(CUSTOM, custom + (b"" if custom.endswith(b"\n") or not custom else b"\n") + root)
    print(f"{FOLDER}: server.txt ({address}), game.pem; {CUSTOM}: the root added")


def settings(place, values):
    if values == ["none"]:
        place.delete(FOLDER + "/settings.txt")
    else:
        place.write(FOLDER + "/settings.txt", " ".join(values).encode() + b"\n")
    print(f"{FOLDER}/settings.txt: {' '.join(values)}")


def sony(place, on):
    if on:
        for switch in SWITCHES:
            if place.read(switch) is not None:
                sys.exit(f"{switch} is there already: it's the Vita's own, take it out in the app's Options if it should go")
        for switch in SWITCHES:
            place.write(switch, b"")
    else:
        for switch in SWITCHES:
            place.delete(switch)
    print(f"{', '.join(SWITCHES)}: {'there' if on else 'gone'}")


def finished(text):
    lines = (text or b"").decode(errors="replace").splitlines()
    return bool(lines) and (lines[-1] == "done" or lines[-1].startswith("no "))


def save(text, out):
    with open(out, "wb") as file:
        file.write(text or b"")
    sys.stdout.write((text or b"").decode(errors="replace"))
    if (text or b"").decode(errors="replace").splitlines()[-1:] != ["done"]:
        sys.exit("the burst didn't finish")


def run_vita3k(place, vpk, out):
    program = os.environ.get("VITA3K", "/Applications/Vita3K.app/Contents/MacOS/Vita3K")
    place.delete(FOLDER + "/burst.txt")
    log = os.path.join(os.path.dirname(out), "vita3k.log")
    # Vita3K's window stays open once the app has exited: it's closed when burst.txt ends
    with open(log, "wb") as output:
        vita3k = subprocess.Popen([program, "--frontend", "sdl", vpk], stdout=output, stderr=subprocess.STDOUT)
        started = time.monotonic()
        while vita3k.poll() is None and not finished(place.read(FOLDER + "/burst.txt")):
            if time.monotonic() - started > 600:
                print(f"the burst didn't end within 10 minutes (Vita3K's output: {log})")
                break
            time.sleep(1)
        if vita3k.poll() is None:
            time.sleep(2)
            vita3k.terminate()
            try:
                vita3k.wait(timeout=20)
            except subprocess.TimeoutExpired:
                vita3k.kill()
    save(place.read(FOLDER + "/burst.txt"), out)


def run_vita(place, out):
    place.delete(FOLDER + "/burst.txt")
    place.close()
    print("Start the burst on the Vita now: its bubble, vitals burst", flush=True)
    started = time.monotonic()
    text = None
    while time.monotonic() - started < 900:
        time.sleep(5)
        try:
            place = Vita()
            text = place.read(FOLDER + "/burst.txt")
            place.close()
        except (ftplib.all_errors + (SystemExit,)):
            # VitaShell's FTP server stops while another app runs: back when the burst ends
            continue
        if finished(text):
            break
    save(text, out)


def upload(place, vpk):
    with open(vpk, "rb") as file:
        place.write(FOLDER + "/vitals-burst.vpk", file.read())
    print(f"{vpk} -> {FOLDER}/vitals-burst.vpk: install it with VitaShell (Cross, then Install)")


def restore(place):
    keep, none = kept(place)
    if os.path.exists(keep):
        with open(keep, "rb") as file:
            place.write(CUSTOM, file.read())
        os.remove(keep)
        print(f"{CUSTOM}: as it was")
    elif os.path.exists(none):
        place.delete(CUSTOM)
        os.remove(none)
        print(f"{CUSTOM}: deleted, as there was none")
    for name in NAMES:
        place.delete(f"{FOLDER}/{name}")
    place.remove_folder(FOLDER)
    print(f"{FOLDER}: gone")


def main():
    arguments = sys.argv[1:]
    if len(arguments) < 2 or arguments[0] not in ("vita3k", "vita"):
        sys.exit(__doc__)
    where, command, rest = arguments[0], arguments[1], arguments[2:]
    valid = (command == "put" and len(rest) in (2, 3) and rest[2:] in ([], ["sony"])
             or command == "settings" and (rest == ["none"] or len(rest) in (3, 4) and all(v.isdigit() for v in rest))
             or command == "run" and len(rest) == (2 if where == "vita3k" else 1)
             or command == "restore" and not rest
             or where == "vita" and command == "upload" and len(rest) == 1
             or where == "vita" and command == "sony" and rest in (["on"], ["off"]))
    if not valid:
        sys.exit(__doc__)
    place = Vita3K() if where == "vita3k" else Vita()
    try:
        if command == "put":
            put(place, *rest)
        elif command == "settings":
            settings(place, rest)
        elif command == "run":
            if where == "vita3k":
                run_vita3k(place, *rest)
            else:
                run_vita(place, *rest)
        elif command == "upload":
            upload(place, *rest)
        elif command == "sony":
            sony(place, rest[0] == "on")
        else:
            restore(place)
    finally:
        place.close()


if __name__ == "__main__":
    main()
