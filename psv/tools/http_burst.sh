#!/bin/sh
# Runs the burst (tests/http-burst, make http-burst) against the PS3's burst server
# (../ps3/tests/http-burst/server.py) and keeps its lines in build/http-burst/<label>.txt:
#   tools/http_burst.sh vita3k    in Vita3K, with vitals' libssl and libhttp: installed in Vita3K for the
#                                 run with ../vita3k's installer (make -C ../vita3k first), and taken out
#                                 again after unless they were there before. The server listens on
#                                 127.0.0.1, Vita3K's sockets being this machine's
#   tools/http_burst.sh vita      on the Vita (VITA_HOST, as tools/vita_comms.py), with whatever libssl and
#                                 libhttp it has: the server listens on this machine's address on the
#                                 Vita's network, and the burst is started by hand. It has to be
#                                 installed first: tests/http-burst/burst.py vita upload
#                                 build/http-burst/vitals-burst.vpk, then VitaShell installs it
#   tools/http_burst.sh vita sony
#                                 the same with Sony's libssl and libhttp, which games get while the
#                                 Options' tls.off and http.off are there (burst.py vita sony on, and
#                                 off after): game.pem is the root then, and the server takes the old
#                                 ciphers
# VITALS_BURST_SETTINGS="<threads> <libssl's pool in KB> <libhttp's in KB>" changes the burst's 8,
# 512 and 512; the lines go to build/http-burst/<label>[-sony][-<threads>-<KB>-<KB>][-closed].txt;
# VITALS_BURST_CLOSED=1 runs no server, so that every connection is refused. The certificates and
# the server are the PS3's burst's; custom-certs.pem is put back as it was after the run
set -eu
label=${1:-vita3k}
flavour=${2:-}
here=$(cd "$(dirname "$0")/.." && pwd)
out="$here/build/http-burst"
port=18443
vpk="$out/vitals-burst.vpk"
burst="python3 -I $here/tests/http-burst/burst.py"
server_py="$here/../ps3/tests/http-burst/server.py"
installer="$here/../vita3k/build/vita3k-macos-install.sh"
case $label/$flavour in
vita3k/ | vita/ | vita/sony) ;;
*)
	echo "usage: tools/http_burst.sh vita3k | vita [sony]" >&2
	exit 2
	;;
esac
[ -f "$vpk" ] || { echo "no $vpk: make http-burst first" >&2; exit 1; }

# The server's address: 127.0.0.1 for Vita3K, else this machine's on the way to the Vita
address=127.0.0.1
if [ "$label" = vita ]; then
	vita=$(cd "$here/.." && python3 -I -c 'import sys; sys.path.insert(0, "shared/tools")
import console_ftp; console_ftp.load_env(); print(console_ftp.host("VITA_HOST", "the Vita"))')
	interface=$(route -n get "$vita" | awk '/interface:/ { print $2 }')
	address=$(ipconfig getifaddr "$interface") || { echo "no address on $interface, the way to $vita" >&2; exit 1; }
fi
tls="$out/tls-$address"

# The certificates, as the PS3's burst makes them: a root (RSA 2048) and the server's it signs, valid
# for the address by IP and by its CN, and an unrelated CA for the game's list
if [ ! -f "$tls/game.pem" ]; then
	mkdir -p "$tls"
	(
		cd "$tls"
		ec="-newkey rsa:2048 -nodes"
		openssl req -x509 $ec -sha256 -days 3650 -subj "/O=vitals burst/CN=vitals burst root" \
			-addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
			-keyout root.key -out root.pem 2> /dev/null
		openssl req $ec -subj "/O=vitals burst/CN=$address" -keyout server.key -out server.csr 2> /dev/null
		printf 'subjectAltName=IP:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$address" > server.ext
		openssl x509 -req -in server.csr -CA root.pem -CAkey root.key -CAcreateserial -sha256 -days 3650 \
			-extfile server.ext -out server.pem 2> /dev/null
		openssl req -x509 $ec -sha256 -days 3650 -subj "/O=vitals burst/CN=vitals burst game CA" \
			-addext "basicConstraints=critical,CA:TRUE" -keyout game.key -out game.pem 2> /dev/null
	)
fi

# vitals in Vita3K for the run, unless it's there already
installed=
if [ "$label" = vita3k ]; then
	[ -f "$installer" ] || { echo "no $installer: make -C ../vita3k first" >&2; exit 1; }
	if bash "$installer" status 2> /dev/null | grep "^vitals: not installed" > /dev/null; then
		bash "$installer" install > "$out/vita3k-install.log" 2>&1 || { cat "$out/vita3k-install.log" >&2; exit 1; }
		installed=1
	fi
fi

server=
cleanup() {
	[ -n "$server" ] && kill $server 2> /dev/null
	$burst "$label" restore || true
	[ -n "$installed" ] && bash "$installer" uninstall > "$out/vita3k-uninstall.log" 2>&1
	return 0
}
trap cleanup EXIT INT TERM
if [ -z "${VITALS_BURST_CLOSED:-}" ]; then
	python3 -I "$server_py" $port "$tls/server.pem" "$tls/server.key" \
		$([ "$label" = vita ] && echo lan) $([ "$flavour" = sony ] && echo legacy) > "$out/server.log" 2>&1 &
	server=$!
fi
$burst "$label" put "$tls" "$address" $flavour
settings=${VITALS_BURST_SETTINGS:-}
if [ -n "$settings" ]; then
	$burst "$label" settings $settings
fi
result="$out/$label${flavour:+-$flavour}$(printf '%s' "$settings" | tr ' ' '-' | sed 's/^./-&/')${VITALS_BURST_CLOSED:+-closed}.txt"
if [ "$label" = vita3k ]; then
	$burst vita3k run "$vpk" "$result"
else
	$burst vita run "$result"
fi
