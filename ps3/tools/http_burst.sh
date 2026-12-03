#!/bin/sh
# Runs the burst (tests/http-burst, make http-burst) in RPCS3 against tests/http-burst/server.py, and
# keeps its lines in build/http-burst/<label>.txt:
#   tools/http_burst.sh vitals    vitals' libssl and libhttp (make ssl http): the server's root is only
#                                 in /dev_hdd0/vitals/custom-certs.pem, so each handshake finds it in
#                                 the CA store's bundle
#   tools/http_burst.sh sony      Sony's libssl and libhttp, RPCS3's own: the root is the game's CA
#                                 list instead, as Sony's has no bundle
#   tools/http_burst.sh console   on the PS3 (PS3_HOST, as tools/ps3_comms.py), with whatever libssl and
#                                 libhttp it has (tools/ps3_comms.py install, and a reboot): the server
#                                 listens on this machine's address on the console's network, the burst
#                                 goes to /dev_hdd0/vitals-burst and webMAN MOD starts it
#                                 (tests/http-burst/console.py), the root to the console's
#                                 custom-certs.pem, which is put back as it was after
#   tools/http_burst.sh console sony
#                                 the same with Sony's libssl and libhttp on the console, which they are
#                                 only after tests/http-burst/console.py sony on and a reboot: game.pem
#                                 is the root then, and the server takes the old ciphers
# On the console, VITALS_BURST_SETTINGS="<threads> <libssl's pool in KB> <libhttp's in KB>" changes
# the burst's 8, 512 and 512 (to find where requests get refused); the lines go to
# build/http-burst/console[-sony][-<threads>-<KB>-<KB>][-closed].txt; VITALS_BURST_CLOSED=1 runs no
# server, so that every connection is refused. A console that stops answering once the burst has
# started is reported as frozen (exit 3), and is left as it is: restart it, then
# tests/http-burst/console.py restore
# RPCS3's custom-certs.pem is put back as it was after the run. VITALS_BURST_SSL names another
# vitals libssl (a debug build, make ssl DEBUG=1, whose log has its locks' waits)
set -eu
label=${1:-vitals}
flavour=${2:-}
here=$(cd "$(dirname "$0")/.." && pwd)
out="$here/build/http-burst"
port=18443
elf="$out/http-burst.elf"
[ -f "$elf" ] || { echo "no $elf: make http-burst first" >&2; exit 1; }

# The server's address: 127.0.0.1, or for the console this machine's on the way to it
address=127.0.0.1
tls="$out/tls"
if [ "$label" = console ]; then
	console=$(cd "$here/.." && python3 -I -c 'import sys; sys.path.insert(0, "shared/tools")
import console_ftp; console_ftp.load_env(); print(console_ftp.host("PS3_HOST", "the console"))')
	interface=$(route -n get "$console" | awk '/interface:/ { print $2 }')
	address=$(ipconfig getifaddr "$interface") || { echo "no address on $interface, the way to $console" >&2; exit 1; }
	tls="$out/tls-$address"
fi

# The certificates: a root (RSA 2048, as most servers' are; Sony's libssl has no ECDSA) and the
# server's it signs, valid for the address by IP and by its CN (Sony's check compares the host with
# the CN and DNS names), and an unrelated CA for the game's list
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

if [ "$label" = console ]; then
	# VITALS_BURST_CLOSED=1: no server, so every connection is refused
	server=
	if [ -z "${VITALS_BURST_CLOSED:-}" ]; then
		python3 -I "$here/tests/http-burst/server.py" $port "$tls/server.pem" "$tls/server.key" lan \
			$([ "$flavour" = sony ] && echo legacy) > "$out/server.log" 2>&1 &
		server=$!
	fi
	trap '[ -n "$server" ] && kill $server 2> /dev/null; python3 -I "$here/tests/http-burst/console.py" restore || true' EXIT INT TERM
	python3 -I "$here/tests/http-burst/console.py" put "$tls" "$out/http-burst.fake.self" "$address" $flavour
	settings=${VITALS_BURST_SETTINGS:-}
	if [ -n "$settings" ]; then
		python3 -I "$here/tests/http-burst/console.py" settings $settings
	fi
	python3 -I "$here/tests/http-burst/console.py" run \
		"$out/console${flavour:+-$flavour}$(printf '%s' "$settings" | tr ' ' '-' | sed 's/^./-&/')${VITALS_BURST_CLOSED:+-closed}.txt"
	exit 0
fi

hdd="$HOME/Library/Application Support/rpcs3/dev_hdd0"
mkdir -p "$hdd/vitals-burst" "$hdd/vitals" "$out/kept"
custom="$hdd/vitals/custom-certs.pem"
rm -f "$out/kept/custom-certs.pem"
[ -f "$custom" ] && mv "$custom" "$out/kept/custom-certs.pem"
restore() {
	rm -f "$custom"
	[ -f "$out/kept/custom-certs.pem" ] && mv "$out/kept/custom-certs.pem" "$custom"
	return 0
}
case $label in
vitals)
	cp "$tls/root.pem" "$custom"
	cp "$tls/game.pem" "$hdd/vitals-burst/game.pem"
	;;
sony)
	cp "$tls/root.pem" "$hdd/vitals-burst/game.pem"
	;;
*)
	echo "usage: tools/http_burst.sh [vitals|sony|console]" >&2
	exit 2
	;;
esac

# Sony's libssl only has the old ciphers, which the server allows for it alone
python3 -I "$here/tests/http-burst/server.py" $port "$tls/server.pem" "$tls/server.key" \
	$([ "$label" = sony ] && echo legacy) > "$out/server.log" 2>&1 &
server=$!
trap 'kill $server 2> /dev/null || true; restore' EXIT INT TERM
sleep 1

if [ "$label" = vitals ]; then
	VITALS_HTTP="$here/build/vitals-http/libhttp.fake.sprx" \
		"$here/tools/rpcs3_run.sh" "${VITALS_BURST_SSL:-$here/build/vitals-ssl/libssl.fake.sprx}" "$elf" 90
else
	# A copy: rpcs3_run.sh puts the module it's given over RPCS3's own, and back after
	cp "$HOME/Library/Application Support/rpcs3/dev_flash/sys/external/libssl.sprx" "$out/sony-libssl.sprx"
	"$here/tools/rpcs3_run.sh" "$out/sony-libssl.sprx" "$elf" 90
fi | sed -n 's/^ *burst: //p' > "$out/$label.txt"
cat "$out/$label.txt"
grep -q '^done$' "$out/$label.txt" || { echo "the burst didn't finish (RPCS3's log: ~/Library/Caches/rpcs3/RPCS3.log)" >&2; exit 1; }
