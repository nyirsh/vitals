#!/usr/bin/env bash
# vitals @VERSION@ for Vita3K, on macOS and Linux: modern TLS (1.2 and 1.3) and host redirects for the
# games Vita3K runs, by putting vitals' libssl and libhttp in Vita3K's vs0 in place of Sony's, which it
# keeps to put back. Everything it installs is inside this file.
#
#   bash @NAME@                    the menu
#   bash @NAME@ install|uninstall|status|certificates [--vita3k <folder>]
#
# Vita3K's folder, the one with vs0 and ux0 in it, is found from its config.yml (macOS:
# ~/Library/Application Support/Vita3K/Vita3K; Linux: ~/.config/Vita3K), or given with --vita3k.
# Made by vita3k/make_installers.py from vita3k/install.sh: edit that, not a generated copy
set -u

VERSION="@VERSION@"
MOZILLA_URL="https://curl.se/ca/cacert.pem"

FS=""
CONFIG=""
PAYLOAD=""

# ---- output ----

say() { printf '%s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; return 1; }
pause() { [ -t 0 ] && { printf '\nPress Enter to go back to the menu...'; read -r _; }; return 0; }

# ---- Vita3K's folders ----

is_fs_dir() { [ -d "$1/vs0" ] && [ -d "$1/ux0" ]; }

config_candidates() {
	case "$(uname -s)" in
	Darwin) printf '%s\n' "$HOME/Library/Application Support/Vita3K/Vita3K/config.yml" ;;
	*)
		printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/Vita3K/config.yml" \
			"$HOME/.var/app/org.vita3k.Vita3K/config/Vita3K/config.yml"
		;;
	esac
}

fs_candidates() {
	case "$(uname -s)" in
	Darwin) printf '%s\n' "$HOME/Library/Application Support/Vita3K/Vita3K/fs" "$HOME/Library/Application Support/Vita3K/Vita3K" ;;
	*) printf '%s\n' "${XDG_DATA_HOME:-$HOME/.local/share}/Vita3K/Vita3K" ;;
	esac
}

# A top-level "key: value" of Vita3K's config.yml, unquoted
config_value() {
	[ -f "$CONFIG" ] || return 0
	awk -v key="$1" 'index($0, key ":") == 1 {
		value = substr($0, length(key) + 2); sub(/^[ \t]+/, "", value); sub(/[ \t\r]+$/, "", value)
		if (value ~ /^".*"$/ || value ~ /^'"'"'.*'"'"'$/) value = substr(value, 2, length(value) - 2)
		print value; exit }' "$CONFIG"
}

# config.yml's lle-modules list, one name a line
config_lle_modules() {
	[ -f "$CONFIG" ] || return 0
	awk '/^lle-modules:/ { inside = 1; next } inside && /^[^ \t-]/ { exit }
		inside { line = $0; sub(/^[ \t]*-[ \t]*/, "", line); gsub(/["'"'"'\r]/, "", line); if (line != "" && line != "[]") print line }' "$CONFIG"
}

find_vita3k() {
	local given=$1 file dir
	while IFS= read -r file; do
		if [ -f "$file" ]; then CONFIG=$file; break; fi
	done <<EOF
$(config_candidates)
EOF
	if [ -n "$given" ]; then
		is_fs_dir "$given" || { fail "$given isn't Vita3K's folder (no vs0 and ux0 in it)"; return 1; }
		FS=${given%/}
		return 0
	fi
	dir=$(config_value pref-path)
	if [ -n "$dir" ] && is_fs_dir "${dir%/}"; then FS=${dir%/}; return 0; fi
	while IFS= read -r dir; do
		if is_fs_dir "$dir"; then FS=$dir; return 0; fi
	done <<EOF
$(fs_candidates)
EOF
	while [ -z "$FS" ]; do
		[ -t 0 ] || { fail "Vita3K's folder wasn't found: give it with --vita3k <folder>"; return 1; }
		say "Vita3K's folder wasn't found. Type its path (the one with vs0 and ux0 in it: Vita3K's"
		printf 'Settings, Emulator, Emulated System Storage Folder), or leave it empty to quit: '
		read -r dir
		[ -n "$dir" ] || return 1
		dir=${dir/#\~/$HOME}
		if is_fs_dir "$dir"; then FS=${dir%/}; else say "That isn't Vita3K's folder."; fi
	done
}

# The emulator's own executable (this script's name has "vita3k" in it too)
vita3k_running() {
	case "$(uname -s)" in
	Darwin) pgrep -f 'Vita3K.app/Contents/MacOS/Vita3K' >/dev/null 2>&1 ;;
	*) pgrep -x Vita3K >/dev/null 2>&1 || pgrep -f 'Vita3K.*\.AppImage' >/dev/null 2>&1 ;;
	esac
}

# Vita3K loads the firmware's libssl and libhttp in its Automatic modes (0, 1); in Manual (2) only
# when its list has them
modules_skipped() {
	local mode
	mode=$(config_value modules-mode)
	[ "$mode" = 2 ] || return 1
	config_lle_modules | grep -qx libssl && config_lle_modules | grep -qx libhttp && return 1
	return 0
}

modules_note() {
	modules_skipped && say "Note: Vita3K's modules mode is Manual without libssl and libhttp: add both to its list (Settings, Core), or vitals isn't used"
	return 0
}

# ---- what this file carries ----

payload() {
	[ -n "$PAYLOAD" ] && return 0
	PAYLOAD=$(mktemp -d "${TMPDIR:-/tmp}/vitals-vita3k.XXXXXX") || return 1
	local decode="base64 -d"
	printf 'YQ==' | base64 -d >/dev/null 2>&1 || decode="base64 -D"
	awk 'found { print } /^__VITALS_PAYLOAD__$/ { found = 1 }' "$0" | $decode | tar -xzf - -C "$PAYLOAD" ||
		{ fail "this file's own files can't be read: download it again"; return 1; }
}

cleanup() { [ -n "$PAYLOAD" ] && [ -d "$PAYLOAD" ] && rm -rf -- "$PAYLOAD"; }
trap cleanup EXIT

# ---- vitals' files in Vita3K ----

vitals_dir() { printf '%s/ux0/data/vitals' "$FS"; }
system_dir() { printf '%s/ux0/data/vitals/system' "$FS"; }
flags_dir() { printf '%s/ux0/data/vitals/flags' "$FS"; }
external() { printf '%s/vs0/sys/external/%s' "$FS" "$1"; }

# vitals' builds are fake-signed SELFs (0x00C0 at offset 8), Sony's never are
is_vitals_module() { [ -f "$1" ] && [ "$(od -An -tx1 -j8 -N2 "$1" | tr -d ' \n')" = "c000" ]; }

installed_version() {
	local file
	file="$(system_dir)/installed.txt"
	[ -f "$file" ] && sed -n 's/^version=//p' "$file" | head -n 1
}

debug_level() {
	if [ -f "$(flags_dir)/debug.2" ]; then echo 2; elif [ -f "$(flags_dir)/debug.1" ]; then echo 1; else echo 0; fi
}

level_name() { case $1 in 1) echo "Basic debug" ;; 2) echo "Full debug" ;; *) echo "Off" ;; esac; }

build_name() { if [ "$2" = 0 ]; then echo "$1${3:-}.suprx"; else echo "$1${3:-}-debug$2.suprx"; fi; }

# libssl's crypto, as the app's flags/crypto.full and crypto.pq: its builds' suffix ("", -pq, -full,
# -full-pq, before the debug level's) and its name
crypto_suffix() {
	local suffix=""
	[ -f "$(flags_dir)/crypto.full" ] && suffix="-full"
	[ -f "$(flags_dir)/crypto.pq" ] && suffix="$suffix-pq"
	echo "$suffix"
}
crypto_name() { if [ -f "$(flags_dir)/crypto.full" ]; then echo "Full"; else echo "Lite"; fi; }
exchange_name() { if [ -f "$(flags_dir)/crypto.pq" ]; then echo "Post-quantum"; else echo "Classic"; fi; }

flag() { [ -f "$(flags_dir)/$1" ]; }

set_flag() {
	mkdir -p "$(flags_dir)" || return 1
	if [ "$2" = 1 ]; then : >"$(flags_dir)/$1"; else rm -f -- "$(flags_dir)/$1"; fi
}

# A copy that's never left half-written
put() {
	cp -- "$1" "$2.vitals-new" && mv -f -- "$2.vitals-new" "$2" || { rm -f -- "$2.vitals-new"; fail "can't write $2"; }
}

# Sony's libssl and libhttp, kept in system/sony before vitals' first take their place
keep_sony() {
	local name kept current
	mkdir -p "$(system_dir)/sony" || return 1
	for name in libssl.suprx libhttp.suprx; do
		kept="$(system_dir)/sony/$name"
		current=$(external "$name")
		[ -f "$kept" ] && continue
		[ -f "$current" ] || { fail "Vita3K has no $name: install the firmware in Vita3K first"; return 1; }
		if is_vitals_module "$current"; then
			fail "Vita3K's $name is already vitals' and Sony's isn't kept: reinstall the firmware in Vita3K, then vitals"
			return 1
		fi
		cp -- "$current" "$kept" || { fail "can't keep Sony's $name"; return 1; }
		say "Kept Sony's $name"
	done
}

# vs0 as the Options say: vitals' libssl unless TLS is off, vitals' libhttp unless HTTP is off
apply() {
	local tls_from="$(system_dir)/libssl.suprx" http_from="$(system_dir)/libhttp.suprx"
	flag tls.off && tls_from="$(system_dir)/sony/libssl.suprx"
	flag http.off && http_from="$(system_dir)/sony/libhttp.suprx"
	put "$tls_from" "$(external libssl.suprx)" && put "$http_from" "$(external libhttp.suprx)"
}

copy_builds() {
	local level=$1
	payload || return 1
	mkdir -p "$(system_dir)" "$(flags_dir)" || return 1
	put "$PAYLOAD/$(build_name libssl "$level" "$(crypto_suffix)")" "$(system_dir)/libssl.suprx" &&
		put "$PAYLOAD/$(build_name libhttp "$level")" "$(system_dir)/libhttp.suprx" || return 1
	rm -f -- "$(flags_dir)/debug.1" "$(flags_dir)/debug.2"
	[ "$level" = 0 ] || : >"$(flags_dir)/debug.$level"
	say "Debug output: $(level_name "$level")"
	say "Crypto: $(crypto_name), key exchange: $(exchange_name)"
}

# libssl's crypto (crypto.full) or key exchange (crypto.pq) switched, and the build changed when vitals
# is installed
switch_crypto() {
	if [ -n "$(installed_version)" ] && vita3k_running; then fail "Vita3K is running: close it first"; return 1; fi
	if flag "$1"; then set_flag "$1" 0; else set_flag "$1" 1; fi || return 1
	[ -z "$(installed_version)" ] || { copy_builds "$(debug_level)" && apply; }
}

# Mozilla's bundle ($1) without the certificates Sony's list ($3) has, into $2: the apps'
# store_certs.c, on whole certificate blocks matched by their base64
store_mozilla() {
	awk -v sonyfile="$3" '
		function body(text) { gsub(/[^A-Za-z0-9+\/=]/, "", text); return text }
		BEGIN {
			while ((getline line < sonyfile) > 0) {
				if (line ~ /^-----BEGIN CERTIFICATE-----/) { inside = 1; text = ""; continue }
				if (inside && line ~ /^-----END CERTIFICATE-----/) { inside = 0; known[body(text)] = 1; continue }
				if (inside) text = text line
			}
			inside = 0
		}
		/^-----BEGIN CERTIFICATE-----/ { inside = 1; block = $0 "\n"; text = ""; next }
		inside && /^-----END CERTIFICATE-----/ {
			inside = 0; block = block $0 "\n"
			if (body(text) in known) left++; else { printf "%s", block; kept++ }
			next
		}
		inside { block = block $0 "\n"; text = text $0; next }
		{ print }
		END {
			if (inside) printf "%s", block
			printf "Mozilla'"'"'s certificates: %d, and %d Sony'"'"'s already has left out\n", kept, left > "/dev/stderr"
		}' "$1" >"$2.vitals-new" && mv -f -- "$2.vitals-new" "$2" || fail "can't write $2"
}

# ---- what the menu does ----

do_install() {
	local level version
	version=$(installed_version)
	vita3k_running && { fail "Vita3K is running: close it first"; return 1; }
	[ -f "$(external libssl.suprx)" ] || { fail "Vita3K has no firmware: install it first (File, Install Firmware)"; return 1; }
	payload || return 1
	mkdir -p "$(system_dir)" "$(flags_dir)" "$(vitals_dir)/logs" || { fail "can't make $(vitals_dir)"; return 1; }
	keep_sony || return 1
	level=$(debug_level)
	copy_builds "$level" || return 1
	put "$PAYLOAD/sony-certs.pem" "$(system_dir)/sony-certs.pem" || return 1
	if [ -f "$(system_dir)/mozilla-certs.pem" ]; then
		say "Kept Mozilla's certificates already in $(system_dir)/mozilla-certs.pem"
	else
		store_mozilla "$PAYLOAD/cacert.pem" "$(system_dir)/mozilla-certs.pem" "$(system_dir)/sony-certs.pem" || return 1
	fi
	if [ -f "$(vitals_dir)/redirects.txt" ]; then
		say "Kept $(vitals_dir)/redirects.txt"
	else
		cp -- "$PAYLOAD/redirects.txt" "$(vitals_dir)/redirects.txt" && say "Wrote the example $(vitals_dir)/redirects.txt"
	fi
	apply || return 1
	printf 'version=%s\n' "$VERSION" >"$(system_dir)/installed.txt" || return 1
	rm -f -- "$(vitals_dir)/logs/vitals.log"
	if [ -z "$version" ]; then say "vitals $VERSION installed"
	elif [ "$version" = "$VERSION" ]; then say "vitals $VERSION reinstalled"
	else say "vitals $version replaced with $VERSION"; fi
	modules_note
	return 0
}

do_uninstall() {
	local name kept
	vita3k_running && { fail "Vita3K is running: close it first"; return 1; }
	for name in libssl.suprx libhttp.suprx; do
		kept="$(system_dir)/sony/$name"
		if [ -f "$kept" ]; then
			put "$kept" "$(external "$name")" && say "Put Sony's $name back" || return 1
		elif is_vitals_module "$(external "$name")"; then
			say "Sony's $name isn't kept: reinstall the firmware in Vita3K to get it back"
		fi
	done
	rm -f -- "$(system_dir)/sony/libssl.suprx" "$(system_dir)/sony/libhttp.suprx" "$(system_dir)/libssl.suprx" \
		"$(system_dir)/libhttp.suprx" "$(system_dir)/sony-certs.pem" "$(system_dir)/mozilla-certs.pem" \
		"$(system_dir)/installed.txt" "$(flags_dir)/debug.1" "$(flags_dir)/debug.2" \
		"$(flags_dir)/crypto.full" "$(flags_dir)/crypto.pq" "$(vitals_dir)/logs/vitals.log"
	# The user's lists and the Options' switches stay, as the app leaves them
	rmdir "$(system_dir)/sony" "$(system_dir)" "$(vitals_dir)/logs" "$(flags_dir)" "$(vitals_dir)" 2>/dev/null
	say "vitals uninstalled"
}

do_certificates() {
	local download sum expected actual
	payload || return 1
	download=$(mktemp "${TMPDIR:-/tmp}/vitals-cacert.XXXXXX") || return 1
	say "Downloading Mozilla's certificates from $MOZILLA_URL..."
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$MOZILLA_URL" -o "$download" && expected=$(curl -fsSL "$MOZILLA_URL.sha256")
	elif command -v wget >/dev/null 2>&1; then
		wget -q "$MOZILLA_URL" -O "$download" && expected=$(wget -qO- "$MOZILLA_URL.sha256")
	else
		rm -f -- "$download"
		fail "neither curl nor wget is here to download with"
		return 1
	fi || { rm -f -- "$download"; fail "the download failed: the certificates weren't changed"; return 1; }
	if command -v sha256sum >/dev/null 2>&1; then sum=sha256sum; else sum="shasum -a 256"; fi
	actual=$($sum "$download" | awk '{print $1}')
	expected=$(printf '%s' "$expected" | awk '{print $1}')
	if [ "$actual" != "$expected" ] || [ "$(grep -c 'BEGIN CERTIFICATE' "$download")" -lt 100 ]; then
		rm -f -- "$download"
		fail "the download doesn't match curl's checksum: the certificates weren't changed"
		return 1
	fi
	mkdir -p "$(system_dir)" && store_mozilla "$download" "$(system_dir)/mozilla-certs.pem" "$PAYLOAD/sony-certs.pem"
	local rc=$?
	rm -f -- "$download"
	[ $rc = 0 ] && say "Written to $(system_dir)/mozilla-certs.pem"
	return $rc
}

certificates_date() {
	local file
	file="$(system_dir)/mozilla-certs.pem"
	[ -f "$file" ] || return 0
	if date -r "$file" +%Y-%m-%d >/dev/null 2>&1; then date -r "$file" +%Y-%m-%d; else stat -c %y "$file" | cut -c1-10; fi
}

status_line() {
	local version
	version=$(installed_version)
	if [ -z "$version" ]; then
		echo "not installed"
	elif ! flag tls.off && ! is_vitals_module "$(external libssl.suprx)"; then
		echo "$version, but Vita3K's libssl is Sony's again (a firmware reinstall?): Reinstall"
	else
		echo "$version installed, debug output $(level_name "$(debug_level)")"
	fi
}

tls_state() { if flag tls.off; then echo "Off (Sony TLS)"; else echo "On (vitals TLS)"; fi; }

http_state() {
	if flag http.off; then echo "Off (Sony HTTP, no redirects)"
	elif flag redirects.off; then echo "Redirects off (vitals HTTP)"
	else echo "On (vitals HTTP and redirects)"; fi
}

logs_state() { if flag log.file; then echo "File ($(vitals_dir)/logs/vitals.log)"; else echo "Vita3K's own log"; fi; }

do_status() {
	say "Vita3K: $FS"
	[ -n "$CONFIG" ] && say "Config: $CONFIG"
	say "vitals: $(status_line)"
	say "TLS: $(tls_state)"
	say "HTTP: $(http_state)"
	local date
	date=$(certificates_date)
	[ -n "$date" ] && say "Certificates: last update $date"
	modules_note
	return 0
}

show_document() {
	payload || return 1
	if [ -t 1 ] && command -v less >/dev/null 2>&1; then
		cat -- "$@" | less -R
	else
		cat -- "$@"
		pause
	fi
}

# Applies a switch's change right away when vitals is installed
switched() {
	[ -n "$(installed_version)" ] || return 0
	vita3k_running && say "Vita3K is running: the change applies from the next game it starts"
	apply
}

options_menu() {
	local choice level
	while :; do
		say ""
		say "Options"
		say "  1) TLS: $(tls_state)"
		say "  2) HTTP: $(http_state)"
		say "  3) Debug output: $(level_name "$(debug_level)")"
		say "  4) Crypto: $(crypto_name) (Lite: what consoles need, smaller; Full: every algorithm, faster)"
		say "  5) Key exchange: $(exchange_name) (Post-quantum also offers X25519MLKEM768)"
		say "  6) Logs: $(logs_state)"
		say "     DNS rules aren't in Vita3K: they need vitals' kernel plugin"
		say "  0) Back"
		printf 'Choose: '
		read -r choice || return 0
		case $choice in
		1) if flag tls.off; then set_flag tls.off 0; else set_flag tls.off 1; fi && switched ;;
		2)
			if flag http.off; then
				set_flag http.off 0 && set_flag redirects.off 0
			elif flag redirects.off; then
				set_flag redirects.off 0 && set_flag http.off 1
			else
				set_flag redirects.off 1
			fi && switched
			;;
		3)
			level=$(( ($(debug_level) + 1) % 3 ))
			if [ -n "$(installed_version)" ]; then
				vita3k_running && { fail "Vita3K is running: close it first"; continue; }
				copy_builds "$level" && apply
			else
				set_flag debug.1 0 && set_flag debug.2 0 && { [ "$level" = 0 ] || set_flag "debug.$level" 1; }
			fi
			;;
		4) switch_crypto crypto.full ;;
		5) switch_crypto crypto.pq ;;
		6) if flag log.file; then set_flag log.file 0; else set_flag log.file 1; fi ;;
		0 | "") return 0 ;;
		esac
	done
}

menu() {
	local choice version action
	while :; do
		version=$(installed_version)
		if [ -z "$version" ]; then action=Install; elif [ "$version" = "$VERSION" ]; then action=Reinstall; else action=Update; fi
		say ""
		say "vitals $VERSION for Vita3K"
		say "Vita3K: $FS"
		say "vitals: $(status_line)"
		local date
		date=$(certificates_date)
		[ -n "$date" ] && say "Certificates: last update $date"
		modules_note
		vita3k_running && say "Note: Vita3K is running: close it before installing or uninstalling"
		say ""
		case $action in
		Install) say "  1) Install: lets games connect to modern secure (TLS 1.2 and 1.3) sites" ;;
		Update) say "  1) Update: replaces vitals $version with $VERSION" ;;
		*) say "  1) Reinstall: fixes a broken installation" ;;
		esac
		[ -n "$version" ] && say "  2) Uninstall: puts Sony's libraries back and removes vitals' files"
		say "  3) Update certificates: downloads the latest trusted websites certificates"
		say "  4) Options: turns each part of vitals on or off, and picks the debug output and crypto"
		say "  5) Changelog"
		say "  6) Credits"
		say "  0) Exit"
		printf 'Choose: '
		read -r choice || return 0
		say ""
		case $choice in
		1) do_install; pause ;;
		2) [ -n "$version" ] && { do_uninstall; pause; } ;;
		3) do_certificates; pause ;;
		4) options_menu ;;
		5) payload && show_document "$PAYLOAD/CHANGELOG.md" ;;
		6) payload && show_document "$PAYLOAD/CREDITS.md" "$PAYLOAD/THIRD_PARTY_NOTICES.md" ;;
		0) return 0 ;;
		esac
	done
}

main() {
	local action="" given=""
	while [ $# -gt 0 ]; do
		case $1 in
		--vita3k) given=${2:-}; shift ;;
		--vita3k=*) given=${1#--vita3k=} ;;
		-h | --help) sed -n '2,11p' "$0"; return 0 ;;
		install | uninstall | status | certificates) action=$1 ;;
		*) fail "unknown argument $1 (--help)"; return 2 ;;
		esac
		shift
	done
	find_vita3k "$given" || return 1
	case $action in
	install) do_install ;;
	uninstall) do_uninstall ;;
	status) do_status ;;
	certificates) do_certificates ;;
	*) menu ;;
	esac
}

main "$@"
exit $?
