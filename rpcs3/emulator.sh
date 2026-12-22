#!/usr/bin/env bash
# vitals @VERSION@ for RPCS3, on macOS and Linux: modern TLS (1.2 and 1.3) and host redirects for the
# games RPCS3 runs, by putting vitals' libssl and libhttp in RPCS3's dev_flash in place of Sony's,
# which it keeps to put back. Everything it installs is inside this file.
#
#   bash @NAME@                    the menu
#   bash @NAME@ install|uninstall|status|certificates [--rpcs3 <folder>]
#
# RPCS3's folder is found on its own (macOS: ~/Library/Application Support/rpcs3; Linux:
# ~/.config/rpcs3, or Flatpak's), or given with --rpcs3. Made by rpcs3/make_installers.py from
# rpcs3/emulator.sh and shared/installer/install.sh: edit those, not a generated copy

# What only RPCS3's installer has; shared/installer/install.sh says what each is for
EMULATOR="RPCS3"
OPTION="rpcs3"
MODULE="sprx"
FIRMWARE="PS3 firmware"
# Fake-signed SELFs' key revision, 0x8000
SIGNATURE="80"
FOLDER_HINT="the folder with config.yml and dev_flash"
FOLDER_LACKS="no config.yml or dev_flash in it"
LIVE="from its next start"
DNS_NOTE="DNS rules aren't in RPCS3: use its own Configuration, Network, IP/Hosts switches"

# Sony's CAs as vitals' libssl reads them (ps3/common/sony_cas.h): "file offset length", length 0
# for the whole file. Mozilla's certificates leave these out, as the PS3 app's install does
SONY_CAS="@SONY_CAS@"

FLASH=""
HDD=""
YAML=""

is_folder() { [ -f "$1/config.yml" ] || [ -f "$1/config/config.yml" ] || [ -d "$1/dev_flash" ]; }

candidates() {
	case "$(uname -s)" in
	Darwin) printf '%s\n' "$HOME/Library/Application Support/rpcs3" ;;
	*)
		printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/rpcs3" "$HOME/.var/app/net.rpcs3.RPCS3/config/rpcs3" \
			"$HOME/snap/rpcs3-emu/current/.config/rpcs3"
		;;
	esac
}

# dev_flash and dev_hdd0 where vfs.yml puts them, else in RPCS3's folder
folder_found() {
	local vfs="" emulator="$FOLDER/" value
	FLASH="$FOLDER/dev_flash"
	HDD="$FOLDER/dev_hdd0"
	for vfs in "$FOLDER/config/vfs.yml" "$FOLDER/vfs.yml"; do [ -f "$vfs" ] && break; vfs=""; done
	YAML="$FOLDER/config.yml"
	[ -f "$FOLDER/config/config.yml" ] && YAML="$FOLDER/config/config.yml"
	[ -n "$vfs" ] || return 0
	value=$(yaml_value "$vfs" '$(EmulatorDir)')
	[ -n "$value" ] && emulator=$value
	value=$(yaml_value "$vfs" "/dev_flash/")
	[ -n "$value" ] && FLASH=${value//\$(EmulatorDir)/$emulator}
	value=$(yaml_value "$vfs" "/dev_hdd0/")
	[ -n "$value" ] && HDD=${value//\$(EmulatorDir)/$emulator}
	FLASH=${FLASH%/}
	HDD=${HDD%/}
}

show_folders() {
	say "dev_flash: $FLASH"
	say "dev_hdd0: $HDD"
}

emulator_running() {
	case "$(uname -s)" in
	Darwin) pgrep -f 'RPCS3.app/Contents/MacOS/rpcs3' >/dev/null 2>&1 ;;
	*) pgrep -x rpcs3 >/dev/null 2>&1 || pgrep -f 'rpcs3.*AppImage' >/dev/null 2>&1 ;;
	esac
}

emulator_note() {
	[ -f "$YAML" ] && grep -Eq '^[[:space:]]*Internet enabled:[[:space:]]*Disconnected' "$YAML" &&
		say "Note: RPCS3's network is off (Configuration, Network, Network Status: Connected)"
	return 0
}

vitals_dir() { printf '%s/vitals' "$HDD"; }
external() { printf '%s/sys/external/%s' "$FLASH" "$1"; }

# Sony's CAs one after another, as RPCS3's flash has them
sony_certificates() {
	local line file offset length path
	while read -r file offset length; do
		[ -n "$file" ] || continue
		path="$FLASH/data/cert/$file"
		[ -f "$path" ] || continue
		if [ "$length" = 0 ]; then cat -- "$path"; else tail -c "+$((offset + 1))" -- "$path" | head -c "$length"; fi
		echo
	done <<EOF
$SONY_CAS
EOF
}

install_more() { :; }

log_note() { printf ' (the log goes to %s/logs/vitals.log)' "$(vitals_dir)"; }
more_options() { :; }
choose_option() { :; }
