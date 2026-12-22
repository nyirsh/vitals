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
# Made by vita3k/make_installers.py from vita3k/emulator.sh and shared/installer/install.sh: edit
# those, not a generated copy

# What only Vita3K's installer has; shared/installer/install.sh says what each is for
EMULATOR="Vita3K"
OPTION="vita3k"
MODULE="suprx"
FIRMWARE="firmware"
SIGNATURE="c000"
FOLDER_HINT="the one with vs0 and ux0 in it: Vita3K's Settings, Emulator, Emulated System Storage Folder"
FOLDER_LACKS="no vs0 and ux0 in it"
LIVE="from the next game it starts"
DNS_NOTE="DNS rules aren't in Vita3K: they need vitals' kernel plugin"

CONFIG=""

is_folder() { [ -d "$1/vs0" ] && [ -d "$1/ux0" ]; }

config_candidates() {
	case "$(uname -s)" in
	Darwin) printf '%s\n' "$HOME/Library/Application Support/Vita3K/Vita3K/config.yml" ;;
	*)
		printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/Vita3K/config.yml" \
			"$HOME/.var/app/org.vita3k.Vita3K/config/Vita3K/config.yml"
		;;
	esac
}

# Vita3K's config.yml, or nothing
config_file() {
	local file
	while IFS= read -r file; do
		if [ -f "$file" ]; then printf '%s\n' "$file"; return 0; fi
	done <<EOF
$(config_candidates)
EOF
}

# Where config.yml says first, then where Vita3K puts it by default
candidates() {
	yaml_value "$(config_file)" pref-path
	case "$(uname -s)" in
	Darwin) printf '%s\n' "$HOME/Library/Application Support/Vita3K/Vita3K/fs" "$HOME/Library/Application Support/Vita3K/Vita3K" ;;
	*) printf '%s\n' "${XDG_DATA_HOME:-$HOME/.local/share}/Vita3K/Vita3K" ;;
	esac
}

folder_found() { CONFIG=$(config_file); }
show_folders() { [ -z "$CONFIG" ] || say "Config: $CONFIG"; }

# config.yml's lle-modules list, one name a line
config_lle_modules() {
	[ -f "$CONFIG" ] || return 0
	awk '/^lle-modules:/ { inside = 1; next } inside && /^[^ \t-]/ { exit }
		inside { line = $0; sub(/^[ \t]*-[ \t]*/, "", line); gsub(/["'"'"'\r]/, "", line); if (line != "" && line != "[]") print line }' "$CONFIG"
}

# The emulator's own executable (this script's name has "vita3k" in it too)
emulator_running() {
	case "$(uname -s)" in
	Darwin) pgrep -f 'Vita3K.app/Contents/MacOS/Vita3K' >/dev/null 2>&1 ;;
	*) pgrep -x Vita3K >/dev/null 2>&1 || pgrep -f 'Vita3K.*\.AppImage' >/dev/null 2>&1 ;;
	esac
}

# Vita3K loads the firmware's libssl and libhttp in its Automatic modes (0, 1); in Manual (2) only
# when its list has them
modules_skipped() {
	local mode
	mode=$(yaml_value "$CONFIG" modules-mode)
	[ "$mode" = 2 ] || return 1
	config_lle_modules | grep -qx libssl && config_lle_modules | grep -qx libhttp && return 1
	return 0
}

emulator_note() {
	modules_skipped && say "Note: Vita3K's modules mode is Manual without libssl and libhttp: add both to its list (Settings, Core), or vitals isn't used"
	return 0
}

vitals_dir() { printf '%s/ux0/data/vitals' "$FOLDER"; }
external() { printf '%s/vs0/sys/external/%s' "$FOLDER" "$1"; }

# The Vita app's list, which vitals' libssl reads too
sony_certificates() { payload && cat -- "$PAYLOAD/sony-certs.pem"; }
install_more() { put "$PAYLOAD/sony-certs.pem" "$(system_dir)/sony-certs.pem"; }

log_note() { :; }
more_options() {
	if flag log.file; then say "  6) Logs: File ($(vitals_dir)/logs/vitals.log)"; else say "  6) Logs: Vita3K's own log"; fi
}
choose_option() {
	[ "$1" = 6 ] || return 0
	if flag log.file; then set_flag log.file 0; else set_flag log.file 1; fi
}
