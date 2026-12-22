# vitals @VERSION@ for Vita3K, on Windows: modern TLS (1.2 and 1.3) and host redirects for the games
# Vita3K runs, by putting vitals' libssl and libhttp in Vita3K's vs0 in place of Sony's, which it keeps
# to put back. Everything it installs is inside this file.
#
#   @NAME@                                   the menu (double-click it)
#   @NAME@ install|uninstall|status|certificates [-vita3k <folder>]
#
# Vita3K's folder, the one with vs0 and ux0 in it, is its config.yml's pref-path (config.yml is next
# to Vita3K.exe), else %APPDATA%\Vita3K\Vita3K, or the one picked when asked. Made by
# vita3k/make_installers.py from vita3k/emulator.ps1 and shared/installer's start.bat and
# install.ps1: edit those, not a generated copy

# What only Vita3K's installer has; shared/installer/install.ps1 says what each is for
$Emulator = 'Vita3K'
$Option = 'vita3k'
$Process = 'Vita3K'
$Module = 'suprx'
$Firmware = 'firmware'
$Signature = 'c000'
$FolderHint = 'the one Vita3K.exe is in, or the one with vs0 and ux0 in it'
$FolderLacks = 'no config.yml, or no vs0 and ux0 in it'
$Live = 'from the next game it starts'
$DnsNote = "DNS rules aren't in Vita3K: they need vitals' kernel plugin"

$script:Config = $null

function Test-Fs([string]$dir) {
	$dir -and (Test-Path -LiteralPath (Join-Path $dir 'vs0')) -and (Test-Path -LiteralPath (Join-Path $dir 'ux0'))
}

# config.yml's lle-modules list
function Get-LleModules {
	if (-not $script:Config) { return @() }
	$inside = $false; $names = @()
	foreach ($line in [IO.File]::ReadAllLines($script:Config)) {
		if ($line -match '^lle-modules:') { $inside = $true; continue }
		if ($inside -and $line -match '^[^\s-]') { break }
		if ($inside) { $name = ($line -replace '^\s*-\s*', '' -replace '["'']', '').Trim(); if ($name -and $name -ne '[]') { $names += $name } }
	}
	return $names
}

# A folder with Vita3K.exe or config.yml, whose config says where vs0 and ux0 are, or that folder itself
function Use-Folder([string]$dir) {
	if (-not $dir) { return $false }
	$dir = $dir.TrimEnd('\')
	$config = Join-Path $dir 'config.yml'
	if (Test-Path -LiteralPath $config) {
		$script:Config = $config
		$pref = Get-YamlValue $script:Config 'pref-path'
		foreach ($candidate in @($pref, (Join-Path $env:APPDATA 'Vita3K\Vita3K'), $dir)) {
			if ($candidate -and (Test-Fs $candidate.TrimEnd('\', '/'))) { $script:Folder = $candidate.TrimEnd('\', '/'); return $true }
		}
	}
	if (Test-Fs $dir) { $script:Folder = $dir; return $true }
	return $false
}

function Get-Candidates { (Join-Path $env:APPDATA 'Vita3K\Vita3K'), "$env:USERPROFILE\Desktop\Vita3K", "$env:USERPROFILE\Downloads\Vita3K", 'C:\Vita3K' }

function Show-Folders { if ($script:Config) { Say "Config: $($script:Config)" } }

# Vita3K loads the firmware's libssl and libhttp in its Automatic modes (0, 1); in Manual (2) only
# when its list has them
function Test-ModulesSkipped {
	if ((Get-YamlValue $script:Config 'modules-mode') -ne '2') { return $false }
	$names = Get-LleModules
	return -not (($names -contains 'libssl') -and ($names -contains 'libhttp'))
}

function Show-Note {
	if (Test-ModulesSkipped) { Say "Note: Vita3K's modules mode is Manual without libssl and libhttp: add both to its list (Settings, Core), or vitals isn't used" }
}

function VitalsDir { Join-Path $script:Folder 'ux0\data\vitals' }
function External([string]$name) { Join-Path $script:Folder "vs0\sys\external\$name" }

# The Vita app's list, which vitals' libssl reads too
function Get-SonyTexts { [IO.File]::ReadAllText((Join-Path $script:Payload 'sony-certs.pem')) }
function Install-More { Put (Join-Path $script:Payload 'sony-certs.pem') (Join-Path (SystemDir) 'sony-certs.pem') }

function LogNote { '' }
function Show-MoreOptions {
	if (Test-Flag 'log.file') { Say "  6) Logs: File ($(Join-Path (VitalsDir) 'logs\vitals.log'))" } else { Say "  6) Logs: Vita3K's own log" }
}
function Choose-Option([string]$choice) { if ($choice -eq '6') { Set-Flag 'log.file' (-not (Test-Flag 'log.file')) } }
