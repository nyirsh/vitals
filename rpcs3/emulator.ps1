# vitals @VERSION@ for RPCS3, on Windows: modern TLS (1.2 and 1.3) and host redirects for the games
# RPCS3 runs, by putting vitals' libssl and libhttp in RPCS3's dev_flash in place of Sony's, which it
# keeps to put back. Everything it installs is inside this file.
#
#   @NAME@                                  the menu (double-click it)
#   @NAME@ install|uninstall|status|certificates [-rpcs3 <folder>]
#
# RPCS3's folder is the one rpcs3.exe is in: this file's own folder when it's there, a running
# RPCS3's, or the one picked when asked. Made by rpcs3/make_installers.py from
# rpcs3/emulator.ps1 and shared/installer's start.bat and install.ps1: edit those, not a generated copy

# What only RPCS3's installer has; shared/installer/install.ps1 says what each is for
$Emulator = 'RPCS3'
$Option = 'rpcs3'
$Process = 'rpcs3'
$Module = 'sprx'
$Firmware = 'PS3 firmware'
# Fake-signed SELFs' key revision, 0x8000
$Signature = '80'
$FolderHint = 'the one rpcs3.exe is in'
$FolderLacks = 'no rpcs3.exe or dev_flash in it'
$Live = 'from its next start'
$DnsNote = "DNS rules aren't in RPCS3: use its own Configuration, Network, IP/Hosts switches"

# Sony's CAs as vitals' libssl reads them (ps3/common/sony_cas.h): "file offset length", length 0
# for the whole file. Mozilla's certificates leave these out, as the PS3 app's install does
$SonyCas = @'
@SONY_CAS@
'@

$script:Flash = $null
$script:Hdd = $null
$script:Yaml = $null

function Test-Rpcs3([string]$dir) {
	$dir -and ((Test-Path -LiteralPath (Join-Path $dir 'rpcs3.exe')) -or (Test-Path -LiteralPath (Join-Path $dir 'dev_flash')) -or
		(Test-Path -LiteralPath (Join-Path $dir 'config.yml')) -or (Test-Path -LiteralPath (Join-Path $dir 'config\config.yml')))
}

# dev_flash and dev_hdd0 where vfs.yml puts them, else in RPCS3's folder
function Find-Devices {
	$script:Flash = Join-Path $script:Folder 'dev_flash'
	$script:Hdd = Join-Path $script:Folder 'dev_hdd0'
	$script:Yaml = Join-Path $script:Folder 'config.yml'
	if (Test-Path -LiteralPath (Join-Path $script:Folder 'config\config.yml')) { $script:Yaml = Join-Path $script:Folder 'config\config.yml' }
	$vfs = @((Join-Path $script:Folder 'config\vfs.yml'), (Join-Path $script:Folder 'vfs.yml')) |
		Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
	if (-not $vfs) { return }
	$base = Get-YamlValue $vfs '$(EmulatorDir)'
	if (-not $base) { $base = $script:Folder.TrimEnd('\') + '\' }
	$value = Get-YamlValue $vfs '/dev_flash/'
	if ($value) { $script:Flash = $value.Replace('$(EmulatorDir)', $base).TrimEnd('/', '\') }
	$value = Get-YamlValue $vfs '/dev_hdd0/'
	if ($value) { $script:Hdd = $value.Replace('$(EmulatorDir)', $base).TrimEnd('/', '\') }
}

function Use-Folder([string]$dir) {
	if (-not (Test-Rpcs3 $dir)) { return $false }
	$script:Folder = $dir.TrimEnd('\')
	Find-Devices
	return $true
}

function Get-Candidates { "$env:USERPROFILE\Desktop\rpcs3", "$env:USERPROFILE\Downloads\rpcs3", 'C:\rpcs3', "$env:USERPROFILE\rpcs3" }

function Show-Folders {
	Say "dev_flash: $($script:Flash)"
	Say "dev_hdd0: $($script:Hdd)"
}

function Show-Note {
	if ((Test-Path -LiteralPath $script:Yaml) -and
		(Select-String -LiteralPath $script:Yaml -Pattern '^\s*Internet enabled:\s*Disconnected' -Quiet)) {
		Say "Note: RPCS3's network is off (Configuration, Network, Network Status: Connected)"
	}
}

function VitalsDir { Join-Path $script:Hdd 'vitals' }
function External([string]$name) { Join-Path $script:Flash "sys\external\$name" }

# Sony's CAs, as RPCS3's flash has them
function Get-SonyTexts {
	foreach ($line in ($SonyCas -split "`r?`n")) {
		$parts = $line.Trim() -split '\s+'
		if ($parts.Count -ne 3) { continue }
		$path = Join-Path $script:Flash "data\cert\$($parts[0])"
		if (-not (Test-Path -LiteralPath $path)) { continue }
		$bytes = [IO.File]::ReadAllBytes($path)
		$offset = [int]$parts[1]; $length = [int]$parts[2]
		if ($length -eq 0) { $offset = 0; $length = $bytes.Length }
		if ($offset + $length -gt $bytes.Length) { continue }
		[Text.Encoding]::ASCII.GetString($bytes, $offset, $length)
	}
}

function Install-More { $true }

function LogNote { " (the log goes to $(Join-Path (VitalsDir) 'logs\vitals.log'))" }
function Show-MoreOptions { }
function Choose-Option([string]$choice) { }
