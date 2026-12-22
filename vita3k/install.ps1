<# :
@echo off
rem vitals @VERSION@ for Vita3K on Windows: double-click this file. It runs the PowerShell below,
rem which is the rest of this file up to its files (a .bat, so that no execution policy stops it)
setlocal
set "VITALS_SELF=%~f0"
set "VITALS_ARGS=%*"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t = [IO.File]::ReadAllText($env:VITALS_SELF); $i = $t.IndexOf([char]10 + '__VITALS_' + 'PAYLOAD__'); Invoke-Expression $t.Substring(0, $i)"
if errorlevel 1 pause
exit /b %errorlevel%
#>
# vitals @VERSION@ for Vita3K, on Windows: modern TLS (1.2 and 1.3) and host redirects for the games
# Vita3K runs, by putting vitals' libssl and libhttp in Vita3K's vs0 in place of Sony's, which it keeps
# to put back. Everything it installs is inside this file.
#
#   @NAME@                                   the menu (double-click it)
#   @NAME@ install|uninstall|status|certificates [-vita3k <folder>]
#
# Vita3K's folder, the one with vs0 and ux0 in it, is its config.yml's pref-path (config.yml is next
# to Vita3K.exe), else %APPDATA%\Vita3K\Vita3K, or the one picked when asked. Made by
# vita3k/make_installers.py from vita3k/install.ps1: edit that, not a generated copy

$ErrorActionPreference = 'Stop'
$Version = '@VERSION@'
$MozillaUrl = 'https://curl.se/ca/cacert.pem'
$Self = $env:VITALS_SELF
# The .bat's arguments, a quoted one kept whole
$Arguments = @([regex]::Matches([string]$env:VITALS_ARGS, '"[^"]*"|\S+') | ForEach-Object { $_.Value.Trim('"') })

$script:Fs = $null
$script:Config = $null
$script:Payload = $null

function Say([string]$text) { Write-Host $text }
function Fail([string]$text) { Write-Host "Error: $text" -ForegroundColor Red; $false }
function Pause-Menu { if ([Environment]::UserInteractive) { [void](Read-Host "`nPress Enter to go back to the menu") } }

# ---- Vita3K's folders ----

function Test-Fs([string]$dir) {
	$dir -and (Test-Path -LiteralPath (Join-Path $dir 'vs0')) -and (Test-Path -LiteralPath (Join-Path $dir 'ux0'))
}

# A top-level "key: value" of Vita3K's config.yml, unquoted
function Get-ConfigValue([string]$key) {
	if (-not $script:Config) { return '' }
	foreach ($line in [IO.File]::ReadAllLines($script:Config)) {
		if ($line.StartsWith("${key}:")) {
			$value = $line.Substring($key.Length + 1).Trim()
			if ($value.Length -ge 2 -and ($value[0] -eq '"' -or $value[0] -eq "'") -and $value[-1] -eq $value[0]) {
				$value = $value.Substring(1, $value.Length - 2)
			}
			return $value
		}
	}
	return ''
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

function Pick-Folder {
	try {
		Add-Type -AssemblyName System.Windows.Forms
		$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
		$dialog.Description = "Vita3K's folder (the one Vita3K.exe is in, or the one with vs0 and ux0 in it)"
		if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dialog.SelectedPath }
	} catch { }
	return $null
}

# A folder with Vita3K.exe or config.yml, whose config says where vs0 and ux0 are, or that folder itself
function Use-Folder([string]$dir) {
	if (-not $dir) { return $false }
	$dir = $dir.TrimEnd('\')
	$config = Join-Path $dir 'config.yml'
	if (Test-Path -LiteralPath $config) {
		$script:Config = $config
		$pref = Get-ConfigValue 'pref-path'
		foreach ($candidate in @($pref, (Join-Path $env:APPDATA 'Vita3K\Vita3K'), $dir)) {
			if ($candidate -and (Test-Fs $candidate.TrimEnd('\', '/'))) { $script:Fs = $candidate.TrimEnd('\', '/'); return $true }
		}
	}
	if (Test-Fs $dir) { $script:Fs = $dir; return $true }
	return $false
}

function Find-Vita3K([string]$given) {
	if ($given) {
		if (-not (Use-Folder $given)) { return (Fail "$given isn't Vita3K's folder (no config.yml, or no vs0 and ux0 in it)") }
		return $true
	}
	$candidates = @()
	if ($Self) { $candidates += Split-Path -Parent $Self }
	$candidates += Get-Process -Name Vita3K -ErrorAction SilentlyContinue | ForEach-Object { try { Split-Path -Parent $_.Path } catch { } }
	$candidates += @((Join-Path $env:APPDATA 'Vita3K\Vita3K'), "$env:USERPROFILE\Desktop\Vita3K", "$env:USERPROFILE\Downloads\Vita3K", 'C:\Vita3K')
	foreach ($dir in $candidates) { if (Use-Folder $dir) { return $true } }
	while (-not $script:Fs) {
		Say "Vita3K's folder wasn't found. Pick the folder Vita3K.exe is in, or type its path."
		$answer = Read-Host 'Press Enter to pick it, type a path, or Q to quit'
		if ($answer -eq 'q' -or $answer -eq 'Q') { return $false }
		$dir = if ($answer) { $answer.Trim('"') } else { Pick-Folder }
		if (-not (Use-Folder $dir) -and $dir) { Say "That isn't Vita3K's folder." }
	}
	return $true
}

function Test-Running { [bool](Get-Process -Name Vita3K -ErrorAction SilentlyContinue) }

# Vita3K loads the firmware's libssl and libhttp in its Automatic modes (0, 1); in Manual (2) only
# when its list has them
function Test-ModulesSkipped {
	if ((Get-ConfigValue 'modules-mode') -ne '2') { return $false }
	$names = Get-LleModules
	return -not (($names -contains 'libssl') -and ($names -contains 'libhttp'))
}

function Show-ModulesNote {
	if (Test-ModulesSkipped) { Say "Note: Vita3K's modules mode is Manual without libssl and libhttp: add both to its list (Settings, Core), or vitals isn't used" }
}

# ---- what this file carries ----

function Open-Payload {
	if ($script:Payload) { return $true }
	try {
		$text = [IO.File]::ReadAllText($Self)
		$marker = [char]10 + '__VITALS_' + 'PAYLOAD__'
		$at = $text.IndexOf($marker)
		$data = [Convert]::FromBase64String(($text.Substring($at + $marker.Length) -replace '\s', ''))
		$dir = Join-Path ([IO.Path]::GetTempPath()) ('vitals-vita3k-' + [Guid]::NewGuid().ToString('N'))
		[void](New-Item -ItemType Directory -Path $dir)
		$zip = Join-Path $dir 'payload.zip'
		[IO.File]::WriteAllBytes($zip, $data)
		Expand-Archive -LiteralPath $zip -DestinationPath $dir
		Remove-Item -LiteralPath $zip
		$script:Payload = $dir
		return $true
	} catch {
		return (Fail "this file's own files can't be read: download it again ($($_.Exception.Message))")
	}
}

function Close-Payload { if ($script:Payload) { Remove-Item -LiteralPath $script:Payload -Recurse -Force -ErrorAction SilentlyContinue } }

# ---- vitals' files in Vita3K ----

function VitalsDir { Join-Path $script:Fs 'ux0\data\vitals' }
function SystemDir { Join-Path (VitalsDir) 'system' }
function FlagsDir { Join-Path (VitalsDir) 'flags' }
function External([string]$name) { Join-Path $script:Fs "vs0\sys\external\$name" }

# vitals' builds are fake-signed SELFs (0x00C0 at offset 8), Sony's never are
function Test-VitalsModule([string]$path) {
	if (-not (Test-Path -LiteralPath $path)) { return $false }
	$stream = [IO.File]::OpenRead($path)
	try { $bytes = New-Object byte[] 10; [void]$stream.Read($bytes, 0, 10); return $bytes[8] -eq 0xC0 -and $bytes[9] -eq 0 } finally { $stream.Close() }
}

function Get-InstalledVersion {
	$file = Join-Path (SystemDir) 'installed.txt'
	if (-not (Test-Path -LiteralPath $file)) { return '' }
	foreach ($line in [IO.File]::ReadAllLines($file)) { if ($line.StartsWith('version=')) { return $line.Substring(8) } }
	return ''
}

function Get-DebugLevel {
	if (Test-Path -LiteralPath (Join-Path (FlagsDir) 'debug.2')) { return 2 }
	if (Test-Path -LiteralPath (Join-Path (FlagsDir) 'debug.1')) { return 1 }
	return 0
}

function LevelName([int]$level) { switch ($level) { 1 { 'Basic debug' } 2 { 'Full debug' } default { 'Off' } } }
function BuildName([string]$module, [int]$level, [string]$crypto = '') {
	if ($level -eq 0) { "$module$crypto.suprx" } else { "$module$crypto-debug$level.suprx" }
}
# libssl's crypto, as the app's flags\crypto.full and crypto.pq: its builds' suffix ('', -pq, -full,
# -full-pq, before the debug level's) and its name
function CryptoSuffix {
	$suffix = ''
	if (Test-Flag 'crypto.full') { $suffix = '-full' }
	if (Test-Flag 'crypto.pq') { $suffix += '-pq' }
	return $suffix
}
function CryptoName { if (Test-Flag 'crypto.full') { 'Full' } else { 'Lite' } }
function ExchangeName { if (Test-Flag 'crypto.pq') { 'Post-quantum' } else { 'Classic' } }
function Test-Flag([string]$name) { Test-Path -LiteralPath (Join-Path (FlagsDir) $name) }

function Set-Flag([string]$name, [bool]$on) {
	[void](New-Item -ItemType Directory -Force -Path (FlagsDir))
	$path = Join-Path (FlagsDir) $name
	if ($on) { [IO.File]::WriteAllBytes($path, @()) } elseif (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
}

# A copy that's never left half-written
function Put([string]$from, [string]$to) {
	$new = "$to.vitals-new"
	try {
		Copy-Item -LiteralPath $from -Destination $new -Force
		Move-Item -LiteralPath $new -Destination $to -Force
		return $true
	} catch {
		Remove-Item -LiteralPath $new -ErrorAction SilentlyContinue
		return (Fail "can't write $to ($($_.Exception.Message))")
	}
}

# Sony's libssl and libhttp, kept in system\sony before vitals' first take their place
function Keep-Sony {
	$sony = Join-Path (SystemDir) 'sony'
	[void](New-Item -ItemType Directory -Force -Path $sony)
	foreach ($name in 'libssl.suprx', 'libhttp.suprx') {
		$kept = Join-Path $sony $name
		$current = External $name
		if (Test-Path -LiteralPath $kept) { continue }
		if (-not (Test-Path -LiteralPath $current)) { return (Fail "Vita3K has no ${name}: install the firmware in Vita3K first") }
		if (Test-VitalsModule $current) {
			return (Fail "Vita3K's $name is already vitals' and Sony's isn't kept: reinstall the firmware in Vita3K, then vitals")
		}
		Copy-Item -LiteralPath $current -Destination $kept
		Say "Kept Sony's $name"
	}
	return $true
}

# vs0 as the Options say: vitals' libssl unless TLS is off, vitals' libhttp unless HTTP is off
function Apply-Switches {
	$tls = Join-Path (SystemDir) 'libssl.suprx'
	$http = Join-Path (SystemDir) 'libhttp.suprx'
	if (Test-Flag 'tls.off') { $tls = Join-Path (SystemDir) 'sony\libssl.suprx' }
	if (Test-Flag 'http.off') { $http = Join-Path (SystemDir) 'sony\libhttp.suprx' }
	(Put $tls (External 'libssl.suprx')) -and (Put $http (External 'libhttp.suprx'))
}

function Copy-Builds([int]$level) {
	if (-not (Open-Payload)) { return $false }
	[void](New-Item -ItemType Directory -Force -Path (SystemDir), (FlagsDir))
	if (-not ((Put (Join-Path $script:Payload (BuildName 'libssl' $level (CryptoSuffix))) (Join-Path (SystemDir) 'libssl.suprx')) -and
			(Put (Join-Path $script:Payload (BuildName 'libhttp' $level)) (Join-Path (SystemDir) 'libhttp.suprx')))) { return $false }
	Set-Flag 'debug.1' $false
	Set-Flag 'debug.2' $false
	if ($level -ne 0) { Set-Flag "debug.$level" $true }
	Say "Debug output: $(LevelName $level)"
	Say "Crypto: $(CryptoName), key exchange: $(ExchangeName)"
	return $true
}

# libssl's crypto (crypto.full) or key exchange (crypto.pq) switched, and the build changed when vitals
# is installed
function Switch-Crypto([string]$name) {
	$installed = [bool](Get-InstalledVersion)
	if ($installed -and (Test-Running)) { [void](Fail 'Vita3K is running: close it first'); return }
	Set-Flag $name (-not (Test-Flag $name))
	if ($installed -and (Copy-Builds (Get-DebugLevel))) { [void](Apply-Switches) }
}

# A certificate block's base64, whatever its line breaks
function Get-Body([string]$text) { $text -replace '[^A-Za-z0-9+/=]', '' }

# Mozilla's bundle without the certificates Sony's list ($sonyFile) has: the apps' store_certs.c, on
# whole certificate blocks matched by their base64
function Write-Mozilla([string]$from, [string]$to, [string]$sonyFile) {
	$sony = New-Object 'System.Collections.Generic.HashSet[string]'
	foreach ($match in [regex]::Matches([IO.File]::ReadAllText($sonyFile), '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')) {
		[void]$sony.Add((Get-Body $match.Groups[1].Value))
	}
	$kept = 0; $left = 0
	$out = New-Object Text.StringBuilder
	$block = $null; $body = ''
	foreach ($line in [IO.File]::ReadAllLines($from)) {
		if ($line.StartsWith('-----BEGIN CERTIFICATE-----')) { $block = New-Object Text.StringBuilder; [void]$block.Append($line + "`n"); $body = ''; continue }
		if ($null -ne $block) {
			[void]$block.Append($line + "`n")
			if ($line.StartsWith('-----END CERTIFICATE-----')) {
				if ($sony.Contains((Get-Body $body))) { $left++ } else { [void]$out.Append($block.ToString()); $kept++ }
				$block = $null
			} else { $body += $line }
			continue
		}
		[void]$out.Append($line + "`n")
	}
	if ($null -ne $block) { [void]$out.Append($block.ToString()) }
	try {
		[IO.File]::WriteAllText("$to.vitals-new", $out.ToString(), (New-Object Text.UTF8Encoding $false))
		Move-Item -LiteralPath "$to.vitals-new" -Destination $to -Force
	} catch { return (Fail "can't write $to") }
	Say "Mozilla's certificates: $kept, and $left Sony's already has left out"
	return $true
}

# ---- what the menu does ----

function Install-Vitals {
	$version = Get-InstalledVersion
	if (Test-Running) { return (Fail 'Vita3K is running: close it first') }
	if (-not (Test-Path -LiteralPath (External 'libssl.suprx'))) { return (Fail 'Vita3K has no firmware: install it first (File, Install Firmware)') }
	if (-not (Open-Payload)) { return $false }
	[void](New-Item -ItemType Directory -Force -Path (SystemDir), (FlagsDir), (Join-Path (VitalsDir) 'logs'))
	if (-not (Keep-Sony)) { return $false }
	if (-not (Copy-Builds (Get-DebugLevel))) { return $false }
	$sony = Join-Path (SystemDir) 'sony-certs.pem'
	if (-not (Put (Join-Path $script:Payload 'sony-certs.pem') $sony)) { return $false }
	$bundle = Join-Path (SystemDir) 'mozilla-certs.pem'
	if (Test-Path -LiteralPath $bundle) { Say "Kept Mozilla's certificates already in $bundle" }
	elseif (-not (Write-Mozilla (Join-Path $script:Payload 'cacert.pem') $bundle $sony)) { return $false }
	$redirects = Join-Path (VitalsDir) 'redirects.txt'
	if (Test-Path -LiteralPath $redirects) { Say "Kept $redirects" }
	else { Copy-Item -LiteralPath (Join-Path $script:Payload 'redirects.txt') -Destination $redirects; Say "Wrote the example $redirects" }
	if (-not (Apply-Switches)) { return $false }
	[IO.File]::WriteAllText((Join-Path (SystemDir) 'installed.txt'), "version=$Version`n")
	Remove-Item -LiteralPath (Join-Path (VitalsDir) 'logs\vitals.log') -ErrorAction SilentlyContinue
	if (-not $version) { Say "vitals $Version installed" }
	elseif ($version -eq $Version) { Say "vitals $Version reinstalled" }
	else { Say "vitals $version replaced with $Version" }
	Show-ModulesNote
	return $true
}

function Uninstall-Vitals {
	if (Test-Running) { return (Fail 'Vita3K is running: close it first') }
	foreach ($name in 'libssl.suprx', 'libhttp.suprx') {
		$kept = Join-Path (SystemDir) "sony\$name"
		if (Test-Path -LiteralPath $kept) {
			if (-not (Put $kept (External $name))) { return $false }
			Say "Put Sony's $name back"
		} elseif (Test-VitalsModule (External $name)) {
			Say "Sony's $name isn't kept: reinstall the firmware in Vita3K to get it back"
		}
	}
	foreach ($file in 'system\sony\libssl.suprx', 'system\sony\libhttp.suprx', 'system\libssl.suprx', 'system\libhttp.suprx',
		'system\sony-certs.pem', 'system\mozilla-certs.pem', 'system\installed.txt', 'flags\debug.1', 'flags\debug.2',
		'flags\crypto.full', 'flags\crypto.pq', 'logs\vitals.log') {
		Remove-Item -LiteralPath (Join-Path (VitalsDir) $file) -ErrorAction SilentlyContinue
	}
	# The user's lists and the Options' switches stay, as the app leaves them
	foreach ($dir in 'system\sony', 'system', 'logs', 'flags', '') {
		$path = if ($dir) { Join-Path (VitalsDir) $dir } else { VitalsDir }
		if ((Test-Path -LiteralPath $path) -and -not (Get-ChildItem -LiteralPath $path -Force)) { Remove-Item -LiteralPath $path }
	}
	Say 'vitals uninstalled'
	return $true
}

function Update-Certificates {
	if (-not (Open-Payload)) { return $false }
	$download = [IO.Path]::GetTempFileName()
	try {
		Say "Downloading Mozilla's certificates from $MozillaUrl..."
		[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
		Invoke-WebRequest -UseBasicParsing -Uri $MozillaUrl -OutFile $download
		$content = (Invoke-WebRequest -UseBasicParsing -Uri "$MozillaUrl.sha256").Content
		if ($content -is [byte[]]) { $content = [Text.Encoding]::ASCII.GetString($content) }
		$expected = ($content.Trim() -split '\s+')[0]
		$actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash
		$count = (Select-String -LiteralPath $download -Pattern 'BEGIN CERTIFICATE').Count
		if ($actual -ne $expected.Trim().ToUpper() -or $count -lt 100) {
			return (Fail "the download doesn't match curl's checksum: the certificates weren't changed")
		}
		[void](New-Item -ItemType Directory -Force -Path (SystemDir))
		$to = Join-Path (SystemDir) 'mozilla-certs.pem'
		if (Write-Mozilla $download $to (Join-Path $script:Payload 'sony-certs.pem')) { Say "Written to $to"; return $true }
		return $false
	} catch {
		return (Fail "the download failed: the certificates weren't changed ($($_.Exception.Message))")
	} finally {
		Remove-Item -LiteralPath $download -ErrorAction SilentlyContinue
	}
}

function Get-CertificatesDate {
	$file = Join-Path (SystemDir) 'mozilla-certs.pem'
	if (Test-Path -LiteralPath $file) { (Get-Item -LiteralPath $file).LastWriteTime.ToString('yyyy-MM-dd') } else { '' }
}

function Get-StatusLine {
	$version = Get-InstalledVersion
	if (-not $version) { return 'not installed' }
	if (-not (Test-Flag 'tls.off') -and -not (Test-VitalsModule (External 'libssl.suprx'))) {
		return "$version, but Vita3K's libssl is Sony's again (a firmware reinstall?): Reinstall"
	}
	return "$version installed, debug output $(LevelName (Get-DebugLevel))"
}

function TlsState { if (Test-Flag 'tls.off') { 'Off (Sony TLS)' } else { 'On (vitals TLS)' } }
function HttpState {
	if (Test-Flag 'http.off') { 'Off (Sony HTTP, no redirects)' }
	elseif (Test-Flag 'redirects.off') { 'Redirects off (vitals HTTP)' }
	else { 'On (vitals HTTP and redirects)' }
}
function LogsState { if (Test-Flag 'log.file') { "File ($(Join-Path (VitalsDir) 'logs\vitals.log'))" } else { "Vita3K's own log" } }

function Show-Status {
	Say "Vita3K: $($script:Fs)"
	if ($script:Config) { Say "Config: $($script:Config)" }
	Say "vitals: $(Get-StatusLine)"
	Say "TLS: $(TlsState)"
	Say "HTTP: $(HttpState)"
	$date = Get-CertificatesDate
	if ($date) { Say "Certificates: last update $date" }
	Show-ModulesNote
	return $true
}

function Show-Document([string[]]$names) {
	if (-not (Open-Payload)) { return }
	foreach ($name in $names) { Get-Content -LiteralPath (Join-Path $script:Payload $name) | Out-Host -Paging }
	Pause-Menu
}

# Applies a switch's change right away when vitals is installed
function Switched {
	if (-not (Get-InstalledVersion)) { return }
	if (Test-Running) { Say 'Vita3K is running: the change applies from the next game it starts' }
	[void](Apply-Switches)
}

function Show-Options {
	while ($true) {
		Say ''
		Say 'Options'
		Say "  1) TLS: $(TlsState)"
		Say "  2) HTTP: $(HttpState)"
		Say "  3) Debug output: $(LevelName (Get-DebugLevel))"
		Say "  4) Crypto: $(CryptoName) (Lite: what consoles need, smaller; Full: every algorithm, faster)"
		Say "  5) Key exchange: $(ExchangeName) (Post-quantum also offers X25519MLKEM768)"
		Say "  6) Logs: $(LogsState)"
		Say "     DNS rules aren't in Vita3K: they need vitals' kernel plugin"
		Say '  0) Back'
		switch (Read-Host 'Choose') {
			'1' { Set-Flag 'tls.off' (-not (Test-Flag 'tls.off')); Switched }
			'2' {
				if (Test-Flag 'http.off') { Set-Flag 'http.off' $false; Set-Flag 'redirects.off' $false }
				elseif (Test-Flag 'redirects.off') { Set-Flag 'redirects.off' $false; Set-Flag 'http.off' $true }
				else { Set-Flag 'redirects.off' $true }
				Switched
			}
			'3' {
				$level = ((Get-DebugLevel) + 1) % 3
				if (Get-InstalledVersion) {
					if (Test-Running) { [void](Fail 'Vita3K is running: close it first') }
					elseif (Copy-Builds $level) { [void](Apply-Switches) }
				} else {
					Set-Flag 'debug.1' $false; Set-Flag 'debug.2' $false
					if ($level -ne 0) { Set-Flag "debug.$level" $true }
				}
			}
			'4' { Switch-Crypto 'crypto.full' }
			'5' { Switch-Crypto 'crypto.pq' }
			'6' { Set-Flag 'log.file' (-not (Test-Flag 'log.file')) }
			default { return }
		}
	}
}

function Show-Menu {
	while ($true) {
		$version = Get-InstalledVersion
		Say ''
		Say "vitals $Version for Vita3K"
		Say "Vita3K: $($script:Fs)"
		Say "vitals: $(Get-StatusLine)"
		$date = Get-CertificatesDate
		if ($date) { Say "Certificates: last update $date" }
		Show-ModulesNote
		if (Test-Running) { Say 'Note: Vita3K is running: close it before installing or uninstalling' }
		Say ''
		if (-not $version) { Say '  1) Install: lets games connect to modern secure (TLS 1.2 and 1.3) sites' }
		elseif ($version -ne $Version) { Say "  1) Update: replaces vitals $version with $Version" }
		else { Say '  1) Reinstall: fixes a broken installation' }
		if ($version) { Say "  2) Uninstall: puts Sony's libraries back and removes vitals' files" }
		Say '  3) Update certificates: downloads the latest trusted websites certificates'
		Say '  4) Options: turns each part of vitals on or off, and picks the debug output and crypto'
		Say '  5) Changelog'
		Say '  6) Credits'
		Say '  0) Exit'
		$choice = Read-Host 'Choose'
		Say ''
		switch ($choice) {
			'1' { [void](Install-Vitals); Pause-Menu }
			'2' { if ($version) { [void](Uninstall-Vitals); Pause-Menu } }
			'3' { [void](Update-Certificates); Pause-Menu }
			'4' { Show-Options }
			'5' { Show-Document @('CHANGELOG.md') }
			'6' { Show-Document @('CREDITS.md', 'THIRD_PARTY_NOTICES.md') }
			'0' { return }
		}
	}
}

function Main([string[]]$arguments) {
	$action = ''; $given = ''
	for ($i = 0; $i -lt $arguments.Count; $i++) {
		switch -regex ($arguments[$i]) {
			'^-{1,2}vita3k$' { $i++; if ($i -lt $arguments.Count) { $given = $arguments[$i] } }
			'^(install|uninstall|status|certificates)$' { $action = $arguments[$i] }
			default { [void](Fail "unknown argument $($arguments[$i])"); return 2 }
		}
	}
	if (-not (Find-Vita3K $given)) { return 1 }
	$ok = switch ($action) {
		'install' { Install-Vitals }
		'uninstall' { Uninstall-Vitals }
		'status' { Show-Status }
		'certificates' { Update-Certificates }
		default { Show-Menu; $true }
	}
	if ($ok) { return 0 } else { return 1 }
}

try {
	$code = Main $Arguments
} finally {
	Close-Payload
}
exit $code
