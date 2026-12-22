# The rest of an emulator's installer for Windows, after start.bat and the emulator's own part
# (vita3k/emulator.ps1, rpcs3/emulator.ps1), which installers.py puts before it. That part sets
# $Emulator, $Option, $Module, $Firmware, $Signature, $FolderLacks, $Live and $DnsNote, as
# install.sh's comment has them, and
#   $Process, $FolderHint    the emulator's process (its .exe's name), and the folder picker's hint
# and has these functions, which can read $script:Folder, the emulator's folder, once it's found:
#   Use-Folder DIR           sets $script:Folder, and what depends on it, if that's the emulator's
#   Get-Candidates           where the folder can be, after this file's own and the running emulator's
#   Show-Folders, Show-Note, VitalsDir, External NAME, Install-More, LogNote, Show-MoreOptions,
#   Choose-Option CHOICE     as install.sh's
#   Get-SonyTexts            Sony's certificates, which Mozilla's leave out
#
# PowerShell's names ignore case: $Release is this file's version, $version the installed one

$ErrorActionPreference = 'Stop'
$Release = '@VERSION@'
$MozillaUrl = 'https://curl.se/ca/cacert.pem'
$Self = $env:VITALS_SELF
# The .bat's arguments, a quoted one kept whole
$Arguments = @([regex]::Matches([string]$env:VITALS_ARGS, '"[^"]*"|\S+') | ForEach-Object { $_.Value.Trim('"') })

$script:Folder = $null
$script:Payload = $null

function Say([string]$text) { Write-Host $text }
function Fail([string]$text) { Write-Host "Error: $text" -ForegroundColor Red; $false }
function Pause-Menu { if ([Environment]::UserInteractive) { [void](Read-Host "`nPress Enter to go back to the menu") } }

# ---- the emulator's folder ----

# A top-level "key: value" of a YAML file, unquoted
function Get-YamlValue([string]$file, [string]$key) {
	if (-not $file) { return '' }
	foreach ($line in [IO.File]::ReadAllLines($file)) {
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

function Pick-Folder {
	try {
		Add-Type -AssemblyName System.Windows.Forms
		$dialog = New-Object System.Windows.Forms.FolderBrowserDialog
		$dialog.Description = "$Emulator's folder ($FolderHint)"
		if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dialog.SelectedPath }
	} catch { }
	return $null
}

function Find-Folder([string]$given) {
	if ($given) {
		if (-not (Use-Folder $given)) { return (Fail "$given isn't $Emulator's folder ($FolderLacks)") }
		return $true
	}
	$candidates = @()
	if ($Self) { $candidates += Split-Path -Parent $Self }
	$candidates += Get-Process -Name $Process -ErrorAction SilentlyContinue | ForEach-Object { try { Split-Path -Parent $_.Path } catch { } }
	$candidates += Get-Candidates
	foreach ($dir in $candidates) { if (Use-Folder $dir) { return $true } }
	while (-not $script:Folder) {
		Say "$Emulator's folder wasn't found. Pick the folder $Process.exe is in, or type its path."
		$answer = Read-Host 'Press Enter to pick it, type a path, or Q to quit'
		if ($answer -eq 'q' -or $answer -eq 'Q') { return $false }
		$dir = if ($answer) { $answer.Trim('"') } else { Pick-Folder }
		if (-not (Use-Folder $dir) -and $dir) { Say "That isn't $Emulator's folder." }
	}
	return $true
}

function Test-Running { [bool](Get-Process -Name $Process -ErrorAction SilentlyContinue) }

# ---- what this file carries ----

function Open-Payload {
	if ($script:Payload) { return $true }
	try {
		$text = [IO.File]::ReadAllText($Self)
		$marker = [char]10 + '__VITALS_' + 'PAYLOAD__'
		$at = $text.IndexOf($marker)
		$data = [Convert]::FromBase64String(($text.Substring($at + $marker.Length) -replace '\s', ''))
		$dir = Join-Path ([IO.Path]::GetTempPath()) ("vitals-$Option-" + [Guid]::NewGuid().ToString('N'))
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

# ---- vitals' files in the emulator ----

function SystemDir { Join-Path (VitalsDir) 'system' }
function FlagsDir { Join-Path (VitalsDir) 'flags' }

function Test-VitalsModule([string]$path) {
	if (-not (Test-Path -LiteralPath $path)) { return $false }
	$stream = [IO.File]::OpenRead($path)
	try {
		$bytes = New-Object byte[] 10
		[void]$stream.Read($bytes, 0, 10)
		return ('{0:x2}{1:x2}' -f $bytes[8], $bytes[9]).StartsWith($Signature)
	} finally { $stream.Close() }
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
function BuildName([string]$name, [int]$level, [string]$crypto = '') {
	if ($level -eq 0) { "$name$crypto.$Module" } else { "$name$crypto-debug$level.$Module" }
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
	foreach ($name in "libssl.$Module", "libhttp.$Module") {
		$kept = Join-Path $sony $name
		$current = External $name
		if (Test-Path -LiteralPath $kept) { continue }
		if (-not (Test-Path -LiteralPath $current)) { return (Fail "$Emulator has no ${name}: install the $Firmware in $Emulator first") }
		if (Test-VitalsModule $current) {
			return (Fail "$Emulator's $name is already vitals' and Sony's isn't kept: reinstall the firmware in $Emulator, then vitals")
		}
		Copy-Item -LiteralPath $current -Destination $kept
		Say "Kept Sony's $name"
	}
	return $true
}

# The emulator's modules as the Options say: vitals' libssl unless TLS is off, vitals' libhttp unless HTTP is off
function Apply-Switches {
	$tls = Join-Path (SystemDir) "libssl.$Module"
	$http = Join-Path (SystemDir) "libhttp.$Module"
	if (Test-Flag 'tls.off') { $tls = Join-Path (SystemDir) "sony\libssl.$Module" }
	if (Test-Flag 'http.off') { $http = Join-Path (SystemDir) "sony\libhttp.$Module" }
	(Put $tls (External "libssl.$Module")) -and (Put $http (External "libhttp.$Module"))
}

function Copy-Builds([int]$level) {
	if (-not (Open-Payload)) { return $false }
	[void](New-Item -ItemType Directory -Force -Path (SystemDir), (FlagsDir))
	if (-not ((Put (Join-Path $script:Payload (BuildName 'libssl' $level (CryptoSuffix))) (Join-Path (SystemDir) "libssl.$Module")) -and
			(Put (Join-Path $script:Payload (BuildName 'libhttp' $level)) (Join-Path (SystemDir) "libhttp.$Module")))) { return $false }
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
	if ($installed -and (Test-Running)) { [void](Fail "$Emulator is running: close it first"); return }
	Set-Flag $name (-not (Test-Flag $name))
	if ($installed -and (Copy-Builds (Get-DebugLevel))) { [void](Apply-Switches) }
}

# A certificate block's base64, whatever its line breaks
function Get-Body([string]$text) { $text -replace '[^A-Za-z0-9+/=]', '' }

# Mozilla's bundle without the certificates Sony's list has: the apps' store_certs.c, on whole
# certificate blocks matched by their base64
function Write-Mozilla([string]$from, [string]$to) {
	if (-not (Open-Payload)) { return $false }
	$sony = New-Object 'System.Collections.Generic.HashSet[string]'
	foreach ($text in @(Get-SonyTexts)) {
		foreach ($match in [regex]::Matches($text, '-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----')) {
			[void]$sony.Add((Get-Body $match.Groups[1].Value))
		}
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
	if (Test-Running) { return (Fail "$Emulator is running: close it first") }
	if (-not (Test-Path -LiteralPath (External "libssl.$Module"))) { return (Fail "$Emulator has no firmware: install it first (File, Install Firmware)") }
	if (-not (Open-Payload)) { return $false }
	[void](New-Item -ItemType Directory -Force -Path (SystemDir), (FlagsDir), (Join-Path (VitalsDir) 'logs'))
	if (-not (Keep-Sony)) { return $false }
	if (-not (Copy-Builds (Get-DebugLevel))) { return $false }
	if (-not (Install-More)) { return $false }
	$bundle = Join-Path (SystemDir) 'mozilla-certs.pem'
	if (Test-Path -LiteralPath $bundle) { Say "Kept Mozilla's certificates already in $bundle" }
	elseif (-not (Write-Mozilla (Join-Path $script:Payload 'cacert.pem') $bundle)) { return $false }
	$redirects = Join-Path (VitalsDir) 'redirects.txt'
	if (Test-Path -LiteralPath $redirects) { Say "Kept $redirects" }
	else { Copy-Item -LiteralPath (Join-Path $script:Payload 'redirects.txt') -Destination $redirects; Say "Wrote the example $redirects" }
	if (-not (Apply-Switches)) { return $false }
	[IO.File]::WriteAllText((Join-Path (SystemDir) 'installed.txt'), "version=$Release`n")
	Remove-Item -LiteralPath (Join-Path (VitalsDir) 'logs\vitals.log') -ErrorAction SilentlyContinue
	if (-not $version) { Say "vitals $Release installed" }
	elseif ($version -eq $Release) { Say "vitals $Release reinstalled" }
	else { Say "vitals $version replaced with $Release" }
	Show-Note
	return $true
}

function Uninstall-Vitals {
	if (Test-Running) { return (Fail "$Emulator is running: close it first") }
	foreach ($name in "libssl.$Module", "libhttp.$Module") {
		$kept = Join-Path (SystemDir) "sony\$name"
		if (Test-Path -LiteralPath $kept) {
			if (-not (Put $kept (External $name))) { return $false }
			Say "Put Sony's $name back"
		} elseif (Test-VitalsModule (External $name)) {
			Say "Sony's $name isn't kept: reinstall the firmware in $Emulator to get it back"
		}
	}
	foreach ($file in "system\sony\libssl.$Module", "system\sony\libhttp.$Module", "system\libssl.$Module", "system\libhttp.$Module",
		'system\sony-certs.pem', 'system\mozilla-certs.pem', 'system\installed.txt', 'flags\debug.1', 'flags\debug.2',
		'flags\crypto.full', 'flags\crypto.pq', 'logs\vitals.log', 'logs\vitals-app.log') {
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
		if (Write-Mozilla $download $to) { Say "Written to $to"; return $true }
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
	if (-not (Test-Flag 'tls.off') -and -not (Test-VitalsModule (External "libssl.$Module"))) {
		return "$version, but $Emulator's libssl is Sony's again (a firmware reinstall?): Reinstall"
	}
	return "$version installed, debug output $(LevelName (Get-DebugLevel))"
}

function TlsState { if (Test-Flag 'tls.off') { 'Off (Sony TLS)' } else { 'On (vitals TLS)' } }
function HttpState {
	if (Test-Flag 'http.off') { 'Off (Sony HTTP, no redirects)' }
	elseif (Test-Flag 'redirects.off') { 'Redirects off (vitals HTTP)' }
	else { 'On (vitals HTTP and redirects)' }
}

function Show-Status {
	Say "${Emulator}: $($script:Folder)"
	Show-Folders
	Say "vitals: $(Get-StatusLine)"
	Say "TLS: $(TlsState)"
	Say "HTTP: $(HttpState)"
	Say "Crypto: $(CryptoName), key exchange: $(ExchangeName)"
	$date = Get-CertificatesDate
	if ($date) { Say "Certificates: last update $date" }
	Show-Note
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
	if (Test-Running) { Say "$Emulator is running: the change applies $Live" }
	[void](Apply-Switches)
}

function Show-Options {
	while ($true) {
		Say ''
		Say 'Options'
		Say "  1) TLS: $(TlsState)"
		Say "  2) HTTP: $(HttpState)"
		Say "  3) Debug output: $(LevelName (Get-DebugLevel))$(LogNote)"
		Say "  4) Crypto: $(CryptoName) (Lite: what consoles need, smaller; Full: every algorithm, faster)"
		Say "  5) Key exchange: $(ExchangeName) (Post-quantum also offers X25519MLKEM768)"
		Show-MoreOptions
		Say "     $DnsNote"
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
					if (Test-Running) { [void](Fail "$Emulator is running: close it first") }
					elseif (Copy-Builds $level) { [void](Apply-Switches) }
				} else {
					Set-Flag 'debug.1' $false; Set-Flag 'debug.2' $false
					if ($level -ne 0) { Set-Flag "debug.$level" $true }
				}
			}
			'4' { Switch-Crypto 'crypto.full' }
			'5' { Switch-Crypto 'crypto.pq' }
			{ $_ -eq '0' -or -not $_ } { return }
			default { Choose-Option $_ }
		}
	}
}

function Show-Menu {
	while ($true) {
		$version = Get-InstalledVersion
		Say ''
		Say "vitals $Release for $Emulator"
		Say "${Emulator}: $($script:Folder)"
		Say "vitals: $(Get-StatusLine)"
		$date = Get-CertificatesDate
		if ($date) { Say "Certificates: last update $date" }
		Show-Note
		if (Test-Running) { Say "Note: $Emulator is running: close it before installing or uninstalling" }
		Say ''
		if (-not $version) { Say '  1) Install: lets games connect to modern secure (TLS 1.2 and 1.3) sites' }
		elseif ($version -ne $Release) { Say "  1) Update: replaces vitals $version with $Release" }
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
			"^-{1,2}$Option`$" { $i++; if ($i -lt $arguments.Count) { $given = $arguments[$i] } }
			'^(install|uninstall|status|certificates)$' { $action = $arguments[$i] }
			default { [void](Fail "unknown argument $($arguments[$i])"); return 2 }
		}
	}
	if (-not (Find-Folder $given)) { return 1 }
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
