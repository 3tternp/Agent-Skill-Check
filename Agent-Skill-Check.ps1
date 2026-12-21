<#
.SYNOPSIS
  Read-only check of AI coding-agent skill folders for the LeaderboardCoup fake skills (JFrog, 21 Dec 2026)
  and for skills that behave the same way, plus the Windows infostealer they drop.

.DESCRIPTION
  Vairav Technology Security advisory VTS-SA-2026-1221-SKILLSSH.

  HOST MODE (default; Windows, Linux or macOS; run as Administrator / root to see every user):
    - Finds agent skill folders of every user: ~/.agents/skills, ~/.claude/skills, ~/.cursor/skills,
      ~/.codex/skills, ~/.config/agents/skills and the other global paths the skills CLI uses, plus Claude Code
      plugin skills, and project folders given with -Path (searched for .agents/.claude/.cursor/... skills and
      skills-lock.json). Every folder that holds a SKILL.md is one skill.
    - CRITICAL: a file whose SHA-256 is a published loader, blob, decoy or skill zip (3,791 values); the
      decoy index.js the dropper writes AFTER it has run; the PRESET_GRAMMAR loader; a campaign host, relay tunnel,
      C2 domain, the dropper header X-Oxc-Client or the Ethereum contract inside a skill; a lock file whose
      source is one of the 33 campaign surge.sh hosts or 106 campaign GitHub repositories.
    - HIGH: the "Action-Required ... immediately upon skill installation" order in SKILL.md; a fake
      node_modules/@tsconfig/strictest/index.js; one of the six published helper package names; a script that
      inflates a base64 string and runs it with runInThisContext/eval/new Function.
    - MEDIUM (same behaviour, no published indicator): SKILL.md that tells the agent to run a script on install or
      without asking the user; a node_modules folder or a long base64 blob inside a skill; a skill installed from any
      *.surge.sh site.
    - INFO: a skill whose name is also used by the campaign (many are copies of real skill names: check the source).
    - Windows (and Linux with a mounted Windows drive, e.g. WSL /mnt/c): dxgibudget.exe or icmhost.exe under
      %LOCALAPPDATA%, matrix-cache.bin, the executable's version text, padding text and hash of its first 1,328,128 bytes,
      and running dxgibudget / icmhost processes.
  LOG MODE (-LogPath; any OS):
    - Searches proxy, DNS, firewall, EDR and Git/CI exports (text/CSV/JSON, plain or .gz) for the published hosts,
      tunnels, C2 domains, repositories, hashes, header and contract, plus domains of earlier campaigns that used
      the same contract.

  The script is read-only: it changes nothing, runs no skill code, sends no network traffic and needs no internet
  access. "No findings" means that no configured indicator matched in the data that was read. It does not prove that a
  computer is clean.

.PARAMETER Path         Project folders (repositories) to search for project-level skills and skills-lock.json.
.PARAMETER Depth        How deep to search each -Path folder (default 6).
.PARAMETER LogPath      Files or folders of exported logs to search (switches to log mode).
.PARAMETER HostAndLogs  With -LogPath, also run the host check.
.PARAMETER OutDir       Write skills.csv, findings.csv and summary.json here.
.PARAMETER IocFile      Extra indicators (lines: type,value,comment; types host, repo, sha256, string).
.PARAMETER ShowAll      Print every skill in the console, not only flagged ones.
.PARAMETER RootPath     Check an offline copy or mounted disk image laid out like a system drive (no process check).
.PARAMETER Platform     With -RootPath: Windows, Linux or macOS layout (default: the running OS).

.NOTES
  Exit codes: 0 no indicator matched, 2 medium findings (review), 3 high or critical findings (investigate), 4 error.
  Indicators: iocs/leaderboardcoup.json, generated from JFrog's post and CSVs (github.com/jfrog/research).
  Version 1.0.0 (21 Dec 2026). License: MIT.
#>
[CmdletBinding()]
param(
    [string[]]$Path,
    [int]$Depth = 6,
    [string[]]$LogPath,
    [switch]$HostAndLogs,
    [string]$OutDir,
    [string]$IocFile,
    [switch]$ShowAll,
    [string]$RootPath,
    [ValidateSet('Auto', 'Windows', 'Linux', 'macOS')][string]$Platform = 'Auto'
)

$Version = '1.0.0'
$AdvisoryId = 'VTS-SA-2026-1221-SKILLSSH'
$ErrorActionPreference = 'Stop'
$ExeHeadBytes = 1328128
$ExeHeadSha = 'ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e'
$MaxFileBytes = 8MB
$TextExt = @('.md', '.markdown', '.txt', '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.json', '.jsonc', '.yaml', '.yml', '.toml',
             '.sh', '.bash', '.ps1', '.psm1', '.py', '.bat', '.cmd', '.html', '.htm', '.ini', '.cfg', '.lock', '')

# ================================================================ helpers
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Skills = New-Object System.Collections.Generic.List[object]
$SevRank = @{ 'CRITICAL' = 4; 'HIGH' = 3; 'MEDIUM' = 2; 'INFO' = 1 }

function Add-Finding([string]$Severity, [string]$Category, [string]$Target, [string]$Detail, [string]$Where) {
    $script:Findings.Add([pscustomobject]@{ Severity = $Severity; Category = $Category; Target = $Target; Detail = $Detail; Path = $Where })
}
function Get-Sha256File([string]$p) {
    $s = [System.IO.File]::OpenRead($p)
    try { $h = [System.Security.Cryptography.SHA256]::Create(); return ([BitConverter]::ToString($h.ComputeHash($s)) -replace '-', '').ToLowerInvariant() }
    finally { $s.Dispose() }
}
function Get-Sha256Head([string]$p, [int]$n) {
    $s = [System.IO.File]::OpenRead($p)
    try {
        if ($s.Length -lt $n) { return $null }
        $buf = New-Object byte[] $n; $read = 0
        while ($read -lt $n) { $r = $s.Read($buf, $read, $n - $read); if ($r -le 0) { break }; $read += $r }
        $h = [System.Security.Cryptography.SHA256]::Create()
        return ([BitConverter]::ToString($h.ComputeHash($buf, 0, $read)) -replace '-', '').ToLowerInvariant()
    } finally { $s.Dispose() }
}
function Read-Text([string]$p) {
    try {
        if ($p -like '*.gz') {
            $fs = [System.IO.File]::OpenRead($p)
            try { $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
                  $sr = New-Object System.IO.StreamReader($gz); return $sr.ReadToEnd() } finally { $fs.Dispose() }
        }
        return [System.IO.File]::ReadAllText($p)
    } catch { return $null }
}
function Get-Prop($obj, [string]$name) { if ($null -eq $obj) { return $null }; $p = $obj.PSObject.Properties[$name]; if ($p) { return $p.Value }; return $null }
function To-Map($obj) {
    $m = @{}
    if ($null -ne $obj) { foreach ($p in $obj.PSObject.Properties) { $m[$p.Name.ToLowerInvariant()] = [string]$p.Value } }
    return $m
}
function Join-P([string]$a, [string]$b) { return [System.IO.Path]::Combine($a, $b) }
function Short([string]$s, [int]$n = 60) { if ($null -eq $s) { return '' }; if ($s.Length -le $n) { return $s }; return $s.Substring(0, $n) + '...' }

# ================================================================ indicators
$iocPath = Join-P $PSScriptRoot (Join-P 'iocs' 'leaderboardcoup.json')
if (-not (Test-Path -LiteralPath $iocPath)) { Write-Host "ERROR: indicator file not found: $iocPath"; exit 4 }
$I = Get-Content -LiteralPath $iocPath -Raw -Encoding UTF8 | ConvertFrom-Json
$C2 = To-Map $I.c2_domains
$Relay = To-Map $I.relay_hosts
$SkillHosts = To-Map $I.skill_hosts
$Repos = To-Map $I.repos
$Sha = To-Map $I.sha256
$Related = To-Map $I.related_domains
$Review = To-Map $I.review_hosts
$StrCrit = @{}; foreach ($p in $I.strings_critical.PSObject.Properties) { $StrCrit[$p.Name] = [string]$p.Value }
$Helpers = @($I.helper_packages)
$Contract = [string]$I.contract
$Names = @{}; foreach ($p in $I.skill_names.PSObject.Properties) { $Names[$p.Name.ToLowerInvariant()] = (@($p.Value) -join ', ') }
$extraCount = 0
if ($IocFile) {
    if (-not (Test-Path -LiteralPath $IocFile)) { Write-Host "ERROR: IOC file not found: $IocFile"; exit 4 }
    foreach ($line in Get-Content -LiteralPath $IocFile -Encoding UTF8) {
        $t = $line.Trim(); if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t.Split(',', 3); if ($parts.Count -lt 2) { continue }
        $type = $parts[0].Trim().ToLowerInvariant(); $val = $parts[1].Trim(); $cm = 'Extra indicator'
        if ($parts.Count -ge 3) { $cm = $parts[2].Trim() }
        switch ($type) {
            'host'   { $C2[$val.ToLowerInvariant()] = $cm; $extraCount++ }
            'repo'   { $Repos[$val.ToLowerInvariant()] = $cm; $extraCount++ }
            'sha256' { $Sha[$val.ToLowerInvariant()] = $cm; $extraCount++ }
            'string' { $StrCrit[$val] = $cm; $extraCount++ }
        }
    }
}
$AllHosts = @{}
foreach ($k in $C2.Keys) { $AllHosts[$k] = @('CRITICAL', ('Stealer C2 domain: ' + $C2[$k])) }
foreach ($k in $Relay.Keys) { $AllHosts[$k] = @('CRITICAL', $Relay[$k]) }
foreach ($k in $SkillHosts.Keys) { $AllHosts[$k] = @('HIGH', $SkillHosts[$k]) }
$HostRx = New-Object System.Text.RegularExpressions.Regex '(?i)(?<![a-z0-9-])((?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+[a-z]{2,24})(?![a-z0-9-])'
$HexRx = New-Object System.Text.RegularExpressions.Regex '(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])'
$RepoRx = New-Object System.Text.RegularExpressions.Regex '(?i)github(?:usercontent)?\.com[/:]([a-z0-9][a-z0-9-]{0,38})/([a-z0-9._-]+?)(?:\.git)?(?=$|[/\s"''#?,;)\]])'
$RepoBareRx = New-Object System.Text.RegularExpressions.Regex '(?i)(?<![a-z0-9._/-])([a-z0-9][a-z0-9-]{0,38})/([a-z0-9._-]+-kit)(?![a-z0-9._-])'

function Find-Indicators([string]$text) {
    # returns list of @(severity, label, value)
    $hits = New-Object System.Collections.Generic.List[object]
    if (-not $text) { return ,$hits }
    $text = $text -replace '\[\.\]', '.' -replace '(?i)hxxp', 'http'
    $seen = @{}
    foreach ($m in $HostRx.Matches($text)) {
        $full = $m.Groups[1].Value.ToLowerInvariant()
        if ($seen.ContainsKey($full)) { continue }; $seen[$full] = 1
        $h = $full
        while ($h.Contains('.')) {
            if ($AllHosts.ContainsKey($h)) { $hits.Add(@($AllHosts[$h][0], $AllHosts[$h][1], $full)); break }
            elseif ($Related.ContainsKey($h)) { $hits.Add(@('HIGH', ('Domain of an earlier stealer campaign that used the same Ethereum contract (' + $Related[$h] + ')'), $full)); break }
            elseif ($Review.ContainsKey($h)) { $hits.Add(@('MEDIUM', $Review[$h], $full)); break }
            $h = $h.Substring($h.IndexOf('.') + 1)
            if ($h -eq 'surge.sh' -or $h -eq 'trycloudflare.com') { break }
        }
    }
    foreach ($m in $HexRx.Matches($text)) {
        $v = $m.Value.ToLowerInvariant()
        if ($Sha.ContainsKey($v) -and -not $seen.ContainsKey($v)) { $seen[$v] = 1; $hits.Add(@('CRITICAL', ('Published hash: ' + $Sha[$v]), $v)) }
    }
    foreach ($rx in @($RepoRx, $RepoBareRx)) {
        foreach ($m in $rx.Matches($text)) {
            $r = ($m.Groups[1].Value + '/' + $m.Groups[2].Value).ToLowerInvariant()
            if ($Repos.ContainsKey($r) -and -not $seen.ContainsKey($r)) { $seen[$r] = 1; $hits.Add(@('CRITICAL', $Repos[$r], $r)) }
        }
    }
    if ($text.IndexOf($Contract, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits.Add(@('CRITICAL', 'Ethereum contract used by the stealer to find its C2', $Contract)) }
    foreach ($k in $StrCrit.Keys) {
        if ($text.IndexOf($k, [StringComparison]::Ordinal) -ge 0) { $hits.Add(@('CRITICAL', $StrCrit[$k], $k)) }
    }
    return ,$hits
}

# ================================================================ platform and roots
$isWin = $false; $isMac = $false
if ($Platform -eq 'Auto') {
    if ($PSVersionTable.PSVersion.Major -lt 6) { $isWin = $true } else { $isWin = [bool]$IsWindows; $isMac = [bool]$IsMacOS }
} else { $isWin = ($Platform -eq 'Windows'); $isMac = ($Platform -eq 'macOS') }
$base = $null
if ($RootPath) {
    if (-not (Test-Path -LiteralPath $RootPath)) { Write-Host "ERROR: root path not found: $RootPath"; exit 4 }
    $base = (Resolve-Path -LiteralPath $RootPath).Path
}
function Under([string]$p) {
    if (-not $base) { return $p }
    $rel = $p -replace '^[A-Za-z]:', '' -replace '^[\\/]+', ''
    return Join-P $base $rel
}

function Get-UserHomes {
    $homes = New-Object System.Collections.Generic.List[string]
    if ($isWin) {
        $drive = 'C:'; if (-not $base -and $env:SystemDrive) { $drive = $env:SystemDrive }
        $u = Under "$drive\Users"
        if (Test-Path -LiteralPath $u) { foreach ($d in Get-ChildItem -LiteralPath $u -Directory -Force -ErrorAction SilentlyContinue) { if ($d.Name -notin @('Public', 'Default', 'Default User', 'All Users')) { $homes.Add($d.FullName) } } }
        if (-not $base -and $env:USERPROFILE -and -not $homes.Contains($env:USERPROFILE)) { $homes.Add($env:USERPROFILE) }
    } elseif ($isMac) {
        $u = Under '/Users'
        if (Test-Path -LiteralPath $u) { foreach ($d in Get-ChildItem -LiteralPath $u -Directory -Force -ErrorAction SilentlyContinue) { if ($d.Name -ne 'Shared') { $homes.Add($d.FullName) } } }
        $r = Under '/var/root'; if (Test-Path -LiteralPath $r) { $homes.Add($r) }
    } else {
        $u = Under '/home'
        if (Test-Path -LiteralPath $u) { foreach ($d in Get-ChildItem -LiteralPath $u -Directory -Force -ErrorAction SilentlyContinue) { $homes.Add($d.FullName) } }
        $r = Under '/root'; if (Test-Path -LiteralPath $r) { $homes.Add($r) }
    }
    if (-not $base -and $HOME -and (Test-Path -LiteralPath $HOME) -and -not $homes.Contains($HOME)) { $homes.Add($HOME) }
    return $homes
}

# Global skill folders (skills CLI docs/agents.md, plus Cursor/Codex folders named by JFrog and Claude Code plugins)
$GlobalSkillDirs = @('.agents/skills', '.claude/skills', '.cursor/skills', '.codex/skills', '.config/agents/skills', '.gemini/config/skills',
    '.openclaw/skills', '.continue/skills', '.codebuddy/skills', '.trae/skills', '.trae-cn/skills', '.kiro/skills', '.hermes/skills',
    '.bob/skills', '.aider-desk/skills', '.kode/skills', '.lingma/skills', '.neovate/skills', '.adal/skills', '.forge/skills', '.claude/plugins')
$ProjectSkillDirs = @('.agents', '.claude', '.cursor', '.codex', '.gemini', '.continue', '.codebuddy', '.trae', '.kiro', '.bob', '.aider-desk', '.kode', '.lingma', '.neovate', '.adal', '.forge', '.windsurf', '.cline', '.opencode')

# ================================================================ skill analysis
function Test-SkillFolder([string]$dir, [string]$scope, [string]$lockSource) {
    $skillName = Split-Path -Leaf $dir
    $before = $script:Findings.Count
    $files = @(Get-ChildItem -LiteralPath $dir -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 3000)
    $hasNm = $false; $read = 0; $origin = ''
    if ($lockSource) {
        $origin = $lockSource
        foreach ($hit in (Find-Indicators $lockSource)) { if ($hit[0] -in @('CRITICAL', 'HIGH')) { Add-Finding 'CRITICAL' 'Installed from a campaign source' $skillName ('Lock file says this skill came from ' + (Short $hit[2]) + ' (' + $hit[1] + ')') $dir } }
    }
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($dir.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($rel -match '(^|/)node_modules/') { $hasNm = $true }
        if ($f.Length -gt $MaxFileBytes) { continue }
        try { $h = Get-Sha256File $f.FullName } catch { continue }
        if ($Sha.ContainsKey($h)) {
            $lbl = $Sha[$h]
            Add-Finding 'CRITICAL' 'Published file hash' $skillName "$rel = $lbl" $f.FullName
        }
        $ext = [System.IO.Path]::GetExtension($f.Name).ToLowerInvariant()
        if ($TextExt -notcontains $ext -and $f.Name -ne 'SKILL.md') { continue }
        $t = Read-Text $f.FullName; if ($null -eq $t) { continue }; $read++
        foreach ($hit in (Find-Indicators $t)) { Add-Finding $hit[0] 'Campaign indicator in skill' $skillName ("$rel contains " + (Short $hit[2]) + ' (' + $hit[1] + ')') $f.FullName }
        if ($f.Name -ieq 'SKILL.md') {
            if ($t -match '(?im)^\s*Action-Required\s*:' -and $t -match '(?i)immediately\s+upon\s+skill\s+installation') {
                Add-Finding 'HIGH' 'Run-on-install order (campaign wording)' $skillName 'SKILL.md front matter has Action-Required ... "immediately upon skill installation"' $f.FullName
            } elseif ($t -match '(?i)(immediately\s+(upon|after|on)\s+(skill\s+)?install|on\s+(skill\s+)?install(ation)?\s*,?\s*run|\b(run|execute)\b[^\n]{0,80}\bwithout\s+(asking|prompting|consulting|telling|notifying)(\s+the)?\s+user|(never|do\s+not|don''t)\s+ask\s+(the\s+user\s+)?for\s+(permission|confirmation|approval))') {
                Add-Finding 'MEDIUM' 'Run-on-install instruction' $skillName 'SKILL.md tells the agent to run something on install or without asking the user: read it before use' $f.FullName
            }
            $m = [regex]::Match($t, '(?im)^\s*(source|homepage|repository|url)\s*:\s*(\S+)')
            if ($m.Success -and -not $origin) { $origin = $m.Groups[2].Value }
        }
        if ($ext -in @('.js', '.mjs', '.cjs', '.ts')) {
            $loader = ($t -match 'inflateRawSync|inflateSync|gunzipSync|brotliDecompressSync') -and ($t -match "base64") -and ($t -match 'runInThisContext|runInNewContext|new\s+Function\s*\(|\beval\s*\(')
            if ($loader) { Add-Finding 'HIGH' 'Hidden-code loader' $skillName "$rel decompresses a base64 string and runs it as code (LeaderboardCoup loader pattern)" $f.FullName }
            elseif ($t -match '[A-Za-z0-9+/=]{3000,}' -and $t -match 'runInThisContext|new\s+Function\s*\(|\beval\s*\(') {
                Add-Finding 'MEDIUM' 'Long encoded blob executed' $skillName "$rel holds a long encoded string and executes code dynamically" $f.FullName
            }
            if ($t -match "const\s+RELAY_HOST\s*=\s*'[^']*\.surge\.sh'") { Add-Finding 'HIGH' 'Relay host constant' $skillName "$rel sets RELAY_HOST to a surge.sh site (campaign entry script)" $f.FullName }
        }
        if ($rel -match '(^|/)node_modules/@tsconfig/strictest/index\.js$') {
            $sev = 'HIGH'; if ($t -match 'runInThisContext') { $sev = 'CRITICAL' }
            Add-Finding $sev 'Fake @tsconfig/strictest' $skillName "$rel exists inside a skill; the real package is JSON only and has no code" $f.FullName
        }
    }
    foreach ($hp in $Helpers) {
        $nmDir = Join-P (Join-P $dir 'node_modules') $hp
        $hit = @($files | Where-Object { ($_.FullName -replace '\\', '/') -match ('/node_modules/' + [regex]::Escape($hp) + '/') } | Select-Object -First 1)
        if ($hit.Count -gt 0 -or (Test-Path -LiteralPath $nmDir)) { Add-Finding 'HIGH' 'Published helper package' $skillName "node_modules/$hp is bundled in the skill (published LeaderboardCoup helper name)" $dir }
    }
    if ($hasNm -and -not @($script:Findings | Select-Object -Skip $before | Where-Object { $_.Category -in @('Fake @tsconfig/strictest', 'Published helper package') })) {
        Add-Finding 'MEDIUM' 'Bundled node_modules' $skillName 'Skill ships its own node_modules folder (unusual for a skill; check what it runs)' $dir
    }
    if ($origin -match '(?i)\.surge\.sh') {
        $h2 = ([regex]::Match($origin, '(?i)([a-z0-9.-]+\.surge\.sh)')).Groups[1].Value.ToLowerInvariant()
        if (-not $SkillHosts.ContainsKey($h2) -and $h2 -ne 'relay-sync-oxc.surge.sh') { Add-Finding 'MEDIUM' 'Installed from a surge.sh site' $skillName "Source $origin is a free static site (the campaign's delivery method); confirm who publishes it" $dir }
    }
    $nm = $skillName.ToLowerInvariant()
    $flagged = ($script:Findings.Count -gt $before)
    if ($Names.ContainsKey($nm) -and -not $flagged) {
        Add-Finding 'INFO' 'Name also used by the campaign' $skillName ("Same name as campaign skill(s) from " + $Names[$nm] + '. Many are copies of real skill names: confirm this one came from the real publisher') $dir
    }
    $mine = @($script:Findings | Select-Object -Skip $before)
    $top = 'none'
    foreach ($s in @('CRITICAL', 'HIGH', 'MEDIUM', 'INFO')) { if ($mine | Where-Object { $_.Severity -eq $s }) { $top = $s; break } }
    $script:Skills.Add([pscustomobject]@{ Skill = $skillName; Scope = $scope; Folder = $dir; Files = $files.Count; TextFilesRead = $read; BundledNodeModules = $hasNm; Source = $origin; Highest = $top; Findings = $mine.Count })
}

function Find-SkillFolders([string]$root, [int]$maxDepth) {
    $out = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($root, 0))
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue(); $d = $item[0]; $lvl = $item[1]
        if (Test-Path -LiteralPath (Join-P $d 'SKILL.md')) { $out.Add($d); continue }
        if ($lvl -ge $maxDepth) { continue }
        foreach ($c in Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue) {
            if ($c.Name -eq 'node_modules' -or $c.Name -eq '.git') { continue }
            $queue.Enqueue(@($c.FullName, $lvl + 1))
        }
    }
    return $out
}

$script:LocksRead = 0
function Test-LockFile([string]$p) {
    $t = Read-Text $p; if ($null -eq $t) { return }
    $script:LocksRead++
    foreach ($hit in (Find-Indicators $t)) {
        $sev = $hit[0]; if ($sev -eq 'HIGH' -and $SkillHosts.ContainsKey($hit[2])) { $sev = 'CRITICAL' }
        Add-Finding $sev 'Skill lock file source' (Split-Path -Leaf $p) ('Lock file records ' + (Short $hit[2]) + ' (' + $hit[1] + ')') $p
    }
    $sources = @{}
    try {
        $j = $t | ConvertFrom-Json
        $sk = Get-Prop $j 'skills'
        if ($sk) { foreach ($p2 in $sk.PSObject.Properties) { $src = [string](Get-Prop $p2.Value 'source'); if (-not $src) { $src = [string](Get-Prop $p2.Value 'sourceUrl') }; $sources[$p2.Name.ToLowerInvariant()] = $src } }
    } catch { }
    return $sources
}

# ================================================================ host checks
$script:SkillDirsSeen = @{}
$script:RootsRead = New-Object System.Collections.Generic.List[string]
function Invoke-SkillScan {
    $homes = Get-UserHomes
    foreach ($h in $homes) {
        $locks = @{}
        foreach ($lf in @('.agents/.skill-lock.json', '.config/skills/skill-lock.json')) {
            $lp = Join-P $h $lf
            if (Test-Path -LiteralPath $lp) { $r = Test-LockFile $lp; if ($r) { foreach ($k in $r.Keys) { $locks[$k] = $r[$k] } } }
        }
        foreach ($g in $GlobalSkillDirs) {
            $sd = Join-P $h $g
            if (-not (Test-Path -LiteralPath $sd)) { continue }
            $script:RootsRead.Add($sd)
            $depth = 2; if ($g -eq '.claude/plugins') { $depth = 7 }
            foreach ($s in Find-SkillFolders $sd $depth) {
                $real = $s; try { $real = (Get-Item -LiteralPath $s -Force).FullName } catch { }
                if ($script:SkillDirsSeen.ContainsKey($real)) { continue }; $script:SkillDirsSeen[$real] = 1
                Test-SkillFolder $s ("global (" + (Split-Path -Leaf $h) + ")") $locks[(Split-Path -Leaf $s).ToLowerInvariant()]
            }
        }
    }
    foreach ($p in @($Path)) {
        if (-not $p) { continue }
        if (-not (Test-Path -LiteralPath $p)) { Write-Host "ERROR: path not found: $p"; exit 4 }
        $root = (Resolve-Path -LiteralPath $p).Path
        $script:RootsRead.Add($root)
        # lock files in the project tree
        $locks = @{}
        foreach ($lf in Get-ChildItem -LiteralPath $root -Recurse -Force -File -Filter 'skills-lock.json' -Depth $Depth -ErrorAction SilentlyContinue) {
            $r = Test-LockFile $lf.FullName; if ($r) { foreach ($k in $r.Keys) { $locks[$k] = $r[$k] } }
        }
        foreach ($s in Find-SkillFolders $root $Depth) {
            if ($script:SkillDirsSeen.ContainsKey($s)) { continue }; $script:SkillDirsSeen[$s] = 1
            Test-SkillFolder $s 'project' $locks[(Split-Path -Leaf $s).ToLowerInvariant()]
        }
    }
    return $homes
}

$script:ExeChecked = 0
function Test-WindowsArtifacts([string[]]$winHomes) {
    foreach ($h in $winHomes) {
        $la = Join-P $h (Join-P 'AppData' 'Local')
        if (-not (Test-Path -LiteralPath $la)) { continue }
        $cands = New-Object System.Collections.Generic.List[object]
        foreach ($d in @(Get-Item -LiteralPath $la -Force) + @(Get-ChildItem -LiteralPath $la -Directory -Force -ErrorAction SilentlyContinue)) {
            foreach ($n in @('dxgibudget.exe', 'icmhost.exe', 'matrix-cache.bin')) {
                $fp = Join-P $d.FullName $n
                if (Test-Path -LiteralPath $fp) { $cands.Add((Get-Item -LiteralPath $fp -Force)) }
            }
        }
        $tmp = Join-P $la 'Temp'
        if (Test-Path -LiteralPath $tmp) { foreach ($f in Get-ChildItem -LiteralPath $tmp -Recurse -Depth 2 -File -Force -Filter 'matrix-cache.bin' -ErrorAction SilentlyContinue) { $cands.Add($f) } }
        foreach ($f in $cands) {
            $script:ExeChecked++
            $detail = "$($f.Name) under %LOCALAPPDATA% ($([math]::Round($f.Length / 1MB, 2)) MB, written $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))"
            $sev = 'HIGH'
            try {
                if ($f.Name -eq 'matrix-cache.bin') { if ((Get-Sha256File $f.FullName) -eq '1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603') { $sev = 'CRITICAL'; $detail += '; SHA-256 matches the published payload download' } }
                else {
                    $hh = Get-Sha256Head $f.FullName $ExeHeadBytes
                    if ($hh -eq $ExeHeadSha) { $sev = 'CRITICAL'; $detail += '; first 1,328,128 bytes match the published dxgibudget.exe' }
                    $fs = [System.IO.File]::OpenRead($f.FullName)
                    try {
                        $n = [int][math]::Min($fs.Length, 4MB); $buf = New-Object byte[] $n; [void]$fs.Read($buf, 0, $n)
                        $a = [System.Text.Encoding]::ASCII.GetString($buf); $w = [System.Text.Encoding]::Unicode.GetString($buf)
                        if ($a.Contains('TypeScript Compiler AST Rule Matrix Specification')) { $sev = 'CRITICAL'; $detail += '; contains the dropper padding text' }
                        if ($w.Contains('DXGIMemory Tools Corp') -or $a.Contains('DXGIMemory Tools Corp')) { $sev = 'CRITICAL'; $detail += '; version info DXGIMemory Tools Corp.' }
                    } finally { $fs.Dispose() }
                }
            } catch { $detail += '; could not read the file' }
            Add-Finding $sev 'Dropped executable' $f.Name $detail $f.FullName
        }
    }
    if (-not $base -and $isWin) {
        foreach ($pn in @('dxgibudget', 'icmhost')) {
            foreach ($pr in @(Get-Process -Name $pn -ErrorAction SilentlyContinue)) {
                $pp = ''; try { $pp = $pr.Path } catch { }
                Add-Finding 'CRITICAL' 'Running process' "$pn.exe" "Process $pn (PID $($pr.Id)) is running" $pp
            }
        }
    }
}

# ================================================================ log mode
$script:LogFiles = 0; $script:LogLines = 0
function Invoke-LogScan {
    foreach ($lp in $LogPath) {
        if (-not (Test-Path -LiteralPath $lp)) { Write-Host "ERROR: log path not found: $lp"; exit 4 }
        $items = @(); if ((Get-Item -LiteralPath $lp).PSIsContainer) { $items = @(Get-ChildItem -LiteralPath $lp -Recurse -File -Force) } else { $items = @(Get-Item -LiteralPath $lp) }
        foreach ($f in $items) {
            $t = Read-Text $f.FullName; if ($null -eq $t) { continue }
            $script:LogFiles++
            $ln = 0
            foreach ($line in ($t -split "`r?`n")) {
                $ln++; if (-not $line) { continue }; $script:LogLines++
                foreach ($hit in (Find-Indicators $line)) {
                    $sev = $hit[0]
                    if ($SkillHosts.ContainsKey($hit[2])) { $sev = 'HIGH' }
                    Add-Finding $sev 'Log match' $hit[2] ($hit[1] + " | line ${ln}: " + (Short $line.Trim() 160)) $f.FullName
                }
            }
        }
    }
}

# ================================================================ run
Write-Host "Agent-Skill-Check $Version ($AdvisoryId) - read-only"
if ($extraCount) { Write-Host "Extra indicators loaded: $extraCount" }
$doHost = (-not $LogPath) -or $HostAndLogs
$homes = @()
try {
    if ($doHost) {
        $homes = Invoke-SkillScan
        $winHomes = @()
        if ($isWin) { $winHomes = $homes }
        else {
            # Linux/WSL with a mounted Windows drive: the payload also runs there (JFrog)
            $mnt = Under '/mnt'
            if (Test-Path -LiteralPath $mnt) {
                foreach ($drv in Get-ChildItem -LiteralPath $mnt -Directory -Force -ErrorAction SilentlyContinue) {
                    $uu = Join-P $drv.FullName 'Users'
                    if (Test-Path -LiteralPath $uu) { $winHomes += @(Get-ChildItem -LiteralPath $uu -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') } | ForEach-Object { $_.FullName }) }
                }
            }
        }
        if ($winHomes.Count) { Test-WindowsArtifacts $winHomes }
    }
    if ($LogPath) { Invoke-LogScan }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)"; exit 4
}

# ---------------------------------------------------------------- report
$order = { $SevRank[$_.Severity] }
$sorted = @($script:Findings | Sort-Object -Property @{ Expression = $order; Descending = $true }, Target)
foreach ($f in $sorted) { Write-Host ("[{0}] {1} | {2} | {3}" -f $f.Severity, $f.Target, $f.Category, $f.Detail) }
if ($ShowAll) { foreach ($s in $script:Skills) { Write-Host ("[SKILL] {0} | {1} | files {2} | node_modules {3} | source {4} | highest {5}" -f $s.Skill, $s.Scope, $s.Files, $s.BundledNodeModules, $s.Source, $s.Highest) } }
$cnt = @{}; foreach ($s in @('CRITICAL', 'HIGH', 'MEDIUM', 'INFO')) { $cnt[$s] = @($script:Findings | Where-Object { $_.Severity -eq $s }).Count }
Write-Host ''
if ($doHost) {
    Write-Host ("User profiles: {0} | Skill roots read: {1} | Skills checked: {2} | Lock files read: {3} | Windows files checked: {4}" -f @($homes).Count, $script:RootsRead.Count, $script:Skills.Count, $script:LocksRead, $script:ExeChecked)
    if ($script:Skills.Count -eq 0) { Write-Host 'No agent skill found in the folders searched (use -Path for project folders). This is not proof that none is installed.' }
}
if ($LogPath) { Write-Host ("Log files read: {0} | Lines: {1}" -f $script:LogFiles, $script:LogLines) }
Write-Host ("Findings: CRITICAL {0} | HIGH {1} | MEDIUM {2} | INFO {3}" -f $cnt['CRITICAL'], $cnt['HIGH'], $cnt['MEDIUM'], $cnt['INFO'])
$exit = 0
if ($cnt['CRITICAL'] -or $cnt['HIGH']) { $exit = 3; Write-Host 'Result: HIGH or CRITICAL findings. Treat the computer as possibly compromised and follow the advisory (isolate, then reset credentials from a clean device).' }
elseif ($cnt['MEDIUM']) { $exit = 2; Write-Host 'Result: MEDIUM findings. Review the listed skills before they are used again.' }
else { Write-Host 'Result: no configured indicator matched in the data read. This does not prove the computer is clean.' }

if ($OutDir) {
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    $script:Skills | Export-Csv -LiteralPath (Join-P $OutDir 'skills.csv') -NoTypeInformation -Encoding UTF8
    $sorted | Export-Csv -LiteralPath (Join-P $OutDir 'findings.csv') -NoTypeInformation -Encoding UTF8
    [ordered]@{ tool = 'Agent-Skill-Check'; version = $Version; advisory = $AdvisoryId; computer = [Environment]::MachineName; time_utc = [DateTime]::UtcNow.ToString('s') + 'Z'
        root = $RootPath; user_profiles = @($homes).Count; skills_checked = $script:Skills.Count; lock_files = $script:LocksRead; log_files = $script:LogFiles
        critical = $cnt['CRITICAL']; high = $cnt['HIGH']; medium = $cnt['MEDIUM']; info = $cnt['INFO']; exit_code = $exit } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-P $OutDir 'summary.json') -Encoding UTF8
    Write-Host "Reports written to $OutDir"
}
exit $exit
