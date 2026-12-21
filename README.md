# Agent-Skill-Check

Read-only PowerShell check for **malicious AI coding-agent skills**, written for Vairav Technology Security advisory
**VTS-SA-2026-1221-SKILLSSH** (LeaderboardCoup: fake skills on the skills.sh directory that drop a Windows infostealer).

It looks for the indicators JFrog published on 21 December 2026 **and** for skills that behave the same way, so it
stays useful when the operator renames packages, scripts and hosts.

> The script changes nothing, runs no skill code, sends no network traffic and needs no internet access.
> "No findings" means that no configured indicator matched in the data that was read. It does **not** prove that a
> computer is clean.

## What it checks

**Skill folders (host mode, every user profile):** `~/.agents/skills`, `~/.claude/skills`, `~/.cursor/skills`,
`~/.codex/skills`, `~/.config/agents/skills` and the other global folders used by the `skills` CLI, Claude Code plugin
skills (`~/.claude/plugins`), the global lock file `~/.agents/.skill-lock.json`, and any project folder you pass with
`-Path` (searched for skill folders and `skills-lock.json`). Every folder that holds a `SKILL.md` is checked.

| Severity | What is found |
|---|---|
| CRITICAL | File SHA-256 matches a published loader, blob, decoy or skill zip (3,791 values); the **decoy `index.js` the dropper writes after it has run**; the `const PRESET_GRAMMAR = '` loader or its blob prefixes; a campaign host, relay tunnel, C2 domain, `X-Oxc-Client` header or the Ethereum contract inside a skill; a lock file whose source is one of the 33 campaign `surge.sh` hosts or 106 campaign GitHub `-kit` repositories |
| HIGH | `Action-Required: ... immediately upon skill installation` in `SKILL.md`; a `node_modules/@tsconfig/strictest/index.js` inside a skill (the real package has no code); one of the six published helper package names; a script that decompresses a base64 string and runs it with `runInThisContext`, `eval` or `new Function`; `RELAY_HOST` set to a `surge.sh` site |
| MEDIUM | Same behaviour without a published indicator: `SKILL.md` tells the agent to run something on install or without asking the user; a bundled `node_modules` folder; a long encoded string executed dynamically; a skill installed from any `*.surge.sh` site |
| INFO | The skill's name is also used by the campaign. Most campaign names copy real skills (`pdf`, `frontend-design`, `mcp-builder`), so confirm the source; INFO does not change the exit code |

**Windows artefacts** (Windows, and Linux/WSL with a mounted Windows drive such as `/mnt/c`, where the payload also runs):
`dxgibudget.exe` or `icmhost.exe` directly under `%LOCALAPPDATA%` or one folder below it, `matrix-cache.bin`, the
executable's padding text and version information, the SHA-256 of its first 1,328,128 bytes (the dropper appends
~2 MB of per-victim padding, so the whole-file hash differs on every victim), and running `dxgibudget` / `icmhost`
processes.

**Logs (`-LogPath`):** proxy, DNS, firewall, EDR and Git/CI exports (text, CSV, JSON, plain or `.gz`) for the
published hosts, tunnels, C2 domains, repositories, hashes, header, endpoints and contract. `rpc.mevblocker.io` is a
legitimate Ethereum endpoint and is reported as MEDIUM for review. Domains of earlier stealer campaigns that used the
same Ethereum contract (Unit 42 Remus, Huntress GTA VI case) are reported as HIGH with their source.

## Run it

```powershell
git clone https://github.com/3tternp/Agent-Skill-Check.git
cd Agent-Skill-Check

# Windows, as Administrator: every user, plus your source folders, with reports
powershell -ExecutionPolicy Bypass -File .\Agent-Skill-Check.ps1 -Path C:\src -OutDir C:\IR\skills

# Linux / macOS / WSL
sudo pwsh ./Agent-Skill-Check.ps1 -Path ~/src -OutDir ./report

# Search exported proxy or DNS logs
pwsh ./Agent-Skill-Check.ps1 -LogPath ./export/proxy ./export/dns.log.1.gz
```

| Parameter | Use |
|---|---|
| `-Path <folders>` | Project folders (repositories) to search for project-level skills and `skills-lock.json` |
| `-Depth <n>` | How deep to search each `-Path` folder (default 6) |
| `-LogPath <files/folders>` | Search exported logs (log mode). Add `-HostAndLogs` to run the host check as well |
| `-OutDir <folder>` | Write `skills.csv` (every skill), `findings.csv` and `summary.json` |
| `-IocFile <file>` | Extra indicators published later, one per line: `type,value,comment` with type `host`, `repo`, `sha256` or `string` |
| `-ShowAll` | Print every skill, not only flagged ones |
| `-RootPath <folder>` `-Platform Windows\|Linux\|macOS` | Check an offline copy or mounted disk image (no process check) |

**Exit codes:** `0` no configured indicator matched (not proof of a clean computer) · `2` MEDIUM findings, review ·
`3` HIGH or CRITICAL findings, investigate · `4` error.

## If it reports HIGH or CRITICAL

Follow section 6 of the advisory. In short (JFrog): isolate the computer; from a **clean device** change every
password saved in its browsers and sign out of all sessions (e-mail, source control, cloud consoles, package
registries); treat crypto wallets on it as compromised; rotate API tokens and keys stored on or reachable from it;
remove the skill; then reinstall Windows. On macOS or Linux without a mounted Windows drive the payload exits before
doing anything, but remove the skill anyway.

## Indicators

`iocs/leaderboardcoup.json` is generated from JFrog's post and its two CSVs (3,778 `surge.sh` skills with zip
digests; 1,272 GitHub `-kit` skills in 106 repositories), published in
[github.com/jfrog/research](https://github.com/jfrog/research). Related-campaign domains come from
[Unit 42 timely threat intel](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) and
[Huntress threat-intel](https://github.com/huntresslabs/threat-intel). No indicator was added by Vairav.

Do **not** block `surge.sh`, `trycloudflare.com`, `skills.sh` or `github.com` as a whole: they are legitimate services.
Block the listed host names and repositories only.

## Tests

```powershell
pwsh ./tests/run-tests.ps1
```

27 offline tests with harmless fixtures (text and dummy files laid out like real skill folders; no malware, no working
loader). Version 1.0.0 was tested on PowerShell 7.5 on Linux with Windows, Linux, WSL and project layouts, and run
against 125 legitimate skills on a test machine (no MEDIUM or higher findings, 12 INFO name matches). Windows
PowerShell 5.1 and live Windows paths are covered by the CI workflow but had not been run when this version was
published.

PowerShell 7 itself may send start-up telemetry; set `POWERSHELL_TELEMETRY_OPTOUT=1` if that matters to you. The
script makes no network requests.

## Source

JFrog Security Research (Yair Benamou, David Cohen), *LeaderboardCoup - Massive skills.sh campaign uses 4,000+ "top
rated" malicious skills to deliver a Windows infostealer*, 21 December 2026:
https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/

## License

MIT. Provided as is, without warranty. Review the script and follow your change policy before running it.
