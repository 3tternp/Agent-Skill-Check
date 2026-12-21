# Changelog

## 1.0.0 (21 December 2026)

- First release for Vairav advisory VTS-SA-2026-1221-SKILLSSH (LeaderboardCoup fake skills on skills.sh).
- Host mode: global and project skill folders of every user, Claude Code plugin skills, `skills-lock.json` and
  `~/.agents/.skill-lock.json`; published hashes, loader markers, hosts, repositories and strings; behaviour rules for
  run-on-install instructions, bundled helpers and hidden-code loaders.
- Windows artefacts (also on WSL-mounted drives): `dxgibudget.exe`, `icmhost.exe`, `matrix-cache.bin`, padding text,
  version information, hash of the first 1,328,128 bytes, running processes.
- Log mode for proxy, DNS, firewall, EDR and Git/CI exports (plain or `.gz`).
- Indicators from JFrog's post and CSVs (21 Dec 2026), plus related-campaign domains from Unit 42 and Huntress.
- 27 offline tests.
