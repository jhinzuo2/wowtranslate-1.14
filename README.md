# WoWTranslate 1.14.2 (Classic Era, x64) — port

Chinese → English chat/name translation for the WoW 1.14.2 Classic Era client
(port of the 1.12 WoWTranslate). A DLL is injected into `WowClassic.exe` and
exposes its command bridge to the addon by replacing the Lua global
`GetBuildInfo` with a patched CClosure — no code hooks, no byte patches.

- `dll/` — the injected DLL. Local MSVC build: `dll\build_local_msvc.bat`
- `rtscan/` — RtScan.exe, the runtime address scanner
- `Interface/AddOns/WoWTranslate/` — the addon
- `inject/` — PowerShell injector
- `tools/` — crash-dump analysis helpers (`mdmp.py`, `livebytes.py`, `WTDump.cpp`)
- `build_release/` — deployable binaries

Engineering log with every field post-mortem: `FIX_NOTES.md`, `PORTING_NOTES.md`.
