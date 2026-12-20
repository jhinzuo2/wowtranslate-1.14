# PORTING NOTES - WoWTranslate 1.12 -> 1.14.2 Classic Era (x64)

This is the engineering log of the port: what changed, why, what is verified,
what you must do before it runs, and what to expect at each step.

## -1. v0.19: the hookless bridge (current)

Field verdict from v0.16-v0.18 (full logs and the decision table in
FIX_NOTES.md): the modified client's code pages are a read-only mapped view
(no byte patch can ever succeed), and the client's protection kills the
process during world load when a debug register is armed and/or a foreign
VEH is in the handler chain — even in pure observer mode with the context
never touched, with traps=0 from arming to death. Interception via exceptions
and debug registers is therefore off the table on this client.

v0.19 stops intercepting and starts *registering*: the DLL calls the
client's own `lua_pushcclosure` + `lua_setfield` on the game's main thread
(from inside a window-proc subclass — the message pump, where Lua is
guaranteed idle) and points the `GetBuildInfo` **Lua global** at
`detoured_GetBuildInfo`. No code is patched, no debug register is armed, no
exception handler is installed; the only thing that changes is one entry in
the Lua global table. The worker thread re-requests the swap every 15 s so
client-side re-registration passes (glue cleanup, `/reload`) cannot orphan
it. The detour itself is unchanged: plain calls forward to the untouched
original; `GetBuildInfo("WoWTranslate", ...)` is the command bridge.

This needs three more client RVAs — `lua_pushcclosure`, `lua_setfield` and
the `.data` qword holding the `lua_State*` — provided by **RtScan v4.5**
("regloop" pairing, "fncensus"/"tableloop" witnesses, the "setglobal"
classifier, the lapi gap enumerator, and the v4.5 "lsrc" spill-register
witness; it rewrites the whole 14-entry `[Addresses]` block — see
FIX_NOTES.md for each round's live post-mortem: v4.1 hardened the
pairing, v4.2 added positive code-pointer evidence and the runtime
`lua_state_ptr` sweep, v4.3 replaced the dead pairing with the
table-based witnesses when this client's table registration surfaced,
v4.4 made the sweep re-read `.data` live at sweep time, and v4.5 added
the lsrc witness — the glue family loads its L-spill register from a
rip-relative global once (`mov rbx,[rip+g]`) and stages every call as
`mov rcx,rbx`, which the earlier direct-`mov rcx,[rip+g]` witness could
never see; the same round widened the sweep's heap range and added the
sweep funnel diagnostics).
Manual fallback (Ghidra): search the disassembly for the constant
`0xFFFFD8EE` (`LUA_GLOBALSINDEX`, -10002) — the surrounding call targets are
`lua_setfield` (staged in edx) and, one call earlier in the same function,
`lua_pushcclosure`; the L-source global the site's function loads into a
spill register (`mov rbx/rdi,[rip+g]` feeding `mov rcx,rbx`) names the
lua_State* global. The old VEH/hardware-breakpoint code is deleted;
`[Hook] Mode=observer|active` no longer exists.

## 0. v0.14 fix: "Failed to enable hook for GetBuildInfo"

v0.13 installed the GetBuildInfo hook directly inside `DllMain`
(`DLL_PROCESS_ATTACH`), which runs on the injector's remote thread while the
process holds the **loader lock**. MinHook's `MH_EnableHook` is the wrong
thing to call in that context: to patch the target it takes a system-wide
toolhelp thread snapshot, suspends every other thread of the process and
`VirtualProtect`s the client's code page. Observed live on a 1.14.2 client:
`MH_CreateHook` succeeds, `MH_EnableHook` fails, the log ends with
`Failed to enable hook for GetBuildInfo function`, and the addon reports the
DLL as missing. v0.14 changes three things:

1. **Hook install moved off the loader lock.** `DllMain` now starts a small
   background thread (`LuaInitThreadFunc`) that runs `InitializeLuaInterface`
   a moment later; `DllMain` returns immediately. The addon already re-checks
   the bridge on its poll timer, so nothing is lost by the delay. On
   `DLL_PROCESS_DETACH` the init thread is joined (bounded, 8 s) before
   cleanup, so teardown never races a retrying install.
2. **Real diagnostics.** Every MinHook step logs `MH_StatusToString` plus
   `GetLastError()` on failure instead of a generic message, so a remaining
   problem names the exact status (`MH_ERROR_MEMORY_ALLOC` = thread snapshot
   trouble, `MH_ERROR_MEMORY_PROTECT` = VirtualProtect refused the code page).
3. **Retries.** The create+enable cycle is attempted up to 5 times (500 ms
   apart, on the background thread where sleeping is safe), removing the
   half-created hook entry between attempts. Transient enable failures - the
   common case under a busy client - now self-heal instead of killing the
   bridge.
4. **Vendored MinHook fix.** `EnumerateThreads` in
   `dll/third_party/MinHook/src/hook.c` only accepted
   `GetLastError() == ERROR_NO_MORE_FILES` after its `Thread32Next` loop, but
   the loop performs `HeapAlloc`/`HeapReAlloc` between iterations and MSDN
   defines the last error as *undefined after a successful call* - so a clean
   end of enumeration could surface a different code and fail the whole
   `MH_EnableHook` with `MH_ERROR_MEMORY_ALLOC`. The patched check also
   accepts `ERROR_SUCCESS`.

The log line to look for after injecting v0.14 is unchanged:
`Successfully hooked GetBuildInfo (WoWTranslate command bridge active)` - but
it now appears a few hundred milliseconds after `DLL_PROCESS_ATTACH` (on the
init thread), and any failure names the exact MinHook status and Windows
error. The version strings (`v0.14-1142 x64` in the attach log and
`/wt version`) identify the fixed build.

## 0.1 v0.15 fix: `MH_ERROR_MEMORY_PROTECT (GetLastError=87)`

v0.14's diagnostics did their job on the first live test: the retry machinery
worked, and every attempt failed identically with
`MH_EnableHook failed: MH_ERROR_MEMORY_PROTECT (GetLastError=87)`. That
pins the failure to one call inside MinHook: `VirtualProtect(target, 5,
PAGE_EXECUTE_READWRITE, &old)` refusing the client's code page with
`ERROR_INVALID_PARAMETER` - deterministic (5/5 identical), while
`MH_CreateHook`, which only *reads* the same page, succeeded. A committed,
readable image page that refuses *every* protection change is the signature
of a no-change mapping (e.g. `SEC_NO_CHANGE`-style section protection, as
used by packers/protectors on modified clients): it is not transient and no
retry and no protection value will ever fix it.

v0.15 reroutes the patch write in `dll/third_party/MinHook/src/hook.c`
(`PatchTargetBytes`, used by `EnableHookLL` for both enable and disable):

1. Try `VirtualProtect` -> memcpy -> restore, exactly as stock MinHook.
2. If `VirtualProtect` fails, write through the kernel path instead:
   `WriteProcessMemory(GetCurrentProcess(), ...)`, which performs the write
   via a temporary kernel mapping and **does not change page protections at
   all** - the same mechanism trainers use to write into read-only code
   pages. `g_mhPatchViaWriteProcessMemory` records that the fallback was
   needed, and the init logs it (see below).

Both routes run while MinHook has all other threads frozen, so the patch is
atomic either way. `lua_interface.cpp` additionally logs the `VirtualQuery`
page descriptor (State/Type/Protect/AllocProtect) before installing, so a
debug log alone characterizes the page. Expected log for v0.15:

```
GetBuildInfo page: State=0x1000 Type=0x1000000 Protect=0x20 AllocProtect=0x20 ...
Successfully hooked GetBuildInfo (WoWTranslate command bridge active)
Hook patch required the WriteProcessMemory fallback (code page refuses
protection changes - VirtualProtect returned ERROR_INVALID_PARAMETER)
```

(the fallback line only appears when VirtualProtect was refused; its absence
means the normal route worked). The addon side is unchanged protocol-wise;
`v1.4-1142` adds a visible error message when `/wt config` fails (the config
panel does not depend on the DLL) and prints the addon version in the login
banner and `/wt status`, so addon/DLL builds can be told apart from a chat
screenshot.

## 0.2 v0.16: read-only mapped code - the hardware-breakpoint hook

The v0.15 page-state diagnostic identified the real protection on the
modified client: `GetBuildInfo page: State=0x1000 Type=0x40000 Protect=0x20`
- the target does not live in a normal MEM_IMAGE region but in a **MEM_MAPPED
read-only file view** (MEM_MAPPED = 0x40000). Windows refuses every
protection change on a read-only mapped view (`VirtualProtect` ->
ERROR_INVALID_PARAMETER 87), and the kernel write path cannot write into a
read-only shared section view either (`WriteProcessMemory` -> ERROR_NOACCESS
998). Both v0.14's patch attempt and v0.15's fallback failed for exactly
that reason, deterministically - no user-mode byte patch can ever modify such
a page.

v0.16 therefore stops patching bytes entirely and installs a **debug
register hook** (the standard "hookless" technique for protected clients):

1. `MH_CreateHook` still runs - it only *reads* the target and builds the
   trampoline (relocated original prologue). That part always worked.
2. `MH_EnableHook` (the byte write) is attempted **once**; on failure the
   created hook is kept and we switch to the fallback path.
3. `AddVectoredExceptionHandler(1, handler)` is installed first, then DR0 is
   set to the GetBuildInfo address (execute breakpoint, one byte) on every
   other thread of the process (suspend -> GetThreadContext ->
   `Dr7 = (Dr7 & ~0xF0003) | 1`, `Dr0 = target` -> SetThreadContext ->
   resume). Handler before arming, so a trap can never fire unhandled.
4. When a thread's RIP reaches the target, the handler matches
   `STATUS_SINGLE_STEP` + `ExceptionAddress == target`, rewrites
   `ContextRecord->Rip` to the detour and returns
   `EXCEPTION_CONTINUE_EXECUTION`. The trapped context is exactly the
   function-entry state (args in rcx/rdx/r8/r9, caller's return address on
   top of the stack), so the detour behaves exactly like a patched hook, and
   it reaches the original code via the trampoline (which jumps back into
   target+N, never re-triggering the breakpoint).
5. Unload: clear the debug registers first (while the handler can still
   service an in-flight trap), then remove the handler. Order matters.

Cost model: one first-chance exception (~1-2 us) per GetBuildInfo call - the
function is called rarely (UI init, our addon's polling), so overhead is
negligible. Caveats: debug registers are per-thread, so threads created after
arming do not trap (irrelevant: WoW runs all Lua on the main thread, which
exists before we inject), and a protection that polices DR registers would
defeat it (would show up as "armed on N threads" in the log but a dead ping -
the diagnostic for that case is documented in FIX_NOTES).

The addon got its own real fix in the same round: 1.14.x (9.0 engine)
requires frames to inherit `BackdropTemplate` before `SetBackdrop()` can be
called; the config panel, the color swatches and the outgoing button were
created as plain frames, so `WoWTranslate_Config.lua` threw during its
top-level construction ("attempt to call method 'SetBackdrop' (a nil
value)") and `WoWTranslate_ShowConfig` was never defined - the exact
"Config UI failed to load" message seen in game. All four frames now inherit
`BackdropTemplate` (addon v1.5-1142).

### 0.2.1 v0.17: main-thread-only arming, telemetry, circuit breaker

The v0.16 field run crashed the game seconds after a fully successful init
(armed on 77 threads). v0.17 narrows the attack surface and instruments the
chain so any further failure is self-diagnosing:

* **DR0 is armed on the main thread ONLY** - the earliest-created thread of
  the process (GetThreadTimes; ties broken by CPU time), which is the only
  thread that runs Lua and therefore the only one that can call the target.
  Arming all 77 threads was both pointless (76 breakpoints that can never
  fire) and the prime crash suspect (it stomps every thread's DR0/DR7,
  including whatever the client's own protection may keep there, and gives
  a SetThreadContext-policing tamper detector 77 chances to notice).
* **Trap counter + circuit breaker in the handler**: every trap bumps an
  interlocked counter; past 10,000 traps (a re-trap loop would hit millions
  in seconds) the handler clears Dr0/Dr7 **in the CONTEXT it is about to
  resume** and continues unredirected - the breakpoint dies with the next
  instruction, the hook deactivates itself without any thread suspension,
  and the worker thread reports `breaker=1`. A misbehaving hook can no
  longer take the process down.
* **Telemetry**: the worker thread logs
  `VEH hook telemetry: armed/traps/detourEntries/passthroughs/breaker`
  every 10s, and the detour logs its first three calls (entry, passthrough
  call, original's return value). One log file therefore distinguishes:
  crash-before-first-trap (tamper response to arming), trap-without-detour
  (redirect/context problem), detour-without-original-return (trampoline
  crash), and healthy-hook-later-crash (elsewhere). The decision table is
  in FIX_NOTES.
* Also fixed a latent Lua 5.1 hazard in the detour: `lua_isstring(L,1)` is
  true for numbers and `lua_tostring` on a number **replaces the stack slot
  with a string in place**; the detour now requires `!lua_isnumber(L,1)` so
  a numeric first argument can never mutate the caller's frame.

### 0.2.2 v0.18: observer mode - the crash isolation experiment

The v0.17 field run survived inject + login (telemetry healthy a minute
after arming, traps=0) and crashed on **loading into the world** - the first
moment `GetBuildInfo` executes after injection (every addon init calls it).
Since the detour's first log line never appeared, four explanations remain
distinguishable only by experiment: redirect-via-context is killed by
control-flow enforcement (CET-style fail-fast); the #DB exception itself
trips a debugger-style protection; the protection's world-load scan found
the armed DR0/VEH; or the main-thread heuristic armed a thread that never
runs Lua. v0.18 makes the handler an **observer by default**
(`[Hook] Mode=observer|active` in WoWTranslate.ini, observer default):
traps are counted and swallowed with the context completely untouched, so
the game runs 100% vanilla whether the breakpoint fires or not - whichever
way the run ends, the log pins the cause (decision table in FIX_NOTES).
Two diagnostics ride along: a one-time **first-trap witness line logged from
inside the VEH** (captures `Rcx` = the lua_State* - free for any follow-up
bridge - plus the caller's return address and thread id), and telemetry
every **2 seconds** instead of 10. The redirect/detour path stays compiled
in and is enabled without a rebuild by setting `Mode=active`.

## 1. The one-sentence summary

The 1.12 DLL hooked the script function `UnitXP` (a function that only existed
because the separate **UnitXP_SP3 binary patch** injected it) and called the
client's Lua C API through 32-bit absolute addresses. The 1.14.2 port hooks the
client's own built-in **`GetBuildInfo`** C function, addresses everything as
**RVA + runtime module base**, and talks the exact same wire protocol, so the
addon keeps calling `UnitXP("WoWTranslate", ...)` unchanged via a 5-line shim.

## 2. What changed vs. the 1.12 upstream

| Area | 1.12 original | this port |
| --- | --- | --- |
| Hook target | `UnitXP` @ `0x517350` (exists only with UnitXP_SP3 patch) | `GetBuildInfo`'s registered C function (built-in) |
| Lua API addressing | 11 absolute 32-bit addresses | 11 RVAs + runtime base of `WowClassic.exe`, from `WoWTranslate.ini [Addresses]` or `-DWTADDR_*` |
| Calling convention | `__fastcall` (32-bit) | default x64 convention (nothing to declare) |
| GetContext/`0x7040D0` | present, unused by the detour | dropped entirely (the hook receives `lua_State*` directly) |
| Interception | every `UnitXP` call | only calls whose first argument is the string `"WoWTranslate"`; all real `GetBuildInfo()` calls pass through to the original |
| Architecture | x86, WOW64 process | x64, native |
| curl backend | static libcurl + OpenSSL (vcpkg x86-windows-static) | unchanged in spirit: static libcurl + OpenSSL, built for x64 |
| MinHook | prebuilt `MinHook.x86.lib` | vendored MinHook source, compiled into the DLL (works for MSVC and mingw) |
| Load failure behavior | failed Lua init aborts DLL load | non-fatal: DLL stays resident, logs exactly what's missing, addon reports "DLL unavailable" |
| Addon | TOC 11200, 1.12 implicit handler globals (`this`, `event`, `arg1`), `getglobal` | TOC 11402, Era handler signatures `(self, event, ...)`, `getglobal`/`setglobal` shims, `UnitXP` bridge shim |

**Untouched, byte-for-byte:** `translator_core.cpp` (the whole translation
engine - glossary/cache/async queue/fallback chain), `curl_bridge.cpp`,
`wininet_bridge.cpp`, `logging.cpp` - none of them touch the client binary.

## 3. What you must do: fill in 11 addresses (one-time, ~30 min)

The DLL refuses to hook anything until all 11 RVAs are known. This is by
design: your client build is yours, and the reference build is

```
SHA-256 43f407c791568c74a22aa8a0d542f92b54502057fb63a9b3f5f873f4be175f44
(Classic 1.14.2, WowClassic.exe, built 2022-03-04 00:49:09 UTC)
```

A different 1.14.x build (any hotfix re-release) needs fresh numbers.

### 3.0 The automatic route: RtScan.exe (no Ghidra at all)

`build_release\RtScan.exe` (source in `rtscan/`) does the whole extraction
itself. With the client running:

    RtScan.exe                (finds the running WowClassic.exe automatically)
    RtScan.exe --exe Wow.exe  (if your executable is renamed)

**v3 (witness engine).** RtScan no longer guesses from code shapes: it finds
the natives whose Lua 5.1 source we know by heart - `tonumber`, `tostring`,
`select` (base library) and `IsAddOnLoaded`, `GetBuildInfo` (FrameXML), all
located through the registration tables - and reads their CALL SITES.
Because the Lua 5.1 source of those functions is fixed, the compiler output
is a fingerprint kit:

    luaB_tonumber:  if (lua_isnumber(L,1)) lua_pushnumber(L, lua_tonumber(L,1));
                    else { ...strtol... } lua_pushnil(L);
    luaB_tostring:  case LUA_TNUMBER:  lua_pushstring(L, lua_tolstring(L,1,0));
                    case LUA_TBOOLEAN: lua_pushstring(L, lua_toboolean(L,1)?"t":"f");
    luaB_select:    n = lua_gettop(L); ...; if (*lua_tolstring(L,1,NULL) == '#')
    IsAddOnLoaded:  isnumber? tonumber(cvttsd2si) : isstring? tolstring(NULL);
                    tail: pushboolean(L,loaded); pushboolean(L,loadable)
    GetBuildInfo:   pushstring x3 (lea rdx,[rip]); pushnumber (cvtsi2sd xmm1)

Concretely, each call site is fingerprinted by which argument registers were
staged since the previous call (`mov edx,..`/`lea rdx,..`, `xor r8d,r8d` for
lua_tolstring's NULL len out-parameter, `movaps xmm1,xmm0` double forwarding,
`mov rcx,<L spill register>` for the lua_State argument), plus what happens
to the result right after (`test eax`, `movaps xmm1,xmm0`, `mov rdx,rax`,
`cvttsd2si`, `cmp byte ptr [rax],'#'`, `cmovcc`). Each witness votes for the
callee address it identified; several witnesses vote independently and
consensus wins. On a live 1.14.2 client this resolves **11/11** with
independently cross-checked picks (verified against a runtime dump: see
`WoWTranslate.ini.example` for the table and the dump's SHA-256). Function
bounds come from the client's `.pdata` (RUNTIME_FUNCTION table), so even the
cold failure tail after the `ret` - where `lua_pushnil` lives - is walked.
The v2 shape classifier remains as a fallback for exotic builds where no
witness is reachable, and every report line names the witnesses that voted
for it. The ini key `lua_tostring` was renamed to `lua_tolstring` (the
client function really is the 3-arg `lua_tolstring(L, idx, size_t*)`; the
DLL now calls it 3-arg with a NULL len - old inis with the `lua_tostring`
key are still read).

If several processes run under the same executable name (HermesProxy's
stub process is also called WowClassic.exe!), RtScan scans each and keeps
the one whose image actually holds the Lua registration tables - the
rejected pids are listed as "not the game client". You can always pin one
with `--pid`.

Options: `--file <path>` scans a file instead of the process - either the
on-disk exe (if it succeeds, the binary is statically readable; if it finds
the tables but no witness votes, the exe is packed/unpacked-at-runtime and
you must scan the live process or a runtime dump), or a raw runtime dump
produced by `scripts/Dump-WowClassic.ps1` (the `<dump>.txt` sidecar's
image_base is picked up automatically, or pass `--base 0x...`); `--pid N`
picks a specific process; `--ini <path>` chooses the output file; `--dry`
prints without writing; `--force` writes the ini even when some entries are
unresolved (zeros - fill those by hand). If RtScan resolves fewer than 11
entries, finish those by hand with the Ghidra workflow below - the report
names exactly which ones are missing, and each pick's line shows its witness
evidence and first instruction bytes.

Environment note: RtScan is built for the environment this port targets -
the 1.14.2 client behind HermesProxy talking to a 1.12.1 server, where the
warden handshake never happens and nothing monitors the process. On an
official Blizzard realm any attaching tool (this scanner, the injector, and
WoWTranslate.dll itself) is detectable and bannable - use on your own
machine and account.

Reproducibility: `rtscan/selftest.sh` builds the scanner on any Linux box
and runs it against a synthetic client image with known ground truth - it
asserts all 11 lua_* RVAs twice: once with the full witness set (including
a look-alike decoy with more callers that must lose to the witness votes,
and a glue table with a bigger cluster that must lose to the in-game marker
rule), and once with the base-library witnesses hidden, exercising the
hybrid fallback (IsAddOnLoaded/GetBuildInfo witnesses plus the shape
classifier). It also checks ini writing. The RtScan.exe in build_release
passed it before shipping.

### 3.1 The Ghidra workflow (click by click)

WowClassic.exe is a ~50 MB binary, so a full default analysis legitimately
runs for one to three hours - the `Decompiler Parameter ID` analyzer
dominates it because it decompiles every function in the binary. **None of
that work is needed for the 11 addresses.** Three ways to skip the wait:

- **A. Run the bundled script - `ghidra/FindWoWTranslateRVAs.py` (v2)** -
  the fastest route by far, and it does not wait for auto-analysis:
  Script Manager -> New Script (Python) -> paste -> Run. It (1) finds the
  anchor name strings and their registration pairs, (2) **force-disassembles
  every candidate address** so it works mid-analysis (this is the fix for
  the "no function here - not a code start" noise), (3) harvests each
  native's CALL targets, (4) intersects them across anchors to isolate the
  lua_* C API pool, (5) **classifies each helper by code shape** (leaf
  functions, tag constants 0/1/3/4, top-bump, xmm usage - see the cheat
  sheet in the hunt descriptions below), and (6) prints a paste-ready
  `[Addresses]` block with the first instructions of every pick so you can
  eyeball-confirm. If it reports candidates as UNREADABLE (no instructions
  at valid table addresses), your exe is a genuinely packed/different
  build - the static route ends there and the numbers can only be read at
  runtime.
- **B. Trim the analyzers:** cancel the current run (safe - everything
  analyzed so far is kept in the program), `Analysis -> Auto Analyze...`,
  uncheck `Decompiler Parameter ID`, `Aggressive Instruction Finder`,
  `Function Start Search`, `Decompiler Switch Analysis`, `Stack`,
  `Shared Return Calls`, keep `ASCII Strings` + `Reference` -> re-run. The
  needed subset finishes in ~10-20 minutes, and the decompiler still works
  normally on demand for any single function you open - the unchecked
  analyzers only pre-compute parameter names/types, which the hunts below
  do not rely on.
- **C. Don't cancel, just start now:** strings and references are analyzed
  early in the queue - after an hour they are long done, and the remaining
  time is all decompiler parameter typing. The four hunts below work on the
  already-analyzed regions while the rest churns in the background.

**A note on "packed / encrypted" scanner output.** Tools like DIE (Detect It
Easy) heuristic-flag the client ("section compressed", "strange sparse
imports", "indirect EP transfer"). For this binary family those are false
positives: the Classic-Client-Decomp project statically decompiled the
reference exe from the file on disk, and a live Ghidra session shows clean
registration tables whose function pointers cluster consistently (glue
natives, FrameXML natives, the Lua base library around one address range,
etc.). The "overlay with a signing certificate" flag is just the Authenticode
signature - normal for the client. The empirical test is the script's phase
3: if it force-disassembles the candidates and prints instructions, the
binary is readable and every number you need is in the file. Only a true
runtime packer (candidates UNREADABLE as code) changes the picture.

The four moves you will use:

- **Find a string:** `Search -> For Strings...`, then `Window -> Defined
  Strings` and type the name into the filter box.
- **Find who uses it:** select the string, right-click ->
  `References -> Show References to Address`; double-click a row to jump.
- **Read a function:** double-click the `FUN_...`/`sub_...` the reference
  points at and read the pseudocode in the decompiler window (Window ->
  Decompiler: C).
- **RVA math:** Ghidra shows full virtual addresses (e.g. `1417a3200`); the
  client's preferred image base is `0x140000000`, so
  `RVA = VA - 0x140000000` -> `0x17a3200`. (If your exe's preferred base
  differs, Ghidra's memory map shows it - subtract that instead.)

The 11 numbers come out of four short hunts; ~30 minutes total.

**1. `GetBuildInfo` - plus `lua_pushstring` and `lua_pushnumber` for free.**
Search the string `GetBuildInfo`, then `Show References to Address`. (The
bundled script from shortcut A prints these pairs directly; this hunt is how
to read and confirm them by hand.) The
reference you want is the script-function registration: the era client
registers each native global as a `(name, C function pointer)` pair, so the
use site is either a data table (the name pointer with the function pointer
next to it) or a registration loop in code that passes both to a helper.
The C function paired with the name is the native `GetBuildInfo` - our hook
target.

- If the name string has two references pairing *different* pointers (the
  glue / login-screen UI and the in-game UI each register it), note both and
  use the one from the same table as your other in-game anchors (step 2).
  Symptom of a wrong pick: `/run print(GetBuildInfo("WoWTranslate","ping"))`
  prints a version string instead of `pong` - swap in the other pointer.
- Decompile the found function: it pushes 4-5 return values (game version,
  build number, build date, interface number, ...). The helper called as
  `f(L, "1.14.2")` (second argument = pointer to a constant string) is
  **`lua_pushstring`**; the helper called as `f(L, 60234.0)` (second
  argument = a number; the decompiler shows it as a double) is
  **`lua_pushnumber`**. Three addresses done.

**2. `lua_tostring`, `lua_gettop`, `lua_pushnil` (plus a cross-check).**
Repeat the string walk with `GetCVar` (or `GetAddOnMetadata`, or any other
`GetXxx("name")` native from the same registration table) and decompile its
C function:

- the helper `f(L, 1)` that **returns a string pointer** is
  **`lua_tostring`** (Lua 5.1's `lua_tolstring`; the decompiler may or may
  not show the third `size_t*` argument - same function, same address);
- the helper `f(L)` that returns a small int (the "how many arguments came
  in" check) is **`lua_gettop`**;
- the failure path ("no such variable") calls a helper with `(L)` alone that
  pushes nothing else - **`lua_pushnil`**, the only pusher in the whole API
  that takes a single argument;
- the success path calls `lua_pushstring` again and the pointer must match
  the one from step 1 - that is your built-in cross-check.

**3. `lua_pushboolean`, `lua_toboolean` from a boolean native.** Repeat with
an `IsXxx(...)` native (e.g. `IsAddOnLoaded`) and decompile it:

- the tail calls `f(L, 0)` / `f(L, 1)` - that is **`lua_pushboolean`**;
- a native that *reads* a boolean argument starts with an `f(L, 2)` call
  returning 0/1 - that is **`lua_toboolean`** (the decomp repo's sweep found
  exactly this `lua_tobool62_(L, 2)` pattern in the era client's setter
  natives, so you can cross-check shapes there).

**4. `lua_isnumber`, `lua_tonumber`, `lua_isstring`.** `tonumber` is
registered by Lua's own base library, but its name string is in the exe too,
so the same string/xref walk works. Decompile the function paired with the
name `tonumber`:

- the `f(L, 1)` call that returns 0/1 before the conversion is
  **`lua_isnumber`**;
- the `f(L, 1)` call that returns a double is **`lua_tonumber`**;
- it also calls `lua_pushnumber` - again, must match step 1.

`lua_isstring` is usually the last one found; two easy routes:

- a native that accepts an *optional string* argument calls a tiny helper
  doing `if (f(L, idx)) return g(L, idx); else return default;` - the 0/1
  call is **`lua_isstring`**, the string-returning call is `lua_tostring`
  again (built-in cross-check);
- or recognize it by shape: a ~3-line type predicate
  `return t == 4 || t == 3;` (Lua type tags: nil=0, boolean=1, number=3,
  string=4), the twin of `lua_isnumber`.

**Verify before filling the ini - trust the reference counts.** Select each
candidate function, `References -> Show References to`, and compare:

| function | expected reference count |
| --- | --- |
| `lua_pushstring`, `lua_tostring` | enormous - thousands; the most-called helpers in the binary |
| `lua_gettop`, `lua_pushnumber`, `lua_pushnil`, `lua_pushboolean` | large - hundreds |
| `lua_isnumber`, `lua_isstring`, `lua_toboolean`, `lua_tonumber` | medium - dozens to hundreds |
| `GetBuildInfo` native | ~1 (the registration entry) plus a few call sites |

A candidate with only a handful of references is a game-side *wrapper* (the
`lua_tobool62_` / `lua_pushnum78_` families visible in the decomp repo's
`src/game/gx_api.cpp` are exactly those) - decompile it and take the core
function it calls instead. Cross-checking against the decomp repo
(`config/ghidra_functions.csv`, `include/wow/`) is optional; the core lua_*
functions themselves are not recovered there for any build, which is exactly
why you extract them from your own binary.

### 3.2 Fill them in

Create `WoWTranslate.ini` next to `WoWTranslate.dll`:

```ini
[Addresses]
GetBuildInfo    = 0x...
lua_pushstring  = 0x...
lua_pushnumber  = 0x...
lua_pushboolean = 0x...
lua_pushnil     = 0x...
lua_tostring    = 0x...
lua_tonumber    = 0x...
lua_toboolean   = 0x...
lua_gettop      = 0x...
lua_isnumber    = 0x...
lua_isstring    = 0x...

[provider]
type = google_free
```

(See `WoWTranslate.ini.example` for the full provider/custom sections.)

Restart the client. `WoWTranslate_debug.log` (next to the DLL) prints the
resolved absolute address of every entry plus the module base - if you got an
RVA wrong, the log line `GetBuildInfo RVA does not point at committed
executable memory` tells you immediately.

### 3.3 How the DLL uses those addresses at runtime

- Module base: `GetModuleHandleW(L"WowClassic.exe")` (fallbacks: `Wow.exe`,
  `WowClassicT.exe`) - correct under ASLR, no hardcoding.
- Absolute = base + RVA, then a `VirtualQuery` sanity check before hooking.
- RVAs come from the ini if present, else from the compiled-in `WTADDR_*`
  defaults (all zero in the shipped build - fill the ini instead).

## 4. Loading the DLL into the 1.14.2 client

The 1.12 chain used `VanillaFixes.exe` as a DLL launcher. For 1.14.2 use any
x64 DLL injector/loader of your choice - a ready-to-run one ships in
`inject/Inject-WoWTranslate.ps1` (PowerShell, `CreateRemoteThread` +
`LoadLibraryA`, no dependencies):

    powershell -ExecutionPolicy Bypass -File .\inject\Inject-WoWTranslate.ps1

The DLL self-initializes in `DllMain` (hooks install immediately, network
init is deliberately deferred to the worker thread to stay loader-lock-safe).
No dlls.txt-style manifest is needed - just a one-shot `LoadLibrary` into the
game process at any point before or after login. If the target process runs
elevated, the injector must run elevated too; on a process actively guarded
by anti-cheat, `CreateRemoteThread` can be blocked by design.

## 5. Verifying it works, in order

1. **DLL loaded + addresses good:** `WoWTranslate_debug.log` shows
   `Client module found: WowClassic.exe`, the address lines, and
   `Successfully hooked GetBuildInfo (WoWTranslate command bridge active)`.
2. **Bridge reachable:** in-game, on any chat frame:
   `/run print(GetBuildInfo("WoWTranslate", "ping"))` -> `pong`.
3. **Addon talking:** `/wt status` (the addon's slash handler) - the addon
   will report `DLL Active, Translator Ready`.
4. **Translation:** `/wt test 你好` or just chat next to Chinese text.

## 6. What is verified in this release

- The DLL compiles and links as a self-contained x64 PE
  (`PE32+ / AMD64 / DLL`, image ~7.4 MB with static OpenSSL 3.5.4 +
  libcurl 8.16.0 + MinHook). Its import table is only OS libraries:
  KERNEL32, USER32, WINHTTP, WININET, WS2_32, CRYPT32, bcrypt, ADVAPI32 and
  the OS UCRT api-sets that ship with Windows 10/11 - no `libc++.dll`/
  `libunwind.dll`/`MSVCRTxxx.dll` that the game machine would need installed.
- The full command protocol compiles byte-comparable to the 1.12 detour
  (same subcommands, same return strings, same error formats).
- The addon was ported mechanically and every edit is enumerated in
  `scripts/port_addon.py` (34 anchored replacements - 2 in WoWTranslate_API.lua,
  21 in WoWTranslate.lua, 3 in WoWTranslate_Minimap.lua, 8 in
  WoWTranslate_Config.lua - each asserted against a unique anchor; the script
  reproduces the ported addon from the pristine 1.12 addon deterministically).
  All ported .lua files pass a Lua `loadstring` syntax check and Bindings.xml
  parses as valid XML.
- Not verified (no client here): the actual RVAs for your exe (you supply
  them), the chat-hook behavior against the live client, and the Era edge
  cases below.

## 7. Known limits / watch-list for first live test

- `GetBuildInfo` is called by the client UI occasionally; every such call now
  detours through MinHook. Cost is a few ns per call - but if you see any
  weirdness around UI version displays, that's the place to look.
- The addon's `ChatFrame_OnHyperlinkShow` hook now binds
  `capturedFrame = frame` (Era passes the frame as first arg). If
  "right-click + shift" name-translation on hyperlinks misbehaves, that is
  the first function to re-test.
- WIM integration is optional (`OptionalDeps`); if you run WIM on Era, test
  the whisper-window path first - it was the most 1.12-specific code in the
  addon and only converts cleanly for its frame-handler plumbing.
- ShaguTweaks/ShaguPlates interop (1.12 addons) does not exist on Era; those
  code paths no-op safely (`if ShaguPlates ...` guards).
- The DLL logs everything to `WoWTranslate_debug.log` next to the DLL - check
  there first for any of the above.

## 8. Building from source

- **Windows + MSVC + vcpkg** (closest to upstream):
  `vcpkg install curl[openssl]:x64-windows-static`, then `dll/build.bat`.
- **Linux/macOS cross-build** (how the shipped DLL was produced):
  `dll/build_linux_mingw.sh` - fetches llvm-mingw, builds static OpenSSL and
  libcurl, then the DLL. Fully reproducible; version pins inside.
- **CI:** `.github/workflows/build.yml` builds the x64 DLL on
  `windows-2022` with vcpkg and uploads the artifact (DLL + cacert.pem).

Rough layout:

```
dll/                     the x64 DLL source
  include/               headers (address_config.h is new; lua_interface.h rewritten)
  src/                   lua_interface.cpp + address_config.cpp are new/rewritten;
                         translator_core / curl_bridge / wininet_bridge / logging /
                         utils are the 1.12 files (utils.cpp: two MSVC-isms ported)
  third_party/MinHook/   vendored MinHook source
  third_party/json.hpp   vendored nlohmann/json (from upstream)
rtscan/                  RtScan.exe source (rtscan.cpp + vendored hde64) + builds
                         + selftest.sh (synthetic-image pipeline verification)
inject/Inject-WoWTranslate.ps1   one-shot PowerShell injector
Interface/AddOns/WoWTranslate/   the ported addon
scripts/port_addon.py    the mechanical 1.12 -> Era addon port (reproducible)
```

## 9. Why hooking GetBuildInfo (and not something else)

Options considered for the DLL<->addon bridge on 1.14.2:

1. **Hook a built-in C function** (chosen): needs exactly one address, works
   on any build once you fill the RVA, zero extra client patching, and the
   magic-first-argument protocol is invisible to normal calls.
   `GetBuildInfo` specifically because it is (a) registered in both the glue
   and the in-game UI so the hook works from the login screen onward, (b) a
   function whose call frequency is negligible, and (c) harmless if the
   passthrough ever needs to change.
2. *Registering a brand-new global* (`lua_pushcfunction` +
   `lua_setglobal` at the right init moment): needs two more addresses plus
   an init-timing strategy; bigger surface, no benefit over (1).
3. *Detouring the console/script executor*: fragile on modern clients; the
   command path is protected far more than a simple registered C function.

## 10. Legal notes

Same rules as both upstream projects: no game files are distributed here; the
RVAs go into *your* ini against *your own legal copy* of the client. The
translation endpoints used by the "Google Free" provider are unofficial,
keyless endpoints - same as upstream, no SLA, subject to rate limiting
(the DLL's fallback chain and the addon's backoff logic exist precisely for
that).
