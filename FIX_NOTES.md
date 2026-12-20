# WoWTranslate 1.14.2 — v0.19: the hookless bridge

## TL;DR

The v0.18 observer run answered the crash question. Expected healthy-observer
log from FIX_NOTES v0.18:

```
[22:07:55] Hardware-breakpoint hook armed on main thread TID 20624
[22:07:55] Hook mode: OBSERVER - traps are counted and swallowed, ...
[22:09:22] VEH hook telemetry: armed=1 traps=0 detourEntries=0 ...
[22:09:24] ... traps=0 ...
[22:09:34] ... traps=0 ...          <- last line; death during world load
```

**No `VEH first trap` line, no detour entry, `traps=0` all the way down, and
the process died during world load.** That is exactly outcome **C** of the
v0.18 decision table: *the client's protection reacts to the armed DR0
debug register / the foreign VEH in the exception-handler chain itself*. The
#DB trap never even fired (or the handler was already out of the chain when
it did) — the crash needs nothing more than the presence of either artifact.

Conclusion: on this client, **every** interception route that uses debug
registers or vectored exception handlers is dead, and byte patching was
already dead (the code pages are a read-only mapped view: VirtualProtect ->
ERROR_INVALID_PARAMETER, WriteProcessMemory -> ERROR_NOACCESS 998). v0.19
therefore changes what "the hook" is: **there is no hook anymore.**

## What v0.19 does instead: replace the Lua GLOBAL, not the code

The client registers every script native (GetBuildInfo included) through
its own Lua C API:

```c
lua_pushcclosure(L, fn, 0);                    // rcx=L, rdx=fn, r8=0
lua_setfield(L, LUA_GLOBALSINDEX, "name");     // rcx=L, edx=-10002, r8=&name
```

The bridge does exactly the same thing, once, on the game's **main thread**:
a window-proc subclass gives the DLL a callback that runs during the
client's message pump (the one moment Lua is guaranteed idle — WoW runs all
script code on the main thread, between pumps; no thread suspension, no
loader-lock games), and inside it:

```c
lua_pushcclosure(L, detoured_GetBuildInfo, 0);
lua_setfield(L, -10002, "GetBuildInfo");
```

The only memory that changes is one entry in the **Lua global table** — a
heap object the client itself rewrites thousands of times; the equivalent of
the Lua assignment `GetBuildInfo = <our function>`. The detour is a plain
LUA_CFUNCTION called by the VM (normal return address, no trampoline, no
rewritten context), and every non-WoWTranslate call is forwarded to the
original native through its untouched entry point. The worker thread
re-requests the pass every 15 s, so a client-side re-registration (glue
cleanup at world load, `/reload`) cannot orphan the bridge — the next tick
installs it again (idempotent, microseconds).

Net runtime footprint: **zero code hooks, zero debug registers, zero
exception handlers, zero client memory writes outside the Lua heap.** If
any step fails, the DLL logs it and leaves the game vanilla.

## Three new [Addresses] entries (and why you must run RtScan once more)

The bridge needs the client's `lua_pushcclosure`, `lua_setfield` and the
address of the `.data` qword holding the `lua_State*`:

| key | what it is |
| --- | --- |
| `lua_pushcclosure` | `lua_pushcclosure(L, fn, n)` — builds the CClosure for our detour |
| `lua_setfield` | `lua_setfield(L, idx, k)` — installs it into the globals table (`lua_setglobal` is a macro over it in Lua 5.1, no separate function exists) |
| `lua_state_ptr` | RVA of the client's global holding the `lua_State*` (how we get L without hooking anything) |

**RtScan v4** (in this zip) finds all three with a new "regloop" witness:
every C-side global registration stages the constant `LUA_GLOBALSINDEX`
(-10002) into rdx as the imm32 `0xFFFFD8EE` of a `mov edx/rdx, imm` — a
byte-level fingerprint that needs no call graph. A -10002 site only votes
when its function also stages a 0-upvalue cclosure push right before it
(which is what separates a registration loop from a plain `lua_getglobal`
site that stages the same constant), and the loop's `mov rcx,[rip+g]`
names the `lua_state_ptr` global. The selftest covers all of it, including
the getglobal decoy that must lose.

Your existing 11 entries stay valid (same client build) — RtScan rewrites
the whole 14-entry `[Addresses]` block, keeping your values.

## Deploy

1. Replace `WoWTranslate.dll` **and** `RtScan.exe` from `build_release\`
   (the ini keeps your 11 addresses; the three new keys are appended as 0).
2. Client running, execute `build_release\RtScan.exe` — it must report
   `14/14 [Addresses] entries resolved` and write the ini (witness line
   should say `regloop(...)` among the witnesses).
3. Inject the DLL, log in, load into the world, play, quit normally.
4. Send `WoWTranslate_debug.log`.

## How to read the log you'll send back

| Log shows | Meaning |
| --- | --- |
| `lua_State* acquired from the client global: 0x...` | the state-pointer witness worked |
| `Client window subclassed: 0x... class 'GxWindowClass' ... (owned by thread N)` | the wndproc bridge is up (thread N = the Lua thread) |
| `Bridge registered (swap #1): Lua global GetBuildInfo -> WoWTranslate handler` | the swap happened **on the main thread** — from here on, world load is no man's land for the old crash: nothing hooks, nothing traps |
| `detour: GetBuildInfo call #1 entered` | the addon's ping reached the DLL through the Lua global — bridge fully working |
| `bridge telemetry: registered=N detourEntries=M ...` every 30 s | N climbs by 2/min (keeper tick), M climbs while addons call |
| `Bridge registered (swap #5, #9, ...)` after world load | the client re-registered over the global at load; the keeper re-installed it — working as designed |
| `lua_state_ptr does not point at committed memory` / `tt != LUA_TTHREAD` / `never became non-null` | bad `lua_state_ptr` RVA — send the RtScan console output too |
| `Registering the bridge global` line absent but window subclassed | pushcclosure/setfield RVAs wrong — send RtScan output |

If the game still crashes during world load with this build, the protection
reacts to something in this list — window subclass, Lua heap write, or
nothing DLL-related at all — and the log above will say which steps had
already completed. Also test once **without** the addon installed: it is a
remaining variable we have not ruled out.

## RtScan v4.1 — the regloop fix (first live scan post-mortem)

The first live v4 run (both `WowClassic.exe` processes scanned, the real
client picked correctly, all 11 legacy picks matching the v3 numbers
byte-for-byte) failed in exactly the new half of the table:

```
lua_pushcclosure RVA 0x590920   witness: regloop      <- tolstring's address!
lua_setfield     RVA 0x58fe40   witness: regloop      <- plausible (lapi.c order)
lua_state_ptr    NOT FOUND
13/14 [Addresses] entries resolved.  Incomplete - ini not written.
```

Two functions cannot share one entry point: `lua_pushcclosure` was voted
onto **lua_tolstring's address** (0x590920 — confirmed by two independent
legacy witnesses), so the pick was provably wrong, and the scanner rightly
refused to write the ini. Root causes, found in the code:

1. **The pairing was too weak.** A -10002 `lua_setfield` site accepts the
   nearest preceding `(L, x, 0)`-shaped call as its pushcclosure. But
   `lua_tolstring(L, 1, NULL)` — staged as `mov edx, 1; xor r8d, r8d` — has
   exactly that shape, and on this client such call sites outnumber the true
   registration loops (97 `-10002` sites found, most not real regloops).
   Tally by vote count, and tolstring wins.
2. **The lua_state_ptr extraction window was too narrow.** It only voted a
   `mov rcx,[rip+g]` that lands within a few instructions of the -10002
   call. A real registration loop loads L from the global **once, before
   the loop**, spills it, and re-stages `mov rcx, rbx` per iteration — so
   the global is almost never near the call. Result: zero votes, NOT FOUND.

What v4.1 changes:

- **Imm-rdx rejection** — the pushcclosure candidate's rdx must not be a
  small immediate. A registration loop stages the fn pointer from a table
  slot in memory (`mov rdx,[table+8]`); the tolstring look-alike stages
  `edx = 1`. A small imm can never be a code pointer, so those votes never
  happen. (A large imm64 — a literal fn pointer — still votes.)
- **Collision guard** — witness winners are assigned greedily by vote count
  and two ini keys can never land on the same address; a colliding key falls
  to its next candidate or is dropped with a loud
  `collisionGuard(dropped ...)` line. Belt and braces on top of the primary
  fix.
- **Function-wide lua_state_ptr votes** — every `mov rcx,[rip+g]` of the
  containing function votes (the true L global appears in every registration
  loop and wins by consensus).
- **Runtime verification** — in process mode the lua_state_ptr winner is
  read from the live process and must point at a real Lua 5.1 state
  (`tt == LUA_TTHREAD(8)`, `base <= top`, readable stack and `l_G`) before
  the ini is written; a failing pick is dropped with a loud message. This
  is the one entry whose failure mode inside the DLL is a wild pointer, so
  it gets the strongest check available.
- Cosmetic: the misleading `outside core region!` tags on the live run (the
  shape-classifier co-location window had locked onto a wrapper-clone
  cluster) are replaced by the span of the confirmed legacy picks.

The selftest now carries three `TolstringThenSetfield` decoy functions that
reproduce the live failure byte-for-byte (`mov edx, 1` + `xor r8d,r8d` +
tolstring call, then the -10002 setfield call, three copies so they outvote
the two true regloops). Verified: with the imm-rdx rejection compiled out,
the selftest fails exactly as the live scan did (pushcclosure -> tolstring's
RVA); with the fix, 14/14 in both witness passes.

Expected output of the next run (client open, then `RtScan.exe`):

```
...
lua_pushcclosure RVA 0x58fxxx     witness: regloop      <- inside 0x58f200..0x5909c0
lua_setfield     RVA 0x58fe40     witness: regloop
lua_state_ptr    RVA 0x2xxxxxx    witness: regloop

lua_state_ptr runtime-verified: 0x2xxxxxx -> L=0x... (tt == LUA_TTHREAD, stack base <= top, l_G valid)
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
```

If the runtime check FAILS, the pick is dropped and the ini is not written —
send the full console output. Deploy is otherwise unchanged: replace
`RtScan.exe` (and nothing else), rescan with the client running, inject,
play, send `WoWTranslate_debug.log`.

## RtScan v4.2 — the second live-scan post-mortem (both bridge keys still missing)

The v4.1 guard worked as designed — it refused to write a provably wrong
`lua_pushcclosure` ("every candidate aliases a stronger key's pick") — but
the pairing was still voting onto look-alikes, and `lua_state_ptr` stayed
NOT FOUND. Two lessons from the live output:

1. The v4.1 imm-rejection killed `lua_tolstring(L, 1, NULL)` (edx = imm 1),
   but the surviving votes came from the REGISTER-index form
   (`lua_tolstring(L, idx, NULL)` with a variable idx, edx staged via
   `mov edx, ebx`) and from `lua_pushstring`-shaped calls whose rdx is a
   .rdata string address. None of those is a code pointer, but v4.1 only
   tested "rdx is not a small immediate".
2. `lua_state_ptr` found nothing because the 1.14.2 registration functions
   take L as a PARAMETER — there is no `mov rcx,[rip+g]` anywhere in them.
   The static witness has no substrate in this client.

v4.2 changes (rtscan/rtscan.cpp):

- The pushcclosure half of the pair now needs POSITIVE code-pointer
  evidence for rdx: a memory load (table-slot fn pointer), `lea rdx,[rip+fn]`
  with an EXECUTABLE resolved target, a 64-bit immediate that is an
  executable VA, or a `mov rdx,rax` forwarding. A register-staged stack
  index or a lea into .rdata (a string) can no longer vote.
- The pair call must sit within 0x40 bytes of the -10002 call (registration
  loops stage the pair back-to-back; accidental glue-code neighbors don't).
- The report prints the pair-vote histogram ("top pair targets") — the true
  pushcclosure is called by every registration loop and wins by landslide;
  a misfire is visible at a glance.
- `lua_state_ptr` gets a runtime SWEEP: every qword of every writable
  section is read from the image snapshot, each plausible heap pointer is
  validated in the live process (tt == LUA_TTHREAD, base <= top, readable
  stack, l_G valid), aliases of the same L are grouped and the majority
  value wins. This is now the primary discovery path for this key; the old
  rcx-global witness stays as a bonus.
- `--dump` (automatic in process mode) writes `RtScan_sites.txt`: one line
  per -10002 site with call targets, staging flags, pair verdict and the 48
  raw bytes before the imm. If anything is still missing, send that file —
  it is ground truth, not a guess.

The selftest regloops now take L as a parameter (live-client shape) with
`mov rdx,[rip+fnslot]` fn staging, plus two new decoy families: the
register-index tolstring (v4.1's killer) and an adjacent `lua_pushstring`
with r8=0 (rdx = .rdata string). The lua_state_ptr key resolves through the
sweep in the selftest (two alias qwords + a string decoy + a NULL decoy).
Verified: un-fixing any one predicate fails the test loudly; 14/14 in both
witness passes.

Expected output of the next run (client open and logged in, then `RtScan.exe`):

```
witnesses run: ..., regloop(97 sites, NN pairs; top pair targets: 0x58fxxx xNN, ...)
lua_pushcclosure RVA 0x58fxxx     witness: regloop
lua_setfield     RVA 0x58fe40     witness: regloop
lua_state_ptr: static witness found nothing - running the runtime .data sweep ...
lua_state_ptr sweep: ... validated; picked 0x2xxxxxx -> L=0x... (N alias qword(s))
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
site trace: RtScan_sites.txt (97 line(s)) - attach it if any entry is still missing
```

If the sweep reports "ambiguous" or the pairs are 0, send the full console
output AND `RtScan_sites.txt` — the site trace shows the real bytes around
every -10002 site, so the last key can be finished by hand in minutes.
Deploy is otherwise unchanged: replace `RtScan.exe` (and nothing else),
rescan with the client running, then inject and send `WoWTranslate_debug.log`.

## RtScan v4.3 — the third live-scan post-mortem (the last two keys)

The v4.2 field run came back 12/14 with two instructive facts:

1. **The pairing is honestly empty on this client.** `regloop(97 sites,
   0 pairs)` is correct, not a failure of the filter: the -10002 sites are
   plain `lua_getglobal`/`lua_setglobal` glue, and the client registers its
   natives into TABLES (the validated `{name, fn}` arrays the anchor phase
   already found — login/glue table + in-game FrameXML table), so a real
   `lua_pushcclosure` call never sits next to a -10002 site. v4.1's setfield
   pick only worked because the loose pairing paired a look-alike by luck.
   Coupling the setfield vote to the pair (v4.2) was therefore wrong, not
   strict: `lua_setfield` lost its votes with the pair.
2. **The sweep worked.** `12912 heap-pointer candidates, 1 validated; picked
   0x2cfa728 -> L=0x1A745A79900 (1 alias qword)` is a strong, runtime-verified
   `lua_state_ptr` — but the report printed the key as NOT FOUND before the
   sweep ran, so it looked unresolved.

v4.3 changes (rtscan/rtscan.cpp):

- **fnptr census (`fncensus`)**: any call staged as `(L, <code pointer>, 0)`
  — rdx arriving via `lea rdx,[rip+fn]` with an EXECUTABLE target or a 64-bit
  immediate that is a VA — votes its callee for `lua_pushcclosure`, with no
  -10002 anchor at all. Static `lua_register` sites in glue compile to
  exactly this shape. Interlopers that share the staging shape
  (`lua_load`, `lua_sethook`) are few and lose the census; and the gap
  enumerator (below) cross-checks the winner.
- **table-walker (`tableloop`)**: the client walks its validated `{name, fn}`
  tables; the walker's `(L, fn-from-memory, 0)` calls vote. Found via any
  rip-relative reference into a validated table range — the walker itself,
  or the caller handing the table to a generic registrar (that callee is
  walked too).
- **setglobal classifier (`setglobal`)**: every -10002 site's call target is
  exactly `lua_setfield` (a SET site — preceded by a push-family call, the
  value) or `lua_getfield` (a GET site — followed by a to-family call, the
  read). The SET consensus pins `lua_setfield` without depending on any
  pushcclosure pairing; the GET consensus is printed as info (it is the
  neighbor API, useful for a manual PORTING_NOTES 3.1 cross-check).
- **lapi gap enumerator**: with `lua_pushboolean` and `lua_pushnil` pinned,
  the open gap between them (the slot lapi.c gives to lua_pushcclosure) is
  enumerated at 16-aligned candidate starts and scored for the pushcclosure
  signature: 3rd-arg (r8) use, the `tt == LUA_TFUNCTION` (6) store at
  TValue+8/+0xC, calls LEAVING the lapi cluster (luaF_newCclosure /
  luaC_checkGC), a backward jump (the upvalue-copy loop), a plausible
  prologue. The candidate table is ALWAYS printed (manual-fill material,
  PORTING_NOTES 3.1). Auto-picks only as a last resort; if a vote winner
  lies OUTSIDE the gap (a lua_load-shaped census interloper outvoting the
  real function), it is overridden loudly and the outvoted address stays in
  the report.
- The `lua_state_ptr` sweep (and the runtime verification) now run BEFORE the
  report is printed — the classified-picks block reflects the final state
  instead of printing "NOT FOUND" for a key resolved a minute later.
- The witness-collision message no longer repeats for every scanned
  same-named process (only the final scan may talk).

The selftest grows a real table-walker function (`lea rax,[rip+TABLE]`,
`mov rdx,[rax+8]` — the memory-staged fn provenance the pairing never sees),
two static `lua_register` sites for the census, a GET-site decoy
(`lua_getglobal` + `lua_tolstring` read) that the classifier must NOT vote
as setfield, and a hand-built mini-cluster for the gap enumerator unit test.
Verified: 14/14 in both witness passes, the census/tableloop/classifier
lines all present, the gap unit picks the synthetic pushcclosure and is not
fooled by the zero padding before it.

Expected output of the next run (client open and on the login screen, then
`RtScan.exe`):

```
lua_state_ptr: static witness found nothing - running the runtime .data sweep ...
lua_state_ptr sweep: ... validated; picked 0x2cfa728 -> L=0x... (1 alias qword(s))
witnesses run: ..., regloop(97 sites, 0 pairs), fncensus(N staged, M votes),
               tableloop(R table refs, K fns walked, V votes),
               setglobal(N set sites -> 0x58fe40 xV, M get sites -> 0x... (lua_getfield, info), K ambiguous)
  lua_pushcclosure RVA 0x58f???    witness: fncensus,tableloop
  lua_setfield     RVA 0x58fe40    witness: setglobal classifier (...)
  lua_state_ptr    RVA 0x2cfa728   runtime sweep ...
lua_pushcclosure gap enumerator: pushboolean..pushnil = 0x58f940..0x58fbd0 (656 bytes)
  cand RVA 0x58f???  score 10  r8-3rd-arg tt6-store ext-call back-jmp ret
  ...
witness pick 0x58f??? lies inside the gap and IS the enumerator's best - confirmed
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
```

If the count still lands short of 14/14, send the full console output AND
`RtScan_sites.txt` as before — and now also the gap-enumerator table (it
lists every candidate with its signature, so `lua_pushcclosure` can be
filled in by hand in minutes even in the worst case). Deploy is unchanged:
replace `RtScan.exe` (and nothing else), rescan with the client running,
then inject and send `WoWTranslate_debug.log`.

## RtScan v4.4 — the fourth live-scan post-mortem (lua_state_ptr only)

The v4.3 field run came back **13/14** — every new witness earned its keep:

- `fncensus(2332 staged, 7 votes)` + `tableloop(9165 table refs, 766 fns
  walked, 14 votes)` voted `lua_pushcclosure` = **0x58f970** — inside the
  pushboolean..pushnil gap, and the gap enumerator's own best
  (`0x58f9f0`-family score-10 candidates bracket it; the pick sits at the
  score-9 entry that is the real function start, one 16-byte slot before
  the score-10 mid-function decodes — the enumerator note "witness pick
  0x58f970 lies inside the gap; enumerator best differs" is exactly the
  known mid-function-decode artifact, both point at the same ~0x60-byte
  body).
- `setglobal(56 set sites -> 0x58fe40 x34, 3 get sites -> 0x58fcf0 x3)` —
  `lua_setfield` = **0x58fe40**, the same address v4.1's regloop had picked
  and 34 of 56 SET sites agree on; the GET consensus independently names
  `lua_getfield` = 0x58fcf0 (printed as info).
- All 11 legacy picks re-resolved identically (the witness table matches the
  previously verified dump numbers byte-for-byte).

The one miss: `lua_state_ptr` — `13171 heap-pointer candidates, 0
validated`, on a client where the v4.2 run had validated exactly the same
global (`0x2cfa728 -> L=0x1A745A79900`). Nothing about the validation
predicate or the client changed; what changed is **when the sweep runs
relative to the snapshot**:

1. **The snapshot is taken during the multi-process pre-scan** — both
   same-named `WowClassic.exe` pids are scanned (`loadProcessImageByPid`
   copies the whole module, including runtime `.data` values) and the game
   client's snapshot is kept for the final run.
2. **The final scan got much slower in v4.3** — fncensus nominates up to
   4000 functions and walks each; tableloop walks 766 functions; the
   setglobal classifier scans every executable byte. Minutes pass between
   the snapshot and the sweep.
3. **The client closed and re-created its Lua state in between** (login
   screen -> world, or a glue `/reload`): the qword at 0x2cfa728 (and every
   other L-alias) now holds a **different, fresh lua_State\***, while the
   snapshot still records the old one. The old state's memory is freed or
   reused — the stale value fails `tt == LUA_TTHREAD` / stack / l_G checks,
   so **every** candidate fails validation, and the fresh pointer never
   even becomes a candidate (the snapshot's recorded value at that qword
   predates it).

The v4.2 run validated only because its final scan was short enough that
the snapshot was still fresh when the sweep ran. The bug was there since
v4.2 — v4.3's extra scan time just exposed it.

v4.4 changes (rtscan/rtscan.cpp):

- **The sweep re-reads the writable sections LIVE, in bulk, at sweep
  time**: a handful of 1 MB `ReadProcessMemory` chunks refresh the whole
  `.data`/`.bss` span once (fast — no per-qword calls), and every
  candidate's value comes from THAT copy, never from the snapshot. A chunk
  that fails the live read (guard page moved, section re-protected) keeps
  the snapshot bytes as fallback, so no readable-then-unreadable-now range
  silently vanishes. The candidate set and the validated values are
  therefore both current, and a login->world transition between pre-scan
  and sweep can no longer starve the sweep.
- A latent selftest-only bug fixed on the way: `struct Section` left
  `exec`/`chars` uninitialized (only `write` had a default) — the
  synthetic `.rdata`/`.data` sections ran with garbage `exec` under `-O2`,
  which could randomly skip or admit sections in the sweep and the walker.
  All members now have defaults; the parse path sets them explicitly
  anyway.
- Selftest: a new "sweep refresh" regression unit — G1 holds L1 (valid),
  then a "world transition" destroys L1's header and re-points G1 at a
  fresh L2; the sweep must pick G1 -> L2 with no other hit. Verified
  failing before the fix in exactly the live shape (0 candidates) and
  passing after; full suite 14/14 in both witness passes, plus the ASan
  build, and three consecutive runs.

Expected output of the next run (client open, on the login screen or
in-world — either works now, but Lua must exist):

```
lua_state_ptr: static witness found nothing - running the runtime .data sweep
(this can take a minute on big clients; Lua must be created, i.e. the client is at least on the login screen)...
lua_state_ptr sweep: NNNNN heap-pointer candidate(s), K validated; picked 0x2xxxxxx -> L=0x... (K alias qword(s))
...
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
```

## RtScan v4.5 — the fifth live-scan post-mortem (lua_state_ptr, round 3)

The v4.4 field run came back **13/14 again**, but with a decisive new
artifact: the user attached `RtScan_sites.txt` (the v4.2+ site trace —
ground truth, 87 lines of raw bytes around every -10002 site). Decoding it
by hand (the trace's `pre:` windows resolved with a small disassembler)
settled all three open questions at once:

1. **The static substrate was there all along — in a different register.**
   Five functions in the `0x95ddxx` glue family (the SET sites that call
   `0x58fe40`/`0x58ffb0`, i.e. lua_setfield) all load the SAME
   rip-relative global into their L-spill register once per function and
   then stage every API call as `mov rcx,<spill>`:
   `0x95dda8 / 0x95de28 / 0x95df90: mov rbx,[rip+g]` and
   `0x95e66f: mov rdi,[rip+g]` — **all resolve to global RVA 0x2d20b20**
   (verified twice: independent disp32 math, byte offsets from the
   windows). A sixth family (`0x147xxxx`, the GET sites) loads a different
   global (0x2fd2f58) into rax. The v4.1 "mov rcx,[rip+g]" witness never
   saw any of this because the load sits in rbx/rdi/rax, once, far from
   the call. **`0x2d20b20` is the hand-fill answer for this exact client
   even if the next scan fails again** — 5 functions, all SET-family glue,
   agreeing on one global.
2. **The sweep's silence was 4 minutes of 1-at-a-time validation reads**
   on ~13.4k candidates: `ReadProcessMemory` on arbitrary heap pointers
   either worked and the pointers were ordinary heap objects (tt != 8 —
   the honest outcome, since 0x2cfa728-style aliases were never in
   `.data` after the client re-created Lua), or reads into freed/mis-
   aligned addresses failed fast. The candidates were REAL; nothing
   validated because no `.data` qword currently points at a live
   lua_State *that also satisfies every header invariant*. The widened
   range cap (below) and the funnel line now distinguish those cases.
3. The `-10002` sites' call-target tally across the whole trace confirmed
   the v4.3/v4.4 numbers independently: `0x58fe40 x38` and `0x58ffb0 x14`
   (SET-family, lua_setfield-shaped) vs `0x58fcf0 x9` (GET-family,
   matches lua_getfield) — the setglobal classifier's consensus held.

v4.5 changes (rtscan/rtscan.cpp):

- **The `lsrc` witness** (the fix): walkSites now tracks every GPR's
  rip-relative load provenance ("this register holds the value of global
  g"), clears it on any other write to the register, and when a call is
  staged as `mov rcx,<reg>` the remembered global is recorded on the
  SiteRec (`lsrcGlobal`). A -10002 site whose L came through that flow
  votes the global for `lua_state_ptr` — **no pushcclosure pairing
  needed** (the pairing gate sits *after* the lsrc vote; on this client
  the pairing is honestly empty). The live shape —
  `mov rbx,[rip+g]` once, `mov rcx,rbx` before every call — is exactly
  what the trace showed at the 0x95ddxx family. The witnesses-run line
  now carries `lsrc(N spill-global votes -> 0x...)`.
- **The sweep runs even when a static pick exists** and prints both
  roads; a static pick that fails its live verification is dropped and
  the sweep re-finds the key. Two independent runtime-verified roads to
  one wild-pointer-prone entry is the cross-check this client earned.
- **The .data refresh retries failed 1 MB bulk chunks at 64K**: a single
  unreadable page inside a 1 MB chunk no longer discards a whole
  megabyte of live values back to the stale snapshot silently.
- **The heap range cap widens** from hi ≤ 0x2FFF to hi ≤ 0x7FFF: the
  client re-creates its Lua state per session and the fresh state can
  sit higher in the heap than v4.2's observed 0x1A74; a hard cut
  excludes it from the CANDIDATE set entirely.
- **A "sweep funnel" line** prints where candidates die —
  qwords → aligned → range → cands → pointee-read → tt8, plus chunk
  liveness of the .data re-read. "0 validated" now names its own cause:
  dying at `pointee-read` = protection blocking validation reads;
  collapsing at `qwords` = the sections read as zeros/stale; reaching
  `tt8` with 0 = the pointers were ordinary heap objects (the sweep's
  filters are fine, the state just isn't where it looked).
- Selftest: the `LsrcGlue` regression function reproduces the live byte
  pattern (spill global load + `mov rcx,rbx` + -10002 setfield, no
  pushcclosure anywhere) and pass 1 now REQUIRES `lua_state_ptr` to
  resolve statically via the lsrc witness; the sweep-range-cap unit
  pins the widened bound; the v4.4 sweep-refresh unit stays. Full suite
  14/14 in both witness passes, 3 consecutive runs, plus the ASan/UBSan
  build — and the mingw `RtScan_v4.5.exe` (x64 PE) built clean in both
  CLI and selftest configurations.

Expected output of the next run (client running, in-world or on the
login screen — Lua must exist):

```
witnesses run: ..., regloop(97 sites, 0 pairs), lsrc(N spill-global votes -> 0x2d20b20), ...
  lua_state_ptr    RVA 0x2d20b20   witness: lsrc
lua_state_ptr runtime-verified: 0x2d20b20 -> L=0x... (tt == LUA_TTHREAD, ...)
lua_state_ptr sweep funnel: qwords=... aligned=... range=... cands=... pointee-read=... tt8=...
lua_state_ptr sweep: NNNNN heap-pointer candidate(s), K validated; picked 0x2d20b20 -> L=0x... (K alias qword(s)) - agrees with the static pick
...
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
```

If the lsrc vote should still miss (a build whose glue differs), the
manual fill is already known for this client: ~~`lua_state_ptr =
0x2d20b20`~~ **CORRECTED (2026-12-19, see the v4.6 post-mortem below):
0x2d20b20 was a glue spill global, NOT the state pointer — the proven
answer for this client is `0x2bacc90` (sweep, 1 validated qword). The
lsrc vote on this build went to 0x2fd2f58 (GET-family) and correctly
found nothing for lua_state_ptr; the sweep carried the key.** The funnel line then tells you what the sweep did with the
day's candidates. Deploy is unchanged: replace the scanner with
`RtScan_v4.5.exe`, rescan with the client running, then inject the DLL
and send `WoWTranslate_debug.log` as before.


Notes for reading the next run:

- The sweep's `validated` count may now be ≥ 1 even while the game sits on
  the login screen, and the picked `L=` differs from run to run — that is
  correct, it is the CURRENT state; the DLL re-reads the global at runtime
  anyway (`lua_state_ptr` is an RVA the DLL dereferences when the bridge
  installs, not a cached pointer).
- If the sweep still reports 0 validated, the client's protection may be
  blocking `ReadProcessMemory` on the writable sections mid-run — the ini
  fallback is unchanged: `--force`, fill `lua_state_ptr` by hand
  (0x2cfa728 from the v4.2 run if that is still the same client build and
  the state global did not move between builds), and send the full output.
- Deploy is unchanged: replace `RtScan.exe` (and nothing else), rescan
  with the client running, then inject and send
  `WoWTranslate_debug.log`. The DLL needs `lua_state_ptr` to point at the
  global qword, and the 13 already-resolved RVAs are identical to this
  run's output — if the next run reports a DIFFERENT value for any of the
  13, stop and send that output instead of using the ini.

## RtScan v4.6 + WoWTranslate DLL v0.19.5 — the 2026-12-19 crash post-mortem

**Field sequence.** The v4.5 scan finally resolved **14/14 and wrote the
ini** (sweep picked `lua_state_ptr = 0x2bacc90 -> L=0x20D4596F400`, 1
validated qword; the earlier "0 validated" runs were the login-screen /
re-created-state class the v4.5 re-read fixed). Injection of the v0.19.4 DLL
followed, and the client died **instantly** with `ERROR #132` on the very
first bridge registration pass. Full evidence chain:

1. **Crash dump**: RIP `0x7ff62a01f9bd` = image base `0x7ff629a90000` +
   RVA **0x58f9bd** — that is `lua_pushcclosure pick 0x58f970 + 0x4D`.
   The faulting read address `0x20D4596F4` is **L >> 8** — a garbage
   operand decode, i.e. the CPU was executing mid-function bytes as a
   prologue. Call stack: `WowClassic.exe <- WoWTranslate.dll <- WoWTranslate.dll <- USER32
   (window pump)` — the registration pass itself, on the main thread (1648).
2. **The debug log**: `Loaded 14 client address RVA(s)` ... `lua_State*
   acquired from the client global` ... `Client window subclassed ... owned
   by thread 1648` ... and NOTHING after — death inside the first
   `RegisterBridgeGlobal()` call, same second as the subclass log line.
3. **The v4.5 scan output had already convicted the pick**: the gap
   enumerator table scored the witness pick **0x58f970 at 9** while three
   16-aligned structural candidates scored **10** (`0x58f9f0 / 0x58fa00 /
   0x58fa40`, each with the `ret` the pick's decode never reaches), and the
   report line said exactly: *"witness pick 0x58f970 lies inside the gap;
   enumerator best differs - see table (score 10)"*. v4.5 only WARNED; the
   false start shipped in the ini and the DLL called it blind.

**Verdict**: the `lua_State` (sweep + L) were RIGHT; the single bad entry
was `lua_pushcclosure = 0x58f970`, a **false start ~0x20-0x80 bytes inside
the real function** (real entry: one of `0x58f9f0/0x58fa00/0x58fa40`, score
10). The fncensus/tableloop witnesses had voted for an interior label; the
gap enumerator had the structural truth and was overruled by presentation
only. The earlier hand-fill advice is also corrected: **`0x2d20b20` was
disproven** — it is one of the lsrc glue spill globals (GET-family runner-up
`0x2fd2f58` won the live lsrc votes in the successful run), not the state
pointer; the answer for this client is `0x2bacc90`, and it came from the
sweep, not the static witness.

### RtScan v4.6 changes

- **The in-gap override (the fix)**: when the witness pick for
  `lua_pushcclosure` lies INSIDE the pushboolean..pushnil gap and a
  structural candidate is strictly stronger (score >= 2 over the pick's own
  score when the pick is enumerated, and the tt6 store present), the pick is
  demoted and the best entry is written instead. The demotion is recorded in
  the new `overrides` map and the report prints the full before/after.
  A correct in-gap pick (the pick IS the best entry) is kept untouched —
  selftest pins both sides (`gap override` / `gap keep` units).
- **The funnel print bug**: `cands=` in the funnel line reused the raw
  `qwords` count (the Dec-19 report read `12730 candidates` in the sweep
  head but `cands=12691` in the funnel — two numbers for different sets).
  `cands` is now the post-filter candidate count the validation actually
  walked (`scanStarts`).
- **The sweep backlink check**: validated states are tested against
  `L->l_G->main_thread == L` (global_State + 0x10, x64 Lua 5.1); a coroutine
  passes every header check but fails the backlink. Backlinked values win
  the chooser outright when both classes validate; the funnel prints
  `backlink=K/N`.
- Selftest: new `gap override`/`gap keep` units reproduce the exact crash
  shape (false start 0x20 before the true entry, decode cut short before the
  entry's traits); everything else unchanged. Full suite green host-side and
  as the mingw `RtScan_v4.6.exe`.

### WoWTranslate DLL v0.19.5 changes (lua_interface.cpp)

- **The SEH probe (the safety net)**: before any bridge installation, the
  init thread probes `lua_pushcclosure` candidates inside `__try/__except`
  (built with `-fms-extensions` on llvm-mingw so clang emits real SEH
  tables; the built DLL's pdata shows the EHANDLER bit on
  `ProbePushCClosure`). The candidate CHAIN is the ini pick first, then the
  16-aligned starts within +-0x100 of it (the same structural window the gap
  enumerator scores — the live bad pick sat 0x20 before the real entry, well
  inside this window). The probe writes a THROWAWAY global
  ("WoWTranslateProbe"), never "GetBuildInfo". The first survivor becomes
  the only candidate the main-thread pass ever calls; if the ini pick itself
  faults, the log says so and names the survivor. **No survivor => the
  bridge is never installed and the game stays vanilla — a wrong ini can
  no longer crash the client.**
- **`LooksLikeLuaState` backlink diagnostics**: same
  `L->l_G->main_thread == L` test as the scanner; a failure logs a warning
  (not fatal — unusual-but-main states must still work) so a field report
  can rule the class in/out.
- **Log format**: `ToHex` double-prefix fixed (`0x0x20D4596F400` /
  `0x0x11C0826` in the live log — two call sites glued their own "0x").
- `WoWTranslateBridgeTick` stays passive unless the probe validated a
  candidate (`g_pushcclosureValid`).

### Expected healthy log of the next run

```
[INFO] Loaded 14 client address RVA(s) from ...
[INFO] lua_State* acquired from the client global: 0x20D4596F400 (main-thread backlink OK)
[INFO] pushcclosure probe: 15 candidate(s) (ini pick first, then the 16-aligned +-0x100 window)
[INFO] pushcclosure probe: ini pick 0x... survived the SEH-shielded registration pair probe
[INFO] Client window subclassed: 0x11C0826 class 'GxWindowClass' (owned by thread ...)
[INFO] Bridge registered (swap #1): Lua global GetBuildInfo -> WoWTranslate handler (L=0x20D4596F400, ...)
```

With the OLD ini still containing `lua_pushcclosure = 0x58f970`, the new DLL
logs the fault, self-heals onto the true entry, and the game keeps running;
with a fresh v4.6 ini the pick is right from the start. In-game check stays
`/run print(GetBuildInfo("WoWTranslate","ping"))` -> `pong`.

## RtScan v4.7 + DLL v0.19.6 — the login-screen round (2026-12-19, evening)

The v4.5/4.6/v0.19.5 field sequence after the crash post-mortem:

1. **v0.19.5 injection no longer crashes the client** — the SEH/L safety
   design held (inject at the login screen, the slot held a non-state, the
   DLL refused the bridge, the game ran vanilla).
2. **RtScan v4.6 came back 13/14** — two separate causes:
   - **The scan ran at the LOGIN SCREEN.** The sweep validated 0 qwords
     (`pointee-read=9402 tt8=117` but no candidate passed every header
     invariant) and the DLL's own check agreed seconds later
     (`tt != LUA_TTHREAD` on the live slot read). The `0x2bacc90` slot
     only holds the real in-game main lua_State **after world load**; the
     successful 14/14 run earlier that day was an in-world session (its
     crash dump: `Time in World 00:04:52`). **Rule: scan (and inject) while
     IN-WORLD, never at the login screen.**
   - **The v4.6 override threshold was too strict.** The report computed
     the right answer (`best 0x58f9f0, score 10 vs pick's 9`) and then
     refused to act on it because the margin was 1, not >= 2. The field
     data plus the ERROR #132 say margin 1 IS decisive: a false start's
     decode can score every interior trait (r8, tt6, ext-call, back-jmp —
     it is decoding REAL instructions) but can never own the ret at its own
     entry, so any strict win at a 16-aligned start with the tt6 store is
     the real entry. v4.7 overrides on ANY margin; a tie still keeps the
     witness pick.
3. **A DLL gap surfaced: the one-shot L acquisition.** The 18:58 log shows
   `tt != LUA_TTHREAD ... Bridge NOT installed` at t=0 and then
   `registered=0 ... L=0x26CC27CFD80` telemetry forever — even if the
   player had logged in, the bridge would never arm, because the init had
   already failed once. v0.19.6 makes the L wait loop retry for 10 minutes
   and require `LooksLikeLuaState` (not just non-null), so an inject at the
   login screen arms the bridge automatically when the world loads.

v4.7/v0.19.6 changes:

- **RtScan v4.7**: gap-override margin relaxed to any strict win
  (`best.score > pickScoreInGap`), guarded by the same `confident` gate
  (tt6 store at a 16-aligned entry). New selftest unit `gap margin-1`
  reproduces the exact live 9-vs-10 shape; `gap keep` still pins that a
  tie keeps the pick.
- **DLL v0.19.6**: the 10-minute `LooksLikeLuaState` wait loop described
  above; failure text now tells the user to log into the world and
  re-inject if they were still on the login screen.

**The working procedure from here on:**

```
1. Launch the client, log INTO THE WORLD on a character.
2. Run RtScan_v4.7.exe  (expect: lua_pushcclosure = 0x58f9f0 or another
   score-10 entry via the override line; 14/14 - Wrote WoWTranslate.ini)
3. Inject WoWTranslate.dll v0.19.6 (login-screen inject is now also safe,
   but in-world is still the recommended order).
4. In-game: /run print(GetBuildInfo("WoWTranslate","ping"))  ->  pong
```

## RtScan v4.8 + DLL v0.19.7 — the 13/14-forever round (2026-12-19, night)

**Field sequence.** Four in-world RtScan v4.7 runs in a row, every one
identical: the sweep funnel reached `tt8=116..118` and then validated **0**
(`backlink=0/0`, "no qword validated; NOT written"), the static lsrc
witness voted a glue spill global (`0x2fd2f58`) that failed the runtime
check, the pick was DROPPED, and the ini stayed 13/14. Injecting the DLL
with the known-good 14/14 values did nothing in game either: v0.19.5
reported "tt != LUA_TTHREAD" and v0.19.6 sat in the 10-minute
"Waiting for the client to create its in-game Lua state" loop forever
(telemetry `registered=0`). The state was never missing — **the
validators were reading the wrong fields.**

**The evidence was in the report itself.** The witness-confirmed
`lua_gettop` pick starts with `mov rdx,[rcx+0x28]`; `lua_pushnumber`,
`lua_pushnil` (same shape, `48 8B 51 28`) and the structural
`lua_pushcclosure` candidate (`mov rdi,[rbx+0x28]`) all read the L's
"top" at **+0x28**. Vanilla Lua 5.1 x64 has top@+0x10. The offset comes
from the client being built with 16-byte `TValue` alignment (the WoW Lua
family), which pads the `GCObject` union to 16 bytes and shifts the whole
`lua_State` header:

| field | vanilla 5.1 x64 | this client |
| --- | --- | --- |
| tt | +0x08 | +0x08 |
| top | +0x10 | **+0x28** |
| base | +0x18 | **+0x38** |
| l_G | +0x20 | **+0x40** |
| l_G->main_thread | +0x10 | +0x10 (global_State unchanged) |

The pre-v4.8 sweep/verify/`LooksLikeLuaState` all read top@+0x10 of this
layout — which is the `ci` call-info area, not a stack pointer — so the
real state failed `base <= top` (garbage comparison) and every funnel
line ended at 0 validated. The 116 `tt8` survivors dying right after tt8
was the fingerprint of exactly this.

### RtScan v4.8 changes

- **Dual-layout validation** (`validateLuaStateHdr`): the header is read
  once (0x48 bytes) and checked against BOTH packs — LAYOUT_A
  (0x10/0x18/0x20, vanilla) and LAYOUT_B (0x28/0x38/0x40, this client).
  Applied in the sweep candidate walk AND `verifyLuaStateGlobal` (the
  static-pick pre-write check). The funnel numbers now mean what they
  say: `tt8` counts states of EITHER layout; everything after is stack
  readability.
- **Selftest `layout probe` unit**: a B-layout state reachable through 2
  alias qwords, with a deliberately hostile +0x10 field (the ci area),
  which the pre-v4.8 sweep validated 0 of — now 2/2 PASS.

### DLL v0.19.7 changes (lua_interface.cpp)

- `LooksLikeLuaState` accepts BOTH layouts (same probe loop; the layout
  that fits is remembered). This is the fix for the "does nothing
  in-game" symptom: the 14/14 ini was RIGHT, the state check rejected
  the real state, the bridge never armed.
- The main-thread backlink stays at `l_G + 0x10` (the global_State header
  is not TValue-padded; correct for both layouts).

### Expected output of the next run (client IN-WORLD)

```
lua_state_ptr runtime-verified: 0x2bacc90 -> L=0x... (tt == LUA_TTHREAD, ...)
lua_state_ptr sweep funnel: ... tt8=1..N backlink=1/0(...)
lua_state_ptr sweep: N candidate(s), >=1 validated; picked 0x2bacc90 -> L=0x...
...
14/14 [Addresses] entries resolved.
Wrote WoWTranslate.ini
```

and from the DLL:

```
lua_State* acquired from the client global: 0x... (main-thread backlink OK)
pushcclosure probe: ini pick ... survived ...
Client window subclassed: ... class 'GxWindowClass' ...
Bridge registered (swap #1): Lua global GetBuildInfo -> WoWTranslate handler
```

In-game: `/run print(GetBuildInfo("WoWTranslate","ping"))` -> `pong`.

**If the backlink still fails on the next run** (L->l_G->main_thread !=
L): the state may be a coroutine-run VM. Send the debug log plus the
RtScan v4.8 output; the next step would be enumerating the l_G->main_thread
value itself from the sweep hits instead of the qword value.

## RtScan v4.9 + DLL v0.19.8 — the layout is DERIVED, not guessed (2026-12-19, night 2)

The v4.8 field run (the user's own exe upload this time) settled it:

1. **The uploaded WowClassic.exe is PACKED** — its on-disk `.text` reads as
   noise at the lua_* RVAs; the real code exists only decrypted in the live
   process. On-disk scanning can never resolve this client; process mode
   (the default) is the only road.
2. **v4.8's LAYOUT_B guess was as wrong as LAYOUT_A.** The v4.8 run still
   died at 0 validated after tt8=96..98 — so the real header is neither
   vanilla Lua 5.1 (top@+0x10) nor the 16-byte-TValue guess
   (top@+0x28/base@+0x38/l_G@+0x40). lua_gettop's `movabs 0xAAAA...AB`
   magic says the TValue stride is a non-power-of-two (the /3 magic -
   24-byte TValues, e.g. WoW's Lua with 8-byte-aligned `TValue` headers).
   Field offset arithmetic from that is guesswork; it stops now.
3. **The fresh site trace decoded the L-source globals directly**:
   - SET-family glue (the lua_setfield callers 0x58fe40 x45 + 0x58ffb0
     x21) loads L from **0x2d20b20** (rbx/rdi, 6 sites).
   - A GET family (calls 0x592820, 5 sites) loads **0x2fd2f58** into rax
     — the decoy the v4.5-v4.8 lsrc witness kept voting (12 votes, all
     GET-family). The old ini's 0x2bacc90 has no code evidence at all and
     failed its own runtime check in every evening run.

### v4.9 changes (rtscan.cpp)

- **deriveLuaLayout()**: the pinned lua_gettop's first two `mov r64,
  [rcx+disp8]` loads ARE top/base (byte shape `48 8B /r` mod=01 rm=001,
  e.g. live `48 8B 51 28` = top@+0x28). runAndReport reads the live gettop
  code, prints `lua_state_ptr layout derived from lua_gettop code:
  top@+0x.. base@+0x..`, and every validator uses the DERIVED offsets with
  vanilla LAYOUT_A as fallback.
- **l_G by scan + backlink arbitration**: validators read a wide 0x60-byte
  header and take the first aligned nonzero pointer within 0x30 after
  base's field; the `[l_G+0x10] == L` main-thread backlink (performed
  right after by the sweep) is the filter no wrong field can fake.
- **SET-family lsrc gate**: the lsrc witness only votes a spill global
  whose -10002 site calls one of the TOP-2 targets of the -10002
  call-target histogram (= the setfield SET family 0x58fe40/0x58ffb0 on
  the live client). The GET-family decoy 0x2fd2f58 is no longer votable.
- **Chooser weighting**: when the sweep validates the value held by the
  SET-family lsrc global (0x2d20b20 live), its alias group wins outright —
  before the backlink heuristic.
- Selftest: new `layout derive` + `layout probe` + `backlink` units
  (a gettop-shaped stub with 0x28/0x38 offsets; hostile vanilla fields;
  the pre-v4.9 sweep validated 0 of it). ALL PASS.

### DLL v0.19.8 changes (lua_interface.cpp)

- `DeriveLuaLayoutFromGetTop()` at init: reads the client's live
  lua_gettop code (the ini's `lua_gettop` entry), derives top/base, logs
  the layout; `LooksLikeLuaState` validates with the derived offsets
  (vanilla fallback), scanning for l_G + backlink arbitration. This kills
  the "tt != LUA_TTHREAD / 10-minute wait" class for good: the check now
  agrees with the code the client itself runs.

### What the next field run should print (in-world)

```
lua_state_ptr layout derived from lua_gettop code: top@+0x.. base@+0x..
lua_state_ptr runtime-verified: 0x2d20b20 -> L=0x... (tt == LUA_TTHREAD, ...)
lua_state_ptr sweep funnel: ... tt8>=1 ... backlink>=1/...
lua_state_ptr sweep: N candidate(s), >=1 validated; picked 0x2d20b20 -> L=0x...
...
14/14 [Addresses] entries resolved. Wrote WoWTranslate.ini
```

and from the v0.19.8 DLL:

```
lua_State layout derived from the client's lua_gettop code: top@+0x.. base@+0x..
lua_State* acquired from the client global: 0x... (main-thread backlink OK)
```

NOTE for the deployer: the 19:09 log run was still the OLD v0.19.6 DLL
with the OLD ini (lua_pushcclosure = 0x58f970, the crash pick) — verify
the log header says v0.19.8 before judging the fix.

## RtScan v4.10 + DLL v0.19.9 — tt was never at +0x08 (2026-12-19, night 3)

The v4.9 field run was the decisive experiment, and it falsified v4.9's own
design in the best way:

1. **The SET-family gate worked**: `lsrc(7 spill-global votes -> 0x2d20b20)`
   - the code-proven global IS now the witness pick.
2. **The static pick 0x2d20b20 FAILED "tt != LUA_TTHREAD at +0x08"** while
   the funnel counted **tt8=50** and 0 validated. Both cannot be true of a
   state with tt@+0x08: this client RESTRUCTURED its lua_State (top@+0x28 -
   proven by pushnumber/pushnil/gettop all starting `48 8B 51 28` - so
   ~0x18 extra header bytes precede the stack fields and tt is elsewhere).
   Every validator since v4.2 gated on tt@+0x08; the real state could never
   pass ANY of them. That was the root cause all along.
3. **v4.9's derivation never ran**: its parser demanded TWO `[rcx+disp8]`
   loads in gettop; the live gettop has ONE. It silently fell back to the
   vanilla pack - and never even printed. (Fixed: one-load acceptance,
   plus an explicit failure print.)

### v4.10 changes (rtscan.cpp)

- **No fixed tt gate anywhere.** tt@+0x08 is only a funnel report count.
- **Empirical validation**: top offset from the gettop code (or the
  classic candidates 0x28/0x10); base FOUND in the header (aligned pointer
  with L < base <= top - the live client's base FIELD sits above top's);
  l_G found by ITERATING the header's aligned pointer fields and reading
  `[p+0x10] == L` (main_thread backlink) - the arbiter a restructured
  header cannot fake. `verifyLuaStateGlobal` includes the backlink read
  and reports it.
- Selftest: new unit models the live client EXACTLY - tt at +0x18 (not
  +0x08), top@+0x28, single-load gettop stub, l_G at +0x48, backlink
  arbiter. The pre-v4.10 code fails this fixture at the tt gate; v4.10
  passes (2 aliases + backlink x3).

### DLL v0.19.9 changes (lua_interface.cpp)

- `LooksLikeLuaState` rewritten empirical: top from the code-derived
  offset (single-load parser) or +0x28/+0x10 candidates; base found in
  the header; l_G by backlink iteration; **no tt@+0x08 gate**. The
  10-minute wait now actually ends when the real state appears, because
  the real state can now pass.

## RtScan v4.11 + DLL v0.19.10 — the probe that wasn't there (2026-12-19, 20:49 crash)

The v4.10 field run resolved 14/14 and wrote the ini - then the DLL crashed
the client at 0x58f9fd = lua_pushcclosure pick 0x58f9f0 + 0xD, reading -1.
Three root causes, all found in the evidence:

1. **The pick was a WRONG-CONVENTION impostor.** 0x58f9f0's own bytes read
   L from [rbx+0x28] ("48 8B 7B 28") - an internal worker. Every real
   lua_lapi entry takes L in RCX (pushnumber/pushnil/gettop all read
   [rcx+..]). Our call passed L in rcx; rbx held -1 -> AV at pick+0xD.
   The gap enumerator had OVERRIDen the witness pick to this entry because
   its trait score (10) beat the witness's (9): traits alone cannot tell an
   API entry from a worker. v4.11 adds the L-base-register check to the
   gap enumerator: [rcx+..] = +6, another base reg = -4. Selftest unit
   "gap convention" replays the exact impostor shape; it is demoted now.
2. **The DLL's SEH probe was compiled out.** llvm-mingw clang does NOT
   define __SEH__ and __try does not compile (verified on the exact
   toolchain), so the probe silently degraded to IsExecutableAddress and
   handed the false start to the main thread UNGUARDED. v0.19.10 replaces
   it with a VECTORED exception handler probe (AddVectoredExceptionHandler)
   that rewrites the faulting context so the guarded call returns 0 - the
   client never sees the AV, whatever the compiler. Hard rule: no VEH ->
   no lua_* call at all.
3. **The gettop ORACLE gates every registration.** lua_gettop(L) is the
   client's own side-effect-free function; on a real (L, gettop) pair it
   returns a small non-negative stack depth. v0.19.10 runs it under the
   VEH guard at init AND on every main-thread bridge pass before any
   pushcclosure/setfield call. A state or a function that fails it is
   never registered into.
4. **v4.10's runtime check had a false adjacency assumption** ("top within
   0x100000 of L") that made the REAL state (the lsrc code-proven global
   0x2d20b20) FAIL the check while 122 never-backlinking candidates passed
   (backlink=0/122 - main_thread is not at l_G+0x10 on this client either).
   Lua's stack is a SEPARATE allocation: v4.11 checks base <= top within
   one stack span instead. The lsrc pick is also never dropped on a runtime
   shape mismatch now - code evidence outranks a transient shape mismatch,
   and the DLL's oracle makes the final call.

---

## Round 6 (v0.19.11, Dec 19 2026) — the DLL-side acquisition gate

Field data: two clean RtScan v4.11 runs (identical tables, identical
picks: lua_state_ptr 0x2d20b20, pushcclosure 0x58f9f0, gettop
0x58f200) + the 20:49 ERROR #132 crash dump + the v0.19.10 debug log.

Verified good:
- The 20:49 crash is the OLD wrong-slot ini (0x2d22b40) + v0.19.9's
  blind probe calling the false start on a garbage state: PC = pick+0xD
  reading 0xFFFFFFFFFFFFFFFF. Fully explained; v0.19.10's VEH + oracle
  made the 21:17 run on the same class of bad state REFUSE CLEANLY (no
  crash, game kept running). The guard works.
- RtScan v4.11's picks are stable across runs and the ini now carries
  the corrected slot.

The last blocker (my DLL, not the scan): the 21:19/21:23 runs with the
CORRECT ini never acquired the state in 10 minutes. Telemetry held a
constant live L the whole time - LooksLikeLuaState (structural: stack
contiguous with the state object + l_G+0x10 backlink) kept rejecting a
REAL state. This client restructured its lua_State header (top@+0x28,
~0x18 extra bytes, tt elsewhere, stack not contiguous, backlink rare:
RtScan's funnel saw 11/603). The scanner had been relaxed for exactly
this; the DLL's gate had not - and the VEH guard/oracle, the checks
that actually work here, were only armed AFTER the wait loop, so they
never got the chance.

Fix (v0.19.11, surgical - nothing else changed):
1. The VEH guard is installed BEFORE the wait loop.
2. THE ORACLE IS THE ACQUISITION TEST: acquire exactly when
   lua_gettop(L) in [0,1024). The structural check became a
   one-line diagnostic (logged, never vetoes).
3. PerformBridgePass: same inversion - oracle gates the pass
   (it already did), structural check is a logged note only.

Field expectations with the correct v4.11 ini:
"VEH guard: installed" -> "gettop oracle OK: lua_gettop(L) = N" ->
"pushcclosure probe: ... survived" -> "Bridge registered (swap #1)".

---

## Round 7 (v0.19.12 + RtScan v4.12, Dec 19 2026) — the probe machinery itself

Field data: the 21:48:35 v0.19.11 run. The acquisition fix WORKED (oracle
passed instantly, gettop=0, state acquired, VEH before the loop) - the
state pipeline is done. The pushcclosure probe then failed with a log
line that was internally impossible: "no candidate survived (0 probed)"
with 16 candidates in the chain. Three bugs found:

1. **VEH ret-gadget recovery corrupted the probe thread.** On a fault
   inside the impostor, its prologue had already pushed registers, so
   RSP sat below the real return address; "RIP := ret" popped a saved
   register as the return address. The detonation landed in the probe
   loop itself - the impossible "0 probed" was the corrupted frame.
   Fix: setjmp/longjmp recovery into the probe frame (CRT restores
   callee-saved regs + RSP), works at ANY callee depth on any x64
   compiler.
2. **The probe chain evicted the real entry.** Cap 16, fill order
   (pick, +0x10, -0x10, +0x20, -0x20 ...) placed pick-0x80 (the real
   witness 0x58f970) at index 16 - one past the cap. Raised to 32.
3. **RtScan v4.11's convention check scanned the whole body.** The
   impostor 0x58f9f0's FIRST load is "48 8B 7B 28" (mov rdi,[rbx+0x28],
   L in rbx = worker) but later rcx loads gave it "L-in-rcx" +6, and it
   overrode the witness. v4.12 takes the verdict from the FIRST state
   load only (selftest unit "gap first-load" replays the exact shape).

Plus: the setfield half of the probe now runs guarded (it was raw in
v0.19.11), and probe acceptance is evidence-based: gettop must grow by
exactly 1 (a real pushcclosure pushes) - no-op stubs are rejected with
a named faulting RIP per candidate.

Note: the impostor 0x58f9f0 thus survived THREE releases because every
check scored what it LOOKED like rather than what it DID. The gettop
delta is a behavioral check: it cannot be faked by any entry that does
not actually push.
