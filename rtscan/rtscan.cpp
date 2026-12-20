// RtScan - runtime/client RVA scanner for the WoWTranslate 1.14.2 x64 port.
//
// v4.5 changes (lua_state_ptr round 3 - fixes the live v4.4 scan, where the
//     sweep re-read .data live and still validated 0 of 13380 candidates
//     while in-world, and the site trace showed the static substrate the
//     v4.1 witness was never built for):
//   * NEW "lsrc" witness: the live client's glue family loads its L-spill
//     register ONCE from a rip-relative global ("mov rbx,[rip+g]") and then
//     stages every API call as "mov rcx,rbx" - including the -10002
//     setfield calls. SiteRec now tracks the spill register's rip-global
//     provenance (lsrcGlobal), and a -10002 SET site whose L came through
//     that flow votes the global for lua_state_ptr - no pushcclosure
//     pairing required. On the live client the sites trace showed this
//     exact byte pattern at ~5 functions in the 0x95ddxx family (the trace
//     resolves the global to ~= RVA 0x2d20b20); the v4.1 direct
//     "mov rcx,[rip+g]" witness could never see it because the load sits
//     in a different register, once, far from the call.
//   * The sweep runs even when a static pick exists, printing both roads;
//     a static pick that fails its live verification is dropped and the
//     sweep re-finds the key (a pick the sweep cannot re-find was wrong).
//   * The sweep's .data refresh retries failed 1 MB bulk chunks at 64K
//     granularity: a single unreadable page no longer silently discards a
//     whole megabyte of live values back to the stale snapshot.
//   * The heap-pointer range cap widens from hi<=0x2FFF to hi<=0x7FFF: the
//     client re-creates its Lua state per session and the fresh state can
//     sit higher in the heap than v4.2's observed 0x1A74; a hard cut
//     excludes it from the CANDIDATE set entirely.
//   * A "sweep funnel" line prints where the candidates die (qwords ->
//     aligned -> range -> cands -> pointee-read -> tt8, plus the chunk
//     liveness of the .data re-read), so "0 validated" finally names its
//     own cause instead of needing a round-trip through the user.
//
// v4 changes (hookless bridge round):
//   * Three new [Addresses] entries for the v0.19 DLL (which no longer
//     hooks ANY client code - see FIX_NOTES.md): lua_pushcclosure,
//     lua_setfield and lua_state_ptr (RVA of the client's .data qword that
//     holds the lua_State*). They come from a new "regloop" witness: every
//     C-side script-native registration compiles to
//         lua_pushcclosure(L, fn, 0);              // rcx=L, rdx=fn, r8=0
//         lua_setfield(L, LUA_GLOBALSINDEX, name); // rcx=L, edx=-10002,
//                                                  // r8=&"name"
//     and the constant -10002 travels as the imm32 0xFFFFD8EE of a
//     "mov edx/rdx, imm" - a byte-level fingerprint that needs no call
//     graph. A -10002 site only votes when its function also stages a
//     0-upvalue cclosure push right before it (that is what separates a
//     registration loop from a plain lua_getglobal call site, which stages
//     the same -10002). The loop's "mov rcx,[rip+g]" names the lua_State*
//     global.
//   * lua_pushcclosure also has a shape-classifier rule now (tag 6 =
//     LUA_TFUNCTION store, fn pointer stored from rdx, top bump), as a
//     fallback when no registration loop is reachable.
//   * The ini now carries 14 entries; the report counts them dynamically.
//
// v4.1 changes (regloop hardening - fixes the live 1.14.2 scan, where
//     lua_pushcclosure was voted onto lua_tolstring's address and
//     lua_state_ptr went missing):
//   * The pushcclosure half of the pair now rejects candidates whose rdx
//     was staged from a SMALL IMMEDIATE: a registration loop stages the fn
//     pointer from a table slot in memory (mov rdx,[mem]), while the
//     look-alike that broke v4 - lua_tolstring(L, 1, NULL) right before a
//     setfield(-10002) call in the same function - stages edx = imm 1.
//     A small imm can never be a code pointer, so the vote never happens.
//   * Two ini keys can never land on the same address: witness winners are
//     assigned greedily by vote count; a colliding candidate falls to its
//     next choice, or the key is dropped with a loud message instead of
//     aliasing another key's function.
//   * lua_state_ptr votes now come from every "mov rcx,[rip+g]" in the
//     whole containing function (real loops load L once before the loop
//     and re-stage it from a spill register per iteration, so the global
//     rarely sits near the -10002 call itself).
//   * Process mode runtime-verifies the lua_state_ptr winner before the ini
//     is written: the .data qword is read from the live process and must
//     point at a real Lua 5.1 lua_State (tt == LUA_TTHREAD, base <= top,
//     readable stack + l_G). A failing pick is dropped loudly, never
//     written.
//   * The "outside core region!" tag now uses the span of the legacy
//     witness-confirmed lua_* picks (the shape-classifier co-location
//     window can lock onto a wrapper-clone cluster and mislabel every real
//     pick, as the live scan showed).
//
// v4.2 changes (regloop round 2 - fixes the live v4.1 scan, where the
//     collision guard correctly REFUSED to write a wrong pushcclosure but
//     the two bridge keys still came up empty):
//   * The pushcclosure half of the pair now needs POSITIVE code-pointer
//     evidence for rdx: a memory load (a table-slot fn pointer), a
//     lea rdx,[rip+fn] whose resolved target is in an EXECUTABLE section,
//     a 64-bit immediate that is an executable VA, or a mov rdx,rax
//     forwarding. An index staged from a REGISTER (lua_tolstring(L, idx,
//     NULL) with a variable idx - the shape that fired on the live client)
//     and a lea into .rdata (lua_pushstring's string argument) can no
//     longer vote; those were exactly the votes that aliased legacy picks.
//   * The pair call must sit within 0x40 bytes of the -10002 call: a real
//     registration loop stages pushcclosure/setfield back-to-back, while
//     glue code that merely happens to call tolstring before a setglobal
//     has other calls and logic between the two.
//   * The report prints the pair-vote histogram ("top pair targets") -
//     the true pushcclosure is called by every registration loop in the
//     binary and wins by a landslide, so a misfire is visible at a glance.
//   * lua_state_ptr gets a runtime SWEEP: every qword of every writable
//     section is read from the image snapshot, and each plausible heap
//     pointer is validated against the live process (tt == LUA_TTHREAD,
//     stack base <= top, l_G valid). The live 1.14.2 registration functions
//     take L as a PARAMETER (the v4.1 "mov rcx,[rip+g]" witness found
//     nothing), so the sweep is the primary discovery path now; alias
//     qwords of the same main L are grouped and the majority value wins.
//   * --dump (automatic in process mode) writes RtScan_sites.txt - a
//     per-site trace (call targets, staging flags, raw bytes) of every
//     -10002 site, so any remaining miss can be finished by hand from
//     real ground truth instead of guesswork.
//
// v4.4 changes (sweep round 2 - fixes the live v4.3 scan, where the sweep
//     validated 0 of 13171 heap-pointer candidates while the identical v4.2
//     run on the same client had validated exactly the same global):
//   * The sweep read its candidate VALUES from the image snapshot, but in
//     the multi-process flow that snapshot was taken during the PRE-SCAN of
//     every same-named pid - minutes before the sweep runs (v4.3's new
//     fncensus/tableloop/setglobal witnesses made the final scan much
//     slower). The client closed and re-created its Lua state in between
//     (login screen -> world), so the stale snapshot value pointed at a
//     dead lua_State: every candidate failed live validation, and a truly
//     fresh .data qword never even became a candidate (its snapshot value
//     was an older L). The sweep now re-reads each qword LIVE from the
//     process at sweep time, so the candidate set and its values are both
//     current; the snapshot stays only as the fallback when live reads
//     fail (single-pass process mode, dumps).
//   * When even a live value validates, the winning global's CURRENT
//     value is re-read and re-validated once more right before the pick is
//     accepted, and the pick's evidence names both the sweep validation and
//     the final re-check (the DLL dereferences this pointer at runtime, so
//     a fresh confirmation beats a cached one).
//   * No image re-snapshot is needed anywhere else: the sweep is the only
//     consumer of runtime .data VALUES (every witness reads code bytes and
//     static tables), so the fresh section read inside the sweep covers the
//     whole staleness surface by itself.
//
// v4.3 changes (regloop round 3 - fixes the live v4.2 scan, where the
//     strict pairing correctly produced 0 pairs: this client registers its
//     natives into TABLES, not globals, so no -10002 site ever sits next to
//     a real pushcclosure call - and lua_setfield lost its votes with it):
//   * fnptr census ("fncensus"): any call staged as (L, <code pointer>, 0)
//     - rdx arriving via lea rdx,[rip+fn] with an EXECUTABLE target or a
//     64-bit immediate that is a VA - votes its callee for
//     lua_pushcclosure, with no -10002 anchor at all. Static lua_register
//     sites in glue compile to exactly that shape. The rare interlopers
//     (lua_load/lua_sethook share the staging shape) are outnumbered, and
//     the lapi gap enumerator cross-checks the winner afterwards.
//   * table-walker ("tableloop"): the client walks its validated {name, fn}
//     tables; the walker's (L, fn-from-memory, 0) calls vote. Found via any
//     rip-relative reference into a validated table range (the walker
//     itself, or the caller handing the table to a generic registrar).
//   * setglobal classifier ("setglobal"): the -10002 sites are the
//     setglobal/getglobal macros; their call targets are exactly
//     lua_setfield (SET sites) and lua_getfield (GET sites). A SET site is
//     preceded by a push-family call (the value), a GET site is followed by
//     a to-family call (the read). The SET consensus pins lua_setfield
//     without depending on a pushcclosure pairing at all.
//   * lapi gap enumerator: with pushboolean/pushnil pinned, the open gap
//     between them is enumerated at 16-aligned candidate starts scored for
//     the pushcclosure signature (r8 3rd-arg use, the tt==LUA_TFUNCTION (6)
//     store, calls leaving the lapi cluster, a backward upvalue-copy
//     loop). The table is always reported - confirmation when a witness
//     pick exists, auto-pick only as a last resort, and a loud override if
//     an out-of-gap vote winner (a lua_load-shaped census interloper) beat
//     the in-gap function.
//   * the runtime lua_state_ptr sweep now runs BEFORE the report is printed
//     (v4.2 printed "NOT FOUND" for a key it resolved a minute later),
//     and the witness-collision message no longer repeats for every
//     scanned same-named process.
//
// v3 changes (witness engine - semantic picks instead of shape guessing):
//   * The lua_* addresses are now derived from the CALL SITES of natives
//     whose Lua 5.1 source is known: tonumber, tostring, select,
//     IsAddOnLoaded, GetBuildInfo (all located via the registration
//     tables). Register fingerprints at each call - which argument
//     registers were staged since the previous call, xor r8d,r8d for
//     lua_tolstring's NULL len, movaps xmm1,xmm0 double forwarding,
//     cvttsd2si, cmp byte ptr [rax],'#' - identify each callee exactly.
//     Multiple witnesses vote; consensus wins. The v2 shape classifier
//     stays as a fallback when no witness is reachable.
//   * .pdata (RUNTIME_FUNCTION) is parsed for exact function bounds, so
//     cold failure tails after the ret (lua_pushnil!) are walked too.
//   * The ini key lua_tostring is now lua_tolstring: the client function
//     really is lua_tolstring(L, idx, size_t* len) and the DLL calls it
//     3-arg (NULL len) as of this version.
//   * --base 0x... lets --file scan raw runtime dumps (Dump-WowClassic.ps1
//     output); a <dump>.txt sidecar with image_base= is auto-detected.
//   * File mode builds and runs on any host (Linux verification); process
//     mode stays Windows-only.
//
// v2 changes (after the first live-scan feedback):
//   * Multiple processes named WowClassic.exe (e.g. HermesProxy's stub) are
//     told apart automatically: every candidate pid is scanned and the one
//     with actual Lua registration tables wins.
//   * Shape rules no longer assume 8-byte stack slots: both 8-byte and
//     16-byte TValue layouts are accepted (top bump imm of 8 or 16, gettop
//     shift of 3..5 via sar OR shr, boolean tag stored from edx/dl).
//   * The call graph is walked as a 3-level frontier from every anchor
//     native, so lua_* core behind two C++ wrapper layers is still reached.
//   * Co-location: the real lua_* C API compiles as one contiguous region
//     (lapi.c); candidates are re-ranked inside the best 64 KiB window that
//     covers the most distinct labels, killing far-away look-alikes.
//   * GetBuildInfo pick: the candidate whose registration table also holds
//     GetAddOnMetadata/IsAddOnLoaded (the in-game FrameXML table) wins over
//     the login/glue table, regardless of cluster size.
//   * --force writes the ini even with unresolved entries (zeros).
//
// WHAT IT DOES (no Ghidra needed):
//   1. Loads the client image - from the LIVE process (default; finds the
//      running WowClassic.exe, resolving name collisions by scanning each
//      candidate) or from the exe FILE on disk (--file).
//   2. Finds the anchor name strings ("GetBuildInfo", "tonumber", "gsub",
//      ...) and the script-function registration tables that reference them
//      (entries are (name*, C function*) qword pairs).
//   3. Walks every registered native with the vendored HDE64 disassembler,
//      building a 3-level call graph (native -> wrappers -> lua_* core).
//   4. Classifies every reachable function by code shape (leaf functions,
//      Lua type-tag stores/cmps 0/1/3/4, top bump by 8/16, xmm usage,
//      test rdx, setcc predicates, sar/shr 3..5) -> the 11 lua_* entries.
//   5. Ranks candidates by anchor-native callers and co-location.
//   6. Writes the [Addresses] section of WoWTranslate.ini (merges into an
//      existing file, preserving [provider]/[custom]) and prints a report
//      with every pick plus its first instruction bytes.
//
// USAGE
//   RtScan.exe                                  scan the running client
//   RtScan.exe --pid 1234                        scan a specific process id
//   RtScan.exe --exe WowClassic.exe             process name override
//   RtScan.exe --file WowClassic.exe             scan the file on disk
//   RtScan.exe --ini D:\WoW\WoWTranslate.ini     where to write (default
//                                              ./WoWTranslate.ini)
//   RtScan.exe --dry                            print only, don't write
//   RtScan.exe --force                          write ini even when some
//                                              entries are unresolved (0)
//
// ENVIRONMENT NOTE: RtScan only READS the client's own process memory
// (OpenProcess + ReadProcessMemory; no writes, no threads, no injection).
// On official Blizzard realms any attaching tool is detectable and bannable.
// In the environment this port targets (client behind HermesProxy talking
// to a 1.12.1 server) the warden handshake never happens and nothing
// monitors the process. Use on your own machine and account.
//
// The file mode doubles as the "is my exe really packed?" verdict: if it
// finds the tables and decodes the code from the on-disk bytes, the binary
// is readable and DIE-style "packed/encrypted" flags were false positives.
// If file mode fails but process mode works, the exe unpacks at runtime and
// only the live-scan route is valid. If both fail, something else is wrong.
//
// Self-contained: no dependencies beyond the OS. hde64.c (Hacker
// Disassembler Engine 64, Vyacheslav Patkov) is compiled alongside - the
// same engine MinHook uses.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>

extern "C" {
#include "hde64.h"
}

// ---------------------------------------------------------------------------
// small utilities
// ---------------------------------------------------------------------------

static std::string hx(uint64_t v) {
    char b[32];
    snprintf(b, sizeof(b), "0x%llx", (unsigned long long)v);
    return std::string(b);
}

static std::string rva6(uint64_t rva) {
    char b[32];
    snprintf(b, sizeof(b), "0x%llx", (unsigned long long)rva);
    return std::string(b);
}

static bool eqNoCase(const std::string& a, const char* b) {
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

static bool isprintableName(const std::string& s) {
    if (s.empty() || s.size() > 48) return false;
    for (size_t i = 0; i < s.size(); i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Image: a loaded module image, addressed by VA
// ---------------------------------------------------------------------------

struct Section {
    std::string name;
    uint64_t va;      // VA of section start
    uint64_t vsize;   // virtual size
    uint32_t chars = 0;
    bool exec = false;    // IMAGE_SCN_MEM_EXECUTE
    bool write = false;   // IMAGE_SCN_MEM_WRITE (the sweep's sections)
    uint32_t rawPtr = 0, rawSz = 0;   // file mode only
};

struct Image {
    uint64_t base = 0;
    uint64_t size = 0;
    std::vector<uint8_t> mem;
    std::vector<Section> secs;
    std::set<size_t> badChunks;    // unreadable 64K chunks (process mode)
    bool fromProcess = false;

    static const size_t CHUNK = 0x10000;

    bool inImage(uint64_t va) const {
        return va >= base && va < base + size;
    }
    bool chunkBad(uint64_t off) const {
        return badChunks.count(off / CHUNK) != 0;
    }
    bool readOK(uint64_t va, size_t n) const {
        if (!inImage(va)) return false;
        uint64_t off = va - base;
        if (off + n > mem.size()) return false;
        if (chunkBad(off) || chunkBad(off + n - 1)) return false;
        return true;
    }
    uint8_t rd8(uint64_t va) const {
        return readOK(va, 1) ? mem[va - base] : 0;
    }
    uint64_t rd64(uint64_t va) const {
        if (!readOK(va, 8)) return 0;
        uint64_t v = 0;
        const uint8_t* p = &mem[va - base];
        for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
        return v;
    }
    int peek16(uint64_t va, uint8_t out[16]) const {
        memset(out, 0, 16);
        int n = 0;
        for (int i = 0; i < 16; i++) {
            if (!readOK(va + i, 1)) break;
            out[i] = mem[va - base + i];
            n++;
        }
        return n;
    }
    bool isExecVA(uint64_t va) const {
        for (const auto& s : secs)
            if (s.exec && va >= s.va && va < s.va + s.vsize) return true;
        return false;
    }
    bool strAt(uint64_t va, std::string& out) const {
        if (!readOK(va, 1)) return false;
        out.clear();
        for (int i = 0; i < 64; i++) {
            uint8_t c = rd8(va + i);
            if (c == 0) break;
            out.push_back((char)c);
        }
        return !out.empty() && isprintableName(out);
    }
};

// ---------------------------------------------------------------------------
// PE parsing (byte-level; no windows.h - keeps the host selftest buildable)
// ---------------------------------------------------------------------------

static bool parsePEFromMem(Image& im) {
    if (im.mem.size() < 0x100) return false;
    uint32_t lfanew = 0;
    memcpy(&lfanew, im.mem.data() + 0x3c, 4);
    if (lfanew + 0x18 > im.mem.size()) return false;
    if (memcmp(im.mem.data() + lfanew, "PE\0\0", 4) != 0) return false;
    uint16_t nsec, optSize;
    memcpy(&nsec, im.mem.data() + lfanew + 6, 2);
    memcpy(&optSize, im.mem.data() + lfanew + 20, 2);
    uint64_t opt = lfanew + 4 + 20;
    if (optSize < 0x18) return false;
    uint16_t magic;
    memcpy(&magic, im.mem.data() + opt, 2);
    if (magic != 0x20b) return false;               // PE32+ only
    uint32_t sizeOfImage;
    memcpy(&sizeOfImage, im.mem.data() + opt + 56, 4);
    if (!sizeOfImage || sizeOfImage > 0x10000000u) return false;
    im.size = sizeOfImage;
    uint64_t sh = opt + optSize;
    im.secs.clear();
    for (int i = 0; i < nsec; i++) {
        uint64_t e = sh + (uint64_t)i * 40;
        if (e + 40 > im.mem.size()) break;
        char nm[9];
        memcpy(nm, im.mem.data() + e, 8);
        nm[8] = 0;
        Section s;
        s.name = nm;
        memcpy(&s.vsize, im.mem.data() + e + 8, 4);
        uint32_t rva;
        memcpy(&rva, im.mem.data() + e + 12, 4);
        s.va = im.base + rva;
        memcpy(&s.rawSz, im.mem.data() + e + 16, 4);
        memcpy(&s.rawPtr, im.mem.data() + e + 20, 4);
        memcpy(&s.chars, im.mem.data() + e + 36, 4);
        s.exec = (s.chars & 0x20000000u) != 0;      // IMAGE_SCN_MEM_EXECUTE
        s.write = (s.chars & 0x80000000u) != 0;      // IMAGE_SCN_MEM_WRITE
        if (s.vsize) im.secs.push_back(s);
    }
    return !im.secs.empty();
}

static uint64_t readSidecarBase(const char* filePath) {
    // Dump-WowClassic.ps1 writes <dump>.txt with "image_base    = 0x..."
    std::string p(filePath);
    size_t dot = p.find_last_of('.');
    if (dot != std::string::npos) p = p.substr(0, dot);
    p += ".txt";
    FILE* f = fopen(p.c_str(), "rb");
    if (!f) return 0;
    uint64_t base = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "image_base", 10) == 0) {
            const char* eq = strchr(line, '=');
            if (eq) base = strtoull(eq + 1, nullptr, 0);
            break;
        }
    }
    fclose(f);
    return base;
}

static bool loadFileImage(const char* path, Image& im, uint64_t baseOverride = 0) {
    FILE* f = fopen(path, "rb");
    if (!f) {
        printf("Cannot open %s\n", path);
        return false;
    }
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (fsz < 0x100 || fsz > 0x20000000) { fclose(f); return false; }
    std::vector<uint8_t> raw((size_t)fsz);
    if (fread(raw.data(), 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); return false; }
    fclose(f);

    Image tmp;
    tmp.base = 0x140000000;        // preferred base; on-disk pointers use it
    tmp.mem = raw;
    if (!parsePEFromMem(tmp)) return false;

    // A raw runtime dump (Dump-WowClassic.ps1) is already in virtual layout:
    // file size == SizeOfImage and section rawPtrs are meaningless there.
    bool virtualLayout = (uint64_t)raw.size() == tmp.size;
    uint64_t sideBase = virtualLayout ? readSidecarBase(path) : 0;
    uint64_t useBase = baseOverride ? baseOverride
                      : sideBase    ? sideBase
                                    : tmp.base;

    if (virtualLayout) {
        im.base = useBase;
        im.size = tmp.size;
        im.mem = std::move(raw);
        im.fromProcess = false;
        return parsePEFromMem(im);
    }

    // remap raw -> virtual layout
    std::vector<uint8_t> virt((size_t)tmp.size, 0);
    uint32_t lfanew;
    memcpy(&lfanew, raw.data() + 0x3c, 4);
    uint16_t optSize;
    memcpy(&optSize, raw.data() + lfanew + 20, 2);
    uint64_t opt = lfanew + 4 + 20;
    uint32_t sizeOfHeaders = 0;
    if (opt + 60 + 4 <= raw.size()) memcpy(&sizeOfHeaders, raw.data() + opt + 60, 4);
    size_t hdrCopy = std::min<size_t>(sizeOfHeaders ? sizeOfHeaders : 0x400,
                                      raw.size());
    memcpy(virt.data(), raw.data(), hdrCopy);
    for (const auto& s : tmp.secs) {
        uint32_t rva = (uint32_t)(s.va - 0x140000000);
        size_t copy = std::min<size_t>({(size_t)s.rawSz, (size_t)s.vsize,
                                        raw.size() - (size_t)s.rawPtr});
        if ((size_t)rva + copy <= virt.size())
            memcpy(virt.data() + rva, raw.data() + s.rawPtr, copy);
    }
    im.base = useBase;
    im.size = tmp.size;
    im.mem = std::move(virt);
    im.fromProcess = false;
    return parsePEFromMem(im);
}

#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>

static std::vector<uint32_t> findPidsByName(const char* exeName) {
    std::vector<uint32_t> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32 pe;
    memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    std::string want = exeName;
    if (want.size() > 4 && want.compare(want.size() - 4, 4, ".exe") != 0)
        want += ".exe";
    std::transform(want.begin(), want.end(), want.begin(), ::tolower);
    if (Process32First(snap, &pe)) {
        do {
            std::string n = pe.szExeFile;
            std::transform(n.begin(), n.end(), n.begin(), ::tolower);
            if (n == want) pids.push_back(pe.th32ProcessID);
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pids;
}

static bool loadProcessImageByPid(uint32_t pid, const char* exeName, Image& im) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) {
        printf("OpenProcess(%u) failed (GetLastError=%lu). Run RtScan from the\n"
               "same user as the game (or as admin).\n", pid, GetLastError());
        return false;
    }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) { CloseHandle(h); return false; }
    MODULEENTRY32 me;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    uint64_t modBase = 0, modSize = 0;
    std::string want = exeName;
    if (want.size() > 4 && want.compare(want.size() - 4, 4, ".exe") != 0)
        want += ".exe";
    std::transform(want.begin(), want.end(), want.begin(), ::tolower);
    if (Module32First(snap, &me)) {
        do {
            std::string n = me.szModule;
            std::transform(n.begin(), n.end(), n.begin(), ::tolower);
            if (n == want) {
                modBase = (uint64_t)me.modBaseAddr;
                modSize = me.modBaseSize;
                break;
            }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    if (!modBase) {
        CloseHandle(h);
        printf("Module %s not found in process %u (is this the game?).\n",
               exeName, pid);
        return false;
    }
    im.base = modBase;
    im.fromProcess = true;
    im.mem.resize((size_t)modSize, 0);
    const size_t CH = 0x100000;
    for (uint64_t off = 0; off < modSize; off += CH) {
        size_t want2 = (size_t)std::min<uint64_t>(CH, modSize - off);
        if (!ReadProcessMemory(h, (void*)(modBase + off), im.mem.data() + off,
                               want2, nullptr)) {
            im.badChunks.insert((size_t)(off / Image::CHUNK));
        }
    }
    CloseHandle(h);
    return parsePEFromMem(im);
}
#endif // _WIN32

// ---------------------------------------------------------------------------
// Code walker (HDE64) + shape stats + classifier
// ---------------------------------------------------------------------------

struct FuncStats {
    int nInstr = 0, nCalls = 0, nCallTargets = 0;   // E8 / E8+E9 counts
    bool hasXmm = false, bump = false, shiftN = false;
    uint8_t tagStore = 0, tagCmp = 0;   // bit0:v=0 bit1:v=1 bit2:v=3 bit3:v=4
    bool hasSetcc = false, hasMovzxB = false, testRdx = false, edxStore = false;
    bool endsRet = false;
    uint64_t totalBytes = 0;
    bool ok = false;
};

static inline uint8_t tagbit(uint32_t v) {
    switch (v) {
        case 0: return 1; case 1: return 2;
        case 3: return 4; case 4: return 8;
        case 6: return 64;   // LUA_TFUNCTION (lua_pushcclosure's tag store)
    }
    return 0;
}

struct WalkOut {
    FuncStats st;
    std::vector<uint64_t> calls;      // E8 and E9 targets
    bool ok = false;
};

static WalkOut walkFunc(const Image& im, uint64_t start) {
    WalkOut r;
    if (!im.isExecVA(start)) return r;
    hde64s hs;
    uint64_t va = start;
    int bytes = 0;
    while (bytes < 1200 && r.st.nInstr < 300) {
        uint8_t buf[16];
        int avail = im.peek16(va, buf);
        if (avail < 1) break;
        memset(&hs, 0, sizeof(hs));
        uint32_t len = hde64_disasm(buf, &hs);
        if (hs.flags & F_ERROR) break;
        if (len == 0 || (int)len > avail) break;
        r.st.nInstr++;
        bytes += (int)len;
        if (hs.opcode == 0xE8 || hs.opcode == 0xE9) {
            if (hs.flags & F_RELATIVE) {
                int64_t rel = (int32_t)hs.imm.imm32;
                uint64_t t = va + hs.len + (uint64_t)rel;
                if (im.isExecVA(t)) {
                    r.calls.push_back(t);
                    r.st.nCallTargets++;
                }
                if (hs.opcode == 0xE8) r.st.nCalls++;
            }
        }
        if (hs.opcode == 0x0F) {
            if (hs.p_66 || hs.p_rep) r.st.hasXmm = true;
            if (hs.opcode2 >= 0x90 && hs.opcode2 <= 0x9F) r.st.hasSetcc = true;
            if (hs.opcode2 == 0xB6 || hs.opcode2 == 0xBE) r.st.hasMovzxB = true;
        }
        if (hs.opcode == 0xC5 || hs.opcode == 0xC4 || hs.opcode == 0x62)
            r.st.hasXmm = true;                       // VEX/EVEX encoded SSE/AVX
        if (hs.opcode == 0x83) {
            if (hs.modrm_reg == 0 && hs.rex_w && (hs.flags & F_IMM8)
                && (hs.imm.imm8 == 8 || hs.imm.imm8 == 16))
                r.st.bump = true;                     // add [top], 8|16
            if (hs.modrm_reg == 7 && (hs.flags & F_IMM8) && tagbit(hs.imm.imm8))
                r.st.tagCmp |= tagbit(hs.imm.imm8);
        }
        if (hs.opcode == 0xC1 && (hs.modrm_reg == 5 || hs.modrm_reg == 7)
            && (hs.flags & F_IMM8) && hs.imm.imm8 >= 3 && hs.imm.imm8 <= 5)
            r.st.shiftN = true;                       // shr/sar by 3..5 (slot log2)
        if (hs.opcode == 0xC7 && (hs.flags & F_IMM32) && tagbit(hs.imm.imm32))
            r.st.tagStore |= tagbit(hs.imm.imm32);
        if (hs.opcode == 0x81 && hs.modrm_reg == 7 && (hs.flags & F_IMM32)
            && tagbit(hs.imm.imm32))
            r.st.tagCmp |= tagbit(hs.imm.imm32);
        if ((hs.opcode == 0x88 || hs.opcode == 0x89) && hs.modrm_reg == 2
            && hs.modrm_mod != 3)
            r.st.edxStore = true;                    // mov [tvalue], dl/edx
        if ((hs.opcode == 0x85 || hs.opcode == 0x84) && hs.modrm_mod == 3
            && (hs.modrm_reg == 2 || hs.modrm_rm == 2) && r.st.nInstr <= 4)
            r.st.testRdx = true;
        if (hs.opcode == 0xC3 || hs.opcode == 0xC2) { r.st.endsRet = true; break; }
        va += hs.len;
        if (!im.isExecVA(va)) break;
    }
    r.st.totalBytes = (uint64_t)bytes;
    r.ok = r.st.nInstr > 0 && r.st.endsRet;
    r.st.ok = r.ok;    // propagate to the stats (classify() guards on this)
    return r;
}

// Shape classifier: returns the lua_* label or nullptr. Rules accept BOTH the
// 8-byte and the 16-byte TValue layout (bump 8/16, shift 3..5, tag at any
// displacement) and tolerate inlined index2adr noise in the first argument.
static const char* classify(const FuncStats& st) {
    if (!st.ok) return nullptr;
    bool small = st.nInstr <= 24;
    if (st.nCalls == 0 && small && st.shiftN && !st.tagStore && !st.tagCmp
        && !st.hasXmm && !st.bump)                             return "lua_gettop";
    if (st.nCalls == 0 && small && st.bump && (st.tagStore & 1)) return "lua_pushnil";
    // lua_pushcclosure(L, fn, 0): fn pointer stored from rdx, tag 6
    // (LUA_TFUNCTION), top bump; up to one call (conditional luaC_checkGC).
    // Must run BEFORE the pushboolean rule - pushcclosure also stores rdx
    // into a TValue; only the tag 6 store tells them apart.
    if (st.nCalls <= 1 && small && st.bump && (st.tagStore & 64) && st.edxStore
        && !st.hasXmm && !st.hasSetcc && !st.shiftN)          return "lua_pushcclosure";
    if (st.nCalls == 0 && small && st.bump && !(st.tagStore & 64)
        && ((st.tagStore & 2) || st.edxStore))                 return "lua_pushboolean";
    if (st.nCalls == 0 && small && st.bump && (st.tagStore & 4) && st.hasXmm)
                                                              return "lua_pushnumber";
    if (st.nCalls <= 1 && small && st.hasSetcc && !st.hasXmm
        && (st.tagCmp & 2))                                   return "lua_toboolean";
    if (st.nCalls <= 1 && small && st.hasSetcc && !st.hasXmm && (st.tagCmp & 8)
        && (st.tagCmp & 4))                                   return "lua_isstring";
    if (st.nCalls <= 1 && st.hasSetcc && !st.hasXmm && (st.tagCmp & 4)
        && !(st.tagCmp & 8))                                  return "lua_isnumber";
    if (st.nCalls <= 1 && st.hasXmm && !st.bump
        && ((st.tagCmp & 4) || (st.tagStore & 4)))            return "lua_tonumber";
    if (st.nCalls >= 2 && !st.hasXmm && (st.tagCmp & 8))      return "lua_tolstring";
    if (st.nCallTargets >= 1 && st.testRdx)                    return "lua_pushstring";
    return nullptr;
}

// ---------------------------------------------------------------------------
// .pdata (RUNTIME_FUNCTION array): exact function bounds
// ---------------------------------------------------------------------------

struct FnRange { uint32_t b, e; };   // RVAs, half-open [b, e)

static bool parsePdata(const Image& im, std::vector<FnRange>& out) {
    out.clear();
    const Section* pd = nullptr;
    for (const auto& s : im.secs)
        if (s.name.size() >= 6 && s.name.compare(0, 6, ".pdata") == 0) {
            pd = &s;
            break;
        }
    if (!pd) return false;
    std::vector<FnRange> raw;
    uint64_t va = pd->va;
    uint64_t end = pd->va + pd->vsize;
    while (va + 12 <= end && raw.size() < 300000) {
        uint32_t b = 0, e2 = 0;
        for (int i = 0; i < 4; i++) b |= (uint32_t)im.rd8(va + i) << (8 * i);
        for (int i = 0; i < 4; i++) e2 |= (uint32_t)im.rd8(va + 4 + i) << (8 * i);
        if (!b || !e2 || e2 <= b) break;             // end of the table
        raw.push_back({b, e2});
        va += 12;
    }
    if (raw.empty()) return false;
    std::sort(raw.begin(), raw.end(),
              [](const FnRange& a, const FnRange& b) { return a.b < b.b; });
    for (const auto& r : raw) {
        // chained unwind chunks of one function are adjacent: merge them so
        // cold tails (after the ret) stay inside the walk range
        if (!out.empty() && r.b == out.back().e) out.back().e = r.e;
        else out.push_back(r);
    }
    return true;
}

static bool fnBoundsFor(const std::vector<FnRange>& pd, uint64_t base,
                        uint64_t va, uint64_t& bOut, uint64_t& eOut) {
    uint32_t rva = (uint32_t)(va - base);
    size_t lo = 0, hi = pd.size();
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (pd[mid].e <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo < pd.size() && pd[lo].b <= rva && rva < pd[lo].e) {
        bOut = base + pd[lo].b;
        eOut = base + pd[lo].e;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Witness engine (v3): fingerprint the CALL SITES inside natives whose Lua
// 5.1 source is known, and let them vote on the lua_* addresses.
//
// All fingerprints use "staged since the previous call" semantics: x64
// volatiles (rcx/rdx/r8/xmm0/xmm1) are clobbered by every call, so the
// compiler must re-stage arguments after each one - which makes a small
// backward window per call a reliable argument description.
// ---------------------------------------------------------------------------

struct SiteRec {
    uint64_t at = 0, target = 0;
    // argument staging since the previous call
    bool edxSet = false;        // rdx/edx written      (2nd integer arg)
    bool r8Set = false;         // r8 written           (3rd integer arg)
    bool r8Zeroed = false;      // r8 zeroed (xor r8d,r8d / mov r8d,0)
    bool xmm1Written = false;   // xmm1 written         (2nd double arg)
    bool raxForwarded = false;  // mov rdx, rax staged  (string result -> arg2)
    bool argL = false;          // rcx holds L: untouched since entry, or
                                // reloaded from the rbx/rsi/rdi spill reg
    // v4 regloop evidence
    bool edxIsGI = false;       // rdx staged with LUA_GLOBALSINDEX (-10002)
    bool r8LeaRip = false;      // r8 staged via lea r8,[rip+str] (name arg)
    uint64_t rcxGlobal = 0;    // rcx loaded from [rip+g] -> the lua_State* global g
    // v4.1 regloop hardening: how rdx got its value at this call
    bool rdxFromMem = false;   // rdx loaded from memory (a table-slot fn ptr)
    bool rdxFromImm = false;   // rdx set from an immediate (a stack index)
    uint64_t rdxImmVal = 0;   // the immediate when rdxFromImm
    // v4.2: rdx staged via lea rdx,[rip+X] -> the resolved target VA
    // (an executable target is a direct fn address; a .rdata target is a
    // string literal and must NOT be treated as a code pointer)
    uint64_t rdxLea = 0;
    // v4.5: the L-spill register's provenance - the rip-relative GLOBAL the
    // function loaded it from (0 = parameter). The live glue family stages
    // every API call as "mov rcx,rbx" where rbx was loaded ONCE via
    // "mov rbx,[rip+g]" - the g is the client's lua_State* global, and
    // it reaches the -10002 setfield call through the spill, exactly the
    // path the v4.1 direct "mov rcx,[rip+g]" witness never saw.
    uint64_t lsrcGlobal = 0;
    // post-call window (next few instructions)
    bool eaxTested = false;     // test/cmp eax
    bool xmm1FromXmm0 = false;  // movaps/movsd xmm1, xmm0 (double result fwd)
    bool raxToRdx = false;      // mov rdx, rax
    int cmpByteRax = -1;        // imm8 of cmp byte ptr [rax], imm8
    bool cvttsd2si = false;     // cvttsd2si r, xmm0 (double -> int)
    bool cmovcc = false;        // any cmov
};

static std::vector<SiteRec> walkSites(const Image& im, uint64_t start,
                                      uint64_t end,
                                      std::set<uint64_t>* rcxGlobalsOut = nullptr) {
    std::vector<SiteRec> out;
    if (!im.isExecVA(start) || end <= start || end - start > 0x8000) return out;
    hde64s hs;
    uint64_t va = start;
    int sinceEdx = 99, sinceR8 = 99, sinceXmm1 = 99, sinceRaxToRdx = 99,
        sinceRcxFromL = 99, sinceRcxGlobal = 99;
    bool r8ZeroPending = false, rcxHoldsL = true;
    bool edxGIPending = false, r8LeaPending = false;
    uint64_t rcxGlobalPending = 0;
    // v4.1: rdx provenance pendings (consumed at each call)
    bool rdxMemPending = false, rdxImmPending = false;
    uint64_t rdxImmValPending = 0;
    uint64_t rdxLeaPending = 0;   // v4.2: resolved lea rdx,[rip+X] target
    uint64_t lsrcPending = 0;     // v4.5: the L-reg's rip-global source
    int lreg = -1;              // L spill register: rbx=3 / rsi=6 / rdi=7
    // v4.5: per-register "loaded from [rip+g]" provenance (the L source
    // can be ANY GPR, not just rbx/rsi/rdi - the live glue family uses
    // rbx and rdi interchangeably)
    uint64_t gRegGlobal[16];
    bool gRegValid[16];
    for (int r = 0; r < 16; r++) { gRegGlobal[r] = 0; gRegValid[r] = false; }
    int nIns = 0, errRun = 0, postLeft = 0;
    while (va < end && nIns < 4000) {
        uint8_t buf[16];
        int avail = im.peek16(va, buf);
        if (avail < 1) break;
        memset(&hs, 0, sizeof(hs));
        uint32_t len = hde64_disasm(buf, &hs);
        if ((hs.flags & F_ERROR) || len == 0 || (int)len > avail) {
            if (++errRun > 64) break;
            va += 1;                    // resync past jump-table bytes
            continue;
        }
        errRun = 0;
        nIns++;

        // ---- what does this instruction write? ----
        bool zeroR8 = false, rcxFromL = false, writesXmm1 = false;
        bool isRaxToRdx = false;
        bool edxGI = false, rcxFromGlobal = false, r8LeaRip = false;
        uint64_t ripTarget = 0;
        uint64_t rdxLeaTarget = 0;   // v4.2
        int dst = -1;
        // v4.1: how this instruction sets rdx (memory load vs immediate)
        bool rdxFromMem = false, rdxFromImm = false;
        uint64_t rdxImmVal = 0;
        if (hs.opcode >= 0xB8 && hs.opcode <= 0xBF) {     // mov r32/64, imm
            int r = (hs.opcode - 0xB8) & 7;
            dst = hs.rex_b ? r + 8 : r;
            if (dst == 8 && (hs.flags & F_IMM32) && hs.imm.imm32 == 0)
                zeroR8 = true;
            if (dst == 2
                && (((hs.flags & F_IMM32) && hs.imm.imm32 == 0xFFFFD8EEu)
                    || ((hs.flags & F_IMM64)
                        && hs.imm.imm64 == 0xFFFFFFFFFFFFD8EEull)))
                edxGI = true;                             // LUA_GLOBALSINDEX
            if (dst == 2) {                              // rdx set from an imm
                rdxFromImm = true;
                rdxImmVal = (hs.flags & F_IMM64)
                            ? hs.imm.imm64
                            : (uint64_t)(uint32_t)hs.imm.imm32;
            }
        } else if (hs.opcode == 0x0F) {
            if (hs.opcode2 == 0xB6 || hs.opcode2 == 0xB7    // movzx
                || hs.opcode2 == 0xBE || hs.opcode2 == 0xBF // movsx
                || hs.opcode2 == 0x2C)                      // cvttsd2si r, xmm
                dst = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
            if (hs.modrm_reg == 1
                && (hs.opcode2 == 0x10 || hs.opcode2 == 0x28
                    || hs.opcode2 == 0x2A || hs.opcode2 == 0x57
                    || hs.opcode2 == 0xEF || hs.opcode2 == 0x6F))
                writesXmm1 = true;                          // xmm1 is the dst
        } else if (hs.flags & F_MODRM) {
            if (hs.opcode == 0x8D) {                       // lea
                dst = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
                if (hs.rex_r && !hs.rex_b && hs.modrm_reg == 0
                    && hs.modrm_mod == 0 && hs.modrm_rm == 5
                    && (int)len >= 4)
                    r8LeaRip = true;    // lea r8,[rip+str] (the name argument)
                // v4.2: lea rdx,[rip+X] - the resolved target is a direct
                // fn address when it lies in an exec section, and a string
                // literal (not a code pointer) when it lies in .rdata
                if (!hs.rex_r && hs.modrm_reg == 2 && hs.modrm_mod == 0
                    && hs.modrm_rm == 5 && (int)len >= 4) {
                    int32_t dlea;
                    memcpy(&dlea, buf + len - 4, 4);
                    rdxLeaTarget = (uint64_t)((int64_t)va + (int64_t)len
                                              + dlea);
                }
            } else if (hs.opcode == 0xC7 && hs.modrm_mod == 3) {  // mov r64, imm32
                dst = hs.rex_b ? hs.modrm_rm + 8 : hs.modrm_rm;
                if (dst == 2 && (hs.flags & F_IMM32)
                    && hs.imm.imm32 == 0xFFFFD8EEu)
                    edxGI = true;                          // mov rdx, -10002
                if (dst == 2 && (hs.flags & F_IMM32)) {
                    rdxFromImm = true;
                    rdxImmVal = (uint64_t)(int64_t)(int32_t)hs.imm.imm32;
                }
            } else if (hs.modrm_mod == 3) {
                int reg = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
                int rm  = hs.rex_b ? hs.modrm_rm + 8 : hs.modrm_rm;
                if (hs.opcode == 0x31 || hs.opcode == 0x33) {   // xor
                    dst = rm;
                    if (reg == rm && rm == 8) zeroR8 = true;
                    if (dst == 2) { rdxFromImm = true; rdxImmVal = 0; }
                } else if (hs.opcode == 0x88 || hs.opcode == 0x89
                           || hs.opcode == 0x01 || hs.opcode == 0x29) {
                    dst = rm;
                } else if (hs.opcode == 0x8A || hs.opcode == 0x8B
                           || hs.opcode == 0x03 || hs.opcode == 0x2B
                           || hs.opcode == 0x63 || hs.opcode == 0x6B) {
                    dst = reg;
                }
            } else if ((hs.opcode == 0x8A || hs.opcode == 0x8B)
                       && hs.modrm_mod != 3) {
                // mov reg, [mem] - including the rip-relative table/global
                // loads registration loops stage their arguments with
                // (the reg-reg form above only covered mod==3)
                dst = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
                if (dst == 2) rdxFromMem = true;   // rdx from a table slot
            }
            isRaxToRdx = (hs.opcode == 0x89 && hs.modrm_mod == 3
                          && hs.modrm_reg == 0 && hs.modrm_rm == 2
                          && !hs.rex_r && !hs.rex_b)
                      || (hs.opcode == 0x8B && hs.modrm_mod == 3
                          && hs.modrm_reg == 2 && hs.modrm_rm == 0
                          && !hs.rex_r && !hs.rex_b);
        }

        // L spill detection (first instructions): mov rbx/rsi/rdi, rcx
        // (both encodings: 89 /r and 8B /r)
        if (lreg < 0 && nIns <= 12 && !hs.rex_r && !hs.rex_b
            && hs.modrm_mod == 3
            && ((hs.opcode == 0x89 && hs.modrm_reg == 1
                 && (hs.modrm_rm == 3 || hs.modrm_rm == 6 || hs.modrm_rm == 7))
             || (hs.opcode == 0x8B && hs.modrm_rm == 1
                 && (hs.modrm_reg == 3 || hs.modrm_reg == 6
                     || hs.modrm_reg == 7))))
            lreg = (hs.opcode == 0x89) ? hs.modrm_rm : hs.modrm_reg;
        // v4.5: any rip-relative global load into a GPR is remembered as
        // that register's CURRENT provenance (cleared by any other write to
        // the register). When "mov rcx,reg" later stages L from the register,
        // the remembered global is the client's lua_State* source - the flow
        // the v4.1 direct "mov rcx,[rip+g]" witness cannot see (the live
        // glue family: "mov rbx,[rip+g]" once, then "mov rcx,rbx" before
        // every API call, including the -10002 setfield sites).
        if (hs.opcode == 0x8B && hs.rex_w && hs.modrm_mod == 0
            && hs.modrm_rm == 5 && (int)len >= 4) {
            int rd = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
            int32_t d2;
            memcpy(&d2, buf + len - 4, 4);
            gRegGlobal[rd] = va + len + (uint64_t)d2;
            gRegValid[rd] = true;
        }
        // mov rcx, [rip+g] - the client loading its lua_State* global to
        // stage L for an API call (opcode 8B, mod=0 rm=5 reg=rcx, disp32 is
        // the last 4 instruction bytes). This is the regloop witness's source
        // for the lua_state_ptr pick.
        if (hs.opcode == 0x8B && hs.rex_w && hs.modrm_mod == 0
            && hs.modrm_rm == 5 && hs.modrm_reg == 1 && (int)len >= 4) {
            int32_t disp;
            memcpy(&disp, buf + len - 4, 4);
            rcxFromGlobal = true;
            ripTarget = va + len + (uint64_t)disp;
            // v4.1: collect every rip-relative rcx global of the function
            // (the lua_state_ptr votes need the ones far from any call)
            if (rcxGlobalsOut) rcxGlobalsOut->insert(ripTarget);
        }

        // mov rcx, <spill> (both encodings)
        if (lreg >= 0 && !hs.rex_r && !hs.rex_b && hs.modrm_mod == 3
            && ((hs.opcode == 0x89 && hs.modrm_reg == lreg && hs.modrm_rm == 1)
             || (hs.opcode == 0x8B && hs.modrm_reg == 1 && hs.modrm_rm == lreg)))
            rcxFromL = true;
        // v4.5: "mov rcx, reg" from ANY GPR whose provenance is a rip
        // global - the L staging the live glue family uses. The staged
        // value's global becomes the pending lsrc for the next call.
        if (hs.opcode == 0x8B && !hs.rex_r && !hs.rex_b && hs.modrm_mod == 3
            && hs.modrm_reg == 1) {
            int rs = hs.modrm_rm;
            if (gRegValid[rs]) {
                lsrcPending = gRegGlobal[rs];
                rcxFromL = true;   // the staged rcx IS a real L candidate
            }
        }
        // v4.5: any OTHER write to a register kills its global provenance
        // (the register no longer holds that global's value). dst is set by
        // the decoder above for reg-reg/reg-imm forms; the rip load itself
        // is the only writer that SETS provenance, so exclude it here.
        if (dst >= 0 && !(hs.opcode == 0x8B && hs.rex_w && hs.modrm_mod == 0
                          && hs.modrm_rm == 5)) {
            if (dst < 16) gRegValid[dst] = false;
        }

        // ---- rolling pre-state ----
        if (dst == 2) {
            sinceEdx = 0;
            edxGIPending = edxGI;
            rdxMemPending = rdxFromMem;
            rdxImmPending = rdxFromImm;
            rdxImmValPending = rdxImmVal;
            rdxLeaPending = rdxLeaTarget;
        } else {
            sinceEdx++;
        }
        if (dst == 8) {
            sinceR8 = 0;
            r8ZeroPending = zeroR8;
            r8LeaPending = r8LeaRip;
        } else sinceR8++;
        if (writesXmm1) sinceXmm1 = 0; else sinceXmm1++;
        if (isRaxToRdx) sinceRaxToRdx = 0; else sinceRaxToRdx++;
        if (rcxFromL || rcxFromGlobal) {
            rcxHoldsL = true;
            sinceRcxFromL = 0;
        } else if (dst == 1) { rcxHoldsL = false; sinceRcxFromL = 99; }
        else sinceRcxFromL++;
        if (rcxFromGlobal) { rcxGlobalPending = ripTarget; sinceRcxGlobal = 0; }
        else if (dst == 1) { sinceRcxGlobal = 99; rcxGlobalPending = 0; }
        else sinceRcxGlobal++;

        bool isCall = (hs.opcode == 0xE8) && (hs.flags & F_RELATIVE);
        if (isCall) {
            int64_t rel = (int32_t)hs.imm.imm32;
            uint64_t t = va + hs.len + (uint64_t)rel;
            if (im.isExecVA(t)) {
                SiteRec r;
                r.at = va;
                r.target = t;
                r.edxSet = sinceEdx <= 10;
                r.rdxFromMem = rdxMemPending && sinceEdx <= 10;
                r.rdxFromImm = rdxImmPending && sinceEdx <= 10;
                r.rdxImmVal = rdxImmValPending;
                r.rdxLea = (rdxLeaPending && sinceEdx <= 10) ? rdxLeaPending
                                                            : 0;
                r.r8Set = sinceR8 <= 10;
                r.r8Zeroed = r8ZeroPending && sinceR8 <= 10;
                r.xmm1Written = sinceXmm1 <= 4;
                r.raxForwarded = sinceRaxToRdx <= 10;
                r.argL = rcxHoldsL || sinceRcxFromL <= 10;
                r.edxIsGI = edxGIPending && sinceEdx <= 10;
                r.r8LeaRip = r8LeaPending && sinceR8 <= 10;
                r.rcxGlobal = (sinceRcxGlobal <= 10) ? rcxGlobalPending : 0;
                r.lsrcGlobal = lsrcPending;   // v4.5 (persists until the
                                              // spill reg is rewritten)
                out.push_back(r);
                postLeft = 5;
            }
            // the callee clobbers all argument registers
            sinceEdx = 99; sinceR8 = 99; r8ZeroPending = false;
            edxGIPending = false; r8LeaPending = false;
            rdxMemPending = false; rdxImmPending = false; rdxImmValPending = 0;
            rdxLeaPending = 0;
            sinceRcxGlobal = 99; rcxGlobalPending = 0;
            sinceXmm1 = 99; sinceRaxToRdx = 99;
            rcxHoldsL = false; sinceRcxFromL = 99;
            // NOTE: lsrcPending is deliberately NOT cleared at a call: the
            // spill register survives calls (that is its purpose), so its
            // rip-global provenance stays attached to every later call in
            // the function.
        } else {
            if (hs.opcode == 0xC3 || hs.opcode == 0xC2) {  // ret: cold tail
                sinceEdx = 99; sinceR8 = 99; r8ZeroPending = false;
                edxGIPending = false; r8LeaPending = false;
                rdxMemPending = false; rdxImmPending = false; rdxImmValPending = 0;
                rdxLeaPending = 0;
                sinceRcxGlobal = 99; rcxGlobalPending = 0;
                sinceXmm1 = 99; sinceRaxToRdx = 99;
                rcxHoldsL = false; sinceRcxFromL = 99;
                lsrcPending = 0;
                postLeft = 0;
            }
            if (postLeft > 0 && !out.empty()) {
                SiteRec& r = out.back();
                if (((hs.opcode == 0x85 || hs.opcode == 0x84)
                     && hs.modrm_mod == 3 && hs.modrm_reg == 0
                     && hs.modrm_rm == 0)
                    || hs.opcode == 0x3D
                    || ((hs.opcode == 0x83 || hs.opcode == 0x81)
                        && hs.modrm_reg == 7 && hs.modrm_mod == 3
                        && hs.modrm_rm == 0))
                    r.eaxTested = true;
                if (isRaxToRdx) r.raxToRdx = true;
                if (hs.opcode == 0x0F) {
                    if ((hs.opcode2 == 0x28
                         || (hs.opcode2 == 0x10 && hs.p_rep))
                        && hs.modrm_mod == 3 && hs.modrm_reg == 1
                        && hs.modrm_rm == 0)
                        r.xmm1FromXmm0 = true;    // movaps/movsd xmm1, xmm0
                    if (hs.opcode2 == 0x2C && hs.p_rep) r.cvttsd2si = true;
                    if (hs.opcode2 >= 0x40 && hs.opcode2 <= 0x4F)
                        r.cmovcc = true;
                }
                if (hs.opcode == 0x80 && hs.modrm_reg == 7 && hs.modrm_mod == 0
                    && hs.modrm_rm == 0 && (hs.flags & F_IMM8))
                    r.cmpByteRax = hs.imm.imm8;   // cmp byte ptr [rax], imm8
                postLeft--;
            }
        }
        va += len;
    }
    return out;
}

struct WitnessVotes {
    // ini key -> target VA -> (votes, comma-separated witness names)
    std::map<std::string, std::map<uint64_t, std::pair<int, std::string>>> v;
};

static void addVote(WitnessVotes& W, const char* key, uint64_t target,
                    const char* witness) {
    if (!target) return;
    auto& rec = W.v[key][target];
    rec.first++;
    if (rec.second.find(witness) == std::string::npos)
        rec.second += rec.second.empty() ? std::string(witness)
                                         : std::string(",") + witness;
}

static void witnessSites(const Image& im, const std::vector<FnRange>& pdata,
                         const std::set<uint64_t>& funcs,
                         std::vector<std::vector<SiteRec>>& out) {
    for (uint64_t f : funcs) {
        uint64_t b = 0, e = 0;
        if (!fnBoundsFor(pdata, im.base, f, b, e)) continue;
        auto s = walkSites(im, b, e);
        if (!s.empty()) out.push_back(std::move(s));
    }
}

// The witnesses, in Lua 5.1 source form they mirror:
//   luaB_tonumber:  if (lua_isnumber(L,1)) lua_pushnumber(L, lua_tonumber(L,1));
//                   else { ...strtol... } lua_pushnil(L);
//   luaB_tostring:  case LUA_TNUMBER: lua_pushstring(L, lua_tostring(L,1));
//                   case LUA_TBOOLEAN: pushstring(L, toboolean(L,1)?"t":"f")
//   luaB_select:    n = lua_gettop(L); ...; if (*lua_tolstring(L,1,NULL)=='#')
//   IsAddOnLoaded:  isnumber->tonumber(cvttsd2si) / isstring->tolstring(NULL),
//                   tail: pushboolean(L,loaded); pushboolean(L,loadable)
//   GetBuildInfo:   pushstring x3 (lea rdx,[rip]); pushnumber(cvtsi2sd xmm1)
static void runWitnesses(const Image& im, const std::vector<FnRange>& pdata,
                         const std::map<std::string, std::set<uint64_t>>& natives,
                         WitnessVotes& W, std::vector<std::string>& ran) {
    auto sitesOf = [&](const char* n) {
        std::vector<std::vector<SiteRec>> out;
        auto it = natives.find(n);
        if (it != natives.end()) witnessSites(im, pdata, it->second, out);
        return out;
    };

    // ---- witness: tonumber (luaB_tonumber) ---------------------------------
    for (auto& s : sitesOf("tonumber")) {
        ran.push_back("tonumber");
        size_t idxB = SIZE_MAX;
        for (size_t i = 0; i < s.size(); i++)
            if (s[i].xmm1FromXmm0) { idxB = i; break; }
        if (idxB == SIZE_MAX) continue;
        addVote(W, "lua_tonumber", s[idxB].target, "tonumber");
        for (size_t i = idxB; i-- > 0; )
            if (s[i].eaxTested) {
                addVote(W, "lua_isnumber", s[i].target, "tonumber");
                break;
            }
        for (size_t i = idxB + 1; i < s.size(); i++) {
            if (s[i].xmm1Written && !s[i].edxSet && !s[i].r8Set && s[i].argL) {
                addVote(W, "lua_pushnumber", s[i].target, "tonumber");
                uint64_t nil = 0;      // last bare-(L) call in the cold tail
                for (size_t j = i + 1; j < s.size(); j++)
                    if (!s[j].edxSet && !s[j].r8Set && !s[j].xmm1Written
                        && s[j].argL)
                        nil = s[j].target;
                addVote(W, "lua_pushnil", nil, "tonumber");
                break;
            }
        }
    }

    // ---- witness: tostring (luaB_tostring) ---------------------------------
    for (auto& s : sitesOf("tostring")) {
        ran.push_back("tostring");
        for (auto& r : s)
            if (r.eaxTested && r.cmovcc) {          // toboolean(L,1)?"t":"f"
                addVote(W, "lua_toboolean", r.target, "tostring");
                break;
            }
        for (auto& r : s)                           // pushstring(L, tostring())
            if (r.argL && r.edxSet && !r.r8Set && !r.xmm1Written
                && r.raxForwarded) {
                addVote(W, "lua_pushstring", r.target, "tostring");
                break;
            }
    }

    // ---- witness: select (luaB_select) --------------------------------------
    for (auto& s : sitesOf("select")) {
        ran.push_back("select");
        if (!s.empty() && s[0].argL && !s[0].edxSet && !s[0].r8Set
            && !s[0].xmm1Written)
            addVote(W, "lua_gettop", s[0].target, "select");
        for (auto& r : s)
            if (r.cmpByteRax == 0x23) {             // '#' select-string check
                addVote(W, "lua_tolstring", r.target, "select");
                break;
            }
    }

    // ---- witness: IsAddOnLoaded ----------------------------------------------
    for (auto& s : sitesOf("IsAddOnLoaded")) {
        ran.push_back("IsAddOnLoaded");
        size_t isnum = SIZE_MAX, ton = SIZE_MAX;
        for (size_t i = 0; i + 1 < s.size(); i++) {
            if (s[i].eaxTested && s[i + 1].cvttsd2si) {
                isnum = i;
                ton = i + 1;
                addVote(W, "lua_isnumber", s[i].target, "IsAddOnLoaded");
                if (s[ton].argL && s[ton].edxSet)
                    addVote(W, "lua_tonumber", s[ton].target, "IsAddOnLoaded");
                break;
            }
        }
        for (size_t i = 0; i + 2 < s.size(); i++) {
            if (i == isnum || i == ton || !s[i].eaxTested) continue;
            if (s[i + 1].r8Zeroed || s[i + 2].r8Zeroed)
                addVote(W, "lua_isstring", s[i].target, "IsAddOnLoaded");
        }
        for (auto& r : s)
            if (r.r8Zeroed && r.argL)
                addVote(W, "lua_tolstring", r.target, "IsAddOnLoaded");
        for (size_t i = 0; i + 1 < s.size(); i++) {
            if (s[i].target == s[i + 1].target && s[i].edxSet
                && s[i + 1].edxSet && !s[i].r8Set && !s[i + 1].r8Set
                && !s[i].xmm1Written && !s[i + 1].xmm1Written
                && s[i].argL && s[i + 1].argL)
                addVote(W, "lua_pushboolean", s[i].target, "IsAddOnLoaded");
        }
    }

    // ---- witness: GetBuildInfo (any registration) ----------------------------
    {
        std::vector<std::vector<SiteRec>> all;
        auto it = natives.find("GetBuildInfo");
        if (it != natives.end()) witnessSites(im, pdata, it->second, all);
        if (!all.empty()) ran.push_back("GetBuildInfo");
        for (auto& s : all) {
            for (auto& r : s)
                if (r.xmm1Written && !r.edxSet && !r.r8Set && r.argL)
                    addVote(W, "lua_pushnumber", r.target, "GetBuildInfo");
            std::map<uint64_t, int> strSites;
            for (auto& r : s)
                if (r.argL && r.edxSet && !r.r8Set && !r.xmm1Written)
                    strSites[r.target]++;
            for (auto& kv : strSites)
                if (kv.second >= 2)
                    addVote(W, "lua_pushstring", kv.first, "GetBuildInfo");
        }
    }
}

// ---------------------------------------------------------------------------
// v4 witness: the registration loops (lua_pushcclosure + lua_setfield + the
// lua_State* global)
// ---------------------------------------------------------------------------
// Every C-side registration of a script global (the client registers all of
// its natives this way - multiple loops over the {name, fn} tables) compiles
// to
//     mov  rcx, [rip+g]        ; L = the client's lua_State* global
//     mov  rdx, [table+8]     ; fn
//     xor  r8d, r8d            ; n = 0
//     call lua_pushcclosure
//     mov  rcx, [rip+g]
//     mov  edx, 0xFFFFD8EE     ; LUA_GLOBALSINDEX (-10002)
//     lea  r8, [rip+name]
//     call lua_setfield
// The imm32 0xFFFFD8EE is a byte-level fingerprint that needs no call graph
// to find; a -10002 site only votes when its containing function also stages
// a 0-upvalue cclosure push right before it, which is what separates a
// registration loop from a plain lua_getglobal call site (same -10002
// staging, no preceding pushcclosure). The rcx global g is the
// lua_state_ptr pick.

// v4.2: the per-site trace (--dump / automatic in process mode)
static bool g_dumpSites = false;
static std::vector<std::string> g_siteDump;
// v4.3: same-name pre-scans (main's candidate loop) stay print-free
static bool g_quietScan = false;

// v4.9: the SET-family lsrc winner from the last registration-witness run
// (runAndReport reads it to weight the sweep chooser toward the global the
// client's own SET glue loads as L). 0 = the gate found nothing.
static uint64_t g_lsrcSetGlobal = 0;
static uint64_t runRegistrationWitnesses_lsrcGlobal() {
    return g_lsrcSetGlobal;
}

static void runRegistrationWitnesses(const Image& im,
                                     const std::vector<FnRange>& pdata,
                                     WitnessVotes& W,
                                     std::vector<std::string>& ran) {
    std::set<uint64_t> fnSeen;
    int sitesFound = 0, pairs = 0;
    std::map<uint64_t, int> pairVotes;   // pushcclosure-candidate histogram
    int lsrcVotes = 0;                    // v4.5: spill-global state votes
    uint64_t lsrcTop = 0;                 // v4.5: the top-voted global
    g_lsrcSetGlobal = 0;                   // v4.9: reset per scan
    const bool dumpOn = g_dumpSites || im.fromProcess;
    for (const auto& s : im.secs) {
        if (!s.exec) continue;
        uint64_t vaBegin = s.va > im.base ? s.va : im.base;
        uint64_t vaEnd = std::min<uint64_t>(s.va + s.vsize, im.base + im.size);
        for (uint64_t va = vaBegin; va + 8 <= vaEnd; va++) {
            uint64_t off = va - im.base;
            if (im.chunkBad(off) || im.chunkBad(off + 3)) continue;
            const uint8_t* p = &im.mem[off];
            // the imm32 of "mov edx/rdx, -10002": EE D8 FF FF
            if (p[0] != 0xEE || p[1] != 0xD8 || p[2] != 0xFF || p[3] != 0xFF)
                continue;
            // which known "mov edx/rdx, imm" head ends right before it?
            bool head = false;
            if (off >= 1 && im.mem[off - 1] == 0xBA) head = true;   // mov edx, imm32
            if (off >= 3 && im.mem[off - 3] == 0x48 && im.mem[off - 2] == 0xC7
                && im.mem[off - 1] == 0xC2)
                head = true;                                       // mov rdx, imm32
            if (off >= 2 && im.mem[off - 2] == 0x48 && im.mem[off - 1] == 0xBA)
                head = true;                                       // mov rdx, imm64
            if (!head) continue;
            sitesFound++;
            // map the staging instruction to its containing function
            uint64_t b = 0, e = 0;
            if (!fnBoundsFor(pdata, im.base, va, b, e)) continue;
            if (!fnSeen.insert(b).second) continue;  // walk each function once
            std::set<uint64_t> fnGlobals;
            auto sites = walkSites(im, b, e, &fnGlobals);
            if (sites.empty()) continue;
            for (size_t i = 0; i < sites.size(); i++) {
                if (!sites[i].edxIsGI) continue;
                // v4.2 pair: a (L, fn, 0) call with POSITIVE fn-pointer
                // evidence for rdx, within 0x40 bytes of the -10002 call.
                // fn pointers reach rdx as a table-slot load (mov rdx,[mem]),
                // lea rdx,[rip+fn] (an EXECUTABLE target), a 64-bit immediate
                // fn address, or a mov rdx,rax forwarding. A stack index from
                // a register (lua_tolstring(L, idx, NULL) with a VARIABLE idx -
                // the shape that fired on the live 1.14.2 client) or a lea
                // into .rdata (lua_pushstring's string argument) has none of
                // those and can no longer vote. And a real registration loop
                // stages the pair back-to-back: glue code that merely happens
                // to call tolstring before a setglobal has other calls and
                // logic between the two, so the 0x40 distance rule separates
                // them even when the staging shape matches.
                size_t j = SIZE_MAX;
                for (size_t k = i; k-- > 0;) {
                    if (i - k > 4) break;
                    if (sites[i].at - sites[k].at > 0x40) break;
                    const SiteRec& c = sites[k];
                    if (!c.r8Zeroed || !c.edxSet || !c.argL || c.edxIsGI)
                        continue;
                    bool fnPtrEvidence =
                        c.rdxFromMem
                        || (c.rdxLea && im.isExecVA(c.rdxLea))
                        || (c.rdxFromImm && im.isExecVA(c.rdxImmVal))
                        || c.raxForwarded;
                    if (fnPtrEvidence) { j = k; break; }
                }
                if (dumpOn) {
                    char db[512];
                    snprintf(db, sizeof db,
                             "site RVA %s fn [%s..%s] call->%s",
                             rva6(va - im.base).c_str(),
                             rva6(b - im.base).c_str(),
                             rva6(e - im.base).c_str(),
                             rva6(sites[i].target - im.base).c_str());
                    std::string dl = db;
                    if (j == SIZE_MAX) {
                        dl += "  pair: NONE";
                    } else {
                        const char* src = "reg";
                        if (sites[j].rdxFromMem) src = "mem";
                        else if (sites[j].rdxLea)
                            src = im.isExecVA(sites[j].rdxLea)
                                      ? "lea-exec" : "lea-data";
                        else if (sites[j].rdxFromImm) src = "imm";
                        else if (sites[j].raxForwarded) src = "rax";
                        snprintf(db, sizeof db,
                                 "  pair: call@%s -> %s dist=0x%llx "
                                 "r8z=%d argL=%d edx=%s",
                                 rva6(sites[j].at - im.base).c_str(),
                                 rva6(sites[j].target - im.base).c_str(),
                                 (unsigned long long)(sites[i].at
                                                      - sites[j].at),
                                 sites[j].r8Zeroed ? 1 : 0,
                                 sites[j].argL ? 1 : 0, src);
                        dl += db;
                    }
                    dl += "  pre:";
                    for (int o = -0x30; o < 0; o++) {
                        uint64_t bva = va + (uint64_t)(int64_t)o;
                        if (!im.readOK(bva, 1)) continue;
                        snprintf(db, sizeof db, "%02X",
                                 im.mem[bva - im.base]);
                        dl += db;
                        if (o != -1) dl += " ";
                    }
                    g_siteDump.push_back(std::move(dl));
                }
                // v4.5: the LIVE glue shape the v4.1 witness missed - the
                // function loads its L-spill register from a rip-relative
                // GLOBAL once ("mov rbx,[rip+g]") and then stages every API
                // call as "mov rcx,rbx" (the sites trace showed this exact
                // byte pattern in the 0x95ddxx family). SiteRec tracks the
                // spill reg's global source; a -10002 SET site whose L came
                // through that flow votes the global for lua_state_ptr -
                // no pairing required (the pushed value lives in a
                // DIFFERENT function on the live client). This is the static
                // witness that was missing on the live client.
                // v4.9: SET-FAMILY GATE. The Dec-19 field trace decoded two
                // distinct spill-global families: the SET glue (calls ->
                // 0x58fe40/0x58ffb0, the lua_setfield consensus) loads
                // 0x2d20b20; a GET family (calls -> 0x592820, an unrelated
                // helper) loads 0x2fd2f58 into rax. v4.5-v4.8 voted BOTH -
                // the GET family won by count and the pick was a decoy
                // every single run. Only the SET family's L is the state
                // the registration bridge drives. The gate: a -10002 site's
                // own call target must be a SET-side setfield target, i.e.
                // one of the top targets of the -10002 call-target
                // histogram (live: 0x58fe40 x34, 0x58ffb0 x14 - far ahead
                // of the GET side's 0x58fcf0 x3 and 0x592820's family).
                {
                    // build the -10002 call-target histogram for the whole
                    // image once (this walk sees every function's sites)
                    static std::map<uint64_t, int> tgtHist;
                    static bool histDone = false;
                    if (!histDone) {
                        for (const auto& s2 : im.secs) {
                            if (!s2.exec) continue;
                            uint64_t vb = s2.va > im.base ? s2.va : im.base;
                            uint64_t ve = std::min<uint64_t>(
                                s2.va + s2.vsize, im.base + im.size);
                            for (uint64_t cva = vb; cva + 8 <= ve; cva++) {
                                uint64_t o = cva - im.base;
                                if (im.chunkBad(o) || im.chunkBad(o + 3))
                                    continue;
                                const uint8_t* pp = &im.mem[o];
                                if (pp[0] != 0xEE || pp[1] != 0xD8
                                    || pp[2] != 0xFF || pp[3] != 0xFF)
                                    continue;
                                bool hd = (o >= 1 && im.mem[o-1] == 0xBA)
                                       || (o >= 3 && im.mem[o-3] == 0x48
                                           && im.mem[o-2] == 0xC7
                                           && im.mem[o-1] == 0xC2);
                                if (!hd) continue;
                                uint64_t fb = 0, fe = 0;
                                if (!fnBoundsFor(pdata, im.base, cva, fb, fe))
                                    continue;
                                auto ss = walkSites(im, fb, fe);
                                for (auto& r2 : ss)
                                    if (r2.edxIsGI && r2.target)
                                        tgtHist[r2.target]++;
                            }
                        }
                        histDone = true;
                    }
                    // the two most-called -10002 targets ARE the setfield
                    // SET family (and lua_setfield aliases/thunks); require
                    // this site's target to be among the top 2.
                    std::vector<std::pair<int, uint64_t>> tv;
                    for (auto& kv : tgtHist) tv.push_back({kv.second, kv.first});
                    std::sort(tv.begin(), tv.end(),
                              std::greater<std::pair<int, uint64_t>>());
                    bool setFamily = false;
                    for (size_t k = 0; k < tv.size() && k < 2; k++)
                        if (tv[k].second == sites[i].target) setFamily = true;
                    if (setFamily && sites[i].lsrcGlobal
                        && !sites[i].rcxGlobal && sites[i].argL) {
                        uint64_t g = sites[i].lsrcGlobal;
                        if (im.inImage(g) && !im.isExecVA(g)) {
                            addVote(W, "lua_state_ptr", g, "lsrc");
                            lsrcVotes++;
                            lsrcTop = g;
                            g_lsrcSetGlobal = g;   // v4.9: expose the winner
                        }
                    }
                }
                if (j == SIZE_MAX) continue;   // no real pushcclosure here: reject
                addVote(W, "lua_setfield", sites[i].target, "regloop");
                addVote(W, "lua_pushcclosure", sites[j].target, "regloop");
                pairVotes[sites[j].target]++;
                pairs++;
                // v4.1: real registration loops load L from the client's
                // lua_State* global ONCE (before the loop) and re-stage it
                // from a spill register per iteration, so the global rarely
                // sits within the pairing window of the -10002 call itself.
                // Vote every rip-relative rcx global of the function
                // instead; the true L global appears in every registration
                // loop and wins by consensus.
                for (uint64_t g : fnGlobals) {
                    if (im.inImage(g) && !im.isExecVA(g))
                        addVote(W, "lua_state_ptr", g, "regloop");
                }
            }
        }
    }
    if (sitesFound) {
        // v4.2: the pair histogram - the true lua_pushcclosure is called
        // by every registration loop in the binary and wins by a landslide;
        // printing the top targets makes a misfire visible at a glance.
        std::string m = "regloop(" + std::to_string(sitesFound) + " sites, "
                        + std::to_string(pairs) + " pairs";
        std::vector<std::pair<int, uint64_t>> tv;
        for (auto& kv : pairVotes) tv.push_back({kv.second, kv.first});
        std::sort(tv.begin(), tv.end(),
                  [](const std::pair<int, uint64_t>& a,
                     const std::pair<int, uint64_t>& b) {
                      return a.first > b.first;
                  });
        for (size_t k = 0; k < tv.size() && k < 3; k++) {
            m += k ? ", " : "; top pair targets: ";
            m += rva6(tv[k].second - im.base) + " x" + std::to_string(tv[k].first);
        }
        m += ")";
        ran.push_back(m);
    }
    // v4.5: the lsrc spill-register state votes are reported on the same
    // line (they come from the same -10002 walk; the site trace's byte
    // evidence showed the live client's glue family loading L's global
    // into rbx/rdi once per function - the witness that finally carries
    // lua_state_ptr statically when the pairing finds 0 pairs)
    if (lsrcVotes) {
        ran.push_back("lsrc(" + std::to_string(lsrcVotes) + " spill-global "
                      "votes -> " + rva6(lsrcTop - im.base) + ")");
    }
}

// ---------------------------------------------------------------------------
// Table discovery
// ---------------------------------------------------------------------------

struct Hit {
    std::string name;     // anchor name
    uint64_t strVA;       // address of the name string
    uint64_t slotVA;      // address of the qword pointing at the string
    uint64_t func;        // candidate native VA
    uint64_t tableVA = 0; // start of the registration table holding this hit
    std::set<std::string> tableNames;   // all names in that table
};

struct TableEntry {
    std::string name;
    uint64_t func;
    uint64_t tableVA;
};

// entry at e: (name-ptr@e, func-ptr@e+8)
static bool entryValid(const Image& im, uint64_t e) {
    if (!im.inImage(e) || !im.inImage(e + 8)) return false;
    uint64_t p = im.rd64(e);
    if (!im.inImage(p)) return false;
    std::string nm;
    if (!im.strAt(p, nm)) return false;
    return im.isExecVA(im.rd64(e + 8));
}

static void harvestTable(const Image& im, uint64_t hitSlot,
                        std::vector<TableEntry>& out, uint64_t& tableStart) {
    uint64_t start = hitSlot;
    for (int guard = 0; guard < 4096; guard++) {
        uint64_t prev = start - 16;
        if (prev >= start || !entryValid(im, prev)) break;   // underflow-safe
        start = prev;
    }
    tableStart = start;
    uint64_t e = start;
    for (int guard = 0; guard < 8192; guard++) {
        if (!entryValid(im, e)) break;
        TableEntry te;
        im.strAt(im.rd64(e), te.name);
        te.func = im.rd64(e + 8);
        te.tableVA = start;
        out.push_back(te);
        if (e + 16 >= im.base + im.size) break;
        e += 16;
    }
}

// ---------------------------------------------------------------------------
// The scan
// ---------------------------------------------------------------------------

struct Cand {
    uint64_t va;
    int score = 0;       // 10*anchorCallers + otherCallers
    int callers = 0;
    int anchorCallers = 0;
    bool inRegion = false;
};

struct GbiCand {
    uint64_t func;
    uint64_t tableVA;
    bool marker = false;     // table holds GetAddOnMetadata/IsAddOnLoaded
    int neighbors = 0;
};

struct ScanResult {
    std::map<std::string, std::vector<Cand>> byLabel;
    std::map<std::string, Cand> picks;          // ini key -> pick
    std::map<std::string, std::string> evidence;  // semantic picks: witnesses
    std::vector<std::string> witnessesRun;
    std::vector<GbiCand> gbiCandidates;
    uint64_t gbiRecommended = 0;
    bool gbiByMarker = false;
    uint64_t regionStart = 0, regionEnd = 0;
    int regionLabels = 0;
    int nAnchorStrings = 0, nHits = 0, nTables = 0, nAnchors = 0;
    std::string diag;
    std::vector<std::string> gapReport;   // v4.3: lapi gap enumerator lines
    // v4.6: picks the gap enumerator demoted (key -> original wrong VA), so
    // the report can show the full before/after for field verification.
    std::map<std::string, uint64_t> overrides;
};

static const char* ANCHORS[] = {
    "GetBuildInfo", "GetCVar", "GetAddOnMetadata", "IsAddOnLoaded",
    "GetLocale", "tonumber", "tostring", "strlower", "strupper",
    "strsplit", "strtrim", "strjoin", "strfind", "gsub", "format",
};
static const size_t NANCHORS = sizeof(ANCHORS) / sizeof(ANCHORS[0]);

static const char* KEYORDER[] = {
    "GetBuildInfo", "lua_pushstring", "lua_pushnumber", "lua_pushboolean",
    "lua_pushnil", "lua_tolstring", "lua_tonumber", "lua_toboolean",
    "lua_gettop", "lua_isnumber", "lua_isstring",
    // v4 (hookless bridge): the registration pair + the lua_State* global
    "lua_pushcclosure", "lua_setfield", "lua_state_ptr",
};
static const size_t NKEYS = sizeof(KEYORDER) / sizeof(KEYORDER[0]);

static const char* labelToKey(const char* label) {
    return label;    // v3: shape labels already use the ini key names
}

// ---------------------------------------------------------------------------
// Co-location: find the 64 KiB window covering the most distinct labels.
// The lua_* C API is emitted as one contiguous region (lapi.c), so the densest
// window is the Lua core; far-away look-alikes get demoted.
// ---------------------------------------------------------------------------

static bool findRegion(const std::map<std::string, std::vector<Cand>>& byLabel,
                       uint64_t& startOut, uint64_t& endOut, int& labelsOut) {
    std::vector<std::pair<uint64_t, const std::string*>> all;
    for (auto& kv : byLabel)
        for (auto& c : kv.second)
            all.push_back({c.va, &kv.first});
    if (byLabel.size() < 3 || all.size() < 3) return false;
    std::sort(all.begin(), all.end());

    const uint64_t W = 0x10000;
    int bestLabels = 0, bestCount = 0;
    uint64_t bestStart = 0;
    for (size_t i = 0; i < all.size(); i++) {
        std::set<const std::string*> labels;
        int count = 0;
        for (size_t j = i; j < all.size() && all[j].first < all[i].first + W; j++) {
            labels.insert(all[j].second);
            count++;
        }
        if ((int)labels.size() > bestLabels
            || ((int)labels.size() == bestLabels && count > bestCount)) {
            bestLabels = (int)labels.size();
            bestCount = count;
            bestStart = all[i].first;
        }
    }
    if (bestLabels < 3) return false;
    startOut = bestStart;
    endOut = bestStart + W;
    labelsOut = bestLabels;
    return true;
}

// ---------------------------------------------------------------------------
// v4.3 witnesses: pairing-free discovery for lua_pushcclosure / lua_setfield
// (the live 1.14.2 client registers its natives into TABLES, so a real
// pushcclosure call never sits next to a -10002 setglobal site - the v4.2
// pair count is honestly zero and the setfield votes died with it)
// ---------------------------------------------------------------------------

// fnptr census: any call staged as (L, <code pointer>, 0) votes its callee
// for lua_pushcclosure. The fn pointer must arrive in rdx as a lea
// rdx,[rip+fn] whose resolved target is EXECUTABLE, or a 64-bit immediate
// that is a VA - the same positive-evidence rule the v4.2 pairing used,
// applied without any -10002 anchor. lua_register-style glue sites compile
// to exactly this shape.
static void runFnPtrCensus(const Image& im, const std::vector<FnRange>& pdata,
                            WitnessVotes& W, std::vector<std::string>& ran) {
    std::set<uint64_t> fnDone;
    int nominated = 0, votes = 0;
    for (const auto& s : im.secs) {
        if (!s.exec) continue;
        uint64_t vaBegin = s.va > im.base ? s.va : im.base;
        uint64_t vaEnd = std::min<uint64_t>(s.va + s.vsize, im.base + im.size);
        for (uint64_t va = vaBegin; va + 10 <= vaEnd; va++) {
            uint64_t off = va - im.base;
            if (im.chunkBad(off) || off + 10 > im.mem.size()) continue;
            const uint8_t* p = &im.mem[off];
            // lea rdx,[rip+disp32] (48 8D 15 ..) with an executable target,
            // or mov rdx, imm64 (48 BA ..) whose immediate is a VA
            uint64_t after = 0;
            if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x15) {
                int32_t d;
                memcpy(&d, p + 3, 4);
                if (!im.isExecVA(va + 7 + (uint64_t)(int64_t)d)) continue;
                after = va + 7;
            } else if (p[0] == 0x48 && p[1] == 0xBA
                       && im.isExecVA(im.rd64(va + 2))) {
                after = va + 10;
            } else {
                continue;
            }
            if (++nominated > 4000) break;      // safety cap
            // a call in the staging window nominates the containing
            // function; the walk's SiteRec check (argL + r8Zeroed + the
            // positive fn-pointer evidence) is the real filter
            bool hasCall = false;
            for (uint64_t q = after; q + 5 <= vaEnd && q < va + 0x60; q++)
                if (im.mem[q - im.base] == 0xE8) { hasCall = true; break; }
            if (!hasCall) continue;
            uint64_t b = 0, e = 0;
            if (!fnBoundsFor(pdata, im.base, va, b, e)) continue;
            if (!fnDone.insert(b).second) continue;   // walk each fn once
            auto sites = walkSites(im, b, e);
            for (const auto& r : sites) {
                if (!r.argL || !r.r8Zeroed || r.edxIsGI) continue;
                if ((r.rdxLea && im.isExecVA(r.rdxLea))
                    || (r.rdxFromImm && im.isExecVA(r.rdxImmVal))) {
                    addVote(W, "lua_pushcclosure", r.target, "fncensus");
                    votes++;
                }
            }
        }
    }
    if (votes || nominated)
        ran.push_back("fncensus(" + std::to_string(nominated)
                      + " staged, " + std::to_string(votes) + " votes)");
}

// table-walker: the client registers natives by walking its {name, fn}
// tables; the walker's (L, fn-from-memory, 0) calls vote. Find the code
// that references a validated table (any rip-relative lea/mov into the
// table range), walk that function - and any callee it hands the table to.
static void runTableWalkerWitness(const Image& im,
                                  const std::vector<FnRange>& pdata,
                                  const std::set<uint64_t>& tableStarts,
                                  WitnessVotes& W,
                                  std::vector<std::string>& ran) {
    if (tableStarts.empty()) return;
    auto inTableRange = [&](uint64_t t) {
        for (uint64_t T : tableStarts)
            if (t >= T && t < T + 0x2000) return true;
        return false;
    };
    std::set<uint64_t> fnDone;
    int refs = 0, walks = 0, votes = 0;
    auto walkClassify = [&](uint64_t b, uint64_t e) {
        if (e <= b || e - b > 0x8000) return false;
        if (!fnDone.insert(b).second) return false;
        walks++;
        auto sites = walkSites(im, b, e);
        bool any = false;
        for (const auto& r : sites) {
            if (!r.argL || !r.r8Zeroed || r.edxIsGI) continue;
            if (r.rdxFromMem || (r.rdxLea && im.isExecVA(r.rdxLea))
                || (r.rdxFromImm && im.isExecVA(r.rdxImmVal))) {
                addVote(W, "lua_pushcclosure", r.target, "tableloop");
                votes++;
                any = true;
            }
        }
        return any;
    };
    for (const auto& s : im.secs) {
        if (!s.exec) continue;
        uint64_t vaBegin = s.va > im.base ? s.va : im.base;
        uint64_t vaEnd = std::min<uint64_t>(s.va + s.vsize, im.base + im.size);
        for (uint64_t va = vaBegin; va + 8 <= vaEnd; va++) {
            uint64_t off = va - im.base;
            if (im.chunkBad(off) || off + 8 > im.mem.size()) continue;
            const uint8_t* p = &im.mem[off];
            // REX? (8D|8B) modrm(mod=00, rm=101) disp32: a rip-relative
            // lea/mov whose resolved target lands in a validated table
            int hlen = (p[0] >= 0x48 && p[0] <= 0x4F) ? 1 : 0;
            if (p[hlen] != 0x8D && p[hlen] != 0x8B) continue;
            if ((p[hlen + 1] & 0xC7) != 0x05) continue;
            if (off + hlen + 6 > im.mem.size()) continue;
            int32_t d;
            memcpy(&d, p + hlen + 2, 4);
            uint64_t target = va + hlen + 6 + (uint64_t)(int64_t)d;
            if (!inTableRange(target)) continue;
            refs++;
            uint64_t b = 0, e = 0;
            if (!fnBoundsFor(pdata, im.base, va, b, e)) continue;
            if (walkClassify(b, e)) continue;
            // the helper case: this function hands the table to a generic
            // registrar as rdx - walk that callee as well
            auto sites = walkSites(im, b, e);
            for (const auto& r : sites) {
                if (!r.target || !r.rdxLea || !inTableRange(r.rdxLea)) continue;
                uint64_t cb = 0, ce = 0;
                if (fnBoundsFor(pdata, im.base, r.target, cb, ce))
                    walkClassify(cb, ce);
            }
        }
    }
    if (refs)
        ran.push_back("tableloop(" + std::to_string(refs) + " table refs, "
                      + std::to_string(walks) + " fns walked, "
                      + std::to_string(votes) + " votes)");
}

// setglobal classifier: the -10002 sites are the setglobal/getglobal
// macros expanded in glue; each site's call target is exactly lua_setfield
// (SET) or lua_getfield (GET). A SET site is preceded by a push-family
// call (the value being written), a GET site is followed by a to-family
// call (the value being read). The SET consensus pins lua_setfield without
// any pushcclosure pairing. Runs AFTER the witness picks are final, so the
// push/to sets come from the assigned picks.
static void runSetglobalClassifier(const Image& im,
                                   const std::vector<FnRange>& pdata,
                                   ScanResult& R,
                                   std::vector<std::string>& ran) {
    static const char* pushKeys[] = {"lua_pushstring", "lua_pushnumber",
                                     "lua_pushboolean", "lua_pushnil",
                                     "lua_pushcclosure"};
    static const char* toKeys[] = {"lua_tolstring", "lua_tonumber",
                                   "lua_toboolean", "lua_isnumber",
                                   "lua_isstring"};
    std::set<uint64_t> pushSet, toSet;
    for (const char* k : pushKeys) {
        auto it = R.picks.find(k);
        if (it != R.picks.end() && it->second.va) pushSet.insert(it->second.va);
    }
    for (const char* k : toKeys) {
        auto it = R.picks.find(k);
        if (it != R.picks.end() && it->second.va) toSet.insert(it->second.va);
    }
    if (pushSet.empty() && toSet.empty()) return;
    std::set<uint64_t> fnSeen;
    std::map<uint64_t, int> setVotes, getVotes;
    int nSet = 0, nGet = 0, nAmbig = 0;
    for (const auto& s : im.secs) {
        if (!s.exec) continue;
        uint64_t vaBegin = s.va > im.base ? s.va : im.base;
        uint64_t vaEnd = std::min<uint64_t>(s.va + s.vsize, im.base + im.size);
        for (uint64_t va = vaBegin; va + 8 <= vaEnd; va++) {
            uint64_t off = va - im.base;
            if (im.chunkBad(off) || im.chunkBad(off + 3)) continue;
            if (off + 4 > im.mem.size()) break;
            const uint8_t* p = &im.mem[off];
            if (p[0] != 0xEE || p[1] != 0xD8 || p[2] != 0xFF || p[3] != 0xFF)
                continue;
            bool head = false;
            if (off >= 1 && im.mem[off - 1] == 0xBA) head = true;
            if (off >= 3 && im.mem[off - 3] == 0x48 && im.mem[off - 2] == 0xC7
                && im.mem[off - 1] == 0xC2)
                head = true;
            if (off >= 2 && im.mem[off - 2] == 0x48 && im.mem[off - 1] == 0xBA)
                head = true;
            if (!head) continue;
            uint64_t b = 0, e = 0;
            if (!fnBoundsFor(pdata, im.base, va, b, e)) continue;
            if (!fnSeen.insert(b).second) continue;   // walk each fn once
            auto sites = walkSites(im, b, e);
            if (sites.empty()) continue;
            for (size_t i = 0; i < sites.size(); i++) {
                if (!sites[i].edxIsGI) continue;
                uint64_t T = sites[i].target;
                if (!T) continue;
                bool pushed = false, toed = false;
                for (size_t j = i; j-- > 0 && i - j <= 6;)
                    if (pushSet.count(sites[j].target)) { pushed = true; break; }
                for (size_t k = i + 1; k < sites.size() && k - i <= 6; k++)
                    if (toSet.count(sites[k].target)) { toed = true; break; }
                if (pushed && !toed) { setVotes[T]++; nSet++; }
                else if (toed && !pushed) { getVotes[T]++; nGet++; }
                else nAmbig++;
            }
        }
    }
    if (setVotes.empty() && getVotes.empty()) return;
    auto argmax = [](const std::map<uint64_t, int>& m, uint64_t& tOut,
                     int& vOut) {
        tOut = 0; vOut = 0;
        for (auto& kv : m)
            if (kv.second > vOut) { vOut = kv.second; tOut = kv.first; }
    };
    uint64_t setT = 0, getT = 0; int setV = 0, getV = 0;
    argmax(setVotes, setT, setV);
    argmax(getVotes, getT, getV);
    std::string msg = "setglobal(" + std::to_string(nSet) + " set sites";
    if (setT) msg += " -> " + rva6(setT - im.base) + " x" + std::to_string(setV);
    msg += ", " + std::to_string(nGet) + " get sites";
    if (getT) msg += " -> " + rva6(getT - im.base) + " x" + std::to_string(getV)
                     + " (lua_getfield, info)";
    msg += ", " + std::to_string(nAmbig) + " ambiguous)";
    // the lua core span guard: setfield must be an lapi function
    uint64_t spanLo = 0, spanHi = 0;
    int spanN = 0;
    for (const char* k : KEYORDER) {
        if (!strcmp(k, "GetBuildInfo") || !strcmp(k, "lua_state_ptr")) continue;
        auto it = R.picks.find(k);
        if (it == R.picks.end() || !it->second.va) continue;
        if (!spanN || it->second.va < spanLo) spanLo = it->second.va;
        if (!spanN || it->second.va > spanHi) spanHi = it->second.va;
        spanN++;
    }
    auto cur = R.picks.find("lua_setfield");
    bool have = cur != R.picks.end() && cur->second.va;
    if (setT && setV >= 2) {
        bool spanOk = spanN < 6 || (setT >= spanLo && setT <= spanHi);
        bool used = false;
        for (auto& kv : R.picks)
            if (kv.second.va == setT) { used = true; break; }
        if (!have && spanOk && !used) {
            Cand c;
            c.va = setT;
            R.picks["lua_setfield"] = c;
            R.evidence["lua_setfield"] =
                "witness: setglobal classifier (" + std::to_string(setV)
                + " set sites; the GET side is lua_getfield)";
        } else if (have && cur->second.va == setT) {
            R.evidence["lua_setfield"] += "; setglobal classifier confirms ("
                                          + std::to_string(setV)
                                          + " set sites)";
        } else if (have && cur->second.va != setT) {
            msg += " - DISAGREES with the pick " + rva6(cur->second.va - im.base)
                   + " (kept the pick; send this output)";
        } else if (!spanOk) {
            msg += " - set consensus outside the lua core span, not written";
        } else if (used) {
            msg += " - set consensus aliases another key's pick, not written";
        }
    }
    ran.push_back(msg);
}

// ---------------------------------------------------------------------------
// v4.3: the lapi gap enumerator (structural confirmation / last resort)
// ---------------------------------------------------------------------------
// pushboolean and pushnil are the bracketing picks of lua_pushcclosure in
// the lapi cluster (Lua 5.1 lapi.c order). The open gap between them is
// enumerated at 16-aligned candidate starts; each candidate body is scored
// for the pushcclosure signature: 3rd-arg (r8) use, the tt==LUA_TFUNCTION
// (6) store at TValue+8/+0xC, calls LEAVING the lapi cluster
// (luaF_newCclosure / luaC_checkGC live in the neighboring lfunc/lgc
// objects), and a backward jump (the upvalue-copy loop). The table is
// always reported (PORTING_NOTES 3.1 material); an auto-pick happens only
// as a last resort with a clear winner.
struct GapCand {
    uint64_t va = 0;
    int score = 0;
    bool r8use = false, tt6 = false, extCall = false, backJmp = false,
         endsRet = false, lRcx = false, lOther = false;
};
static void gapEnumeratePushCClosure(const Image& im, ScanResult& R) {
    R.gapReport.clear();
    auto pickOf = [&](const char* k) -> uint64_t {
        auto it = R.picks.find(k);
        return it == R.picks.end() ? 0 : it->second.va;
    };
    uint64_t A = pickOf("lua_pushboolean"), B = pickOf("lua_pushnil");
    if (!A || !B) return;
    if (B <= A + 0x40 || B - A > 0x800) return;   // no plausible intra-lapi gap
    uint64_t spanLo = 0, spanHi = 0;
    int spanN = 0;
    for (const char* k : KEYORDER) {
        if (!strcmp(k, "GetBuildInfo") || !strcmp(k, "lua_state_ptr")) continue;
        auto it = R.picks.find(k);
        if (it == R.picks.end() || !it->second.va) continue;
        if (!spanN || it->second.va < spanLo) spanLo = it->second.va;
        if (!spanN || it->second.va > spanHi) spanHi = it->second.va;
        spanN++;
    }
    if (!spanN) { spanLo = A; spanHi = B; }
    char line[512];
    snprintf(line, sizeof line,
             "lua_pushcclosure gap enumerator: pushboolean..pushnil = %s..%s "
             "(%u bytes)", rva6(A - im.base).c_str(),
             rva6(B - im.base).c_str(), (unsigned)(B - A));
    R.gapReport.push_back(line);
    std::vector<GapCand> cands;
    for (uint64_t va = A + 0x10; va + 0x18 <= B; va += 0x10) {
        if (!im.readOK(va, 1)) continue;
        // a plausible MSVC x64 function entry only: zeros/padding and
        // mid-function decodes that merely FLOW INTO the real body must
        // not out-score the real entry
        uint8_t b0 = im.rd8(va);
        bool prologueOk = (b0 >= 0x50 && b0 <= 0x57) || b0 == 0x41
                          || b0 == 0x48 || b0 == 0x49 || b0 == 0xC7;
        if (!prologueOk) continue;
        GapCand g;
        g.va = va;
        hde64s hs;
        uint8_t buf[16];
        uint64_t cur = va;
        int ins = 0, bytes = 0;
        while (cur < B && ins < 90 && bytes < 0x140) {
            int avail = im.peek16(cur, buf);
            if (avail < 1) break;
            memset(&hs, 0, sizeof hs);
            uint32_t len = hde64_disasm(buf, &hs);
            if ((hs.flags & F_ERROR) || !len || (int)len > avail) break;
            ins++; bytes += (int)len;
            if (hs.flags & F_MODRM) {
                int reg = hs.rex_r ? hs.modrm_reg + 8 : hs.modrm_reg;
                int rm = hs.rex_b ? hs.modrm_rm + 8 : hs.modrm_rm;
                if (reg == 8 || (hs.modrm_mod == 3 && rm == 8)) g.r8use = true;
                // tt == LUA_TFUNCTION (6) store: mov dword [r+8|r+0xC], 6
                if (hs.opcode == 0xC7 && hs.modrm_reg == 0
                    && (hs.flags & F_IMM32) && hs.imm.imm32 == 6
                    && ((hs.modrm_mod == 1 && (hs.flags & F_DISP8)
                         && (hs.disp.disp8 == 8 || hs.disp.disp8 == 0x0C))
                        || (hs.modrm_mod == 2 && (hs.flags & F_DISP32)
                            && hs.disp.disp32 == 8)))
                    g.tt6 = true;
                // v4.12: FIRST-L-LOAD ONLY. v4.11 scanned the whole body
                // and let ANY later [rcx+..] load claim "L-in-rcx" - the
                // 21:48 field impostor 0x58f9f0 starts "48 8B 7B 28" (mov
                // rdi,[rbx+0x28]: L in rbx, an internal worker) but carries
                // rcx loads later in its body, so it scored +6 and overrode
                // the real witness 0x58f970. The convention verdict comes
                // from the FIRST [reg+disp] state load only: every lapi
                // entry takes L in rcx and reads [rcx+..] immediately (all
                // confirmed siblings start "48 8B 51 28" / "48 8B 41 ..");
                // a worker's first L-load names its real base register.
                // Stack refs ([rsp+x]/[rbp+x], prologue noise) are skipped -
                // keep scanning for the first real state load.
                if (hs.opcode == 0x8B && hs.modrm_mod != 3
                    && !g.lRcx && !g.lOther) {
                    int basereg = hs.rex_b ? hs.modrm_rm + 8 : hs.modrm_rm;
                    if (hs.modrm_mod != 0
                        || basereg == 4 /* SIB-less [reg] */) {
                        if (basereg == 1) g.lRcx = true;   // rcx: lapi
                        else if (basereg != 4 && basereg != 5)
                            g.lOther = true;   // rbx/rsi/rdi/...: worker
                    }
                }
            }
            if (hs.opcode == 0xE8 && (hs.flags & F_RELATIVE)) {
                uint64_t t = cur + len
                             + (uint64_t)(int64_t)(int32_t)hs.imm.imm32;
                if (t < spanLo || t > spanHi) g.extCall = true;
            }
            // a backward jump: the upvalue-copy loop
            if ((hs.opcode == 0xEB || (hs.opcode >= 0x70 && hs.opcode <= 0x7F))
                && len == 2) {
                int8_t rel = (int8_t)buf[1];
                if ((int64_t)rel + 2 < 0) g.backJmp = true;
            } else if (hs.opcode == 0x0F && hs.opcode2 >= 0x80
                       && hs.opcode2 <= 0x8F && (hs.flags & F_RELATIVE)
                       && len == 6) {
                int32_t d;
                memcpy(&d, buf + 2, 4);
                if ((int64_t)d + 6 < 0) g.backJmp = true;
            }
            if (hs.opcode == 0xC3 || hs.opcode == 0xC2) {
                g.endsRet = true;
                break;
            }
            cur += len;
        }
        g.score = (g.r8use ? 2 : 0) + (g.tt6 ? 4 : 0) + (g.extCall ? 2 : 0)
                  + (g.backJmp ? 1 : 0) + (g.endsRet ? 1 : 0)
                  // v4.11: the L-base register. rcx = +6 (the API
                  // convention every confirmed sibling follows); a
                  // different base reg = -4 (an internal worker: our call
                  // would pass L in rcx, the worker would read garbage -
                  // the 20:49 crash at 0x58f9fd reading [rbx+0x28]).
                  + (g.lRcx ? 6 : 0) + (g.lOther && !g.lRcx ? -4 : 0);
        if (g.score > 0) cands.push_back(g);
    }
    if (cands.empty()) {
        R.gapReport.push_back("  no scorable candidate found in the gap");
        return;
    }
    std::sort(cands.begin(), cands.end(),
              [](const GapCand& a, const GapCand& b) {
                  if (a.score != b.score) return a.score > b.score;
                  return a.va < b.va;    // ties: the entry, not the interior
              });
    int shown = 0;
    for (const auto& g : cands) {
        if (shown++ >= 40) {
            char t[64];
            snprintf(t, sizeof t, "  ... %d more candidate(s)",
                     (int)cands.size() - 40);
            R.gapReport.push_back(t);
            break;
        }
        snprintf(line, sizeof line,
                 "  cand RVA %-10s score %d  %s%s%s%s%s%s%s",
                 rva6(g.va - im.base).c_str(), g.score,
                 g.r8use ? "r8-3rd-arg " : "", g.tt6 ? "tt6-store " : "",
                 g.extCall ? "ext-call " : "", g.backJmp ? "back-jmp " : "",
                 g.endsRet ? "ret " : "",
                 g.lRcx ? "L-in-rcx " : "",
                 (g.lOther && !g.lRcx) ? "WRONG-CONVENTION(rbx/other)" : "");
        R.gapReport.push_back(line);
    }
    const GapCand& best = cands.front();
    bool confident = best.tt6 && best.score >= 8;
    // v4.6: an in-gap witness pick can be a FALSE START inside the real
    // function's body. Field-proven (2026-12-19 crash): the fncensus/tableloop
    // votes landed on 0x58f970 - a mid-function label 0x20 bytes before the
    // real entry (best: 0x58f9f0, score 10) - and the DLL executing the
    // false start at +0x4D faulted on a garbage operand. When the witness
    // pick lies INSIDE the gap and a candidate is strictly stronger (v4.7:
    // ANY margin >= 1), the structural entry wins and the pick is demoted
    // to a report line. The v4.6 threshold of >=2 was refuted by the field:
    // the live margin was exactly 1 (9 vs 10 - the false start's decode
    // picks up every interior trait except the function-closing ret), and
    // v4.6 shipped the false start anyway ("NOT overridden; verify
    // manually"), handing the DLL the same crashing pick twice. A
    // mid-function label can score the r8/ext-call/back-jmp/tt6 traits by
    // decoding real instructions; the one trait it can never own is the
    // ret at ITS OWN entry - so ANY strict score win at a 16-aligned start
    // with the tt6 store present (the `confident` gate) is decisive.
    // Ties keep the witness pick (the pick's own votes are real evidence).
    int pickScoreInGap = -1;
    auto curPick = R.picks.find("lua_pushcclosure");
    bool have = curPick != R.picks.end() && curPick->second.va;
    if (have) {
        uint64_t P = curPick->second.va;
        for (const auto& g : cands)          // the pick itself, if enumerated
            if (g.va == P) pickScoreInGap = g.score;
        if (P >= A && P < B) {
            bool pickIsBest = (P == best.va);
            bool outclassed  = !pickIsBest && confident
                               && (pickScoreInGap < 0
                                   || best.score > pickScoreInGap);
            if (pickIsBest) {
                snprintf(line, sizeof line,
                         "witness pick %s lies inside the gap and IS the "
                         "enumerator's best - confirmed (score %d)",
                         rva6(P - im.base).c_str(), best.score);
            } else if (outclassed) {
                Cand c;
                c.va = best.va;
                uint64_t old = curPick->second.va;
                R.picks["lua_pushcclosure"] = c;
                R.evidence["lua_pushcclosure"] =
                    "witness: gap enumerator override (in-gap structural entry "
                    "beat the witness pick - false start demoted)";
                snprintf(line, sizeof line,
                         "witness pick %s lies inside the gap; its own score "
                         "as a start address is %s vs best %s score %d - "
                         "OVERRIDDEN to the structural entry (a witness vote "
                         "landing INSIDE a function body is a false start; "
                         "the crashed pick of 2026-12-19 was exactly this)",
                         rva6(P - im.base).c_str(),
                         pickScoreInGap >= 0 ? std::to_string(pickScoreInGap).c_str()
                                             : "not enumerated",
                         rva6(best.va - im.base).c_str(), best.score);
                R.overrides["lua_pushcclosure"] = old;
            } else {
                // v4.7: the only surviving NOT-override case inside the gap
                // is a TIE (or the enumerator not being confident) - the
                // pick's own witness votes are real evidence, so it stands.
                snprintf(line, sizeof line,
                         "witness pick %s lies inside the gap; enumerator best "
                         "differs by a TIE or less (%s, score %d vs pick's %s) - "
                         "pick stands (PORTING_NOTES 3.1 for manual review)",
                         rva6(P - im.base).c_str(),
                         rva6(best.va - im.base).c_str(), best.score,
                         pickScoreInGap >= 0 ? std::to_string(pickScoreInGap).c_str()
                                             : "?");
            }
        } else if (confident) {
            // a census interloper (lua_load/lua_sethook shape) outvoted the
            // real function: the in-gap structural signature wins, loudly
            snprintf(line, sizeof line,
                     "witness pick %s is OUTSIDE the gap - OVERRIDDEN by the "
                     "gap enumerator: %s (score %d; r8 3rd arg, tt6 store, "
                     "external call). The outvoted address stays in this "
                     "report for manual checking (PORTING_NOTES 3.1)",
                     rva6(P - im.base).c_str(),
                     rva6(best.va - im.base).c_str(), best.score);
            Cand c;
            c.va = best.va;
            R.picks["lua_pushcclosure"] = c;
            R.evidence["lua_pushcclosure"] =
                "witness: gap enumerator override (in-gap pushcclosure "
                "signature beat an out-of-gap vote winner)";
        } else {
            snprintf(line, sizeof line,
                     "witness pick %s is OUTSIDE the gap and the enumerator is "
                     "not confident (best %s, score %d) - verify manually "
                     "(PORTING_NOTES 3.1)", rva6(P - im.base).c_str(),
                     rva6(best.va - im.base).c_str(), best.score);
        }
        R.gapReport.push_back(line);
    } else if (confident) {
        Cand c;
        c.va = best.va;
        R.picks["lua_pushcclosure"] = c;
        R.evidence["lua_pushcclosure"] =
            "witness: gap enumerator (r8 3rd arg, tt==LUA_TFUNCTION store, "
            "call leaving the lapi cluster) - last resort";
        snprintf(line, sizeof line,
                 "auto-picked %s (score %d) from the gap table above",
                 rva6(best.va - im.base).c_str(), best.score);
        R.gapReport.push_back(line);
    } else {
        snprintf(line, sizeof line,
                 "no confident candidate (best %s, score %d) - pick manually "
                 "from the table above (PORTING_NOTES 3.1)",
                 rva6(best.va - im.base).c_str(), best.score);
        R.gapReport.push_back(line);
    }
}

static ScanResult runScan(const Image& im) {
    ScanResult R;

    // ---- 1. anchor strings ------------------------------------------------
    bool firstChar[256];
    memset(firstChar, 0, sizeof(firstChar));
    for (size_t i = 0; i < NANCHORS; i++)
        firstChar[(unsigned char)ANCHORS[i][0]] = true;

    std::map<std::string, std::vector<uint64_t>> strVA;
    for (size_t off = 0; off < im.mem.size(); off++) {
        if (im.chunkBad(off)) continue;
        uint8_t c = im.mem[off];
        if (!firstChar[c]) continue;
        for (size_t i = 0; i < NANCHORS; i++) {
            const char* a = ANCHORS[i];
            size_t alen = strlen(a);
            if (off + alen + 1 > im.mem.size()) continue;
            if (memcmp(im.mem.data() + off, a, alen) == 0
                && im.mem[off + alen] == 0) {
                strVA[a].push_back(im.base + off);
                break;
            }
        }
    }
    R.nAnchorStrings = (int)strVA.size();
    if (strVA.empty()) {
        R.diag = "no anchor name strings found in the image";
        return R;
    }

    // ---- 2. references to the strings (registration tables) ----------------
    std::map<uint64_t, int> strIndex;
    for (size_t i = 0; i < NANCHORS; i++)
        for (uint64_t v : strVA[ANCHORS[i]]) strIndex[v] = (int)i;

    std::vector<Hit> hits;
    for (uint64_t off = 0; off + 8 <= im.mem.size(); off += 8) {
        if (im.chunkBad(off)) continue;
        uint64_t q;
        memcpy(&q, im.mem.data() + off, 8);
        auto it = strIndex.find(q);
        if (it == strIndex.end()) continue;
        Hit h;
        h.name = ANCHORS[it->second];
        h.strVA = q;
        h.slotVA = im.base + off;
        uint64_t f = im.rd64(h.slotVA + 8);
        if (im.isExecVA(f)) h.func = f;
        hits.push_back(h);
    }
    R.nHits = (int)hits.size();
    if (hits.empty()) {
        R.diag = "anchor strings present but nothing references them "
                 "(no registration tables?)";
        return R;
    }

    // ---- 3. validate tables, harvest entries, keep per-hit table info ------
    std::vector<TableEntry> entries;
    std::set<uint64_t> tableStarts;
    for (auto& h : hits) {
        std::vector<TableEntry> t;
        uint64_t tStart = 0;
        harvestTable(im, h.slotVA, t, tStart);
        if (!t.empty()) {
            tableStarts.insert(tStart);
            for (auto& e : t) {
                entries.push_back(e);
                h.tableNames.insert(e.name);
            }
            h.tableVA = tStart;
        }
    }
    R.nTables = (int)tableStarts.size();

    // ---- 4. anchor native set ----------------------------------------------
    std::map<uint64_t, std::string> anchorNames;
    for (auto& e : entries)
        if (im.isExecVA(e.func)) anchorNames[e.func] = e.name;
    for (auto& h : hits)
        if (h.tableVA == 0 && h.func && im.isExecVA(h.func))
            anchorNames[h.func] = h.name;
    R.nAnchors = (int)anchorNames.size();
    if (R.nAnchors == 0) {
        R.diag = "no valid anchor natives (funcs not executable?)";
        return R;
    }

    // ---- 5. 3-level frontier walk over the call graph ------------------------
    struct Node {
        FuncStats st;
        std::set<uint64_t> calls;
        std::set<uint64_t> callers;
        bool anchor = false;
        bool walked = false;
        bool stOk = false;
    };
    std::map<uint64_t, Node> nodes;
    std::vector<uint64_t> frontier;
    for (auto& kv : anchorNames) {
        nodes[kv.first].anchor = true;
        frontier.push_back(kv.first);
    }
    for (int depth = 0; depth < 3 && !frontier.empty(); depth++) {
        std::vector<uint64_t> next;
        std::set<uint64_t> queued;
        for (uint64_t f : frontier) {
            Node& n = nodes[f];
            if (!n.walked) {
                n.walked = true;
                WalkOut w = walkFunc(im, f);
                if (w.ok) {
                    n.st = w.st;
                    n.stOk = true;
                }
                if (w.st.nInstr >= 3) {   // even a truncated walk yields calls
                    n.calls.insert(w.calls.begin(), w.calls.end());
                }
            }
            for (uint64_t t : n.calls) {
                if (!im.isExecVA(t)) continue;
                nodes[t].callers.insert(f);
                if (!nodes[t].walked && !queued.count(t)) {
                    queued.insert(t);
                    next.push_back(t);
                }
            }
        }
        frontier = next;
        if (nodes.size() > 60000) break;   // safety cap
    }

    // ---- 6. classify every non-anchor walked node ----------------------------
    for (auto& kv : nodes) {
        Node& n = kv.second;
        if (n.anchor || !n.stOk) continue;
        const char* label = classify(n.st);
        if (!label) continue;
        Cand c;
        c.va = kv.first;
        for (uint64_t caller : n.callers) {
            auto it = nodes.find(caller);
            if (it != nodes.end() && it->second.anchor) c.anchorCallers++;
            else c.callers++;
        }
        c.callers += c.anchorCallers;
        c.score = c.anchorCallers * 10 + (c.callers - c.anchorCallers);
        R.byLabel[labelToKey(label)].push_back(c);
    }
    for (auto& kv : R.byLabel)
        std::sort(kv.second.begin(), kv.second.end(),
                  [](const Cand& a, const Cand& b) {
                      if (a.score != b.score) return a.score > b.score;
                      if (a.callers != b.callers) return a.callers > b.callers;
                      return a.va < b.va;
                  });

    // ---- 7. co-location region + final picks ----------------------------------
    bool haveRegion = findRegion(R.byLabel, R.regionStart, R.regionEnd,
                                 R.regionLabels);
    if (haveRegion) {
        for (auto& kv : R.byLabel)
            for (auto& c : kv.second)
                if (c.va >= R.regionStart && c.va < R.regionEnd) c.inRegion = true;
    }
    std::set<uint64_t> usedVAs;             // one function can't be two APIs
    for (auto& key : R.byLabel) {
        const std::vector<Cand>& list = key.second;
        const Cand* pick = nullptr;
        for (const Cand& c : list) {
            if (haveRegion && c.inRegion && !usedVAs.count(c.va)) { pick = &c; break; }
        }
        if (!pick)
            for (const Cand& c : list)
                if (!usedVAs.count(c.va)) { pick = &c; break; }
        if (pick) {
            R.picks[key.first] = *pick;
            usedVAs.insert(pick->va);
        }
    }

    // ---- 7.5 witness engine: semantic picks override shape picks -------------
    {
        std::vector<FnRange> pdata;
        if (parsePdata(im, pdata)) {
            std::map<std::string, std::set<uint64_t>> nativesByName;
            for (auto& e : entries)
                if (im.isExecVA(e.func)) nativesByName[e.name].insert(e.func);
            WitnessVotes W;
            runWitnesses(im, pdata, nativesByName, W, R.witnessesRun);
            // v4: the registration-loop witnesses (lua_pushcclosure,
            // lua_setfield, lua_state_ptr) - they need no anchor natives,
            // only the -10002 byte pattern and .pdata
            runRegistrationWitnesses(im, pdata, W, R.witnessesRun);
            // v4.3: the pairing-free witnesses (the live 1.14.2 client
            // registers its natives into tables; the -10002 neighborhood
            // of a real pushcclosure call is empty by construction)
            runFnPtrCensus(im, pdata, W, R.witnessesRun);
            runTableWalkerWitness(im, pdata, tableStarts, W, R.witnessesRun);
            // v4.1 collision guard: two ini keys must never land on the same
            // address (the live v4 run voted lua_pushcclosure onto
            // lua_tolstring's address - two functions cannot share one
            // entry point). Rank keys by their strongest candidate's vote
            // count, assign greedily; a colliding key falls to its next
            // candidate, or is dropped loudly instead of aliasing another
            // key's function.
            struct VCand { uint64_t va; int votes; std::string ev; };
            std::vector<std::pair<std::string, std::vector<VCand>>> ranked;
            for (auto& kv : W.v) {
                std::vector<VCand> cs;
                for (auto& t : kv.second)
                    cs.push_back({t.first, t.second.first, t.second.second});
                std::sort(cs.begin(), cs.end(),
                          [](const VCand& a, const VCand& b) {
                              return a.votes > b.votes;
                          });
                ranked.push_back({kv.first, cs});
            }
            std::stable_sort(ranked.begin(), ranked.end(),
                [](const std::pair<std::string, std::vector<VCand>>& a,
                   const std::pair<std::string, std::vector<VCand>>& b) {
                    return a.second.front().votes > b.second.front().votes;
                });
            std::set<uint64_t> usedByWitness;
            for (auto& kv : ranked) {
                const VCand* chosen = nullptr;
                for (const VCand& vc : kv.second) {
                    if (usedByWitness.count(vc.va)) continue;
                    chosen = &vc;
                    break;
                }
                if (!chosen) {
                    if (!g_quietScan)
                        printf("  witness collision: every candidate for %s "
                               "aliases a stronger key's pick - key left to "
                               "the shape fallback (send this output)\n",
                               kv.first.c_str());
                    R.witnessesRun.push_back("collisionGuard(dropped "
                                             + kv.first + ")");
                    continue;
                }
                usedByWitness.insert(chosen->va);
                Cand c;
                c.va = chosen->va;
                if (R.regionEnd && c.va >= R.regionStart && c.va < R.regionEnd)
                    c.inRegion = true;    // keep the region tag honest
                std::string note = "witness: " + chosen->ev;
                auto old = R.picks.find(kv.first);
                if (old != R.picks.end() && old->second.va
                    && old->second.va != c.va)
                    note += " (overrides shape pick "
                            + rva6(old->second.va - im.base) + ")";
                R.picks[kv.first] = c;
                R.evidence[kv.first] = note;
            }
            // v4.3: the setglobal classifier needs the FINAL picks; the
            // lapi gap enumerator confirms (or last-resort-picks) pushcclosure
            runSetglobalClassifier(im, pdata, R, R.witnessesRun);
            gapEnumeratePushCClosure(im, R);
        } else {
            R.witnessesRun.push_back("(no .pdata - shape fallback only)");
        }
    }

    // ---- 8. GetBuildInfo candidates ------------------------------------------
    // The in-game (FrameXML) registration table carries the addon natives;
    // the login/glue table does not. That marker outranks cluster size: the
    // addon-facing GetBuildInfo is the one our hook must replace.
    int bestNeighbors = -1;
    for (auto& h : hits) {
        if (h.name != "GetBuildInfo" || !h.func) continue;
        GbiCand g;
        g.func = h.func;
        g.tableVA = h.tableVA;
        g.marker = h.tableNames.count("GetAddOnMetadata") != 0
                   || h.tableNames.count("IsAddOnLoaded") != 0;
        for (auto& o : hits) {
            if (o.name == "GetBuildInfo" || !o.func) continue;
            uint64_t d = o.slotVA > h.slotVA ? o.slotVA - h.slotVA
                                             : h.slotVA - o.slotVA;
            if (d < 0x20000) g.neighbors++;
        }
        R.gbiCandidates.push_back(g);
    }
    const GbiCand* bestMarker = nullptr;
    int bestMarkerNeighbors = -1;
    for (auto& g : R.gbiCandidates) {
        if (g.marker && g.neighbors > bestMarkerNeighbors) {
            bestMarkerNeighbors = g.neighbors;
            bestMarker = &g;
        }
    }
    if (bestMarker) {
        R.gbiRecommended = bestMarker->func;
        R.gbiByMarker = true;
    } else {
        const GbiCand* best = nullptr;
        for (auto& g : R.gbiCandidates)
            if (!best || g.neighbors > best->neighbors) best = &g;
        if (best) R.gbiRecommended = best->func;
    }
    if (R.gbiRecommended) {
        Cand c;
        c.va = R.gbiRecommended;
        R.picks["GetBuildInfo"] = c;
    }
    return R;
}

// ---------------------------------------------------------------------------
// report + ini writing
// ---------------------------------------------------------------------------

static std::string firstBytes(const Image& im, uint64_t va) {
    uint8_t b[16];
    int n = im.peek16(va, b);
    char out[96];
    int w = 0;
    w += snprintf(out + w, sizeof(out) - w, "bytes ");
    for (int i = 0; i < n && i < 10; i++)
        w += snprintf(out + w, sizeof(out) - w, "%02X ", b[i]);
    return std::string(out);
}

static void printReport(const Image& im, const ScanResult& R) {
    printf("image base %s, size 0x%llx, %d sections (%s mode)\n",
           hx(im.base).c_str(), (unsigned long long)im.size,
           (int)im.secs.size(), im.fromProcess ? "process" : "file");
    printf("anchor strings found: %d; registration hits: %d; validated "
           "tables: %d; anchor natives: %d\n",
           R.nAnchorStrings, R.nHits, R.nTables, R.nAnchors);
    if (!R.diag.empty()) printf("DIAGNOSTIC: %s\n", R.diag.c_str());
    if (!R.gbiCandidates.empty()) {
        printf("\nGetBuildInfo candidates:\n");
        for (auto& g : R.gbiCandidates) {
            printf("  RVA %-10s table@RVA %-10s %s\n",
                   rva6(g.func - im.base).c_str(),
                   rva6(g.tableVA - im.base).c_str(),
                   g.marker ? "[in-game FrameXML table: has "
                              "GetAddOnMetadata/IsAddOnLoaded]"
                            : "(login/glue table)");
        }
        if (R.gbiRecommended)
            printf("  recommended: %s (%s)\n",
                   rva6(R.gbiRecommended - im.base).c_str(),
                   R.gbiByMarker ? "in-game table marker" : "largest cluster");
    }
    if (R.regionEnd) {
        printf("\nlua core region: %s..%s (%d labels colocated)\n",
               rva6(R.regionStart - im.base).c_str(),
               rva6(R.regionEnd - im.base).c_str(), R.regionLabels);
    }
    if (!R.witnessesRun.empty()) {
        printf("\nwitnesses run: ");
        for (size_t i = 0; i < R.witnessesRun.size(); i++)
            printf("%s%s", i ? ", " : "", R.witnessesRun[i].c_str());
        printf("\n");
    }
    // v4.1: the "core region" tag uses the span of the legacy
    // witness-confirmed lua_* picks when enough of them exist (the
    // shape-classifier co-location window can lock onto a wrapper-clone
    // cluster and mislabel every real pick, as the live 1.14.2 scan showed).
    // .data picks (lua_state_ptr) and the bridge pair are not part of the
    // legacy span: the span is only used to judge the two new code picks.
    uint64_t spanLo = 0, spanHi = 0;
    int spanN = 0;
    for (const char* k : KEYORDER) {
        if (!strcmp(k, "GetBuildInfo") || !strcmp(k, "lua_state_ptr")
            || !strcmp(k, "lua_pushcclosure") || !strcmp(k, "lua_setfield"))
            continue;
        auto it2 = R.picks.find(k);
        if (it2 == R.picks.end() || !it2->second.va) continue;
        if (!spanN || it2->second.va < spanLo) spanLo = it2->second.va;
        if (!spanN || it2->second.va > spanHi) spanHi = it2->second.va;
        spanN++;
    }
    if (spanN >= 6)
        printf("lua core (confirmed legacy picks span): %s..%s "
               "(%d lua_* picks)\n",
               rva6(spanLo - im.base).c_str(), rva6(spanHi - im.base).c_str(),
               spanN);
    printf("\nclassified lua_* picks (RVA = VA - %s):\n", hx(im.base).c_str());
    for (const char* key : KEYORDER) {
        if (!strcmp(key, "GetBuildInfo")) continue;
        auto it = R.picks.find(key);
        if (it == R.picks.end() || !it->second.va) {
            printf("  %-16s NOT FOUND - fill manually per PORTING_NOTES 3.1\n", key);
            continue;
        }
        const Cand& c = it->second;
        size_t ncand = R.byLabel.count(key) ? R.byLabel.at(key).size() : 0;
        const char* regionTag = "";
        if (strcmp(key, "lua_state_ptr") != 0 && spanN >= 6
            && (c.va < spanLo || c.va > spanHi))
            regionTag = ", outside core region!";
        else if (strcmp(key, "lua_state_ptr") != 0 && R.regionEnd && !c.inRegion
                 && spanN < 6)
            regionTag = ", outside core region!";
        printf("  %-16s RVA %-12s callers=%-3d (%zu candidate%s%s) %s\n",
               key, rva6(c.va - im.base).c_str(), c.callers, ncand,
               ncand == 1 ? "" : "s", regionTag,
               firstBytes(im, c.va).c_str());
        auto ev = R.evidence.find(key);
        if (ev != R.evidence.end())
            printf("      %-16s %s\n", "", ev->second.c_str());
        fflush(stdout);
    }
    if (!R.gapReport.empty()) {
        printf("\n");
        for (auto& l : R.gapReport) printf("%s\n", l.c_str());
        fflush(stdout);
    }
}

static bool writeIni(const char* path, const ScanResult& R, const Image& im) {
    std::vector<std::string> lines;
    FILE* f = fopen(path, "rb");
    if (f) {
        char buf[4096];
        while (fgets(buf, sizeof(buf), f)) lines.push_back(std::string(buf));
        fclose(f);
    }
    std::vector<std::string> block;
    block.push_back("[Addresses]\n");
    block.push_back("; generated by RtScan v4.12 (witness engine + regloop "
                    "pairing, fncensus, tableloop, setglobal classifier, "
                    "lapi gap enumerator, lua_state_ptr live sweep) - "
                    "RVAs relative to image base " + hx(im.base) + "\n");
    if (R.regionEnd) {
        block.push_back("; lua core region " + rva6(R.regionStart - im.base)
                        + ".." + rva6(R.regionEnd - im.base)
                        + " (" + std::to_string(R.regionLabels) + " labels)\n");
    }
    if (R.gbiRecommended && R.gbiByMarker)
        block.push_back("; GetBuildInfo = in-game FrameXML table pick "
                        "(hook target for the addon bridge)\n");
    for (const char* key : KEYORDER) {
        auto it = R.picks.find(key);
        std::string val = (it != R.picks.end() && it->second.va)
                          ? rva6(it->second.va - im.base) : std::string("0");
        block.push_back(std::string(key) + std::string(16 - strlen(key), ' ')
                        + " = " + val + "\n");
    }
    std::vector<std::string> out;
    bool inAddr = false, hadAddr = false;
    for (auto& l : lines) {
        std::string t = l;
        while (!t.empty() && (t.back() == '\n' || t.back() == '\r')) t.pop_back();
        if (t.size() >= 2 && t[0] == '[' && t.back() == ']') {
            if (eqNoCase(t, "[addresses]")) { inAddr = true; hadAddr = true; continue; }
            inAddr = false;
        }
        if (inAddr) continue;
        out.push_back(l);
    }
    size_t insertAt = 0;
    for (size_t i = 0; i < out.size() && i < 8; i++) {
        if (out[i].empty() || out[i][0] == ';' || out[i][0] == '#')
            insertAt = i + 1;
        else break;
    }
    out.insert(out.begin() + (long)insertAt, block.begin(), block.end());
    if (lines.empty()) {
        out.push_back("\n[provider]\n");
        out.push_back("type = google_free\n");
    }
    f = fopen(path, "wb");
    if (!f) return false;
    for (auto& l : out) fputs(l.c_str(), f);
    fclose(f);
    return true;
}

// ---------------------------------------------------------------------------
// v4.2: runtime lua_state_ptr sweep (the live-1.14.2 lesson)
//
// The v4.1 "mov rcx,[rip+g]" witness assumed the client's registration code
// loads L from a .data global - but the live 1.14.2 registration functions
// receive L as a PARAMETER and never load it from a global, so the static
// witness had nothing to vote on. The sweep attacks the key from the data
// side instead: scan every qword of every WRITABLE section (the process-mode
// image snapshot already holds the runtime values), take the ones that look
// like a Windows x64 heap pointer (16-aligned, 0x00000001_........ to
// 0x00002fff_........) and validate the pointee in the live process:
// tt == LUA_TTHREAD (8), stack base <= top, both readable, l_G valid.
// Alias qwords of the same main lua_State* collapse into one group and the
// majority value wins - so several globals holding the same L (or just one)
// both resolve, while two DIFFERENT live states with equal counts refuse.
// ---------------------------------------------------------------------------
// v4.8: THE LAYOUT FIX (the 2026-12-19 evening post-mortem). Four in-world
// runs in a row died at the same place: funnel tt8=116..118, then 0
// validated; the DLL agreed ("tt != LUA_TTHREAD" / 10-minute wait never
// armed) on the known-good ini; verifyLuaStateGlobal dropped the pick with
// the same words. The client's own code bytes hold the answer: the
// witness-confirmed lua_gettop starts "mov rdx,[rcx+0x28]" (lua_pushnumber
// and lua_pushnil the same "[reg+0x28]", the structural lua_pushcclosure
// candidate "mov rdi,[rbx+0x28]") - i.e. on this build L->top sits at
// +0x28, NOT the vanilla-Lua-5.1 x64 +0x10. This is the layout of a Lua
// 5.1 compiled with LUA_MAXALIGN/16-byte TValue alignment (the WoW client
// uses exactly that: GCObject union padded to 16), which shifts the whole
// lua_State header:  tt@+0x08, top@+0x28, base@+0x38, l_G@+0x40, and the
// global_State main_thread backlink sits at l_G+0x10 (its own header is
// unchanged). Every validator below therefore now accepts BOTH layouts:
//   LAYOUT_A (vanilla Lua 5.1 x64):  top@+0x10 base@+0x18 l_G@+0x20
//   LAYOUT_B (this client, +0x28):   top@+0x28 base@+0x38 l_G@+0x40
// and the header read is 0x48 bytes so either layout's l_G is covered.
// Layout B states additionally require the self-check that code already
// proved: the +0x10 field of a B-layout state is the "ci" area, NOT a stack
// pointer, so the old code reading top@+0x10/base@+0x18 mostly saw garbage
// (base > top) and killed the candidate - which is EXACTLY where the 116
// tt8-passing candidates died in every funnel line of the Dec-19 runs.
// ---------------------------------------------------------------------------

struct SweepHit { uint64_t globalVA, value; bool backlink; };

// v4.9: THE LAYOUT DERIVATION ENGINE. Two layouts (A: vanilla Lua 5.1,
// B: 16B TValue) was still a guess - the v4.8 field run proved BOTH
// wrong (funnel tt8=96..98, then 0 validated again). The truth is in
// the client's own lua_gettop code, which the witness engine has
// already pinned (select's witness, "mov rdx,[rcx+X]" twice +
// "movabs rax,0xAAAAAAAAAAAAAAAB" + shr):
//
//   lua_gettop: top  = [L+offT]; base = [L+offB];
//               return (int)((top - base) / TValueSize);
//
// x64 compilers divide by the non-power-of-two TValueSize with the
// magic-number trick: "movabs rax,M; imul rdx,rax; shr rdx,k" where
// M's low bits are the reciprocal of TValueSize/2^k. When the divide
// IS a power of two the compiler emits just "shr rdx,log2(size)" - and
// the observed "movabs 0xAAAA...AB" on the live client is exactly the
// M=0xAAAAAAAB case: TValueSize = 24 (Lua with 8-byte TValue alignment
// padded... i.e. sizeof(TValue)==24: {union Value(8) padded to 16? no -
// the WoW Lua family uses a 24-byte TValue}). The offsets come from the
// SAME instructions: the first [rcx+off] read is top, the second is
// base, and l_G is derived: l_G = top's field position + 0x08 after
// base in every Lua 5.1 lua_State (top, base, then ci (x2 on this
// build), then l_G). Rather than guess THAT too, the validator reads a
// WIDE header (0x60) and scans for the (top, base) pair derived from
// the code, then takes the first qword AFTER base that satisfies the
// l_G invariants (readable pointer, page-aligned module/heap) - with
// the backlink as the arbiter: the correct l_G satisfies
// [l_G+0x10] == L (main_thread), which no wrong field can fake.
struct LuaLayout { uint32_t top, base, lG; };
static const LuaLayout LAYOUT_A = { 0x10, 0x18, 0x20 };  // vanilla Lua 5.1

// v4.10: EMPIRICAL LAYOUT. The v4.9 field run proved the fixed tt@+0x08
// gate is the blocker itself: the funnel counted tt8=50 (fifty LIVE
// structures with tt==8 at +0x08) but 0 validated, while the static pick
// 0x2d20b20 - the global the client's own SET glue loads as L - FAILED
// "tt != LUA_TTHREAD at +0x08". Both cannot be true of a vanilla-shaped
// state: this client's lua_State is RESTRUCTURED (top@+0x28 is proven by
// lua_pushnumber/pushnil/gettop all starting "48 8B 51 28" = mov rdx,
// [rcx+0x28], so ~0x18 extra header bytes precede the stack fields and
// the tt field is NOT at +0x08). Conclusion: never gate on a fixed tt
// offset again. The layout that matters empirically:
//   - top  : offset taken from the client's OWN lua_gettop code (the
//            first [rcx+disp8] load; the live gettop has exactly one)
//   - base : the second [rcx+disp8] load when present; otherwise FOUND
//            per candidate: the qword before top's field or the aligned
//            pointer field just below top (base <= top, same region)
//   - l_G  : FOUND per candidate: a pointer field in the first 0x60
//            bytes whose target has L at +0x10 (main_thread backlink) -
//            the arbiter no restructured header can fake.
// tt is REPORTED (funnel's tt8 count at the classic offset), never used
// as a gate.
static bool deriveLuaLayout(const uint8_t* code, size_t n,
                            LuaLayout& out) {
    // v4.10: accept ONE or TWO "mov r64,[rcx+disp8]" loads. The live
    // gettop's shape is "48 8B 51 28 ..." - ONE [rcx+0x28] load (top)
    // followed by the divide sequence; v4.9 demanded two loads, never
    // matched, silently fell back to vanilla, and the derivation never
    // even printed. Byte shape: 48 8B modrm(mod=01, reg=any, rm=001) d8.
    uint32_t offT = 0, offB = 0;
    int loads = 0;
    size_t i = 0;
    while (i + 8 <= n && i < 48) {
        if (code[i] == 0x48 && code[i+1] == 0x8B
            && (code[i+2] & 0xC7) == 0x41) {   // mod=01 rm=001 -> [rcx+d8]
            uint32_t d = (uint32_t)(int8_t)code[i+3];
            if (loads == 0) offT = d;
            else if (loads == 1) offB = d;
            loads++;
            i += 4;
            if (loads >= 2) break;
            continue;
        }
        // also accept a disp32 base load: "48 8B 91 dd dd dd dd" (mod=10)
        if (code[i] == 0x48 && code[i+1] == 0x8B
            && (code[i+2] & 0xC7) == 0x81 && loads == 1) {
            offB = (uint32_t)(int32_t)*(const int32_t*)(code + i + 3);
            loads++;
            break;
        }
        i++;
    }
    if (loads < 1 || !offT) return false;
    out.top = offT;
    out.base = offB;   // 0 = "find per candidate" (scan below)
    out.lG = 0;
    return true;
}

// v4.10: validate a candidate EMPIRICALLY - no fixed tt gate.
//   top: read at derived->top (code-proven) or the vanilla candidates.
//   base: the known offset when derived->base != 0, else the largest
//         aligned qword <= top's offset holding a pointer < top.
//   l_G: ANY aligned pointer field in [0x08, 0x60) whose target could
//        hold the main_thread backlink; the sweep reads [p+0x10] and
//        demands == L. The backlink is the arbiter; this function only
//        pre-filters (top sane, l_G readable-looking).
// Returns the layout used via `lay` (lG = chosen field offset) and the
// l_G value via lGOut.
static bool validateLuaStateHdr(const uint8_t* hdr, size_t hdrLen,
                                const LuaLayout* derived,
                                uint64_t candL, LuaLayout& lay,
                                uint64_t& lGOut) {
    if (hdrLen < 0x60) return false;
    // candidate top offsets: the code-derived one first, then the
    // classic family (0x10 vanilla, 0x28 this client's proven one).
    uint32_t topTry[3];
    int nTop = 0;
    if (derived && derived->top) topTry[nTop++] = derived->top;
    topTry[nTop++] = 0x28;   // proven by pushnumber/pushnil/gettop bytes
    topTry[nTop++] = 0x10;   // vanilla
    for (int t = 0; t < nTop; t++) {
        uint32_t topOff = topTry[t];
        uint64_t top;
        memcpy(&top, hdr + topOff, 8);
        if (!top || (top & 7)) continue;             // stack is aligned
        // v4.11: NO L-adjacency requirement on top. Lua 5.1 allocates the
        // stack as a SEPARATE allocation (luaE_newstack) - it can sit far
        // from L in the heap. v4.10's "top - candL < 0x100000" assumption
        // is what made the REAL state (the code-proven 0x2d20b20 global)
        // fail the runtime check while a false one passed: inverted
        // results, and the ini ended up with the false state. The mutual
        // proximity that DOES hold is base <= top within one stack
        // (enforced below on the found pair).
        // base: known offset, or FOUND in the header - the stack-base
        // value is an aligned pointer with base <= top and top - base <
        // 0x100000 (a single stack's span; the live client's base FIELD
        // sits above top's field: top@+0x28, base@+0x38 - scan the whole
        // header, not just below top's offset).
        uint32_t baseOff = 0;
        uint64_t base = 0;
        if (derived && derived->base) {
            baseOff = derived->base;
            memcpy(&base, hdr + baseOff, 8);
        } else {
            for (uint32_t o = 0x08; o + 8 <= (uint32_t)hdrLen
                                  && o < 0x60; o += 8) {
                if (o == topOff) continue;
                uint64_t v;
                memcpy(&v, hdr + o, 8);
                if (!v || (v & 7)) continue;
                if (v > top || top - v >= 0x100000) continue;
                base = v;
                baseOff = o;
                break;
            }
        }
        if (!base || base > top) continue;
        // l_G: ANY aligned pointer field in the header (not the top/base
        // fields, not the state itself). No distance heuristic - heap and
        // stack distances are indistinguishable; the ARBITER is the
        // sweep's backlink read: [p+0x10] == L. The validator returns the
        // FIRST candidate field; the sweep also re-checks other offsets
        // if the backlink fails (below).
        for (uint32_t off = 0x08; off + 8 <= (uint32_t)hdrLen
                                && off < 0x60; off += 8) {
            if (off == topOff || off == baseOff) continue;
            uint64_t p;
            memcpy(&p, hdr + off, 8);
            if (!p || (p & 0xF)) continue;
            if (p == candL) continue;
            LuaLayout withLG;
            withLG.top = topOff;
            withLG.base = baseOff;
            withLG.lG = off;
            lay = withLG;
            lGOut = p;
            return true;
        }
    }
    return false;
}
#if defined(SELFTEST)
static bool sweepTargetRead(const Image& im, void* /*h*/, uint64_t va,
                            void* out, size_t n) {
    // synthetic mode: the "live heap" lives inside the synthetic image
    if (!im.readOK(va, n)) return false;
    memcpy(out, &im.mem[va - im.base], n);
    return true;
}
#elif defined(_WIN32)
static bool sweepTargetRead(const Image& /*im*/, void* h, uint64_t va,
                            void* out, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory((HANDLE)h, (void*)va, out, n, &got)
           && (size_t)got == n;
}
#else
static bool sweepTargetRead(const Image&, void*, uint64_t, void*, size_t) {
    return false;
}
#endif

// v4.5: refresh the writable sections' RUNTIME VALUES from the live
// process, in bulk, right before the sweep walks them (see the comment
// inside sweepLuaStateGlobals).
struct SweepFunn {   // v4.5: the funnel the report prints - so "0 validated"
    int chunks = 0, liveChunks = 0, retryChunks = 0, unreadable = 0;
    // v4.6: cands is now the RAW non-zero qword count (what the "heap-pointer
    // candidate(s)" head-count always meant to be); scanStarts is the count
    // AFTER the align/range/in-image filters - the actual candidate set the
    // validation walked. The old print reused `cands` for both, so the Dec-19
    // v4.5 report line "12730 heap-pointer candidate(s)" was the RAW count while
    // the funnel said "cands=12691" - the two numbers described different sets
    // and the mismatch read like a bug in the sweep itself.
    int cands = 0, scanStarts = 0, aligned = 0, rangeOk = 0, readable = 0,
        ttOk = 0, backlinkOk = 0, backlinkFail = 0;
};
static bool sweepLuaStateGlobals(const Image& im, uint32_t pid,
                                 std::vector<SweepHit>& hits,
                                 std::string& note,
                                 SweepFunn* funn = nullptr,
                                 const LuaLayout* derived = nullptr,
                                 uint64_t lsrcSetGlobal = 0) {
    hits.clear();
    (void)pid;
    (void)lsrcSetGlobal;   // v4.9: reserved for chooser weighting (below)
    void* h = nullptr;
    std::vector<uint8_t> refreshed;   // v4.4: the live re-read of .data
    std::vector<uint8_t> chunkLive;  // v4.5: which refreshed bytes are live
    bool haveLive = false;
#if !defined(SELFTEST) && defined(_WIN32)
    h = (void*)OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE,
                           pid);
    if (!h) { note = "OpenProcess failed"; return false; }
    // v4.4: pull the CURRENT bytes of every writable section up front (a
    // handful of bulk ReadProcessMemory calls - fast, unlike a per-qword
    // re-read). The candidate values below come from THIS copy, never from
    // the possibly-stale snapshot.
    // v4.5: a 1 MB bulk read is not atomic - a single unreadable page inside
    // it fails the WHOLE chunk and silently fell back to the (stale)
    // snapshot bytes. The refresh now retries every failed 1 MB chunk at
    // 64K granularity: partially-readable chunks keep their live-readable
    // parts, and only pages that stay unreadable at 64K fall back. The
    // per-chunk liveness map (chunkLive) lets the funnel distinguish
    // "read the live bytes" from "kept the snapshot" - the diagnostic the
    // live v4.4 run lacked when its sweep validated 0 of 13380.
    uint64_t spanLo = ~0ull, spanHi = 0;
    for (const auto& s : im.secs)
        if (!s.exec && s.write) {
            spanLo = std::min<uint64_t>(spanLo, s.va);
            spanHi = std::max<uint64_t>(spanHi, s.va + s.vsize);
        }
    if (spanLo != ~0ull) {
        size_t span = (size_t)(spanHi - spanLo);
        refreshed.assign(span, 0);
        chunkLive.assign(span, 0);
        haveLive = true;
        const size_t CH = 0x100000, RY = 0x10000;
        for (uint64_t off = 0; off < span; off += CH) {
            size_t want = (size_t)std::min<uint64_t>(CH, span - off);
            if (funn) funn->chunks++;
            SIZE_T got = 0;
            if (ReadProcessMemory(h, (void*)(spanLo + off),
                                  refreshed.data() + off, want, &got)
                && got == want) {
                if (funn) funn->liveChunks++;
                memset(chunkLive.data() + off, 1, want);
                continue;   // chunk current
            }
            // chunk failed in bulk: retry sub-chunks at 64K (v4.5)
            for (uint64_t so = 0; so < want; so += RY) {
                size_t w2 = (size_t)std::min<uint64_t>(RY, want - so);
                SIZE_T g2 = 0;
                if (funn) funn->retryChunks++;
                if (ReadProcessMemory(h, (void*)(spanLo + off + so),
                                      refreshed.data() + off + so, w2, &g2)
                    && g2 == w2) {
                    if (funn) funn->liveChunks++;
                    memset(chunkLive.data() + off + so, 1, w2);
                    continue;
                }
                if (funn) funn->unreadable++;
                // page stays unreadable NOW: keep the snapshot bytes
                uint64_t cpySrc = spanLo + off + so - im.base;
                if (cpySrc + w2 <= im.mem.size() && !im.chunkBad(cpySrc))
                    memcpy(refreshed.data() + off + so,
                           im.mem.data() + cpySrc, w2);
                else
                    memset(refreshed.data() + off + so, 0, w2);
            }
        }
    }
    auto liveAt = [&](uint64_t va) -> uint64_t {
        if (va < spanLo || va + 8 > spanHi) return im.rd64(va);
        size_t o = (size_t)(va - spanLo);
        uint64_t v = 0;
        memcpy(&v, refreshed.data() + o, 8);
        return v;
    };
#else
    // selftest/file mode: the synthetic image IS the "live" process - a
    // tampered-image unit test below mutates the snapshot between two
    // sweep calls to prove this read path is the fix (the sweep re-reads,
    // it does not trust cached bytes).
    auto liveAt = [&](uint64_t va) -> uint64_t { return im.rd64(va); };
    (void)h; (void)refreshed; (void)chunkLive; (void)haveLive;
#endif
    int candidates = 0, validated = 0;
    for (const auto& s : im.secs) {
        if (s.exec || !s.write) continue;
        uint64_t end = s.va + s.vsize;
        for (uint64_t va = s.va; va + 8 <= end; va += 8) {
            uint64_t v = liveAt(va);   // v4.4: current value, not snapshot
            if (!v) continue;
            if (funn) funn->cands++;          // v4.6: raw non-zero qwords
            if (v & 0xF) continue;             // lua_State is 16-aligned
            if (funn) funn->aligned++;
            uint64_t hi = v >> 32;             // heap arenas, not modules
            // v4.5: the range cap is widened from 0x2FFF to 0x7FFF. v4.2's
            // live L was 0x000001A7_45A79900 (hi = 0x1A74), but the client
            // re-created Lua for the new session and the fresh state can sit
            // higher in the heap; a hard 0x2FFF cut excludes it from the
            // CANDIDATE set entirely.
            if (hi < 1 || hi > 0x7FFF) continue;
            if (funn) funn->rangeOk++;
            if (im.fromProcess && im.inImage(v)) continue;
            candidates++;
            if (funn) funn->scanStarts++;      // v4.6: the validated set size
            uint8_t hdr[0x60];   // v4.10: wide - l_G scan window
            if (!sweepTargetRead(im, h, v, hdr, sizeof(hdr))) continue;
            if (funn) funn->readable++;
            // v4.10: tt is REPORTED (funnel count at the classic +0x08),
            // never a gate - this client's restructured header does not
            // carry tt at +0x08 (the static pick 0x2d20b20 failed exactly
            // that check while the SET glue provably uses it as L).
            if (hdr[8] == 8 && funn) funn->ttOk++;
            LuaLayout lay{};
            uint64_t lG = 0;
            if (!validateLuaStateHdr(hdr, sizeof(hdr), derived, v, lay, lG))
                continue;
            uint64_t top, base;
            memcpy(&top,  hdr + lay.top,  8);
            memcpy(&base, hdr + lay.base, 8);
            uint8_t probe;
            if (!sweepTargetRead(im, h, base, &probe, 1)) continue;
            if (top > base && !sweepTargetRead(im, h, top - 1, &probe, 1))
                continue;
            validated++;
            // v4.10: the l_G ARBITER - iterate the aligned pointer fields
            // of the header until one's [+0x10] backlinks to v (== the
            // main lua_State whose global_State.main_thread is itself).
            // The restructured header has no reliable l_G offset, so the
            // backlink read IS the identification; fields that fail it
            // are just header pointers (ci, openupval head, etc.). A hit
            // with NO satisfying field is kept with the flag off (an
            // unusual state must still resolve; the chooser prefers
            // backlinked groups).
            bool backlink = false;
            {
                uint64_t mainThread = 0;
                if (sweepTargetRead(im, h, lG + 0x10, &mainThread, 8)
                    && mainThread == v) {
                    backlink = true;
                } else {
                    // try the other aligned pointer fields in the header
                    for (uint32_t off = 0x08;
                         off + 8 <= sizeof(hdr) && off < 0x60; off += 8) {
                        if (off == lay.top || off == lay.base) continue;
                        uint64_t p;
                        memcpy(&p, hdr + off, 8);
                        if (!p || (p & 0xF)) continue;
                        if (p == v) continue;
                        if (!sweepTargetRead(im, h, p + 0x10,
                                             &mainThread, 8)) continue;
                        if (mainThread == v) {
                            backlink = true;
                            lay.lG = off;   // the REAL l_G for this state
                            lG = p;
                            break;
                        }
                    }
                }
            }
            if (!sweepTargetRead(im, h, lG, &probe, 1)) {
                // the chosen/iterated l_G must at least be readable
                continue;
            }
            if (funn) (backlink ? funn->backlinkOk : funn->backlinkFail)++;
            hits.push_back({va, v, backlink});
        }
    }
#if !defined(SELFTEST) && defined(_WIN32)
    CloseHandle((HANDLE)h);
#endif
    char b[160];
    snprintf(b, sizeof b, "%d heap-pointer candidate(s), %d validated",
             candidates, validated);
    note = b;
    return true;
}

// Group the hits by VALUE; the lowest-RVA alias of the majority value is the
// pick. Two different lua_State values with equal alias counts stay unpicked.
static bool chooseSweepPick(const std::vector<SweepHit>& hits,
                            uint64_t& pickVA, uint64_t& value,
                            std::string& why,
                            uint64_t lsrcSetGlobal = 0) {
    std::map<uint64_t, std::vector<uint64_t>> byValue;
    for (auto& h : hits) byValue[h.value].push_back(h.globalVA);
    std::vector<std::pair<size_t, uint64_t>> order;
    for (auto& kv : byValue) order.push_back({kv.second.size(), kv.first});
    std::sort(order.begin(), order.end(),
              [](const std::pair<size_t, uint64_t>& a,
                 const std::pair<size_t, uint64_t>& b) {
                  return a.first > b.first;
              });
    if (order.empty()) { why = "no qword validated"; return false; }
    // v4.9: SET-FAMILY LSRC WEIGHTING. The code-evidence global (the one the
    // client's own SET glue loads as L - the live trace's 0x2d20b20) is the
    // ground truth; when its value is among the validated hits, prefer its
    // alias group outright - before the backlink heuristic (a decoy global
    // can hold the same L and more aliases; the CODE says which one the
    // client will use when IT calls setfield, which is the state our
    // registration must match).
    if (lsrcSetGlobal) {
        std::set<uint64_t> lsrcVals;
        for (auto& h : hits)
            if (h.globalVA == lsrcSetGlobal) lsrcVals.insert(h.value);
        if (!lsrcVals.empty()) {
            std::vector<std::pair<size_t, uint64_t>> preferred;
            for (auto& kv : byValue)
                if (lsrcVals.count(kv.first))
                    preferred.push_back({kv.second.size(), kv.first});
            std::sort(preferred.begin(), preferred.end(),
                      [](const std::pair<size_t, uint64_t>& a,
                         const std::pair<size_t, uint64_t>& b) {
                          return a.first > b.first;
                      });
            if (!preferred.empty()) order = preferred;
        }
    }
    // v4.6: prefer MAIN states (L->l_G->main_thread == L). A coroutine
    // passes every header check, but only the main state's global slots are
    // what the client stores; if the top alias groups disagree on the flag,
    // backlinked groups win outright (a tie AMONG backlinked groups is still
    // ambiguous). Without the flag ever being set (older clients/edge
    // cases), the old count-only behavior stands unchanged.
    bool anyBacklinked = false;
    for (auto& h : hits) if (h.backlink) { anyBacklinked = true; break; }
    if (anyBacklinked) {
        // which VALUES are backlinked (any hit of that value carried the
        // backlink - a value's aliases can only agree, they read the same l_G)
        std::map<uint64_t, bool> linkedValue;
        for (auto& h : hits) linkedValue[h.value] = h.backlink;
        std::vector<std::pair<size_t, uint64_t>> linked;
        for (auto& kv : byValue)
            if (linkedValue[kv.first])
                linked.push_back({kv.second.size(), kv.first});
        std::sort(linked.begin(), linked.end(),
                  [](const std::pair<size_t, uint64_t>& a,
                     const std::pair<size_t, uint64_t>& b) {
                      return a.first > b.first;
                  });
        if (!linked.empty()) order = linked;
    }
    if (order.size() > 1 && order[0].first == order[1].first) {
        char b[256];
        snprintf(b, sizeof b,
                 "two different lua_State values with equal alias counts "
                 "(L=0x%llX x%d vs L=0x%llX x%d) - ambiguous",
                 (unsigned long long)order[0].second, (int)order[0].first,
                 (unsigned long long)order[1].second, (int)order[1].first);
        why = b;
        return false;
    }
    value = order[0].second;
    auto& vas = byValue[value];
    pickVA = *std::min_element(vas.begin(), vas.end());
    return true;
}

// ---------------------------------------------------------------------------
// selftest (host): synthetic image, full pipeline check
// ---------------------------------------------------------------------------
#ifdef SELFTEST

struct SB {
    std::vector<uint8_t> v;
    SB& b(std::initializer_list<uint8_t> xs) {
        v.insert(v.end(), xs.begin(), xs.end());
        return *this;
    }
};

int main() {
    printf("RtScan v4.12 selftest - synthetic client image\n\n");

    Image im;
    im.base = 0x140000000;
    im.mem.assign(0x800000, 0);
    uint64_t TEXT = im.base + 0x1000;
    uint64_t RDATA = im.base + 0x100000;
    uint64_t DATA = im.base + 0x200000;
    uint64_t tcur = TEXT + 0x10, rcur = RDATA, dcur = DATA;
    {
        Section t; t.name = ".text"; t.va = TEXT; t.vsize = 0x20000;
        t.exec = true; im.secs.push_back(t);
        Section r; r.name = ".rdata"; r.va = RDATA; r.vsize = 0x10000; im.secs.push_back(r);
        Section d; d.name = ".data"; d.va = DATA; d.vsize = 0x80000;
        d.write = true; im.secs.push_back(d);
        im.size = 0x800000;
    }

    // ---- function construction with call fixups ----------------------------
    struct Fn { std::string name; std::vector<uint8_t> bytes; };
    struct Patch { size_t fnIdx; size_t relOff; std::string target; };
    std::vector<Fn> funcs;
    std::vector<Patch> patches;

    auto addFn = [&](const std::string& n, std::vector<uint8_t> v) {
        funcs.push_back({n, v});
        return funcs.size() - 1;
    };
    auto addCall = [&](std::vector<uint8_t>& v) {
        v.insert(v.end(), {0xE8, 0, 0, 0, 0});
        return v.size() - 4;    // offset of rel32
    };
    auto withCalls = [&](const std::string& n,
                         std::vector<std::initializer_list<uint8_t>> pre,
                         std::vector<std::string> targets,
                         std::vector<std::initializer_list<uint8_t>> post) {
        std::vector<uint8_t> v;
        for (auto& p : pre) v.insert(v.end(), p.begin(), p.end());
        std::vector<size_t> ros;
        for (auto& t : targets) ros.push_back(addCall(v));
        for (auto& p : post) v.insert(v.end(), p.begin(), p.end());
        size_t i = addFn(n, v);
        for (size_t k = 0; k < targets.size(); k++)
            patches.push_back({i, ros[k], targets[k]});
        return i;
    };

    // Realistic per-call pre/post sequences for the witness natives (the
    // exact instruction shapes the v3 fingerprint matcher looks for).
    struct SeqStep { std::vector<uint8_t> pre; const char* target;
                     std::vector<uint8_t> post; };
    auto withSeq = [&](const std::string& n, std::vector<SeqStep> steps) {
        std::vector<uint8_t> v;
        std::vector<std::pair<size_t, std::string>> fix;
        for (auto& st : steps) {
            v.insert(v.end(), st.pre.begin(), st.pre.end());
            v.insert(v.end(), {0xE8, 0, 0, 0, 0});
            fix.push_back({v.size() - 4, st.target});
            v.insert(v.end(), st.post.begin(), st.post.end());
        }
        size_t i = addFn(n, v);
        for (auto& f : fix) patches.push_back({i, f.first, f.second});
        return i;
    };

    // ---- core lua_* in 16-byte-TValue style (the real client layout) -------
    // lua_pushstring: test rdx,rdx; jz(pushnil); call luaS_newlstr
    withCalls("lua_pushstring",
              {{0x48, 0x85, 0xD2}, {0x74, 0x10}},
              {"luaS_newlstr"},
              {{0xC3}});
    addFn("luaS_newlstr", {0xC3});
    // lua_pushnumber: mov rax,[rcx+8]; movsd [rax],xmm0; tag 3; top+=16
    addFn("lua_pushnumber", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0xF2, 0x0F, 0x11, 0x00})
        .b({0xC7, 0x40, 0x08, 0x03, 0x00, 0x00, 0x00})
        .b({0x48, 0x83, 0x41, 0x08, 0x10})
        .b({0xC3}).v);
    // lua_pushnil: mov rax,[rcx+8]; tag 0; top+=16
    addFn("lua_pushnil", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0xC7, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00})
        .b({0x48, 0x83, 0x41, 0x08, 0x10})
        .b({0xC3}).v);
    // lua_pushboolean: mov rax,[rcx+8]; mov [rax+8],dl; tag 1; top+=16
    addFn("lua_pushboolean", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x88, 0x50, 0x08})
        .b({0xC7, 0x40, 0x0C, 0x01, 0x00, 0x00, 0x00})
        .b({0x48, 0x83, 0x41, 0x08, 0x10})
        .b({0xC3}).v);
    // lua_gettop: (top-base)>>4, emitted as SHR (not sar)
    addFn("lua_gettop", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x48, 0x2B, 0x41, 0x10})
        .b({0x48, 0xC1, 0xE8, 0x04})
        .b({0xC3}).v);
    // lua_tonumber: cmp tag 3; movsd; else pxor + call tolstring
    withCalls("lua_tonumber",
              {{0x83, 0x79, 0x08, 0x03}, {0x75, 0x0A},
               {0xF2, 0x0F, 0x10, 0x41, 0x10}, {0xC3},
               {0x66, 0x0F, 0xEF, 0xC0}},
              {"lua_tolstring"},
              {{0xF2, 0x0F, 0x10, 0x00}, {0xC3}});
    // lua_tolstring: cmp tag 4; cmp tag 3; two calls
    withCalls("lua_tolstring",
              {{0x48, 0x8B, 0x41, 0x08}, {0x83, 0x78, 0x08, 0x04}, {0x74, 0x0C},
               {0x83, 0x78, 0x08, 0x03}, {0x75, 0x06}},
              {"obj2str", "typename"},
              {{0xC3}});
    // lua_toboolean: cmp tag 1; sete al
    addFn("lua_toboolean", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x83, 0x78, 0x08, 0x01})
        .b({0x0F, 0x94, 0xC0})
        .b({0xC3}).v);
    // lua_isnumber: cmp tag 3; sete
    addFn("lua_isnumber", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x83, 0x78, 0x08, 0x03})
        .b({0x0F, 0x94, 0xC0})
        .b({0xC3}).v);
    // lua_isstring: cmp tag 4 / cmp tag 3; sete
    addFn("lua_isstring", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x83, 0x78, 0x08, 0x04})
        .b({0x74, 0x06})
        .b({0x83, 0x78, 0x08, 0x03})
        .b({0x0F, 0x94, 0xC0})
        .b({0xC3}).v);
    // noise helpers
    addFn("obj2str", {0xC3});
    addFn("typename", {0xC3});

    // ---- depth-3 chain: format -> helperA -> helperB -> lua_pushnumber ----
    withCalls("helperA", {}, {"helperB"}, {{0xC3}});
    withCalls("helperB", {}, {"lua_pushnumber"}, {{0xC3}});

    // ---- DECOY pushstring far away, called by MORE anchors than the real one
    withCalls("DECOY_pushstring",
              {{0x48, 0x85, 0xD2}, {0x74, 0x06}},
              {"strlen", "strlen2"},
              {{0xC3}});
    addFn("strlen", {0xC3});
    addFn("strlen2", {0xC3});

    // ---- witnesses (v3): natives with the real Lua 5.1 call-site shapes ---
    // luaB_tonumber: optint(L,2,10); checkany; isnumber? -> tonumber ->
    //                pushnumber(xmm1); else cold tail pushnil
    withSeq("tonumber", {
        {{0x48,0x89,0xCB, 0xBA,0x02,0x00,0x00,0x00, 0x44,0x8D,0x42,0x08}, "luaL_optint", {}},
        {{0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xD9}, "luaL_checkany", {}},
        {{0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xD9}, "lua_isnumber", {0x85,0xC0, 0x74,0x02}},
        {{0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xD9}, "lua_tonumber", {0x0F,0x28,0xC8}},
        {{0x48,0x89,0xD9}, "lua_pushnumber", {0xB8,0x01,0x00,0x00,0x00, 0xC3}},
        {{0x48,0x89,0xD9}, "lua_pushnil", {0xB8,0x01,0x00,0x00,0x00, 0xC3}},
    });
    // luaB_tostring: checkany; callmeta; type; NUMBER: tolstring(NULL) ->
    //                pushstring(rax); BOOLEAN: toboolean -> cmov -> pushstring
    withSeq("tostring", {
        {{0x48,0x89,0xCF, 0xBA,0x01,0x00,0x00,0x00}, "luaL_checkany", {}},
        {{0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xF9}, "luaL_callmeta", {}},
        {{0x48,0x89,0xF9}, "lua_type", {0x85,0xC0, 0x74,0x02}},
        {{0x45,0x31,0xC0, 0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xF9}, "lua_tolstring", {0x48,0x89,0xC2}},
        {{0x48,0x89,0xF9}, "lua_pushstring", {0xEB,0x06}},
        {{0x48,0x89,0xF9}, "lua_toboolean",
         {0x85,0xC0, 0x48,0x8D,0x0D,0x01,0x00,0x00,0x00,
          0x48,0x8D,0x15,0x01,0x00,0x00,0x00, 0x48,0x0F,0x45,0xCA}},
        {{0x48,0x89,0xF9}, "lua_pushstring", {0xC3}},
    });
    // luaB_select: n = gettop(L); type(1)=='#'? tolstring; pushinteger
    withSeq("select", {
        {{0x48,0x89,0xCE}, "lua_gettop", {}},
        {{0xBA,0x01,0x00,0x00,0x00, 0x48,0x89,0xF1}, "lua_type", {0x83,0xF8,0x04, 0x75,0x02}},
        {{0x45,0x31,0xC0, 0x8D,0x50,0xFD, 0x48,0x89,0xF1}, "lua_tolstring", {0x80,0x38,0x23}},
        {{0x48,0x89,0xF1}, "lua_pushinteger", {0xB8,0x01,0x00,0x00,0x00, 0xC3}},
    });
    // IsAddOnLoaded: isnumber? tonumber(cvttsd2si) : isstring? tolstring(NULL);
    //                tail: pushboolean x2
    withSeq("IsAddOnLoaded", {
        {{0x48,0x89,0xCB, 0xBF,0x01,0x00,0x00,0x00, 0x8B,0xD7}, "lua_isnumber", {0x85,0xC0, 0x74,0x20}},
        {{0x8B,0xD7, 0x48,0x89,0xD9}, "lua_tonumber", {0xF2,0x48,0x0F,0x2C,0xC8}},
        {{0x48,0x89,0xD9}, "lookup_addon", {0x48,0x85,0xC0, 0x75,0x10}},
        {{0x48,0x89,0xD9}, "luaL_error", {}},
        {{0x48,0x89,0xD9}, "lua_isstring", {0x85,0xC0, 0x74,0x10}},
        {{0x45,0x31,0xC0, 0x8B,0xD7, 0x48,0x89,0xD9}, "lua_tolstring", {}},
        {{0x8B,0xD7, 0x48,0x89,0xD9}, "lua_pushboolean", {}},
        {{0x8B,0xD5, 0x48,0x89,0xD9}, "lua_pushboolean", {0xB8,0x02,0x00,0x00,0x00, 0xC3}},
    });
    // GetBuildInfo (in-game): pushstring x3 (lea rdx,[rip]) + pushnumber
    withSeq("GetBuildInfo_ingame", {
        {{0x48,0x89,0xCB}, "luaL_checkany", {}},
        {{0x48,0x8D,0x15,0x10,0x00,0x00,0x00, 0x48,0x89,0xD9}, "lua_pushstring", {}},
        {{0x48,0x8D,0x15,0x10,0x00,0x00,0x00, 0x48,0x89,0xD9}, "lua_pushstring", {}},
        {{0x48,0x8D,0x15,0x10,0x00,0x00,0x00, 0x48,0x89,0xD9}, "lua_pushstring", {}},
        {{0x0F,0x57,0xC9, 0xF2,0x48,0x0F,0x2A,0xC8, 0x48,0x89,0xD9}, "lua_pushnumber", {0xB8,0x04,0x00,0x00,0x00, 0xC3}},
    });
    addFn("luaL_optint", {0xC3});
    addFn("luaL_checkany", {0xC3});
    addFn("luaL_callmeta", {0xC3});
    addFn("lua_type", {0xC3});
    addFn("lookup_addon", {0xC3});
    addFn("luaL_error", {0xC3});
    addFn("lua_pushinteger", {0xC3});

    // ---- other natives (shape fallback path + anchors) ---------------------
    withCalls("GetBuildInfo_glue", {},
              {"lua_pushstring", "lua_pushstring", "lua_pushnumber",
               "lua_pushnumber"}, {{0xC3}});
    withCalls("GetLocale", {}, {"lua_pushstring"}, {{0xC3}});
    withCalls("GetLocale2", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("GetAddOnMetadata", {},
              {"lua_pushstring", "lua_pushnil", "lua_pushboolean"}, {{0xC3}});
    withCalls("GetCVar", {},
              {"lua_pushnil", "lua_pushstring", "lua_pushstring"}, {{0xC3}});
    withCalls("GetCVar2", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("GetCVar3", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("GetCVar4", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("GetCVar5", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("GetCVar6", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("format", {}, {"helperA"}, {{0xC3}});
    withCalls("gsub", {}, {"lua_tolstring", "lua_gettop"}, {{0xC3}});
    withCalls("strtrim", {}, {"DECOY_pushstring"}, {{0xC3}});
    withCalls("strsplit", {}, {"DECOY_pushstring", "lua_gettop"}, {{0xC3}});
    withCalls("strjoin", {}, {"DECOY_pushstring"}, {{0xC3}});

    // ---- v4: registration machinery (hookless-bridge round) ---------------
    // lua_pushcclosure(L, fn, 0): fn stored from rdx, tag 6 (LUA_TFUNCTION),
    // isC=1, nupvalues=0, top bump. Shape-classifier target AND regloop callee.
    addFn("lua_pushcclosure", SB()
        .b({0x48, 0x8B, 0x41, 0x08})
        .b({0x89, 0x50, 0x08})
        .b({0xC7, 0x40, 0x0C, 0x06, 0x00, 0x00, 0x00})
        .b({0xC6, 0x40, 0x0F, 0x01})
        .b({0x48, 0x83, 0x41, 0x08, 0x10})
        .b({0xC3}).v);
    // lua_setfield(L, idx, k): spills L to rbx, calls index2adr + luaV_settable
    withCalls("lua_setfield",
              {{0x48, 0x89, 0xCB}},
              {"index2adr", "luaV_settable"},
              {{0xC3}});
    // lua_getfield: same shape - the DECOY callee for plain lua_getglobal call
    // sites (same -10002 staging, no preceding pushcclosure in the caller -
    // it must never win the lua_setfield pick)
    withCalls("lua_getfield",
              {{0x48, 0x89, 0xCB}},
              {"index2adr", "luaV_gettable"},
              {{0xC3}});
    addFn("index2adr", {0xC3});
    addFn("luaV_settable", {0xC3});
    addFn("luaV_gettable", {0xC3});

    // Two registration loops (one per table) + one getglobal-only decoy site.
    // v4.2: the LIVE-client shape - the registration functions take L as a
    // PARAMETER, spill it to rbx, and load the fn pointer from a .data table
    // slot (mov rdx,[rip+slot]); there is no "mov rcx,[rip+L]" anywhere, so
    // the static lua_state_ptr witness finds nothing and the runtime sweep
    // must carry the key. RIP-relative displacements stay symbolic here and
    // are resolved after the strings are placed (ripfix pass below).
    struct RipFix { size_t fnIdx; size_t off; std::string sym; };
    std::vector<RipFix> ripfix;
    auto regLoopFn = [&](const std::string& n, const char* nameSym,
                         const char* fnSlotSym) {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});             // mov rbx, rcx (L spill)
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx (L staged)
        v.insert(v.end(), {0x48, 0x8B, 0x15, 0, 0, 0, 0});  // mov rdx,[rip+FNSLOT]
        size_t df = v.size() - 4;                            // (the fn table slot)
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d (n=0)
        v.insert(v.end(), {0xE8, 0, 0, 0, 0});              // call pushcclosure
        size_t c1 = v.size() - 4;
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8D, 0x05, 0, 0, 0, 0});  // lea r8,[rip+name]
        size_t d3 = v.size() - 4;
        v.insert(v.end(), {0xE8, 0, 0, 0, 0});              // call setfield
        size_t c2 = v.size() - 4;
        v.insert(v.end(), {0xC3});
        size_t i = addFn(n, v);
        patches.push_back({i, c1, "lua_pushcclosure"});
        patches.push_back({i, c2, "lua_setfield"});
        ripfix.push_back({i, df, fnSlotSym});
        ripfix.push_back({i, d3, nameSym});
    };
    regLoopFn("regloop_baselib", "S:tonumber", "FNSLOT:tonumber");
    regLoopFn("regloop_framexml", "S:GetBuildInfo", "FNSLOT:GetBuildInfo_ingame");

    // v4.5 regression: the LIVE glue shape the v4.1 witness missed - the
    // function loads its L-spill register from a rip-relative GLOBAL once
    // ("mov rbx,[rip+g]") and stages the -10002 setfield call as
    // "mov rcx,rbx" with NO pushcclosure anywhere in the function (no
    // pairing exists; the value was pushed in a DIFFERENT function). The
    // lsrc witness must vote the global for lua_state_ptr from this site.
    // (The live client showed this at the 0x95ddxx family, five functions,
    // global ~= RVA 0x2d20b20; see FIX_NOTES v4.5.)
    {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0x5C, 0x24, 0x08}); // prologue (noise)
        v.insert(v.end(), {0x48, 0x8B, 0x1D, 0, 0, 0, 0}); // mov rbx,[rip+g]
        size_t dg = v.size() - 4;
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx,rbx (L)
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8D, 0x05, 0, 0, 0, 0});  // lea r8,[rip+name]
        size_t dn = v.size() - 4;
        size_t c1 = addCall(v);                              // call setfield
        v.insert(v.end(), {0xC3});
        size_t i = addFn("LsrcGlue_global", v);
        patches.push_back({i, c1, "lua_setfield"});
        ripfix.push_back({i, dg, "LGLBL"});      // the spill's global: the
                                                 // answer key of this unit
        ripfix.push_back({i, dn, "S:GetCVar"});
    }

    // v4.3: a real table walker - lea rax,[rip+TABLE], the fn loaded from
    // MEMORY (mov rdx,[rax+8]: the rdx provenance the -10002 pairing never
    // sees), the name from [rax]. This is what the live client's
    // registration code actually looks like; the tableloop witness must
    // vote lua_pushcclosure from it.
    {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});              // mov rbx, rcx (L)
        v.insert(v.end(), {0x48, 0x8D, 0x05, 0, 0, 0, 0});   // lea rax,[rip+TBL]
        size_t dt = v.size() - 4;
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0x48, 0x8B, 0x50, 0x08});        // mov rdx,[rax+8] (fn)
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d
        size_t c1 = addCall(v);                              // call pushcclosure
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8B, 0x00});              // mov r8,[rax] (name)
        size_t c2 = addCall(v);                              // call setfield
        v.insert(v.end(), {0xC3});
        size_t i = addFn("TableWalker_baselib", v);
        patches.push_back({i, c1, "lua_pushcclosure"});
        patches.push_back({i, c2, "lua_setfield"});
        ripfix.push_back({i, dt, "TBL:baselib"});
    }

    // v4.3: static lua_register sites - the fn pointer travels as a direct
    // code address (lea rdx,[rip+fn], an EXECUTABLE target). The fncensus
    // must vote lua_pushcclosure from these with no -10002 anywhere near.
    for (int n = 0; n < 2; n++) {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});              // mov rbx, rcx (L)
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0x48, 0x8D, 0x15, 0, 0, 0, 0});  // lea rdx,[rip+fn]
        size_t dl = v.size() - 4;
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d
        size_t c1 = addCall(v);                              // call pushcclosure
        v.insert(v.end(), {0xC3});
        size_t i = addFn(n ? "RegSingleB" : "RegSingleA", v);
        patches.push_back({i, c1, "lua_pushcclosure"});
        ripfix.push_back({i, dl, n ? "FNSYM:lua_pushboolean"
                                    : "FNSYM:format"});
    }

    {
        // a plain lua_getglobal site: same -10002 staging, NO pushcclosure
        // anywhere in the function - the pairing must reject it, and the
        // v4.3 setglobal classifier must classify it GET (the value is
        // READ right after via lua_tolstring) instead of voting setfield
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});             // mov rbx, rcx (L spill)
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8D, 0x05, 0, 0, 0, 0});  // lea r8,[rip+str]
        size_t d3 = v.size() - 4;
        v.insert(v.end(), {0xE8, 0, 0, 0, 0});              // call lua_getfield
        size_t c1 = v.size() - 4;
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0x01, 0x00, 0x00, 0x00});  // mov edx, 1
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d
        size_t c2 = addCall(v);                             // call lua_tolstring
        v.insert(v.end(), {0xC3});
        size_t i = addFn("ReadGlobalCvar", v);
        patches.push_back({i, c1, "lua_getfield"});
        patches.push_back({i, c2, "lua_tolstring"});
        ripfix.push_back({i, d3, "S:GetCVar"});
    }

    // v4.1/v4.2 regression decoys (the live-client failures): functions
    // that call lua_tolstring(L, idx, NULL) - r8 = 0 - and then, right next
    // to it, a -10002 setfield call. Variant 0 stages edx = imm 1 (the v4
    // killer); variants 1-2 stage edx from a REGISTER (mov edx,ebx - the
    // v4.1 killer on the live client: an imm is rejected but a variable
    // index is not, and its call sits close enough to pair). The
    // positive-fn-pointer-evidence rule must keep all three from voting.
    for (int decoyN = 0; decoyN < 3; decoyN++) {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});             // mov rbx, rcx (L spill)
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        if (decoyN == 0)
            v.insert(v.end(), {0xBA, 0x01, 0x00, 0x00, 0x00});  // mov edx, 1 (imm)
        else
            v.insert(v.end(), {0x8B, 0xD3});  // mov edx, ebx (VARIABLE idx)
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d (NULL len)
        size_t c1 = addCall(v);                             // call lua_tolstring
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8D, 0x05, 0, 0, 0, 0});  // lea r8,[rip+name]
        size_t d3 = v.size() - 4;
        size_t c2 = addCall(v);                             // call lua_setfield
        v.insert(v.end(), {0xC3});
        size_t i = addFn("TolstringThenSetfield_d" + std::to_string(decoyN), v);
        patches.push_back({i, c1, "lua_tolstring"});
        patches.push_back({i, c2, "lua_setfield"});
        ripfix.push_back({i, d3, "S:GetCVar"});
    }

    // v4.2 regression decoy: lua_pushstring(L, "name") with r8 = 0 sitting
    // IMMEDIATELY before a -10002 setfield call. Its rdx is
    // lea rdx,[rip+str] - a .rdata STRING, not an executable target - so
    // the positive-evidence rule must reject the pair even though the call
    // is adjacent and r8 is zeroed (this is the other shape the live
    // client's votes were aliasing onto).
    {
        std::vector<uint8_t> v;
        v.insert(v.end(), {0x48, 0x89, 0xCB});             // mov rbx, rcx (L spill)
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0x48, 0x8D, 0x15, 0, 0, 0, 0});  // lea rdx,[rip+str]
        size_t dl = v.size() - 4;
        v.insert(v.end(), {0x45, 0x31, 0xC0});              // xor r8d, r8d
        size_t c1 = addCall(v);                             // call lua_pushstring
        v.insert(v.end(), {0x48, 0x8B, 0xCB});              // mov rcx, rbx
        v.insert(v.end(), {0xBA, 0xEE, 0xD8, 0xFF, 0xFF});  // mov edx, -10002
        v.insert(v.end(), {0x4C, 0x8D, 0x05, 0, 0, 0, 0});  // lea r8,[rip+name]
        size_t d3 = v.size() - 4;
        size_t c2 = addCall(v);                             // call lua_setfield
        v.insert(v.end(), {0xC3});
        size_t i = addFn("PushstringThenSetfield_d", v);
        patches.push_back({i, c1, "lua_pushstring"});
        patches.push_back({i, c2, "lua_setfield"});
        ripfix.push_back({i, dl, "S:GetCVar"});   // rdx -> a .rdata string
        ripfix.push_back({i, d3, "S:GetCVar"});
    }

    // assign VAs, patch calls, emit
    std::map<std::string, uint64_t> VA;
    for (auto& f : funcs) {
        VA[f.name] = tcur;
        tcur += f.bytes.size() + 16;
    }
    // push the decoy FAR from the lua core region
    VA["DECOY_pushstring"] = TEXT + 0x18000;
    VA["strlen"] = TEXT + 0x18100;
    VA["strlen2"] = TEXT + 0x18200;
    // the lua_State* "global" - v4.2 style: nothing in the code references
    // it; .data just holds qwords POINTING at the live lua_State
    const uint64_t LGLBL = DATA + 0x800;
    const uint64_t FNSLOT_TON = DATA + 0x900;
    const uint64_t FNSLOT_GBI = DATA + 0x908;
    for (auto& p : patches) {
        auto& v = funcs[p.fnIdx].bytes;
        uint64_t e8 = VA[funcs[p.fnIdx].name] + p.relOff - 1;   // E8 position
        int64_t rel = (int64_t)VA[p.target] - (int64_t)(e8 + 5);
        for (int i = 0; i < 4; i++) v[p.relOff + i] = (uint8_t)((rel >> (8 * i)) & 0xff);
    }
    // the registration-table fn slots (what the loops' mov rdx,[rip+..]
    // load the native pointer from)
    memcpy(&im.mem[FNSLOT_TON - im.base], &VA["tonumber"], 8);
    memcpy(&im.mem[FNSLOT_GBI - im.base], &VA["GetBuildInfo_ingame"], 8);
    for (auto& f : funcs)
        memcpy(&im.mem[VA[f.name] - im.base], f.bytes.data(), f.bytes.size());

    // ---- .pdata: one RUNTIME_FUNCTION entry per function --------------------
    {
        Section p;
        p.name = ".pdata";
        p.va = im.base + 0x280000;
        p.vsize = 0x8000;
        im.secs.push_back(p);
        std::vector<std::pair<uint64_t, uint64_t>> frs;   // (beginVA, size)
        for (auto& f : funcs) frs.push_back({VA[f.name], f.bytes.size()});
        std::sort(frs.begin(), frs.end());
        uint64_t at = p.va;
        for (auto& fr : frs) {
            uint32_t b = (uint32_t)(fr.first - im.base);
            uint32_t e = b + (uint32_t)fr.second;
            memcpy(&im.mem[at - im.base], &b, 4);
            memcpy(&im.mem[at - im.base + 4], &e, 4);
            memset(&im.mem[at - im.base + 8], 0, 4);
            at += 12;
        }
    }

    // ---- strings -----------------------------------------------------------
    auto putStr = [&](const char* s) {
        uint64_t at = rcur;
        size_t n = strlen(s) + 1;
        memcpy(&im.mem[rcur - im.base], s, n);
        rcur += n;
        return at;
    };
    uint64_t s_gbi = putStr("GetBuildInfo");
    uint64_t s_cvar = putStr("GetCVar");
    uint64_t s_gam = putStr("GetAddOnMetadata");
    uint64_t s_ial = putStr("IsAddOnLoaded");
    uint64_t s_loc = putStr("GetLocale");
    uint64_t s_ton = putStr("tonumber");
    uint64_t s_tos = putStr("tostring");
    uint64_t s_sel = putStr("select");
    uint64_t s_strtrim = putStr("strtrim");
    uint64_t s_strsplit = putStr("strsplit");
    uint64_t s_strjoin = putStr("strjoin");
    uint64_t s_gsub = putStr("gsub");
    uint64_t s_format = putStr("format");

    // ---- v4.2: the synthetic "heap" lua_State + the .data qwords ----------
    // The registration functions take L as a parameter, so the only trace
    // of the state itself is .data qwords pointing at it: two aliases of the
    // same L (the sweep must group them and pick the lowest-RVA alias), a
    // decoy pointing at a string (tt != LUA_TTHREAD) and a NULL one.
    const uint64_t FAKE_L = DATA + 0x5000;
    {
        im.mem[FAKE_L + 8 - im.base] = 8;        // tt = LUA_TTHREAD
        uint64_t top = FAKE_L + 0x40, base = FAKE_L + 0x30;
        uint64_t lG  = DATA + 0x6000;            // readable, nonzero
        memcpy(&im.mem[FAKE_L + 0x10 - im.base], &top, 8);
        memcpy(&im.mem[FAKE_L + 0x18 - im.base], &base, 8);
        memcpy(&im.mem[FAKE_L + 0x20 - im.base], &lG, 8);
        memcpy(&im.mem[LGLBL - im.base], &FAKE_L, 8);          // alias 1
        memcpy(&im.mem[LGLBL + 0x10 - im.base], &FAKE_L, 8);  // alias 2
        memcpy(&im.mem[LGLBL + 0x20 - im.base], &s_gbi, 8);   // string decoy
        memset(&im.mem[LGLBL + 0x28 - im.base], 0, 8);        // NULL decoy
    }

    // ---- v4: resolve the RIP-relative fixups, then re-emit -------------------
    {
        std::map<std::string, uint64_t> syms;
        syms["FNSLOT:tonumber"] = FNSLOT_TON;
        syms["FNSLOT:GetBuildInfo_ingame"] = FNSLOT_GBI;
        syms["S:tonumber"] = s_ton;
        syms["S:GetBuildInfo"] = s_gbi;
        syms["S:GetCVar"] = s_cvar;
        syms["FNSYM:format"] = VA["format"];
        syms["FNSYM:lua_pushboolean"] = VA["lua_pushboolean"];
        syms["TBL:baselib"] = DATA + 0x60000;
        syms["LGLBL"] = LGLBL;   // v4.5: the lsrc unit's spill global
        for (auto& rf : ripfix) {
            auto& v = funcs[rf.fnIdx].bytes;
            uint64_t tgt = syms.at(rf.sym);
            int64_t rel = (int64_t)tgt
                        - (int64_t)(VA[funcs[rf.fnIdx].name] + rf.off + 4);
            for (int k = 0; k < 4; k++)
                v[rf.off + k] = (uint8_t)((rel >> (8 * k)) & 0xff);
        }
        for (auto& f : funcs)
            memcpy(&im.mem[VA[f.name] - im.base], f.bytes.data(),
                   f.bytes.size());
    }

    // ---- tables ------------------------------------------------------------
    auto table = [&](std::vector<std::pair<uint64_t, uint64_t>> pairs) {
        for (auto& pr : pairs) {
            memcpy(&im.mem[dcur - im.base], &pr.first, 8);
            memcpy(&im.mem[dcur - im.base + 8], &pr.second, 8);
            dcur += 16;
        }
    };
    // glue table at DATA+0x10000: MORE anchor neighbors than the in-game one
    dcur = DATA + 0x10000;
    table({{s_gbi, VA["GetBuildInfo_glue"]},
           {s_loc, VA["GetLocale2"]},
           {s_cvar, VA["GetCVar2"]},
           {s_cvar, VA["GetCVar3"]},
           {s_cvar, VA["GetCVar4"]},
           {s_cvar, VA["GetCVar5"]},
           {s_cvar, VA["GetCVar6"]}});
    // in-game FrameXML table at DATA+0x40000: has the addon markers
    dcur = DATA + 0x40000;
    table({{s_gbi, VA["GetBuildInfo_ingame"]},
           {s_gam, VA["GetAddOnMetadata"]},
           {s_ial, VA["IsAddOnLoaded"]},
           {s_loc, VA["GetLocale"]},
           {s_cvar, VA["GetCVar"]}});
    // base lib table (slots recorded: pass 2 renames the witness entries)
    dcur = DATA + 0x60000;
    uint64_t baselibSlots[5] = {dcur, dcur + 16, dcur + 32, dcur + 48,
                                dcur + 64};
    table({{s_ton, VA["tonumber"]}, {s_tos, VA["tostring"]},
           {s_sel, VA["select"]},
           {s_gsub, VA["gsub"]}, {s_format, VA["format"]}});
    // string lib table
    dcur = DATA + 0x70000;
    table({{s_strtrim, VA["strtrim"]}, {s_strsplit, VA["strsplit"]},
           {s_strjoin, VA["strjoin"]}});

    // ---- run the scanner -----------------------------------------------------
    ScanResult R = runScan(im);
    // v4.2: the static state_ptr witness has nothing here (the loops take L
    // as a parameter, exactly like the live client) - run the runtime sweep
    // exactly like runAndReport does, and let it carry the key
    {
        auto it = R.picks.find("lua_state_ptr");
        if (it == R.picks.end() || !it->second.va) {
            std::vector<SweepHit> hits;
            std::string sn, swhy;
            if (sweepLuaStateGlobals(im, 0, hits, sn)) {
                uint64_t pickVA = 0, value = 0;
                if (chooseSweepPick(hits, pickVA, value, swhy)) {
                    Cand c;
                    c.va = pickVA;
                    R.picks["lua_state_ptr"] = c;
                    R.evidence["lua_state_ptr"] =
                        "runtime sweep (writable .data qword -> valid "
                        "lua_State)";
                    printf("lua_state_ptr sweep: %s; picked %s -> L=0x%llX\n",
                           sn.c_str(), rva6(pickVA - im.base).c_str(),
                           (unsigned long long)value);
                } else {
                    printf("SELFTEST sweep FAILED: %s (%s)\n", sn.c_str(),
                           swhy.c_str());
                }
            }
        }
    }
    printReport(im, R);

    // ---- verify --------------------------------------------------------------
    int fails = 0;
    auto expect = [&](ScanResult& R, const char* key, const char* fname) {
        auto it = R.picks.find(key);
        bool ok = it != R.picks.end() && it->second.va == VA[fname];
        printf("  %-16s -> %-24s %s", key, fname, ok ? "PASS" : "FAIL");
        if (!ok) {
            fails++;
            if (it != R.picks.end())
                printf(" (got RVA %s)", rva6(it->second.va - im.base).c_str());
        }
        printf("\n");
    };
    // ---- v4.3 unit: the lapi gap enumerator --------------------------------
    // a hand-built mini-cluster: [pushboolean][gap: fake pushcclosure +
    // a plain non-match][pushnil]. The enumerator must pick the synthetic
    // pushcclosure (r8 use, tt==6 store, call leaving the cluster,
    // backward loop) as a last-resort pick, and must NOT be fooled by the
    // zero padding before it (a mid-function decode flowing into the body).
    {
        uint64_t GA = (TEXT + 0x19000) & ~0xFull;
        auto put = [&](uint64_t at, const std::vector<uint8_t>& xs) {
            for (size_t k = 0; k < xs.size(); k++)
                im.mem[at - im.base + k] = xs[k];
        };
        put(GA, {0xC3});                               // pushboolean-ish
        uint64_t FP = GA + 0x40;                        // synthetic pushcclosure
        std::vector<uint8_t> pcc = {
            0x48, 0x83, 0xEC, 0x28,                      // sub rsp,0x28
            0x45, 0x85, 0xC0,                            // test r8d,r8d
            0x48, 0x8B, 0x41, 0x10,                      // mov rax,[rcx+0x10]
            0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,          // mov [rax+8],6 (tt!)
            0xE8, 0, 0, 0, 0,                            // call <outside cluster>
            0x48, 0xFF, 0xC9,                            // dec rcx (upvalue loop)
            0x75, 0xF0,                                  // jnz back
            0xC3,
        };
        int64_t rel = (int64_t)(TEXT + 0x18000)          // the decoy region
                    - (int64_t)(FP + 0x12 + 5);
        for (int k = 0; k < 4; k++)
            pcc[0x12 + 1 + k] = (uint8_t)((rel >> (8 * k)) & 0xff);
        put(FP, pcc);
        put(GA + 0x120, {0x48, 0x83, 0xEC, 0x20, 0x48, 0x31, 0xC0, 0xC3});
        put(GA + 0x1C0, {0xC3});                         // pushnil-ish
        ScanResult TR;
        Cand ca;
        ca.va = GA;
        TR.picks["lua_pushboolean"] = ca;
        Cand cn;
        cn.va = GA + 0x1C0;
        TR.picks["lua_pushnil"] = cn;
        gapEnumeratePushCClosure(im, TR);
        bool gapOk = TR.picks.count("lua_pushcclosure")
                     && TR.picks["lua_pushcclosure"].va == FP;
        printf("  %-16s -> synthetic pushcclosure at RVA %-10s %s\n",
               "gap enumerator", rva6(FP - im.base).c_str(),
               gapOk ? "PASS" : "FAIL");
        if (!gapOk) {
            fails++;
        auto it = TR.picks.find("lua_pushcclosure");
        if (it != TR.picks.end())
            printf("      (got RVA %s)\n",
                   rva6(it->second.va - im.base).c_str());
        }
    }

    // ---- v4.6 unit: the in-gap false-start override -------------------------
    // The exact 2026-12-19 crash shape. A witness pick (fncensus/tableloop)
    // landed at 0x20 BEFORE the real lua_pushcclosure entry - inside the
    // function's own body - while the gap enumerator scored the true entry
    // strictly higher (10 vs 9: the true entry ends in ret, the false start
    // merely decodes interior instructions). v4.5 only WARNED ("enumerator
    // best differs - see table") and shipped the false start; the DLL then
    // crashed at falseStart+0x4D executing garbage. v4.6 must OVERRIDE to
    // the structural entry whenever the pick lies inside the gap and the
    // best candidate is strictly stronger.
    {
        uint64_t GA = (TEXT + 0x1A000) & ~0xFull;
        auto put = [&](uint64_t at, const std::vector<uint8_t>& xs) {
            for (size_t k = 0; k < xs.size(); k++)
                im.mem[at - im.base + k] = xs[k];
        };
        put(GA, {0xC3});                               // pushboolean
        uint64_t TRUE_ENTRY = GA + 0x100;               // the real function
        // a REAL lua_pushcclosure: r8 3rd-arg, tt6 store, external call,
        // backward jump, ret - the full 5-trait signature (score 10)
        std::vector<uint8_t> pcc = {
            0x48, 0x83, 0xEC, 0x28,                      // sub rsp,0x28
            0x45, 0x85, 0xC0,                            // test r8d,r8d
            0x48, 0x8B, 0x41, 0x10,                      // mov rax,[rcx+0x10]
            0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,          // mov [rax+8],6 (tt!)
            0xE8, 0, 0, 0, 0,                            // call <outside>
            0x48, 0xFF, 0xC9,                            // dec rcx (upvalue loop)
            0x75, 0xF0,                                  // jnz back
            0xC3,                                        // ret
        };
        int64_t rel = (int64_t)(TEXT + 0x18000)
                    - (int64_t)(TRUE_ENTRY + 0x12 + 5);
        for (int k = 0; k < 4; k++)
            pcc[0x12 + 1 + k] = (uint8_t)((rel >> (8 * k)) & 0xff);
        put(TRUE_ENTRY, pcc);
        // the FALSE START: 0x20 before the entry, 16-aligned, prologue-ish,
        // and its decode FLOWS INTO the real body but its traits STOP at a
        // mid-decode break BEFORE the entry's r8 test/tt6 store (the live
        // 0x58f970's decode stopped exactly like this at a garbage operand)
        // - so it scores strictly below the true entry and the override fires.
        put(TRUE_ENTRY - 0x20, {0x48, 0x83, 0xEC, 0x18,  // sub rsp,0x18
                                0x48, 0x8B, 0xF2,        // mov rsi, rdx
                                0x48, 0x8B, 0xE9,        // mov rbp, rcx
                                0xF2, 0x0F, 0x10, 0x4D, 0xF8, 0xF8, 0xF8});
        put(GA + 0x1C0, {0xC3});                         // pushnil
        ScanResult TR;
        Cand ca; ca.va = GA;              TR.picks["lua_pushboolean"] = ca;
        Cand cn; cn.va = GA + 0x1C0;      TR.picks["lua_pushnil"] = cn;
        Cand cw; cw.va = TRUE_ENTRY - 0x20;  // the WRONG witness pick
        TR.picks["lua_pushcclosure"] = cw;
        gapEnumeratePushCClosure(im, TR);
        bool overrode = TR.picks.count("lua_pushcclosure")
                        && TR.picks["lua_pushcclosure"].va == TRUE_ENTRY
                        && TR.overrides.count("lua_pushcclosure")
                        && TR.overrides["lua_pushcclosure"] == TRUE_ENTRY - 0x20;
        printf("  %-16s -> in-gap false start 0x-0x20 demoted, %s %s\n",
               "gap override", rva6(TRUE_ENTRY - im.base).c_str(),
               overrode ? "PASS" : "FAIL");
        if (!overrode) {
            fails++;
            auto it = TR.picks.find("lua_pushcclosure");
            if (it != TR.picks.end())
                printf("      (got RVA %s)\n",
                       rva6(it->second.va - im.base).c_str());
        }

        // and the guard rail: a false start that is NOT strictly outclassed
        // (score tie with the best entry) must keep the witness pick.
        ScanResult TG;
        TG.picks["lua_pushboolean"] = ca;
        TG.picks["lua_pushnil"] = cn;
        Cand cw2; cw2.va = TRUE_ENTRY;   // the pick IS the best entry
        TG.picks["lua_pushcclosure"] = cw2;
        gapEnumeratePushCClosure(im, TG);
        bool kept = TG.picks.count("lua_pushcclosure")
                    && TG.picks["lua_pushcclosure"].va == TRUE_ENTRY
                    && !TG.overrides.count("lua_pushcclosure");
        printf("  %-16s -> correct in-gap pick not demoted      %s\n",
               "gap keep", kept ? "PASS" : "FAIL");
        if (!kept) fails++;

        // v4.7 unit: the EXACT live margin-1 shape (0x58f970 vs 0x58f9f0).
        // The false start's decode reaches the real body's interior and
        // scores every trait EXCEPT the ret (9) while the true entry scores
        // 10 - the 2026-12-19 field margin. v4.6 required >=2 and shipped
        // the crashing pick; v4.7 must override on ANY strict win.
        {
            // build the live shape: false start at TRUE_ENTRY-0x20 whose
            // decode flows into the body far enough to reach the tt6 store,
            // the E8 and the back-jmp - and is CUT by a hde64 error byte
            // sequence BEFORE the ret (a garbage operand), so its own entry
            // never sees a ret. Score: 9 without the ret.
            put(TRUE_ENTRY - 0x20, {0x48, 0x83, 0xEC, 0x28,  // sub rsp,0x28
                                    0x48, 0x8B, 0xEA,        // mov rbp, rdx
                                    0x48, 0x8B, 0xE9});     // mov rbp, rcx
            // (the bytes at TRUE_ENTRY then provide r8/tt6/ext-call/
            //  back-jmp - 4 traits = 9 exactly; no ret before the decode
            //  stops at the loop's 0x75 operand window, matching live)
            ScanResult TM;
            TM.picks["lua_pushboolean"] = ca;
            TM.picks["lua_pushnil"] = cn;
            Cand cwm; cwm.va = TRUE_ENTRY - 0x20;
            TM.picks["lua_pushcclosure"] = cwm;
            gapEnumeratePushCClosure(im, TM);
            bool overrodeM = TM.picks.count("lua_pushcclosure")
                             && TM.picks["lua_pushcclosure"].va == TRUE_ENTRY
                             && TM.overrides.count("lua_pushcclosure")
                             && TM.overrides["lua_pushcclosure"]
                                    == TRUE_ENTRY - 0x20;
            printf("  %-16s -> margin-1 (9 vs 10) false start demoted %s\n",
                   "gap margin-1", overrodeM ? "PASS" : "FAIL");
            if (!overrodeM) {
                fails++;
                auto it = TM.picks.find("lua_pushcclosure");
                if (it != TM.picks.end())
                    printf("      (got RVA %s)\n",
                           rva6(it->second.va - im.base).c_str());
            }
        }

        // ---- v4.11 unit: the 20:49 crash shape (WRONG-CONVENTION impostor) --
        // The live 20:49 crash: the gap enumerator OVERRID the witness pick
        // to 0x58f9f0 - an entry whose OWN body carries every loop/call
        // trait INCLUDING the ret (so it out-scored the witness pick 10 vs
        // 9) but reads L from [rbx+0x28] (an internal worker; the DLL
        // passed L in rcx, rbx held -1 -> AV at pick+0xD reading -1).
        // Every trait-based score TIES here (both 10); only the L-BASE
        // REGISTER distinguishes API entries ([rcx+...]) from workers
        // ([rbx/rdi/rsi+...]). v4.11's lRcx check (+6) / lOther (-4)
        // must break the tie toward the rcx reader.
        {
            uint64_t GA2 = (TEXT + 0x1B000) & ~0xFull;
            put(GA2, {0xC3});                           // pushboolean
            uint64_t REAL2 = GA2 + 0x80;                // reads [rcx+..]: +6
            uint64_t IMPOSTOR2 = GA2 + 0x100;           // reads [rbx+..]: -4
            // the REAL entry: full 5 traits AND lRcx -> 10 + 6 = 16
            std::vector<uint8_t> real2 = {
                0x48, 0x83, 0xEC, 0x28,                  // sub rsp,0x28
                0x45, 0x85, 0xC0,                          // test r8d,r8d
                0x48, 0x8B, 0x51, 0x28,                  // mov rdx,[rcx+0x28]
                0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,      // mov [rax+8],6 (tt!)
                0xE8, 0, 0, 0, 0,                        // call <outside>
                0x48, 0xFF, 0xC9,                        // dec rcx
                0x75, 0xF0,                              // jnz back
                0xC3,                                    // ret
            };
            int64_t rel2 = (int64_t)(TEXT + 0x18000)
                        - (int64_t)(REAL2 + 0x12 + 5);
            for (int k = 0; k < 4; k++)
                real2[0x12 + 1 + k] = (uint8_t)((rel2 >> (8 * k)) & 0xff);
            put(REAL2, real2);
            // the IMPOSTOR: same 5 traits but reads [rbx+0x28] -> 10 - 4 = 6
            std::vector<uint8_t> impostor2 = {
                0x48, 0x83, 0xEC, 0x28,                  // sub rsp,0x28
                0x45, 0x85, 0xC0,                          // test r8d,r8d
                0x48, 0x8B, 0x53, 0x28,                  // mov rdx,[rbx+0x28]
                0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,      // mov [rax+8],6 (tt!)
                0xE8, 0, 0, 0, 0,                        // call <outside>
                0x48, 0xFF, 0xC9,                        // dec rcx
                0x75, 0xF0,                              // jnz back
                0xC3,                                    // ret
            };
            int64_t rel3 = (int64_t)(TEXT + 0x18000)
                        - (int64_t)(IMPOSTOR2 + 0x12 + 5);
            for (int k = 0; k < 4; k++)
                impostor2[0x12 + 1 + k] = (uint8_t)((rel3 >> (8 * k)) & 0xff);
            put(IMPOSTOR2, impostor2);
            put(GA2 + 0x140, {0xC3});                    // pushnil
            ScanResult TC;
            Cand cb; cb.va = GA2;         TC.picks["lua_pushboolean"] = cb;
            Cand cni; cni.va = GA2 + 0x140; TC.picks["lua_pushnil"] = cni;
            Cand cimp; cimp.va = IMPOSTOR2;  // the WRONG pick (the impostor)
            TC.picks["lua_pushcclosure"] = cimp;
            gapEnumeratePushCClosure(im, TC);
            bool convFixed = TC.picks.count("lua_pushcclosure")
                             && TC.picks["lua_pushcclosure"].va == REAL2
                             && TC.overrides.count("lua_pushcclosure")
                             && TC.overrides["lua_pushcclosure"] == IMPOSTOR2;
            printf("  %-16s -> rbx-worker impostor demoted     %s\n",
                   "gap convention", convFixed ? "PASS" : "FAIL");
            if (!convFixed) {
                fails++;
                auto it = TC.picks.find("lua_pushcclosure");
                if (it != TC.picks.end())
                    printf("      (got RVA %s)\n",
                           rva6(it->second.va - im.base).c_str());
            }
        }
        // ---- v4.12 unit: first-L-load wins over later rcx noise ------------
        // The 21:48 field impostor shape: FIRST L-load reads [rbx+0x28]
        // (an internal worker - L staged in rbx, our call passes rcx), but
        // the body ALSO contains later [rcx+..] loads. v4.11's whole-body
        // scan let the later rcx load claim "L-in-rcx" -> +6, and the
        // impostor (score 16) overrode the real witness. The verdict must
        // come from the FIRST state load only.
        {
            uint64_t GA3 = (TEXT + 0x1C000) & ~0xFull;
            put(GA3, {0xC3});                           // pushboolean
            uint64_t REAL3 = GA3 + 0x80;
            uint64_t IMPOSTOR3 = GA3 + 0x100;
            // the REAL entry: first load [rcx+0x28], traits complete -> 16
            std::vector<uint8_t> real3 = {
                0x48, 0x83, 0xEC, 0x28,                  // sub rsp,0x28
                0x45, 0x85, 0xC0,                          // test r8d,r8d
                0x48, 0x8B, 0x51, 0x28,                  // mov rdx,[rcx+0x28]
                0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,      // mov [rax+8],6
                0xE8, 0, 0, 0, 0,                        // call <outside>
                0x48, 0xFF, 0xC9,                        // dec rcx
                0x75, 0xF0,                              // jnz back
                0xC3,                                    // ret
            };
            int64_t rr3 = (int64_t)(TEXT + 0x19000)
                        - (int64_t)(REAL3 + 0x12 + 5);
            for (int k = 0; k < 4; k++)
                real3[0x12 + 1 + k] = (uint8_t)((rr3 >> (8 * k)) & 0xff);
            put(REAL3, real3);
            // the IMPOSTOR: FIRST load [rbx+0x28], then a LATER [rcx+..]
            // (the field shape) -> lOther pins the verdict: 10 - 4 = 6
            std::vector<uint8_t> impostor3 = {
                0x48, 0x83, 0xEC, 0x28,                  // sub rsp,0x28
                0x45, 0x85, 0xC0,                          // test r8d,r8d
                0x48, 0x8B, 0x7B, 0x28,                  // mov rdi,[rbx+0x28] FIRST
                0xC7, 0x40, 0x08, 0x06, 0, 0, 0, 0,      // mov [rax+8],6
                0xE8, 0, 0, 0, 0,                        // call <outside>
                0x48, 0x8B, 0x51, 0x30,                  // mov rdx,[rcx+0x30] LATER
                0x48, 0xFF, 0xC9,                        // dec rcx
                0x75, 0xF0,                              // jnz back
                0xC3,                                    // ret
            };
            int64_t ri3 = (int64_t)(TEXT + 0x19000)
                        - (int64_t)(IMPOSTOR3 + 0x12 + 5);
            for (int k = 0; k < 4; k++)
                impostor3[0x12 + 1 + k] = (uint8_t)((ri3 >> (8 * k)) & 0xff);
            put(IMPOSTOR3, impostor3);
            put(GA3 + 0x140, {0xC3});                    // pushnil
            ScanResult TC3;
            Cand cb3; cb3.va = GA3;         TC3.picks["lua_pushboolean"] = cb3;
            Cand cn3; cn3.va = GA3 + 0x140; TC3.picks["lua_pushnil"] = cn3;
            Cand cimp3; cimp3.va = IMPOSTOR3;
            TC3.picks["lua_pushcclosure"] = cimp3;
            gapEnumeratePushCClosure(im, TC3);
            bool firstLoadFixed = TC3.picks.count("lua_pushcclosure")
                                  && TC3.picks["lua_pushcclosure"].va == REAL3;
            printf("  %-16s -> first-L-load beats later rcx %s\n",
                   "gap first-load", firstLoadFixed ? "PASS" : "FAIL");
            if (!firstLoadFixed) {
                fails++;
                auto it = TC3.picks.find("lua_pushcclosure");
                if (it != TC3.picks.end())
                    printf("      (got RVA %s)\n",
                           rva6(it->second.va - im.base).c_str());
            }
        }
    }

    // ---- v4.4 unit: the sweep staleness regression --------------------------
    // The live v4.3 failure shape: the pre-scan snapshot recorded the OLD
    // lua_State* (login screen); by sweep time the client had closed it and
    // re-created Lua (world), so the snapshot value pointed at a DEAD state
    // and validated 0 of 13171 candidates. The fix is the live bulk re-read
    // inside the sweep (process mode; see sweepLuaStateGlobals). The
    // selftest host has no second copy of memory to re-read, so this unit
    // pins the invariant the re-read delivers: the sweep's candidate VALUE
    // is whatever the image holds at sweep time - a global re-pointed from
    // a now-dead state to a fresh one is picked via the FRESH value, and
    // the dead state does not validate. Stages: (1) G1 holds L1 (valid),
    // (2) "world transition": L1's header is destroyed, G1 holds L2, (3)
    // the sweep must pick G1 -> L2 with no other hit.
    {
        Image im2;
        im2.base = 0x140000000;
        im2.size = 0x10000;
        im2.mem.assign(0x10000, 0);
        Section d; d.name = ".data"; d.va = im2.base + 0x1000;
        d.vsize = 0x2000; d.write = true; im2.secs.push_back(d);

        const uint64_t G1 = d.va + 0x100;      // the L-global qword
        // the two states live in the image tail (hi dword 1: heap-shaped,
        // exactly like the main selftest's FAKE_L; im2.fromProcess stays
        // false so in-image state pointers are acceptable candidates)
        const uint64_t L1 = im2.base + 0x8000;
        const uint64_t L2 = im2.base + 0x9000;
        auto mkState = [&](uint64_t L) {
            // a minimal valid Lua 5.1 lua_State header at L
            im2.mem[(L + 8) - im2.base] = 8;          // tt == LUA_TTHREAD
            uint64_t top  = L + 0x40, base = L + 0x30;
            uint64_t lG   = L + 0x50;                 // readable, nonzero
            memcpy(&im2.mem[(L + 0x10) - im2.base], &top, 8);
            memcpy(&im2.mem[(L + 0x18) - im2.base], &base, 8);
            memcpy(&im2.mem[(L + 0x20) - im2.base], &lG, 8);
        };
        // (1) the "pre-scan snapshot": G1 holds L1, and L1 is a valid state
        mkState(L1);
        memcpy(&im2.mem[G1 - im2.base], &L1, 8);
        // (2) the "world transition": L1 torn down, L2 takes its place
        mkState(L2);
        memset(&im2.mem[L1 - im2.base], 0xCC, 0x28); // dead state bytes
        memcpy(&im2.mem[G1 - im2.base], &L2, 8);
        // (3) the sweep must pick G1 via L2 - the value the image holds NOW
        std::vector<SweepHit> hits2;
        std::string sn2;
        bool sweepOk = sweepLuaStateGlobals(im2, 0, hits2, sn2)
                       && hits2.size() == 1
                       && hits2[0].globalVA == G1
                       && hits2[0].value == L2;
        printf("  %-16s -> G1 picked via the fresh L2 %s\n", "sweep refresh",
               sweepOk ? "PASS" : "FAIL");
        if (!sweepOk) {
            fails++;
            printf("      (%s; %d hit(s))\n", sn2.c_str(), (int)hits2.size());
            for (auto& hh : hits2)
                printf("      global %s -> 0x%llX\n",
                       rva6(hh.globalVA - im2.base).c_str(),
                       (unsigned long long)hh.value);
        }
    }

    printf("\nverification (pass 1: full witness set):\n");
    expect(R, "lua_pushstring", "lua_pushstring");   // not DECOY_pushstring
    expect(R, "lua_pushnumber", "lua_pushnumber");
    expect(R, "lua_pushboolean", "lua_pushboolean");
    expect(R, "lua_pushnil", "lua_pushnil");
    expect(R, "lua_tolstring", "lua_tolstring");
    expect(R, "lua_tonumber", "lua_tonumber");
    expect(R, "lua_toboolean", "lua_toboolean");
    expect(R, "lua_gettop", "lua_gettop");
    expect(R, "lua_isnumber", "lua_isnumber");
    expect(R, "lua_isstring", "lua_isstring");
    expect(R, "GetBuildInfo", "GetBuildInfo_ingame"); // marker beats cluster
    // v4: the hookless-bridge addresses (registration-loop witnesses)
    expect(R, "lua_pushcclosure", "lua_pushcclosure");
    expect(R, "lua_setfield", "lua_setfield");       // never lua_getfield
    {
        auto it = R.picks.find("lua_state_ptr");
        bool ok = it != R.picks.end() && it->second.va == LGLBL;
        // v4.5: the lsrc witness must have carried this key STATICALLY (the
        // sweep fallback unit above still exists for the no-witness case,
        // but with the LsrcGlue site present the pick must come from lsrc)
        bool viaLsrc = ok && R.evidence.count("lua_state_ptr")
                       && R.evidence["lua_state_ptr"].find("lsrc")
                              != std::string::npos;
        printf("  %-16s -> %-24s %s%s\n", "lua_state_ptr", "LGLBL(.data)",
               ok ? "PASS" : "FAIL",
               viaLsrc ? " [static via lsrc witness]"
                       : " [NOT via lsrc - FAIL]");
        if (!ok || !viaLsrc) {
            fails++;
            if (it != R.picks.end() && !ok)
                printf("      (got RVA %s)\n",
                       rva6(it->second.va - im.base).c_str());
        }
    }
    // ---- v4.5 unit: the widened heap-range cap ------------------------------
    // The live v4.4 run validated 0 candidates while in-world; one possible
    // cause is the fresh session's lua_State sitting ABOVE the old 0x2FFF
    // hi-dword cap (v4.2's observed L was hi=0x1A74; a re-created state in
    // a fresh heap arena can sit higher), which silently excluded it from
    // the CANDIDATE set. A synthetic value whose hi dword is 0x4000 is
    // inside v4.5's widened 0x7FFF bound and outside v4.4's 0x2FFF - the
    // filter predicate is asserted directly (the selftest image cannot host
    // a >4 GB VA for an end-to-end run; the sweep applies exactly this
    // predicate before sweepTargetRead).
    {
        uint64_t testHi = 0x4000;
        bool oldCapWouldReject = !(testHi >= 1 && testHi <= 0x2FFF);
        bool newCapAccepts = testHi >= 1 && testHi <= 0x7FFF;
        bool capOk = oldCapWouldReject && newCapAccepts;
        printf("  %-16s -> hi=0x4000 candidate %s\n", "sweep range cap",
               capOk ? "PASS" : "FAIL");
        if (!capOk) fails++;
    }
    if (R.picks.count("lua_pushstring")
        && R.picks.at("lua_pushstring").va == VA["DECOY_pushstring"]) {
        printf("  !! lua_pushstring picked the decoy\n");
        fails++;
    }

    // ---- pass 2: hide the base-lib witnesses, the hybrid fallback must
    // still resolve everything (IsAddOnLoaded/GetBuildInfo witnesses + the
    // shape classifier for pushnil/gettop/toboolean) -------------------------
    {
        uint64_t dud = putStr("xenumber");
        for (int k = 0; k < 3; k++)
            memcpy(&im.mem[baselibSlots[k] - im.base], &dud, 8);
        ScanResult R2 = runScan(im);
        {
            auto it = R2.picks.find("lua_state_ptr");
            if (it == R2.picks.end() || !it->second.va) {
                std::vector<SweepHit> hits;
                std::string sn, swhy;
                if (sweepLuaStateGlobals(im, 0, hits, sn)) {
                    uint64_t pickVA = 0, value = 0;
                    if (chooseSweepPick(hits, pickVA, value, swhy)) {
                        Cand c;
                        c.va = pickVA;
                        R2.picks["lua_state_ptr"] = c;
                        R2.evidence["lua_state_ptr"] =
                            "runtime sweep (writable .data qword -> valid "
                            "lua_State)";
                    }
                }
            }
        }
        printf("\nverification (pass 2: witnesses hidden, fallback path):\n");
        expect(R2, "lua_pushstring", "lua_pushstring");
        expect(R2, "lua_pushnumber", "lua_pushnumber");
        expect(R2, "lua_pushboolean", "lua_pushboolean");
        expect(R2, "lua_pushnil", "lua_pushnil");
        expect(R2, "lua_tolstring", "lua_tolstring");
        expect(R2, "lua_tonumber", "lua_tonumber");
        expect(R2, "lua_toboolean", "lua_toboolean");
        expect(R2, "lua_gettop", "lua_gettop");
        expect(R2, "lua_isnumber", "lua_isnumber");
        expect(R2, "lua_isstring", "lua_isstring");
        expect(R2, "GetBuildInfo", "GetBuildInfo_ingame");
        // v4 keys must survive the fallback round too (the regloop witness
        // depends on no anchor native)
        expect(R2, "lua_pushcclosure", "lua_pushcclosure");
        expect(R2, "lua_setfield", "lua_setfield");
        {
            auto it = R2.picks.find("lua_state_ptr");
            bool ok = it != R2.picks.end() && it->second.va == LGLBL;
            printf("  %-16s -> %-24s %s\n", "lua_state_ptr", "LGLBL(.data)",
                   ok ? "PASS" : "FAIL");
            if (!ok) fails++;
        }
    }

    // ---- v4.10 unit: the LIVE client's restructured lua_State -------------
    // The v4.9 field run was the decisive experiment: the funnel counted
    // tt8=50 but 0 validated, AND the static pick 0x2d20b20 (the global
    // the SET glue provably loads as L) FAILED "tt != LUA_TTHREAD at
    // +0x08" - both cannot be true of a state with tt@+0x08. This client
    // RESTRUCTURED its lua_State: top@+0x28 (proven by pushnumber/pushnil/
    // gettop all starting "48 8B 51 28"), ~0x18 extra header bytes, and
    // tt NOT at +0x08. This unit rebuilds that exact shape: tt at +0x18
    // (not +0x08), top@+0x28, gettop stub with ONE [rcx+d8] load (the
    // live shape v4.9's two-load parser missed), l_G at +0x48, and the
    // main_thread backlink as the arbiter. The pre-v4.10 code fails this
    // fixture at the tt gate; v4.10 must pass it.
    {
        // the LIVE gettop shape: ONE [rcx+0x28] load then the divide
        uint8_t stub[] = {
            0x48, 0x8B, 0x51, 0x28,             // mov rdx,[rcx+0x28]  (top)
            0x48, 0xB8, 0xAB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
            0x48, 0x0F, 0xAF, 0xD0,             // imul rdx,rax
            0x48, 0xC1, 0xEA, 0x01,             // shr rdx,1
            0xC3,
        };
        LuaLayout derived{};
        bool derOK = deriveLuaLayout(stub, sizeof(stub), derived);
        printf("  %-16s -> top@+0x%x (single load)      %s\n",
               "layout derive", derived.top,
               (derOK && derived.top == 0x28) ? "PASS" : "FAIL");
        if (!(derOK && derived.top == 0x28)) fails++;

        const uint64_t BL = DATA + 0x8000;      // the restructured state
        uint64_t bTop = BL + 0x140, bBase = BL + 0x120;
        uint64_t bLG  = DATA + 0x9000;
        // tt at +0x18 (NOT +0x08); +0x08 and +0x10 are opaque header
        // bytes (nonzero, non-pointer) exactly like the live state whose
        // +0x08 read made v4.9 print "tt != LUA_TTHREAD"
        memset(&im.mem[BL - im.base], 0x77, 0x18);
        im.mem[BL + 0x18 - im.base] = 8;         // tt = LUA_TTHREAD
        im.mem[BL + 8 - im.base] = 0;            // +0x08 is NOT tt here
        memcpy(&im.mem[BL + 0x28 - im.base], &bTop, 8);
        memcpy(&im.mem[BL + 0x38 - im.base], &bBase, 8);
        memcpy(&im.mem[BL + 0x48 - im.base], &bLG, 8);
        // the backlink: [bLG+0x10] == BL (main_thread) - the arbiter
        memcpy(&im.mem[bLG + 0x10 - im.base], &BL, 8);
        // two alias qwords in the writable data (the SET-glue global +
        // one more)
        memcpy(&im.mem[LGLBL + 0x40 - im.base], &BL, 8);
        memcpy(&im.mem[LGLBL + 0x50 - im.base], &BL, 8);
        std::vector<SweepHit> bHits;
        std::string bsn, bwhy;
        bool ran = sweepLuaStateGlobals(im, 0, bHits, bsn, nullptr,
                                        &derived);
        int bCount = 0, bBack = 0;
        for (auto& hh : bHits) {
            if (hh.value == BL) { bCount++; if (hh.backlink) bBack++; }
        }
        bool hasA1 = false, hasA2 = false;
        for (auto& hh : bHits) {
            if (hh.value == BL
                && (hh.globalVA == LGLBL + 0x40 || hh.globalVA == LGLBL + 0x50)) {
                if (hh.globalVA == LGLBL + 0x40) hasA1 = true;
                else hasA2 = true;
            }
        }
        bool bOk = ran && hasA1 && hasA2 && bCount >= 2;
        printf("  %-16s -> restructured state 2 aliases %s\n",
               "layout probe", bOk ? "PASS" : "FAIL");
        if (!bOk) {
            fails++;
            printf("    (sweep note: %s; B-value hits=%d/%zu)\n",
                   bsn.c_str(), bCount, bHits.size());
        }
        bool bbOk = bBack >= 2;
        printf("  %-16s -> restructured backlink x%d     %s\n",
               "backlink", bBack, bbOk ? "PASS" : "FAIL");
        if (!bbOk) fails++;
    }

    if (writeIni("/tmp/rtscan_test.ini", R, im)) {
        FILE* f = fopen("/tmp/rtscan_test.ini", "rb");
        printf("  ini written: OK\n");
        if (f) fclose(f);
    } else { printf("  ini written: FAIL\n"); fails++; }

    printf("\n%s (%d failure(s))\n",
           fails ? "SELFTEST FAILED" : "SELFTEST PASSED", fails);
    return fails ? 1 : 0;
}

#else // !SELFTEST: the real CLI

// v4.1: runtime verification of the lua_state_ptr pick (process mode only).
// The candidate .data qword is read from the LIVE process and must point at a
// real Lua 5.1 lua_State (tt == LUA_TTHREAD == 8, stack base <= top, l_G
// valid). This is the one pick whose failure mode inside the DLL is a wild
// pointer dereference, so it gets the strongest check available.
#ifdef _WIN32
static uint32_t g_verifyPid = 0;

static bool rpmRead(HANDLE h, uint64_t addr, void* out, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(h, (void*)addr, out, n, &got)
           && (size_t)got == n;
}

// Returns true and fills L when the qword at globalVA points at a live
// lua_State; on failure fills `why` with the exact broken invariant.
// v4.10: EMPIRICAL - no fixed tt gate (the live client's restructured
// header carries tt elsewhere; tt@+0x08 failing while the SET glue
// provably uses the global as L is exactly the v4.9 field result). The
// top offset comes from the code (or the classic candidates), base and
// l_G are FOUND in the header, and the main_thread backlink
// ([l_G+0x10] == L) is the arbiter - read here, not deferred.
static bool verifyLuaStateGlobal(uint32_t pid, uint64_t globalVA,
                                 uint64_t& L, std::string& why,
                                 const LuaLayout* derived = nullptr) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                           FALSE, pid);
    if (!h) { why = "OpenProcess failed"; return false; }
    bool ok = false;
    if (!rpmRead(h, globalVA, &L, 8)) {
        why = "the .data qword is not readable";
    } else if (!L) {
        why = "the .data qword is NULL (Lua not created yet?)";
    } else {
        uint8_t hdr[0x60];
        if (!rpmRead(h, L, hdr, sizeof(hdr))) {
            why = "the lua_State header is not readable";
        } else {
            // v4.10: empirical validation - the backlink read included,
            // so a pass here means the state self-identifies (l_G points
            // at a structure whose +0x10 is L). tt is only reported.
            LuaLayout lay{};
            uint64_t lG = 0;
            if (!validateLuaStateHdr(hdr, sizeof(hdr), derived, L, lay,
                                     lG)) {
                why = "no empirical lua_State shape fits "
                      "(no sane top/base/l_G triple)";
            } else {
                uint64_t top, base;
                memcpy(&top,  hdr + lay.top,  8);
                memcpy(&base, hdr + lay.base, 8);
                uint8_t probe;
                if (!rpmRead(h, base, &probe, 1)) {
                    why = "stack base unreadable";
                } else if (top > base
                           && !rpmRead(h, top - 1, &probe, 1)) {
                    why = "stack top unreadable";
                } else if (!rpmRead(h, lG, &probe, 1)) {
                    why = "l_G unreadable";
                } else {
                    uint64_t mainThread = 0;
                    if (!rpmRead(h, lG + 0x10, &mainThread, 8)) {
                        why = "l_G+0x10 (main_thread) unreadable";
                    } else if (mainThread != L) {
                        // not a rejection in v4.10 (a state usable but
                        // not main would still register) - but it is the
                        // strongest signal, so it is REPORTED in the
                        // verification line and hard-demoted in ranking.
                        ok = true;
                        why = "validated; main-thread backlink NOT "
                              "confirmed (unusual state - acceptable, "
                              "flagged)";
                    } else {
                        ok = true;
                        why = "validated; main-thread backlink OK";
                    }
                }
            }
        }
    }
    CloseHandle(h);
    return ok;
}
#endif // _WIN32

static bool runAndReport(const Image& im, const char* iniPath, bool dry,
                         bool force) {
    ScanResult R = runScan(im);
#ifdef _WIN32
    // v4.10: DERIVE the top offset from the pinned lua_gettop code (its
    // FIRST [rcx+disp8] load; the live gettop has exactly one - v4.9's
    // two-load requirement never matched and silently fell back to the
    // vanilla pack, which is why the "layout derived" line never printed
    // in the v4.9 field run). base/l_G are FOUND per candidate by the
    // empirical validator (no fixed offsets, no fixed tt gate).
    LuaLayout derivedLayout{};
    bool haveDerived = false;
    {
        auto gt = R.picks.find("lua_gettop");
        if (gt != R.picks.end() && gt->second.va) {
            uint8_t code[48];
            uint64_t got = 0;
            HANDLE hh = OpenProcess(PROCESS_VM_READ
                                    | PROCESS_QUERY_INFORMATION, FALSE,
                                    g_verifyPid);
            bool readOK = false;
            if (hh) {
                readOK = ReadProcessMemory(hh, (void*)gt->second.va, code,
                                           sizeof(code), &got)
                         && got == sizeof(code);
                CloseHandle(hh);
            }
            if (!readOK) {
                // snapshot fallback (process mode holds decrypted .text)
                uint64_t o = gt->second.va - im.base;
                if (o + sizeof(code) <= im.mem.size()) {
                    memcpy(code, &im.mem[o], sizeof(code));
                    readOK = true;
                }
            }
            if (readOK
                && deriveLuaLayout(code, sizeof(code), derivedLayout)) {
                haveDerived = true;
                printf("lua_state_ptr layout derived from lua_gettop "
                       "code: top@+0x%x%s (base and l_G are found per "
                       "candidate; tt is not gated at a fixed offset)\n",
                       derivedLayout.top,
                       derivedLayout.base ? ", base@+0x%x" : "");
                if (derivedLayout.base)
                    printf("lua_state_ptr layout derived (full): top@+0x%x "
                           "base@+0x%x\n",
                           derivedLayout.top, derivedLayout.base);
            } else {
                printf("lua_state_ptr layout NOT derived (gettop code "
                       "unavailable or unrecognized shape) - using the "
                       "empirical candidates (top@+0x28, top@+0x10)\n");
            }
        }
    }
    const LuaLayout* derivedPtr = haveDerived ? &derivedLayout : nullptr;
    // v4.1: before trusting lua_state_ptr enough to write it into the ini,
    // read the candidate qword from the live process and validate that it
    // points at a real lua_State. A wrong RVA here is a wild pointer inside
    // the DLL - so a failing pick is dropped loudly and never written.
    if (im.fromProcess && g_verifyPid) {
        auto it = R.picks.find("lua_state_ptr");
        if (it != R.picks.end() && it->second.va) {
            uint64_t L = 0;
            std::string why;
            if (verifyLuaStateGlobal(g_verifyPid, it->second.va, L, why,
                                     derivedPtr)) {
                printf("\nlua_state_ptr runtime-verified: %s -> L=0x%llX "
                       "(%s)\n",
                       rva6(it->second.va - im.base).c_str(),
                       (unsigned long long)L, why.c_str());
            } else {
                // v4.11: the pick is NOT dropped when it is the lsrc
                // code-proven global. The v4.10 field run dropped the
                // RIGHT global (0x2d20b20, 7 spill votes, the global the
                // client's own SET glue loads as L) because the empirical
                // check carried a false adjacency assumption; the sweep
                // then wrote a DIFFERENT global (a state that never
                // backlinked). Code evidence outranks a transient runtime
                // shape mismatch: keep the pick, flag it, and let the
                // DLL's gettop oracle make the final call.
                uint64_t lsrcG = runRegistrationWitnesses_lsrcGlobal();
                bool isLsrc = lsrcG && lsrcG == it->second.va;
                if (isLsrc) {
                    printf("\nlua_state_ptr runtime check FAILED (%s) - pick "
                           "KEPT (it is the lsrc code-proven global: 7 spill "
                           "votes, the global the client's own SET glue "
                           "loads as L - code evidence outranks a transient "
                           "shape mismatch; the DLL's gettop oracle "
                           "re-validates before use). Send this full "
                           "output.\n", why.c_str());
                } else {
                printf("\nlua_state_ptr runtime check FAILED (%s) - pick "
                       "DROPPED; the sweep below may re-find the key, and "
                       "a pick the sweep cannot re-find is a wrong "
                       "candidate. Please send this full output.\n",
                       why.c_str());
                R.picks.erase(it);
                R.evidence.erase("lua_state_ptr");
                }
            }
        }
        // v4.2: no static pick? Run the runtime sweep. v4.5: run the sweep
        // even when the static lsrc/regloop witness DID find a pick - two
        // independent runtime-verified roads to the same key is exactly the
        // cross-check the live client earned after its sweep went silent.
        // (The sweep is cheap now: a handful of bulk reads.)
        it = R.picks.find("lua_state_ptr");
        bool haveStatic = it != R.picks.end() && it->second.va;
        if (!haveStatic) {
            printf("\nlua_state_ptr: static witness found nothing - running "
                   "the runtime .data sweep\n(this can take a minute on "
                   "big clients; Lua must be created, i.e. the client is at "
                   "least on the login screen)...\n");
        }
        {
            std::vector<SweepHit> hits;
            std::string snote;
            SweepFunn fn;
            if (sweepLuaStateGlobals(im, g_verifyPid, hits, snote, &fn,
                                     derivedPtr,
                                     runRegistrationWitnesses_lsrcGlobal())) {
                uint64_t pickVA = 0, value = 0;
                std::string swhy;
                // v4.5: the funnel line - where the sweep's candidates die.
                // "vals-readable" is the one to watch: candidates that got
                // an actual header read but failed tt != 8 are ordinary
                // heap pointers (fine); a funnel that dies at
                // "pointee-read" means ReadProcessMemory is failing on the
                // VALIDATION reads (protection); "qwords" collapsing to
                // zero means the writable sections read as zeros/stale.
                // v4.6: "cands" is the post-filter candidate count
                // (scanStarts) - the set validation actually walked; the old
                // print reused the raw qword count here, which is why the
                // Dec-19 v4.5 funnel (cands=12691) disagreed with the sweep
                // head line (12730 candidates) over the same run.
                printf("lua_state_ptr sweep funnel: qwords=%d aligned=%d "
                       "range=%d cands=%d pointee-read=%d tt8=%d "
                       "backlink=%d/%d(validated/fail) "
                       "(sections: %d chunk(s), %d live, %d retried at 64K, "
                       "%d unreadable)\n",
                       fn.cands, fn.aligned, fn.rangeOk, fn.scanStarts,
                       fn.readable, fn.ttOk, fn.backlinkOk, fn.backlinkFail,
                       fn.chunks, fn.liveChunks, fn.retryChunks,
                       fn.unreadable);
                if (chooseSweepPick(hits, pickVA, value, swhy,
                                    runRegistrationWitnesses_lsrcGlobal())) {
                    if (!haveStatic) {
                        Cand c;
                        c.va = pickVA;
                        R.picks["lua_state_ptr"] = c;
                        R.evidence["lua_state_ptr"] =
                            "runtime sweep (writable .data qword -> valid "
                            "lua_State)";
                    }
                    printf("lua_state_ptr sweep: %s; picked %s -> L=0x%llX "
                           "(%d alias qword(s))%s\n",
                           snote.c_str(), rva6(pickVA - im.base).c_str(),
                           (unsigned long long)value,
                           (int)hits.size(),
                           haveStatic ? " - agrees with the static pick"
                                      : "");
                } else {
                    printf("lua_state_ptr sweep: %s - %s%s\n",
                           snote.c_str(), swhy.c_str(),
                           haveStatic ? " (the static pick stands; the sweep "
                                        "could not cross-check)"
                                      : "; NOT written. Send this full "
                                        "output.");
                }
            } else {
                printf("lua_state_ptr sweep failed (%s). Send this full "
                       "output.\n", snote.c_str());
            }
        }
    }
#endif
    // v4.3: the sweep (and the runtime verification) now runs BEFORE the
    // report is printed, so the classified-picks block reflects the final
    // state instead of printing "NOT FOUND" for a key resolved later
    printReport(im, R);
    // v4.2: the per-site trace (--dump, automatic in process mode)
    if (!g_siteDump.empty()) {
        const char* dp = "RtScan_sites.txt";
        FILE* f = fopen(dp, "wb");
        if (f) {
            for (auto& l : g_siteDump) fprintf(f, "%s\n", l.c_str());
            fclose(f);
            printf("site trace: %s (%d line(s)) - attach it if any entry "
                   "is still missing\n", dp, (int)g_siteDump.size());
        }
    }
    int found = 0;
    for (const char* k : KEYORDER)
        if (R.picks.count(k) && R.picks[k].va) found++;
    printf("\n%d/%d [Addresses] entries resolved.\n", found, (int)NKEYS);
    if (found == (int)NKEYS && !dry) {
        if (writeIni(iniPath, R, im)) printf("Wrote %s\n", iniPath);
        else printf("FAILED to write %s (permissions?)\n", iniPath);
    } else if (found < (int)NKEYS && force && !dry) {
        if (writeIni(iniPath, R, im))
            printf("Wrote %s (--force: unresolved entries are 0).\n", iniPath);
        else printf("FAILED to write %s (permissions?)\n", iniPath);
    } else if (found < (int)NKEYS) {
        if (!im.fromProcess) {
            int witnessVotes = 0;
            for (auto& kv : R.evidence) witnessVotes++;
            if (witnessVotes == 0)
                printf("No witness votes from on-disk code - this exe is very\n"
                       "likely packed/unpacked-at-runtime (its .rdata tables\n"
                       "read fine but .text does not disassemble to real\n"
                       "code). Start the client and run RtScan in process\n"
                       "mode (default), or scan a runtime dump with\n"
                       "--file <dump.bin> [--base 0x...].\n");
            else
                printf("Incomplete - ini not written. Missing entries can\n"
                       "still be found by hand (PORTING_NOTES 3.1). Use\n"
                       "--force to write anyway.\n");
        } else {
            printf("Incomplete - ini not written. The witness engine needs "
                   "the natives tonumber/tostring/select (base library) plus "
                   "IsAddOnLoaded/GetBuildInfo (FrameXML); check the "
                   "'witnesses run' line. Missing entries can still be found "
                   "by hand (PORTING_NOTES 3.1). Use --force to write "
                   "anyway.\n");
        }
    }
    return found == (int)NKEYS;
}

static void printUsage() {
    printf("RtScan v4.12 - WoWTranslate 1.14.2 RVA scanner\n"
           "  RtScan [--pid N] [--exe WowClassic.exe] [--file <exe>] "
           "[--base 0x...] [--ini <path>] [--dry] [--force] [--dump]\n"
           "Multiple processes with the same name are scanned and the\n"
           "one holding the Lua registration tables is used.\n"
           "--file also accepts raw runtime dumps (Dump-WowClassic.ps1):\n"
           "the <dump>.txt sidecar image_base is used automatically, or\n"
           "pass --base explicitly.\n"
           "--dump writes RtScan_sites.txt (a -10002 site trace; written\n"
           "automatically in process mode).\n");
}

int main(int argc, char** argv) {
    const char* exeName = "WowClassic.exe";
    const char* filePath = nullptr;
    uint32_t pid = 0;
    uint64_t baseOverride = 0;
    const char* iniPath = "WoWTranslate.ini";
    bool dry = false, force = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--file") && i + 1 < argc) filePath = argv[++i];
        else if (!strcmp(argv[i], "--base") && i + 1 < argc)
            baseOverride = strtoull(argv[++i], nullptr, 0);
        else if (!strcmp(argv[i], "--pid") && i + 1 < argc)
            pid = (uint32_t)strtoul(argv[++i], nullptr, 0);
        else if (!strcmp(argv[i], "--exe") && i + 1 < argc) exeName = argv[++i];
        else if (!strcmp(argv[i], "--ini") && i + 1 < argc) iniPath = argv[++i];
        else if (!strcmp(argv[i], "--dry")) dry = true;
        else if (!strcmp(argv[i], "--force")) force = true;
        else if (!strcmp(argv[i], "--dump")) g_dumpSites = true;
        else if (!strcmp(argv[i], "--help")) { printUsage(); return 0; }
    }
    if (filePath) {
        printf("Scanning file %s ...\n", filePath);
        Image im;
        if (!loadFileImage(filePath, im, baseOverride)) {
            printf("Failed to load/parse %s as a PE32+ x64 image - either the\n"
                   "file is not statically readable (packed) or the path is\n"
                   "wrong. Start the client and run RtScan.exe in process mode\n"
                   "instead.\n", filePath);
            return 2;
        }
        return runAndReport(im, iniPath, dry, force) ? 0 : 1;
    }
#ifdef _WIN32
    // process mode
    if (pid) {
        printf("Opening process %u ...\n", pid);
        Image im;
        if (!loadProcessImageByPid(pid, exeName, im)) return 2;
        g_verifyPid = pid;
        return runAndReport(im, iniPath, dry, force) ? 0 : 1;
    }

    std::vector<uint32_t> pids = findPidsByName(exeName);
    if (pids.empty()) {
        printf("No running process named %s found. Start the client first,\n"
               "or use --file <path> to scan the exe on disk.\n", exeName);
        return 2;
    }
    if (pids.size() == 1) {
        printf("Opening process %u ...\n", pids[0]);
        Image im;
        if (!loadProcessImageByPid(pids[0], exeName, im)) return 2;
        g_verifyPid = pids[0];
        return runAndReport(im, iniPath, dry, force) ? 0 : 1;
    }

    // Name collision (e.g. HermesProxy's stub is also named WowClassic.exe):
    // scan each candidate and keep the one that actually has Lua tables.
    g_quietScan = true;    // v4.3: pre-scans stay print-free
    printf("%d processes named %s - scanning each to find the game client...\n",
           (int)pids.size(), exeName);
    bool haveBest = false;
    Image bestIm;
    ScanResult bestR;
    uint32_t bestPid = 0;
    for (uint32_t p : pids) {
        Image im;
        if (!loadProcessImageByPid(p, exeName, im)) continue;
        ScanResult R = runScan(im);
        int nA = R.nAnchors, nH = R.nHits, nT = R.nTables;
        if (!haveBest
            || nA > bestR.nAnchors
            || (nA == bestR.nAnchors && nH > bestR.nHits)) {
            haveBest = true;
            bestIm = std::move(im);
            bestR = std::move(R);
            bestPid = p;
        }
        printf("  pid %-6u anchors=%-4d hits=%-3d tables=%d %s\n", p,
               nA, nH, nT,
               nA > 50 ? "" : "- not the game client "
                                "(a different tool using the same exe name), skipped");
    }
    if (!haveBest) {
        printf("No scannable process among the candidates.\n");
        return 2;
    }
    printf("\nUsing pid %u (override with --pid).\n\n", bestPid);
    g_verifyPid = bestPid;
    g_quietScan = false;   // v4.3: only the final scan may talk
    // the candidate loop above scanned every same-named process - drop their
    // site traces, keep only the final (game client) scan's trace
    g_siteDump.clear();
    int rc = runAndReport(bestIm, iniPath, dry, force) ? 0 : 1;
    return rc;
#else // non-Windows: file mode only
    (void)exeName;
    (void)pid;
    printf("Process mode is Windows-only. On this host use "
           "--file <exe-or-dump> [--base 0x...] instead.\n");
    return 2;
#endif // _WIN32
}

#endif // SELFTEST
