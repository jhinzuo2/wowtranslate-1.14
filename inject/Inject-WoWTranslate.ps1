# Inject-WoWTranslate.ps1 - one-shot LoadLibraryW injector for WoWTranslate.dll
# into the WoW 1.14.2 Classic Era client (WowClassic.exe).
#
# No external dependencies; works on Windows PowerShell 5.1 and PowerShell 7.
#
# Usage (start the client first, login screen is fine):
#   powershell -ExecutionPolicy Bypass -File .\Inject-WoWTranslate.ps1
#   powershell -ExecutionPolicy Bypass -File .\Inject-WoWTranslate.ps1 `
#       -DllPath "C:\Games\WoWTranslate\WoWTranslate.dll" -ProcessName WowClassic
#   powershell -ExecutionPolicy Bypass -File .\Inject-WoWTranslate.ps1 `
#       -TargetPid 21332          # pin the game client when the stub shares the name
#
# Notes:
#   - WoWTranslate.dll and WoWTranslate.ini (with [Addresses] filled in) must
#     sit together in one folder; the DLL finds the .ini by its own module
#     path (see PORTING_NOTES.md). cacert.pem is only needed by curl builds;
#     the WinINet test build does not use it.
#   - If the client runs elevated, run this script from an elevated shell too
#     (same integrity level is required for VirtualAllocEx/WriteProcessMemory).
#   - A modern anti-cheat-protected process may block CreateRemoteThread; on an
#     official Battle.net session with EasyAntiCheat active this script can fail
#     by design. Use the same setup the 1.12 version targeted (a client where
#     DLL mods are permitted).

param(
    # Empty = auto-detect (see below). Pass explicitly when the DLL lives
    # somewhere else, e.g. next to WowClassic.exe:
    #   -DllPath "E:\Capy1.14\client\_classic_era_\WoWTranslate.dll"
    [string]$DllPath = "",
    [string]$ProcessName = "WowClassic",
    [int]$TargetPid = 0
)

$ErrorActionPreference = "Stop"

if (-not $DllPath) {
    # The test zip puts the DLL next to this script; the repo layout puts
    # it in ..\build_release. Check both instead of assuming one layout -
    # assuming the repo layout made the bundled injector fail out of the box.
    $candidates = @(
        (Join-Path $PSScriptRoot "WoWTranslate.dll"),
        (Join-Path $PSScriptRoot "..\build_release\WoWTranslate.dll"),
        (Join-Path $PSScriptRoot "build_release\WoWTranslate.dll")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { $DllPath = $candidate; break }
    }
    if (-not $DllPath) {
        Write-Error ("WoWTranslate.dll not found next to this script or in " +
            "build_release. Put this script in the same folder as the DLL " +
            "(e.g. next to WowClassic.exe) or pass -DllPath explicitly.")
        exit 1
    }
}
$DllPath = [System.IO.Path]::GetFullPath($DllPath)
if (-not (Test-Path $DllPath)) {
    Write-Error "WoWTranslate.dll not found at '$DllPath'. Pass -DllPath explicitly."
    exit 1
}
Write-Host "DLL: $DllPath"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class WTInject {
    [DllImport("kernel32", SetLastError = true)]
    public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, UIntPtr size, uint allocType, uint protect);
    [DllImport("kernel32", SetLastError = true)]
    public static extern bool WriteProcessMemory(IntPtr h, IntPtr baseAddr, byte[] buffer, UIntPtr size, out UIntPtr written);
    [DllImport("kernel32", SetLastError = true)]
    public static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, UIntPtr size, uint freeType);
    [DllImport("kernel32", SetLastError = true)]
    public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr attrs, UIntPtr stackSize, IntPtr startAddr, IntPtr param, uint flags, out uint threadId);
    [DllImport("kernel32", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32", SetLastError = true)]
    public static extern bool GetExitCodeThread(IntPtr h, out uint code);
    [DllImport("kernel32", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32")]
    public static extern IntPtr GetProcAddress(IntPtr h, string name);
    [DllImport("kernel32")]
    public static extern IntPtr GetModuleHandleA(string name);
}
"@

$procs = @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)
if ($procs.Count -eq 0) {
    Write-Error "No process named '$ProcessName' is running. Start the client first."
    exit 1
}
if ($TargetPid -gt 0) {
    $proc = $procs | Where-Object { $_.Id -eq $TargetPid }
    if (-not $proc) {
        Write-Error "PID $TargetPid is not a '$ProcessName' process."
        exit 1
    }
} elseif ($procs.Count -gt 1) {
    # Several processes share the exe name (e.g. HermesProxy's stub is also
    # named WowClassic.exe). The game client is the biggest image by far
    # (~860 MB working set vs the stub's few MB); fall back to a menu if the
    # heuristic is ambiguous.
    $sorted = $procs | Sort-Object WorkingSet64 -Descending
    $best = $sorted[0]
    if (($sorted | ForEach-Object { $_.WorkingSet64 } | Select-Object -Unique).Count -eq $procs.Count) {
        Write-Host "Multiple '$ProcessName' processes found (HermesProxy's stub uses the same name):"
        $i = 0
        foreach ($p in $sorted) {
            $tag = if ($p.Id -eq $best.Id) { "  <-- game client (largest)" } else { "" }
            Write-Host ("  [{0}] PID {1}  {2:N0} MB working set{3}" -f $i, $p.Id, ($p.WorkingSet64 / 1MB), $tag)
            $i++
        }
        $proc = $best
        Write-Host "Auto-selected PID $($proc.Id). Use -TargetPid to override."
    } else {
        $proc = $sorted[0]
    }
} else {
    $proc = $procs[0]
}
Write-Host "Target: $($proc.ProcessName) (PID $($proc.Id))"

# The LoadLibrary address is taken from THIS process's kernel32, which
# is only valid in the target if both are 64-bit (kernel32 is mapped at
# the same base in every 64-bit process on a given boot). Refuse to run
# from 32-bit PowerShell instead of injecting a bogus address.
if (-not [Environment]::Is64BitProcess) {
    Write-Error "Run this from 64-bit PowerShell - the target is a 64-bit process."
    exit 1
}

# Already injected? Loading twice would run DllMain again on a second
# copy and double-subclass the window.
try {
    $already = $proc.Modules | Where-Object { $_.ModuleName -eq "WoWTranslate.dll" }
    if ($already) {
        Write-Warning "WoWTranslate.dll is already loaded in PID $($proc.Id) - not injecting again. Restart the client to load a new build."
        exit 0
    }
} catch {
    Write-Host "(could not enumerate target modules to check for a previous injection - continuing)"
}

$kernel = [WTInject]::GetModuleHandleA("kernel32.dll")
$loadLibrary = [WTInject]::GetProcAddress($kernel, "LoadLibraryW")
if ($loadLibrary -eq [IntPtr]::Zero) {
    Write-Error "Could not resolve LoadLibraryW"
    exit 1
}

# UTF-16 payload WITH the terminating NUL included in the byte array.
# (The old script sent ASCII bytes without a terminator but told
# WriteProcessMemory to copy Length+1 bytes - reading one byte past the
# array - and mangled non-ASCII paths.)
$payload = [System.Text.Encoding]::Unicode.GetBytes($DllPath + [char]0)
$len = [UIntPtr][UInt64]$payload.Length

$MEM_COMMIT = 0x1000; $MEM_RESERVE = 0x2000; $MEM_RELEASE = 0x8000; $PAGE_READWRITE = 0x04
$WAIT_OBJECT_0 = 0; $WAIT_TIMEOUT = 0x102

$remote = [WTInject]::VirtualAllocEx($proc.Handle, [IntPtr]::Zero, $len,
                                      $MEM_COMMIT -bor $MEM_RESERVE, $PAGE_READWRITE)
if ($remote -eq [IntPtr]::Zero) {
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Error "VirtualAllocEx failed (Win32 error $err). If the game runs as admin, run this script from an elevated shell too."
    exit 1
}

$written = [UIntPtr]::Zero
if (-not [WTInject]::WriteProcessMemory($proc.Handle, $remote, $payload, $len, [ref]$written) -or
    $written -ne $len) {
    [void][WTInject]::VirtualFreeEx($proc.Handle, $remote, [UIntPtr]::Zero, $MEM_RELEASE)
    Write-Error "WriteProcessMemory failed or wrote $written of $len bytes"
    exit 1
}

$tid = 0
$thread = [WTInject]::CreateRemoteThread($proc.Handle, [IntPtr]::Zero, [UIntPtr]::Zero,
                                         $loadLibrary, $remote, 0, [ref]$tid)
if ($thread -eq [IntPtr]::Zero) {
    [void][WTInject]::VirtualFreeEx($proc.Handle, $remote, [UIntPtr]::Zero, $MEM_RELEASE)
    Write-Error "CreateRemoteThread failed (injection blocked?)"
    exit 1
}
Write-Host "Injection thread started (TID $tid), waiting for LoadLibraryW..."

$wait = [WTInject]::WaitForSingleObject($thread, 10000)
if ($wait -eq $WAIT_TIMEOUT) {
    # Do NOT free the remote path buffer: LoadLibraryW may still be
    # reading it. Leak the small allocation and report honestly -
    # the old script freed it and then reported STILL_ACTIVE (259)
    # as a successful module handle.
    [void][WTInject]::CloseHandle($thread)
    Write-Warning "LoadLibraryW did not finish within 10 s. The DLL may still load; check WoWTranslate_debug.log next to the DLL. Remote buffer intentionally not freed."
    exit 1
}
$exitCode = 0
[void][WTInject]::GetExitCodeThread($thread, [ref]$exitCode)
[void][WTInject]::CloseHandle($thread)
[void][WTInject]::VirtualFreeEx($proc.Handle, $remote, [UIntPtr]::Zero, $MEM_RELEASE)

if ($exitCode -eq 0) {
    Write-Warning "LoadLibraryW returned NULL in the target process - the DLL did not load. Common causes: a missing dependency of the DLL, or injection blocked by anti-cheat."
    exit 1
}

Write-Host "WoWTranslate.dll loaded into PID $($proc.Id)."
Write-Host "Next: check WoWTranslate_debug.log next to the DLL - it should reach"
Write-Host "'Bridge registered' once you are in the world."
Write-Host "Then in-game: /run print(GetBuildInfo(\"WoWTranslate\",\"ping\")) -> pong"
