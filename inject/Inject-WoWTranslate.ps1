# Inject-WoWTranslate.ps1 - one-shot LoadLibraryA injector for WoWTranslate.dll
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
#   - WoWTranslate.dll, WoWTranslate.ini (with [Addresses] filled in) and
#     cacert.pem must sit together in one folder; the DLL finds them by its own
#     module path (see PORTING_NOTES.md).
#   - If the client runs elevated, run this script from an elevated shell too
#     (same integrity level is required for VirtualAllocEx/WriteProcessMemory).
#   - A modern anti-cheat-protected process may block CreateRemoteThread; on an
#     official Battle.net session with EasyAntiCheat active this script can fail
#     by design. Use the same setup the 1.12 version targeted (a client where
#     DLL mods are permitted).

param(
    [string]$DllPath = (Join-Path $PSScriptRoot "..\build_release\WoWTranslate.dll"),
    [string]$ProcessName = "WowClassic",
    [int]$TargetPid = 0
)

$ErrorActionPreference = "Stop"

$DllPath = [System.IO.Path]::GetFullPath($DllPath)
if (-not (Test-Path $DllPath)) {
    Write-Error "WoWTranslate.dll not found at '$DllPath'. Pass -DllPath explicitly."
    exit 1
}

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

$kernel = [WTInject]::GetModuleHandleA("kernel32.dll")
$loadLibrary = [WTInject]::GetProcAddress($kernel, "LoadLibraryA")
if ($loadLibrary -eq [IntPtr]::Zero) {
    Write-Error "Could not resolve LoadLibraryA"
    exit 1
}

$payload = [System.Text.Encoding]::ASCII.GetBytes($DllPath)
$len = [UIntPtr][UInt64]($payload.Length + 1)

$MEM_COMMIT = 0x1000; $MEM_RESERVE = 0x2000; $MEM_RELEASE = 0x8000; $PAGE_READWRITE = 0x04

$remote = [WTInject]::VirtualAllocEx($proc.Handle, [IntPtr]::Zero, $len,
                                      $MEM_COMMIT -bor $MEM_RESERVE, $PAGE_READWRITE)
if ($remote -eq [IntPtr]::Zero) {
    $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Error "VirtualAllocEx failed (Win32 error $err). If the game runs as admin, run this script from an elevated shell too."
    exit 1
}

$written = [UIntPtr]::Zero
if (-not [WTInject]::WriteProcessMemory($proc.Handle, $remote, $payload, $len, [ref]$written)) {
    Write-Error "WriteProcessMemory failed"
    exit 1
}

$tid = 0
$thread = [WTInject]::CreateRemoteThread($proc.Handle, [IntPtr]::Zero, [UIntPtr]::Zero,
                                         $loadLibrary, $remote, 0, [ref]$tid)
if ($thread -eq [IntPtr]::Zero) {
    Write-Error "CreateRemoteThread failed (injection blocked?)"
    exit 1
}
Write-Host "Injection thread started (TID $tid), waiting for LoadLibraryA..."

[void][WTInject]::WaitForSingleObject($thread, 10000)
$exitCode = 0
[void][WTInject]::GetExitCodeThread($thread, [ref]$exitCode)
[void][WTInject]::CloseHandle($thread)
[void][WTInject]::VirtualFreeEx($proc.Handle, $remote, [UIntPtr]::Zero, $MEM_RELEASE)

if ($exitCode -eq 0) {
    Write-Warning "LoadLibraryA returned NULL in the target process - the DLL did not load. Common causes: a missing dependency of the DLL, or injection blocked by anti-cheat."
    exit 1
}

Write-Host "WoWTranslate.dll loaded into PID $($proc.Id) (module handle $exitCode)."
Write-Host "Next: check WoWTranslate_debug.log next to the DLL - it should reach"
Write-Host "'Successfully hooked GetBuildInfo (WoWTranslate command bridge active)'."
Write-Host "Then in-game: /run print(GetBuildInfo(\"WoWTranslate\",\"ping\")) -> pong"
