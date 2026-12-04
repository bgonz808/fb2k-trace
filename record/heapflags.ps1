# Read-only: whether a process collects heap stacks (umdh-enable.cmd) - its global flags as
# the system set them at its start (the PEB's NtGlobalFlag; 0x1000: user stack traces).
# Reads four bytes of the process; writes nothing.
# usage: heapflags.ps1 -ProcessId <pid>
param([int]$ProcessId)
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class HeapFlags {
  [StructLayout(LayoutKind.Sequential)] public struct Basic { public IntPtr Reserved1; public IntPtr Peb; public IntPtr Reserved2a; public IntPtr Reserved2b; public IntPtr UniqueProcessId; public IntPtr Reserved3; }
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr process, int kind, out Basic info, int size, out int written);
  [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
  [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
}
'@
$process = [HeapFlags]::OpenProcess(0x0410, $false, $ProcessId)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
if ($process -eq [IntPtr]::Zero) { "cannot open $ProcessId"; exit 1 }
$basic = New-Object HeapFlags+Basic
$written = 0
[void][HeapFlags]::NtQueryInformationProcess($process, 0, [ref]$basic, [System.Runtime.InteropServices.Marshal]::SizeOf($basic), [ref]$written)
$bytes = New-Object byte[] 4
$read = [IntPtr]::Zero
$ok = [HeapFlags]::ReadProcessMemory($process, [IntPtr]($basic.Peb.ToInt64() + 0xBC), $bytes, [IntPtr]4, [ref]$read)  # x64 PEB.NtGlobalFlag
[void][HeapFlags]::CloseHandle($process)
if (-not $ok) { "cannot read $ProcessId"; exit 1 }
$flags = [BitConverter]::ToUInt32($bytes, 0)
'{0}: global flags 0x{1:X}, heap stacks {2}' -f $ProcessId, $flags, $(if ($flags -band 0x1000) { 'on' } else { 'off' })
