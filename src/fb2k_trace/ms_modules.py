"""The modules a process has loaded that Microsoft made - for fetching their symbols only.

    uv run fb2k-ms-modules --pid N        one path a line

Microsoft's: the file's version resource names Microsoft as its maker; without one, it lives in
Windows and not in the driver store (vendors' drivers live there). Only these go to Microsoft's
symbol server (symchk); ours and other components' names never leave the machine. Read-only.
"""

import argparse
import ctypes
import ctypes.wintypes as wt

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
version = ctypes.WinDLL("version", use_last_error=True)
kernel32.OpenProcess.restype = wt.HANDLE
psapi.EnumProcessModulesEx.argtypes = [
    wt.HANDLE,
    ctypes.c_void_p,
    wt.DWORD,
    ctypes.POINTER(wt.DWORD),
    wt.DWORD,
]
psapi.GetModuleFileNameExW.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_wchar_p, wt.DWORD]
version.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
version.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, wt.DWORD, wt.DWORD, ctypes.c_void_p]
version.VerQueryValueW.argtypes = [
    ctypes.c_void_p,
    ctypes.c_wchar_p,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wt.UINT),
]


def maker(path: str) -> str:
    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    data = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, data):
        return ""
    pointer = ctypes.c_void_p()
    length = wt.UINT()
    if (
        not version.VerQueryValueW(
            data, "\\VarFileInfo\\Translation", ctypes.byref(pointer), ctypes.byref(length)
        )
        or length.value < 4
    ):
        return ""
    language, codepage = (
        ctypes.cast(pointer, ctypes.POINTER(wt.WORD))[0],
        ctypes.cast(pointer, ctypes.POINTER(wt.WORD))[1],
    )
    key = f"\\StringFileInfo\\{language:04x}{codepage:04x}\\CompanyName"
    if (
        not version.VerQueryValueW(data, key, ctypes.byref(pointer), ctypes.byref(length))
        or not length.value
    ):
        return ""
    address = pointer.value
    if not address:
        return ""
    return ctypes.wstring_at(address, length.value).rstrip("\0")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pid", type=int, required=True)
    args = parser.parse_args()
    process = kernel32.OpenProcess(0x0400 | 0x0010, False, args.pid)  # query, read
    if not process:
        raise SystemExit(f"cannot open process {args.pid}")
    modules = (ctypes.c_void_p * 4096)()
    needed = wt.DWORD()
    psapi.EnumProcessModulesEx(process, modules, ctypes.sizeof(modules), ctypes.byref(needed), 3)
    windows = ctypes.create_unicode_buffer(260)
    kernel32.GetWindowsDirectoryW(windows, 260)
    name = ctypes.create_unicode_buffer(1024)
    for handle in modules[: needed.value // ctypes.sizeof(ctypes.c_void_p)]:
        if not handle or not psapi.GetModuleFileNameExW(
            process, ctypes.c_void_p(handle), name, 1024
        ):
            continue
        path = name.value
        made_by = maker(path)
        ours_to_ask = (
            made_by.lower().startswith("microsoft")
            if made_by
            else (
                path.lower().startswith(windows.value.lower())
                and "\\driverstore\\" not in path.lower()
            )
        )
        if ours_to_ask:
            print(path)


if __name__ == "__main__":
    main()
