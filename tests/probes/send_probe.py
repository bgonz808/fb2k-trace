"""A known amount of blocked window calls, to check FbTrace --wakes against (record a cpu
trace while it runs, then FbTrace <trace> <its pid> --wakes).

One thread ("probe window") owns a message-only window (never shown): its procedure sleeps 50 ms on
SLOW and returns at once on QUICK. Another ("probe sender") sends to it every 100 ms - SLOW every
fifth time (blocked ~50 ms: listed), QUICK otherwise (microseconds: counted, not listed) - and posts
QUICK every third tick (the window's thread wakes from GetMessage: rest, not a stall).

    python -I tests/probes/send_probe.py [--seconds 12]
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import statistics
import threading
import time
from typing import Any

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
WM_QUIT = 0x0012
SLOW = 0x8000 + 1  # WM_APP + 1
QUICK = 0x8000 + 2
HWND_MESSAGE = -3


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
user32.RegisterClassW.restype = wt.ATOM
user32.CreateWindowExW.argtypes = [
    wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
]  # fmt: skip
user32.CreateWindowExW.restype = wt.HWND
user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
user32.GetMessageW.restype = wt.BOOL
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = LRESULT
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
user32.PostThreadMessageW.argtypes = [wt.DWORD, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostThreadMessageW.restype = wt.BOOL
kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
kernel32.GetModuleHandleW.restype = wt.HMODULE
kernel32.GetCurrentThread.restype = wt.HANDLE
kernel32.SetThreadDescription.argtypes = [wt.HANDLE, wt.LPCWSTR]


def name_thread(name: str) -> None:
    kernel32.SetThreadDescription(kernel32.GetCurrentThread(), name)


def window_procedure(hwnd: Any, message: int, wparam: int, lparam: int) -> int:
    if message == SLOW:
        time.sleep(0.05)
        return 0
    if message == QUICK:
        return 0
    return int(user32.DefWindowProcW(hwnd, message, wparam, lparam))


PROCEDURE = WNDPROC(window_procedure)  # (kept alive for as long as the window lives)


class Window(threading.Thread):
    """The thread that owns the window and pumps its messages."""

    def __init__(self) -> None:
        super().__init__(name="probe window")
        self.ready = threading.Event()
        self.hwnd: int = 0
        self.tid: int = 0

    def run(self) -> None:
        name_thread("probe window")
        self.tid = threading.get_native_id()
        instance = kernel32.GetModuleHandleW(None)
        kind = WNDCLASSW(
            lpfnWndProc=PROCEDURE, hInstance=instance, lpszClassName="fb2k_trace_send_probe"
        )
        if not user32.RegisterClassW(ctypes.byref(kind)):
            raise OSError(ctypes.get_last_error(), "RegisterClassW failed")
        self.hwnd = int(
            user32.CreateWindowExW(
                0, kind.lpszClassName, "", 0, 0, 0, 0, 0, HWND_MESSAGE, None, instance, None
            )
            or 0
        )
        self.ready.set()
        if not self.hwnd:
            return
        message = wt.MSG()
        while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user32.DispatchMessageW(ctypes.byref(message))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--seconds", type=float, default=12.0)
    arguments = parser.parse_args()
    name_thread("probe sender")
    window = Window()
    window.start()
    window.ready.wait()
    if not window.hwnd:
        raise SystemExit(f"no window: {ctypes.get_last_error()}")
    print(f"pid {os.getpid()}, sender {threading.get_native_id()}, window {window.tid}", flush=True)
    slow: list[float] = []
    quick = posts = 0
    started = time.perf_counter()
    tick = 0
    while time.perf_counter() - started < arguments.seconds:
        due = started + tick * 0.1
        if tick % 5 == 0:
            at = time.perf_counter()
            user32.SendMessageW(window.hwnd, SLOW, 0, 0)
            slow.append((time.perf_counter() - at) * 1000)
        else:
            user32.SendMessageW(window.hwnd, QUICK, 0, 0)
            quick += 1
        if tick % 3 == 0:
            user32.PostMessageW(window.hwnd, QUICK, 0, 0)
            posts += 1
        tick += 1
        time.sleep(max(0.0, due + 0.1 - time.perf_counter()))
    user32.PostThreadMessageW(window.tid, WM_QUIT, 0, 0)
    window.join()
    print(
        f"slow sends {len(slow)} (median {statistics.median(slow):.1f} ms), "
        f"quick sends {quick}, posts {posts}",
        flush=True,
    )


if __name__ == "__main__":
    main()
