"""Verify a fixed data copy and, on Windows, a native thread with a fixed callback."""
import ctypes as c
import os
from ctypes import wintypes as w

DATA = b"EDR_MEMORY_TEST"


def copy(address):
    c.memmove(address, DATA, len(DATA))
    if c.string_at(address, len(DATA)) != DATA:
        raise RuntimeError("内存读回不一致")
    print(f"memmove: {len(DATA)} 字节读回一致")


def windows():
    kernel = c.WinDLL("kernel32", use_last_error=True)
    procedure = c.WINFUNCTYPE(w.DWORD, c.c_void_p)

    def bind(name, result, *arguments):
        function = getattr(kernel, name)
        function.argtypes = arguments
        function.restype = result
        return function

    allocate = bind("VirtualAlloc", c.c_void_p, c.c_void_p, c.c_size_t, w.DWORD, w.DWORD)
    free = bind("VirtualFree", w.BOOL, c.c_void_p, c.c_size_t, w.DWORD)
    create = bind("CreateThread", w.HANDLE, c.c_void_p, c.c_size_t, procedure, c.c_void_p,
                  w.DWORD, c.POINTER(w.DWORD))
    wait = bind("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
    exit_code = bind("GetExitCodeThread", w.BOOL, w.HANDLE, c.POINTER(w.DWORD))
    close = bind("CloseHandle", w.BOOL, w.HANDLE)
    address = allocate(None, 4096, 0x3000, 0x04)
    if not address:
        raise c.WinError(c.get_last_error())
    try:
        copy(address)
    finally:
        if not free(address, 0, 0x8000):
            raise c.WinError(c.get_last_error())

    @procedure
    def worker(_parameter):
        return 0

    identifier = w.DWORD()
    handle = create(None, 0, worker, None, 0, c.byref(identifier))
    if not handle:
        raise c.WinError(c.get_last_error())
    try:
        if wait(handle, 0xFFFFFFFF) != 0:
            raise c.WinError(c.get_last_error())
        result = w.DWORD()
        if not exit_code(handle, c.byref(result)):
            raise c.WinError(c.get_last_error())
        if result.value != 0:
            raise RuntimeError(f"原生线程退出码 {result.value}")
        print(f"Windows 线程 {identifier.value} 已退出")
    finally:
        if not close(handle):
            raise c.WinError(c.get_last_error())


if __name__ == "__main__":
    if os.name == "nt":
        windows()
        print("Windows 自检通过")
    else:
        buffer = c.create_string_buffer(len(DATA))
        copy(c.addressof(buffer))
        print("Windows 内存分配与线程自检需要 Windows")
