import ctypes
import logging
import os
import platform
import shutil


class _MemoryStatusEx(ctypes.Structure):
    # Windows MEMORYSTATUSEX structure for querying total physical RAM.
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def is_admin():
    # Return True if running with Administrator (or root) privileges.
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def get_total_ram_gb():
    # Return total physical RAM in GB on Windows, or None if unavailable.
    if os.name != "nt":
        return None
    stat = _MemoryStatusEx()
    stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
        return round(stat.ullTotalPhys / (1024 ** 3), 2)
    return None


def check_environment(target_path="."):
    # Log OS version, RAM, free disk space, and stop if not running as Administrator.
    admin = is_admin()
    os_info = platform.platform()
    ram_gb = get_total_ram_gb()
    free_gb = round(shutil.disk_usage(target_path).free / (1024 ** 3), 2)

    logging.info("OS: %s", os_info)
    logging.info("RAM: %s GB", ram_gb if ram_gb is not None else "unknown")
    logging.info("Free disk space: %.2f GB", free_gb)
    logging.info("Administrator: %s", admin)

    if free_gb < 4.0:
        logging.warning("Low free space (%.2f GB) on evidence drive; memory capture may fail.", free_gb)

    if ram_gb is not None and free_gb < ram_gb * 1.1:
        logging.warning("Free space (%.2f GB) is less than RAM size (%.2f GB); the memory dump will not fit.", free_gb, ram_gb)

    if not admin:
        msg = "ERROR: Administrator privileges are required. Re-run as Administrator."
        logging.error(msg)
        raise PermissionError(msg)
        