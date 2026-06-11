# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import os
import platform
import sys
from pathlib import Path

def is_admin() -> bool:
    try:
        if platform.system().lower() == "windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False

def environment_info() -> dict:
    return {"python": sys.version.split()[0], "platform": platform.platform(), "cwd": str(Path.cwd()), "admin": is_admin()}
