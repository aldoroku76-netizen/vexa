import ctypes
import os
import sys
import tkinter as tk

from vexa.resource_resolver import get_resource_path

APP_USER_MODEL_ID = "timotius.vexa.pe.forensic.auditor.v4"


def init_windows_app_id() -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
        except Exception:
            pass


def apply_hwnd_icon_and_dark_titlebar(hwnd: int) -> None:
    """Apply VEXA window icon and Windows 11 DWM dark titlebar attributes to a native HWND."""
    if sys.platform != "win32" or not hwnd:
        return
    try:
        value = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(value), ctypes.sizeof(value))
        caption_color = ctypes.c_int(0x000B0909)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(caption_color), ctypes.sizeof(caption_color))
    except Exception:
        pass

    ico_path = get_resource_path(os.path.join("assets", "vexa_logo.ico"))
    if os.path.isfile(ico_path):
        try:
            image_icon = 1
            lr_loadfromfile = 0x0010
            wm_seticon = 0x0080
            hicon_big = ctypes.windll.user32.LoadImageW(None, ico_path, image_icon, 32, 32, lr_loadfromfile)
            hicon_small = ctypes.windll.user32.LoadImageW(None, ico_path, image_icon, 16, 16, lr_loadfromfile)
            if hicon_big:
                ctypes.windll.user32.SendMessageW(hwnd, wm_seticon, 1, hicon_big)
            if hicon_small:
                ctypes.windll.user32.SendMessageW(hwnd, wm_seticon, 0, hicon_small)
        except Exception:
            pass


def apply_window_icons_and_dark_titlebar(root: tk.Tk) -> None:
    ico_path = get_resource_path(os.path.join("assets", "vexa_logo.ico"))
    png_path = get_resource_path(os.path.join("assets", "vexa_logo_256.png"))

    if os.path.isfile(ico_path) and sys.platform == "win32":
        try:
            root.iconbitmap(default=ico_path)
        except Exception:
            pass

    if os.path.isfile(png_path):
        try:
            root._app_icon_ref = tk.PhotoImage(file=png_path)
            root.iconphoto(True, root._app_icon_ref)
        except Exception:
            pass

    if sys.platform == "win32":
        try:
            root.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
            apply_hwnd_icon_and_dark_titlebar(hwnd)
        except Exception:
            pass
