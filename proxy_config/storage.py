"""User-bound encrypted storage. Private state never has a plaintext disk fallback."""
from __future__ import annotations

import copy
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import tempfile


class StorageError(ValueError):
    pass


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_byte))]


def _crypt(data: bytes, decrypt: bool = False) -> bytes:
    if os.name != "nt":
        raise StorageError("windows_dpapi_required")
    buffer = ctypes.create_string_buffer(data, max(1, len(data)))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    target = _Blob()
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    method = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    method.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
                       ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    method.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    if not method(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise StorageError("dpapi_decrypt_failed" if decrypt else "dpapi_encrypt_failed")
    try:
        return ctypes.string_at(target.data, target.size)
    finally:
        kernel32.LocalFree(ctypes.cast(target.data, ctypes.c_void_p))


class Vault:
    """Atomic DPAPI vault, usable only by the Windows user that saved it."""
    MAGIC = b"PROXYCONFIG-DPAPI-1\n"

    def __init__(self, root: Path | str):
        self.root = Path(root)
        self.path = self.root / "workspace.dat"

    def load(self, default=None) -> dict:
        if not self.path.exists():
            return copy.deepcopy(default if default is not None else {})
        try:
            content = self.path.read_bytes()
            if not content.startswith(self.MAGIC):
                raise StorageError("vault_format_invalid")
            state = json.loads(_crypt(content[len(self.MAGIC):], decrypt=True).decode("utf-8"))
            if not isinstance(state, dict):
                raise StorageError("vault_state_invalid")
            return state
        except StorageError:
            raise
        except Exception:
            raise StorageError("vault_read_failed") from None

    def save(self, workspace: dict) -> None:
        content = self.MAGIC + _crypt(json.dumps(workspace, ensure_ascii=False,
                                                 separators=(",", ":")).encode("utf-8"))
        self.root.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.root, prefix=".vault-", delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        except Exception:
            raise StorageError("vault_save_failed") from None
        finally:
            if temporary and temporary.exists():
                temporary.unlink()
