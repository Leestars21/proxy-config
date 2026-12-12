"""Local HTTP controller transport without exposing pipe names or credentials."""
import ctypes
from ctypes import wintypes
import http.client
import io
import math
import queue
import re
import threading

import requests
from requests.structures import CaseInsensitiveDict


_PIPE = re.compile(r"npipe:(\\\\\.\\pipe\\[A-Za-z0-9_.-]{1,200})", re.IGNORECASE)


def _pipe_endpoint(endpoint):
    match = _PIPE.fullmatch(endpoint) if isinstance(endpoint, str) else None
    if not match or match[1].rsplit("\\", 1)[1] in {".", ".."}:
        raise requests.exceptions.InvalidURL("local_named_pipe_invalid")
    return match[1]


def _cancel_worker(worker):
    if not worker.is_alive() or worker.native_id is None:
        return
    try:
        import win32api
        import win32con
        handle = win32api.OpenThread(win32con.THREAD_TERMINATE, False, worker.native_id)
        try:
            cancel = ctypes.WinDLL("kernel32", use_last_error=True).CancelSynchronousIo
            cancel.argtypes = [wintypes.HANDLE]
            cancel.restype = wintypes.BOOL
            cancel(int(handle))
        finally:
            handle.Close()
    except Exception:
        pass


class _PipeReader(io.RawIOBase):
    def __init__(self, handle, stop):
        super().__init__()
        self.handle = handle
        self.stop = stop

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.stop.is_set():
            raise requests.Timeout("local_controller_timeout")
        import pywintypes
        import win32file
        try:
            _, data = win32file.ReadFile(self.handle, min(len(buffer), 65536))
        except pywintypes.error as error:
            if error.winerror in {109, 232}:
                return 0
            raise
        buffer[:len(data)] = data
        return len(data)


class _PipeSocket:
    def __init__(self, handle, stop):
        self.handle = handle
        self.stop = stop

    def makefile(self, mode):
        return io.BufferedReader(_PipeReader(self.handle, self.stop))


class NamedPipeSession:
    """Small requests-like session for HTTP GET/PUT on a local Windows pipe."""
    def __init__(self, endpoint):
        self._pipe = _pipe_endpoint(endpoint)
        self._endpoint = endpoint
        self.headers = CaseInsensitiveDict()
        self.trust_env = False
        self._lock = threading.Lock()
        self._workers = {}
        self._closed = False

    def get(self, url, timeout=8):
        return self._request("GET", url, timeout)

    def put(self, url, timeout=35):
        return self._request("PUT", url, timeout)

    def _request(self, method, url, timeout):
        if not isinstance(url, str) or not url.casefold().startswith(self._endpoint.casefold() + "/"):
            raise requests.exceptions.InvalidURL("local_named_pipe_invalid")
        path = url[len(self._endpoint):]
        if len(path) > 4096 or any(ord(char) < 33 or ord(char) > 126 for char in path):
            raise requests.exceptions.InvalidURL("local_controller_path_invalid")
        try:
            seconds = float(timeout)
            if not math.isfinite(seconds) or seconds <= 0:
                raise ValueError()
            headers = CaseInsensitiveDict(self.headers)
            headers.update({"Host": "localhost", "Connection": "close", "Content-Length": "0"})
            lines = [f"{method} {path} HTTP/1.1"]
            for name, value in headers.items():
                value = str(value)
                if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name) or "\r" in value or "\n" in value:
                    raise ValueError()
                lines.append(name + ": " + value)
            payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        except (TypeError, ValueError, UnicodeError):
            raise requests.RequestException("local_controller_request_invalid") from None
        result = queue.Queue(maxsize=1)
        stop = threading.Event()

        def exchange():
            handle = None
            try:
                import win32con
                import win32file
                import win32pipe
                if stop.is_set():
                    return
                win32pipe.WaitNamedPipe(self._pipe, max(1, min(int(seconds * 1000), 0xFFFFFFFE)))
                if stop.is_set():
                    return
                handle = win32file.CreateFile(self._pipe, win32con.GENERIC_READ | win32con.GENERIC_WRITE,
                                               0, None, win32con.OPEN_EXISTING, 0, None)
                if stop.is_set():
                    return
                win32file.WriteFile(handle, payload)
                with http.client.HTTPResponse(_PipeSocket(handle, stop)) as incoming:
                    incoming.begin()
                    body = incoming.read()
                    response = requests.Response()
                    response.status_code = incoming.status
                    response.reason = incoming.reason
                    response.headers = CaseInsensitiveDict(incoming.getheaders())
                    response._content = body
                    response.encoding = "utf-8"
                    response.url = "http://localhost" + path
                result.put(response)
            except Exception as error:
                winerror=getattr(error,'winerror',None)
                code='local_controller_pipe_error_'+str(winerror) if isinstance(winerror,int) else 'local_controller_request_failed'
                result.put(requests.ConnectionError(code))
            finally:
                if handle is not None:
                    try:
                        handle.Close()
                    except Exception:
                        pass
                with self._lock:
                    self._workers.pop(threading.current_thread(), None)

        worker = threading.Thread(target=exchange, name="local-controller-request", daemon=True)
        with self._lock:
            if self._closed:
                raise requests.ConnectionError("local_controller_session_closed")
            self._workers[worker] = stop
            worker.start()
        try:
            response = result.get(timeout=seconds)
        except queue.Empty:
            stop.set()
            _cancel_worker(worker)
            worker.join(timeout=0.1)
            if worker.is_alive():
                _cancel_worker(worker)
            raise requests.Timeout("local_controller_timeout") from None
        if isinstance(response, Exception):
            raise response from None
        return response

    def close(self):
        with self._lock:
            self._closed = True
            workers = list(self._workers.items())
        for worker, stop in workers:
            stop.set()
            _cancel_worker(worker)


def controller_session(endpoint):
    if isinstance(endpoint, str) and endpoint.startswith("npipe:"):
        return NamedPipeSession(endpoint)
    session = requests.Session()
    session.trust_env = False
    return session
