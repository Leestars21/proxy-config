"""Fictional local named-pipe HTTP checks; never connect to a real client."""
import contextlib
import io
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import patch
import uuid

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_controller import controller_session, NamedPipeSession


@unittest.skipUnless(sys.platform == "win32", "Windows named-pipe transport")
class LocalControllerTests(unittest.TestCase):
    def fictional_server(self, response, delay=0):
        import pywintypes
        import win32file
        import win32pipe
        name = "\\\\.\\pipe\\fictional-unified-test-" + uuid.uuid4().hex
        handle = win32pipe.CreateNamedPipe(
            name, win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
            1, 65536, 65536, 0, None)
        captured = []
        errors = []

        def serve():
            try:
                try:
                    win32pipe.ConnectNamedPipe(handle, None)
                except pywintypes.error as error:
                    if error.winerror != 535:
                        raise
                request = b""
                while b"\r\n\r\n" not in request:
                    _, chunk = win32file.ReadFile(handle, 65536)
                    request += chunk
                captured.append(request)
                if delay:
                    time.sleep(delay)
                win32file.WriteFile(handle, response)
                win32file.FlushFileBuffers(handle)
            except pywintypes.error as error:
                if error.winerror not in {109, 232}:
                    errors.append(error.winerror)
            finally:
                handle.Close()

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        return "npipe:" + name, worker, captured, errors

    def test_get_put_content_length_chunked_status_json_and_secret_stay_local(self):
        body = json.dumps({"providers": {"fictional-source": {"proxies": [{"name": "fictional-node"}]}}}).encode()
        cases = [
            ("GET", b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
             + str(len(body)).encode() + b"\r\n\r\n" + body, 200, body),
            ("PUT", b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n"
             + b"6\r\n{\"ok\":\r\n6\r\nfalse}\r\n0\r\n\r\n", 503, b'{"ok":false}'),
        ]
        for method, payload, status, expected in cases:
            with self.subTest(method=method):
                endpoint, server, captured, errors = self.fictional_server(payload)
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), \
                        patch.dict("os.environ", {"HTTP_PROXY": "http://fictional.invalid:8888"}):
                    session = controller_session(endpoint)
                    session.headers["Authorization"] = "Bearer fictional-pipe-secret"
                    response = getattr(session, method.lower())(endpoint + "/providers/proxies", timeout=2)
                    session.close()
                server.join(timeout=2)
                self.assertFalse(server.is_alive())
                self.assertEqual(errors, [])
                self.assertFalse(session.trust_env)
                self.assertIsInstance(response, requests.Response)
                self.assertEqual(response.status_code, status)
                self.assertEqual(response.content, expected)
                self.assertEqual(response.json(), json.loads(expected))
                self.assertEqual(output.getvalue(), "")
                self.assertNotIn(endpoint, response.url)
                self.assertNotIn("fictional-pipe-secret", response.url)
                self.assertIn(method.encode() + b" /providers/proxies HTTP/1.1\r\n", captured[0])
                self.assertIn(b"Authorization: Bearer fictional-pipe-secret\r\n", captured[0])
                if status == 503:
                    with self.assertRaises(requests.HTTPError):
                        response.raise_for_status()

    def test_invalid_pipe_rejected_and_timeout_cancels_blocked_read(self):
        invalid = ["npipe:\\\\fictional-server\\pipe\\name", "npipe:\\\\.\\pipe\\..",
                   "npipe:\\\\.\\pipe\\name/extra", "npipe:\\\\.\\pipe\\name\\extra",
                   "npipe:\\\\.\\pipe\\name?token=fictional-token", "npipe:\\\\.\\pipe\\name\r\nsecret"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            for endpoint in invalid:
                with self.subTest(endpoint=endpoint):
                    with self.assertRaisesRegex(requests.exceptions.InvalidURL, "^local_named_pipe_invalid$"):
                        NamedPipeSession(endpoint)
            endpoint, server, captured, errors = self.fictional_server(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", delay=0.5)
            session = NamedPipeSession(endpoint)
            session.headers["Authorization"] = "Bearer fictional-pipe-secret"
            started = time.monotonic()
            with self.assertRaisesRegex(requests.Timeout, "^local_controller_timeout$"):
                session.get(endpoint + "/providers/proxies", timeout=0.08)
            elapsed = time.monotonic() - started
            session.close()
            server.join(timeout=2)
            deadline = time.monotonic() + 1
            while session._workers and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertLess(elapsed, 0.5)
        self.assertFalse(server.is_alive())
        self.assertEqual(session._workers, {})
        self.assertEqual(errors, [])
        self.assertEqual(len(captured), 1)
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
