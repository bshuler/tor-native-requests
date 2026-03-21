"""Comprehensive E2E integration tests for tor-native-requests.

These tests require a working internet connection and will be slow
(Tor bootstrap takes 30-60 seconds per tunnel).

Tunnels are shared via session-scoped fixtures to minimize bootstrap time.
Total bootstraps per run: 5 (2 session fixtures + 3 tests needing own tunnels).
"""

import io
import os
import shutil
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

import pytest

pytestmark = [pytest.mark.integration, pytest.mark.timeout(120)]


class TestTorSocketRaw:
    """Tests for raw TorSocket API with real Tor connections."""

    def test_http_cleartext(self, tunnel, retry_request):
        """TorSocket: connect, send, recv, getpeername, close over cleartext HTTP."""
        from tor_native_requests.socket import TorSocket

        def _do():
            sock = TorSocket(tunnel)
            sock.connect(("httpbin.org", 80))
            assert sock.getpeername() == ("httpbin.org", 80)
            sock.send(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            sock.close()
            assert response.startswith(b"HTTP/1.1 200")
            assert b'"Host": "httpbin.org"' in response or b'"Host":"httpbin.org"' in response

        retry_request(_do)

    def test_sendall_and_recv_into(self, tunnel, retry_request):
        """TorSocket: sendall and recv_into methods."""
        from tor_native_requests.socket import TorSocket

        def _do():
            sock = TorSocket(tunnel)
            sock.connect(("httpbin.org", 80))
            sock.sendall(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
            buf = bytearray(4096)
            n = sock.recv_into(buf)
            assert n > 0
            response = bytes(buf[:n])
            assert response.startswith(b"HTTP/1.1 200")
            sock.close()

        retry_request(_do)

    def test_tls_manual_wrap(self, tunnel):
        """TorSocket: wrap_tls, TorTlsSocket send/recv/version/cipher/cert."""
        from tor_native_requests.socket import TorSocket

        sock = TorSocket(tunnel)
        sock.connect(("httpbin.org", 443))
        tls_sock = sock.wrap_tls("httpbin.org")

        # TLS metadata
        assert "TLS" in (tls_sock.version() or "")
        cipher = tls_sock.cipher()
        assert cipher is not None
        assert len(cipher) == 3
        cert = tls_sock.getpeercert()
        assert "subject" in cert
        assert tls_sock.getpeername() == ("httpbin.org", 443)

        # Use sendall for the request
        tls_sock.sendall(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")

        # Use recv_into for part of the response
        buf = bytearray(8192)
        n = tls_sock.recv_into(buf)
        assert n > 0
        response = bytes(buf[:n])
        assert b"HTTP/1.1 200" in response

        # Read rest with recv
        while True:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            response += chunk

        tls_sock.close()

    def test_makefile_and_tls_makefile(self, tunnel):
        """TorSocket.makefile and TorTlsSocket.makefile return readable file objects."""
        from tor_native_requests.socket import TorSocket

        # Test TorSocket.makefile
        sock = TorSocket(tunnel)
        sock.connect(("httpbin.org", 80))
        sock.send(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
        f = sock.makefile("rb")
        assert isinstance(f, io.IOBase)
        status_line = f.readline()
        assert b"200" in status_line
        f.close()
        sock.close()

        # Test TorTlsSocket.makefile
        sock2 = TorSocket(tunnel)
        sock2.connect(("httpbin.org", 443))
        tls_sock = sock2.wrap_tls("httpbin.org")
        tls_sock.sendall(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
        tf = tls_sock.makefile("rb")
        assert isinstance(tf, io.IOBase)
        tls_status = tf.readline()
        assert b"200" in tls_status
        tf.close()
        tls_sock.close()

    def test_context_manager_and_tls_context_manager(self, tunnel):
        """TorSocket and TorTlsSocket context managers close properly."""
        from tor_native_requests.socket import TorSocket

        # TorSocket context manager
        with TorSocket(tunnel) as sock:
            assert sock is not None
            sock.connect(("httpbin.org", 80))
        assert sock._closed is True

        # TorTlsSocket context manager
        sock2 = TorSocket(tunnel)
        sock2.connect(("httpbin.org", 443))
        with sock2.wrap_tls("httpbin.org") as tls_sock:
            assert tls_sock is not None
        assert tls_sock._closed is True


class TestAsyncTorSocket:
    """Tests for AsyncTorSocket with real Tor connections."""

    async def test_connect_send_recv_sendall(self, tunnel):
        """AsyncTorSocket: connect, send, recv, sendall."""
        from tor_native_requests.async_socket import AsyncTorSocket

        # Test send()
        sock = AsyncTorSocket(tunnel)
        await sock.connect(("httpbin.org", 80))
        await sock.send(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
        response = b""
        while True:
            chunk = await sock.recv(4096)
            if not chunk:
                break
            response += chunk
        assert response.startswith(b"HTTP/1.1 200")
        await sock.close()

        # Test sendall()
        sock2 = AsyncTorSocket(tunnel)
        await sock2.connect(("httpbin.org", 80))
        await sock2.sendall(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
        response2 = await sock2.recv(4096)
        assert response2.startswith(b"HTTP/1.1 200")
        await sock2.close()

    async def test_context_manager(self, tunnel):
        """AsyncTorSocket async context manager closes properly."""
        from tor_native_requests.async_socket import AsyncTorSocket

        async with AsyncTorSocket(tunnel) as sock:
            assert sock is not None
            await sock.connect(("httpbin.org", 80))
        assert sock._closed is True


class TestTunnelLifecycle:
    """Tests for TorTunnel and TorStream lifecycle methods."""

    @pytest.mark.timeout(180)
    def test_tunnel_is_alive_lifecycle_and_closed_operations(self):
        """TorTunnel: is_alive before/after close, create_stream on closed tunnel."""
        from tor_native_requests import TorConfig
        from tor_native_requests._native import TorTunnel

        config = TorConfig()
        own_tunnel = TorTunnel(config.to_native())
        assert own_tunnel.is_alive() is True

        own_tunnel.close()
        assert own_tunnel.is_alive() is False

        # Attempt to use the closed tunnel
        with pytest.raises((RuntimeError, OSError)):
            own_tunnel.create_stream("httpbin.org", 80)

    @pytest.mark.timeout(180)
    def test_stream_is_connected_lifecycle(self, tunnel, retry_request):
        """TorStream: is_connected before/after close."""

        def _do():
            stream = tunnel.create_stream("httpbin.org", 80)
            assert stream.is_connected() is True
            stream.close()
            assert stream.is_connected() is False

        retry_request(_do)

    @pytest.mark.timeout(180)
    def test_create_isolated_stream(self, isolated_tunnel, retry_request):
        """TorTunnel.create_isolated_stream works and can send/recv data."""

        def _connect():
            stream = isolated_tunnel.create_isolated_stream("httpbin.org", 80)
            assert stream.is_connected() is True
            stream.send(b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\nConnection: close\r\n\r\n")
            data = stream.recv(4096)
            assert data.startswith(b"HTTP/1.1 200")
            stream.close()

        retry_request(_connect)


class TestTorConfig:
    """Tests for TorConfig with real Tor bootstrap."""

    @pytest.mark.timeout(180)
    def test_custom_data_dir(self):
        """TorConfig(data_dir=...) uses the specified directory for Tor state."""
        from tor_native_requests import TorConfig
        from tor_native_requests._native import TorTunnel

        data_dir = os.path.join(os.path.expanduser("~"), f".tor-test-{uuid.uuid4().hex[:8]}")
        try:
            config = TorConfig(data_dir=data_dir)
            own_tunnel = TorTunnel(config.to_native())

            assert own_tunnel.is_alive() is True
            assert os.path.isdir(data_dir)

            # Verify tunnel is functional (with retry for Tor flakiness)
            def _check():
                stream = own_tunnel.create_stream("httpbin.org", 80)
                stream.send(
                    b"GET /get HTTP/1.1\r\nHost: httpbin.org\r\n" b"Connection: close\r\n\r\n"
                )
                data = stream.recv(4096)
                assert data.startswith(b"HTTP/1.1 200")
                stream.close()

            # Inline retry since we can't use fixture in non-fixture test
            import time

            for attempt in range(3):
                try:
                    _check()
                    break
                except Exception:
                    if attempt == 2:
                        raise
                    time.sleep(10 * (attempt + 1))

            own_tunnel.close()
        finally:
            if os.path.exists(data_dir):
                shutil.rmtree(data_dir, ignore_errors=True)

    def test_bridges_raises_value_error(self):
        """TorConfig(bridges=...) raises ValueError during TorTunnel construction."""
        from tor_native_requests import TorConfig
        from tor_native_requests._native import TorTunnel

        config = TorConfig(
            bridges=[
                "obfs4 192.0.2.1:443 B3C4D5E6F7A8B3C4D5E6"
                "F7A8B3C4D5E6F7A8B3C4 cert=dGVzdA== iat-mode=0"
            ]
        )
        native_config = config.to_native()  # This succeeds

        with pytest.raises(ValueError, match="(?i)not.*support|bridge"):
            TorTunnel(native_config)


class TestHighLevelAPI:
    """Tests for create_session() and tor_context() with real Tor."""

    @pytest.mark.timeout(180)
    def test_create_session_tor_check(self, tunnel, retry_request):
        """create_session(tunnel=...) routes through Tor (IsTor check)."""
        from tor_native_requests import create_session

        session = create_session(tunnel=tunnel)
        try:
            resp = retry_request(
                lambda: session.get("https://check.torproject.org/api/ip", timeout=60)
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["IsTor"] is True
            assert len(data["IP"]) > 0
        finally:
            session.close()

    @pytest.mark.timeout(180)
    def test_create_session_https(self, tunnel, retry_request):
        """create_session(tunnel=...) makes HTTPS requests successfully."""
        from tor_native_requests import create_session

        session = create_session(tunnel=tunnel)
        try:
            resp = retry_request(lambda: session.get("https://httpbin.org/get", timeout=60))
            assert resp.status_code == 200
            data = resp.json()
            assert "headers" in data
        finally:
            session.close()

    @pytest.mark.timeout(180)
    def test_tor_context_full_and_reentrance(self):
        """tor_context: monkeypatching, request routing, yielded tunnel, reentrance guard."""
        import socket as stdlib_socket

        import requests
        from tor_native_requests import tor_context

        original_socket = stdlib_socket.socket

        with tor_context() as ctx_tunnel:
            # Verify monkeypatching
            assert getattr(stdlib_socket.socket, "_tor_active", False) is True

            # Verify yielded tunnel
            assert hasattr(ctx_tunnel, "is_alive")
            assert hasattr(ctx_tunnel, "create_stream")
            assert hasattr(ctx_tunnel, "close")
            assert ctx_tunnel.is_alive() is True

            # Verify requests route through Tor
            resp = requests.get("https://check.torproject.org/api/ip", timeout=60)
            data = resp.json()
            assert data.get("IsTor") is True

            # Verify reentrance guard
            with pytest.raises(RuntimeError, match="cannot be nested"):
                with tor_context():
                    pass

        # Verify restoration
        assert stdlib_socket.socket is original_socket


class TestConcurrencyAndReliability:
    """Tests for concurrent and sequential request patterns."""

    @pytest.mark.timeout(300)
    def test_concurrent_requests(self, tunnel, retry_request):
        """5 concurrent requests through the same tunnel all succeed."""
        from tor_native_requests import create_session

        def make_request(i):
            session = create_session(tunnel=tunnel)
            try:
                return retry_request(lambda: session.get("https://httpbin.org/get", timeout=60))
            finally:
                session.close()

        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {executor.submit(make_request, i): i for i in range(5)}
            results = []
            for future in as_completed(futures):
                resp = future.result()
                assert resp.status_code == 200
                assert resp.json() is not None
                results.append(resp)

        assert len(results) == 5

    @pytest.mark.timeout(300)
    def test_multiple_sequential_requests(self, tunnel, retry_request):
        """5 sequential requests through the same session all succeed."""
        from tor_native_requests import create_session

        session = create_session(tunnel=tunnel)
        try:
            for i in range(5):
                resp = retry_request(lambda: session.get("https://httpbin.org/get", timeout=60))
                assert resp.status_code == 200
        finally:
            session.close()


class TestOnionService:
    """Tests for .onion hidden service access."""

    @pytest.mark.timeout(300)
    def test_onion_service_access(self, tor_session, retry_request):
        """Access a .onion service through Tor."""
        resp = retry_request(
            lambda: tor_session.get(
                "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
                timeout=120,
            )
        )
        assert resp.status_code == 200
        body = resp.text.lower()
        assert "<html" in body or "<!doctype" in body


class TestErrorPaths:
    """Tests for error conditions and edge cases."""

    def test_connect_unreachable_host(self, tunnel, retry_request):
        """Connecting to an unreachable host raises an error but tunnel survives."""
        from tor_native_requests.socket import TorSocket

        sock = TorSocket(tunnel)
        with pytest.raises((OSError, ConnectionRefusedError, ConnectionError)):
            sock.connect(("192.0.2.1", 80))

        # Verify the shared tunnel is still functional (with retry)
        def _verify():
            stream = tunnel.create_stream("httpbin.org", 80)
            assert stream.is_connected() is True
            stream.close()

        retry_request(_verify)
