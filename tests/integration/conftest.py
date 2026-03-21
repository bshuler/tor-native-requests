"""Integration test configuration.

Provides session-scoped Tor tunnel fixtures and helpers for E2E tests.
"""

import time

import pytest
from tor_native_requests import TorConfig, create_session
from tor_native_requests._native import TorTunnel


def pytest_collection_modifyitems(config, items):
    """Auto-mark tests in the integration directory."""
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="session")
def tunnel():
    """Session-scoped Tor tunnel with default configuration.

    Bootstraps once (~60s) and is reused across all tests in the session.
    """
    config = TorConfig()
    t = TorTunnel(config.to_native())
    yield t
    t.close()


@pytest.fixture(scope="session")
def isolated_tunnel():
    """Session-scoped Tor tunnel with circuit isolation enabled.

    Bootstraps once (~60s) and is reused for isolation-specific tests.
    """
    config = TorConfig(isolation=True)
    t = TorTunnel(config.to_native())
    yield t
    t.close()


@pytest.fixture
def tor_session(tunnel):
    """Function-scoped requests.Session backed by the shared tunnel.

    Uses create_session(tunnel=...) so the session does NOT close the tunnel.
    """
    session = create_session(tunnel=tunnel)
    yield session
    session.close()


@pytest.fixture(scope="session")
def retry_request():
    """Session-scoped retry helper for network-dependent operations.

    Returns a callable that retries a function up to max_retries times
    with exponential backoff. On final failure, raises the last exception.
    """

    def _retry(fn, max_retries=3, backoff=10):
        last_exc = None
        for attempt in range(max_retries):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries - 1:
                    time.sleep(backoff * (attempt + 1))
        raise last_exc

    return _retry
