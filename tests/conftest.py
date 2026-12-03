import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import mock_iis  # noqa: E402


@pytest.fixture(scope="session")
def mock_server():
    servers = {}

    def get(mode):
        if mode not in servers:
            servers[mode] = mock_iis.serve(0, mode)
        return f"http://127.0.0.1:{servers[mode].server_address[1]}/"

    yield get
    for s in servers.values():
        s.shutdown()
