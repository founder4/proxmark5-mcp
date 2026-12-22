import pytest

from pm5mcp import config, firmware

REQUIREMENTS = {
    "client": (config.CLIENT.is_file(), "the proxmark3 client is not built"),
    "images": (all(image.is_file() for image in firmware.IMAGES), "the firmware is not built"),
}


def pytest_runtest_setup(item):
    for marker, (available, reason) in REQUIREMENTS.items():
        if item.get_closest_marker(marker) and not available:
            pytest.skip(reason)


@pytest.fixture
def anyio_backend():
    return "asyncio"
