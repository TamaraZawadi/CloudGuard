import logging

import pytest

from cloudguard.config.logging_config import configure_logging


def test_configure_logging_accepts_valid_level():
    configure_logging("DEBUG")

    logger = logging.getLogger("cloudguard")

    assert logger.getEffectiveLevel() == logging.DEBUG


def test_configure_logging_rejects_invalid_level():
    with pytest.raises(
        ValueError,
        match="Invalid logging level",
    ):
        configure_logging("INVALID")