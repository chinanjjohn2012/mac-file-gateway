"""RC119 O1 synthetic fixture only: self-observation from this pytest process."""
import json
import os
from pathlib import Path
import sys
import time

import pytest


@pytest.hookimpl(trylast=True)
def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if exitstatus != 0:
        return
    value = {
        'pid': os.getpid(),
        'observed_ns': time.time_ns(),
        'executable': sys.executable,
        'resolved': str(Path(sys.executable).resolve(strict=True)),
        'prefix': sys.prefix,
        'base_prefix': sys.base_prefix,
        'version': sys.version,
        'cache_tag': sys.implementation.cache_tag,
        'pytest_path': pytest.__file__,
        'pytest_resolved': str(Path(pytest.__file__).resolve(strict=True)),
        'pytest_version': pytest.__version__,
    }
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)
    if len(encoded) <= 8192:
        terminalreporter.write_line('RC119_O1_OBSERVATION=' + encoded)
