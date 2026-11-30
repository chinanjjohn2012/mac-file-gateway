"""Data-only selected-input collector: synthetic binary and refusal T0."""
import json
import os
from pathlib import Path
import struct
import subprocess

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "tools/local_mvp_selected_evidence.pl"
PERL = "/usr/bin/perl"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def parse(path):
    return subprocess.run(
        [PERL, "-MJSON::PP", "-e",
         "require $ARGV[0]; print JSON::PP->new->encode(macho_loads($ARGV[1]));",
         str(SCRIPT), str(path)],
        env=ENV, capture_output=True, text=True, timeout=10,
    )


def command(kind, name):
    value = name.encode("ascii") + b"\0"
    offset = 12 if kind & 0x7fffffff == 0x1c else 24
    length = (offset + len(value) + 7) // 8 * 8
    return (struct.pack("<III", kind, length, offset)
            + bytes(offset - 12) + value + bytes(length - offset - len(value)))


def thin(*commands, cpu=0x0100000c):
    body = b"".join(commands)
    return struct.pack("<8I", 0xfeedfacf, cpu, 0, 2, len(commands),
                       len(body), 0, 0) + body


@pytest.mark.parametrize("fat", [False, True])
def test_arm64_direct_load_metadata(tmp_path, fat):
    image = thin(command(0xc, "/usr/lib/libSystem.B.dylib"),
                 command(0x8000001c, "@loader_path/../lib"),
                 command(0x80000018, "@rpath/libfoo.dylib"))
    if fat:
        header = struct.pack(">7I", 0xcafebabe, 1, 0x0100000c, 0,
                             4096, len(image), 12)
        image = header + bytes(4096 - len(header)) + image
    target = tmp_path / "synthetic"
    target.write_bytes(image)
    result = parse(target)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [
        ["LOAD", "/usr/lib/libSystem.B.dylib"],
        ["RPATH", "@loader_path/../lib"],
        ["LOAD", "@rpath/libfoo.dylib"],
    ]


@pytest.mark.parametrize("image,reason", [
    (thin(command(0xc, "x"), cpu=0x01000007), "MACHO_HEADER"),
    (thin(struct.pack("<II", 0xc, 0)), "MACHO_COMMAND"),
    (thin(struct.pack("<6I", 0xc, 24, 24, 0, 0, 0)), "MACHO_NAME"),
    (thin(command(0xc, "bad\nname")), "MACHO_NAME"),
    (thin(command(0xc, "x"))[:-1], "MACHO_COMMANDS"),
    (struct.pack(">II", 0xcafebabe, 33), "MACHO_FAT_COUNT"),
])
def test_malformed_metadata_rejected(tmp_path, image, reason):
    target = tmp_path / "bad"
    target.write_bytes(image)
    result = parse(target)
    assert result.returncode != 0
    assert reason in result.stderr


def test_non_macho_is_read_not_executed(tmp_path):
    target = tmp_path / "untrusted-script"
    marker = tmp_path / "executed"
    target.write_text("#!/bin/sh\nprintf x > '" + str(marker) + "'\n")
    target.chmod(0o700)
    result = parse(target)
    assert result.returncode == 0
    assert json.loads(result.stdout) == []
    assert not marker.exists()


def test_collector_does_not_offer_install_or_native_entry(tmp_path):
    result = subprocess.run([PERL, str(SCRIPT), "--run", str(tmp_path)],
                            env=ENV, capture_output=True, text=True, timeout=10)
    assert result.returncode == 78
    assert "BLOCKED_SELECTED_CANDIDATE_CONSENT" in result.stderr
    assert "NATIVE=NOT_RUN" in result.stderr
    assert not list(tmp_path.iterdir())


def test_candidate_output_is_exclusive_and_private(tmp_path):
    path = tmp_path / "candidate"
    command = [PERL, "-e",
               "require $ARGV[0]; emit($ARGV[1], 'candidate only');",
               str(SCRIPT), str(path)]
    result = subprocess.run(command, env=ENV, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert path.read_text() == "candidate only"
    assert path.stat().st_mode & 0o777 == 0o600
    result = subprocess.run(command, env=ENV, capture_output=True, timeout=10)
    assert result.returncode != 0
    assert b"OUTPUT_EXISTS" in result.stderr
    assert path.read_text() == "candidate only"
