#!/usr/bin/env python3
"""Smoke test for the Cyber Triage build of BitsParser.

Usage: smoke_test.py <BitsParser.exe or BitsParser>

Run it with the Python that has PyInstaller installed, on the platform the exe
was built for.

Makes the qmgr0.dat files it needs. The real-data check is BITSDbParserTest in
Cyber Triage, which runs the release on databases from real Windows hosts.
"""

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import uuid

from PyInstaller.archive.readers import PKG_ITEM_BINARY, CArchiveReader

# Bundled by PyInstaller, so the exe needs nothing installed on the machine.
if sys.platform == "win32":
    BUNDLED = ("python311.dll", "vcruntime140.dll", "ucrtbase.dll")
else:
    # Everything but glibc, which every mainstream Linux has.
    BUNDLED = ("libpython3.11.so",)

# The Linux exe must run on glibc 2.28 (RHEL 8), the oldest of any Linux still in support.
OLDEST_GLIBC = (2, 28)

# Markers in a qmgr0.dat file
QMGR_SIGNATURE = bytes.fromhex("13F72BC84099124A9F1A3AAEBD894EEA")
QUEUE_MARKER = bytes.fromhex("47445F00A9BDBA449851C47BB6C07ACE")
TRANSFER_MARKER = bytes.fromhex("36DA56776F515A43ACAC44A248FFF34D")

JOB_ID = "0f0e0d0c-0b0a-0908-0706-050403020100"
SOURCE_URL = "http://example.com/a.bin"

# One database per layout: name, bytes in front of the signature, job delimiter, destination path
OLD_DATABASES = (
    ("Windows XP", 16, "DD63784CCDD8F74A82EF8553C0B640C4", "C:\\Temp\\a.bin"),
    ("Windows 7", 16, "8C93EA64030F6840B46FF97FE51D4DCD", "C:\\Temp\\a.bin"),
    ("Windows 8.1", 24, "8C93EA64030F6840B46FF97FE51D4DCD", "C:\\Temp\\a.bin"),
    ("Windows 10 1511", 24, "B346ED3D3B10F944BC2FE8378BD31986", "\\\\?\\C:\\Temp\\a.bin"),
)


def run(arguments):
    """Runs a command and returns its exit code and combined output."""
    result = subprocess.run(
        arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300
    )
    return result.returncode, result.stdout.decode("utf-8", "replace")


def text(value):
    """Returns a string the way BITS stores it: its length, then UTF-16 with a terminating null."""
    return struct.pack("<I", len(value) + 1) + (value + "\0").encode("utf-16-le")


def old_database(signature_offset, job_delimiter, destination):
    """Returns a qmgr0.dat file, the format before qmgr.db, that holds one job with one file."""
    delimiter = bytes.fromhex(job_delimiter)
    created = struct.pack("<Q", 131000000000000000)
    job = (
        struct.pack("<IIII", 0, 2, 0, 0)  # download, normal priority, queued
        + uuid.UUID(JOB_ID).bytes_le
        + text("Smoke test") + text("") + text("") + text("")
        + text("S-1-5-18")
        + bytes(8)
        + TRANSFER_MARKER
        + struct.pack("<I", 1)  # number of files
        + text(destination) + text(SOURCE_URL) + text("C:\\Temp\\BIT1.tmp")
        + struct.pack("<QQB", 5, 10, 1)
        + text("C:\\") + text("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\")
        + TRANSFER_MARKER
        + struct.pack("<IIII", 0, 0, 600, 1209600)
        + created * 3 + bytes(14) + created * 2
    )
    return (
        bytes(signature_offset)
        + QMGR_SIGNATURE
        + QUEUE_MARKER + struct.pack("<I", 1) + delimiter + job + delimiter + QUEUE_MARKER
        + QMGR_SIGNATURE
        + bytes(4096)
    )


def check_old_databases(exe, directory):
    """Parses one database per old layout and returns what is wrong with the results."""
    failures = []
    for name, signature_offset, job_delimiter, destination in OLD_DATABASES:
        database = os.path.join(directory, "qmgr0.dat")
        out = os.path.join(directory, f"{name}.json")
        with open(database, "wb") as file_object:
            file_object.write(old_database(signature_offset, job_delimiter, destination))

        exit_code, output = run([exe, "-i", database, "-o", out, "--carvedb", "--no-sid-lookup"])
        found = []
        if os.path.isfile(out):
            with open(out, encoding="utf-8") as file_object:
                found = [
                    (job.get("JobId"), file.get("DestFile"), file.get("SourceURL"))
                    for job in json.load(file_object)["jobs"]
                    for file in job.get("Files", [{}])
                ]
        print(f"{name} database: exit code {exit_code}, jobs {found}")
        if exit_code != 0 or found != [(JOB_ID, destination, SOURCE_URL)]:
            failures.append(f"the {name} database gave exit code {exit_code} and {found}: {output}")
    return failures


def glibc_needed(path):
    """Returns the newest glibc symbol version an ELF file needs, or None."""
    exit_code, output = run(["objdump", "-p", path])
    if exit_code != 0:
        raise RuntimeError(f"objdump -p {path} exited with {exit_code}: {output}")
    versions = re.findall(r"\bGLIBC_(\d+(?:\.\d+)+)", output)
    return max((tuple(int(part) for part in version.split(".")) for version in versions), default=None)


def glibc_needed_by(exe, archive):
    """Returns the newest glibc version the exe and each binary it bundles need."""
    needed = {os.path.basename(exe): glibc_needed(exe)}
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "binary")
        for name, (*_, typecode) in archive.toc.items():
            if typecode == PKG_ITEM_BINARY:
                with open(path, "wb") as file_object:
                    file_object.write(archive.extract(name))
                needed[name] = glibc_needed(path)
    return needed


def dotted(version):
    return ".".join(str(part) for part in version) if version else "none"


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2

    exe = os.path.abspath(sys.argv[1])
    failures = []

    exit_code, output = run([exe, "-h"])
    print(f"-h: exit code {exit_code}")
    if exit_code != 0 or "--no-sid-lookup" not in output:
        failures.append(f"-h exited with {exit_code} or does not offer --no-sid-lookup")

    with tempfile.TemporaryDirectory() as directory:
        zeros = os.path.join(directory, "zeros.db")
        with open(zeros, "wb") as file_object:
            file_object.write(bytes(65536))
        out = os.path.join(directory, "zeros.json")

        # The arguments Cyber Triage passes, in BitsParserCommand.
        exit_code, output = run(
            [exe, "-i", zeros, "-o", out, "--carvedb", "--no-sid-lookup"]
        )
        document = None
        if os.path.isfile(out):
            with open(out, encoding="utf-8") as file_object:
                document = json.load(file_object)
        print(f"zero-filled file: exit code {exit_code}, output {document}")
        # Cyber Triage reports an unreadable database from the exit code
        if exit_code != 1 or document is not None:
            failures.append(
                f"a zero-filled file gave exit code {exit_code} and {document}, "
                "expected exit code 1 and no output"
            )

        failures.extend(check_old_databases(exe, directory))

    archive = CArchiveReader(exe)
    names = [name.lower() for name in archive.toc]
    missing = [name for name in BUNDLED if not any(name in entry for entry in names)]
    print(f"archive: {len(names)} entries, missing {missing}")
    if missing:
        failures.append(f"the exe does not bundle {missing}")

    if sys.platform.startswith("linux"):
        needed = glibc_needed_by(exe, archive)
        newest = max(filter(None, needed.values()), default=None)
        too_new = sorted(
            f"{name} ({dotted(version)})" for name, version in needed.items() if version and version > OLDEST_GLIBC
        )
        print(f"glibc: newest needed {dotted(newest)}, allowed {dotted(OLDEST_GLIBC)}, too new {too_new}")
        if newest is None:
            failures.append("objdump found no glibc versions, so the glibc check did not run")
        elif too_new:
            failures.append(f"these need a glibc newer than {dotted(OLDEST_GLIBC)}: {too_new}")

    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print("PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
