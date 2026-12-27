#!/usr/bin/env python3
"""Smoke test for the Cyber Triage build of BitsParser.

Usage: smoke_test.py <BitsParser.exe or BitsParser>

Run it with the Python that has PyInstaller installed, on the platform the exe
was built for.

Makes the qmgr0.dat files and the transaction logs it needs. The real-data check is BITSDbParserTest in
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

# What a job record and a file record start with in qmgr.db and its transaction logs
JOB_RECORD = bytes.fromhex("A15609E143AFC94292E66F9856EBA7F6")
UPLOAD_RECORD = bytes.fromhex("D057568F2C013E4EAD2CF4A5D7656FAF")  # in front of JOB_RECORD
FILE_RECORD = bytes.fromhex("E4CF9E5146D99743B73E268513051AB2")
ESE_SIGNATURE = bytes.fromhex("EFCDAB89")

# Times as Windows stores them, in 100-nanosecond steps
CREATED = 131000000000000000  # 2016-02-15T08:53:20Z
MINUTE = 600000000


def run(arguments):
    """Runs a command and returns its exit code and combined output."""
    result = subprocess.run(
        arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300
    )
    return result.returncode, result.stdout.decode("utf-8", "replace")


def text(value):
    """Returns a string the way BITS stores it: its length, then UTF-16 with a terminating null."""
    return struct.pack("<I", len(value) + 1) + (value + "\0").encode("utf-16-le")


def file_entry(destination, source=SOURCE_URL):
    """Returns what BITS stores about a file."""
    return (
        text(destination) + text(source) + text("C:\\Temp\\BIT1.tmp")
        + struct.pack("<QQB", 5, 10, 1)
        + text("C:\\") + text("\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\")
    )


def job_entry(job_id, state, files, job_type=0, name="Smoke test", errors=(), changed=CREATED):
    """Returns what BITS stores about a job with one file. files is the file itself, or its GUID since qmgr.db."""
    return (
        struct.pack("<IIII", 0, 2, state, job_type)  # normal priority
        + uuid.UUID(job_id).bytes_le
        + text(name) + text("") + text("") + text("")
        + text("S-1-5-18")
        + bytes(8)
        + TRANSFER_MARKER
        + struct.pack("<I", 1)  # number of files
        + files
        + TRANSFER_MARKER
        + struct.pack("<I", len(errors)) + b"".join(errors)
        + struct.pack("<III", 0, 600, 1209600)
        + struct.pack("<QQQ", CREATED, CREATED + 10 * MINUTE, changed) + bytes(14) + struct.pack("<QQ", CREATED, CREATED)
    )


def log_file(*records):
    """Returns a transaction log with these records, some space apart."""
    return bytes(4096) + b"".join(record + bytes(512) for record in records)


def old_database(signature_offset, job_delimiter, destination):
    """Returns a qmgr0.dat file, the format before qmgr.db, that holds one job with one file."""
    delimiter = bytes.fromhex(job_delimiter)
    job = job_entry(JOB_ID, 0, file_entry(destination))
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


def check_directory(exe, directory):
    """Parses a directory with transaction logs, and one with two old databases. Returns what is wrong with the results."""
    failures = []
    file_id = uuid.UUID("00000001-0000-0000-0000-000000000000").bytes_le
    other_job_id = JOB_ID.replace("0f0e", "1f1e")
    destination = "C:\\Temp\\a.bin"

    # The file is only in the oldest log. The job was queued when that was written, and is transferred in the newest.
    logs = {
        "edb.log": log_file(JOB_RECORD + job_entry(JOB_ID, 6, file_id)),
        "edb00001.log": log_file(JOB_RECORD + job_entry(other_job_id, 0, file_id)),
        "edbtmp.log": log_file(
            file_id + bytes(6) + FILE_RECORD + file_entry(destination) + bytes(37), JOB_RECORD + job_entry(JOB_ID, 0, file_id)
        ),
    }
    remnant = bytes(4) + ESE_SIGNATURE + log_file(JOB_RECORD + job_entry(JOB_ID, 3, file_id))
    files = [(destination, SOURCE_URL)]
    logs_expected = [
        (JOB_ID, "queued", files, "edbtmp.log"),
        (other_job_id, "queued", files, "edb00001.log"),
        (JOB_ID, "transferred", files, "edb.log"),
    ]
    old = {
        "qmgr0.dat": old_database(16, OLD_DATABASES[1][2], destination),
        "qmgr1.dat": old_database(16, OLD_DATABASES[1][2], "C:\\Temp\\b.bin"),
    }
    old_expected = [
        (JOB_ID, "queued", files, "qmgr0.dat"),
        (JOB_ID, "queued", [("C:\\Temp\\b.bin", SOURCE_URL)], "qmgr1.dat"),
    ]
    cases = (
        ("logs", logs, 0, logs_expected),
        # The jobs in the logs are not lost when the database is unreadable, and the exit code still reports it
        ("logs and a damaged database", {**logs, "qmgr.db": bytes(65536)}, 1, logs_expected),
        # What such a database has left of a job is still found, and is older than what the logs have
        ("logs and a database without an index", {**logs, "qmgr.db": remnant}, 1, [(JOB_ID, "suspended", files, "qmgr.db")] + logs_expected),
        ("old databases", old, 0, old_expected),
    )
    for name, contents, expected_code, expected in cases:
        queue = os.path.join(directory, name)
        out = os.path.join(directory, f"{name}.json")
        os.mkdir(queue)
        for file_name, content in contents.items():
            with open(os.path.join(queue, file_name), "wb") as file_object:
                file_object.write(content)

        # The arguments Cyber Triage passes, in BitsParserCommand.
        exit_code, output = run([exe, "-i", queue, "-o", out, "--carveall", "--no-sid-lookup"])
        found = []
        if os.path.isfile(out):
            with open(out, encoding="utf-8") as file_object:
                found = [
                    (
                        job.get("JobId"),
                        job.get("JobState"),
                        [(file.get("DestFile"), file.get("SourceURL")) for file in job.get("Files", [])],
                        job.get("SourceFile"),
                    )
                    for job in json.load(file_object)["jobs"]
                    if "JobId" in job
                ]
        print(f"directory with {name}: exit code {exit_code}, jobs {found}")
        if exit_code != expected_code or found != expected:
            failures.append(f"the directory with {name} gave exit code {exit_code} and {found}: {output}")
    return failures


def check_records(exe, directory):
    """Parses a log with an upload and with jobs that have an error. Returns what is wrong with the results."""
    download_id, old_id = (JOB_ID.replace("0f0e", start) for start in ("1f1e", "2f2e"))
    upload_file, download_file, damaged_file = (
        uuid.UUID(f"0000000{number}-0000-0000-0000-000000000000").bytes_le for number in (1, 2, 3)
    )
    # A path with a variable is a path like any other, and not to be filled in from the machine that runs this
    source, destination = "\\\\server\\share\\report.zip", "C:\\Temp\\%PATH%$HOME\\\u00fc.bin"
    # The error code has 4 bytes, and 8 in Windows 10 version 1709
    error = struct.pack("<IIIIIB", 0x80072EE7, 5, 0, 0, 0, 0)
    old_error = struct.pack("<QIIIIB", 0x80072EE7, 5, 0, 0, 0, 0)
    queue = os.path.join(directory, "records")
    out = os.path.join(directory, "records.json")
    os.mkdir(queue)
    with open(os.path.join(queue, "edb.log"), "wb") as file_object:
        file_object.write(log_file(
            # The file of an upload has a time in front
            upload_file + bytes(6) + FILE_RECORD + struct.pack("<Q", CREATED) + file_entry(source) + bytes(37),
            download_file + bytes(6) + FILE_RECORD + file_entry(destination) + bytes(37),
            damaged_file + bytes(6) + FILE_RECORD + file_entry("overwritten", "overwritten") + bytes(37),
            # A name with a control character, and with what a longer one has left after its end
            UPLOAD_RECORD + JOB_RECORD + job_entry(JOB_ID, 5, upload_file, 1, "Pr\u00fcfung\a\0\u7396", [error], CREATED + 2 * MINUTE),
            JOB_RECORD + job_entry(download_id, 4, download_file, errors=[error], changed=CREATED + 3 * MINUTE),
            # With two errors, these times also give a date when read with the wrong size
            JOB_RECORD + job_entry(old_id, 4, download_file, errors=[old_error, old_error], changed=CREATED + 4 * MINUTE),
        ))
    created = "2016-02-15T08:53:20Z"
    expected = [
        (JOB_ID, "upload", "transient_error", "Pr\u00fcfung", created, "2016-02-15T08:55:20Z", [source]),
        (download_id, "download", "error", "Smoke test", created, "2016-02-15T08:56:20Z", [destination]),
        (old_id, "download", "error", "Smoke test", created, "2016-02-15T08:57:20Z", [destination]),
    ]

    exit_code, output = run([exe, "-i", queue, "-o", out, "--carveall", "--no-sid-lookup"])
    found = []
    if os.path.isfile(out):
        with open(out, encoding="utf-8") as file_object:
            found = [
                tuple(job.get(field) for field in ("JobId", "JobType", "JobState", "JobName", "CreationTime", "ModifiedTime"))
                + ([file.get("DestFile") for file in job.get("Files", [])],)
                for job in json.load(file_object)["jobs"]
            ]
    print(f"upload and errors: exit code {exit_code}, jobs {ascii(found)}")
    if exit_code != 0 or found != expected:
        return [f"the log with an upload and errors gave exit code {exit_code} and {ascii(found)}: {output}"]
    return []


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
        failures.extend(check_directory(exe, directory))
        failures.extend(check_records(exe, directory))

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
