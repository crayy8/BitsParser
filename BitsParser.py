# Copyright 2021 FireEye, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
# the License. You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on 
# an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the 
# specific language governing permissions and limitations under the License.


import os
import sys
import json
import struct
import hashlib
import argparse
import datetime
import traceback

from ese.ese import ESENT_DB

# On Windows advapi32 will be used to resolve SIDs
try:
    import advapi32
except Exception:
    pass

import bits
from bits.const import JOB_DELIMITERS
from bits.structs import CONTROL, ERROR, FILE, JOB, METADATA
from construct import Array, Construct, ConstructError, Embedded, Int32ul, Seek, Struct, this


# The library has no job delimiter for Windows XP (NT 5.1)
JOB_DELIMITERS[0] = 'DD63784CCDD8F74A82EF8553C0B640C4'


class UntilMarker(Construct):
    """ Everything up to a marker. The library's DelimitedField does the same, but one byte at a time, which took most of the run time """

    def __init__(self, marker):
        super().__init__()
        self.marker = marker


    def _parse(self, stream, context, path):
        start = stream.tell()
        length = stream.read().find(self.marker)
        if length < 0:
            raise ConstructError('Marker not found')
        stream.seek(start)
        return stream.read(length)


# The library finds a file entry by the first colon, which it takes for the one in "C:\". It steps back from there
# over the drive letter and the 4-byte length to where the entry starts. In "\\?\C:\" the prefix is in between too.
# FILE is changed in place because the library's own modules use the same object.
LONG_PATH_PREFIX = '\\\\?\\'.encode('utf-16-le')
FILE.subcons[0:2] = [
    'before_colon' / UntilMarker(b':'),
    Seek(lambda ctx: -6 - (len(LONG_PATH_PREFIX) if ctx.before_colon[:-2].endswith(LONG_PATH_PREFIX) else 0), whence=1),
]


# Marks a qmgr0.dat or qmgr1.dat file
QMGR_SIGNATURE = b'\x13\xf7\x2b\xc8\x40\x99\x12\x4a\x9f\x1a\x3a\xae\xbd\x89\x4e\xea'


# XFER_HEADER defined as bytes
XFER_HEADER = b'\x36\xDA\x56\x77\x6F\x51\x5A\x43\xAC\xAC\x44\xA2\x48\xFF\xF3\x4D'


CONTROL.subcons[-1] = 'access_token' / UntilMarker(XFER_HEADER)
JOB.subcons[3] = 'files' / UntilMarker(XFER_HEADER)


# The records of qmgr.db differ from those of the older files, which the library is made for:
# - A file record starts with the destination, so there is no colon to search for.
# - An error has a 4-byte code instead of 8. Windows 10 version 1709 still had 8.
FILE10 = Struct(*FILE.subcons[2:])
ERROR10 = Struct('code' / Int32ul, *ERROR.subcons[1:])
METADATA10 = Struct(METADATA.subcons[0], 'errors' / Array(this.error_count, ERROR10), *METADATA.subcons[2:])
JOB10 = Struct(*JOB.subcons[:-1], Embedded(METADATA10))
JOB10_TYPES = {0: 'download', 1: 'upload', 2: 'upload_reply'}


# File and job delimiter constants for Windows 10
WIN10_FILE_DELIMITER = b'\xE4\xCF\x9E\x51\x46\xD9\x97\x43\xB7\x3E\x26\x85\x13\x05\x1A\xB2'
WIN10_JOB_DELIMITERS = [
    b'\xA1\x56\x09\xE1\x43\xAF\xC9\x42\x92\xE6\x6F\x98\x56\xEB\xA7\xF6',
    b'\x9F\x95\xD4\x4C\x64\x70\xF2\x4B\x84\xD7\x47\x6A\x7E\x62\x69\x9F',
    b'\xF1\x19\x26\xA9\x32\x03\xBF\x4C\x94\x27\x89\x88\x18\x95\x88\x31',
    b'\xC1\x33\xBC\xDD\xFB\x5A\xAF\x4D\xB8\xA1\x22\x68\xB3\x9D\x01\xAD',
    b'\xd0\x57\x56\x8f\x2c\x01\x3e\x4e\xad\x2c\xf4\xa5\xd7\x65\x6f\xaf',
    b'\x50\x67\x41\x94\x57\x03\x1d\x46\xa4\xcc\x5d\xd9\x99\x07\x06\xe4'
]


class BitsParser:

    def __init__(self, queue_dir, carve_db, carve_all, out_file, sid_lookup=True):

        self.queue_dir = queue_dir
        self.carve_db_files = carve_db
        self.carve_all_files = carve_all
        self.out_file = out_file
        self.sid_lookup = sid_lookup
        # Set when a file could not be read, so the exit code reports it
        self.failed = False

        self.sid_user_cache = {}
        # The unique jobs of all files by their age (see add_jobs) and hash, written together at the end
        self.jobs = {}
        # The file entries of all files by their GUID. A job and its files can be in different logs, and a job can be there more than once.
        self.all_file_entries = {}
        # Assume files are from Windows 10 by default -- will be verified later
        self.is_win_10 = True


    def get_username_from_sid(self, sid):
        """ Returns the username associated with the given SID by calling LookupAccountSid """

        # The lookup runs against the accounts of this machine, not the one the database came from
        if not self.sid_lookup:
            return None

        # Cache usernames to improve efficiency with repeated lookups
        if sid in self.sid_user_cache:
            return self.sid_user_cache[sid]
        try:
            name, domain, _ = advapi32.LookupAccountSid(advapi32.ConvertStringSidToSid(sid))
            username = domain+"\\"+name
            self.sid_user_cache[sid] = username
            return username
        except Exception as e:
            print(f'Failed to resolve sid {sid}: ' + str(e), file=sys.stderr)
            self.sid_user_cache[sid] = None
            return None


    def is_qmgr_database(file_data):
        """ Checks for the signature of a qmgr database that is not an ESE database (before Windows 10 version 1709) """
        # Since Windows 8.1 there is an 8-byte counter in front of the signature
        return QMGR_SIGNATURE in (file_data[0x10:0x20], file_data[0x18:0x28])


    def is_qmgr10_database(file_data):
        """ Attempts to locate ESE database magic number found in Windows 10 qmgr databases """
        if file_data[4:8] == b'\xEF\xCD\xAB\x89':
            return True
        return False


    def has_database_name(file_path):
        """ Checks if the file is named like a BITS database: qmgr.db, or qmgr0.dat and qmgr1.dat on older systems """
        return os.path.basename(file_path).lower() in ('qmgr.db', 'qmgr0.dat', 'qmgr1.dat')


    def age_order(name):
        """ Sort key for the files of a queue directory, from the oldest jobs to the newest: edbtmp.log (a used log that is kept to be written again), edb00001.log and up, edb.log, and the databases, with the format that Windows 10 changed to last """
        name = name.lower()
        return (BitsParser.has_database_name(name), name in ('edb.log', 'qmgr.db'), name != 'edbtmp.log', name)


    def load_qmgr_jobs(self, file_path):
        """ Processes the given qmgr database file with ANSSI-FR, parses jobs (possibly carves jobs), and returns a list of discovered jobs. """

        jobs = []
        analyzer = bits.Bits.load_file(file_path)
        if self.carve_db_files or self.carve_all_files:
            for job in analyzer:
                jobs.append(BitsJob(job, self))
        else:
            for job in analyzer.parse():
                jobs.append(BitsJob(job, self))
        return jobs


    def load_non_qmgr_jobs(self, file_data):
        """ Attempts to "carve" jobs from non-qmgr files (sometimes job remnants can be found in other files) """

        jobs = []
        analyzer = bits.Bits()
        # Search for the XFER header and get 2KB of data around it
        for sample in bits.sample_disk(file_data, XFER_HEADER, 2048):
            analyzer.append_data(sample)
        # Attempt to parse jobs from memory block
        analyzer.guess_info()
        for job in analyzer:
            jobs.append(BitsJob(job, self))
        return jobs


    @staticmethod
    def parse_qmgr10_job_entry(job_data):
        """ Parses a job entry of a Win10 qmgr database. Nothing in it tells the size of its errors, so it is the one that gives sensible times. """
        entries = []
        for layout in (JOB10, JOB):
            try:
                entry = layout.parse(job_data)
            except Exception:
                continue
            times = [name for name in ('ctime', 'mtime') if 2000 <= entry[name].year < 2100]
            if len(times) == 2 and entry.ctime <= entry.mtime:
                return entry
            entries.append((len(times), entry))
        if not entries:
            raise ValueError('Not a job entry')

        # The record is damaged, or the clock was set back. Take the size that gives more times, without the impossible ones.
        _, entry = max(entries, key=lambda item: item[0])
        for name in ('ctime', 'mtime'):
            if not 2000 <= entry[name].year < 2100:
                entry[name] = None
        return entry


    def parse_qmgr10_job(self, job_data):
        """Attempt to parse job data from the Win10 qmgr database"""
        # Skip small entires that are not valid
        if len(job_data) < 128:
            return None
        try:

            # Because it can be expensive to parse a JOB structure if the data is not valid,
            # do a simple check to see if the job name length is valid
            name_length = struct.unpack_from("<L", job_data, 32)[0]
            if 32 + name_length * 2 > len(job_data):
                return None

            # Parse as a JOB
            try:
                parsed_job = self.parse_qmgr10_job_entry(job_data)
            except Exception:
                # If it fails to parse as a JOB, at least try to parse as a CONTROL struct
                try:
                    parsed_job = CONTROL.parse(job_data)
                except Exception:
                    return None

            # The type is the fourth number here, not the first
            parsed_job['type'] = JOB10_TYPES.get(struct.unpack_from("<L", job_data, 12)[0], parsed_job['type'])
            # Windows reports this time as the job's last change. The one that the library takes for it is when the job was last saved.
            times = [parsed_job.get(name) for name in ('ctime', 'other_time0', 'mtime')]
            if all(times) and times == sorted(times):
                parsed_job['mtime'] = parsed_job['other_time0']

            try:
                # Following the JOB entry, there are usually XFER refs to FILE GUIDs
                parsed_job['files'] = []
                xfer_parts = job_data.split(XFER_HEADER)
                file_ref_data = xfer_parts[1]
                num_file_refs = struct.unpack_from("<L", file_ref_data)[0]
                # Validate the number of file references to avoid expensive parsing failures
                if 4 + num_file_refs * 16 > len(file_ref_data):
                    return None
                for i in range(0, num_file_refs):
                    # Parse the GUID and attempt to find correlated FILE
                    cur_guid = file_ref_data[4+i*16:4+(i+1)*16]
                    file_job = self.file_entries.pop(cur_guid, None) or self.all_file_entries.get(cur_guid)
                    if file_job:
                        parsed_job['files'].extend(file_job['files'])
            except Exception:
                pass

            # Build a BitsJob for the job entry
            new_job = BitsJob(parsed_job, self)
            return new_job
        except Exception:
            print(f'Exception occurred parsing job: ' + traceback.format_exc(), file=sys.stderr)
            return None


    def parse_qmgr10_file(self, file_data, suppress_duplicates):
        """Attempt to parse file data from the Win10 qmgr database"""

        # Skip small entires that are not valid
        if len(file_data) < 256:
            return None
        try:
            # Because it can be expensive to parse a FILE structure if the data is not valid,
            # do a simple check to see if the filename length is valid. The file of an upload has a time in front of it.
            for start in (0, 8):
                filename_length = struct.unpack_from("<L", file_data, start)[0]
                if 0 < filename_length and start + 4 + filename_length * 2 <= len(file_data):
                    break
            else:
                return None
            file_data = file_data[start:]

            # Parse the FILE
            parsed_file = FILE10.parse(file_data)
            # A record that is partly overwritten can have anything there. One of the two names is enough to keep it.
            if parsed_file.dest_fn[1:2] != ':' and not parsed_file.dest_fn.startswith('\\\\') and '://' not in parsed_file.src_fn:
                return None

            # Build a BitsJob for the file entry (set entry as files list)
            cur_job = {}
            cur_job['files'] = [parsed_file]

            # There is usually a timestamp 29 bytes into the file structure, which appears to correlate to creation time
            filetime = struct.unpack_from("<Q", file_data, parsed_file.offset + 29)[0]
            if filetime != 0:
                cur_job['ctime'] = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=(filetime / 10))

            return cur_job
        except Exception:
            return None


    @staticmethod
    def process_qmgr10_rows(table):
        """Given a table, processes the rows by getting data and excluding leading GUIDs"""

        # Enumerate records
        for i in range(table.get_number_of_records()):
            cur_record = table.get_record(i)
            num_values = cur_record.get_number_of_values()
            if num_values != 2:
                continue
            try:
                # Get the record Id GUID
                if cur_record.is_long_value(0):
                    guid = cur_record.get_value_data_as_long_value(0).data
                else:
                    guid = cur_record.get_value_data(0)

                # Get the record Blob data
                if cur_record.is_long_value(1):
                    val = cur_record.get_value_data_as_long_value(1).data
                else:
                    val = cur_record.get_value_data(1)

                # Return the data if it's at least 16 bytes (exclude the first 16 bytes)
                if len(val) > 16:
                    yield guid, val[16:]
            except Exception:
                pass


    def load_qmgr10_db(self, file_data):
        """Loads the qmgr.db and attempts to enumerate the Jobs and Files tables to parse records"""
        jobs = []
        self.file_entries = {}

        # Parse the database
        ese = ESENT_DB(file_data)

        # Enumerate files, store file entries to file_entries mapping
        files_table = ese.openTable("Files")
        while True:
            file_record = ese.getNextRow(files_table)
            if file_record is None:
                break
            guid = file_record.get(b'Id')
            new_job = self.parse_qmgr10_file(file_record.get(b'Blob', b'')[16:], False)
            if guid and new_job:
                self.file_entries[guid] = new_job

        # Enumerate jobs (and correlate to files)
        jobs_table = ese.openTable("Jobs")
        while True:
            job_record = ese.getNextRow(jobs_table)
            if job_record is None:
                break
            guid = job_record.get(b'Id')
            job_data = job_record.get(b'Blob', b'')[16:]
            # An upload has one more header in front of the one that every job has
            if job_data[:16] in WIN10_JOB_DELIMITERS:
                job_data = job_data[16:]
            new_job = self.parse_qmgr10_job(job_data)
            if guid and new_job:
                jobs.append(new_job)

        # If any file records were not correlated to JOBs just add them as their own jobs
        for guid, file_job in self.file_entries.items():
            jobs.append(BitsJob(file_job, self))

        return jobs


    def carve_qmgr10_file_entries(self, file_data):
        """ Attempts to carve file entries from a qmgr database file, returns them by their GUID """
        file_entries = {}
        cur_offset = file_data.find(WIN10_FILE_DELIMITER)
        while cur_offset > 0:
            next_offset = file_data.find(WIN10_FILE_DELIMITER, cur_offset+len(WIN10_FILE_DELIMITER))
            if next_offset > 0:
                file_job = self.parse_qmgr10_file(file_data[cur_offset+16:next_offset], True)
            else:
                file_job = self.parse_qmgr10_file(file_data[cur_offset+16:], True)
            if file_job:
                guid = file_data[cur_offset-22:cur_offset-6]
                file_entries[guid] = file_job
            cur_offset = next_offset
        return file_entries


    def carve_qmgr10_records(self, file_data):
        """ Attempts to carve jobs from a qmgr database file using expected file and job GUIDs"""
        jobs = []
        self.file_entries = self.carve_qmgr10_file_entries(file_data)

        # Carve jobs from the database (note that there are multiple potential job delimiters)
        for job_delimiter in WIN10_JOB_DELIMITERS:
            carved_jobs = file_data.split(job_delimiter)
            if len(carved_jobs) == 1:
                continue
            for i in range(1, len(carved_jobs)):
                new_job = self.parse_qmgr10_job(carved_jobs[i])
                if new_job:
                    new_job.job_dict['Carved'] = True
                    jobs.append(new_job)

        # If any file records were not correlated to JOBs just add them as their own jobs
        for guid, carved_job in self.file_entries.items():
            file_job = BitsJob(carved_job, self)
            file_job.job_dict['Carved'] = True
            jobs.append(file_job)

        return jobs


    def load_qmgr10_jobs(self, file_data):
        """
        Attempt to parse Windows 10 qmgr jobs by carving JOB and FILE records out of the database using record identifiers.
        Unfortunately there is not a way to correlate job and file entries in Win10 qmgr databases, so we have to create separate entries for each.
        """

        # Carve deleted job and file entires if requested
        jobs = []
        if self.carve_db_files or self.carve_all_files:
            jobs.extend(self.carve_qmgr10_records(file_data))

        # Parse active job and file records in the database. They go last, as the newest.
        try:
            jobs.extend(self.load_qmgr10_db(file_data))
        except Exception:
            print('Exception occurred reading the active jobs: ' + traceback.format_exc(), file=sys.stderr)
            self.failed = True
        return jobs


    def add_jobs(self, file_path, jobs):
        """ Adds the jobs of one file to the output. A job that is already there moves to the end. """
        is_database = BitsParser.has_database_name(file_path)
        for job in jobs:
            # Skip incomplete carved jobs as they do not contain useful info
            if job.is_carved() and not job.is_useful_for_analysis():
                continue

            job.job_dict['SourceFile'] = os.path.basename(file_path)
            # What a database has left of a job is older than the logs, as changes are written to these first. Its active jobs are the newest.
            age = 1 if not is_database else 0 if job.is_carved() else 2
            self.jobs.pop((age, job.hash), None)
            self.jobs[(age, job.hash)] = job.job_dict


    def output_jobs(self):
        """ Writes the jobs of all files as one JSON document, to the output file if there is one and otherwise to stdout """
        jobs = [self.jobs[key] for key in sorted(self.jobs, key=lambda key: key[0])]
        document = json.dumps({"jobs": jobs}, indent=4)
        if self.out_file:
            with open(self.out_file, "w") as f:
                print(document, file=f)
        else:
            print(document)


    def process_file(self, file_path, named_directly=False):
        """ Processes the given BITS file.  Attempts to find/parse jobs. """

        try:
            # Read the file (may need to raw read)
            print("Processing file "+file_path, file=sys.stderr)
            file_data = None
            with open(file_path, "rb") as f:
                file_data = f.read()

            # Parse as a qmgr database (support old and Win10 formats)
            jobs = []
            if BitsParser.is_qmgr_database(file_data):
                jobs = self.load_qmgr_jobs(file_path)
            elif BitsParser.is_qmgr10_database(file_data):
                jobs = self.load_qmgr10_jobs(file_data)

            else:
                # A directory also holds ESE logs and checkpoints, so there only a file with a database's name is an error
                if BitsParser.has_database_name(file_path) or (named_directly and not self.carve_all_files):
                    print(f'{file_path} is not a recognized BITS database', file=sys.stderr)
                    self.failed = True

                # Try to "carve" jobs if the file is not a qmgr database (and carving is enabled)
                if self.carve_all_files:
                    if self.is_win_10:
                        jobs = self.carve_qmgr10_records(file_data)
                    else:
                        jobs = self.load_non_qmgr_jobs(file_data)

            self.add_jobs(file_path, jobs)

        except Exception:
            print(f'Exception occurred processing file {file_path}: ' + traceback.format_exc(), file=sys.stderr)
            self.failed = True


    def determine_directory_architecture(self, path):
        """ Determines if the files within the directory suggest it came from a Windows 10 system or an older system """
        if os.path.exists(path + os.sep + "qmgr.db"):
            self.is_win_10 = True
        elif os.path.exists(path + os.sep + "qmgr0.dat"):
            self.is_win_10 = False


    def run(self):
        """ Finds and processes BITS database files """

        # If the queue "directory" is a file, just process the file
        named_directly = os.path.isfile(self.queue_dir)
        if named_directly:
            paths = [self.queue_dir]
        else:
            # Determine if the directory appears to belong to a Windows 10 system or an older system for carving
            self.determine_directory_architecture(self.queue_dir)
            paths = [self.queue_dir + os.sep + f for f in sorted(os.listdir(self.queue_dir), key=BitsParser.age_order)]
            paths = [path for path in paths if os.path.isfile(path)]

        if self.is_win_10 and (self.carve_db_files or self.carve_all_files):
            self.collect_file_entries(paths)
        for path in paths:
            self.process_file(path, named_directly)

        # Without output, the caller can tell that nothing could be read
        if self.jobs or not self.failed:
            self.output_jobs()


    def collect_file_entries(self, paths):
        """ Carves the file entries of all files. It goes before the jobs, so that a job finds its files wherever they are. """
        for path in paths:
            try:
                with open(path, "rb") as f:
                    self.all_file_entries.update(self.carve_qmgr10_file_entries(f.read()))
            except Exception:
                # process_file reports it
                pass


class BitsJob:
    """
    Provides methods for reformatting parsed jobs from the ANSSI-FR library
    """

    # Mappings between types returned by ANSSI-FR library and our output fields
    FILE_MAP = dict(
        src_fn="SourceURL",
        dest_fn="DestFile",
        tmp_fn="TmpFile",
        download_size="DownloadByteSize",
        transfer_size="TransferByteSize",
        vol_guid="VolumeGUID"
    )

    JOB_MAP = dict(
        job_id="JobId",
        type="JobType",
        priority="JobPriority",
        state="JobState",
        name="JobName",
        desc="JobDesc",
        cmd="CommandExecuted",
        args="CommandArguments",
        sid="OwnerSID",
        ctime="CreationTime",
        mtime="ModifiedTime",
        carved="Carved",
        files="Files",
        queue_path="QueuePath"
    )


    def __init__(self, job, bits_parser):
        """ Initialize a BitsJob with a parsed job dictionary and a reference to BitsParser """
        self.job = job
        self.bits_parser = bits_parser
        self.hash = None

        self.job_dict = {}
        if bits_parser.carve_db_files or bits_parser.carve_all_files:
            self.job_dict = {'Carved': False}

        self.parse()


    def is_useful_for_analysis(self, cur_dict=None):
        """ Returns True if the job contains at least one "useful" field (discards useless "carved" entries) and the ctime field exists """
        useful_fields = ['SourceURL', 'DestFile', 'TmpFile', 'JobId', 'JobState', 'CommandExecuted', 'CommandArguments']

        if not cur_dict:
            cur_dict = self.job_dict

        for k, v in cur_dict.items():
            if k in useful_fields and v:
                return True
            # Handle lists of dicts, like we have for the Files field
            if isinstance(v, list):
                for d in v:
                    if self.is_useful_for_analysis(d):
                        return True
        return False


    def is_carved(self):
        """ Simple function returns True if the job was carved """
        return self.job_dict.get('Carved') is True


    @staticmethod
    def escape(input_str):
        """ Simple escape function to eliminating non-printable characters from strings """
        if not isinstance(input_str, str) or input_str.isprintable():
            return input_str
        # A null ends the text, so in a damaged record what follows is not part of it
        return ''.join(c for c in input_str.split('\0')[0] if c.isprintable() or c in '\r\n\t')


    def parse(self):
        """
        Converts the fields in self.job into format used for output and separates file entries.
        Does some formatting and type conversion.  Also computes a hash of the job for quick comparison.
        """

        job_hash = hashlib.md5()
        for k, v in self.job.items():
            # Map the attribute name, skip empty or unmapped values
            alias = self.JOB_MAP.get(k)
            if not alias:
                continue
            elif not v or str(v).strip() == '':
                continue

            # Convert timestamps into normal isoformat
            elif isinstance(v, datetime.datetime):
                self.job_dict[alias] = v.replace(microsecond=0).isoformat() + 'Z'

            # Convert boolean values to lowercase
            elif isinstance(v, bool):
                self.job_dict[alias] = str(v).lower()

            # If this is a SID, convert to username and set owner
            elif alias == self.JOB_MAP['sid']:
                self.job_dict[alias] = str(v)
                owner = self.bits_parser.get_username_from_sid(v)
                if owner:
                    self.job_dict["Owner"] = owner

            # The files field contains a list of files -- perform attribute mapping
            elif alias == self.JOB_MAP['files']:
                files_list = []
                for file in v:
                    file_dict = {}
                    for k1, v1 in file.items():

                        # Map the transaction attribute name, skip empty, unmapped, or invalid values
                        t_alias = self.FILE_MAP.get(k1)
                        if not t_alias:
                            continue
                        elif v1 is None or str(v1).strip() == '' or not str(v1).isprintable():
                            continue

                        # Skip certain invalid values (if there is no value or if the value is -1 (DWORD64))
                        if v1 is None or v1 == 0xFFFFFFFFFFFFFFFF:
                            continue

                        file_dict[t_alias] = v1

                        # Update the object hash
                        job_hash.update(str(file_dict[t_alias]).encode('utf-8'))
                    files_list.append(file_dict)

                self.job_dict['Files'] = files_list
            else:
                self.job_dict[alias] = v

            # Escape non-printable chars if appropriate
            self.job_dict[alias] = self.escape(self.job_dict[alias])

            # Update the object hash
            if type(v) is not 'Dict':
                job_hash.update(str(v).encode('utf-8'))

        self.hash = job_hash.hexdigest()


if __name__ == '__main__':

    parser = argparse.ArgumentParser()
    parser.add_argument('--input', '-i', default='%ALLUSERSPROFILE%\\Microsoft\\Network\\Downloader', help='Optionally specify the directory containing QMGR databases or the path to a file to process.')
    parser.add_argument('--output', '-o', help='Optionally specify a file for JSON output.  If not specified the output will be printed to stdout.')
    parser.add_argument('--carvedb', action='store_true', help='Carve deleted records from database files')
    parser.add_argument('--carveall', action='store_true', help='Carve deleted records from all other files')
    parser.add_argument('--no-sid-lookup', action='store_true', help='Do not resolve owner SIDs to account names on this machine (no "Owner" field)')
    parsed_args = parser.parse_args()

    queue_dir = os.path.expandvars(parsed_args.input)
    bits_parser = BitsParser(queue_dir, parsed_args.carvedb, parsed_args.carveall, parsed_args.output,
                             sid_lookup=not parsed_args.no_sid_lookup)
    bits_parser.run()
    sys.exit(1 if bits_parser.failed else 0)
