
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Author:       Doron Lehmann, Incapsula, Inc.
# Date:         2015
# Description:  Logs Downloader Client

# ************************************************************************************
# Copyright (c) 2015, Incapsula, Inc.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# * Redistributions of source code must retain the above copyright notice, this
#   list of conditions and the following disclaimer.
#
# * Redistributions in binary form must reproduce the above copyright notice,
#   this list of conditions and the following disclaimer in the documentation
#   and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
#
# ************************************************************************************

import base64
import datetime
import getopt
import hashlib
from logging import handlers
import os
import signal
import sys
import threading
import time
import traceback
import zlib
import logging

from Config import Config
from FileDownloader import FileDownloader
from HandlingLogs import HandlingLogs
from LastFileId import LastFileId
from LogsFileIndex import LogsFileIndex
from multiprocessing.pool import ThreadPool
from threading import active_count


"""
Main class for downloading log files
"""


class LogsDownloader:
    # The LogsDownloader will run until external termination.
    RUNNING = True
    _start_total = None
    pool = ThreadPool()
    downloaded = []

    def __init__(self, config_path, system_log_path, log_level):
        self.logger = logging.getLogger("logsDownloader")

        log_dir = system_log_path

        if not os.path.exists(log_dir):
            os.makedirs(log_dir)

        if log_level == "DEBUG":
            self.logger.setLevel(logging.DEBUG)
        elif log_level == "INFO":
            self.logger.setLevel(logging.INFO)
        elif log_level == "ERROR":
            self.logger.setLevel(logging.ERROR)

        logging.basicConfig(
            level=log_level,
            handlers=[
                logging.handlers.TimedRotatingFileHandler(
                    os.path.join(log_dir, "logs_downloader.log"),
                    when="midnight",
                    backupCount=7
                ),
                logging.StreamHandler(sys.stdout)
            ],
            format="%(asctime)s %(threadName)s %(levelname)s %(message)s"
        )

        self.logger.debug("Initializing LogsDownloader")

        self.config_path = config_path
        self.config_reader = Config(self.config_path, self.logger)

        try:
            self.config = self.config_reader.read()
        except Exception:
            self.logger.error(
                "Exception while getting LogsDownloader config file - Could Not find Configuration file - %s",
                traceback.format_exc()
            )
            sys.exit("Could Not find Configuration file")

        # Create directories for incoming, processing and archived logs.
        if not os.path.exists(self.config.INCOMING_DIR):
            os.makedirs(self.config.INCOMING_DIR)
        else:
            for file in os.listdir(self.config.INCOMING_DIR):
                os.remove(os.path.join(self.config.INCOMING_DIR, file))

        if not os.path.exists(self.config.PROCESS_DIR):
            os.makedirs(self.config.PROCESS_DIR)

        if not os.path.exists(self.config.ARCHIVE_DIR):
            os.makedirs(self.config.ARCHIVE_DIR)

        self.file_downloader = FileDownloader(self.config, self.logger)
        self.last_known_downloaded_file_id = LastFileId(self.config_path)

        self.logs_file_index = LogsFileIndex(
            self.config,
            self.logger,
            self.file_downloader,
            self.config_path
        )

        if self.config.SYSLOG_ENABLE == "YES" or self.config.SPLUNK_HEC == "YES":
            self.file_watcher = HandlingLogs(self.config, self.logger)
            self.file_watcher_thread = threading.Thread(
                target=self.file_watcher.watch_files,
                name="file_watcher_thread"
            )
            self.file_watcher_thread.start()

        self.logger.info("LogsDownloader initializing is done")

    """
    Download the log files.
    """

    def get_index_file(self):
        while self.RUNNING:
            try:
                self.logs_file_index.download()
                self._start_total = time.perf_counter()
                self.start_log_processing()

            except Exception as e:
                self.logger.error(
                    "Failed to downloading index file and starting to download all the log files in it - %s, %s",
                    e,
                    traceback.format_exc()
                )

                self.logger.info(
                    "Sleeping for 5 seconds before trying to fetch logs again..."
                )
                time.sleep(5)

        self.logger.info("Exiting get_index_file.")

    """
    Scan the logs.index file and download all log files.
    """

    def start_log_processing(self):
        logs_in_index = self.logs_file_index.indexed_logs()
        self.downloaded = self.get_indexed()

        additions = [x for x in logs_in_index if x not in self.downloaded]
        deletion = [x for x in self.downloaded if x not in logs_in_index]
        completed = [x for x in logs_in_index if x not in deletion]

        if len(deletion) > 0:
            self.logger.info("Clean up the passed/purged indexes.")
            self.update_complete_file(completed)

            self.logger.info(
                "Pre and post index length: {} - {}".format(
                    len(self.downloaded),
                    len(self.get_indexed())
                )
            )

        if len(additions) == 0:
            self.logger.info("{} new logs to download.".format(len(additions)))
            time.sleep(3)
            return

        self.logger.info("{} new logs to download.".format(len(additions)))

        for log_file_name in additions:
            if not self.RUNNING:
                self.logger.warning(
                    "Exiting the 'for log_file_name' loop in start_log_processing function."
                )
                break

            if LogsFileIndex.validate_log_file_format(
                str(log_file_name.rstrip("\r\n"))
            ):
                try:
                    res = self.pool.apply_async(
                        self.handle_file,
                        (log_file_name,),
                        callback=self.update_index
                    )
                    res.wait(15)

                except Exception as e:
                    self.logger.error("start_log_processing {}".format(e))
                    break

        self.logger.debug(
            "It took {} seconds to download {} files.".format(
                time.perf_counter() - self._start_total,
                additions.__len__()
            )
        )

        self.log_missed_indexes()

    """
    Update complete.log after index changes.
    """

    def update_complete_file(self, completed):
        self.logger.info("Update the complete.log with downloaded file(s).")

        with open(
            os.path.join(self.config_path, "complete.log"),
            "wt",
            encoding="utf-8"
        ) as fw:
            for item in completed:
                try:
                    fw.writelines(
                        "{}\n".format(item.split(".")[0].split("_")[1])
                    )
                except OSError as e:
                    self.logger.error(
                        "Updating file {}.".format(
                            os.path.join(self.config_path, "complete.log"),
                            e
                        )
                    )

    """
    Update complete.log with the last downloaded log.
    """

    def update_index(self, result):
        if result[0]:
            self.logger.info("Downloaded {}".format(result[1]))

            current_index = self.logs_file_index.indexed_logs()

            if result[1] in current_index:
                self.downloaded.append(result[1])
                self.update_complete_file(self.downloaded)

        else:
            self.logger.error("Downloading {}".format(result[1]))

    def handle_file(self, logfile) -> tuple:
        if not self.RUNNING:
            self.logger.warning("Shutting down handle_file function.")
            return False, logfile

        result = self.download_log_file(logfile)

        if result[0] == "OK":
            try:
                decrypted_file = self.decrypt_file(result[1], logfile)

                self.handle_log_decrypted_content(
                    logfile,
                    decrypted_file
                )

                return True, logfile

            except Exception as e:
                self.logger.error(
                    "Saving file %s locally: %s %s",
                    logfile,
                    e,
                    traceback.format_exc()
                )

                return False, logfile

        else:
            self.logger.error("Downloading file %s.", logfile)
            return False, logfile

    """
    Save decrypted file content to the incoming directory.
    """

    def handle_log_decrypted_content(self, filename, decrypted_file):
        decrypted_file = decrypted_file.decode("utf-8")

        temporary_file = os.path.join(
            self.config.INCOMING_DIR,
            "{}.tmp".format(filename)
        )

        destination_file = os.path.join(
            self.config.PROCESS_DIR,
            filename
        )

        if not os.path.exists(temporary_file):
            with open(
                temporary_file,
                "wt",
                encoding="utf-8"
            ) as local_file:
                local_file.writelines(decrypted_file)

            os.rename(temporary_file, destination_file)

            self.logger.info(
                "File %s saved successfully",
                destination_file
            )

        else:
            self.logger.warning(
                "{} already exist in {}".format(
                    filename,
                    self.config.PROCESS_DIR
                )
            )

    """
    Decrypt and decompress a log file, then validate its checksum.
    """

    def decrypt_file(self, file_content, filename):
        # Separate the header and content sections.
        file_split_content = file_content.split(b"|==|\n")

        # Formats without headers do not require decryption or decompression.
        if len(file_split_content) != 2:
            self.logger.info(
                "File %s is not encrypted/compressed, returning the content as is.",
                filename
            )
            return file_content

        file_header_content = file_split_content[0].decode("utf-8")
        file_log_content = file_split_content[1]

        # Read the optional checksum from the header.
        checksum = None

        for header_line in file_header_content.splitlines():
            if header_line.startswith("checksum:"):
                checksum = header_line.partition(":")[2].strip()
                break

        # Determine whether the file is encrypted.
        file_encryption_key = file_header_content.find("key:")

        if file_encryption_key == -1:
            # Unencrypted content: decompress if possible.
            try:
                uncompressed_and_decrypted_file_content = (
                    zlib.decompressobj().decompress(file_log_content)
                )

            except zlib.error:
                uncompressed_and_decrypted_file_content = file_log_content

        else:
            # Encrypted content.
            content_encrypted_sym_key = (
                file_header_content.split("key:")[1].splitlines()[0]
            )

            keys_directory = os.path.join(self.config_path, "keys")

            self.logger.info("Keys Dir: %s", keys_directory)

            if not os.path.exists(keys_directory):
                self.logger.error(
                    "No encryption keys directory was found and file %s is encrypted",
                    filename
                )
                raise Exception("No encryption keys directory was found")

            public_key_id = (
                file_header_content.split("publicKeyId:")[1].splitlines()[0]
            )

            public_key_directory = os.path.join(
                keys_directory,
                public_key_id
            )

            if not os.path.exists(public_key_directory):
                self.logger.error(
                    "Failed to find a proper certificate for: %s, publicKeyId: %s",
                    filename,
                    public_key_id
                )
                raise Exception("Failed to find a proper certificate")

            private_key_path = os.path.join(
                public_key_directory,
                "Private.key"
            )

            with open(private_key_path, "rb") as key_file:
                private_key = key_file.read()

            try:
                from M2Crypto import RSA
                from Crypto.Cipher import AES

                rsa_private_key = RSA.load_key_string(private_key)

                content_decrypted_sym_key = rsa_private_key.private_decrypt(
                    base64.b64decode(
                        content_encrypted_sym_key.encode("utf-8")
                    ),
                    RSA.pkcs1_padding
                )

                decrypted_file_content = AES.new(
                    base64.b64decode(
                        bytearray(content_decrypted_sym_key)
                    ),
                    AES.MODE_CBC,
                    16 * b"\x00"
                ).decrypt(file_log_content)

            except Exception as e:
                self.logger.error(
                    "Error while trying to decrypt the file %s: %s",
                    filename,
                    e
                )

                raise Exception(
                    "Error while trying to decrypt the file " + filename
                ) from e

            # Decompress decrypted content if possible.
            try:
                uncompressed_and_decrypted_file_content = (
                    zlib.decompressobj().decompress(decrypted_file_content)
                )

            except zlib.error:
                uncompressed_and_decrypted_file_content = decrypted_file_content

        # Validate checksum after decryption and decompression.
        if checksum:
            if not self.validate_checksum(
                checksum,
                uncompressed_and_decrypted_file_content
            ):
                self.logger.error(
                    "Checksum validation failed for file %s",
                    filename
                )

                raise ValueError(
                    "Checksum validation failed for file {}".format(filename)
                )

        return uncompressed_and_decrypted_file_content

    """
    Download a log file.
    """

    def download_log_file(self, filename):
        filename = str(filename.rstrip("\r\n"))

        try:
            file_content = self.file_downloader.request_file_content(
                self.config.BASE_URL + filename
            )

            if file_content != "":
                return "OK", file_content

            return "NOT_FOUND", file_content

        except Exception:
            self.logger.error(
                "Error while trying to download file"
            )
            return "ERROR"

    """
    Validate the MD5 checksum of the decrypted and decompressed content.
    """

    @staticmethod
    def validate_checksum(checksum, uncompressed_and_decrypted_file_content):
        calculated_checksum = hashlib.md5(
            uncompressed_and_decrypted_file_content
        ).hexdigest()

        return calculated_checksum.lower() == checksum.strip().lower()

    """
    Handle process termination.
    """

    def set_signal_handling(self, sig, frame):
        current_threads = active_count()

        if sig == signal.SIGINT.value:
            self.logger.info(
                "Got a termination signal, will now shutdown and exit gracefully"
            )

            self.logger.debug(
                "Terminating {} worker threads in thread pool.".format(
                    current_threads
                )
            )

            if self.config.SYSLOG_ENABLE == "YES" or self.config.SPLUNK_HEC == "YES":
                self.file_watcher.RUNNING = False
                self.logger.warning("File Watcher Pool Running set to False.")
                self.file_watcher.pool.terminate()
                self.logger.warning("File Watcher Pool Terminated.")
                self.file_watcher.pool.join()
                self.logger.warning("File Watcher Pool Joined.")

            self.RUNNING = False
            self.logger.warning("Pool Set to False.")
            self.pool.terminate()
            self.logger.warning("Pool Terminated.")
            self.pool.join()
            self.logger.warning("Pool Joined.")

            self.logger.debug("Thread worker pool termination complete")

            while active_count() > 1:
                time.sleep(1)

            self.logger.debug("Shutdown Complete.")

    """
    Get the next log file counter.
    """

    @staticmethod
    def get_counter_from_file_name(file_name):
        curr_log_file_name_arr = file_name.split("_")
        return int(curr_log_file_name_arr[1].rstrip(".log"))

    def get_missed_indexes(self) -> list:
        complete_file = os.path.join(
            self.config_path,
            "complete.log"
        )

        if not os.path.exists(complete_file):
            return []

        with open(complete_file, "rb") as fp:
            content = fp.read().decode("utf-8")
            lst = list(map(int, content.splitlines()))
            lst.sort()

        return sorted(set(range(lst[0], lst[-1])) - set(lst))

    def log_missed_indexes(self):
        missed_index = self.get_missed_indexes()

        self.logger.debug(
            "Updating missed_indexes with {} indexes.".format(
                missed_index.__len__()
            )
        )

        account_id = self.config.BASE_URL.split("/")[3].split("_")[0]

        with open(
            os.path.join(self.config_path, "missed_indexes.log"),
            "wt",
            encoding="utf-8"
        ) as fp:
            for index in missed_index:
                fp.write(
                    "{}: {}_{}.log\n".format(
                        datetime.datetime.utcnow(),
                        account_id,
                        index
                    )
                )

    def get_indexed(self) -> list:
        complete_file = os.path.join(
            self.config_path,
            "complete.log"
        )

        if not os.path.exists(complete_file):
            return []

        lst = []
        account_id = self.config.BASE_URL.split("/")[3].split("_")[0]

        with open(complete_file, "rb") as fp:
            content = fp.read().decode("utf-8")

        for index in content.splitlines():
            lst.append("{}_{}.log".format(account_id, index))

        return lst


if __name__ == "__main__":
    # Default paths.
    path_to_config_folder = "/etc/incapsula/logs/config"
    path_to_system_logs_folder = "/var/log/incapsula/logsDownloader/"
    system_logs_level = "INFO"

    # Read arguments.
    try:
        opts, args = getopt.getopt(
            sys.argv[1:],
            "c:l:v:h",
            ["configpath=", "logpath=", "loglevel=", "help"]
        )

    except getopt.GetoptError:
        print(
            "Error starting Logs Downloader. The following arguments should be provided:"
            "\n '-c' - path to the config folder"
            "\n '-l' - path to the system logs folder"
            "\n '-v' - LogsDownloader system logs level"
            "\n Or no arguments at all in order to use default paths"
        )
        sys.exit(2)

    for opt, arg in opts:
        if opt in ("-h", "--help"):
            print(
                "LogsDownloader.py -c <path_to_config_folder> "
                "-l <path_to_system_logs_folder> "
                "-v <system_logs_level>"
            )
            sys.exit(2)

        elif opt in ("-c", "--configpath"):
            path_to_config_folder = arg

        elif opt in ("-l", "--logpath"):
            path_to_system_logs_folder = arg

        elif opt in ("-v", "--loglevel"):
            system_logs_level = arg.upper()

            if system_logs_level not in ["DEBUG", "INFO", "ERROR"]:
                sys.exit(
                    "Provided system logs level is not supported. "
                    "Supported levels are DEBUG, INFO and ERROR"
                )

    # Initialize LogsDownloader.
    logsDownloader = LogsDownloader(
        path_to_config_folder,
        path_to_system_logs_folder,
        system_logs_level
    )

    # Set signal handling.
    signal.signal(
        signal.SIGINT,
        logsDownloader.set_signal_handling
    )

    try:
        process_thread = threading.Thread(
            target=logsDownloader.get_index_file,
            name="process_thread",
            daemon=True
        )

        process_thread.start()

        while process_thread.is_alive():
            time.sleep(5)

        exit(0)

    except Exception:
        sys.exit(
            "Error starting Logs Downloader - %s" % traceback.format_exc()
        )
