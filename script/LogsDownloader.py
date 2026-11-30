#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Author:       Doron Lehmann, Incapsula, Inc.
# Date:         2015
# Description:  Logs Downloader Client
#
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
#

import datetime
import getopt
import logging
import os
import signal
import sys
import threading
import traceback
from logging import handlers

from Clock import MonotonicClock
from CompleteLog import CompleteLog
from Config import Config
from DownloadCoordinator import DownloadCoordinator
from DownloadSettings import DownloadSettings, InvalidConfiguration
from DownloadTask import DownloadTask
from FileDownloader import FileDownloader
from GivenUpLedger import GivenUpLedger
from HandlingLogs import HandlingLogs
from LogDecryptor import LogDecryptor
from LogFileSaver import LogFileSaver
from LogName import LogName
from LogsFileIndex import LogsFileIndex

IDLE_SECONDS = 3
ERROR_RETRY_SECONDS = 5


class LogsDownloader:
    RUNNING = True

    def __init__(self, config_path, system_log_path, log_level, clock=None):
        self.logger = self._configure_logging(system_log_path, log_level)
        self.logger.debug("Initializing LogsDownloader")
        self.clock = clock or MonotonicClock()
        self.config_path = config_path
        self.config = self._read_config()
        self.settings = self._read_download_settings()
        self.logger.info("Download settings: workers=%d give_up_seconds=%d refresh_every=%d", self.settings.workers,
                         self.settings.give_up_seconds, self.settings.refresh_every)
        self._prepare_directories()
        self.file_downloader = FileDownloader(self.config, self.logger, pool_size=self.settings.workers)
        self.logs_file_index = LogsFileIndex(self.config, self.logger, self.file_downloader, self.config_path)
        self.complete_log = CompleteLog(os.path.join(self.config_path, "complete.log"), self.logger)
        self.complete_log.load()
        self.given_up = GivenUpLedger(self.settings.give_up_seconds, self.clock)
        self.abandoned_workers = False
        self.coordinator = self._build_coordinator()
        self._start_file_watcher()
        self.logger.info("LogsDownloader initializing is done")

    @staticmethod
    def _configure_logging(system_log_path, log_level):
        logger = logging.getLogger("logs_downloader")
        if not os.path.exists(system_log_path):
            os.makedirs(system_log_path)
        logger.setLevel(getattr(logging, log_level))
        logging.basicConfig(
            level=log_level,
            handlers=[handlers.TimedRotatingFileHandler(os.path.join(system_log_path, "logs_downloader.log"),
                                                                when='midnight', backupCount=7),
                      logging.StreamHandler(sys.stdout)],
            format="%(asctime)s %(threadName)s %(levelname)s %(message)s"
        )
        return logger

    def _read_config(self):
        try:
            return Config(self.config_path, self.logger).read()
        except Exception as error:
            self.logger.error("Exception while getting LogsDownloader config file - %s - %s", error,
                              traceback.format_exc())
            sys.exit("Could not read the configuration: {}".format(error))

    def _read_download_settings(self):
        try:
            return DownloadSettings.from_config(self.config)
        except InvalidConfiguration as error:
            self.logger.error("Invalid configuration: %s", error)
            sys.exit("Invalid configuration: {}".format(error))

    def _prepare_directories(self):
        if not os.path.exists(self.config.INCOMING_DIR):
            os.makedirs(self.config.INCOMING_DIR)
        else:
            for file in os.listdir(self.config.INCOMING_DIR):
                os.remove(os.path.join(self.config.INCOMING_DIR, file))
        if not os.path.exists(self.config.PROCESS_DIR):
            os.makedirs(self.config.PROCESS_DIR)
        if not os.path.exists(self.config.ARCHIVE_DIR):
            os.makedirs(self.config.ARCHIVE_DIR)

    def _build_coordinator(self):
        saver = LogFileSaver(self.config.INCOMING_DIR, self.config.PROCESS_DIR)
        decryptor = LogDecryptor(self.config_path, self.logger)
        task = DownloadTask(self.config.BASE_URL, self.file_downloader, decryptor, saver, self.logger)
        return DownloadCoordinator(self.settings, task, self.clock, self.logger,
                                   on_success=self._record_complete, should_stop=lambda: not self.RUNNING)

    def _start_file_watcher(self):
        if self._forwarding_enabled():
            self.file_watcher = HandlingLogs(self.config, self.logger)
            self.file_watcher_thread = threading.Thread(target=self.file_watcher.watch_files,
                                                        name="file_watcher_thread")
            self.file_watcher_thread.start()

    def _forwarding_enabled(self):
        return self.config.SYSLOG_ENABLE == 'YES' or self.config.SPLUNK_HEC == 'YES'

    def _record_complete(self, name):
        self.complete_log.record(LogName.counter(name))

    def get_index_file(self):
        while self.RUNNING:
            try:
                self.logs_file_index.download()
                self.start_log_processing()
            except Exception as e:
                self.logger.error(
                    "Failed to downloading index file and starting to download all the log files in it - %s, %s", e,
                    traceback.format_exc())
                self.logger.info("Sleeping for %d seconds before trying to fetch logs again...", ERROR_RETRY_SECONDS)
                self.clock.sleep(ERROR_RETRY_SECONDS)
        self.logger.info("Exiting get_index_file.")

    def start_log_processing(self):
        listed = self._listed_names()
        self.complete_log.prune(LogName.counter(name) for name in listed)
        pending = [name for name in dict.fromkeys(listed)
                   if LogName.counter(name) not in self.complete_log and not self.given_up.is_held(name)]
        if not pending:
            self.logger.info("0 new logs to download.")
            self.clock.sleep(IDLE_SECONDS)
            return
        batch = pending[:self.settings.refresh_every]
        self.logger.info("%d new logs to download, starting with %d.", len(pending), len(batch))
        result = self.coordinator.run(batch)
        self.given_up.hold([name for name, _ in result.given_up] + list(result.unrecorded))
        self.logger.info("Pass finished: %s", result.summary())
        self.abandoned_workers = bool(result.abandoned)
        if result.stalled:
            self.logger.error("The pass stalled; the next pass starts from a fresh index.")
        self.log_missed_indexes()
        if result.aborted:
            self.logger.error("The pass was aborted. Waiting %d seconds before the next pass.", ERROR_RETRY_SECONDS)
            self.clock.sleep(ERROR_RETRY_SECONDS)

    def _listed_names(self):
        names = [name.rstrip("\r\n") for name in self.logs_file_index.indexed_logs()]
        valid = [name for name in names if LogName.is_valid(name)]
        if len(valid) != len(names):
            self.logger.warning("Ignoring %d malformed names in logs.index", len(names) - len(valid))
        return valid

    def log_missed_indexes(self):
        missed_index = self.complete_log.missing_between_first_and_last()
        self.logger.debug("Updating missed_indexes with {} indexes.".format(len(missed_index)))
        account_id = self.config.BASE_URL.split("/")[3].split("_")[0]
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        with open(os.path.join(self.config_path, "missed_indexes.log"), "wt", encoding="utf-8") as fp:
            for index in missed_index:
                fp.write("{}: {}_{}.log\n".format(stamp, account_id, index))

    def set_signal_handling(self, _signal_number, _frame):
        self.logger.info("Got a termination signal, will now shutdown and exit gracefully")
        self.RUNNING = False
        self.logger.warning("Downloader Running set to False.")
        self._stop_file_watcher()

    def _stop_file_watcher(self):
        if not self._forwarding_enabled():
            return
        self.file_watcher.RUNNING = False
        self.logger.warning("File Watcher Pool Running set to False.")
        self.file_watcher.pool.terminate()
        self.logger.warning("File Watcher Pool Terminated.")
        self.file_watcher.pool.join()
        self.logger.warning("File Watcher Pool Joined.")


if __name__ == "__main__":
    # default paths
    path_to_config_folder = "/etc/incapsula/logs/config"
    path_to_system_logs_folder = "/var/log/incapsula/logs_downloader/"
    # default log level
    system_logs_level = "INFO"
    # read arguments
    try:
        opts, args = getopt.getopt(sys.argv[1:], 'c:l:v:h', ['configpath=', 'logpath=', 'loglevel=', 'help'])
    except getopt.GetoptError:
        print("Error starting Logs Downloader. The following arguments should be provided:" \
              " \n '-c' - path to the config folder" \
              " \n '-l' - path to the system logs folder" \
              " \n '-v' - LogsDownloader system logs level" \
              " \n Or no arguments at all in order to use default paths")
        sys.exit(2)
    for opt, arg in opts:
        if opt in ('-h', '--help'):
            print('LogsDownloader.py -c <path_to_config_folder> -l <path_to_system_logs_folder> -v <system_logs_level>')
            sys.exit(2)
        elif opt in ('-c', '--configpath'):
            path_to_config_folder = arg
        elif opt in ('-l', '--logpath'):
            path_to_system_logs_folder = arg
        elif opt in ('-v', '--loglevel'):
            system_logs_level = arg.upper()
            if system_logs_level not in ["DEBUG", "INFO", "ERROR"]:
                sys.exit("Provided system logs level is not supported. Supported levels are DEBUG, INFO and ERROR")
    # init the LogsDownloader
    logs_downloader = LogsDownloader(path_to_config_folder, path_to_system_logs_folder, system_logs_level)
    # set a handler for process termination
    signal.signal(signal.SIGINT, logs_downloader.set_signal_handling)
    signal.signal(signal.SIGTERM, logs_downloader.set_signal_handling)


    try:
        # start a dedicated thread that will run the LogsDownloader logs fetching logic
        process_thread = threading.Thread(target=logs_downloader.get_index_file, name="process_thread", daemon=True)
        # start the thread
        process_thread.start()
        while process_thread.is_alive():
            process_thread.join(0.5)
        if logs_downloader.abandoned_workers:
            logging.shutdown()
            os._exit(0)
        exit(0)
    except Exception:
        sys.exit("Error starting Logs Downloader - %s" % traceback.format_exc())
