from SyslogClient import SyslogClient
from SyslogClientCustom import SyslogClientCustom
from HttpClient import HttpClient
import gzip
import itertools
import os
import shutil
import threading
import time
from multiprocessing.pool import ThreadPool

# Creating a file watcher that will identify the downloaded logs in the configured
# directory. This file watcher will handle the new file and send to the selected sender.


class HandlingLogs:
    SEND_GOOD = True
    RUNNING = True
    _start = None
    pool = ThreadPool()

    def __init__(self, config, logger):
        self.config = config
        self.logger = logger
        self._in_progress = set()
        self._in_progress_lock = threading.Lock()
        logger.info("SYSLOG_PROTO: {}".format(self.config.SYSLOG_PROTO))
        logger.info("SYSLOG_CUSTOM: {}".format(self.config.SYSLOG_CUSTOM))

        # Confire the selected sender, either SysLog (TCP or UDP) or Splunk HEC.
        if self.config.SYSLOG_PROTO == 'TCP' and self.config.SYSLOG_ENABLE == 'YES' and self.config.SYSLOG_CUSTOM == 'NO':
            self.logger.info('Syslog enabled, using TCP')
            self.remote_logger = SyslogClient(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "TCP", self.logger)

        if (self.config.SYSLOG_PROTO == 'TCP' and self.config.SYSLOG_ENABLE == 'YES'
                and self.config.SYSLOG_CUSTOM == 'NO' and self.config.IMPERVA_SYSLOG_SECURE == "YES"):
            self.logger.info('Syslog enabled, using TCP/TLS')
            self.remote_logger = SyslogClient(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "TCP",
                                              self.logger, True)

        if self.config.SYSLOG_PROTO == 'UDP' and self.config.SYSLOG_ENABLE == 'YES' and self.config.SYSLOG_CUSTOM == 'NO':
            self.logger.info('Syslog enabled, using UDP')
            self.remote_logger = SyslogClient(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "UDP", self.logger)
        
        if self.config.SYSLOG_PROTO == 'UDP' and self.config.SYSLOG_ENABLE == 'YES' and self.config.SYSLOG_CUSTOM == 'YES':
            self.logger.info('Custom Syslog enabled, using UDP')
            self.remote_logger = SyslogClientCustom(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "UDP", self.logger, self.config.SYSLOG_SENDER_HOSTNAME)

        if self.config.SYSLOG_PROTO == 'TCP' and self.config.SYSLOG_ENABLE == 'YES' and self.config.SYSLOG_CUSTOM == 'YES':
            self.logger.info('Custom Syslog enabled, using TCP')
            self.remote_logger = SyslogClientCustom(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "TCP", self.logger, self.config.SYSLOG_SENDER_HOSTNAME)

        if (self.config.SYSLOG_PROTO == 'TCP' and self.config.SYSLOG_ENABLE == 'YES'
                and self.config.SYSLOG_CUSTOM == 'YES' and self.config.IMPERVA_SYSLOG_SECURE == "YES"):
            self.logger.info('Custom Syslog enabled, using TCP/TLS')
            self.remote_logger = SyslogClientCustom(self.config.SYSLOG_ADDRESS, self.config.SYSLOG_PORT, "TCP",
                                                    self.logger, self.config.SYSLOG_SENDER_HOSTNAME, True)

        if self.config.SPLUNK_HEC == "YES":
            self.logger.info('Splunk HEC enabled.')
            self.remote_logger = HttpClient(self.config, self.logger)

    def watch_files(self):
        while self.RUNNING:
            try:
                # Loop over the configured processing directory
                files = os.listdir(self.config.PROCESS_DIR)

                if len(files) > 0:
                    for file in files:
                        if not self.RUNNING:
                            self.logger.warning("Exiting the 'for file' loop in watch_files function.")
                            break
                        self._start = time.perf_counter()
                        if self.pool is None:
                            self.logger.warning("No file_watcher pool, exiting the watch_files function.")
                            break
                        with self._in_progress_lock:
                            if file in self._in_progress:
                                continue
                            self._in_progress.add(file)
                        try:
                            result = self.pool.apply_async(
                                self.send_file,
                                (file,),
                                callback=self.update_index,
                                error_callback=lambda error, filename=file: self._handle_send_error(
                                    filename, error
                                )
                            )
                            result.wait(15)
                        except Exception as e:
                            self._release_file(file)
                            self.logger.error("watch_files {}".format(e))
                            break
                    time.sleep(1)
                else:
                    time.sleep(3)
            except OSError as e:
                self.logger.error("Handling content for {}: {}".format(self.config.PROCESS_DIR, e))
        self.logger.warning("Shutting down watch_files.")

    # Send the contents of the found file to the configured remote logging endpoint.
    def send_file(self, file) -> tuple:
        file_path = os.path.join(self.config.PROCESS_DIR, file)
        if not os.path.isfile(file_path):
            return False, file
        if self.remote_logger is None:
            self.logger.error("No log destination is configured for {}".format(file_path))
            return False, file

        self.logger.debug("Sending log file {}".format(file_path))
        sent = self._send_file_contents(file_path)
        if sent is None:
            self.logger.warning("No messages added for {}".format(file))
            return False, file
        if sent:
            self._archive_or_delete(file_path, file)
            return True, file

        self.SEND_GOOD = False
        self.logger.warning("Failed to send {}; retrying every 5 seconds.".format(file_path))
        retries = 1
        while self.RUNNING:
            time.sleep(5)
            if self._send_file_contents(file_path):
                self.SEND_GOOD = True
                self.logger.info("Delivery recovered for {}".format(file_path))
                self._archive_or_delete(file_path, file)
                return True, file
            retries += 1
            if retries % 12 == 0:
                self.logger.warning("Still unable to send {} after {} retries.".format(file_path, retries))
        return False, file

    def _send_file_contents(self, file_path):
        try:
            with open(file_path, "r") as fp:
                first_line = fp.readline()
                if not first_line:
                    return None
                return self.remote_logger.send(itertools.chain((first_line,), fp))
        except OSError as error:
            self.logger.error("Reading or sending {} failed: {}".format(file_path, error))
            return False

    def _archive_or_delete(self, file_path, file):
        if bool(self.config.ARCHIVE_DIR):
            self.archive_log(file_path, file)
        else:
            self.delete_log(file_path)

    def _handle_send_error(self, file, error):
        self.logger.error("Processing {} failed: {}".format(file, error))
        self._release_file(file)

    def _release_file(self, file):
        with self._in_progress_lock:
            self._in_progress.discard(file)

    def update_index(self, result):
        file = result[1] if result else None
        try:
            if result:
                if result[0]:
                    self.logger.debug("Took {} seconds to send {}.".format(time.perf_counter() - self._start, result[1]))
                    output = result[1]
                    output = output.split(".")[0].split("_")[1]
                    with open(os.path.join(self.config.config_path, "sent.log"), "at", encoding="utf-8") as fp:
                        fp.write("{}\n".format(output))
                else:
                    self.logger.error("Sending {}".format(result[1]))
            else:
                self.logger.warning(", nothing returned from file send function.")
        except Exception as e:
            self.logger.error(" updating sent.log index. {}".format(e))
        finally:
            if file:
                self._release_file(file)

    def archive_log(self, original, file):
        # Archive the log if sent successfully
        self.logger.debug("----Let's compress and archive {}".format(original))
        try:
            if not os.path.exists(self.config.ARCHIVE_DIR):
                os.makedirs(self.config.ARCHIVE_DIR)
            with open(original, "rb") as source:
                with gzip.open(os.path.join(self.config.ARCHIVE_DIR, file + ".gz"), "wb") as destination:
                    shutil.copyfileobj(source, destination)
            self.logger.info("Sent all messages, compressing and archiving {} to {}."
                             .format(original, os.path.join(self.config.ARCHIVE_DIR, file + ".gz")))
            os.remove(original)
        except (FileNotFoundError, PermissionError, OSError) as e:
            self.logger.error("Archiving file {} - {}".format(file, e))

    def delete_log(self, file):
        try:
            os.remove(file)
            self.logger.info("Deleted {}".format(file))
        except (FileNotFoundError, PermissionError, OSError) as e:
            self.logger.error("Deleting file {} - {}".format(file, e))
