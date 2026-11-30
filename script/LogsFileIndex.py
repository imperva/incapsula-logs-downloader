import os

from DownloadErrors import LogsIndexError, NotFoundError
from LogName import LogName

"""

LogsFileIndex - A class for managing the logs files index file

"""


class LogsFileIndex:

    def __init__(self, config, logger, downloader, config_path):
        self.config_path = config_path
        self.config = config
        self.content = None
        self.logger = logger
        self.file_downloader = downloader

    """
    Gets the indexed log files
    """

    def indexed_logs(self) -> list:
        return self.content

    """
    Downloads a logs file index file
    """

    def download(self):
        self.logger.info("Downloading logs index file...")
        try:
            file_content = self.file_downloader.request_file_content(self.config.BASE_URL + "logs.index")
        except NotFoundError as error:
            raise LogsIndexError('Index file does not yet exist, please allow time for files to be generated.') from error
        content = file_content.decode("utf-8")
        if LogsFileIndex.validate_log_file_format(content):
            self.content = content.splitlines()
            with open(os.path.join(self.config_path, "logs.index"), "wb") as fp:
                fp.write(file_content)
        else:
            self.logger.error("log.index, Pattern Validation Failed")
            raise LogsIndexError("logs.index pattern validation failed")

    """
    Validates a log file name format
    """

    @staticmethod
    def validate_log_file_format(content):
        return LogName.starts_valid(content)
