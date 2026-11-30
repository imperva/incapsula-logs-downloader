import os

from AtomicFile import AtomicFile


class LogFileSaver:
    def __init__(self, incoming_dir, process_dir):
        self._incoming_dir = incoming_dir
        self._process_dir = process_dir

    def save(self, name, text):
        AtomicFile.write_text(self._incoming_dir, os.path.join(self._process_dir, name), text)
