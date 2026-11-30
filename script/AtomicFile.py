import os
import uuid

CREATE_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL
DEFAULT_PERMISSIONS = 0o666


class AtomicFile:
    @staticmethod
    def write_text(temp_directory, destination, text):
        AtomicFile._write(temp_directory, destination, text, "wt", {"encoding": "utf-8"})

    @staticmethod
    def write_bytes(temp_directory, destination, data):
        AtomicFile._write(temp_directory, destination, data, "wb", {})

    @staticmethod
    def _write(temp_directory, destination, content, mode, options):
        temporary = os.path.join(temp_directory, "{}.{}.tmp".format(os.path.basename(destination), uuid.uuid4().hex))
        descriptor = os.open(temporary, CREATE_FLAGS, DEFAULT_PERMISSIONS)
        try:
            with os.fdopen(descriptor, mode, **options) as target:
                target.write(content)
                target.flush()
                os.fsync(target.fileno())
            os.replace(temporary, destination)
            AtomicFile._sync_directory(os.path.dirname(destination) or ".")
        except BaseException:
            if os.path.exists(temporary):
                os.remove(temporary)
            raise

    @staticmethod
    def remove_stale(directory, destination_name):
        prefix = destination_name + "."
        for entry in os.listdir(directory):
            if entry.startswith(prefix) and entry.endswith(".tmp"):
                os.remove(os.path.join(directory, entry))

    @staticmethod
    def _sync_directory(directory):
        if os.name != "posix":
            return
        try:
            descriptor = os.open(directory, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            return
        finally:
            os.close(descriptor)
