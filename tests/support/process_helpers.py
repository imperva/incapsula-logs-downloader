import os
import subprocess
import sys
import time

from conftest import SCRIPT_DIR


def wait_until(predicate, timeout=40):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def start_process(workspace, workers=4, extra_environment=None, file_size_limit_blocks=None):
    environment = dict(os.environ, IMPERVA_DOWNLOAD_WORKERS=str(workers), PYTHONUNBUFFERED="1",
                       **(extra_environment or {}))
    command = [sys.executable, str(SCRIPT_DIR / "LogsDownloader.py"), "-c", str(workspace.config),
               "-l", str(workspace.logs), "-v", "INFO"]
    if file_size_limit_blocks:
        command = ["sh", "-c", 'ulimit -f "$1"; shift; exec "$@"', "sh", str(file_size_limit_blocks)] + command
    return subprocess.Popen(command, env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def saved_names(workspace):
    return sorted(path.name for path in workspace.process.iterdir()) if workspace.process.exists() else []
