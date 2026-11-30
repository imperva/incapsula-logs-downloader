import signal
import sys
import threading

import pytest

pytest.importorskip("M2Crypto")
pytest.importorskip("Crypto")

from LogDecryptor import LogDecryptor  # noqa: E402
from encrypted_files import encrypt_log, generate_key_pair, install_private_key  # noqa: E402
from fake_server import Reply  # noqa: E402
from helpers import completed_ids  # noqa: E402
from process_helpers import saved_names, start_process, wait_until  # noqa: E402
from settings_file import write_settings  # noqa: E402

pytestmark = pytest.mark.requires_crypto

FILES = 60


def plain_of(number):
    line = "CEF:0|Incapsula|SIEMintegration|1|1|Alert|0| fileId={}-{} start=1700000000000\n"
    return "".join(line.format(number, event) for event in range(40)).encode("utf-8")


def test_decrypting_from_many_threads_at_once_always_returns_the_right_content(workspace, silent_logger):
    key_pair = generate_key_pair("1")
    install_private_key(workspace.config, key_pair)
    decryptor = LogDecryptor(str(workspace.config), silent_logger)
    contents = {number: encrypt_log(plain_of(number), key_pair) for number in range(12)}
    failures = []

    def work(thread_number):
        for round_number in range(10):
            number = (thread_number * 7 + round_number) % 12
            if decryptor.decrypt(contents[number], "123_{}.log".format(number)) != plain_of(number):
                failures.append((thread_number, number))

    threads = [threading.Thread(target=work, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert failures == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_encrypted_files_download_decrypt_and_save_correctly_with_several_workers(server, workspace):
    key_pair = generate_key_pair("1")
    install_private_key(workspace.config, key_pair)
    names = ["123_{}.log".format(number) for number in range(1, FILES + 1)]
    server.serve_index(names)
    for number, name in enumerate(names, start=1):
        server.serve("/123_456/" + name, Reply(body=encrypt_log(plain_of(number), key_pair)))
    write_settings(workspace, server.base_url())
    process = start_process(workspace, workers=4)
    try:
        assert wait_until(lambda: len(completed_ids(workspace)) == FILES, timeout=60)
    finally:
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=60) == 0
    assert saved_names(workspace) == sorted(names)
    for number, name in enumerate(names, start=1):
        assert (workspace.process / name).read_bytes() == plain_of(number)
