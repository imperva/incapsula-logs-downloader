import gzip
import json
import os
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from HandlingLogs import HandlingLogs
from HttpClient import HttpClient
from LogsDownloader import LogsDownloader


class StreamingLogTests(unittest.TestCase):
    def test_splunk_client_sends_bounded_batches(self):
        config = SimpleNamespace(
            SPLUNK_HEC_IP="https://splunk.example",
            SPLUNK_HEC_PORT="8088",
            SPLUNK_HEC_TOKEN="token",
            SPLUNK_HEC_SRC_HOSTNAME="host",
            SPLUNK_HEC_INDEX="index",
            SPLUNK_HEC_SOURCE="source",
            SPLUNK_HEC_SOURCETYPE="sourcetype",
        )
        client = HttpClient(config, MagicMock())
        response = MagicMock(status_code=200)
        client.session.post = MagicMock(return_value=response)
        events = (
            "CEF:0|vendor|product|1|event|name|5|start=1700000000000 id={}".format(index)
            for index in range(1005)
        )

        self.assertTrue(client.send(events))

        batches = [
            json.loads(call.kwargs["data"])
            for call in client.session.post.call_args_list
        ]
        self.assertEqual([len(batch) for batch in batches], [500, 500, 5])

    def test_splunk_client_caps_batch_payload_bytes(self):
        config = SimpleNamespace(
            SPLUNK_HEC_IP="https://splunk.example",
            SPLUNK_HEC_PORT="8088",
            SPLUNK_HEC_TOKEN="token",
            SPLUNK_HEC_SRC_HOSTNAME="host",
            SPLUNK_HEC_INDEX="index",
            SPLUNK_HEC_SOURCE="source",
            SPLUNK_HEC_SOURCETYPE="sourcetype",
        )
        client = HttpClient(config, MagicMock())
        client.session.post = MagicMock(return_value=MagicMock(status_code=200))
        events = (
            "CEF:0|vendor|product|1|event|name|5|start=1700000000000 data={}".format(
                "x" * 300000
            )
            for _ in range(3)
        )

        self.assertTrue(client.send(events))

        bodies = [call.kwargs["data"] for call in client.session.post.call_args_list]
        self.assertEqual(len(bodies), 3)
        self.assertTrue(all(len(body.encode("utf-8")) < client.MAX_BATCH_BYTES for body in bodies))

    def test_send_file_reopens_stream_for_retry(self):
        with tempfile.TemporaryDirectory() as process_dir:
            file_name = "account_1.log"
            file_path = os.path.join(process_dir, file_name)
            with open(file_path, "w") as log_file:
                log_file.writelines(["first\n", "second\n", "third\n"])

            handler = HandlingLogs.__new__(HandlingLogs)
            handler.config = SimpleNamespace(PROCESS_DIR=process_dir, ARCHIVE_DIR="archive")
            handler.logger = MagicMock()
            handler.remote_logger = MagicMock()
            handler._in_progress = set()
            handler._in_progress_lock = threading.Lock()
            handler.RUNNING = True
            received = []

            def receive(messages):
                received.append(list(messages))
                return len(received) > 1

            handler.remote_logger.send.side_effect = receive
            handler._archive_or_delete = MagicMock()

            with patch("HandlingLogs.time.sleep"):
                result = handler.send_file(file_name)

            self.assertEqual(result, (True, file_name))
            self.assertEqual(
                handler.remote_logger.send.call_count,
                2,
            )
            self.assertEqual(received[0], received[1])
            handler._archive_or_delete.assert_called_once_with(file_path, file_name)

    def test_archive_compresses_file_without_changing_content(self):
        content = b"log line\n" * 10000
        with tempfile.TemporaryDirectory() as temp_dir:
            source_path = os.path.join(temp_dir, "account_1.log")
            archive_dir = os.path.join(temp_dir, "archive")
            with open(source_path, "wb") as source:
                source.write(content)

            handler = HandlingLogs.__new__(HandlingLogs)
            handler.config = SimpleNamespace(ARCHIVE_DIR=archive_dir)
            handler.logger = MagicMock()
            handler.archive_log(source_path, "account_1.log")

            with gzip.open(os.path.join(archive_dir, "account_1.log.gz"), "rb") as archive:
                self.assertEqual(archive.read(), content)
            self.assertFalse(os.path.exists(source_path))

    def test_decrypted_bytes_are_written_without_text_copy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            incoming_dir = os.path.join(temp_dir, "incoming")
            process_dir = os.path.join(temp_dir, "process")
            os.makedirs(incoming_dir)
            os.makedirs(process_dir)
            downloader = LogsDownloader.__new__(LogsDownloader)
            downloader.config = SimpleNamespace(
                INCOMING_DIR=incoming_dir,
                PROCESS_DIR=process_dir,
            )
            downloader.logger = MagicMock()
            payload = b"\xff\x00binary log bytes"

            downloader.handle_log_decrypted_content("account_1.log", payload)

            with open(os.path.join(process_dir, "account_1.log"), "rb") as result:
                self.assertEqual(result.read(), payload)

if __name__ == "__main__":
    unittest.main()
