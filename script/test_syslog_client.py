import unittest
from unittest.mock import MagicMock, patch

from SyslogClient import SyslogClient
from SyslogClientCustom import SyslogClientCustom


class SyslogClientTests(unittest.TestCase):
    def setUp(self):
        self.logger = MagicMock()

    @patch("SyslogClient.socket.create_connection")
    def test_tcp_sends_entire_payload(self, create_connection):
        sock = MagicMock()
        create_connection.return_value.__enter__.return_value = sock
        client = SyslogClient("syslog.example", 514, "TCP", self.logger)

        self.assertTrue(client.send(["log entry"]))

        sock.sendall.assert_called_once()
        self.assertTrue(sock.sendall.call_args.args[0].endswith(b"cwaf log entry\n"))

    @patch("SyslogClient.socket.create_connection")
    def test_tcp_streams_messages_in_bounded_buffers(self, create_connection):
        sock = MagicMock()
        create_connection.return_value.__enter__.return_value = sock
        client = SyslogClient("syslog.example", 514, "TCP", self.logger)

        self.assertTrue(client.send("event {}".format(index) for index in range(5000)))

        self.assertGreater(len(sock.sendall.call_args_list), 1)
        self.assertTrue(all(len(call.args[0]) <= 64 * 1024 for call in sock.sendall.call_args_list))

    @patch("SyslogClient.socket.socket")
    def test_udp_socket_error_is_reported_as_failure(self, socket_factory):
        sock = MagicMock()
        socket_factory.return_value.__enter__.return_value = sock
        sock.sendto.side_effect = OSError("network unavailable")
        client = SyslogClient("syslog.example", 514, "UDP", self.logger)

        self.assertFalse(client.send(["log entry"]))

    @patch("SyslogClient.socket.create_connection")
    def test_custom_client_keeps_hostname_before_customizing_fields(self, create_connection):
        sock = MagicMock()
        create_connection.return_value.__enter__.return_value = sock
        client = SyslogClientCustom("syslog.example", 514, "TCP", self.logger)
        event = "CEF:0|vendor|product|1|event|name|5|sourceServiceName=site.example end=1700000000000"

        self.assertTrue(client.send([event]))

        payload = sock.sendall.call_args.args[0].decode("utf-8")
        self.assertIn(" site.example cwaf ", payload)
        self.assertIn("cs3=site.example", payload)

    @patch("SyslogClient.socket.socket")
    def test_custom_client_skips_normal_events_without_opening_socket(self, socket_factory):
        client = SyslogClientCustom("syslog.example", 514, "UDP", self.logger)

        self.assertTrue(client.send(["CEF|Normal|event"]))

        socket_factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
