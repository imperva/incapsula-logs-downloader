import datetime
import itertools
import re
import socket
import ssl

TCP_BUFFER_SIZE = 64 * 1024

FACILITY = {
    'kern': 0, 'user': 1, 'mail': 2, 'daemon': 3,
    'auth': 4, 'syslog': 5, 'lpr': 6, 'news': 7,
    'uucp': 8, 'cron': 9, 'authpriv': 10, 'ftp': 11,
    'local0': 16, 'local1': 17, 'local2': 18, 'local3': 19,
    'local4': 20, 'local5': 21, 'local6': 22, 'local7': 23,
}

LEVEL = {
    'emerg': 0, 'alert': 1, 'crit': 2, 'err': 3,
    'warning': 4, 'notice': 5, 'info': 6, 'debug': 7
}


class SyslogClient:
    FILTER_NORMAL_EVENTS = False

    def __init__(self, host, port, socket_type, logger, secure=False, timeout=10):
        protocol = socket_type.upper()
        if protocol not in ("TCP", "UDP"):
            raise ValueError("socket_type must be TCP or UDP")
        if secure and protocol != "TCP":
            raise ValueError("TLS is only supported with TCP")

        self.host = host
        self.port = int(port)
        if not 1 <= self.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if timeout <= 0:
            raise ValueError("timeout must be greater than zero")
        self.socket_type = socket.SOCK_STREAM if protocol == "TCP" else socket.SOCK_DGRAM
        self.logger = logger
        self.secure = secure
        self.timeout = timeout
        self.logger.debug("Send to Host={} on Port={}".format(self.host, self.port))

    def send(self, data):
        messages = iter(self._iter_formatted_messages(data))
        first_message = next(messages, None)
        if first_message is None:
            return True
        messages = itertools.chain((first_message,), messages)

        if self.socket_type == socket.SOCK_STREAM:
            return self._send_tcp(messages)
        return self._send_udp(messages)

    def _iter_formatted_messages(self, data):
        for message in data:
            formatted_message = self._format_message(message)
            if formatted_message is not None:
                yield formatted_message

    def _format_message(self, message):
        if not self._should_send(message):
            return None
        timestamp = self.get_time(message)
        hostname = self.get_hostname(message)
        message = self.customize_message(message)
        return "{} {} {} cwaf {}\n".format(self._priority(), timestamp, hostname, message)

    def _should_send(self, message):
        return not self.FILTER_NORMAL_EVENTS or "|Normal|" not in message

    def customize_message(self, message):
        return message

    @staticmethod
    def _priority():
        return "<{}>".format(LEVEL['info'] + FACILITY['daemon'] * 8)

    def _send_tcp(self, messages):
        try:
            with socket.create_connection((self.host, self.port), self.timeout) as sock:
                if self.secure:
                    context = ssl.create_default_context()
                    with context.wrap_socket(sock, server_hostname=self.host) as tls_socket:
                        self._write_tcp_messages(tls_socket, messages)
                else:
                    self._write_tcp_messages(sock, messages)
            return True
        except OSError as error:
            self.logger.error("Failed to send syslog over TCP: {}".format(error))
            return False

    @staticmethod
    def _write_tcp_messages(sock, messages):
        buffer = bytearray()
        for message in messages:
            payload = message.encode("utf-8")
            if buffer and len(buffer) + len(payload) > TCP_BUFFER_SIZE:
                sock.sendall(buffer)
                buffer.clear()
            if len(payload) > TCP_BUFFER_SIZE:
                sock.sendall(payload)
            else:
                buffer.extend(payload)
        if buffer:
            sock.sendall(buffer)

    def _send_udp(self, messages):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                for message in messages:
                    payload = message.encode("utf-8")
                    sent = sock.sendto(payload, (self.host, self.port))
                    if sent != len(payload):
                        self.logger.error("Incomplete UDP syslog datagram sent")
                        return False
            return True
        except OSError as error:
            self.logger.error("Failed to send syslog over UDP: {}".format(error))
            return False

    def _get_field(self, message, field):
        if message.startswith("CEF"):
            boundary = r"(?:^|[\s|])"
        elif message.startswith("LEEF"):
            boundary = r"(?:^|\t)"
        else:
            return None

        match = re.search(boundary + re.escape(field) + r"=([^\s\t]*)", message)
        return match.group(1) if match else None

    def get_time(self, message):
        timestamp = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        if not (message.startswith("CEF") or message.startswith("LEEF")):
            return timestamp

        epoch_ms = self._get_field(message, self.timestamp_field)
        try:
            if epoch_ms is None:
                raise ValueError("timestamp field is missing")
            return datetime.datetime.fromtimestamp(
                int(epoch_ms) / 1000
            ).strftime("%b %d %H:%M:%S")
        except (ValueError, OverflowError, OSError) as error:
            self.logger.error("Error converting syslog timestamp: {}".format(error))
            return timestamp

    @property
    def timestamp_field(self):
        return "start"

    def get_hostname(self, message):
        hostname = self._get_field(message, "sourceServiceName")
        if not hostname:
            if message.startswith("CEF") or message.startswith("LEEF"):
                self.logger.error("Error getting hostname.")
            return "imperva.com"
        return hostname
