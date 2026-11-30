import socket
import socketserver
import ssl
import threading
import time


class _CollectingHandler(socketserver.BaseRequestHandler):
    def handle(self):
        owner = self.server.owner
        connection = self.request
        if owner.tls_context is not None:
            try:
                connection = owner.tls_context.wrap_socket(connection, server_side=True)
            except (ssl.SSLError, OSError):
                return
        chunks = []
        while True:
            try:
                data = connection.recv(65536)
            except (ssl.SSLError, OSError):
                break
            if not data:
                break
            chunks.append(data)
        owner.add(b"".join(chunks))


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class TcpReceiver:
    def __init__(self, tls_context=None):
        self.tls_context = tls_context
        self._data = []
        self._lock = threading.Lock()
        self._server = _Server(("127.0.0.1", 0), _CollectingHandler)
        self._server.owner = self
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    @property
    def port(self):
        return self._server.server_address[1]

    def add(self, data):
        with self._lock:
            self._data.append(data)

    def lines(self):
        with self._lock:
            joined = b"".join(self._data)
        return [line for line in joined.decode("utf-8", errors="replace").split("\n") if line]

    def wait_for_lines(self, count, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(self.lines()) >= count:
                return True
            time.sleep(0.05)
        return False


class UdpReceiver:
    def __init__(self):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.settimeout(0.2)
        self._data = []
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._running = False
        self._thread.join(5)
        self._socket.close()

    @property
    def port(self):
        return self._socket.getsockname()[1]

    def _loop(self):
        while self._running:
            try:
                data, _ = self._socket.recvfrom(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            self._data.append(data.decode("utf-8", errors="replace"))

    def lines(self):
        return [line for datagram in list(self._data) for line in datagram.split("\n") if line]

    def wait_for_lines(self, count, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if len(self.lines()) >= count:
                return True
            time.sleep(0.05)
        return False
