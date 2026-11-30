import http.client
import select
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOP_BY_HOP = ("proxy-connection", "connection", "transfer-encoding", "keep-alive")


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        target = urlsplit(self.path)
        upstream = http.client.HTTPConnection(target.hostname, target.port, timeout=10)
        headers = {name: value for name, value in self.headers.items() if name.lower() not in HOP_BY_HOP}
        upstream.request("GET", target.path or "/", headers=headers)
        response = upstream.getresponse()
        body = response.read()
        self.server.owner.record("GET " + self.path)
        self.send_response(response.status)
        for name, value in response.getheaders():
            if name.lower() not in HOP_BY_HOP and name.lower() != "content-length":
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        upstream.close()

    def do_CONNECT(self):
        host, _, port = self.path.partition(":")
        upstream = socket.create_connection((host, int(port)), timeout=10)
        self.server.owner.record("CONNECT " + self.path)
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._pipe(self.connection, upstream)
        upstream.close()
        self.close_connection = True

    @staticmethod
    def _pipe(client, upstream):
        sockets = [client, upstream]
        while True:
            readable, _, broken = select.select(sockets, [], sockets, 10)
            if broken or not readable:
                return
            for source in readable:
                try:
                    data = source.recv(65536)
                    if not data:
                        return
                    (upstream if source is client else client).sendall(data)
                except OSError:
                    return

    def log_message(self, *_arguments):
        return


class ForwardProxy:
    def __init__(self):
        self._requests = []
        self._lock = threading.Lock()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        self._server.daemon_threads = True
        self._server.owner = self
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    @property
    def url(self):
        return "http://127.0.0.1:{}".format(self._server.server_address[1])

    def record(self, entry):
        with self._lock:
            self._requests.append(entry)

    def requests(self):
        with self._lock:
            return list(self._requests)
