import socket
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass(frozen=True)
class Reply:
    status: int = 200
    body: bytes = b""
    headers: tuple = ()
    delay: float = 0.0
    gate: object = None
    drop_connection: bool = False
    truncate: bool = False


@dataclass(frozen=True)
class Post:
    path: str
    headers: dict
    body: bytes


@dataclass(frozen=True)
class Hit:
    path: str
    authorization: str
    started: float
    finished: float


class _CountingServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, owner):
        super().__init__(address, handler)
        self.owner = owner

    def get_request(self):
        connection, address = super().get_request()
        self.owner.count_connection()
        return connection, address


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        owner = self.server.owner
        started = time.monotonic()
        reply = owner.next_reply(self.path)
        owner.enter()
        try:
            self._hold(reply)
            owner.record(Hit(self.path, self.headers.get("Authorization", ""), started, time.monotonic()))
            self._respond(reply)
        finally:
            owner.leave()

    @staticmethod
    def _hold(reply):
        if reply.delay:
            time.sleep(reply.delay)
        if reply.gate is not None:
            reply.gate.wait(30)

    def _respond(self, reply):
        if reply.drop_connection:
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        declared = len(reply.body) + (100 if reply.truncate else 0)
        self.send_response(reply.status)
        self.send_header("Content-Length", str(declared))
        for name, value in reply.headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(reply.body)
        if reply.truncate:
            self.close_connection = True

    def do_POST(self):
        owner = self.server.owner
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        owner.record_post(Post(self.path, dict(self.headers), body))
        self._respond(owner.next_reply(self.path))

    def log_message(self, *_arguments):
        return


class ScriptedServer:
    def __init__(self, tls_context=None):
        self._scheme = "https" if tls_context else "http"
        self._scripts = {}
        self._hits = []
        self._posts = []
        self._lock = threading.Lock()
        self._in_flight = 0
        self._max_in_flight = 0
        self._connections = 0
        self._httpd = _CountingServer(("127.0.0.1", 0), _Handler, self)
        if tls_context:
            self._httpd.socket = tls_context.wrap_socket(self._httpd.socket, server_side=True)
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(5)

    @property
    def port(self):
        return self._httpd.server_address[1]

    def base_url(self, config="123_456"):
        return "{}://127.0.0.1:{}/{}/".format(self._scheme, self.port, config)

    def serve(self, path, *replies):
        with self._lock:
            self._scripts[path] = list(replies)

    def serve_index(self, names, config="123_456"):
        body = "".join("{}\n".format(name) for name in names).encode("utf-8")
        self.serve("/{}/logs.index".format(config), Reply(body=body))

    def serve_file(self, name, body, config="123_456"):
        self.serve("/{}/{}".format(config, name), Reply(body=body))

    def next_reply(self, path):
        with self._lock:
            script = self._scripts.get(path)
            if not script:
                return Reply(status=404)
            return script.pop(0) if len(script) > 1 else script[0]

    def enter(self):
        with self._lock:
            self._in_flight += 1
            self._max_in_flight = max(self._max_in_flight, self._in_flight)

    def leave(self):
        with self._lock:
            self._in_flight -= 1

    def record(self, hit):
        with self._lock:
            self._hits.append(hit)

    def record_post(self, post):
        with self._lock:
            self._posts.append(post)

    def posts(self):
        with self._lock:
            return list(self._posts)

    def count_connection(self):
        with self._lock:
            self._connections += 1

    @property
    def max_in_flight(self):
        with self._lock:
            return self._max_in_flight

    @property
    def connections(self):
        with self._lock:
            return self._connections

    def hits(self):
        with self._lock:
            return sorted(self._hits, key=lambda hit: hit.started)

    def paths_requested(self):
        return [hit.path for hit in self.hits()]
