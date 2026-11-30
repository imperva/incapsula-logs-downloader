import socket
import ssl

SOCKET_TIMEOUT_SECONDS = 30


def wrap_client_socket(sock):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(sock)


def close_gracefully(sock):
    try:
        if isinstance(sock, ssl.SSLSocket):
            sock.unwrap()
        else:
            sock.shutdown(socket.SHUT_WR)
    except (OSError, ValueError):
        pass
    finally:
        sock.close()
