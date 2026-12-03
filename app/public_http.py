"""Direct HTTP transport using the exact socket addresses approved for this hop."""
import http.client
import socket
import time
import urllib.request


def pinned_opener(addresses, redirect_handler):
    def connect(peer, timeout, source_address):
        deadline = time.monotonic() + timeout
        last_error = None
        for family, kind, proto, _, sockaddr in addresses:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('Connection deadline expired.')
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(remaining)
                sock.connect(sockaddr)
                return sock
            except OSError as error:
                sock.close()
                last_error = error
        raise last_error or OSError('No validated destination.')

    def connection(cls, host, **kwargs):
        # Keep the original host for the Host header, TLS SNI and verification.
        conn = cls(host, **kwargs)
        conn._create_connection = connect
        return conn

    class HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, request):
            return self.do_open(lambda host, **kw: connection(http.client.HTTPConnection, host, **kw), request)

    class HTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, request):
            return self.do_open(lambda host, **kw: connection(http.client.HTTPSConnection, host, **kw), request)

    return urllib.request.build_opener(urllib.request.ProxyHandler({}), HTTPHandler(),
                                       HTTPSHandler(), redirect_handler)
