"""One target per request. Inspectors never follow redirects or fetch response bodies."""
import http.client
import socket
import ssl
import threading
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from app.public_http import connect_addresses
from app.salesforce import _addresses_are_public
from app.security import normalize_domain

RECORDS = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA')
HEADERS = ('Content-Type', 'Content-Length', 'Location', 'Server', 'Cache-Control',
           'Strict-Transport-Security', 'Content-Security-Policy', 'X-Content-Type-Options')


def dns_lookup(target, record_type):
    host = normalize_domain(target)
    if record_type not in RECORDS:
        raise ValueError('Choose a supported DNS record type.')
    result = {'host': host, 'type': record_type, 'ttl': None, 'records': []}
    try:
        answer = dns.resolver.resolve(host + '.', record_type, lifetime=4, search=False)
    except dns.resolver.NXDOMAIN:
        status = 'Domain does not exist'
    except dns.resolver.NoAnswer:
        status = 'No records of this type'
    except dns.exception.Timeout:
        status = 'DNS lookup timed out'
    except dns.exception.DNSException:
        status = 'Resolver failed'
    else:
        status = 'Answered'
        result.update(ttl=answer.rrset.ttl, records=[item.to_text() for item in answer])
    return dict(result, status=status)


def inspect_tls(target):
    host = normalize_domain(target)
    addresses = _addresses_are_public(host, 443)
    try:
        with connect_addresses(addresses, 4) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {'host': host, 'status': 'Verified', 'protocol': tls.version(),
                        'names': [value for kind, value in cert.get('subjectAltName', ()) if kind == 'DNS'],
                        'issuer': ', '.join(value for group in cert['issuer'] for _, value in group),
                        'valid_from': cert['notBefore'], 'expires': cert['notAfter']}
    except ssl.SSLCertVerificationError as error:
        return {'host': host, 'status': 'Certificate verification failed', 'reason': error.verify_message}
    except OSError as error:
        return {'host': host, 'status': 'TLS connection failed', 'reason': type(error).__name__}


def inspect_http(target):
    if not isinstance(target, str) or not target.strip() or len(target) > 2048:
        raise ValueError('Enter an HTTP or HTTPS URL.')
    target = target.strip()
    url = urlsplit(target if '://' in target else 'https://' + target)
    if url.scheme not in ('http', 'https') or url.username is not None or url.password is not None:
        raise ValueError('Use HTTP or HTTPS without credentials.')
    host = normalize_domain(url.hostname)
    port = 443 if url.scheme == 'https' else 80
    if url.port is not None and url.port != port:
        raise ValueError('Use the standard port for this scheme.')
    path = url.path or '/'
    if url.query:
        path += '?' + url.query
    if not path.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in path):
        raise ValueError('Percent-encode spaces and special characters in the URL.')
    addresses = _addresses_are_public(host, port)
    cls = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
    conn = cls(host, port, timeout=4)
    conn._create_connection = lambda peer, timeout, source: connect_addresses(addresses, timeout)
    timer = None
    try:
        conn.connect()
        sock = conn.sock

        def end_request():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # Socket timeouts alone reset when a server trickles response headers.
        timer = threading.Timer(4, end_request)
        timer.start()
        conn.request('GET', path, headers={'User-Agent': 'NetTools-HTTPInspector/1.0', 'Connection': 'close'})
        with conn.getresponse() as response:
            headers = {key: response.getheader(key)[:2048] for key in HEADERS if response.getheader(key) is not None}
            return {'host': host, 'status': response.status, 'headers': headers}
    except ssl.SSLCertVerificationError as error:
        return {'host': host, 'status': 'Certificate verification failed', 'reason': error.verify_message}
    except (OSError, http.client.HTTPException) as error:
        return {'host': host, 'status': 'Request failed', 'reason': type(error).__name__}
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        conn.close()
