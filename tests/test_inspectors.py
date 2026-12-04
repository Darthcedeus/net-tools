import http.server
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver

from app.comparison import compare_scans
from app.inspectors import RECORDS, dns_lookup, inspect_http, inspect_tls
from app.store import Store
from test_reachability import source, fake_prober


class InspectorTests(unittest.TestCase):
    def test_dns_answers_and_distinct_failure_states(self):
        for kind in RECORDS:
            with self.subTest(kind=kind), patch('dns.resolver.resolve') as resolve:
                record = MagicMock()
                record.to_text.return_value = 'fixture value'
                resolve.return_value.__iter__.return_value = iter([record])
                resolve.return_value.rrset.ttl = 123
                data = dns_lookup('EXAMPLE.com', kind)
                self.assertEqual((data['records'], data['ttl']), (['fixture value'], 123))
                resolve.assert_called_once_with('example.com.', kind, lifetime=4, search=False)
        for error, status in [(dns.resolver.NXDOMAIN, 'Domain does not exist'), (dns.resolver.NoAnswer, 'No records of this type'),
                              (dns.exception.Timeout, 'DNS lookup timed out'), (dns.resolver.NoNameservers, 'Resolver failed')]:
            with patch('dns.resolver.resolve', side_effect=error):
                self.assertEqual(dns_lookup('example.com', 'A')['status'], status)

    def test_target_validation_and_blocked_addresses(self):
        for target in ('file://example.com/a', 'https://user:pass@example.com', 'https://example.com:81/', 'https://127.0.0.1'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                inspect_http(target)
        with self.assertRaises(ValueError):
            dns_lookup('example.com', 'AXFR')
        address = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', 443))
        for check in (inspect_tls, inspect_http):
            with patch('socket.getaddrinfo', return_value=[address]), patch('socket.socket') as sock, self.assertRaises(ValueError):
                check('fixture.example')
            sock.assert_not_called()

    def test_http_status_headers_and_redirect_are_returned_without_following(self):
        paths = []

        class Reply(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                self.send_response(301)
                self.send_header('Location', '/elsewhere')
                self.send_header('Set-Cookie', 'sensitive')
                self.end_headers()

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(('127.0.0.1', 0), Reply) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            address = socket.getaddrinfo('127.0.0.1', server.server_address[1], proto=socket.IPPROTO_TCP)
            try:
                with patch('app.inspectors._addresses_are_public', return_value=address) as guard:
                    data = inspect_http('http://fixture.example/one?test=1')
                guard.assert_called_once_with('fixture.example', 80)
            finally:
                server.shutdown()
        self.assertEqual(paths, ['/one?test=1'])
        self.assertEqual(data['status'], 301)
        self.assertEqual(data['headers']['Location'], '/elsewhere')
        self.assertNotIn('Set-Cookie', data['headers'])

    def test_tls_certificate_and_verification_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            cert, key = [str(Path(directory) / name) for name in ('cert.pem', 'key.pem')]
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=fixture.example', '-addext', 'subjectAltName=DNS:fixture.example',
                            '-keyout', key, '-out', cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            class HandshakeOnly(socketserver.BaseRequestHandler):
                def handle(self):
                    pass

            with socketserver.TCPServer(('127.0.0.1', 0), HandshakeOnly) as server:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                server.socket = context.wrap_socket(server.socket, server_side=True)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                address = socket.getaddrinfo('127.0.0.1', server.server_address[1], proto=socket.IPPROTO_TCP)
                try:
                    with patch('app.inspectors._addresses_are_public', return_value=address):
                        self.assertEqual(inspect_tls('fixture.example')['status'], 'Certificate verification failed')
                        with patch.dict(os.environ, SSL_CERT_FILE=cert):
                            data = inspect_tls('fixture.example')
                            mismatch = inspect_tls('other.example')
                    self.assertEqual(data['status'], 'Verified')
                    self.assertIn('fixture.example', data['names'])
                    self.assertTrue(data['expires'] and data['issuer'])
                    self.assertEqual(mismatch['status'], 'Certificate verification failed')
                finally:
                    server.shutdown()


class ComparisonTests(unittest.TestCase):
    def test_comparison_combines_probe_coverage_dns_and_partial_results(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'db')
            old, new = 'a' * 32, 'b' * 32
            host = 'both.example.com'
            source(store, [host, 'old.example.com'], old)
            source(store, [host, 'new.example.com'], new)
            store.set_addresses(new, host, ['192.0.2.1'], 'resolved')
            store.update(new, status='interrupted')
            for scan, batch, up in [(old, 'c' * 32, True), (new, 'd' * 32, False)]:
                store.reach_batch_create(batch, scan, {}, hosts=[host])
                store.reach_start(batch)
                store.reach_record(batch, fake_prober(lambda _: up)(host, 1))
                store.reach_finish(batch)
            data = compare_scans(store, old, new)
            self.assertTrue(data['partial'])
            self.assertEqual(data['total'], 3)
            self.assertEqual([r['changes'] for r in data['items']],
                             [['DNS changed', 'Reachability changed'], ['First observed'], ['Not observed']])
            self.assertEqual(compare_scans(store, old, new, 100)['items'], [])
            with self.assertRaises(ValueError):
                compare_scans(store, new, old)
            with self.assertRaises(ValueError):
                compare_scans(store, old, old)
