"""Offline regressions for verified TLS and conclusive detection outcomes."""
import socket
import ssl
import unittest
import urllib.error
from unittest.mock import patch

from app.salesforce import Detector, DetectorError, FetchResult, guarded_fetch
from test_salesforce_discovery import BOOTSTRAP

ROOT = 'https://example.com'


class DiagnosticsTests(unittest.TestCase):
    def scan(self, fetch):
        with patch('app.salesforce._addresses_are_public'):
            return Detector(fetch=fetch).run(ROOT, lambda: False, lambda *_: None)

    def test_unreachable_is_inconclusive_and_diagnostics_are_bounded(self):
        def fail(*args, **kwargs):
            raise DetectorError('TLS certificate verification failed.')
        result = self.scan(fail)
        self.assertEqual(result['verdict'], 'unable_to_verify')
        self.assertFalse(result['is_salesforce'])
        self.assertGreater(result['discovery']['error_count'], 10)
        self.assertEqual(len(result['discovery']['errors']), 10)
        self.assertIn('TLS', result['discovery']['errors'][0]['message'])

    def test_fingerprint_survives_subsequent_pages_without_aura(self):
        def page(method, url, **kwargs):
            return FetchResult(200, {}, (BOOTSTRAP if url == ROOT else '<html>Other</html>').encode(), url)
        result = self.scan(page)
        self.assertEqual(result['verdict'], 'salesforce_detected')
        self.assertTrue(result['is_salesforce'])
        self.assertTrue(result['fingerprint'])
        self.assertFalse(result['aura_confirmed'])
        self.assertIsNone(result['aura_endpoint'])
        self.assertEqual(result['objects_checked'], 0)

    def test_complete_negative_and_http_failure_have_distinct_verdicts(self):
        for status, expected in [(404, 'not_salesforce'), (503, 'unable_to_verify'), (403, 'unable_to_verify')]:
            with self.subTest(status=status), patch('app.sf_discovery.COMMON_PATHS', ()):
                result = self.scan(lambda method, url, **kw: FetchResult(status, {}, b'<html>Page</html>', url))
                self.assertEqual(result['verdict'], expected)

    def test_discovery_limit_is_inconclusive(self):
        with patch('app.sf_discovery.MAX_REQUESTS', 1):
            result = self.scan(lambda method, url, **kw: FetchResult(200, {}, b'<html>Page</html>', url))
        self.assertEqual(result['verdict'], 'unable_to_verify')

    def test_diagnostics_remove_url_query_and_fragment(self):
        from app.sf_discovery import DomainDiscovery
        def fail(*args, **kwargs):
            raise DetectorError('Connection failed.')
        discovery = DomainDiscovery(ROOT, fail, lambda: False, (DetectorError,))
        discovery.request('GET', ROOT + '/login?token=secret#secret')
        self.assertEqual(discovery.details()['errors'][0]['url'], ROOT + '/login')


    def test_tls_and_timeout_failures_have_specific_safe_messages(self):
        for reason, message in [(ssl.SSLCertVerificationError(1, 'hostname mismatch'), 'TLS certificate verification failed'),
                                (socket.timeout(), 'timed out')]:
            with self.subTest(reason=reason), patch('app.salesforce._addresses_are_public'), \
                    patch('app.salesforce.urllib.request.build_opener') as build:
                build.return_value.open.side_effect = urllib.error.URLError(reason)
                with self.assertRaisesRegex(DetectorError, message):
                    guarded_fetch('GET', ROOT)

    def test_api_rejects_tls_override(self):
        from app.server import APIError, Handler
        self.assertEqual(Handler.sf_options({}), Handler.sf_options({'ignore_tls_errors': False}))
        for value in (True, 'true', 1, None):
            with self.subTest(value=value), self.assertRaises(APIError):
                Handler.sf_options({'ignore_tls_errors': value})

    def test_activity_preserves_inconclusive_and_fingerprint_verdicts(self):
        import tempfile
        from pathlib import Path
        from app.store import Store
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / 'db.sqlite3')
            for i, verdict in enumerate(('unable_to_verify', 'salesforce_detected')):
                scan_id = str(i) * 32
                store.sf_create(scan_id, ROOT, {})
                store.sf_set_summary(scan_id, {'verdict': verdict, 'is_salesforce': i == 1,
                                              'discovery': {'errors': [{'message': 'TLS failed'}]}})
                store.sf_update(scan_id, status='completed')
                self.assertEqual(store.sf_get(scan_id)['details']['discovery']['errors'][0]['message'], 'TLS failed')
            self.assertEqual({item['verdict'] for item in store.activity()}, {'unable_to_verify', 'salesforce_detected'})
