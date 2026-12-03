import io
import socket
import unittest
from unittest.mock import MagicMock, patch

from app.reachability import _probe_scheme
from app.salesforce import _addresses_are_public, guarded_fetch
from app.server import spreadsheet_text


class OutboundPolicyTests(unittest.TestCase):
    def test_connections_use_the_validated_address_and_original_host(self):
        for fetch in (lambda: guarded_fetch('GET', 'http://fixture.invalid/'),
                      lambda: _probe_scheme('http', 'fixture.invalid', 1)):
            with self.subTest(fetch=fetch):
                address = ('8.8.8.8', 80)
                records = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', address)]
                sock = MagicMock()
                sock.makefile.return_value = io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
                with patch('socket.getaddrinfo', side_effect=[records]) as lookup, patch('socket.socket', return_value=sock):
                    fetch()
                lookup.assert_called_once()
                sock.connect.assert_called_once_with(address)
                self.assertIn(b'Host: fixture.invalid', sock.sendall.call_args.args[0])

    def test_shared_address_space_is_rejected(self):
        record = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('100.64.0.1', 80))
        with patch('socket.getaddrinfo', return_value=[record]), self.assertRaises(ValueError):
            _addresses_are_public('fixture.invalid', 80)

    def test_exported_text_is_safe_for_spreadsheets(self):
        for value in ('=1+1', '  @value', '\nfield', '\tfield', '-1', '+1'):
            self.assertEqual(spreadsheet_text(value), "'" + value)
        self.assertEqual(spreadsheet_text('fixture'), 'fixture')
