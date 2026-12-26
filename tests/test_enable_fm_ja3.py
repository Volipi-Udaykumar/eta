import contextlib
import io
import unittest
from unittest.mock import Mock, patch

import requests

import enable_fm_ja3


class FMJA3AuditTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "FM_IP": "fm.example.test",
            "FM_USER": "test-user",
            "FM_PASS": "test-password",
            "SESSION_ID": "7c1fc603-77b5-4016-88ac-4faa2a9f3486",
            "FM_CA_FILE": "/test/ca.pem",
        }

    def test_audit_uses_verified_tls_and_never_updates_session(self):
        auth = Mock(status_code=200)
        auth.json.return_value = {"token": "test-token"}
        response = Mock(status_code=200)
        response.json.return_value = {"monitoringSession": {"applications": [{
            "type": "ApplicationMetadataIntelligence",
            "amiParams": {"attributes": ["ssl_fingerprint_ja3"]},
        }]}}
        session = Mock()
        session.request.side_effect = [auth, response]
        context = Mock()
        context.__enter__ = Mock(return_value=session)
        context.__exit__ = Mock(return_value=False)
        output = io.StringIO()
        with patch.dict("os.environ", self.env, clear=True), \
                patch("enable_fm_ja3.requests.Session", return_value=context), \
                contextlib.redirect_stdout(output):
            self.assertEqual(enable_fm_ja3.main(), 0)
        calls = session.request.call_args_list
        self.assertEqual([call.args[0] for call in calls], ["POST", "GET"])
        self.assertTrue(all(call.kwargs["verify"] == "/test/ca.pem" for call in calls))
        self.assertTrue(all(call.kwargs["allow_redirects"] is False for call in calls))
        self.assertIn("ssl_fingerprint_ja3: present", output.getvalue())
        self.assertIn("ssl_fingerprint_ja3s: not present", output.getvalue())
        self.assertIn("no profile was changed or deployed", output.getvalue())
        self.assertNotIn("test-token", output.getvalue())
        self.assertNotIn("test-password", output.getvalue())

    def test_invalid_or_ambiguous_schema_fails_closed(self):
        for data in (
            {},
            {"monitoringSession": {"applications": [{"alias": "eta-ami-ingestor"}]}},
            {"monitoringSession": {"applications": [
                {"type": "ApplicationMetadataIntelligence", "amiParams": {"attributes": []}},
                {"type": "ApplicationMetadataIntelligence", "amiParams": {"attributes": []}},
            ]}},
            {"monitoringSession": {"applications": [
                {"type": "ApplicationMetadataIntelligence", "amiParams": {"attributes": [{}]}},
            ]}},
        ):
            with self.subTest(data=data), self.assertRaises(enable_fm_ja3.FMError):
                enable_fm_ja3.inspect_session(data)

    def test_redirect_and_connection_failures_are_explicit(self):
        session = Mock()
        session.request.return_value = Mock(status_code=302)
        with self.assertRaisesRegex(enable_fm_ja3.FMError, "HTTP 302"):
            enable_fm_ja3.request_json(session, "GET", "https://fm.example.test", verify=True)
        session.request.side_effect = requests.exceptions.SSLError("test")
        with self.assertRaisesRegex(enable_fm_ja3.FMError, "trusted CA"):
            enable_fm_ja3.request_json(session, "GET", "https://fm.example.test", verify=True)

    def test_invalid_host_and_session_are_rejected(self):
        for values in ({"FM_IP": "https://fm.example.test"},
                       {"FM_IP": "[invalid"},
                       {"SESSION_ID": "not-a-uuid"}):
            with self.subTest(values=values), patch.dict("os.environ", self.env | values, clear=True):
                with self.assertRaises(enable_fm_ja3.FMError):
                    enable_fm_ja3.configuration()


if __name__ == "__main__":
    unittest.main()
