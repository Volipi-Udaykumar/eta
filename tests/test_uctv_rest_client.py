import threading
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from uctv_demo_client import DemoFlow
from uctv_rest_client import (
    CleanupError, STATS_KEYS, UctvConfig, UctvRestClient, UctvRestError, build_rules, flow_names,
)


class ControllerClientTests(unittest.TestCase):
    def setUp(self):
        self.config = UctvConfig(mode="live", controller="https://controller.invalid:9900",
                                 agent_host="192.0.2.1", agent_iface="ens4",
                                 collector_ip="192.0.2.3")
        self.flow = DemoFlow(flow_id="flow-1", src_ip="192.0.2.10", dst_ip="192.0.2.20",
                             src_port=23456, dst_port=443)
        self.session = Mock()
        self.session.request.side_effect = self.respond
        session_patch = patch("uctv_rest_client.requests.Session", return_value=self.session)
        session_patch.start()
        self.addCleanup(session_patch.stop)
        self.client = UctvRestClient(self.config)
        self.addCleanup(self.client.close)

    @staticmethod
    def respond(method, url, **kwargs):
        response = Mock(status_code={"POST": 201, "DELETE": 204, "GET": 200}[method])
        response.json.return_value = {key: 0 for key in STATS_KEYS}
        return response

    def test_scoped_call_order_shapes_and_reversed_ingress(self):
        names = self.client.enable_flow(self.flow, "https")
        self.client.stats(names["mirror"])
        self.client.disable_flow(self.flow.flow_id)
        calls = self.session.request.call_args_list
        paths = [call.args[1].removeprefix(self.config.controller) for call in calls]
        self.assertEqual(paths, [
            "/uctv/v1.0/maps", "/uctv/v1.0/maps", "/uctv/v1.0/appMaps",
            "/uctv/v1.0/mirrors", "/uctv/v1.0/mirrors/eta-flow-1-mirror/precryption",
            "/uctv/v1.0/precryption_stats/mirrors/eta-flow-1-mirror",
            "/uctv/v1.0/mirrors/eta-flow-1-mirror/precryption",
            "/uctv/v1.0/mirrors/eta-flow-1-mirror", "/uctv/v1.0/appMaps/eta-flow-1-app",
            "/uctv/v1.0/maps/eta-flow-1-ingress", "/uctv/v1.0/maps/eta-flow-1-egress",
        ])
        self.assertEqual([call.args[0] for call in calls], ["POST"] * 5 + ["GET"] + ["DELETE"] * 5)
        for call in calls:
            self.assertEqual(call.kwargs["params"], {"host": "192.0.2.1"})
            self.assertEqual(call.kwargs["timeout"], (3.05, 10))
            self.assertTrue(call.kwargs["verify"])
        self.assertEqual(calls[0].kwargs["json"]["rules"], [
            "prio==0, dl_type==0x0800, nw_src==192.0.2.10, nw_dst==192.0.2.20, nw_proto==6, "
            "tp_src==23456, tp_dst==443, action==pass",
        ])
        self.assertIn("nw_src==192.0.2.20, nw_dst==192.0.2.10", calls[1].kwargs["json"]["rules"][0])
        self.assertIn("tp_src==443, tp_dst==23456", calls[1].kwargs["json"]["rules"][0])
        self.assertEqual(calls[2].kwargs["json"]["rules"], ["appName==https,action==passAll"])
        self.assertEqual(calls[3].kwargs["json"]["tunAttr"], {
            "type": "vxlan", "id": 100, "remoteIP": "192.0.2.3", "mtu": 1450,
            "dstPort": 4789, "ipsec": False,
        })
        self.assertEqual(calls[4].kwargs["json"], {
            "ingressMap": names["ingress"], "egressMap": names["egress"], "appMap": names["app"],
        })
        self.assertNotIn("json", calls[6].kwargs)

    def test_optional_source_port_and_unscoped_refusal_before_http(self):
        flow = self.flow.model_copy(update={"src_port": None})
        egress, ingress = build_rules(flow)
        self.assertNotIn("tp_src", egress)
        self.assertIn("tp_dst==443", egress)
        self.assertIn("tp_src==443", ingress)
        self.assertNotIn("tp_dst", ingress)
        for changes in [{"dst_ip": ""}, {"dst_port": None}, {"dst_ip": "0.0.0.0"},
                        {"dst_port": 0}, {"dst_ip": "192.0.2.0/24"}]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.client.enable_flow({**self.flow.model_dump(), **changes}, "https")
        for rule in ["prio==0,action==pass", egress.replace("nw_dst==192.0.2.20, ", ""),
                     egress.replace("tp_dst==443, ", ""), egress + ",nw_dst==192.0.2.30"]:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.client.create_map("eta-flow-1-egress", rule)
        self.session.request.assert_not_called()

    def test_failure_cleanup_attempts_all_deletes_and_retains_failed_slot(self):
        def respond(method, url, **kwargs):
            if method == "POST" and url.endswith("/appMaps"):
                return Mock(status_code=500)
            return self.respond(method, url, **kwargs)

        self.session.request.side_effect = respond
        with self.assertRaises(UctvRestError):
            self.client.enable_flow(self.flow, "https")
        deletes = [call.args[1] for call in self.session.request.call_args_list if call.args[0] == "DELETE"]
        self.assertEqual(len(deletes), 5)
        self.assertTrue(deletes[0].endswith("/precryption"))
        self.assertTrue(deletes[-1].endswith("-egress"))
        self.assertFalse(self.client.flows)
        self.session.request.side_effect = self.respond
        self.client.enable_flow(self.flow, "https")
        self.session.request.side_effect = lambda *args, **kwargs: Mock(status_code=503)
        before = self.session.request.call_count
        with self.assertRaises(CleanupError):
            self.client.disable_flow("flow-1")
        self.assertEqual(self.session.request.call_count - before, 5)
        self.assertIn("flow-1", self.client.flows)
        self.session.request.side_effect = self.respond
        self.client.disable_flow("flow-1")

    def test_not_found_http_and_native_codes_only_are_ignored(self):
        self.client.enable_flow(self.flow, "https")

        def missing(method, url, **kwargs):
            response = Mock(status_code=500)
            response.json.return_value = {"errors": [{"code": 0x600 if "/maps/" in url or
                                                       "/appMaps/" in url else 0x900}]}
            return response

        self.session.request.side_effect = missing
        self.client.disable_flow("flow-1")
        self.assertFalse(self.client.flows)
        self.session.request.side_effect = self.respond
        self.client.enable_flow(self.flow, "https")
        self.session.request.side_effect = lambda *args, **kwargs: Mock(status_code=404)
        self.client.disable_flow("flow-1")
        self.assertFalse(self.client.flows)
        self.session.request.side_effect = lambda *args, **kwargs: Mock(
            status_code=500, json=Mock(return_value={"errors": [{"code": 0x101}]}),
        )
        with self.assertRaises(UctvRestError):
            self.client.delete_mirror("eta-flow-1-mirror")

    def test_mock_limit_collision_safe_names_and_no_http(self):
        client = UctvRestClient(UctvConfig())
        self.addCleanup(client.close)
        for index in range(5):
            client.enable_flow(self.flow.model_copy(update={"flow_id": f"flow-{index}"}), "https")
        with self.assertRaisesRegex(UctvRestError, "five"):
            client.enable_flow(self.flow.model_copy(update={"flow_id": "flow-5"}), "https")
        client.disable_flow("flow-0")
        client.enable_flow(self.flow.model_copy(update={"flow_id": "flow-5"}), "https")
        self.assertEqual(client.stats(client.flows["flow-5"].names["mirror"]), {key: 0 for key in STATS_KEYS})
        self.session.request.assert_not_called()
        for identifier in ["FLOW / 1", "a" * 160, "---"]:
            names = flow_names(identifier)
            self.assertEqual(len(set(names.values())), 4)
            for name in names.values():
                self.assertLessEqual(len(name), 63)
                self.assertRegex(name, r"^eta-[a-z0-9-]+$")
        self.assertNotEqual(flow_names("FLOW / 1"), flow_names("flow-1"))

    def test_real_ttl_triggers_reverse_cleanup(self):
        client = UctvRestClient(replace(self.config, ttl_seconds=1))
        self.addCleanup(client.close)
        cleaned = threading.Event()
        original = client.disable_flow

        def cleanup(flow_id):
            original(flow_id)
            cleaned.set()

        with patch.object(client, "disable_flow", side_effect=cleanup):
            client.enable_flow(self.flow, "https")
            self.assertTrue(cleaned.wait(3), "TTL did not clean up within three seconds.")
        self.assertFalse(client.flows)
        methods = [call.args[0] for call in self.session.request.call_args_list]
        self.assertEqual(methods, ["POST"] * 5 + ["DELETE"] * 5)

    def test_logging_omits_rules_and_response_payload(self):
        with self.assertLogs("eta-hunter", level="INFO") as captured:
            self.client.enable_flow(self.flow, "https")
            self.client.disable_flow("flow-1")
        text = "\n".join(captured.output)
        self.assertIn("status=201", text)
        self.assertIn("status=204", text)
        self.assertNotIn("nw_src", text)
        self.assertNotIn(self.flow.src_ip, text)
