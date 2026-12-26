import copy
import unittest
from unittest.mock import Mock

from configure_fm_amx import ATTRIBUTES, FMError, catalog, payload, verify


def base_template():
    return {
        "config": {
            "exportMetaAppProfile": {
                "applications": [], "counter": {}, "transport": {}, "timestamp": {},
            },
            "metdataExporter": {"type": "cef", "cef": {"recordType": "cohesive"}},
        }
    }


class FMTemplateTests(unittest.TestCase):
    def test_paged_catalog_and_missing_attribute(self):
        items = [{"name": app, "attributes": [{"name": x} for x in attrs]}
                 for app, attrs in ATTRIBUTES.items()]
        client = Mock()
        client.request.side_effect = [
            {"context": {"totalItems": len(items)}, "metadataApplicationTemplates": items[:2]},
            {"context": {"totalItems": len(items)}, "metadataApplicationTemplates": items[2:]},
        ]
        catalog(client)
        self.assertIn("page=%282%3A500%29", client.request.call_args.args[1])
        client.request.side_effect = None
        client.request.return_value = {"context": {"totalItems": 1},
                                       "metadataApplicationTemplates": items[:1]}
        with self.assertRaises(FMError):
            catalog(client)

    def test_create_and_update_preserve_other_attributes(self):
        body = payload("ETA", None, base_template())
        verify(body)
        self.assertEqual(body["config"]["metdataExporter"]["cef"]["recordType"], "unified")
        existing = copy.deepcopy(body)
        existing.update({"modifiable": True, "refCount": 0})
        existing["config"]["exportMetaAppProfile"]["applications"][0]["attributes"].append(
            {"name": "other", "value": "true"})
        updated = payload("ETA", existing, None)
        verify(updated)
        attrs = updated["config"]["exportMetaAppProfile"]["applications"][0]["attributes"]
        self.assertIn({"name": "other", "value": "true"}, attrs)
        existing["refCount"] = 1
        with self.assertRaises(FMError):
            payload("ETA", existing, None)

    def test_readback_missing_attribute_fails(self):
        body = payload("ETA", None, base_template())
        body["config"]["exportMetaAppProfile"]["applications"][0]["attributes"].pop()
        with self.assertRaises(FMError):
            verify(body)


if __name__ == "__main__":
    unittest.main()
