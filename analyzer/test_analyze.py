"""Unit tests for Hubble flow parsing and policy generation.

Run from the repository root with:
    python -m unittest discover -s analyzer -p 'test_*.py' -v
"""
import unittest

from analyze import extract_endpoints, group_by_connection, parse_flows, generate_policy_name
from generate_policy import generate_policy


def flow(source_labels=None, destination_labels=None, port=8080, protocol="TCP"):
    l4 = {protocol: {"destination_port": port}} if protocol else {}
    return {
        "flow_id": "flow-1",
        "timestamp": "2025-11-19T10:30:00Z",
        "source": {"namespace": "frontend", "pod": "web-1", "labels": source_labels or {"app": "web"}},
        "destination": {"namespace": "backend", "pod": "api-1", "labels": destination_labels or {"app": "api"}},
        "l4": l4,
        "l7": {"http": {"method": "GET", "path": "/health"}},
    }


class HubbleAnalyzerTests(unittest.TestCase):
    def test_extracts_tcp_and_http_metadata(self):
        parsed = extract_endpoints(flow())
        self.assertEqual(parsed["protocol"], "TCP")
        self.assertEqual(parsed["port"], 8080)
        self.assertEqual(parsed["http_method"], "GET")
        self.assertEqual(parsed["http_path"], "/health")

    def test_missing_transport_layer_is_supported(self):
        parsed = extract_endpoints(flow(protocol=None))
        self.assertIsNone(parsed["protocol"])
        self.assertIsNone(parsed["port"])

    def test_groups_same_destination_and_source(self):
        parsed = parse_flows([flow(), flow()])
        grouped = group_by_connection(parsed)
        self.assertEqual(len(grouped), 1)
        destination = next(iter(grouped.values()))
        self.assertEqual(len(destination["ingress_from"]), 1)
        source = next(iter(destination["ingress_from"].values()))
        self.assertEqual(source["ports"], {(8080, "TCP")})
        self.assertEqual(len(source["http_rules"]), 1)

    def test_policy_name_uses_most_common_destination_app(self):
        parsed = parse_flows([
            flow(destination_labels={"app": "api"}),
            flow(destination_labels={"app": "api"}),
            flow(destination_labels={"app": "worker"}),
        ])
        self.assertEqual(generate_policy_name(parsed), "api-policy")

    def test_generated_policy_contains_expected_selector_and_ingress(self):
        parsed = parse_flows([flow()])
        policy_yaml = generate_policy(group_by_connection(parsed), "api-policy")
        self.assertIn("kind: CiliumNetworkPolicy", policy_yaml)
        self.assertIn("namespace: backend", policy_yaml)
        self.assertIn("app: api", policy_yaml)
        self.assertIn("port: '8080'", policy_yaml)
        self.assertIn("path: /health", policy_yaml)

    def test_empty_group_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_policy({}, "empty-policy")


if __name__ == "__main__":
    unittest.main()
