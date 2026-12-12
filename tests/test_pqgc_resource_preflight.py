"""Bounds and physical backing checks for the read-only W5 capacity plan."""
import unittest

from research.pqgc06.resource_preflight import assess, GIB, W5_PAYLOAD_BYTES


class ResourcePreflightTests(unittest.TestCase):
    def test_exact_threshold_and_one_byte_short(self):
        required = 2 * W5_PAYLOAD_BYTES + 10*GIB
        self.assertEqual(required, 21_450_256_330)
        self.assertTrue(assess(required)["capacity_plan_satisfied"])
        r = assess(required-1)
        self.assertFalse(r["capacity_plan_satisfied"])
        self.assertEqual(r["reason"], "insufficient_free_bytes")

    def test_simultaneous_sessions_share_the_volume(self):
        required = 4*W5_PAYLOAD_BYTES + 10*GIB
        r = assess(required, sessions=2)
        self.assertEqual(r["required_free_bytes"], required)
        self.assertEqual(r["simultaneous_payload_copies"], 4)
        self.assertTrue(r["capacity_plan_satisfied"])
        self.assertFalse(assess(required-1, sessions=2)["capacity_plan_satisfied"])

    def test_wsl_needs_physical_backing_measurement(self):
        r = assess(1 << 40, wsl=True)
        self.assertFalse(r["capacity_plan_satisfied"])
        self.assertIsNone(r["effective_free_bytes"])
        self.assertEqual(r["reason"], "physical_backing_capacity_unknown")

    def test_guest_and_host_both_bound_capacity(self):
        required = 2*W5_PAYLOAD_BYTES + 10*GIB
        for guest, host in [(required-1, 1 << 40), (1 << 40, required-1)]:
            r = assess(guest, wsl=True, host_free_bytes=host)
            self.assertEqual(r["effective_free_bytes"], required-1)
            self.assertFalse(r["capacity_plan_satisfied"])
        self.assertTrue(assess(required, wsl=True,
                               host_free_bytes=required)["capacity_plan_satisfied"])

    def test_invalid_input_and_overflow(self):
        for kwargs in [{"free_bytes": True}, {"free_bytes": -1},
                       {"free_bytes": 1 << 63}, {"sessions": 0},
                       {"sessions": 129}, {"sessions": True},
                       {"build_reserve": -1}, {"headroom": 1.5},
                       {"host_free_bytes": -1}, {"wsl": 1},
                       {"build_reserve": (1 << 63)-1}]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                assess(**({"free_bytes": 1 << 40} | kwargs))


if __name__ == "__main__":
    unittest.main()
