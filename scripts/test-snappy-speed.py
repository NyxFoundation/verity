#!/usr/bin/env python3
"""Exercise both sides of the public receive speed contract."""
import unittest

from snappy_speed import accepts


class SpeedContract(unittest.TestCase):
    def test_should_accept_small_relative_slowdowns_within_twenty_five_nanoseconds(self):
        self.assertTrue(accepts(80, 35.0, 10.0))
        self.assertFalse(accepts(80, 35.001, 10.0))
        self.assertFalse(accepts(80, 60.0, 10.0))

    def test_should_switch_to_ratio_at_exactly_four_kib(self):
        self.assertFalse(accepts(4095, 250.0, 100.0))
        self.assertTrue(accepts(4096, 250.0, 100.0))
        self.assertFalse(accepts(4096, 250.001, 100.0))

    def test_should_reject_invalid_measurements(self):
        for invalid in (0.0, -1.0, float("nan"), float("inf")):
            self.assertFalse(accepts(80, invalid, 10.0))
            self.assertFalse(accepts(4096, 10.0, invalid))


if __name__ == "__main__":
    unittest.main()
