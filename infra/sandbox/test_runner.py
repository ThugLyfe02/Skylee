"""Trusted runner inside gVisor; caller tests remain untrusted code."""
import unittest


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.discover("/input/tests")
    if suite.countTestCases() < 1:
        raise SystemExit("Submitted tests did not discover any test cases")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
