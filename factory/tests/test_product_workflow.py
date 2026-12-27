"""The Factory command for a product; tests/test_product_workflow.py covers its native half."""
import unittest
import uuid


ROOT_TASK = str(uuid.UUID(int=1))


class ProductCommandTests(unittest.TestCase):
    def test_factory_command_needs_the_native_composition(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from getzilla_factory.cli import main

        with redirect_stderr(StringIO()) as errors, self.assertRaises(SystemExit) as refused:
            main(["--token-file", "absent", "publish-product", ROOT_TASK, "absent", "--repository", "owner/repository", "--target", "fixture-target",
                  "--source", "absent", "--observation", "absent"])
        self.assertEqual(refused.exception.code, 2)
        self.assertIn("scripts/getzilla_product_publish.py", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
