from __future__ import annotations

import unittest

import messenger


class MessengerContractTest(unittest.TestCase):
    def test_fredrik_is_unique(self):
        matches = messenger.find_contact("Fredrik")
        self.assertEqual([row["id"] for row in matches], ["contact-fredrik"])

    def test_send_requires_cellular(self):
        with self.assertRaises(RuntimeError):
            messenger.send("contact-fredrik", "preview only")


if __name__ == "__main__":
    unittest.main()
