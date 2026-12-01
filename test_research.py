"""Public search must produce bounded sources without leaking target identifiers."""

import io
import json
import unittest
from unittest.mock import patch

import research


class ResearchSearchTests(unittest.TestCase):
    def test_public_issue_search_filters_unsafe_links_and_target_terms(self) -> None:
        response = io.BytesIO(json.dumps({"items": [
            {"html_url": "https://github.com/example/ctf/issues/1", "title": "Related puzzle",
             "body": "A public explanation " * 80},
            {"html_url": "http://127.0.0.1/private", "title": "Local", "body": "skip"},
            {"html_url": "https://github.com/example/ctf/pull/2", "title": "PR", "body": "skip",
             "pull_request": {}},
        ]}).encode())
        with patch.object(research.urllib.request, "urlopen", return_value=response) as open_url:
            rows = research.search_writeups(
                "token=hidden buffer overflow CTF writeup https://target.example/private",
                target_url="https://target.example/", limit=3)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://github.com/example/ctf/issues/1")
        self.assertLessEqual(len(rows[0]["snippet"]), 500)
        searched = open_url.call_args.args[0].full_url
        self.assertNotIn("hidden", searched)
        self.assertNotIn("target.example", searched)


if __name__ == "__main__":
    unittest.main()
