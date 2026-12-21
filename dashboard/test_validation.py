"""Synthetic parser fixtures only. None are published as evidence."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard import validation as v


class TestValidation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def fixture(self, sid):
        path = self.root / sid
        events = [
            ("session.connect", None), ("login.success", None),
            ("command.input", "cat /opt/novapay/.env"),
            ("command.input", "date"), ("session.closed", None),
        ]
        rows = [dict(session=sid, timestamp=f"2024-01-01T00:00:0{i}Z",
                     eventid="cowrie."+kind, input=value)
                for i,(kind,value) in enumerate(events)]
        rows.append(dict(rows[0], session="unfinished-"+sid))
        path.write_text("\n".join(json.dumps(r) for r in reversed(rows)))
        return path

    def test_metrics(self):
        rows, seen = v.cowrie(self.fixture("a"))
        self.assertEqual((len(rows),len(seen)),(1,2))
        result = v.metrics(rows)
        self.assertEqual(result["Mean duration (s)"],4)
        self.assertEqual(result["Distinct command strings"],2)
        self.assertEqual(result["Later command after reference (sessions)"],1)
        self.assertEqual(result["Bait path references (sessions)"],1)

    def test_import(self):
        a, b = self.fixture("a"), self.fixture("b")
        args = ["validation","--origin","synthetic","--matched","--pair",str(a)]
        with patch.object(v,"ROOT",self.root), patch("sys.argv",args+[str(b)]):
            v.main()
        data = json.loads((self.root/"web/dist/experiment.json").read_text())
        self.assertEqual(data["static"],data["adaptive"])
        self.assertEqual(data["excluded"],[1,1])
        with patch("sys.argv",args+[str(a)]), self.assertRaises(SystemExit):
            v.main()

    def test_bad_public_data(self):
        with self.assertRaises(ValueError):
            v.public_rows(self.fixture("wrong"))

    def test_no_activity(self):
        row = dict(session_id="empty", commands=[], command_count=0, login_success=False)
        self.assertEqual(v.replay([row],v.ADAPT)["Sandboxes with bait changes"],0)
        self.assertEqual(v.metrics([row])["YARA candidates"],0)
        self.assertIsNone(v.metrics([row])["Mean duration (s)"])


if __name__ == "__main__":
    unittest.main()
