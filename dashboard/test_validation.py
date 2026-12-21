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
        self.assertIsNone(result["Next visits with read attempt"])
        self.assertIsNone(result["Additional command after attempt (visits)"])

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



    def test_human_blocks(self):
        from datetime import datetime, timezone
        from dashboard.review import visits, outcomes
        def stamp(i):
            return datetime(2024,1,1,0,0,i,tzinfo=timezone.utc)
        def arm(prefix):
            return [dict(session_id=prefix+"1", start=stamp(1), end=stamp(2),
                         commands=["cat /opt/novapay/.env"]),
                    dict(session_id=prefix+"2", start=stamp(4), end=stamp(6),
                         commands=["echo /opt/novapay/.env"])]
        a,b = arm("s"),arm("a")
        b[1]["commands"] = ["cat /opt/novapay/.env","date"]
        manifest = self.root/"visits.csv"
        text = ("arm,block,participant,trigger,visit,ready_utc,path,action,visible\n"
                "static,1,p1,s1,s2,2024-01-01T00:00:03Z,/opt/novapay/.env,do_nothing,yes\n"
                "adaptive,1,p2,a1,a2,2024-01-01T00:00:03Z,/opt/novapay/.env,show_fake_credentials,yes\n")
        manifest.write_text(text)
        trials = visits(manifest,(a,b),True)
        self.assertFalse(trials["static"][1][0]["attempted"])
        self.assertEqual(outcomes(trials["adaptive"][1])["Additional commands after attempts"],1)
        for bad in [text.replace("p2","p1"),text.replace("03Z","04Z"),
                    text.replace("adaptive,1","adaptive,2"),text.replace("a1,a2","a2,a1")]:
            manifest.write_text(bad)
            with self.assertRaises(ValueError):
                visits(manifest,(a,b),True)
        manifest.write_text(text)
        a.append(dict(session_id="extra",start=stamp(3),end=stamp(3)))
        with self.assertRaises(ValueError):
            visits(manifest,(a,b),True)

    def test_rule_checks(self):
        cmd = ["uname"]
        row = dict(session_id="abc",commands=cmd,command_count=1)
        result = v.metrics([row,dict(row,session_id="def")])
        for engine in ["Snort","YARA"]:
            self.assertEqual(result[engine+" unique patterns"],1)
            self.assertEqual(result[engine+" duplicates"],1)
        self.assertEqual(v.metrics([dict(row,commands=["hostname"])])["Snort rejected"],1)

    def test_checkpoint_and_report(self):
        import numpy as np
        from dashboard.review import actor
        data = json.loads((v.ROOT/"web/public/benchmark.json").read_text())
        predict = actor()
        self.assertEqual(len(data["trace"]),len(data["records"]))
        for item in data["trace"]:
            self.assertEqual(predict(np.asarray(item["state"],dtype=np.float32)),item["decisions"][2][0])
        with self.assertRaises(ValueError):
            actor(self.fixture("invalid"))

    def test_native_ppo_parity(self):
        try:
            from stable_baselines3 import PPO
        except ImportError:
            self.skipTest("Native SB3 unavailable")
        import numpy as np
        from dashboard.review import MODEL, actor
        predict = actor()
        model = PPO.load(str(MODEL),device="cpu")
        data = json.loads((v.ROOT/"web/public/benchmark.json").read_text())
        for item in data["trace"]:
            state = np.asarray(item["state"],dtype=np.float32)
            self.assertEqual(predict(state),int(model.predict(state,deterministic=True)[0]))


if __name__ == "__main__":
    unittest.main()
