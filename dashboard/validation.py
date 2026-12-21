"""Offline ShadowMesh validation. Never execute commands or write to live bait."""
import argparse
import hashlib
import json
import re
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, median

from agent.executor import _apply_action
from agent.policies import get_policy
from rules.generator import RuleGenerator, SessionSummary, SidAllocator

ROOT = Path(__file__).resolve().parent
SAMPLE = "2f8341591ec772c637abb3e48a39b407f83f5090b2ddc7a406b2958cffad80ec"
BAIT = re.compile(r"(?<!\S)(?:/opt/novapay/\.env|/home/admin/\.aws/credentials|/home/admin/loot/system_audit\.txt|/var/www/html/config\.php|/home/admin/\.ssh/id_rsa)(?=$|[\s;|&])")
ADAPT = "show_fake_credentials_after_successful_session"


def public_rows(path):
    with path.open(encoding="utf8") as stream:
        lines = [next(stream, "").rstrip("\r\n") + "\n" for _ in range(100)]
    if hashlib.sha256("".join(lines).encode()).hexdigest() != SAMPLE:
        raise ValueError("Expected the original first 100 rows of the 2024 release")
    rows = [json.loads(line) for line in lines]
    return [dict(session_id=r["session_id"], commands=r["commands"],
                 command_count=len(r["commands"]), login_success=True,
                 session_active=False, labels=r["attack_techniques"]) for r in rows]


def cowrie(path):
    groups = defaultdict(list)
    seen = set()
    for line in path.read_text(encoding="utf8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        kind = event["eventid"]
        sid = event.get("session")
        if not sid or kind not in {"cowrie.session.connect", "cowrie.session.closed",
                                  "cowrie.command.input", "cowrie.login.success", "cowrie.login.failed"}:
            continue
        stamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("Timezone required")
        groups[sid].append((stamp, kind, event.get("input")))
        seen.add(sid)
    rows = []
    for sid, events in groups.items():
        events.sort(key=lambda x: x[0])
        kinds = [e[1] for e in events]
        if (kinds[0] != "cowrie.session.connect" or kinds[-1] != "cowrie.session.closed"
                or kinds.count(kinds[0]) != 1 or kinds.count(kinds[-1]) != 1):
            continue
        cmds = [v for _, k, v in events if k == "cowrie.command.input"]
        if not all(isinstance(c, str) for c in cmds):
            raise ValueError("Missing command input")
        rows.append(dict(session_id=sid, commands=cmds, command_count=len(cmds),
                         session_duration=(events[-1][0]-events[0][0]).total_seconds(),
                         login_attempts=kinds.count("cowrie.login.failed")+kinds.count("cowrie.login.success"),
                         login_success="cowrie.login.success" in kinds, session_active=False))
    if not rows:
        raise ValueError("No complete Cowrie sessions")
    return rows, seen


def replay(rows, policy_name):
    # Each record receives an independent clean sandbox. No shell or network.
    policy = get_policy(policy_name)
    decisions = changes = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, row in enumerate(rows):
            root = Path(tmp) / str(i)
            loot, aws, cache = [root / x for x in ("loot", "aws", "cache")]
            for folder in (loot, aws, cache):
                folder.mkdir(parents=True)
            for name in ("passwd", "shadow", ".env", "bash_history.txt"):
                (cache / name).touch()
            decision = policy.decide(row, set())
            if decision and decision.action_id:
                decisions += 1
                _apply_action(decision.to_document(), loot_dir=loot, aws_dir=aws, generated_dir=cache)
            changes += int(any(p.is_file() and p.stat().st_size for p in root.rglob("*")))
    return {"Non-idle decisions": decisions, "Sandboxes with bait changes": changes}


def metrics(rows, public=False):
    commands = [c for r in rows for c in r["commands"]]
    counts = [len(r["commands"]) for r in rows]
    durations = [r["session_duration"] for r in rows if "session_duration" in r]
    hits = follow = snort = yara = 0
    ttps = set()
    with tempfile.TemporaryDirectory() as tmp:
        generator = RuleGenerator(SidAllocator(Path(tmp), 9000001, 9001001, 9002001))
        for row in rows:
            cmds = row["commands"]
            position = next((i for i,c in enumerate(cmds) if BAIT.search(c)), None)
            if position is not None:
                hits += 1
                follow += int(position+1 < len(cmds))
            if cmds:
                doc = SessionSummary.from_document(dict(row, service="ssh", unique_commands=len(set(cmds))))
                record = generator.generate(doc)
                snort += len(record["snort_rules"])
                yara += len(record["yara_rules"])
                ttps.update(record["ttps_captured"])
    result = {
        "Records": len(rows), "Mean duration (s)": round(mean(durations), 2) if durations else None,
        "Median duration (s)": round(median(durations), 2) if durations else None,
        "Total commands": len(commands), "Distinct command strings": len(set(commands)),
        "Commands per record": round(mean(counts), 2), "Median commands": median(counts),
        "Records with 2+ commands (%)": round(100*sum(n >= 2 for n in counts)/len(rows), 2),
        "Bait path references (sessions)": None if public else hits,
        "Later command after reference (sessions)": None if public else follow,
        "Distinct technique IDs (heuristic)": len(ttps),
        "Snort candidates": snort, "YARA candidates": yara,
    }
    if public:
        result["Distinct published technique IDs"] = len({t.split()[0].rstrip(":") for r in rows for t in r["labels"] if t})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path)
    parser.add_argument("--pair", nargs=2, type=Path, metavar=("STATIC", "ADAPTIVE"))
    parser.add_argument("--origin", choices=["real", "simulated", "synthetic"])
    parser.add_argument("--matched", action="store_true", help="Attest to matched conditions in VALIDATION.md")
    args = parser.parse_args()
    if bool(args.public) == bool(args.pair):
        parser.error("Supply one public release or two separate experiment logs")
    if args.public:
        rows = public_rows(args.public)
        data = dict(observed=metrics(rows, True), static=replay(rows,"do_nothing"),
                    adaptive=replay(rows,ADAPT), sha256=SAMPLE)
        data["records"] = [
            [i, len(row["commands"]), len(set(row["commands"])),
             sorted({label.split()[0].rstrip(":") for label in row["labels"] if label})]
            for i, row in enumerate(rows, 1)
        ]
        name = "benchmark.json"
    else:
        if not args.origin or not args.matched:
            parser.error("Declare a single origin and verify matched conditions first")
        (a, ids_a), (b, ids_b) = map(cowrie,args.pair)
        if ids_a & ids_b:
            parser.error("Shared session IDs. Do not compare a log with itself")
        data = dict(origin=args.origin, static=metrics(a), adaptive=metrics(b),
                    excluded=[len(ids_a)-len(a),len(ids_b)-len(b)],
                    sha256=[hashlib.sha256(p.read_bytes()).hexdigest() for p in args.pair])
        name = "experiment.json"
    print(json.dumps(data,indent=2))
    for directory in ("public","dist"):
        path = ROOT / "web" / directory / name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(data,indent=2)+"\n",encoding="utf8")


if __name__ == "__main__":
    main()
