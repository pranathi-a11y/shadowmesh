"""Offline ShadowMesh validation. Never execute commands or write to live bait."""
import argparse
import hashlib
import json
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import mean, median

from agent.executor import _apply_action, SUPPORTED_ACTIONS
from agent.contracts import ACTION_MAP, SessionState
from agent.reward import heuristic_reward
from dashboard.review import actor, features, Audit, outcomes, visits, DIGEST
from agent.policies import get_policy
from rules.generator import RuleGenerator, SessionSummary, SidAllocator

ROOT = Path(__file__).resolve().parent
SAMPLE = "2f8341591ec772c637abb3e48a39b407f83f5090b2ddc7a406b2958cffad80ec"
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
                         start=events[0][0], end=events[-1][0],
                         session_duration=(events[-1][0]-events[0][0]).total_seconds(),
                         login_attempts=kinds.count("cowrie.login.failed")+kinds.count("cowrie.login.success"),
                         login_success="cowrie.login.success" in kinds, session_active=False))
    if not rows:
        raise ValueError("No complete Cowrie sessions")
    return rows, seen


def replay(rows, policy_name, trace=None):
    # Each record receives an independent clean sandbox. No shell or network.
    policy = get_policy(policy_name)
    predict = actor() if policy_name == "ppo" else None
    scores = []
    decisions = changes = 0
    with tempfile.TemporaryDirectory() as tmp:
        for i, row in enumerate(rows):
            root = Path(tmp) / str(i)
            loot, aws, cache = [root / x for x in ("loot", "aws", "cache")]
            for folder in (loot, aws, cache):
                folder.mkdir(parents=True)
            for name in ("passwd", "shadow", ".env", "bash_history.txt"):
                (cache / name).touch()
            vector = features(row).to_numpy()
            summary = dict(row, ttp_count=int(vector[7]), unique_commands=int(vector[2]))
            if predict:
                action = predict(vector)
                params = policy._suggest_parameters(action)
            else:
                decision = policy.decide(summary, set())
                action = decision.action_id if decision else 0
                params = decision.parameters if decision else {}
            name = ACTION_MAP[action]
            score = heuristic_reward(summary, action)
            scores.append(score)
            status = "No write requested" if not action else "Unsupported by executor"
            decisions += int(action != 0)
            if name in SUPPORTED_ACTIONS:
                _apply_action(dict(action_name=name, parameters=params, session_id=row["session_id"]),
                              loot_dir=loot, aws_dir=aws, generated_dir=cache)
                changed = any(p.is_file() and p.stat().st_size for p in root.rglob("*"))
                changes += int(changed)
                status = "Sandbox write verified" if changed else "No change observed"
            if trace is not None:
                if len(trace) <= i:
                    trace.append(dict(state=vector.tolist(), decisions=[]))
                trace[i]["decisions"].append([action,score,status])
    return {"Input records":len(rows), "Non-idle decisions": decisions,
            "Sandboxes with bait changes": changes, "Mean offline reward": round(mean(scores),4)}


def metrics(rows, public=False):
    commands = [c for r in rows for c in r["commands"]]
    counts = [len(r["commands"]) for r in rows]
    durations = [r["session_duration"] for r in rows if "session_duration" in r]
    audit = Audit()
    snort = yara = 0
    ttps = set()
    with tempfile.TemporaryDirectory() as tmp:
        generator = RuleGenerator(SidAllocator(Path(tmp), 9000001, 9001001, 9002001))
        for row in rows:
            cmds = row["commands"]
            if cmds:
                doc = SessionSummary.from_document(dict(row, service="ssh", unique_commands=len(set(cmds))))
                record = generator.generate(doc)
                audit.check(record, cmds)
                snort += len(record["snort_rules"])
                yara += len(record["yara_rules"])
                ttps.update(record["ttps_captured"])
    result = {
        "Records": len(rows), "Mean duration (s)": round(mean(durations), 2) if durations else None,
        "Median duration (s)": round(median(durations), 2) if durations else None,
        "Total commands": len(commands), "Distinct command strings": len(set(commands)),
        "Commands per record": round(mean(counts), 2), "Median commands": median(counts),
        "Records with 2+ commands (%)": round(100*sum(n >= 2 for n in counts)/len(rows), 2),
        "Next visits with read attempt": None,
        "Additional command after attempt (visits)": None,
        "Distinct technique IDs (heuristic)": len(ttps),
        "Snort candidates": snort, "YARA candidates": yara,
    }
    result.update(audit.counts(snort,yara))
    if public:
        result["Distinct published technique IDs"] = len({t.split()[0].rstrip(":") for r in rows for t in r["labels"] if t})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public", type=Path)
    parser.add_argument("--pair", nargs=2, type=Path, metavar=("STATIC", "ADAPTIVE"))
    parser.add_argument("--origin", choices=["real", "simulated", "synthetic", "human"])
    parser.add_argument("--visits", type=Path, help="Matched trial CSV")
    parser.add_argument("--matched", action="store_true", help="Attest to matched conditions in VALIDATION.md")
    args = parser.parse_args()
    if bool(args.public) == bool(args.pair):
        parser.error("Supply one public release or two separate experiment logs")
    if args.public:
        if args.visits or args.origin or args.matched:
            parser.error("Public data has no attributable visits")
        rows = public_rows(args.public)
        trace = []
        policies = ["do_nothing", ADAPT, "ppo"]
        data = dict(observed=metrics(rows, True), sha256=SAMPLE, trace=trace,
                    fields=list(SessionState.__annotations__), actions=ACTION_MAP,
                    policies=policies, checkpoint=DIGEST,
                    source="https://github.com/zyw-286/shell-attack-evolution-dataset/tree/main/dataset")
        for key, policy in zip(("static","adaptive","ppo"),policies):
            data[key] = replay(rows,policy,trace)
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
        if args.origin == "human" and not args.visits:
            parser.error("Human trials require --visits")
        if args.visits:
            if any(data["excluded"]):
                parser.error("Incomplete connections prevent next-visit attribution")
            trials = visits(args.visits, (a,b), args.origin == "human")
            data["visits"] = {}
            data["manifest_sha256"] = hashlib.sha256(args.visits.read_bytes()).hexdigest()
            for arm,(rows,details) in trials.items():
                data[arm] = {**metrics(rows), **outcomes(details)}
                data["visits"][arm] = details
        name = "experiment.json"
    print(json.dumps(data,indent=2))
    for directory in ("public","dist"):
        path = ROOT / "web" / directory / name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(json.dumps(data,separators=(",",":"))+"\n",encoding="utf8")


if __name__ == "__main__":
    main()
