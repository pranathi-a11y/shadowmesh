"""Offline audit of the repository checkpoint, generated candidates and matched visits."""
import csv
import hashlib
import io
import re
import shlex
import zipfile
from datetime import datetime
from pathlib import Path

import numpy as np

from agent.contracts import SessionState
from rules.generator import _map_ttp_ids

MODEL = Path(__file__).resolve().parents[1] / "agent/models/shadowmesh_ppo_adaptive.zip"
DIGEST = "7e5fc3d34e1f96254ee524cae0669814a95db748de586bb4819ca34c4f2ebd5a"
PATHS = {"/etc/passwd", "/etc/shadow", "/root/.bash_history", "/opt/novapay/.env",
         "/home/admin/.aws/credentials", "/home/admin/loot/system_audit.txt"}


def actor(path=MODEL):
    """Deterministic inference for this exact SB3 MlpPolicy only. Never unpickle."""
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Unrecognized checkpoint. Review tensor layout before use.")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        with zipfile.ZipFile(io.BytesIO(z.read("policy.pth"))) as state:
            def weight(i, shape):
                return np.frombuffer(state.read(f"archive/data/{i}"), "<f4").reshape(shape)
            # policy_net.0, policy_net.2 and action_net. Skip critic tensors 4–7.
            layers = [(weight(i, (out, inp)), weight(i+1, (out,)))
                      for i, inp, out in [(0,10,64), (2,64,64), (8,64,6)]]

    def predict(x):
        for w, b in layers[:-1]:
            x = np.tanh(w @ x + b)
        w, b = layers[-1]
        logits = w @ x + b
        if not np.isfinite(logits).all():
            raise ValueError("Non-finite model output")
        return int(np.argmax(logits))
    return predict


def features(row):
    return SessionState.from_session_summary(dict(
        row, unique_commands=len(set(row["commands"])),
        ttp_count=len(_map_ttp_ids(row["commands"])), service="ssh"))


class Audit:
    """Structural checks for the exact templates used by rules.generator."""
    def __init__(self):
        self.keys = {"Snort": set(), "YARA": set()}
        self.rejected = {"Snort": 0, "YARA": 0}
        self.sids = set()

    def check(self, record, commands):
        for rule in record["snort_rules"]:
            sid = re.search(r"; sid:([1-9]\d*); rev:1;\)$", rule)
            content = re.search(r'content:"([^"]+)"; nocase;', rule)
            if (not sid or sid[1] in self.sids or not content
                    or not rule.startswith("alert tcp $EXTERNAL_NET any -> $HOME_NET ")
                    or not any(content[1].lower() in c.lower() for c in commands)):
                self.rejected["Snort"] += 1
                continue
            self.sids.add(sid[1])
            key = re.sub(r'msg:"[^"]*"; |sid:\d+; ', '', rule)
            self.keys["Snort"].add(key)
        for rule in record["yara_rules"]:
            # Session IP is unavailable in the de-identified input. Check the
            # command-only projection, excluding the placeholder IP alternative.
            literals = re.findall(r'^        \$cmd\d+ = "((?:[^"\\]|\\.)*)"$', rule, re.M)
            expected = [c.replace('\\','\\\\').replace('"','\\"') for c in commands[:10]]
            if (not literals or literals != expected or not rule.endswith("any of ($cmd*) or $ip\n}")
                    or any(not c.strip() or not c.isprintable() for c in literals)
                    or not re.match(r"rule [A-Za-z_]\w* \{\n",rule)):
                self.rejected["YARA"] += 1
                continue
            self.keys["YARA"].add(tuple(sorted(set(literals))))

    def counts(self, snort, yara):
        result = {}
        for kind, total in (("Snort",snort),("YARA",yara)):
            n = len(self.keys[kind])
            result[kind+" rejected"] = self.rejected[kind]
            result[kind+" duplicates"] = total - self.rejected[kind] - n
            result[kind+" unique patterns"] = n
        return result


def read_attempt(command, target):
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    return bool(tokens and tokens[0] in {"cat","head","tail","more","less","/bin/cat"}
                and target in tokens[1:] and not any(x in command for x in ";|&<>"))


def visits(path, arms, human):
    """One isolated warm-up + next visit per arm per block. No IP guessing."""
    with path.open(encoding="utf8",newline="") as stream:
        entries = list(csv.DictReader(stream))
    people, blocks, results = set(), {}, {}
    for arm, rows in zip(("static","adaptive"),arms):
        index = {r["session_id"]:r for r in rows}
        used, selected, detail = set(), [], []
        for entry in entries:
            if entry["arm"] != arm:
                continue
            block, person = entry["block"].strip(), entry["participant"].strip()
            if not block or not person or (human and person in people):
                raise ValueError("Independent participants and block IDs required")
            people.add(person)
            trigger, visit = entry["trigger"], entry["visit"]
            if trigger == visit or {trigger,visit} & used or not {trigger,visit} <= index.keys():
                raise ValueError("Unknown or reused connection")
            used.update((trigger,visit))
            first, second = index[trigger], index[visit]
            ready = datetime.fromisoformat(entry["ready_utc"].replace("Z","+00:00"))
            if ready.tzinfo is None or not first["end"] <= ready < second["start"]:
                raise ValueError("Require trigger close, readiness, then next connection")
            if any(r["session_id"] not in (trigger,visit) and
                   r["start"] <= second["end"] and r["end"] >= first["start"] for r in rows):
                raise ValueError("Intervening or overlapping connection")
            target = entry["path"]
            if target not in PATHS or (block,arm) in blocks:
                raise ValueError("Unknown target or duplicate block")
            blocks[block,arm] = target
            action = entry["action"]
            allowed = {"do_nothing"} if arm == "static" else {"show_fake_file","show_fake_credentials","do_nothing"}
            if action not in allowed or (action == "show_fake_file" and target != "/home/admin/loot/system_audit.txt"):
                raise ValueError("Action and target mismatch")
            if entry["visible"] not in ("yes","no"):
                raise ValueError("Record independently checked visibility")
            visible = entry["visible"] == "yes"
            commands = second["commands"]
            pos = next((i for i,c in enumerate(commands) if read_attempt(c,target)),None)
            detail.append(dict(action=action,target=target,visible=visible,
                               attempted=pos is not None,
                               later=len(commands)-pos-1 if pos is not None else None))
            selected.append(second)
        results[arm] = selected, detail
        if not selected or used != set(index):
            raise ValueError("Account for every complete connection")
    if len(entries) != len(blocks) or any(blocks.get((b,"static")) != blocks.get((b,"adaptive")) for b,_ in blocks):
        raise ValueError("Require matching blocks and paths in both arms")
    return results


def outcomes(detail):
    exposed = [d for d in detail if d["visible"]]
    return {
        "Verified visible targets": len(exposed),
        "Next visits with read attempt": sum(d["attempted"] for d in detail),
        "Next visits with read attempt (%)": round(100*sum(d["attempted"] for d in detail)/len(detail),2),
        "Read attempts on visible targets (visits)": sum(d["attempted"] for d in exposed),
        "Additional command after attempt (visits)": sum(bool(d["later"]) for d in detail),
        "Additional commands after attempts": sum(d["later"] or 0 for d in detail),
    }
