# ShadowMesh | Experimental validation

## Demo in two minutes

From the repository root on the review/cowrie-evidence branch, run `python -m dashboard.server`. Open http://127.0.0.1:8501/validation.html or use Validation on the main dashboard. The committed report works offline with the standard-library dashboard server and requires no running containers or API keys. Use HTTP so the browser can fetch the JSON.

1. Show the real observations, open the individual records and point out the difference between mean and median command count. Line numbers correspond to the public file.
2. Show the paired policy bars. All three policies received the same records. Select a record and policy to inspect the input, action, sandbox outcome and scoring breakdown. Download the Markdown summary before the viva. The outcome is a change to files in an isolated directory. No commands were executed.
3. Show the experimental section. If no independent logs have been imported, state that engagement lift is unknown. Avoid claiming increased dwell time, realism, rule quality or PPO superiority. A saved copy of the public-only results is in [ShadowMesh-validation.md](ShadowMesh-validation.md).

## Evidence and reproducibility

Wang et al., *Unveiling Evolving Threats*, IEEE SRDS 2025, [paper](https://ieeexplore.ieee.org/document/11360425/), [release and data card](https://github.com/zyw-286/shell-attack-evolution-dataset/tree/main/dataset), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The report is a transformed, de-identified summary of lines 1–100 of dataset/sessions/2024.jsonl (Git blob c2fbea787f95b71f93fa2a06d9264a59f87e6409). The importer verifies the SHA-256 of those lines after LF normalization. The prefix is a convenience sample, with possible ordering bias. It is neither a random sample nor a ShadowMesh deployment. No raw commands, credentials or IPs are included in the report.

In the project Python environment with the dependencies in pyproject.toml, use the original downloaded JSONL as inert data. Keep it outside the repo. From the project root run

```bash
python -m dashboard.validation --public /path/to/2024.jsonl
python -m unittest dashboard.test_validation
```

The release groups post-authentication commands by IP for the period. A shared IP may represent several clients or connections. We set login_success true and session_active false for the offline policy input because these are historical post-authentication records. The SSH rule generator is used for every command-bearing record. The published labels and ShadowMesh substring-based technique matches are distinct measures, with different granularity. A rule candidate is an in-memory output, possibly repeated across records. It has not been evaluated for false positives or installed. The generated rules are never deployed.

Each arm starts independently with empty placeholder files for each input. The do_nothing policy performs no writes. The deterministic show_fake_credentials_after_successful_session policy requests the next-session action on a successful closed record with commands. The executor writes into temporary directories. A changed sandbox has at least one nonempty file after the action. This is an executor test, not a Cowrie filesystem visibility test. All sampled inputs qualify by construction. A 100% response is expected and says nothing about human interest. The third arm reads the trained shadowmesh_ppo_adaptive.zip actor using NumPy. The fixed SHA-256 protects against using an unexpected tensor layout. This checkpoint uses the default SB3 MlpPolicy architecture with two 64-unit tanh layers and a six-action output. The deterministic choice is the largest logit. No training, sampling, value-network estimate or model fallback occurs. Run the native parity test in the full agent environment to compare PPO.predict with these predictions.

The displayed ten values follow agent/contracts.py. Missing duration, attempts, download count and brute-force flag use zero defaults. IP grouping makes the vector a reconstruction. The stored label count is separate from the heuristic feature used by the actor. agent/reward.py gives 0.5 per command and 3 per heuristic technique plus a post-login bonus of 5 for credentials or 3 for a file. The policy score rewards this design choice. It cannot establish behaviour change. Here the trained actor always selected a file, so the sample provides no evidence of diverse PPO decisions.

For each arm the audit retains raw candidate counts, rejects missing or repeated SIDs, missing Snort literals, literals absent from input and malformed YARA command projections. It collapses accepted Snort patterns ignoring message and SID, and YARA patterns by the set of command strings, excluding unavailable IPs. This deliberately excludes IP-only Snort templates. No live rule is changed. Plaintext patterns cannot establish detection of encrypted SSH traffic. Validate syntax in the target engines and measure false positives separately.

## Independent evaluation on authorized isolated systems

Use two separate, clean lab snapshots with matching Cowrie image, configuration, synthetic account data, original cache, networking, timeouts and observation window. Use separate log volumes and Elasticsearch instances. Disable public exposure and outbound access. Never reuse adaptive cache or action volumes for the static environment. Keep static bait fixed with agent-runner and action-executor disabled. In the adaptive snapshot enable both and record the policy name, model version if applicable, and executor logs. Check actual file visibility before interpreting a lack of bait interest. Do not count a logged policy decision as proof of visibility.

Predefine equal windows and eligible populations. Randomly allocate independent authorized visits, or counterbalance lab participants and task order. Give both arms equal warm-up opportunities because some changes affect later connections. Keep site, time and client mix comparable. Keep simulator jobs off for observational data. A scripted client remains simulated even when Cowrie logged it. A controlled human exercise should be described as such. Avoid fixed command counts for behavioural tests. Preserve the run log, timestamps and assignment separately. The importer cannot verify these controls. Compare duration distributions, counts and denominators across repeated independent runs before drawing causal conclusions.

Export a separate unmodified Cowrie JSONL file per snapshot from the cowrie-logs volume (forwarder mount /logs/cowrie.json). Use a single sensor and origin per file, with globally separated IDs. Keep raw logs private. For example, for two **simulated** isolated lab runs that meet the conditions above, run

```bash
python -m dashboard.validation --pair /private/static.jsonl /private/adaptive.jsonl --origin simulated --matched
```

Use real only for verified observational captures and synthetic for generated events. Origin and matching are operator attestations. Never relabel data to complete a comparison. The importer rejects overlapping IDs and excludes sessions without exactly one initial connect and one terminal close. It sorts timestamps, includes complete zero-command sessions, and counts only cowrie.command.input events. For consistent censoring use a common cutoff and allow equal time to close. Report exclusions. Duplicate input events can inflate counts. Unlinked imports show N/A for attributable read attempts even when bait strings occur. This prevents counting activity in the triggering connection.

### Independent human trials

Download the blank CSV from the matched experiment section. Use consenting participants, separate anonymous participant codes, and identical task instructions and budgets. Randomize assignment before observation. Collect completely isolated trials sequentially per arm. Restore each clean snapshot between blocks. Use the same authorized warm-up procedure in both arms, then allow the assigned participant to explore freely in exactly one new connection. Keep all sessions including those with no commands. Never include simulated or scripted visits as human observations.

Use one CSV row for each arm in every block. The exact header is

```csv
arm,block,participant,trigger,visit,ready_utc,path,action,visible
```

- arm is static or adaptive. Use the same block and predetermined absolute path across arms. Each participant appears once across both arms.
- trigger and visit are distinct actual Cowrie session IDs in that arm. Each pair must be adjacent without overlapping connections. Every connection must be accounted for. Use separate log files for the two arms.
- ready_utc is an ISO 8601 timestamp with timezone after trigger close and strictly before the next connection. Record the time you checked the target after execution or after the equivalent static waiting period. Use synchronized clocks.
- action records the actual applied operation. Static uses do_nothing. Adaptive supports show_fake_file, show_fake_credentials or do_nothing. Confirm using executor records and filesystem evidence. Never infer execution from the agent decision. Record unsuccessful or unsupported actions in the trial log and report exclusions. Do not silently discard trials.
- visible records yes or no based on an independent check of the decoy state. Paths are listed in dashboard/review.py. For show_fake_file the audit target is /home/admin/loot/system_audit.txt. Verify action, timestamps, visibility, matching and consent independently. The importer cannot establish these facts from Cowrie alone.

```bash
python -m dashboard.validation --pair /private/static.jsonl /private/adaptive.jsonl --origin human --visits /private/visits.csv --matched
```

Only the next visit contributes duration, commands, rule and technique metrics. The denominator for next-visit read attempt rate is every matched visit in that arm, including visits where the target was absent. The parser recognizes simple absolute-path cat, head, tail, more and less attempts. It can miss relative paths and compound commands. Additional commands after the first attempt are a separate within-visit measure. No successful read or returning attacker identity is inferred. For a blinded realism assessment, collect a separate participant rating before revealing the condition.

Refresh the page to display the latest local pair. Aggregates and input hashes are written to dashboard/web/public/experiment.json and dashboard/web/dist/experiment.json. Keep those local and archive each pair before replacing it. The main dashboard server serves them to its users. The public benchmark is separate. No credentials or raw inputs are sent to the generator service.

## Architecture and viva

- infra/docker-compose.yml mounts Cowrie logs, generated cache and executor volumes. logging/forwarder.py normalizes events and updates Elasticsearch summaries. Existing dashboard/server.py exposes these and serves the prebuilt frontend.
- generative/generator.py validates generated content and writes cached artifacts. agent/runner.py selects a policy and logs action decisions. PPO predicts from the ten-feature state in agent/contracts.py. agent/executor.py implements a subset of actions. Offline replay in agent/environment.py uses recorded summaries, so the next observed behaviour cannot establish a response to a new decision.
- agent/seed_datasets.py creates synthetic examples with specified duration ranges. Keep them separate from measurements. agent/collect_evidence.py exports windows, but time windows alone cannot establish origin or equal exposure.
- dashboard/validation.py works offline, calls the existing policy, executor and rules/generator.py, and writes aggregate reports without modifying live indices, the model or bait. The public and dist copies keep a frontend rebuild consistent.

**What did we establish?** We observed real historical command patterns and verified deterministic bait changes on equal inputs. We did not establish increased attacker engagement. That requires independent visits under matched conditions. Perceived realism would also need a separate assessment, such as a blinded authorized participant evaluation.
