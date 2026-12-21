# ShadowMesh | Experimental validation

## Demo in two minutes

From the repository root on the review/cowrie-evidence branch, run `python -m dashboard.server`. Open http://127.0.0.1:8501/validation.html or use Validation on the main dashboard. The committed report works offline with the standard-library dashboard server and requires no running containers or API keys. Use HTTP so the browser can fetch the JSON.

1. Show the real observations, open the individual records and point out the difference between mean and median command count. Line numbers correspond to the public file.
2. Show the paired policy bars. Both policies received exactly the same records. The outcome is a change to files in an isolated directory. No commands were executed.
3. Show the experimental section. If no independent logs have been imported, state that engagement lift is unknown. Avoid claiming increased dwell time, realism, rule quality or PPO superiority.

## Evidence and reproducibility

Wang et al., *Unveiling Evolving Threats*, IEEE SRDS 2025, [paper](https://ieeexplore.ieee.org/document/11360425/), [release and data card](https://github.com/zyw-286/shell-attack-evolution-dataset/tree/main/dataset), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The report is a transformed, de-identified summary of lines 1–100 of dataset/sessions/2024.jsonl (Git blob c2fbea787f95b71f93fa2a06d9264a59f87e6409). The importer verifies the SHA-256 of those lines after LF normalization. The prefix is a convenience sample, with possible ordering bias. It is neither a random sample nor a ShadowMesh deployment. No raw commands, credentials or IPs are included in the report.

In the project Python environment with the dependencies in pyproject.toml, use the original downloaded JSONL as inert data. Keep it outside the repo. From the project root run

```bash
python -m dashboard.validation --public /path/to/2024.jsonl
python -m unittest dashboard.test_validation
```

The release groups post-authentication commands by IP for the period. A shared IP may represent several clients or connections. We set login_success true and session_active false for the offline policy input because these are historical post-authentication records. The SSH rule generator is used for every command-bearing record. The published labels and ShadowMesh substring-based technique matches are distinct measures, with different granularity. A rule candidate is an in-memory output, possibly repeated across records. It has not been evaluated for false positives or installed. The generated rules are never deployed.

Each arm starts independently with empty placeholder files for each input. The do_nothing policy performs no writes. The deterministic show_fake_credentials_after_successful_session policy requests the next-session action on a successful closed record with commands. The executor writes into temporary directories. A changed sandbox has at least one nonempty file after the action. This is an executor test, not a Cowrie filesystem visibility test. All sampled inputs qualify by construction. A 100% response is expected and says nothing about human interest. There is no valid statistical test of a behavioural effect from these fixed inputs.

## Independent evaluation on authorized isolated systems

Use two separate, clean lab snapshots with matching Cowrie image, configuration, synthetic account data, original cache, networking, timeouts and observation window. Use separate log volumes and Elasticsearch instances. Disable public exposure and outbound access. Never reuse adaptive cache or action volumes for the static environment. Keep static bait fixed with agent-runner and action-executor disabled. In the adaptive snapshot enable both and record the policy name, model version if applicable, and executor logs. Check actual file visibility before interpreting a lack of bait interest. Do not count a logged policy decision as proof of visibility.

Predefine equal windows and eligible populations. Randomly allocate independent authorized visits, or counterbalance lab participants and task order. Give both arms equal warm-up opportunities because some changes affect later connections. Keep site, time and client mix comparable. Keep simulator jobs off for observational data. A scripted client remains simulated even when Cowrie logged it. A controlled human exercise should be described as such. Avoid fixed command counts for behavioural tests. Preserve the run log, timestamps and assignment separately. The importer cannot verify these controls. Compare duration distributions, counts and denominators across repeated independent runs before drawing causal conclusions.

Export a separate unmodified Cowrie JSONL file per snapshot from the cowrie-logs volume (forwarder mount /logs/cowrie.json). Use a single sensor and origin per file, with globally separated IDs. Keep raw logs private. For example, for two **simulated** isolated lab runs that meet the conditions above, run

```bash
python -m dashboard.validation --pair /private/static.jsonl /private/adaptive.jsonl --origin simulated --matched
```

Use real only for verified observational captures and synthetic for generated events. Origin and matching are operator attestations. Never relabel data to complete a comparison. The importer rejects overlapping IDs and excludes sessions without exactly one initial connect and one terminal close. It sorts timestamps, includes complete zero-command sessions, and counts only cowrie.command.input events. For consistent censoring use a common cutoff and allow equal time to close. Report exclusions. Duplicate input events can inflate counts. The bait proxy uses absolute path mentions for the configured .env, AWS credentials, system audit report, PHP config and SSH key. Relative names can be missed and mentions can be false positives.

Refresh the page to display the latest local pair. Aggregates and input hashes are written to dashboard/web/public/experiment.json and dashboard/web/dist/experiment.json. Keep those local and archive each pair before replacing it. The main dashboard server serves them to its users. The public benchmark is separate. No credentials or raw inputs are sent to the generator service.

## Architecture and viva

- infra/docker-compose.yml mounts Cowrie logs, generated cache and executor volumes. logging/forwarder.py normalizes events and updates Elasticsearch summaries. Existing dashboard/server.py exposes these and serves the prebuilt frontend.
- generative/generator.py validates generated content and writes cached artifacts. agent/runner.py selects a policy and logs action decisions. PPO predicts from the ten-feature state in agent/contracts.py. agent/executor.py implements a subset of actions. Offline replay in agent/environment.py uses recorded summaries, so the next observed behaviour cannot establish a response to a new decision.
- agent/seed_datasets.py creates synthetic examples with specified duration ranges. Keep them separate from measurements. agent/collect_evidence.py exports windows, but time windows alone cannot establish origin or equal exposure.
- dashboard/validation.py works offline, calls the existing policy, executor and rules/generator.py, and writes aggregate reports without modifying live indices, the model or bait. The public and dist copies keep a frontend rebuild consistent.

**What did we establish?** We observed real historical command patterns and verified deterministic bait changes on equal inputs. We did not establish increased attacker engagement. That requires independent visits under matched conditions. Perceived realism would also need a separate assessment, such as a blinded authorized participant evaluation.
