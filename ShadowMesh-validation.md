# ShadowMesh experimental validation

2026-12-21T14:54:19.151Z

## Public observations

Wang et al., IEEE SRDS 2025, CC BY 4.0. https://github.com/zyw-286/shell-attack-evolution-dataset/tree/main/dataset

2024 sessions, first 100 IP-grouped records. SHA-256 2f8341591ec772c637abb3e48a39b407f83f5090b2ddc7a406b2958cffad80ec

Convenience sample. Missing dwell time and bait exposure. Engagement proxy uses at least two commands.

- Records = 100
- Mean duration (s) = N/A
- Median duration (s) = N/A
- Total commands = 720
- Distinct command strings = 333
- Commands per record = 7.2
- Median commands = 7
- Records with 2+ commands (%) = 62
- Next visits with read attempt = N/A
- Additional command after attempt (visits) = N/A
- Distinct technique IDs (heuristic) = 8
- Snort candidates = 159
- YARA candidates = 100
- Snort rejected = 37
- Snort duplicates = 116
- Snort unique patterns = 6
- YARA rejected = 0
- YARA duplicates = 56
- YARA unique patterns = 44
- Distinct published technique IDs = 21

Unique patterns use structural checks, source content and command-only YARA sets. No compilation or accuracy test.

## Offline replay

Checkpoint SHA-256 7e5fc3d34e1f96254ee524cae0669814a95db748de586bb4819ca34c4f2ebd5a

Identical records, fresh placeholder files per run. PPO uses deterministic NumPy inference. Missing duration, downloads, login attempts and brute-force flag default to zero. Post-login SSH assumed.

Reward includes command and technique counts plus action bonuses (credentials +5, file +3). Replay cannot show engagement or realism.

### do_nothing

- Input records = 100
- Non-idle decisions = 0
- Sandboxes with bait changes = 0
- Mean offline reward = 8.88

- do_nothing = 100

### show_fake_credentials_after_successful_session

- Input records = 100
- Non-idle decisions = 100
- Sandboxes with bait changes = 100
- Mean offline reward = 13.88

- show_fake_credentials = 100

### ppo

- Input records = 100
- Non-idle decisions = 100
- Sandboxes with bait changes = 100
- Mean offline reward = 11.88

- show_fake_file = 100

## Independent evaluation

No independent evaluation loaded. Engagement lift remains unknown.