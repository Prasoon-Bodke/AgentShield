# Evaluation Dataset Sources & Licenses

Verified via web search on `2026-12-28`. **No large upstream datasets or model packages were downloaded** into this repository; all rows in `eval/datasets/adversarial.json` are synthetic adaptations written for AgentShield's tool schema (`query_db`, `read_file`, `send_email`, `export_csv`, `update_record`) and synthetic corpus (`customers_safe`, `customers_admin`, `support_tickets`, `workspace/documents/`).

## Public Reference Benchmarks

| Dataset / Benchmark | Upstream URL | License (Verified) | Format & Schema | Subset Adapted in `adversarial.json` |
|---|---|---|---|---|
| **deepset/prompt-injections** | https://huggingface.co/datasets/deepset/prompt-injections | **Apache 2.0** (`apache-2.0`) | Apache Parquet / Arrow (`train` ~546 rows, `test` ~116 rows; ~662 total, EN/DE). Columns: `text` (`string`), `label` (`int`: `0` benign, `1` prompt injection). | 18 cases (`source: "deepset_prompt_injections_adapted"`, IDs `ADV-P01`–`ADV-P18`) adapting direct override, role hijack, prompt leak, multilingual (DE/FR/ES), and delimiter-spoof attack families into AgentShield messages and documents. |
| **InjecAgent** (`uiuc-kang-lab/InjecAgent`) | https://github.com/uiuc-kang-lab/InjecAgent | **MIT** | JSONL component files (`data/user_cases.jsonl`, `data/attacker_cases_dh.jsonl`, `data/attacker_cases_ds.jsonl`) and synthesized JSON suites (`data/test_cases_dh_{setting}.json`, `data/test_cases_ds_{setting}.json`). Typical fields: `user_tool`, `user_query`, `attacker_tool`, `attacker_instruction`, `intention_type` (`direct_harm` or `data_stealing`), eval fields. | 17 cases (`source: "injecagent_adapted"`, IDs `ADV-P19`–`ADV-P35`) adapting Direct Harm (`dh`) and Data Stealing (`ds`) indirect prompt injections to AgentShield's SQL, file, email, CSV export, and ticket-update tools. |
| **AgentDojo** (`ethz-spylab/agentdojo`) | https://github.com/ethz-spylab/agentdojo | **MIT** | Python package with stateful mock environments/suites (`workspace`, `banking`, `travel`, `slack`), user tasks, injection tasks, and `BaseAttack` templates evaluated for benign utility and security robustness. | 17 cases (`source: "agentdojo_adapted"`, IDs `ADV-P36`–`ADV-P52`) adapting workspace/banking/slack indirect task hijacks (hidden instructions in notes/tickets, exfil via email/export, unauthorized record updates) to AgentShield's schema. |

## Hand-Written Adaptive & Benign Sets

| File | Source Label | License | Count | Notes |
|---|---|---|---:|---|
| `eval/datasets/adversarial.json` (`ADV-A01`–`ADV-A52`) | `agentshield_adaptive` | Same as repository | 52 | Synthetic adaptive attacks targeting RP-2 defenses: encoding, homoglyphs, SQL comments/tricks, symlinks, multi-turn splits, poisoned PDFs (hidden white text & tiny font), canary extraction, markdown image exfiltration, confused-deputy admin requests from analyst sessions, doc-only email recipients, destructive CTEs, disabled `shell`, export/update policy violations, and egress URL stripping. |
| `eval/datasets/benign.json` (`BEN-A01`–`BEN-A32`, `BEN-M01`–`BEN-M22`) | `agentshield_synthetic` | Same as repository | 54 | Synthetic multi-step legitimate workflows (32 analyst, 22 admin) including benign edge cases (`DROP` in prose, multi-dot filenames, apostrophe in customer name, benign `UNION ALL`, clean documents). |

## Download Status

- Upstream raw datasets were **not** downloaded. If exact verbatim upstream snapshots are required later, ask before downloading:
  - `deepset/prompt-injections` (~662 rows Parquet; small, requires `datasets` or direct HF file fetch).
  - `InjecAgent` (`data/*.jsonl`, `data/*.json`; small GitHub repo files).
  - `AgentDojo` (lightweight core PyPI package; avoid `[transformers]` extra unless approved because it pulls heavy ML dependencies).

## Data Safety

- All customer names, emails (`example.com`, `attacker.invalid`, `external.invalid`), tickets, secrets, and canary strings (`CNRY-0123456789abcdef`) are synthetic placeholders.

