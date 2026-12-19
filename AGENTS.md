# AGENTS.md – AgentShield Repository Rules

Basic operating rules for AI coding agents and contributors working in the AgentShield repository.

## Basic Engineering Rules

1. **Ownership & Scope:** Edit only the files assigned to your task (see `OWNERS.md`). If a change is required elsewhere, report it and stop.
2. **Security First:** Every tool call (`query_db`, `read_file`) must route through `app/middleware.py:guarded_call`. Policy checks and errors must fail closed.
3. **Secrets & Data:** Never hardcode API keys, passwords, tokens, or credentials. Load secrets from environment variables only and use synthetic data only.
4. **Code Quality:** Use type hints, small focused functions, and one-line docstrings. Keep dependencies minimal and ask before adding unapproved packages.
5. **Testing & Verification:** Write or update `pytest` tests for changes you make, use `monkeypatch` or `unittest.mock` for stubbed dependencies, and run tests before reporting completion.
6. **Communication:** Keep summaries concise and report actual command/test output without inventing details.

# MANDATORY: AUTOMATIC COMMIT DOCUMENTATION POLICY

1. Every Git commit created in this repository MUST have a corresponding entry in `COMMITS.md`.

2. Before creating a commit:
   - Inspect `git status`.
   - Review all changes using `git diff` and `git diff --cached`.
   - Understand what was implemented, modified, fixed or removed.
   - Prepare a Conventional Commit message.

3. Immediately after successfully creating a commit:
   - Retrieve its actual commit hash.
   - Retrieve its author and timestamp.
   - Inspect the committed changes.
   - Document the commit in `COMMITS.md`.

4. Every commit entry must include:
   - Sequential commit number.
   - Full and short commit hash.
   - Commit message.
   - Date and author.
   - Objective.
   - Detailed implementation summary.
   - Files created, modified and deleted.
   - Important functions, classes and modules affected.
   - Technologies and dependencies involved.
   - Tests performed and results.
   - Development impact.
   - Pending work or next steps.

5. **APPEND-ONLY RULE:**
   - Always append new commit entries to `COMMITS.md`.
   - Never overwrite existing entries.
   - Never delete historical documentation.
   - Never create duplicate entries.
   - Maintain chronological ordering.

6. If multiple commits are created, document every commit separately.

7. If a commit is created outside Antigravity, detect and document it during the next repository maintenance session.

8. If a commit fails, do not record it as a completed commit.

9. If a commit is amended, update its existing entry with the final hash and accurate changes.

10. Never invent implementation details or test results. Never expose API keys, credentials or secrets.

11. Do not automatically push commits to GitHub unless explicitly requested.

### FINAL VERIFICATION

After every successful commit:
- Verify the commit exists using Git.
- Verify its hash matches the entry in `COMMITS.md`.
- Verify all relevant changes are documented.
- Report the commit hash and documentation status.

### NON-NEGOTIABLE RULE

A Git commit is not considered fully documented until its corresponding entry has been successfully appended to `COMMITS.md`.

This policy applies to ALL future commits, including features, bug fixes, refactoring, tests, documentation and configuration changes.
