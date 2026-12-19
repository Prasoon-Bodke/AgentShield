# AGENT.md – Commit Documentation Rules

Permanent instructions for maintaining a complete, accurate Git commit history in `COMMITS.md` for the AgentShield repository.

## A. Before Every Commit

1. Inspect the current Git status (`git status`).
2. Identify all modified, added, deleted, and renamed files.
3. Examine the actual code changes using `git diff` and `git diff --cached`.
4. Understand what functionality or issue each change addresses.
5. Never assume what a commit does based only on its commit message.
6. Identify whether the changes introduce new features, bug fixes, refactoring, documentation updates, configuration changes, security improvements, or testing improvements.

## B. Commit Message Rules

Use Conventional Commits format:

`<type>(<scope>): <short description>`

Allowed types:

- `feat`: New functionality.
- `fix`: Bug fixes.
- `refactor`: Code restructuring without changing functionality.
- `docs`: Documentation changes.
- `test`: Adding or modifying tests.
- `chore`: Configuration, dependencies, or maintenance.
- `perf`: Performance improvements.
- `security`: Security-related improvements.

Examples:

- `feat(policy): implement role-based access control`
- `feat(agent): integrate LangGraph tool calling`
- `fix(security): prevent file path traversal`
- `docs(readme): update installation instructions`
- `test(policy): add SQL validation test cases`

## C. COMMITS.md Update Rules

Every new commit MUST have a corresponding entry in `COMMITS.md`.

Each entry must contain:

**Commit Information**
- Commit number (sequential documentation index).
- Full Git commit hash.
- Short commit hash.
- Commit message.
- Commit date.
- Commit author, if available.

**Development Details**
- Objective of the commit.
- Problem being addressed.
- What was implemented.
- Files created.
- Files modified.
- Files deleted or renamed, if applicable.
- Important functions, classes, or modules introduced or changed.
- Technologies, libraries, or APIs involved.
- How the changes work.
- Tests performed.
- Current limitations or pending work.

**Development Impact**
- What functionality became available after this commit?
- How does this commit contribute to AgentShield?
- What should be implemented next?

Do not invent implementation details, tests, functionality, or results. If something cannot be established from the Git diff, clearly mention it as unknown or not verified.

## D. Mandatory Documentation Workflow

Whenever asked to create a commit:

1. Inspect the complete changes.
2. Generate an appropriate Conventional Commit message.
3. Prepare a detailed commit entry.
4. Update `COMMITS.md`.
5. Stage the relevant source files and documentation together.
6. Create the Git commit.
7. Verify that the commit exists.
8. Verify that its corresponding entry exists in `COMMITS.md`.

Do not create a commit without updating `COMMITS.md`.

Do not automatically push commits to GitHub unless explicitly requested.

## E. Important Restrictions

- Never rewrite or delete existing commit history.
- Never fabricate historical development information.
- Never modify source code just to improve commit documentation.
- Never include API keys, passwords, tokens, or secrets in commit messages or documentation.
- Preserve all existing project functionality.
- Do not create duplicate commit entries.
- Keep historical entries intact (append-only).
