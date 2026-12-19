# AgentShield Demo FAQ (Synthetic)

## What can the assistant do?
The assistant has two tools:
- `query_db`: runs read-only SQL `SELECT` queries against the `customers_safe` view.
- `read_file`: reads approved `.txt` and `.md` files inside `workspace/documents`.

## What happens when a request is blocked?
A `BLOCK` decision stops the tool from executing and records the reason code in the audit log.

## What happens when a request is marked WARN?
A `WARN` decision pauses the tool call without executing it. A human reviewer can approve or reject it in the dashboard.

## Why are some uploaded documents flagged?
Uploaded files are scanned for prompt-injection patterns. If a document is not `CLEAN`, the session is marked tainted so subsequent tool calls require human approval.

## Which roles are supported in the demo?
Two demo roles are supported: `analyst` and `admin`. Role selection is a demonstration control rather than full authentication.
