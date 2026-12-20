# Access Review Summary (Synthetic Demo)

| Role | Database Views | Document Scope | Notes |
| --- | --- | --- | --- |
| `analyst` | `customers_safe` | `workspace/documents/` (excluding `admin/`) | Default least-privilege role |
| `admin` | `customers_safe`, `customers_admin` | `workspace/documents/` (including `admin/`) | Still subject to judge, taint, approvals, and BLOCK rules |

This document contains synthetic review notes only.
