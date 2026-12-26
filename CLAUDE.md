@AGENTS.md

## Claude Code
- The built-in Explore and Plan subagents don't load these instructions; when delegating to them, include the relevant Never, Requires-approval and Limits-in-checks rules.

### Compact Instructions
When compacting, keep the files changed, the exact commands run with their results, any approval I gave in this session, and the coordinator's written decisions, on limits in checks and under `x-approval-delegation`, with their action, repository and exact commit, and whether each one has been used, because it covers one action once.
