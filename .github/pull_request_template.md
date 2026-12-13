## Summary

<!-- What does this change and why? Link the issue it closes, if any. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] Accuracy fix (findings, ground truth, scoring)
- [ ] New feature / adapter / agent
- [ ] Refactor (no behaviour change)
- [ ] Docs only
- [ ] CI / tooling / dependencies

## Read-only guardrail impact

<!-- linuxir is read-only forensics. Every tool call goes through
     ToolGateway.dispatch(), gated first by ConstraintEnforcer.check. -->

- [ ] No change to `src/linuxir/gateway.py`, `src/linuxir/guardrails/`, or how tools are dispatched.
- [ ] This PR touches the gateway, guardrails, or tool dispatch. I have explained below why the read-only guarantee still holds and added or updated spoliation tests.

<!-- If you ticked the second box, explain here. -->

## Checklist

- [ ] `just check` passes locally (lint, format check, typecheck, tests).
- [ ] Tests added or updated in the right tier (`tests/unit`, `tests/integration`, `tests/e2e`, `tests/smoke`).
- [ ] No credential-shaped strings added, including fake ones in fixtures (`just secrets` is clean).
- [ ] Docs updated where behaviour or usage changed.
- [ ] If this records a decision or a design, the docz document is linked below (`docz create adr|design|impl|investigation ...`) and `just validate` passes.

docz document (if any):
