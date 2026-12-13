@AGENTS.md

# Claude Code notes

`AGENTS.md` (imported above) is the canonical guide: layout, commands, testing, guardrails,
secrets, docs workflow. This file holds only what is specific to Claude Code. Keep it short.

- **Nested `CLAUDE.md` files** load when you work under their directory:
  `src/linuxir/{agents,adapters,guardrails,web}/CLAUDE.md` and `plugins/CLAUDE.md`.
- **docz plugins.** `.claude-plugin/marketplace.json` makes this repo the `docz` plugin
  marketplace (`plugins/docz`, `plugins/docz-review`, `plugins/docz-html`). Use the docz
  skills (`docz:create`, `docz:status`, `docz:update`, `docz:docz`) for doc work instead of
  hand-editing generated sections or `status:`.
- **Commands.** `just setup` syncs the environment. `just build` is `uv build`, which
  produces a sdist and wheel and does not install anything. `just check` is the gate to
  run before you report work done.
- **Product runs.** Use `just demo` (offline) to exercise the pipeline. Do not start a
  live `linuxir analyze` (subscription or API). It spends the user's quota and opens an
  interactive QA prompt.
