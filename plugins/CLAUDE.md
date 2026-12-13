# CLAUDE.md: `plugins/`

Loaded when a session works under this directory. The repository's map is
the root `CLAUDE.md` (which imports `AGENTS.md`).

## What this is

`plugins/` holds **vendored copies** of the docz Claude Code plugins. They
are not part of the `linuxir` product: nothing in `src/` imports them, and
the wheel and sdist leave them out. They exist so a Claude Code session in
this repository can manage `docs/` with the docz CLI.

The repository root's `.claude-plugin/marketplace.json` makes this
repository a marketplace named `docz` that lists all three, so
`/plugin install <name>@docz` installs a plugin from this repository's
`main`.

| Plugin | Version | What it gives a session |
| --- | --- | --- |
| `docz/` | 2.2.0 | Skills (`docz:create`, `docz:status`, `docz:update`, `docz:list`, …) and agents (`doc-recommender`, `doc-reviewer`) that drive the `docz` CLI |
| `docz-html/` | 0.3.2 | A skill that runs `docz export html` for one document |
| `docz-review/` | 0.2.1 | `PostToolUse`/`Stop` hooks that hold a turn for a browser review of new docz documents |

Upstream is [donaldgifford/docz](https://github.com/donaldgifford/docz)
(`plugins/`); each `plugin.json` keeps upstream's `homepage`, `repository`,
and author.

## Rules

- **Do not edit the plugins here.** Fix bugs upstream, then refresh the
  copy: replace `plugins/<name>/` with upstream's directory at a tagged
  release, and keep the version in `plugin.json` matching that release.
  Mention the upstream tag in the commit message.
- **Do not hand-edit `docs/` generated content to work around a plugin.**
  The skills drive the `docz` CLI (≥ 2.0.0 on `PATH`; CI pins 2.7.0), and
  the CLI owns index tables, ToCs, region markers, and `status:`.
- **Requirements that this repository does not provide:**
  - `docz-review` needs the `docz-review` binary, which upstream builds and
    releases; without it the hooks do nothing useful. It does not run on
    native Windows.
  - `docz-html/evals/` is a `claude plugin eval` suite that upstream runs
    with its own recipes; there is no recipe for it here.
  - `docz-review/tests/hooks.test.ts` is a Bun suite; this repository's CI
    does not run it.
- **Mostly outside linuxir tooling.** ruff, ty, and pytest do not cover
  `plugins/`. The generic pre-commit hooks (whitespace, YAML, gitleaks)
  do, so a refreshed copy must still pass `pre-commit run --all-files`.
