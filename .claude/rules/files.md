# File and documentation rules

- Read the applicable `AGENTS.md`/`CLAUDE.md`, `index.md`, `ARCHITECTURE.md`
  / `ARCHITECTURE.ru.md`, and `ROADMAP.md` / `ROADMAP.ru.md` before editing;
  read the active YouTrack Epic/Story/Task (`@.claude/rules/youtrack.md`)
  instead of a `plan.md` file — that workflow is retired.
- Edit with the `Edit`/`Write` tools. Do not write files with shell
  redirection, heredocs, Python scripts, or ad-hoc generators.
- Preserve established domain distinctions (e.g. `model` vs. `engine`
  concerns, static split-DNS routing vs. dynamic hooks); the active
  YouTrack issue and linked ADR Articles define task-specific names.
- Public types, traits, methods, capability/feature flags, and enum
  variants require rustdoc and exports from the intended facade/module.
- Keep Rust source and test files at or below 800 lines. When modifying an
  existing oversized source, split cohesive responsibilities so the edited
  implementation stays within the limit.
- Put new unit tests in sibling test modules/files or integration-test files;
  do not add inline test bodies to production sources. When splitting or
  refactoring a source file with inline tests, move those tests out as part of
  the same change.
- Update English and Russian README/architecture/roadmap documents together
  when the changed concept appears in both.
- Changes to behavior also require CHANGELOG, SUPPORT, SECURITY, and
  CONTRIBUTING review when their status or support statements are affected.
- Do not edit generated `target/` content or include local working files in
  published crate sources.
- Never reference or link YouTrack issue/article IDs (e.g. `DL-1`, `DL-A-7`)
  from README, CHANGELOG, ARCHITECTURE, ROADMAP, SUPPORT, SECURITY,
  CONTRIBUTING, or rustdoc — a reader without YouTrack access (crates.io,
  docs.rs, a GitHub visitor) cannot resolve the link. If evidence from a
  YouTrack comment needs to be visible in a published doc, restate the
  relevant fact/finding inline instead of citing the ID. This restriction is
  specific to published/public-facing docs; `.claude/`, `.codex/`,
  `AGENTS.md`, `CLAUDE.md`, and `index.md` may continue to reference `DL-*`
  IDs since they document the workflow that produces them.
- Each crate has its own local `README.md`; crate READMEs must not use
  relative links to the repository root because crates.io does not support
  those links.
- A crate README must stand alone on crates.io: explain purpose, intended
  audience, main surface, a valid usage example, feature/platform
  constraints, and privilege or safety requirements where applicable.
- After every repository change, scan and synchronize all relevant `*.md`
  files, including English/Russian counterparts, changelog, support,
  security, architecture, roadmap, and contribution docs. Also inspect
  relevant extensionless project files such as `Cargo.toml`, `SECURITY`,
  `SUPPORT`, `.gitignore`, CI YAML, and scripts when the change affects
  packaging, workflow, or policy.
- Documentation review is complete only when no stale version, roadmap,
  feature, API, package-metadata, or support statement remains in the
  affected files. Record what was reviewed as a comment on the active
  YouTrack issue, even when no edit was needed.
