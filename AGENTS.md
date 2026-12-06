# windows-dotfiles

Ryan Spletzer's source-controlled home folder on Windows.
The repository root is the user profile folder (`%USERPROFILE%`).

## Gitignore strategy

`.gitignore` ignores everything, then un-ignores specific files and folders.
To track a new file, add a `!/path` line for it,
and re-ignore the contents of any folder you open up.

## Layout

- `Documents/`, `OneDrive/Documents/`, `OneDrive - Autodesk/Documents/`:
  PowerShell and Windows PowerShell profiles for each place Windows may redirect the Documents folder.
- `.oh-my-posh/themes/`: the oh-my-posh prompt theme.
- `.vscode/`: workspace settings for editing this repo.

## Checks

CI runs two linters; run them locally before pushing.

```bash
npx --yes markdownlint-cli2 "**/*.md"
actionlint
```

## Contribution policy

This repository is closed to outside contributions.
`.github/workflows/close-outside-contributions.yml` is an unmodified copy of the repo-baseline template;
do not edit it here.

## House-rule exceptions

- No `.editorconfig` at the repo root (2026-12-06):
  the root is the user profile folder, so it would apply to every project under it
  that lacks its own `root = true` file.
- No `PSScriptAnalyzer` job in CI (2026-12-06):
  the profiles are personal configuration, and CI covers Markdown and workflows only.
