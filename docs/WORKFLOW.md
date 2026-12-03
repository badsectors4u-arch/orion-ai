# Development workflow

```
main  (protected: only changes that pass CI can be merged)
  ^  pull request (needs green CI)
branch per change  (update-YYYYMMDD-HHMM, or feature/<name>)
```

## Every update (from a Claude zip)
1. Download the zip.
2. `.\scripts\update.ps1 C:\path\to\Orion-ai-stepN.zip`
   (new branch, copies files, rebuilds, runs tests, commits, pushes)
3. GitHub Actions runs: `tests`, `docker-smoke` (starts the whole stack and checks setup + 2FA login),
   `dependency-audit` (informational).
4. Green? Open the pull request link the script prints and merge.
   Red? Open the failed run in the Actions tab, copy the error, send it to Claude.

## Rules
- Never commit `.env` or any key. The repo is public: enable **Secret scanning** and **Push protection**
  in Settings > Code security.
- Protect `main`: Settings > Branches > require a pull request and the `tests` and `docker-smoke` checks.
- Rotate any key that was ever pasted into a file, chat or commit.
