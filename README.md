# EC360-A2 – QuickCart Microservices

EC360 Software Engineering – Assignment 2 (Agile Scrum, Git branching, Jira + GitHub integration)

- **Author:** S.M. Hamza Yousuf
- **CMS / Student ID:** 517933
- **Class:** DE-46 (B), Fall 2026 – CEME, NUST
- **Jira project:** QuickCart Microservices (key `QM`), Company-Managed Scrum

## Contents

| File | Purpose | Jira |
|------|---------|------|
| `auth_service.py` | Customer registration, PBKDF2 password hashing, email-verification tokens | QM-5 |
| `test_auth.py` | Unit tests for the registration and verification workflow | QM-5 |

## Run the tests

```bash
python -m unittest -v test_auth.py
```

## Branching model

Feature-branch workflow: every story is built on `feature/<JIRA-KEY>-<slug>`, every commit message
starts with the Jira key (e.g. `QM-5: ...`), and branches are merged into `main` with `--no-ff`
so the merge is recorded in history and synced to the Jira Development panel.
