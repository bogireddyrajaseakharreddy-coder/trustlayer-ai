# Security

## Keys and secrets

TrustLayer uses three kinds of API key:

| Key | Where it lives | Who uses it |
|---|---|---|
| Admin | `backend/.env` → `TRUSTLAYER_ADMIN_KEY` | You, for setup and policy changes |
| Reviewer | `backend/.env` → `TRUSTLAYER_REVIEWER_KEYS=name:key` | Human reviewers; the Salesforce `TrustLayerReviewer` credential |
| Agent | Shown **once** when an agent is registered; stored only as a SHA-256 hash | AI agents; the Salesforce `TrustLayer` credential |

Rules:

- Never commit `backend/.env`, `*.db`, or any file holding a key. `.gitignore` already excludes them.
- In Salesforce, keys go into **External Credential principal parameters**, never into Apex, metadata or labels.
- Don't paste keys into chats, tickets or screenshots. If one leaks, rotate it:
  - **Admin or reviewer:** generate a new value (`python -c "import secrets; print(secrets.token_urlsafe(32))"`), update `.env`, restart the server, and update the Salesforce credential if it uses that key.
  - **Agent:** disable the agent in the dashboard (*Agents & tools*), register a new one, and update the Salesforce credential and the `TrustLayer_Agent_Id` label.
- Close tunnels when you aren't demoing. A quick tunnel makes your local server reachable from the internet.

## Check before you push

```bash
git status --ignored            # .env and *.db should be listed as ignored
git grep -nE "tl_agent_[A-Za-z0-9_-]{10,}" || echo "no agent keys in tracked files"
```

## Scope

This is a demonstration project. Detection is pattern-based, and protection holds only when agents can reach tools exclusively through TrustLayer. See *Limitations* in the README and `docs/threat_model.md`.

## Reporting a problem

Please open a private security advisory on this repository (GitHub → *Security* → *Report a vulnerability*) instead of a public issue.
