# Frontend

Version 1 ships a dependency-free dashboard at `backend/app/static/dashboard.html`,
served by the API at `/`. This keeps the MVP focused on the policy engine.

Planned (blueprint Phase 6 follow-up): move to React once the API is stable.
The dashboard only talks to the documented `/v1/*` endpoints, so the switch does not touch the backend.
