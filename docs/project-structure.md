# Project folder structure

```text
LEAKTRACE/
├── README.md
├── pyproject.toml
├── alembic.ini
├── docs/
│   ├── architecture.md
│   ├── database.md
│   ├── project-structure.md
│   ├── repository-audit.md
│   ├── roadmap.md
│   ├── security-model.md
│   └── deployment.md
├── migrations/
│   ├── env.py
│   └── versions/
├── src/sentinel/
│   ├── api/
│   ├── services/
│   ├── session_access.py
│   ├── config.py
│   ├── db.py
│   ├── main.py
│   ├── models.py
│   ├── security.py
│   └── session_access.py
├── agent/                     # Windows service, later phase
├── frontend/                  # React/TypeScript SOC UI, later phase
└── tests/
    ├── test_audit_chain.py
    ├── test_dlp.py
    └── test_security.py
```

The agent and frontend directories are intentionally not represented as implemented software yet. They are future modules in the architecture and roadmap.
