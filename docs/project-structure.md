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
│   ├── deployment.md
│   └── windows-agent.md
├── migrations/
│   ├── env.py
│   └── versions/
├── src/sentinel/
│   ├── api/
│   ├── services/
│   ├── config.py
│   ├── db.py
│   ├── main.py
│   ├── models.py
│   ├── security.py
│   └── session_access.py
├── src/sentinel_agent/
│   ├── cli.py
│   ├── collector.py
│   ├── config.py
│   ├── eventlog.py
│   ├── service.py
│   ├── state.py
│   └── transport.py
├── frontend/                  # React/TypeScript SOC UI, later phase
└── tests/
    ├── test_audit_chain.py
    ├── test_agent.py
    ├── test_dlp.py
    └── test_security.py
```

The initial Windows agent is implemented under `src/sentinel_agent/`; managed enrollment and signed update support remain future work. The React frontend is still a future module.
