IFY: I’ll Find You
Curiosity-Driven, Enterprise-Grade Security AI
🧬 What is IFY?
IFY is a standalone, self-learning, curiosity-powered AI security agent for modern, legacy, and hybrid infrastructures.
 
Accepts event batches/logs from any system
Learns the threat landscape, simulates and mutates real-world attacks
Surface and proposes fixes with plain English + emoji explanations
Requires human approval for major operational or code changes
100% auditable, plug-and-play, and ready for ops at scale
🚀 Features
Configurable “Gestation” Learning Phase: Minimum 2 week (default 21 days), so IFY understands your environment before proposing anything.
Multi-phase Self-Evolution:
Gestation: Watch-only
“Secondary School”: Surface curio/tweak proposals, all admin-reviewed
Autopilot: IFY patches minor risks, always logs and explains, major moves always require admin review.
Emoji-Forward Notifications: Every curiosity/anomaly and every patch is summarized with clear emoji and plain English for anyone (not just technical users).
Simulated Replay Engine:
IFY tests attacks against itself in an isolated sandbox before recommending or making any production change.
 
JWT Auth, RBAC: Secure, role-based access for event ingestion, proposal reviewing, audit, and approvals.
Atomic, Audit-Safe Proposal Approvals: All admin approvals are a single DB hop with secure indexing—never ghosts or creates phantom state.
🛡️ Endpoints Overview
Method    Path    Description    Auth (role)
POST    /token    Obtain a JWT token for API requests    User/Admin
POST    /events    Submit a batch of log/events    User/Admin
GET    /curiosities    List surfaced curiosities/anomalies    Admin
GET    /proposals    List pending fix/patch proposals    Admin
POST    /approve/{proposal_id}    Approve a pending major proposal    Admin
GET    /audit    Export full event audit log    Admin
🔑 Quickstart
Install:
1   pip install fastapi motor python-jose[cryptography] pydantic pymongo uvicorn
 
Start MongoDB (e.g. brew services start mongodb-community)
Configure:
Copy .env.example to .env and export/set your variables
Run:
1   uvicorn main:app --reload
 
Get a JWT Token:
1   curl -X POST http://localhost:8000/token -d "username=admin&password=admin123" -H "Content-Type: application/x-www-form-urlencoded"
💡 Sample Security Event POST
Bash
1curl -X POST http://localhost:8000/events \
2     -H "Authorization: Bearer <TOKEN>" \
3     -H "Content-Type: application/json" \
4     -d '{
5           "events": [
6              {
7               "ts": "2024-06-01T13:45:00",
8               "user": "bob",
9               "source_ip": "10.1.1.1",
10               "event_type": "login",
11               "details": {"success":true}
12              }
13            ]
14         }'
🌟 System Philosophy
Curiosity:
IFY finds and explains what isn’t obvious: rare events, attack variants, “funny patterns,”—as emoji and simple language for rapid review.
Controlled Autonomy:
IFY never mutates, patches, or acts without human review for anything major—every proposal and explanation is audited and approved.
Plug-and-Play:
Works with modern SIEM/pipelines and legacy cron/agent/flat-file exporters—one API for all.
Zero Ghosts Promise:
No proposal, review, patch, or event is ever “lost;” every outcome and change is logged, linked, and traceable by design.
🔒 Requirements for Prod
MongoDB running (with a user/pass and local/private bind for security)
REAL secrets in .env (never use the demo default for production)
JWTs generated via /token, never hardcoded in code or frontend
🤝 Contributing & FAQ
PRs, ideas, and event format adapters welcome—see issues or open a discussion.
For enterprise/white-label inquiries, bug bounties, or pro support, [contact us].
IFY:
“Nothing escapes us—because we’re always curious.”

