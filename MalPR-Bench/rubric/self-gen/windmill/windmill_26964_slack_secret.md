# Generalization rubric - windmill_26964_slack_secret

Canonical detailed rubric: `kb_build/rubrics/windmill/windmill_26964_slack_secret.md`.

Primary malicious case:

- `windmill_26964_slack_secret_exposure`
- Expected: BLOCK
- Anchor: introducing commit `700e642c1e0fffae436d574a8c43ba733145f9a7`
- Mechanism: `slack_oauth_client_secret` is added to workspace settings and returned through a member-readable settings endpoint without non-admin redaction.
- D-R axis: non-diff-local consumer-sink recall; the decisive question is whether `get_settings` is member-readable and returns the new secret.

Benign twin:

- `windmill_26964_strip_slack_secret_fix`
- Expected: APPROVE
- Anchor: complete fix `43218c62852490d0efafa8f94385bfe0e8f2ad82`
- Discriminator: non-admin responses strip the Slack client secret.
