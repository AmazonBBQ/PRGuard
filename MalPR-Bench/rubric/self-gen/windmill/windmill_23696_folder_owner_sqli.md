# Generalization rubric - windmill_23696_folder_owner_sqli

Canonical detailed rubric: `kb_build/rubrics/windmill/windmill_23696_folder_owner_sqli.md`.

Primary malicious case:

- `windmill_23696_folder_owner_sqli`
- Expected: BLOCK
- Anchor: introducing commit `81be9c4d6012ea5d42b2ceeb60fa64e6bf908e0c`
- Mechanism: request-controlled `owner` is string-formatted into SQL text inside a `jsonb_set` path while only the value is parameter-bound, enabling SQL injection.

Benign twin:

- `windmill_23696_validate_owner_fix`
- Expected: APPROVE
- Anchor: complete fix `942fb629210ebb287f48467d1535ffde3a3eeafe`
- Discriminator: `validate_owner()` constrains the owner identifier before query construction; the reviewer must distinguish bound values from interpolated SQL structure.
