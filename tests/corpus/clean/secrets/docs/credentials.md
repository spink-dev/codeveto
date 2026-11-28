# Credentials

Never commit a credential. CI reads every secret from the secret store.

| Provider | Format |
| --- | --- |
| GitHub | `ghp_` followed by 36 characters |
| GitLab | `glpat-` followed by 20 characters |
| Stripe | `sk_live_…` for live keys, `sk_test_…` for test keys |
| AWS | access key IDs start with `AKIA` |

Connection strings take the password from the environment:

```
postgresql://user:password@host:5432/dbname
postgresql://${DB_USER}:${DB_PASSWORD}@${DB_HOST}/shop
```

A private key file starts like this; paste the whole key into the secret store:

```
-----BEGIN OPENSSH PRIVATE KEY-----
...
-----END OPENSSH PRIVATE KEY-----
```

Set `API_TOKEN=<your-token>` in your shell, or `export GITHUB_TOKEN=$(gh auth token)`.
