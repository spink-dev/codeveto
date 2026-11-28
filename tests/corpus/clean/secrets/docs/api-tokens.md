# API tokens

Send the token in the `Authorization` header:

```sh
curl -H "Authorization: Bearer $SHOP_API_TOKEN" https://api.acme.io/v1/orders
```

Provider tokens we use and where they live:

| Provider | Shape | Where |
| --- | --- | --- |
| Hugging Face | `hf_...` | `HF_TOKEN` in CI |
| SendGrid | `SG.xxxx.yyyy` | `SENDGRID_API_KEY` |
| Supabase | `sb_secret_...` | Vault, `secret/shop/supabase` |
| age | `AGE-SECRET-KEY-1...` | the release manager's keyring |

The PuTTY format stores the private part after `Private-Lines: N`; never commit `.ppk` files.
