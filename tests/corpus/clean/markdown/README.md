# Inventory service

Stock levels, reservations and low-stock reports for the shop.

## Quick start

```sh
uv sync
uv run inventory serve --port 8000
```

Configuration lives in `config/app.toml`; secrets such as the database URL come
from the environment (`DATABASE_URL`), never from the repository.

## Development

| Task    | Command              |
| ------- | -------------------- |
| Tests   | `uv run pytest`      |
| Lint    | `uv run ruff check .` |
| Format  | `uv run ruff format .` |

<details>
<summary>Running against a local database</summary>

Start Postgres with `docker compose up db`, then run the migrations in
`migrations/` in order.

</details>

## Team

Maintained by the platform team 👩‍💻👨‍💻 with help from the shop crew 👨‍👩‍👧‍👦.
Questions go to the #inventory channel.
