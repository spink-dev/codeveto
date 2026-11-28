-- Orders and their lines.
BEGIN;

CREATE TABLE orders (
    id          BIGSERIAL PRIMARY KEY,
    customer_id BIGINT      NOT NULL REFERENCES customers (id),
    status      TEXT        NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'paid', 'shipped')),
    total_cents INTEGER     NOT NULL DEFAULT 0 CHECK (total_cents >= 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE order_lines (
    order_id   BIGINT  NOT NULL REFERENCES orders (id) ON DELETE CASCADE,
    sku        TEXT    NOT NULL,
    quantity   INTEGER NOT NULL CHECK (quantity > 0),
    unit_cents INTEGER NOT NULL,
    PRIMARY KEY (order_id, sku)
);

CREATE INDEX orders_customer_created ON orders (customer_id, created_at DESC);

ALTER TABLE customers ADD COLUMN last_order_at TIMESTAMPTZ;

COMMIT;
