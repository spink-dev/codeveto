-- +goose Up
-- Settings move to a key/value table; the old one is rebuilt from scratch.
DROP TABLE IF EXISTS settings;
CREATE TABLE settings (
    key        TEXT        PRIMARY KEY,
    value      JSONB       NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE customers
    ADD COLUMN locale     TEXT NOT NULL DEFAULT 'en',
    ADD COLUMN deleted_at TIMESTAMPTZ,
    ADD CONSTRAINT customers_locale_check CHECK (locale <> '');

ALTER TABLE orders ALTER COLUMN status DROP DEFAULT;
ALTER TABLE orders DROP CONSTRAINT IF EXISTS orders_total_check;

-- Purge orders that never left the cart.
DELETE FROM orders
-- pending for more than a year
WHERE status = 'pending'
  AND created_at < now() - interval '1 year';

UPDATE customers
   SET locale = 'de'
 WHERE country IN ('DE', 'AT', 'CH');

GRANT SELECT, INSERT, UPDATE ON settings TO app;
REVOKE ALL ON settings FROM PUBLIC;

-- +goose Down
ALTER TABLE customers DROP COLUMN locale, DROP COLUMN deleted_at;
DROP TABLE settings;
