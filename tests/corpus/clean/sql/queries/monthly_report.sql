/* Revenue per month and status, for the finance dashboard. */
WITH monthly AS (
    SELECT date_trunc('month', o.created_at) AS month,
           o.status,
           sum(l.quantity * l.unit_cents)    AS revenue_cents,
           count(DISTINCT o.id)              AS orders
      FROM orders AS o
      JOIN order_lines AS l ON l.order_id = o.id
     WHERE o.created_at >= :since
       AND o.status <> 'pending'
     GROUP BY 1, 2
)
SELECT month,
       status,
       revenue_cents,
       orders,
       round(revenue_cents::numeric / nullif(orders, 0), 2) AS average_cents
  FROM monthly
 ORDER BY month DESC, status;

UPDATE customers AS c
   SET last_order_at = latest.created_at
  FROM (SELECT customer_id, max(created_at) AS created_at FROM orders GROUP BY customer_id) AS latest
 WHERE latest.customer_id = c.id;

DELETE FROM sessions WHERE expires_at < now() - interval '30 days';
