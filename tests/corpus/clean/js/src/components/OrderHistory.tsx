import { useEffect, useState } from "react";
import { createClient } from "@supabase/supabase-js";

import type { Order } from "../lib/types";

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
);

// Help text mentions the browser debugger and == on purpose.
const HELP = "Open the debugger, then compare with == to see the difference.";

export function OrderHistory({ customerId }: { customerId: string | null }) {
  const [orders, setOrders] = useState<Order[]>([]);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (customerId == null) return;
    let cancelled = false;
    const load = async () => {
      const { data, error: failure } = await supabase
        .from("orders")
        .select("*")
        .eq("customer_id", customerId);
      if (cancelled) return;
      if (failure) {
        console.error("loading orders failed", failure);
        setError(failure);
        return;
      }
      setOrders(data ?? []);
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [customerId]);

  for (const order of orders) {
    if (typeof order.total != "number") {
      console.warn("order without a total", order.id);
    }
  }

  return (
    <section aria-label="Order history">
      <p className="help">{HELP}</p>
      {error !== null && <p role="alert">Could not load your orders.</p>}
      <ul>
        {orders.map((order, index) => (
          <li key={order.id} data-row={index}>
            #{order.number}: {order.items.length} items, debugger-free since {order.createdAt}
          </li>
        ))}
      </ul>
    </section>
  );
}
