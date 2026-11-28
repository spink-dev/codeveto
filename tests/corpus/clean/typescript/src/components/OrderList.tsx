import { useEffect, useState } from "react";

import type { Client, Order } from "../api/client";

interface Props {
  client: Client;
  status?: Order["status"];
}

export function OrderList({ client, status }: Props) {
  const [orders, setOrders] = useState<Order[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const load = async () => {
      const found: Order[] = [];
      try {
        for await (const order of client.orders(status)) {
          found.push(order);
        }
        setOrders(found);
      } catch (err: unknown) {
        if (!controller.signal.aborted) {
          setError(err instanceof Error ? err.message : "Could not load orders");
        }
      }
    };
    void load();
    return () => controller.abort();
  }, [client, status]);

  if (error !== null) {
    return <p role="alert">{error}</p>;
  }
  return (
    <ul>
      {orders.map((order) => (
        <li key={order.id}>
          {order.id} · {order.status}
        </li>
      ))}
    </ul>
  );
}
