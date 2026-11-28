import { describe, expect, it, vi } from "vitest";

import { ApiError, Client, sumTotals, type Order } from "./client";

function respond(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

describe("Client", () => {
  it("follows pagination", async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(respond({ items: [{ id: "a", status: "paid", totalCents: 100 }], next: "/p2" }))
      .mockResolvedValueOnce(respond({ items: [{ id: "b", status: "paid", totalCents: 250 }], next: null }));
    const client = new Client("https://shop.test", fetchImpl);
    const orders: Order[] = [];
    for await (const order of client.orders("paid")) {
      orders.push(order);
    }
    expect(orders.map((o) => o.id)).toEqual(["a", "b"]);
    expect(sumTotals(orders)).toBe(350);
  });

  it("raises ApiError on failure", async () => {
    const client = new Client("https://shop.test", vi.fn().mockResolvedValue(respond({}, 503)));
    await expect(client.get("/orders")).rejects.toBeInstanceOf(ApiError);
  });
});
