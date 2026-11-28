export interface Page<T> {
  items: T[];
  next: string | null;
}

export interface Order {
  id: string;
  status: "pending" | "paid" | "shipped";
  totalCents: number;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type Fetch = (input: string, init?: RequestInit) => Promise<Response>;

export class Client {
  constructor(
    private readonly baseUrl: string,
    private readonly fetchImpl: Fetch = fetch,
  ) {}

  async get<T>(path: string, signal?: AbortSignal): Promise<T> {
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      headers: { Accept: "application/json" },
      signal,
    });
    if (!response.ok) {
      throw new ApiError(response.status, `GET ${path} failed with ${response.status}`);
    }
    return (await response.json()) as T;
  }

  async *orders(status?: Order["status"]): AsyncGenerator<Order> {
    let path: string | null = status ? `/orders?status=${encodeURIComponent(status)}` : "/orders";
    while (path !== null) {
      const page: Page<Order> = await this.get<Page<Order>>(path);
      yield* page.items;
      path = page.next;
    }
  }
}

export function sumTotals(orders: readonly Order[]): number {
  return orders.reduce((sum, order) => sum + order.totalCents, 0);
}
