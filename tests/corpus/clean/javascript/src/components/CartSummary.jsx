import { useMemo, useState } from "react";

import { formatTotal, removeItem } from "../cart.js";

export function CartSummary({ initialCart, onCheckout }) {
  const [cart, setCart] = useState(initialCart);
  const count = useMemo(
    () => cart.items.reduce((sum, item) => sum + item.quantity, 0),
    [cart],
  );

  if (count === 0) {
    return <p className="cart-empty">Your cart is empty.</p>;
  }

  return (
    <section aria-label="Cart summary">
      <ul>
        {cart.items.map((item) => (
          <li key={item.sku}>
            {item.quantity} × {item.sku}{" "}
            <button type="button" onClick={() => setCart(removeItem(cart, item.sku))}>
              Remove
            </button>
          </li>
        ))}
      </ul>
      <p>
        {count} items, total <strong>{formatTotal(cart)}</strong>
      </p>
      <button type="submit" onClick={() => onCheckout(cart)} disabled={count > 99}>
        Check out
      </button>
    </section>
  );
}
