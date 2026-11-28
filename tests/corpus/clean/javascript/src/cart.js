// Shopping cart state with pure update functions.

const CURRENCY = new Intl.NumberFormat("en-GB", { style: "currency", currency: "GBP" });

export function createCart() {
  return { items: [], coupon: null };
}

export function addItem(cart, product, quantity = 1) {
  if (!Number.isInteger(quantity) || quantity < 1) {
    throw new RangeError(`quantity must be a positive integer, got ${quantity}`);
  }
  const existing = cart.items.find((item) => item.sku === product.sku);
  const items = existing
    ? cart.items.map((item) =>
        item.sku === product.sku ? { ...item, quantity: item.quantity + quantity } : item,
      )
    : [...cart.items, { sku: product.sku, price: product.price, quantity }];
  return { ...cart, items };
}

export function removeItem(cart, sku) {
  return { ...cart, items: cart.items.filter((item) => item.sku !== sku) };
}

export function subtotal(cart) {
  return cart.items.reduce((sum, item) => sum + item.price * item.quantity, 0);
}

export function total(cart) {
  const amount = subtotal(cart);
  const discount = cart.coupon?.percent ? (amount * cart.coupon.percent) / 100 : 0;
  return Math.max(amount - discount, 0);
}

export function formatTotal(cart) {
  return CURRENCY.format(total(cart) / 100);
}

const ZIP = /^[A-Z]{1,2}\d[A-Z\d]? ?\d[A-Z]{2}$/i;

export function isPostcode(value) {
  return typeof value === "string" && ZIP.test(value.trim());
}
