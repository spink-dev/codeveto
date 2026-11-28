// Formatting helpers for prices and phone numbers.
// Phone numbers are shown as XXX-XXXX in the UI mock-ups.

/* eslint-disable-next-line @typescript-eslint/no-explicit-any -- third-party payload */
export function price(value: any, currency = "CHF"): string {
  return new Intl.NumberFormat("de-CH", { style: "currency", currency }).format(Number(value));
}

// The formatter is cached per locale: creating one is slow in Safari,
// and the checkout page formats hundreds of prices on every render, so
// a single shared instance keeps scrolling smooth.
const cache = new Map<string, Intl.NumberFormat>();

export function cached(locale: string): Intl.NumberFormat {
  let formatter = cache.get(locale);
  if (!formatter) {
    formatter = new Intl.NumberFormat(locale);
    cache.set(locale, formatter);
  }
  return formatter;
}
