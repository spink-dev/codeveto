export type Line = { price: number; quantity: number };

export function subtotal(lines: Line[]): number {
  return lines.reduce((sum, line) => sum + line.price * line.quantity, 0);
}

export function total(lines: Line[], discount = 0): number {
  return Math.max(0, subtotal(lines) - discount);
}
