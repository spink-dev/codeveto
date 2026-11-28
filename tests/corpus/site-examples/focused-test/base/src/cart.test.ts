import { describe, expect, it } from 'vitest';
import { subtotal, total } from './cart';

const lines = [
  { price: 12, quantity: 2 },
  { price: 5, quantity: 1 },
];

describe('cart', () => {
  it('adds up the lines', () => {
    expect(subtotal(lines)).toBe(29);
  });

  it('subtracts the discount', () => {
    expect(total(lines, 4)).toBe(25);
  });

  it('never goes below zero', () => {
    expect(total(lines, 40)).toBe(0);
    expect(total([], 5)).toBe(0);
  });
});
