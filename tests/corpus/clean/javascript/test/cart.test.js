import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { addItem, createCart, isPostcode, removeItem, total } from "../src/cart.js";

const tea = { sku: "tea", price: 450 };

describe("cart", () => {
  it("adds and merges items", () => {
    const cart = addItem(addItem(createCart(), tea), tea, 2);
    assert.deepEqual(cart.items, [{ sku: "tea", price: 450, quantity: 3 }]);
  });

  it("rejects bad quantities", () => {
    assert.throws(() => addItem(createCart(), tea, 0), RangeError);
  });

  it("applies coupons", () => {
    const cart = { ...addItem(createCart(), tea, 2), coupon: { percent: 10 } };
    assert.equal(total(cart), 810);
  });

  it("removes items", () => {
    assert.equal(removeItem(addItem(createCart(), tea), "tea").items.length, 0);
  });

  it("validates postcodes", () => {
    assert.equal(isPostcode("SW1A 1AA"), true);
    assert.equal(isPostcode("12345"), false);
  });
});
