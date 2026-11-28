import { expect, test } from '@playwright/test';
import { fit } from '../../src/curve';

// Debug one case locally with test.only(...), never commit it.
test.describe('checkout', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/checkout');
  });

  test('pays with a saved card', async ({ page, browserName }) => {
    test.skip(browserName === 'webkit', 'payment sheet is Chromium-only');
    await page.getByRole('button', { name: 'Pay' }).click();
    await expect(page.getByText('Thank you')).toBeVisible();
  });

  test('fits the price curve', () => {
    const points = [1, 2, 3];
    expect(fit(points)).toEqual([1, 2, 3]);
    expect(points.length).toBe(3);
  });

  test('waits for the receipt', async ({ page }) => {
    await expect.poll(async () => page.locator('.receipt').count(), { timeout: 5_000 }).toBe(1);
  });
});
