import { test, expect, type Page } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const widths = [360, 768, 1024, 1440] as const;
const themes = ['dark', 'light'] as const;
const authedRoutes = [
  '/dashboard',
  '/scanner',
  '/scans',
  '/scans/scan-1',
  '/vulnerabilities',
  '/vulnerabilities/finding-1',
  '/projects',
  '/projects/proj-1',
  '/reports',
  '/ai-assistant',
  '/notifications',
  '/settings',
];
const publicRoutes = ['/login', '/register', '/forgot-password', '/reset-password', '/terms'];
const allRoutes = [...publicRoutes, ...authedRoutes, '/missing-route'];

async function setup(page: Page, opts: { theme: 'dark' | 'light'; authed: boolean; width: number }) {
  await page.setViewportSize({ width: opts.width, height: 900 });
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.evaluate(
    ({ theme, authed }) => {
      window.localStorage.setItem('cs-theme', theme);
      if (authed) window.localStorage.setItem('cs-demo-session', '1');
      else window.localStorage.removeItem('cs-demo-session');
    },
    { theme: opts.theme, authed: opts.authed },
  );
}

async function checkNoOverflow(page: Page) {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  expect(overflow).toBeFalsy();
}

test('routes have no horizontal overflow and no console errors across widths/themes', async ({ page }) => {
  test.setTimeout(300_000);
  for (const theme of themes) {
    for (const width of widths) {
      for (const route of allRoutes) {
        const authed = authedRoutes.includes(route) || route === '/missing-route';
        const errors: string[] = [];
        page.on('pageerror', (e) => errors.push(String(e)));
        page.on('console', (msg) => {
          if (msg.type() === 'error') errors.push(msg.text());
        });
        await setup(page, { theme, authed, width });
        await page.goto(route, { waitUntil: 'load' });
        await page.waitForTimeout(150);
        await checkNoOverflow(page);
        expect(errors, `${theme} ${width} ${route}: ${errors.join('\n')}`).toEqual([]);
        page.removeAllListeners('pageerror');
        page.removeAllListeners('console');
      }
    }
  }
});

test('save login and dashboard screenshots in dark and light', async ({ page }) => {
  const dir = path.resolve(process.cwd(), 'test-artifacts/screenshots');
  fs.mkdirSync(dir, { recursive: true });
  for (const theme of themes) {
    await setup(page, { theme, authed: false, width: 1440 });
    await page.goto('/login', { waitUntil: 'networkidle' });
    await page.screenshot({ path: path.join(dir, `login-${theme}.png`), fullPage: true });

    await setup(page, { theme, authed: true, width: 1440 });
    await page.goto('/dashboard', { waitUntil: 'networkidle' });
    await page.screenshot({ path: path.join(dir, `dashboard-${theme}.png`), fullPage: true });
  }
});

test('keyboard navigation, focus, drawer trap, escape close, focus return', async ({ page }) => {
  await setup(page, { theme: 'dark', authed: true, width: 360 });
  await page.goto('/dashboard', { waitUntil: 'networkidle' });

  await page.keyboard.press('Tab');
  const firstFocus = await page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    const style = el ? getComputedStyle(el) : null;
    return {
      label: el?.getAttribute('aria-label') || el?.textContent || '',
      outlineStyle: style?.outlineStyle ?? '',
      outlineWidth: style?.outlineWidth ?? '',
    };
  });
  expect(firstFocus.label.length).toBeGreaterThan(0);
  expect(firstFocus.outlineStyle).not.toBe('none');
  expect(firstFocus.outlineWidth).not.toBe('0px');

  const openMenu = page.getByRole('button', { name: 'Open menu' });
  await openMenu.focus();
  await expect(openMenu).toBeFocused();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Navigation menu' });
  await expect(dialog).toBeVisible();

  // focus trap: tab should stay within dialog
  for (let i = 0; i < 8; i++) await page.keyboard.press('Tab');
  const inside = await page.evaluate(() => {
    const dialog = document.querySelector('[role="dialog"][aria-label="Navigation menu"]');
    return !!dialog && dialog.contains(document.activeElement);
  });
  expect(inside).toBeTruthy();

  await page.keyboard.press('Escape');
  await expect(dialog).not.toBeVisible();
  await expect(openMenu).toBeFocused();
});

test('no horizontal overflow with long unbroken evidence at 390px and 1280px', async ({ page }) => {
  const routes = ['/dashboard', '/vulnerabilities', '/vulnerabilities/finding-1', '/scans/scan-1'];
  for (const width of [390, 1280] as const) {
    for (const route of routes) {
      const errors: string[] = [];
      page.on('pageerror', (e) => errors.push(String(e)));
      await setup(page, { theme: 'dark', authed: true, width });
      await page.goto(route, { waitUntil: 'load' });
      await page.waitForTimeout(200);
      const hasLongToken = await page.evaluate(() => document.body.innerText.includes('A'.repeat(100)));
      // detail pages render evidence with the long token; dashboard/list do not.
      if (route.includes('/finding-') || route.startsWith('/scans/')) {
        expect(hasLongToken, `long token missing on ${route}`).toBeTruthy();
      }
      await checkNoOverflow(page);
      expect(errors.filter((e) => !e.includes('favicon')), `${width} ${route}: ${errors.join('\n')}`).toEqual([]);
      page.removeAllListeners('pageerror');
    }
  }
});

test('reduced motion disables transitions/animations', async ({ page }) => {
  await setup(page, { theme: 'dark', authed: false, width: 1024 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/login', { waitUntil: 'networkidle' });
  const durations = await page.evaluate(() => {
    const el = document.querySelector('button');
    if (!el) return { transition: '', animation: '' };
    const style = getComputedStyle(el);
    return { transition: style.transitionDuration, animation: style.animationDuration };
  });
  const isNearZero = (value: string) =>
    value
      .split(',')
      .map((v) => v.trim())
      .every((v) => v === '0s' || v.endsWith('ms') && parseFloat(v) <= 0.1 || v.endsWith('s') && parseFloat(v) <= 0.0001);
  expect(isNearZero(durations.transition)).toBeTruthy();
  expect(isNearZero(durations.animation)).toBeTruthy();
});
