import { test as base, expect, type APIRequestContext } from '@playwright/test';

import { LIVE_API } from '../env';

type Fixtures = {
  /** Talks to the real API directly, for seeding and read-back. */
  backend: APIRequestContext;
};

/**
 * The preview server has no API and the API sends no CORS headers, so the
 * SPA's `fetch` calls are forwarded to the live FastAPI process from here.
 */
export const test = base.extend<Fixtures>({
  page: async ({ page }, use) => {
    const errors: string[] = [];
    page.on('pageerror', (err) => errors.push(err.message));
    await page.route('**/*', async (route) => {
      const request = route.request();
      if (request.resourceType() !== 'fetch') {
        await route.continue();
        return;
      }
      const { pathname, search } = new URL(request.url());
      const response = await route.fetch({ url: `${LIVE_API}${pathname}${search}` });
      await route.fulfill({ response });
    });
    await use(page);
    expect(errors, 'browser script errors').toEqual([]);
  },

  backend: async ({ playwright }, use) => {
    const context = await playwright.request.newContext({ baseURL: LIVE_API });
    await use(context);
    await context.dispose();
  },
});

export { expect };
