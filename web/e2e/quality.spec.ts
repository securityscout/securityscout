import { expect, test } from './fixtures';

const ROUTES = [
  ['engagements', '/'],
  ['findings', '/engagements/eng_1'],
  ['run', '/engagements/eng_1/runs/run_1'],
  ['case-file', '/findings/f1'],
  ['graph', '/graph/eng_1'],
  ['knowledge', '/knowledge'],
  ['policies', '/policies'],
  ['calibration', '/calibration'],
] as const;

for (const [name, path] of ROUTES) {
  test.describe(name, () => {
    test('has no WCAG A/AA violations', async ({ page, expectAccessible }) => {
      await page.goto(path);
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
      await expectAccessible(page);
    });

    for (const width of [1440, 1280, 1024]) {
      test(`fits ${width}px without horizontal scroll`, async ({ page }, testInfo) => {
        await page.setViewportSize({ width, height: 900 });
        await page.goto(path);
        await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(overflow).toBeLessThanOrEqual(0);
        await testInfo.attach(`${name}-${width}`, {
          body: await page.screenshot({ fullPage: true }),
          contentType: 'image/png',
        });
      });
    }
  });
}

test('palette dialog has no WCAG A/AA violations', async ({ page, expectAccessible }) => {
  await page.goto('/');
  await page.keyboard.press('ControlOrMeta+k');
  await expect(page.getByRole('dialog')).toBeVisible();
  await expectAccessible(page);
});

test('Plex and Source Serif load at the weights the UI uses', async ({ page }) => {
  await page.goto('/findings/f1');
  const loaded = await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts]
      .filter((face) => face.status === 'loaded')
      .map((face) => `${face.family.replaceAll('"', '')} ${face.weight}`);
  });
  for (const face of [
    'IBM Plex Sans 400',
    'IBM Plex Sans 500',
    'IBM Plex Sans 600',
    'IBM Plex Mono 400',
    'Source Serif 4 600',
  ]) {
    expect(loaded, `${face} not loaded`).toContain(face);
  }
});
