import { expect, test } from './fixtures';

test('findings group by rule with severity, status, and counts', async ({ page }) => {
  await page.goto('/engagements/eng_1');
  await expect(page.getByText('2 findings across 2 rules')).toBeVisible();

  const table = page.getByRole('table');
  await expect(table.locator('thead').getByRole('columnheader')).toHaveText([
    'ID',
    'Severity',
    'Class',
    'Location',
    'Status',
    'Rule',
  ]);
  await expect(table.getByRole('columnheader', { name: 'rule.x 1' })).toBeVisible();
  await expect(table.getByRole('columnheader', { name: 'rule.y 1' })).toBeVisible();

  const high = table.getByRole('row', { name: /f1/ }).getByRole('cell').nth(1);
  await expect(high).toHaveText('High');
  await expect(high.locator('[aria-hidden="true"]')).toHaveCSS(
    'background-color',
    'rgb(201, 162, 39)',
  );
});

test('j/k move the selection and the detail pane follows', async ({ page }) => {
  await page.goto('/engagements/eng_1');
  const f1 = page.getByRole('row', { name: /f1/ });
  const f2 = page.getByRole('row', { name: /f2/ });
  const detail = page.getByRole('region', { name: 'Detail' });

  await expect(f1).toHaveAttribute('aria-selected', 'true');
  await expect(detail).toContainText('src/a.py:1');

  await page.keyboard.press('j');
  await expect(f2).toHaveAttribute('aria-selected', 'true');
  await expect(f1).toHaveAttribute('aria-selected', 'false');
  await expect(detail).toContainText('src/b.py:2');
  await expect(detail).toContainText('done');

  await page.keyboard.press('k');
  await expect(f1).toHaveAttribute('aria-selected', 'true');
});

test('clicking a row selects it; Enter opens its case file', async ({ page }) => {
  await page.goto('/engagements/eng_1');
  await page.getByRole('row', { name: /f2/ }).getByRole('cell', { name: 'CWE-79' }).click();
  await expect(page.getByRole('row', { name: /f2/ })).toHaveAttribute('aria-selected', 'true');

  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/findings\/f2$/);
  await expect(page.getByRole('heading', { level: 1, name: 'Finding f2' })).toBeVisible();
});

test('a single finding reads in the singular', async ({ page, api }) => {
  api.findings = api.findings.slice(0, 1);
  await page.goto('/engagements/eng_1');
  await expect(page.getByText('1 finding across 1 rule', { exact: true })).toBeVisible();
});
