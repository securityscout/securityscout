import { expect, test } from './fixtures';

const RUN = '/engagements/eng_1/runs/run_1';

const SPANS = [
  ['s1', 'recon', 'read_file', 'aaaaaaaaaaaa', 'bbbbbbbbbbbb'],
  ['s2', 'hunter', 'http_get', 'cccccccccccc', 'dddddddddddd'],
  ['s3', 'recon', 'grep', 'eeeeeeeeeeee', 'ffffffffffff'],
].map(([id, agent, tool, args_hash, result_sha256], i) => ({
  id,
  agent,
  tool,
  args_hash,
  result_sha256,
  t: `2026-09-25T12:34:5${i}.123456+00:00`,
}));

test('queued run shows status, playbook steps, and empty states', async ({ page }) => {
  await page.goto(RUN);
  await expect(page.getByRole('heading', { level: 1, name: 'Run run_1' })).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('queued');
  await expect(page.getByRole('status')).not.toHaveAttribute('data-live');

  const steps = page.getByRole('region', { name: 'Playbook steps' });
  await expect(steps).toContainText('web-app.v1');
  await expect(steps.getByText('queued', { exact: true })).toHaveAttribute('aria-current', 'step');
  await expect(page.getByRole('region', { name: 'Evidence timeline' })).toContainText(
    'No tool spans yet',
  );
  await expect(page.getByRole('region', { name: 'Agent graph' })).toContainText(
    'No agents have run',
  );
});

test('a running run pulses and polls until it finishes', async ({ page, api }) => {
  api.runs[0].status = 'running';
  api.runProgression.set('run_1', ['running', 'running', 'done']);
  await page.goto(RUN);

  const status = page.getByRole('status');
  await expect(status).toHaveAttribute('data-live', 'true');
  const pulse = await status
    .locator('.live-dot')
    .evaluate((el) => getComputedStyle(el).animationName);
  expect(pulse).toBe('live-pulse');

  await expect(status).toHaveText('done', { timeout: 8_000 });
  await expect(status).not.toHaveAttribute('data-live');
  const polls = api.callsTo('GET', '/runs/run_1').length;
  await page.waitForTimeout(1_500);
  expect(api.callsTo('GET', '/runs/run_1').length).toBe(polls);
});

test('evidence timeline shows full timestamps, agents, and handoffs', async ({ page, api }) => {
  api.runs[0].spans = SPANS;
  await page.goto(RUN);

  const rows = page.getByRole('region', { name: 'Evidence timeline' }).getByRole('listitem');
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText('recon');
  await expect(rows.first()).toContainText('aaaaaaaa → bbbbbbbb');

  const time = rows.first().locator('time');
  await expect(time).toHaveText(SPANS[0].t);
  const clipped = await time.evaluate((el) => el.scrollWidth > el.clientWidth);
  expect(clipped, 'timestamp is clipped').toBe(false);

  const graph = page.getByRole('region', { name: 'Agent graph' });
  await expect(graph.getByRole('list', { name: 'Agents' })).toContainText('recon×2');
  await expect(graph.getByRole('list', { name: 'Handoffs' })).toContainText('recon → hunter');
  await expect(page.getByText('Tool spans', { exact: true }).locator('..')).toContainText('3');
});

test('kill run cancels and disables itself', async ({ page, api }) => {
  await page.goto(RUN);
  const kill = page.getByRole('button', { name: 'Kill run' });
  await kill.click();
  await expect(page.getByRole('status')).toHaveText('cancelled');
  await expect(kill).toBeDisabled();
  expect(api.callsTo('POST', '/runs/run_1/cancel')).toHaveLength(1);
});

test('the steer panel leaves both kill controls reachable', async ({ page }) => {
  await page.goto(RUN);
  await page.getByRole('button', { name: 'Steer' }).click();
  const steer = page.getByRole('dialog', { name: 'Steer' });
  await expect(steer).toBeVisible();
  await expect(steer.getByLabel('Instruction')).toBeVisible();

  for (const name of ['Kill run', 'Kill switch']) {
    const button = page.getByRole('button', { name });
    const box = await button.boundingBox();
    expect(box).not.toBeNull();
    const onTop = await page.evaluate(
      ([x, y]) => document.elementFromPoint(x, y)?.closest('button')?.textContent ?? '',
      [box!.x + box!.width / 2, box!.y + box!.height / 2],
    );
    expect(onTop, `${name} is covered`).toContain(name);
  }

  await steer.getByRole('button', { name: 'Close' }).click();
  await expect(steer).toBeHidden();
});

test('an unknown run shows not_found', async ({ page }) => {
  await page.goto('/engagements/eng_1/runs/run_missing');
  await expect(page.getByRole('alert')).toContainText('not_found run not found');
});
