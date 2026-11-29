import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, test, vi } from 'vitest';

import { App } from './app';

function jsonResponse(status: number, body: unknown): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    }),
  );
}

const ENGAGEMENTS = [
  {
    id: 'eng_1',
    name: 'acme-web',
    org: 'acme',
    policy_json: '{}',
    created_at: '2026-01-01T00:00:00Z',
  },
];
const FINDINGS = [
  {
    id: 'f1',
    rule_id: 'rule.x',
    file: 'src/a.py',
    line: 1,
    status: 'open',
    run_id: 'run_1',
  },
];
const RUNS = [{ id: 'run_1', engagement_id: 'eng_1', status: 'queued' }];

function pathOf(url: string) {
  return url.replace(/^https?:\/\/[^/]+/, '');
}

function mockApi(failing: Record<string, number> = {}) {
  const fetchMock = vi.fn((url: string) => {
    const path = pathOf(url);
    if (failing[path]) {
      return jsonResponse(failing[path], {
        error: 'internal',
        detail: 'boom',
      });
    }
    if (path === '/engagements') {
      return jsonResponse(200, { engagements: ENGAGEMENTS });
    }
    if (path === '/findings') {
      return jsonResponse(200, { findings: FINDINGS });
    }
    if (path === '/engagements/eng_1/runs') {
      return jsonResponse(200, { runs: RUNS });
    }
    return jsonResponse(404, { error: 'not_found', detail: '' });
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function fetchedPaths(fetchMock: ReturnType<typeof mockApi>) {
  return fetchMock.mock.calls.map(([url]) => pathOf(url));
}

async function openPalette(user: ReturnType<typeof userEvent.setup>) {
  await user.keyboard('{Meta>}k{/Meta}');
  return screen.getByRole('dialog', { name: /command/i });
}

const FAILURE_COPY = "Couldn't load engagements, runs, or findings.";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test('nothing is fetched before the palette opens', () => {
  const fetchMock = mockApi();
  render(<App initialPath='/calibration' />);

  expect(fetchMock).not.toHaveBeenCalled();
});

test('opening fetches engagements, then findings, then each engagement runs', async () => {
  const fetchMock = mockApi();
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  await openPalette(user);

  await waitFor(() =>
    expect(fetchedPaths(fetchMock)).toEqual([
      '/engagements',
      '/findings',
      '/engagements/eng_1/runs',
    ]),
  );
});

test('empty query lists only the seven destinations', async () => {
  const fetchMock = mockApi();
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));

  expect(within(dialog).getAllByRole('link')).toHaveLength(7);
});

test('query matches engagements, runs, and findings and links each', async () => {
  mockApi();
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  const search = within(dialog).getByRole('textbox');

  await user.type(search, 'acme');
  expect(
    await within(dialog).findByRole('link', { name: 'eng_1 acme-web' }),
  ).toHaveAttribute('href', '/engagements/eng_1');

  await user.clear(search);
  await user.type(search, 'run_1');
  expect(
    await within(dialog).findByRole('link', { name: 'run_1 queued' }),
  ).toHaveAttribute('href', '/engagements/eng_1/runs/run_1');

  await user.clear(search);
  await user.type(search, 'rule.x');
  expect(
    await within(dialog).findByRole('link', { name: 'f1 rule.x src/a.py:1' }),
  ).toHaveAttribute('href', '/findings/f1');
});

test('findings failure shows the copy and error code without an alert', async () => {
  mockApi({ '/findings': 500 });
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  await user.type(within(dialog).getByRole('textbox'), 'acme');

  await waitFor(() => expect(dialog).toHaveTextContent(FAILURE_COPY));
  expect(dialog).toHaveTextContent('internal');
  expect(screen.queryByRole('alert')).toBeNull();
});

test('a runs failure drops only that engagement runs, silently', async () => {
  const fetchMock = mockApi({ '/engagements/eng_1/runs': 500 });
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  const search = within(dialog).getByRole('textbox');

  await user.type(search, 'acme');
  expect(
    await within(dialog).findByRole('link', { name: 'eng_1 acme-web' }),
  ).toBeInTheDocument();
  expect(fetchedPaths(fetchMock)).toContain('/engagements/eng_1/runs');

  await user.clear(search);
  await user.type(search, 'f1');
  expect(
    within(dialog).getByRole('link', { name: 'f1 rule.x src/a.py:1' }),
  ).toBeInTheDocument();

  await user.clear(search);
  await user.type(search, 'run_1');
  expect(within(dialog).queryByRole('link')).toBeNull();
  expect(dialog).not.toHaveTextContent(FAILURE_COPY);
});

test('closing and reopening fetches again', async () => {
  const fetchMock = mockApi();
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  await user.type(within(dialog).getByRole('textbox'), 'run_1');
  await within(dialog).findByRole('link', { name: 'run_1 queued' });
  expect(fetchMock).toHaveBeenCalledTimes(3);

  await user.keyboard('{Escape}');
  expect(screen.queryByRole('dialog', { name: /command/i })).toBeNull();

  await openPalette(user);
  await waitFor(() =>
    expect(fetchedPaths(fetchMock)).toEqual([
      '/engagements',
      '/findings',
      '/engagements/eng_1/runs',
      '/engagements',
      '/findings',
      '/engagements/eng_1/runs',
    ]),
  );
});

test('a query that matches nothing lists no links', async () => {
  const fetchMock = mockApi();
  const user = userEvent.setup();
  render(<App initialPath='/calibration' />);

  const dialog = await openPalette(user);
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(3));
  await user.type(within(dialog).getByRole('textbox'), 'zzz');

  expect(dialog).toHaveTextContent('No matching destinations.');
  expect(within(dialog).queryByRole('link')).toBeNull();
});
