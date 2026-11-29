import type { Page, Route } from '@playwright/test';

type Json = Record<string, unknown>;

export type Span = {
  id: string;
  agent: string | null;
  tool: string | null;
  args_hash: string | null;
  result_sha256: string | null;
  t: string | null;
};

export type Run = {
  id: string;
  engagement_id: string;
  status: string;
  mode: string;
  playbook: string;
  budget_spent_usd: number;
  budget_limit_usd: number | null;
  spans: Span[];
};

type Call = { method: string; path: string; body: unknown };

function finding(id: string, file: string, line: number, rule: string, status: string) {
  return {
    id,
    repo_url: 'https://github.com/acme/app.git',
    sha: 'deadbeefcafebabedeadbeefcafebabe',
    rule_id: rule,
    file,
    line,
    status,
    run_id: 'run_1',
    source_kind: 'sast_csv',
  };
}

/**
 * In-memory stand-in for the FastAPI control plane, answering only the
 * requests the SPA makes with `fetch`. Shapes follow `api/routes_*.py`;
 * error bodies use the `{error, detail}` envelope.
 */
export class FakeApi {
  engagements: Json[] = [{ id: 'eng_1', name: 'acme-web', org: 'acme', last_run: { id: 'run_1', status: 'queued', started_at: null }, finding_count: 2 }];
  findings = [
    finding('f1', 'src/a.py', 1, 'rule.x', 'needs_review'),
    finding('f2', 'src/b.py', 2, 'rule.y', 'done'),
  ];
  runs: Run[] = [
    {
      id: 'run_1',
      engagement_id: 'eng_1',
      status: 'queued',
      mode: 'triage',
      playbook: 'web-app.v1',
      budget_spent_usd: 0,
      budget_limit_usd: 5,
      spans: [],
    },
  ];
  knowledge = {
    halflife_days: 365,
    sources: [
      {
        id: 'ks1',
        kind: 'pdf',
        title: 'v1-idor-assessment.pdf',
        assessment_date: '2025-06-01',
        citation: 'v1-idor-assessment.pdf p.1',
        page: 1,
        page_text: 'orders IDOR on /v1',
      },
    ] as Json[],
  };
  policies: Json = {
    scope: { repos: ['acme/app'] },
    blast_radius: 'safe',
    budget: { monthly_usd: 200 },
    models: {},
    auto_publish: false,
  };
  /** Replace a route's answer: key is `METHOD /path`, value the reply. */
  overrides = new Map<string, { status: number; body: unknown }>();
  /** Advance a run's status on each GET, to exercise the 1s poll. */
  runProgression = new Map<string, string[]>();
  calls: Call[] = [];

  async install(page: Page): Promise<void> {
    await page.route('**/*', (route) => this.handle(route));
  }

  callsTo(method: string, path: string): Call[] {
    return this.calls.filter((c) => c.method === method && c.path === path);
  }

  private async handle(route: Route): Promise<void> {
    const request = route.request();
    if (request.resourceType() !== 'fetch') {
      await route.continue();
      return;
    }
    const url = new URL(request.url());
    const method = request.method();
    const body = request.postData() ? request.postDataJSON() : undefined;
    this.calls.push({ method, path: url.pathname, body });

    const override = this.overrides.get(`${method} ${url.pathname}`);
    const [status, payload] = override
      ? [override.status, override.body]
      : this.answer(method, url, body as Json | undefined);
    await route.fulfill({
      status,
      contentType: 'application/json',
      body: JSON.stringify(payload),
    });
  }

  private answer(method: string, url: URL, body: Json | undefined): [number, unknown] {
    const path = url.pathname;
    const parts = path.split('/').filter(Boolean);
    const notFound: [number, unknown] = [404, { error: 'not_found', detail: `${path} not found` }];

    if (path === '/engagements' && method === 'GET') {
      return [200, { engagements: this.engagements }];
    }
    if (path === '/engagements' && method === 'POST') {
      const row = { id: `eng_${this.engagements.length + 1}`, name: body?.name, org: body?.org };
      this.engagements.push(row);
      return [201, { ...row, policy_json: body?.policy_json ?? {}, created_at: '2026-09-25T00:00:00Z' }];
    }
    if (path === '/engagements/import' && method === 'POST') {
      const row = { id: `eng_${this.engagements.length + 1}`, name: body?.org, org: body?.org };
      this.engagements.push(row);
      return [201, { ...row, policy_json: {}, created_at: '2026-09-25T00:00:00Z', repos: [] }];
    }
    if (parts[0] === 'engagements' && parts[2] === 'runs' && method === 'GET') {
      return [200, { runs: this.runs.filter((r) => r.engagement_id === parts[1]) }];
    }
    if (parts[0] === 'engagements' && parts[2] === 'graph') {
      const hop = { id: 'h1', from_id: 'f1', to_id: 'f2', kind: 'session', evidence_uri: '' };
      return [
        200,
        {
          engagement_id: parts[1],
          nodes: [
            { id: 'f1', kind: 'finding', label: 'src/a.py:1' },
            { id: 'f2', kind: 'finding', label: 'src/b.py:2' },
          ],
          hops: parts[1] === 'eng_1' ? [hop] : [],
        },
      ];
    }
    if (path === '/findings' && method === 'GET') {
      const engId = url.searchParams.get('engagement_id');
      return [200, { findings: engId === 'eng_1' ? this.findings : [] }];
    }
    if (parts[0] === 'findings' && parts[2] === 'review' && method === 'POST') {
      const target = { accept: 'published', reject: 'rejected', accept_risk: 'accepted_risk' }[
        String(body?.action)
      ];
      return [200, { id: parts[1], status: target, tickets: [] }];
    }
    if (parts[0] === 'findings' && parts[2] === 'replay' && method === 'POST') {
      return [202, { finding_id: parts[1], replay_status: 'queued' }];
    }
    if (parts[0] === 'runs' && parts.length === 2 && method === 'GET') {
      const run = this.runs.find((r) => r.id === parts[1]);
      if (!run) {
        return [404, { error: 'not_found', detail: 'run not found' }];
      }
      const next = this.runProgression.get(run.id)?.shift();
      if (next) {
        run.status = next;
      }
      return [200, run];
    }
    if (parts[0] === 'runs' && parts[2] === 'cancel' && method === 'POST') {
      const run = this.runs.find((r) => r.id === parts[1]);
      if (!run) {
        return notFound;
      }
      run.status = 'cancelled';
      return [200, { id: run.id, status: 'cancelled' }];
    }
    if (path === '/knowledge' && method === 'GET') {
      return [200, this.knowledge];
    }
    if (path === '/knowledge/jira' && method === 'POST') {
      const source = {
        id: 'ks_jira',
        kind: 'jira',
        title: 'ACME-12 IDOR on /v1',
        uri: 'https://acme.atlassian.net/browse/ACME-12',
        assessment_date: '2026-09-01',
        citation: 'ACME-12',
        page: null,
        page_text: 'Orders endpoint leaks other tenants.',
      };
      return [201, { jql: body?.jql, sources: [source] }];
    }
    if (path === '/policies' && method === 'GET') {
      return [200, this.policies];
    }
    if (path === '/policies' && method === 'PUT') {
      this.policies = body ?? {};
      return [200, this.policies];
    }
    return notFound;
  }
}
