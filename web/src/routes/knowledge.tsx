import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createRoute, Link, useNavigate } from '@tanstack/react-router';
import { useRef, useState } from 'react';

import { type ApiError, apiRequest } from '../api';
import { knowledge as fixtureData } from '../knowledge-data';
import {
  asApiError,
  Button,
  cx,
  Empty,
  ErrorAlert,
  fieldLabel,
  PageHeader,
  Panel,
} from '../ui';
import { rootRoute } from './__root';

const KINDS = ['pdf', 'jira', 'github_issue', 'github_advisory'] as const;

type KnowledgeSource = {
  id: string;
  kind: string;
  title: string;
  uri?: string;
  assessment_date: string;
  citation: string;
  page: number | null;
  page_text: string;
};

type Knowledge = { halflife_days: number; sources: KnowledgeSource[] };

type KnowledgeSearch = { source?: string; page?: number };

const fixture: Knowledge = {
  halflife_days: fixtureData.halflife_days,
  sources: fixtureData.sources.map((source) => ({ ...source })),
};

function mergeIndexed(
  old: Knowledge | undefined,
  incoming: KnowledgeSource[],
): Knowledge {
  const current = old?.sources ?? [];
  const kept = current.map(
    (source) => incoming.find((row) => row.id === source.id) ?? source,
  );
  const appended = incoming.filter(
    (row) => !current.some((source) => source.id === row.id),
  );
  return {
    halflife_days: old?.halflife_days ?? fixture.halflife_days,
    sources: [...kept, ...appended],
  };
}

const INGEST_CARD =
  'flex flex-col justify-between gap-3 rounded-sm border border-hairline bg-surface p-3';

// The upload is JSON, not multipart: `apiRequest` is the one fetch helper
// and it stringifies its body.
function readBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('could not read file'));
    reader.onload = () => {
      const bytes = new Uint8Array(reader.result as ArrayBuffer);
      let binary = '';
      for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
      }
      resolve(btoa(binary));
    };
    reader.readAsArrayBuffer(file);
  });
}

export function KnowledgePage() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const { source: selectedId, page } = knowledgeRoute.useSearch();
  const [kind, setKind] = useState('all');
  const fileInput = useRef<HTMLInputElement>(null);
  const jqlInput = useRef<HTMLInputElement>(null);
  const githubInput = useRef<HTMLInputElement>(null);
  const orgInput = useRef<HTMLInputElement>(null);
  const repoInput = useRef<HTMLInputElement>(null);
  const openedAfterIndex = useRef<string | null>(null);

  const {
    data: knowledge,
    error,
    isError,
  } = useQuery({
    queryKey: ['knowledge'],
    queryFn: () => apiRequest<Knowledge>('/knowledge'),
    initialData: () => fixture,
    staleTime: 0,
  });

  const upload = useMutation({
    mutationFn: async (file: File) =>
      apiRequest<KnowledgeSource>('/knowledge/pdf', {
        method: 'POST',
        body: { filename: file.name, content_b64: await readBase64(file) },
      }),
    onSuccess: (added) => {
      queryClient.setQueryData<Knowledge>(['knowledge'], (old) => ({
        halflife_days: old?.halflife_days ?? fixture.halflife_days,
        sources: [...(old?.sources ?? []), added],
      }));
    },
  });

  const jira = useMutation({
    mutationFn: (jql: string) =>
      apiRequest<{ jql: string; sources: KnowledgeSource[] }>(
        '/knowledge/jira',
        {
          method: 'POST',
          body: { jql },
        },
      ),
    onSuccess: (added) => {
      const sourceId = added.sources.at(-1)?.id ?? null;
      openedAfterIndex.current = sourceId;
      queryClient.setQueryData<Knowledge>(['knowledge'], (old) =>
        mergeIndexed(old, added.sources),
      );
      if (sourceId) {
        setKind('all');
        navigate({ to: '/knowledge', search: { source: sourceId } });
      }
    },
  });

  const github = useMutation({
    mutationFn: (q: string) =>
      apiRequest<{ q: string; sources: KnowledgeSource[] }>(
        '/knowledge/github-issues',
        {
          method: 'POST',
          body: { q },
        },
      ),
    onSuccess: (added) => {
      const sourceId = added.sources.at(-1)?.id ?? null;
      openedAfterIndex.current = sourceId;
      queryClient.setQueryData<Knowledge>(['knowledge'], (old) =>
        mergeIndexed(old, added.sources),
      );
      if (sourceId) {
        setKind('all');
        navigate({ to: '/knowledge', search: { source: sourceId } });
      }
    },
  });

  const advisories = useMutation({
    mutationFn: (body: { org: string; repo?: string }) =>
      apiRequest<{
        org: string;
        repo: string | null;
        sources: KnowledgeSource[];
      }>('/knowledge/github-advisories', { method: 'POST', body }),
    onSuccess: (added) => {
      const sourceId = added.sources.at(-1)?.id ?? null;
      openedAfterIndex.current = sourceId;
      queryClient.setQueryData<Knowledge>(['knowledge'], (old) =>
        mergeIndexed(old, added.sources),
      );
      if (sourceId) {
        setKind('all');
        navigate({ to: '/knowledge', search: { source: sourceId } });
      }
    },
  });

  const sources = knowledge.sources.filter(
    (source) => kind === 'all' || source.kind === kind,
  );
  const opened =
    sources.find((source) => source.id === selectedId) ??
    sources.find((source) => source.id === openedAfterIndex.current) ??
    sources[0] ??
    null;
  const alerts = [
    isError ? asApiError(error) : null,
    upload.isError ? asApiError(upload.error) : null,
    jira.isError ? asApiError(jira.error) : null,
    github.isError ? asApiError(github.error) : null,
    advisories.isError ? asApiError(advisories.error) : null,
  ].filter((item): item is ApiError => item !== null);

  return (
    <>
      <PageHeader
        title='Knowledge'
        meta={`Chunks decay with a ${knowledge.halflife_days}-day halflife.`}
      />
      {alerts.map((item) => (
        <ErrorAlert key={`${item.error}:${item.detail}`} error={item} />
      ))}
      <div className='page-toolbar mb-5 grid grid-cols-[repeat(auto-fit,minmax(15rem,1fr))] gap-3'>
        <form
          className={INGEST_CARD}
          onSubmit={(event) => {
            event.preventDefault();
            const file = fileInput.current?.files?.[0];
            if (file) {
              upload.mutate(file);
            }
          }}
        >
          <label className={fieldLabel}>
            PDF
            <input ref={fileInput} type='file' accept='application/pdf' />
          </label>
          <Button type='submit' className='self-start'>
            Upload
          </Button>
        </form>
        <form
          className={INGEST_CARD}
          onSubmit={(event) => {
            event.preventDefault();
            const jql = jqlInput.current?.value.trim() ?? '';
            if (jql) {
              jira.mutate(jql);
            }
          }}
        >
          <label className={fieldLabel}>
            JQL
            <input
              ref={jqlInput}
              className='mono'
              placeholder='project = ACME AND text ~ IDOR'
            />
          </label>
          <Button type='submit' className='self-start' disabled={jira.isPending}>
            Index Jira
          </Button>
        </form>
        <form
          className={INGEST_CARD}
          onSubmit={(event) => {
            event.preventDefault();
            const q = githubInput.current?.value.trim() ?? '';
            if (q) {
              github.mutate(q);
            }
          }}
        >
          <label className={fieldLabel}>
            GitHub issues
            <input
              ref={githubInput}
              className='mono'
              placeholder='repo:acme/app IDOR'
            />
          </label>
          <Button
            type='submit'
            className='self-start'
            disabled={github.isPending}
          >
            Index GitHub issues
          </Button>
        </form>
        <form
          className={INGEST_CARD}
          onSubmit={(event) => {
            event.preventDefault();
            const org = orgInput.current?.value.trim() ?? '';
            const repo = repoInput.current?.value.trim() ?? '';
            if (!org) {
              return;
            }
            advisories.mutate(repo ? { org, repo } : { org });
          }}
        >
          <div className='grid grid-cols-2 gap-2'>
            <label className={fieldLabel}>
              Connect GitHub org
              <input ref={orgInput} className='mono min-w-0' />
            </label>
            <label className={fieldLabel}>
              Advisory repo
              <input ref={repoInput} className='mono min-w-0' />
            </label>
          </div>
          <Button
            type='submit'
            className='self-start'
            disabled={advisories.isPending}
          >
            Index advisories
          </Button>
        </form>
      </div>
      <div className='case-file grid grid-cols-[minmax(18rem,24rem)_minmax(0,1fr)] items-start gap-4'>
        <Panel
          label='Sources'
          title='Sources'
          bodyClassName='p-0!'
          aside={
            <label className='flex items-center gap-2 text-sm text-ink-muted'>
              Kind
              <select
                className='h-6! text-sm'
                value={kind}
                onChange={(event) => setKind(event.target.value)}
              >
                <option value='all'>all</option>
                {KINDS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </label>
          }
        >
          <ul className='m-0 list-none divide-y divide-hairline p-0'>
            {sources.map((source) => (
              <li
                key={source.id}
                className={cx(
                  'relative px-4 py-2.5',
                  source.id === opened?.id &&
                    'bg-raised before:absolute before:inset-y-0 before:left-0 before:w-0.5 before:bg-signal',
                )}
              >
                <Link
                  to='/knowledge'
                  search={{ source: source.id, page: source.page ?? undefined }}
                  className='block font-medium text-ink no-underline hover:text-signal'
                >
                  {source.title}
                </Link>
                <span className='mono mt-1 flex items-center gap-2 text-ink-subtle'>
                  <span className='rounded-xs border border-hairline px-1'>
                    {source.kind}
                  </span>{' '}
                  {source.citation}
                </span>
              </li>
            ))}
          </ul>
          {sources.length === 0 ? (
            <div className='px-4 py-3'>
              <Empty>No sources of this kind yet.</Empty>
            </div>
          ) : null}
        </Panel>
        <Panel label='Cited page' bodyClassName='px-5! py-4!'>
          {opened ? (
            <>
              <h2 className='mono m-0 font-medium text-signal'>
                {opened.citation}
              </h2>
              <p className='mono mt-1 mb-4 break-all text-ink-subtle'>
                {opened.kind === 'jira' ||
                opened.kind === 'github_issue' ||
                opened.kind === 'github_advisory'
                  ? opened.uri
                  : `page ${page ?? opened.page}`}
              </p>
              <div className='border-t border-hairline pt-4'>
                <p className='m-0 max-w-prose font-serif text-lg leading-relaxed'>
                  {opened.page_text}
                </p>
              </div>
            </>
          ) : (
            <Empty>Select a source to read its cited page.</Empty>
          )}
        </Panel>
      </div>
    </>
  );
}

export const knowledgeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/knowledge',
  component: KnowledgePage,
  validateSearch: (search: Record<string, unknown>): KnowledgeSearch => ({
    source: typeof search.source === 'string' ? search.source : undefined,
    page: Number.isFinite(Number(search.page))
      ? Number(search.page)
      : undefined,
  }),
});
