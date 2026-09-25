import { createRootRoute, Link, Outlet } from '@tanstack/react-router';
import { useEffect, useRef, useState } from 'react';

import { ApiError, apiRequest } from '../api';
import { icons } from '../icons';
import { asApiError, Button, ErrorAlert } from '../ui';

const NAV = [
  { label: 'Engagements', to: '/', icon: 'engagements', group: 'Operate' },
  {
    label: 'Runs',
    to: '/engagements/$engId/runs/$runId',
    params: { engId: 'eng_1', runId: 'run_1' },
    icon: 'runs',
    group: 'Operate',
  },
  {
    label: 'Findings',
    to: '/findings/$findingId',
    params: { findingId: 'f1' },
    icon: 'findings',
    group: 'Operate',
  },
  {
    label: 'Graph',
    to: '/graph/$engId',
    params: { engId: 'eng_1' },
    icon: 'graph',
    group: 'Operate',
  },
  { label: 'Knowledge', to: '/knowledge', icon: 'knowledge', group: 'Configure' },
  { label: 'Policies', to: '/policies', icon: 'policies', group: 'Configure' },
  {
    label: 'Calibration',
    to: '/calibration',
    icon: 'calibration',
    group: 'Configure',
  },
] as const;

const NAV_GROUPS = ['Operate', 'Configure'] as const;

const MONTHLY_BUDGET_USD = 200;

function dialogItems(dialog: HTMLElement | null) {
  return dialog
    ? [...dialog.querySelectorAll<HTMLElement>('input, a, button')]
    : [];
}

async function killAllRuns(): Promise<ApiError[]> {
  const { engagements } = await apiRequest<{ engagements: { id: string }[] }>(
    '/engagements',
  );
  const failures: ApiError[] = [];
  for (const eng of engagements) {
    let runs: { id: string; status: string }[];
    try {
      ({ runs } = await apiRequest<{
        runs: { id: string; status: string }[];
      }>(`/engagements/${eng.id}/runs`));
    } catch (err) {
      failures.push(asApiError(err));
      continue;
    }
    for (const run of runs) {
      if (run.status !== 'queued' && run.status !== 'running') {
        continue;
      }
      try {
        await apiRequest(`/runs/${run.id}/cancel`, { method: 'POST' });
      } catch (err) {
        failures.push(asApiError(err));
      }
    }
  }
  return failures;
}

export function Shell() {
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const [killErrors, setKillErrors] = useState<ApiError[]>([]);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);

  const destinations = NAV.filter((item) =>
    item.label.toLowerCase().includes(paletteQuery.trim().toLowerCase()),
  );

  function openPalette() {
    setPaletteQuery('');
    setPaletteOpen(true);
  }

  function closePalette() {
    setPaletteOpen(false);
    setPaletteQuery('');
  }

  async function handleKill() {
    setKillErrors([]);
    try {
      setKillErrors(await killAllRuns());
    } catch (err) {
      setKillErrors([asApiError(err)]);
    }
  }

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'k' && (event.metaKey || event.ctrlKey)) {
        event.preventDefault();
        setPaletteQuery('');
        setPaletteOpen(true);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!paletteOpen) {
      return;
    }
    const dialog = dialogRef.current;
    const trigger = triggerRef.current;
    const restore =
      document.activeElement instanceof HTMLElement &&
      document.activeElement !== document.body
        ? document.activeElement
        : trigger;
    dialogItems(dialog)[0]?.focus();

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        event.preventDefault();
        closePalette();
        return;
      }
      if (event.key !== 'Tab') {
        return;
      }
      const items = dialogItems(dialog);
      if (items.length === 0) {
        event.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      restore?.focus();
    };
  }, [paletteOpen]);

  return (
    <div className='grid min-h-screen grid-cols-[13.5rem_minmax(0,1fr)]'>
      <nav
        aria-label='Rail'
        inert={paletteOpen || undefined}
        className='sticky top-0 flex h-screen flex-col border-r border-hairline bg-surface'
      >
        <p className='m-0 flex h-12 shrink-0 items-center gap-2 border-b border-hairline px-4 font-serif text-lg font-semibold'>
          <span aria-hidden='true' className='size-2 rounded-[1px] bg-signal' />
          Security Scout
        </p>
        <div className='flex flex-col gap-5 overflow-y-auto px-2 py-4'>
          {NAV_GROUPS.map((group) => (
            <div key={group} className='flex flex-col gap-px'>
              <p className='mono mb-1.5 px-2.5 text-ink-subtle'>{group}</p>
              {NAV.filter((item) => item.group === group).map((item) => (
                <Link
                  key={item.label}
                  to={item.to}
                  params={'params' in item ? item.params : undefined}
                  className='relative flex h-8 items-center gap-2.5 rounded-sm px-2.5 text-ink-muted no-underline transition-colors hover:bg-raised hover:text-ink aria-[current=page]:bg-raised aria-[current=page]:font-medium aria-[current=page]:text-ink aria-[current=page]:before:absolute aria-[current=page]:before:inset-y-1.5 aria-[current=page]:before:left-0 aria-[current=page]:before:w-0.5 aria-[current=page]:before:bg-signal'
                >
                  {icons[item.icon]}
                  {item.label}
                </Link>
              ))}
            </div>
          ))}
        </div>
      </nav>
      <div className='flex min-w-0 flex-col' inert={paletteOpen || undefined}>
        <div className='sticky top-0 z-10 flex h-12 shrink-0 items-center gap-3 border-b border-hairline bg-surface px-5'>
          <button
            ref={triggerRef}
            type='button'
            className='chrome-search flex h-8 cursor-pointer items-center gap-2 rounded-sm border border-hairline bg-inset px-2.5 font-normal text-ink-subtle transition-colors hover:border-hairline-strong'
            aria-label='Command palette'
            onClick={openPalette}
          >
            {icons.search}
            <span className='flex-1'>Jump to…</span>
            <kbd className='rounded-xs border border-hairline px-1 text-ink-subtle'>
              ⌘K
            </kbd>
          </button>
          <div className='ml-auto flex shrink-0 items-center gap-4'>
            <div
              role='meter'
              aria-label='Budget remaining'
              aria-valuemin={0}
              aria-valuemax={MONTHLY_BUDGET_USD}
              aria-valuenow={MONTHLY_BUDGET_USD}
              className='flex items-center gap-2.5'
            >
              <span className='text-sm text-ink-muted'>Budget</span>
              <span className='block h-1.5 w-24 overflow-hidden rounded-full bg-inset'>
                <span className='block h-full w-full bg-signal' />
              </span>
              <span className='mono tabular-nums'>${MONTHLY_BUDGET_USD}</span>
            </div>
            <span aria-hidden='true' className='h-5 w-px bg-hairline' />
            <Button variant='danger' onClick={() => void handleKill()}>
              {icons.power}
              Kill switch
            </Button>
          </div>
        </div>
        <div className='w-full max-w-[96rem] px-6 py-5'>
          {killErrors.length > 0 ? <ErrorAlert error={killErrors} /> : null}
          <Outlet />
        </div>
      </div>
      {paletteOpen ? (
        <>
          <div
            aria-hidden='true'
            className='fixed inset-0 z-20 bg-inset/70'
            onClick={closePalette}
          />
          <div
            ref={dialogRef}
            role='dialog'
            aria-label='Command palette'
            aria-modal='true'
            className='fixed inset-x-0 top-[14vh] z-30 mx-auto w-[min(36rem,calc(100vw-2rem))] overflow-hidden rounded-sm border border-hairline-strong bg-surface shadow-[0_16px_48px_-12px_rgb(0_0_0/0.6)]'
          >
            <div className='flex items-center gap-2 border-b border-hairline px-3 text-ink-subtle'>
              {icons.search}
              <input
                aria-label='Search destinations'
                placeholder='Search destinations'
                value={paletteQuery}
                onChange={(event) => setPaletteQuery(event.target.value)}
                className='h-11 flex-1 border-0 bg-transparent px-0 text-base focus-visible:outline-none'
              />
            </div>
            <div className='max-h-80 overflow-y-auto p-1.5'>
              {destinations.map((item) => (
                <Link
                  key={item.label}
                  to={item.to}
                  params={'params' in item ? item.params : undefined}
                  onClick={closePalette}
                  className='flex h-9 items-center gap-2.5 rounded-sm px-2.5 text-ink no-underline hover:bg-raised focus-visible:bg-raised'
                >
                  <span className='text-ink-subtle'>{icons[item.icon]}</span>
                  <span className='flex-1'>{item.label}</span>
                  <span aria-hidden='true' className='mono text-ink-subtle'>
                    {item.group}
                  </span>
                </Link>
              ))}
              {destinations.length === 0 ? (
                <p className='m-0 px-2.5 py-3 text-ink-muted'>
                  No matching destinations.
                </p>
              ) : null}
            </div>
            <p className='mono m-0 flex gap-4 border-t border-hairline px-3 py-2 text-ink-subtle'>
              <span>Tab to move</span>
              <span>Esc to close</span>
            </p>
          </div>
        </>
      ) : null}
    </div>
  );
}

export const rootRoute = createRootRoute({
  component: Shell,
});
