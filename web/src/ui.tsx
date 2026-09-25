import type { ComponentProps, ReactNode } from 'react';

import { ApiError } from './api';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

export function asApiError(err: unknown): ApiError {
  return err instanceof ApiError ? err : new ApiError(0, 'unavailable', '');
}

export const fieldLabel =
  'flex flex-col gap-1 text-sm font-medium text-ink-muted';

export function PageHeader({
  eyebrow,
  title,
  meta,
  actions,
}: {
  eyebrow?: ReactNode;
  title: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className='page-header mb-5 flex flex-wrap items-end justify-between gap-4 border-b border-hairline pb-4'>
      <div className='min-w-0'>
        {eyebrow ? (
          <p className='mono mb-1.5 text-sev-low'>{eyebrow}</p>
        ) : null}
        <h1 className='page-title'>{title}</h1>
        {meta ? <p className='mt-1.5 text-ink-muted'>{meta}</p> : null}
      </div>
      {actions ? (
        <div className='flex flex-wrap items-center gap-2'>{actions}</div>
      ) : null}
    </div>
  );
}

const PANEL_FRAME = 'min-w-0 rounded-sm border border-hairline bg-surface';

function PanelTitle({ title, aside }: { title: ReactNode; aside?: ReactNode }) {
  return (
    <div className='flex h-10 items-center justify-between gap-3 border-b border-hairline px-4'>
      <h2 className='truncate text-lg font-semibold'>{title}</h2>
      {aside}
    </div>
  );
}

export function Panel({
  label,
  title,
  aside,
  className,
  bodyClassName,
  children,
}: {
  label: string;
  title?: ReactNode;
  aside?: ReactNode;
  className?: string;
  bodyClassName?: string;
  children?: ReactNode;
}) {
  return (
    <section aria-label={label} className={cx(PANEL_FRAME, className)}>
      {title ? <PanelTitle title={title} aside={aside} /> : null}
      <div className={cx('px-4 py-3', bodyClassName)}>{children}</div>
    </section>
  );
}

/**
 * A panel whose labelled region is only the body, for panes that must read
 * as empty until they have content. The title sits outside the region and
 * the empty message is CSS content.
 */
export function SlotPanel({
  label,
  empty,
  className,
  children,
}: {
  label: string;
  empty: string;
  className?: string;
  children?: ReactNode;
}) {
  return (
    <div className={cx(PANEL_FRAME, className)}>
      <PanelTitle title={label} />
      <section
        aria-label={label}
        data-empty={empty}
        className='px-4 py-3 empty:before:text-ink-muted empty:before:content-[attr(data-empty)]'
      >
        {children}
      </section>
    </div>
  );
}

const BUTTON_VARIANTS = {
  primary:
    'border-signal bg-signal text-page hover:bg-sev-high disabled:hover:bg-signal',
  secondary:
    'border-hairline-strong bg-raised text-ink hover:border-sev-low hover:bg-hairline',
  danger:
    'border-danger/50 bg-transparent text-danger hover:border-danger hover:bg-danger/10',
  ghost:
    'border-transparent bg-transparent text-ink-muted hover:bg-raised hover:text-ink',
} as const;

export function Button({
  variant = 'secondary',
  className,
  type = 'button',
  ...props
}: ComponentProps<'button'> & { variant?: keyof typeof BUTTON_VARIANTS }) {
  return (
    <button
      type={type}
      className={cx(
        'inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-sm border px-3 text-sm font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50',
        BUTTON_VARIANTS[variant],
        className,
      )}
      {...props}
    />
  );
}

const TONES = {
  neutral: { text: 'text-ink-muted', dot: 'bg-sev-low' },
  signal: { text: 'text-signal', dot: 'bg-signal' },
  ok: { text: 'text-ok', dot: 'bg-ok' },
  danger: { text: 'text-danger', dot: 'bg-danger' },
  critical: { text: 'text-sev-critical', dot: 'bg-sev-critical' },
  high: { text: 'text-sev-high', dot: 'bg-sev-high' },
  medium: { text: 'text-sev-medium', dot: 'bg-sev-medium' },
  low: { text: 'text-sev-low', dot: 'bg-sev-low' },
} as const;

type Tone = keyof typeof TONES;

export function toneText(tone: Tone): string {
  return TONES[tone].text;
}

export function Badge({
  tone = 'neutral',
  children,
}: {
  tone?: Tone;
  children: ReactNode;
}) {
  return (
    <span
      className={cx(
        'mono inline-flex h-5 items-center gap-1.5 rounded-sm border border-hairline bg-inset px-1.5 whitespace-nowrap',
        TONES[tone].text,
      )}
    >
      <span
        aria-hidden='true'
        className={cx('size-1.5 shrink-0 rounded-full', TONES[tone].dot)}
      />
      {children}
    </span>
  );
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

type Severity = (typeof SEVERITIES)[number];

export function severityTone(severity: string): Severity {
  const key = severity.toLowerCase();
  return SEVERITIES.find((each) => each === key) ?? 'low';
}

/** The `--color-sev-*` token a severity paints with; tone names match. */
export function severityVar(severity: string): string {
  return `--color-sev-${severityTone(severity)}`;
}

export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

const STATUS_TONES: Record<string, Tone> = {
  running: 'signal',
  needs_review: 'signal',
  triaging: 'signal',
  done: 'ok',
  passed: 'ok',
  accepted: 'ok',
  published: 'ok',
  error: 'danger',
  failed: 'danger',
  rejected: 'danger',
};

export function statusTone(status: string): Tone {
  return STATUS_TONES[status] ?? 'neutral';
}

type AlertError = { error: string; detail: string };

export function ErrorAlert({ error }: { error: AlertError | AlertError[] }) {
  const errors = Array.isArray(error) ? error : [error];
  return (
    <p
      role='alert'
      className='mb-4 flex flex-col gap-1 rounded-sm border border-danger/40 border-l-2 border-l-danger bg-danger/10 px-3 py-2'
    >
      {errors.map((each, index) => (
        <span key={index} className='flex items-baseline gap-2'>
          <span className='mono font-medium text-danger'>{each.error}</span>{' '}
          <span>{each.detail}</span>
          {index < errors.length - 1 ? ';' : null}
        </span>
      ))}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className='py-2 text-ink-muted'>{children}</p>;
}
