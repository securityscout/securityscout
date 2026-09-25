import type { ReactNode } from 'react';

function Icon({ children }: { children: ReactNode }) {
  return (
    <svg
      aria-hidden='true'
      viewBox='0 0 16 16'
      className='size-4 shrink-0'
      fill='none'
      stroke='currentColor'
      strokeWidth={1.25}
      strokeLinecap='round'
      strokeLinejoin='round'
    >
      {children}
    </svg>
  );
}

export const icons = {
  engagements: (
    <Icon>
      <rect x='2' y='4.5' width='12' height='9' rx='1' />
      <path d='M5.5 4.5V3a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v1.5M2 8.5h12' />
    </Icon>
  ),
  runs: (
    <Icon>
      <path d='M1.5 8h3l2-5 3 10 2-5h3' />
    </Icon>
  ),
  findings: (
    <Icon>
      <path d='M3 14V2.5M3 2.5h8.5l-2 3 2 3H3' />
    </Icon>
  ),
  graph: (
    <Icon>
      <circle cx='3.5' cy='8' r='1.75' />
      <circle cx='12.5' cy='3.5' r='1.75' />
      <circle cx='12.5' cy='12.5' r='1.75' />
      <path d='M5.1 7.2 10.9 4.3M5.1 8.8l5.8 2.9' />
    </Icon>
  ),
  knowledge: (
    <Icon>
      <path d='M2 3h4a2 2 0 0 1 2 2v9a1.5 1.5 0 0 0-1.5-1.5H2zM14 3h-4a2 2 0 0 0-2 2v9a1.5 1.5 0 0 1 1.5-1.5H14z' />
    </Icon>
  ),
  policies: (
    <Icon>
      <path d='M8 1.75 13.5 4v4c0 3-2.4 5.3-5.5 6.25C4.9 13.3 2.5 11 2.5 8V4z' />
    </Icon>
  ),
  calibration: (
    <Icon>
      <circle cx='8' cy='8' r='6' />
      <circle cx='8' cy='8' r='2.5' />
      <path d='M8 1v2M8 13v2M1 8h2M13 8h2' />
    </Icon>
  ),
  search: (
    <Icon>
      <circle cx='7' cy='7' r='4.5' />
      <path d='m10.5 10.5 3.5 3.5' />
    </Icon>
  ),
  power: (
    <Icon>
      <path d='M8 1.75V7.5M4.6 3.9a5.25 5.25 0 1 0 6.8 0' />
    </Icon>
  ),
};
