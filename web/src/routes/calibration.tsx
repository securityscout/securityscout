import { createRoute } from '@tanstack/react-router';

import { calibration } from '../calibration-data';
import { PageHeader } from '../ui';
import { rootRoute } from './__root';

const METRIC_LABEL =
  'mono m-0 border-l border-hairline px-4 pt-3 text-ink-subtle first-of-type:border-l-0';

const METRIC_VALUE =
  'm-0 border-l border-hairline px-4 pt-1 pb-3 text-xl font-semibold tabular-nums first-of-type:border-l-0';

export function CalibrationPage() {
  return (
    <section aria-label='Calibration'>
      <PageHeader
        title='Calibration'
        meta='Suite results against labelled expectations.'
      />
      <dl className='metric-strip mb-5 grid grid-flow-col grid-cols-5 grid-rows-[auto_auto] rounded-sm border border-hairline bg-surface'>
        <dt className={METRIC_LABEL}>Suite</dt>
        <dd className={METRIC_VALUE}>{calibration.suite_id}</dd>
        <dt className={METRIC_LABEL}>n</dt>
        <dd className={METRIC_VALUE}>{calibration.n}</dd>
        <dt className={METRIC_LABEL}>ok</dt>
        <dd className={METRIC_VALUE}>{calibration.ok}</dd>
        <dt className={METRIC_LABEL}>pass_k</dt>
        <dd className={METRIC_VALUE}>{calibration.pass_k}</dd>
        <dt className={METRIC_LABEL}>cost_usd</dt>
        <dd className={METRIC_VALUE}>{calibration.cost_usd}</dd>
      </dl>
      <div className='max-w-xl overflow-hidden rounded-sm border border-hairline bg-surface'>
        <table className='data-table'>
          <thead>
            <tr>
              <th>Expected</th>
            </tr>
          </thead>
          <tbody>
            {calibration.rows.map((row) => (
              <tr key={row.expected}>
                <td className='mono'>{row.expected}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export const calibrationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/calibration',
  component: CalibrationPage,
});
