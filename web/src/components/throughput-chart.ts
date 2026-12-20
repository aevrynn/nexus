import { css, html, svg } from 'lit';
import { formatRate, type OnsetMarker, type RateSample } from '../api.ts';
import { t } from '../i18n.ts';
import {
  buildSmoothWavePaths,
  formatChartAriaSummary,
  mapOnsetMarkersToX,
  splitRateParts,
} from './telemetry-math.ts';

export const throughputChartStyles = css`
  .speed-card {
    container-type: inline-size;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 16px;
    min-height: 268px;
    padding: 20px;
    border-radius: 16px;
    border: 1px solid var(--hairline);
    background: var(--card);
    min-width: 0;
  }
  .speed-head {
    display: flex;
    align-items: flex-start;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 16px;
  }
  .rate-pair {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 16px 24px;
    min-width: 0;
  }
  .rate-block {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .rate-badge {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 15px;
    font-weight: 700;
    flex-shrink: 0;
  }
  .rate-badge.up {
    background: var(--upload-soft);
    color: var(--upload);
  }
  .rate-badge.down {
    background: var(--down-soft);
    color: var(--down);
  }
  .rate-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .rate-label {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
  }
  .speed-figure {
    display: flex;
    align-items: baseline;
    gap: 4px;
    min-width: 0;
  }
  .speed-value {
    font-size: clamp(18px, 4.4cqi, 26px);
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1.15;
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .speed-unit {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }
  .speed-peak {
    font-size: 11px;
    color: var(--text-muted);
    white-space: nowrap;
    flex-shrink: 0;
  }
  .chart-frame {
    position: relative;
    flex: 1;
    min-height: 148px;
    display: flex;
    align-items: flex-end;
  }
  .speed-wave {
    width: 100%;
    height: 100%;
    min-height: 148px;
    display: block;
  }
  .chart-message {
    position: absolute; inset: 0; display: grid; place-items: center; text-align: center;
    color: var(--text-secondary); font-size: 13px; padding: 16px;
  }
  .chart-message span { background: var(--card); padding: 6px 10px; }
  @container (max-width: 410px) {
    .speed-head { gap: 8px; }
    .rate-pair { flex: 1 0 100%; justify-content: space-between; }
    .rate-block { gap: 6px; }
    .rate-badge { width: 26px; height: 26px; border-radius: 8px; }
    .speed-peak { margin-left: auto; }
  }
  @container (max-width: 300px) {
    .rate-badge { display: none; }
    .rate-label { font-size: 12px; }
    .speed-figure { flex-wrap: wrap; }
  }
  @media (max-width: 600px) {
    .speed-card {
      min-height: 224px;
      padding: 16px;
    }
    .rate-pair {
      gap: 14px;
    }
    .speed-value {
      font-size: 17px;
    }
    .chart-frame,
    .speed-wave {
      min-height: 120px;
    }
  }
`;

export function renderSpeedCards(p: {
  connected: boolean;
  history: RateSample[];
  onsetMarkers: OnsetMarker[];
  downRate: number;
  upRate: number;
}) {
  const history = p.connected ? p.history : [];
  const rxSamples = history.map((h) => h.down);
  const txSamples = history.map((h) => h.up);
  const sharedPeak = Math.max(
    rxSamples.reduce((a, v) => (Number.isFinite(v) && v > a ? v : a), 0),
    txSamples.reduce((a, v) => (Number.isFinite(v) && v > a ? v : a), 0),
  );
  const rxWave = buildSmoothWavePaths(rxSamples, 420, 140, 1024, sharedPeak);
  const txWave = buildSmoothWavePaths(txSamples, 420, 140, 1024, sharedPeak);
  const markers = mapOnsetMarkersToX(p.onsetMarkers, history.slice(-60), 420);
  const downParts = splitRateParts(p.downRate);
  const upParts = splitRateParts(p.upRate);
  const chartAria = formatChartAriaSummary(formatRate(sharedPeak), markers, t);
  const hasAny = rxWave.hasSignal || txWave.hasSignal;

  return html`
    <section class="speed-card" aria-label=${t('overview.throughput')}>
      <div class="speed-head">
        <div class="rate-pair">
          <div class="rate-block">
            <span class="rate-badge up" aria-hidden="true">↑</span>
            <div class="rate-meta">
              <span class="rate-label">${t('overview.upload')}</span>
              <div class="speed-figure">
                <span class="speed-value mono">${p.connected ? upParts.value : '—'}</span>
                <span class="speed-unit mono">${p.connected ? upParts.unit : ''}</span>
              </div>
            </div>
          </div>

          <div class="rate-block">
            <span class="rate-badge down" aria-hidden="true">↓</span>
            <div class="rate-meta">
              <span class="rate-label">${t('overview.download')}</span>
              <div class="speed-figure">
                <span class="speed-value mono">${p.connected ? downParts.value : '—'}</span>
                <span class="speed-unit mono">${p.connected ? downParts.unit : ''}</span>
              </div>
            </div>
          </div>
        </div>

        ${sharedPeak > 0
          ? html`<span class="speed-peak mono tabular">${t('overview.peak')} ${formatRate(sharedPeak)}</span>`
          : ''}
      </div>

      <div class="chart-frame">
        <svg
          class="speed-wave"
          role="img"
          aria-hidden=${hasAny ? 'false' : 'true'}
          aria-label=${chartAria}
          viewBox="0 0 420 140"
          preserveAspectRatio="none"
        >
          <line x1="0" y1="35" x2="420" y2="35" stroke="var(--hairline)" stroke-width="1" stroke-dasharray="3 4" vector-effect="non-scaling-stroke" />
          <line x1="0" y1="70" x2="420" y2="70" stroke="var(--hairline)" stroke-width="1" stroke-dasharray="3 4" vector-effect="non-scaling-stroke" />
          <line x1="0" y1="105" x2="420" y2="105" stroke="var(--hairline)" stroke-width="1" stroke-dasharray="3 4" vector-effect="non-scaling-stroke" />
          <line x1="0" y1="139" x2="420" y2="139" stroke="var(--hairline)" stroke-width="1" vector-effect="non-scaling-stroke" />
          ${rxWave.hasSignal
            ? svg`
                <path d=${rxWave.area} fill="var(--down)" style="fill-opacity:var(--wave-fill-opacity,0.13)"></path>
                <path
                  d=${rxWave.line}
                  fill="none"
                  stroke="var(--down)"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  vector-effect="non-scaling-stroke"
                ></path>
              `
            : ''}
          ${txWave.hasSignal
            ? svg`
                <path d=${txWave.area} fill="var(--upload)" style="fill-opacity:var(--wave-fill-opacity,0.12)"></path>
                <path
                  d=${txWave.line}
                  fill="none"
                  stroke="var(--upload)"
                  stroke-width="1.8"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  vector-effect="non-scaling-stroke"
                ></path>
              `
            : ''}
          ${!hasAny
            ? svg`
                <line
                  x1="0"
                  y1="136"
                  x2="420"
                  y2="136"
                  stroke="var(--hairline-strong)"
                  stroke-opacity="0.55"
                  stroke-width="1.6"
                  vector-effect="non-scaling-stroke"
                />
              `
            : ''}
          ${markers.map(
            (m) => svg`
              <line
                x1=${m.x.toFixed(1)}
                y1="10"
                x2=${m.x.toFixed(1)}
                y2="138"
                stroke="var(--primary)"
                stroke-opacity="0.45"
                stroke-width="1"
                vector-effect="non-scaling-stroke"
              />
            `,
          )}
        </svg>
        ${!hasAny ? html`<div class="chart-message"><span>${p.connected ? t('overview.idle') : t('overview.noMetrics')}</span></div>` : ''}
      </div>
    </section>
  `;
}
