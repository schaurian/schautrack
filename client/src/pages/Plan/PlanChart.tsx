import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { LineChart as LineChartIcon } from 'lucide-react';
import {
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceArea,
  ReferenceDot,
  ReferenceLine,
  XAxis,
  YAxis,
} from 'recharts';
import type { SeriesPoint, CurvePoint, HealthyRange } from '@/types';
import { cn } from '@/lib/utils';
import { DAY_STYLES, formatDate, formatNumber } from '@/lib/format';
import { parseLocalDate, todayInTz } from '@/lib/date';
import { niceTicks, paddedDomain, clampRange } from '@/lib/chartScale';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart';

export interface PlanChartProps {
  series: SeriesPoint[];
  planCurve?: CurvePoint[];
  targetWeight?: number | null;
  healthyRange?: HealthyRange | null;
  weightUnit: string;
  /** 'full' = axes + legend for the /plan page. 'spark' = minimal, for a dashboard card. */
  variant?: 'full' | 'spark';
  /**
   * Plot logged body-fat percentages on a second, right-hand axis. Ignored by
   * the spark variant, which has no axes to tell the two scales apart.
   */
  showBodyFat?: boolean;
  /** The user's stored IANA zone; decides which calendar day is "today". */
  timeZone?: string;
  className?: string;
  /**
   * The size recharts draws at before (or without) a ResizeObserver
   * measurement. Tests pass a fixed size; the page uses the defaults.
   */
  initialSize?: { width: number; height: number };
}

const DAY_MS = 86_400_000;
const FULL_SIZE = { width: 640, height: 260 };
const SPARK_SIZE = { width: 240, height: 64 };

// Each series has its own chart colour and its own line style, so the series
// still read in print or for a reader who cannot tell the hues apart.
const STROKE = {
  actual: 'var(--chart-1)',
  plan: 'var(--chart-2)',
  target: 'var(--chart-3)',
  bodyFat: 'var(--chart-5)',
} as const;
const PLAN_DASH = '6 4';
/** The healthy range: a faint green wash, distinct from the plot background. */
const BAND_FILL = 'var(--success)';
const BAND_OPACITY = 0.12;
const TARGET_DASH = '2 4';

/**
 * Today on the chart's timeline: the user's calendar day in their stored zone
 * (the day the server dates the series and the ETA from), placed at local
 * midnight like every series point. The browser's own date would put "today"
 * a day off from the data whenever the two zones disagree on the date.
 */
function startOfToday(timeZone: string | undefined): number {
  return parseLocalDate(todayInTz(timeZone)).getTime();
}

/**
 * The plan curve up to the day it reaches the target, and no further: the
 * weekly simulation overshoots on its last step (75.4 for a 75 target) and ran
 * the axis days past the target date. The crossing is interpolated, so the
 * line ends on the target line at the day the plan gets there.
 */
export function clampPlanToTarget(plan: { t: number; w: number }[], target: number | null): { t: number; w: number }[] {
  if (target == null || plan.length < 2) return plan;
  const rising = target >= plan[0].w;
  const out = [plan[0]];
  for (let i = 1; i < plan.length; i++) {
    const prev = plan[i - 1];
    const p = plan[i];
    if (rising ? p.w < target : p.w > target) {
      out.push(p);
      continue;
    }
    const f = p.w === prev.w ? 1 : (target - prev.w) / (p.w - prev.w);
    out.push({ t: Math.round(prev.t + f * (p.t - prev.t)), w: target });
    break;
  }
  return out;
}

/** Y-axis ticks aimed for; the round-step snap lands within one or two of it. */
const Y_TICK_TARGET = 6;

/** Fewer ticks on the secondary body-fat axis so it stays subordinate. */
const FAT_TICK_TARGET = 3;

// The year is always present, not just when the range crosses a boundary: with
// only three ticks a reader cannot tell a Nov→Feb span from a Feb→Nov one.
const fmtTickDate = (ts: number) => formatDate(ts, undefined, DAY_STYLES.long);
const fmtWeight = (w: number) => formatNumber(w, undefined, { maximumFractionDigits: 1, useGrouping: false });
const fmtPct = (v: number) => `${formatNumber(v, undefined, { maximumFractionDigits: 1, useGrouping: false })}%`;

/** Tick label font size, shared by the renderer and the fits-in-plot estimate below. */
const TICK_FONT_PX = 10;

/** Smallest acceptable gap between two adjacent x-axis labels. */
const MIN_TICK_GAP = 12;

/**
 * Rough advance width of a tick label: only has to decide "do three of these
 * fit". Label width varies ~2.5x across locales once the year is included
 * (en "Feb 14, 2025" vs pt "14 de fev. de 2025").
 */
const estTickLabelW = (s: string) => s.length * TICK_FONT_PX * 0.55;

/**
 * An x-axis label anchored so it stays inside the frame: the first to its
 * start, the last to its end, any middle one centred. recharts centres them
 * all, which pushes the outer two half outside the chart.
 */
function XTick(props: { x?: number | string; y?: number | string; payload?: { value: number }; index?: number; visibleTicksCount?: number }) {
  const { x = 0, y = 0, payload, index = 0, visibleTicksCount = 1 } = props;
  if (!payload) return null;
  const anchor = index === 0 ? 'start' : index === visibleTicksCount - 1 ? 'end' : 'middle';
  return (
    <text x={Number(x)} y={Number(y)} dy="0.71em" textAnchor={anchor} fontSize={TICK_FONT_PX} fill="var(--muted-foreground)">
      {fmtTickDate(payload.value)}
    </text>
  );
}

const Y_TICK_STYLE = { fontSize: TICK_FONT_PX, fill: 'var(--muted-foreground)' };

interface Row {
  t: number;
  actual?: number;
  plan?: number;
  bodyFat?: number;
}

/** A legend key drawn with the same stroke as its series. */
function Swatch({ kind }: { kind: 'actual' | 'plan' | 'target' | 'bodyFat' | 'band' }) {
  if (kind === 'band') {
    // The band's own tint: grey read as the plot background, so a legend
    // entry pointed at nothing visible (design review r1 #9).
    return <span aria-hidden="true" className="inline-block h-3 w-4 rounded-sm border border-success/40 bg-success/15" />;
  }
  const dash = kind === 'plan' ? PLAN_DASH : kind === 'target' ? TARGET_DASH : undefined;
  return (
    <svg aria-hidden="true" width="20" height="10" viewBox="0 0 20 10" className="shrink-0">
      <line x1="1" x2="19" y1="5" y2="5" stroke={STROKE[kind]} strokeWidth={2} strokeDasharray={dash} strokeLinecap="round" />
      {kind === 'bodyFat' && <circle cx="10" cy="5" r="2.5" fill={STROKE.bodyFat} />}
    </svg>
  );
}

export default function PlanChart({
  series,
  planCurve = [],
  targetWeight = null,
  healthyRange = null,
  weightUnit,
  variant = 'full',
  showBodyFat = false,
  timeZone,
  className,
  initialSize,
}: PlanChartProps) {
  const { t } = useTranslation('dashboard');
  const isSpark = variant === 'spark';
  const size = initialSize ?? (isSpark ? SPARK_SIZE : FULL_SIZE);

  const layout = useMemo(() => {
    const actual = series
      // Local midnight, like startOfToday() and the tick labels: new Date(ymd)
      // is UTC midnight, which put every point on the previous day west of UTC.
      .map((p) => ({ t: parseLocalDate(p.date).getTime(), w: p.weight, bf: p.bodyFat }))
      .filter((p) => Number.isFinite(p.t) && Number.isFinite(p.w))
      .sort((a, b) => a.t - b.t);

    if (actual.length < 2) return null;

    // Body fat is measured less often than weight, so its points are a subset
    // of the same timeline rather than a parallel series.
    const fatPts = isSpark || !showBodyFat
      ? []
      : actual.filter((p): p is typeof p & { bf: number } => typeof p.bf === 'number' && Number.isFinite(p.bf));
    const hasFat = fatPts.length >= 2;

    // Plan-curve weeks are offsets from today. Spark keeps the domain tight to
    // logged history (no axes to orient the reader), so it skips the curve.
    const today = startOfToday(timeZone);
    const plan = isSpark ? [] : clampPlanToTarget(planCurve.map((p) => ({ t: today + p.week * 7 * DAY_MS, w: p.weight })), targetWeight);

    // One row per timestamp; recharts joins each series across the gaps.
    const byT = new Map<number, Row>();
    const row = (ts: number) => {
      let r = byT.get(ts);
      if (!r) {
        r = { t: ts };
        byT.set(ts, r);
      }
      return r;
    };
    for (const p of actual) {
      const r = row(p.t);
      r.actual = p.w;
    }
    for (const p of plan) row(p.t).plan = p.w;
    const rows = [...byT.values()].sort((a, b) => a.t - b.t);

    const tMin = rows[0].t;
    const tMax = rows[rows.length - 1].t;

    // The vertical domain covers what the user did (actual), what they intend
    // (plan) and where they are headed (target), but NOT the healthy range: it
    // derives from height alone and can sit tens of kg below anything logged,
    // which squeezed the real trend into a sliver. It is clipped instead.
    const wValues = [...actual.map((p) => p.w), ...plan.map((p) => p.w)];
    if (targetWeight != null) wValues.push(targetWeight);
    const wDomain = paddedDomain(wValues, isSpark ? 0.15 : 0.08) ?? [0, 1];

    // Body fat gets its own scale; a minimum span keeps half a point of scale
    // noise from reading as a collapse across the whole plot height.
    let fatDomain: [number, number] | null = null;
    if (hasFat) {
      let fMin = Math.min(...fatPts.map((p) => p.bf));
      let fMax = Math.max(...fatPts.map((p) => p.bf));
      const MIN_SPAN = 5;
      if (fMax - fMin < MIN_SPAN) {
        const mid = (fMin + fMax) / 2;
        fMin = mid - MIN_SPAN / 2;
        fMax = mid + MIN_SPAN / 2;
      }
      fatDomain = paddedDomain([fMin, fMax], 0.08);
    }

    const margin = isSpark
      ? { top: 3, right: 3, bottom: 3, left: 3 }
      : { top: 10, right: 14, bottom: 4, left: 0 };
    const yAxisW = 42;
    const plotW = size.width - margin.left - margin.right - yAxisW;
    const candidateTs = [tMin, (tMin + tMax) / 2, tMax];
    const labelsFit =
      candidateTs.reduce((sum, ts) => sum + estTickLabelW(fmtTickDate(ts)), 0) + 2 * MIN_TICK_GAP <= plotW;

    const last = actual[actual.length - 1];
    return {
      rows,
      margin,
      yAxisW,
      fatRows: fatPts.map((p) => ({ t: p.t, bodyFat: p.bf })),
      tDomain: [tMin, tMax] as [number, number],
      wDomain,
      fatDomain,
      last,
      xTicks: labelsFit ? candidateTs : [tMin, tMax],
      yTicks: niceTicks(wDomain[0], wDomain[1], Y_TICK_TARGET),
      fatTicks: fatDomain ? niceTicks(fatDomain[0], fatDomain[1], FAT_TICK_TARGET) : [],
      band: !isSpark && healthyRange ? clampRange(healthyRange.min, healthyRange.max, wDomain[0], wDomain[1]) : null,
      // Where logged history ends and projection begins.
      todayT: !isSpark && plan.length > 0 && today >= tMin && today <= tMax ? today : null,
      hasPlan: plan.length >= 2,
      hasFat,
    };
  }, [series, planCurve, targetWeight, healthyRange, isSpark, showBodyFat, size.width, timeZone]);

  const chartTitle = isSpark
    ? `${t('plan.chart.sparkTitle')}${targetWeight != null ? t('plan.chart.sparkTitleTarget', { value: fmtWeight(targetWeight), unit: weightUnit }) : ''}`
    : `${t('plan.chart.fullTitleBase')}${planCurve.length ? t('plan.chart.fullTitlePlanCurveSuffix') : ''}${
        targetWeight != null ? t('plan.chart.fullTitleTargetSuffix', { value: fmtWeight(targetWeight), unit: weightUnit }) : ''
      }${t('plan.chart.fullTitleInUnitSuffix', { unit: weightUnit })}`;

  const config = {
    actual: { label: t('plan.chart.legendActual') },
    plan: { label: t('plan.chart.legendPlan') },
    bodyFat: { label: t('plan.chart.legendBodyFat') },
  } satisfies ChartConfig;

  const title = <h2 className="text-base font-semibold">{t('plan.chart.title')}</h2>;

  if (!layout) {
    const message = t('plan.chart.noDataMessage');
    if (isSpark) {
      return (
        <div
          className={cn('flex items-center justify-center text-center text-xs text-muted-foreground', className)}
          style={{ minHeight: size.height }}
        >
          {message}
        </div>
      );
    }
    return (
      <Card className={cn('gap-4 py-4 lg:py-6', className)}>
        <CardHeader className="px-4 lg:px-6">{title}</CardHeader>
        <CardContent className="flex min-h-48 flex-col items-center justify-center gap-3 px-4 text-center lg:px-6">
          <div className="grid size-12 place-items-center rounded-full border bg-muted">
            <LineChartIcon className="size-6 text-muted-foreground" aria-hidden="true" />
          </div>
          <p className="max-w-xs text-sm text-muted-foreground">{message}</p>
        </CardContent>
      </Card>
    );
  }

  const { rows, margin, yAxisW, fatRows, tDomain, wDomain, fatDomain, last, xTicks, yTicks, fatTicks, band, todayT, hasPlan, hasFat } = layout;

  const chart = (
    <figure className="m-0">
      <figcaption className="sr-only">{chartTitle}</figcaption>
      <ChartContainer
        config={config}
        initialDimension={size}
        className={cn('aspect-auto w-full', isSpark ? 'h-16' : 'h-52 sm:h-64')}
      >
        <ComposedChart data={rows} margin={margin} title={chartTitle} accessibilityLayer={!isSpark}>
          {!isSpark && <CartesianGrid vertical={false} stroke="var(--border)" />}
          <XAxis
            dataKey="t"
            type="number"
            domain={tDomain}
            ticks={xTicks}
            interval={0}
            tickLine={false}
            axisLine={!isSpark && { stroke: 'var(--border)' }}
            tick={XTick}
            tickMargin={8}
            hide={isSpark}
          />
          <YAxis
            yAxisId="w"
            type="number"
            domain={wDomain}
            ticks={yTicks}
            allowDataOverflow
            tickFormatter={fmtWeight}
            tickLine={false}
            axisLine={false}
            tick={Y_TICK_STYLE}
            width={yAxisW}
            hide={isSpark}
          />
          {band && (
            <ReferenceArea yAxisId="w" y1={band[0]} y2={band[1]} fill={BAND_FILL} fillOpacity={BAND_OPACITY} stroke="none" ifOverflow="hidden" data-testid="plan-healthy-band" />
          )}
          {todayT != null && (
            <ReferenceLine yAxisId="w" x={todayT} stroke="var(--border)" strokeDasharray="2 3" />
          )}
          {targetWeight != null && (
            <ReferenceLine yAxisId="w" y={targetWeight} stroke={STROKE.target} strokeWidth={1.5} strokeDasharray={TARGET_DASH} ifOverflow="hidden" />
          )}
          {hasPlan && (
            <Line
              yAxisId="w"
              dataKey="plan"
              name="plan"
              type="monotone"
              stroke={STROKE.plan}
              strokeWidth={2}
              strokeDasharray={PLAN_DASH}
              dot={false}
              activeDot={false}
              connectNulls
              isAnimationActive={false}
            />
          )}
          <Line
            yAxisId="w"
            dataKey="actual"
            name="actual"
            type="monotone"
            stroke={STROKE.actual}
            strokeWidth={2}
            dot={false}
            activeDot={isSpark ? false : { r: 4, fill: STROKE.actual, stroke: 'var(--background)', strokeWidth: 2 }}
            connectNulls
            isAnimationActive={false}
          />
          {!isSpark && (
            <ReferenceDot
              yAxisId="w"
              x={last.t}
              y={last.w}
              r={4}
              fill={STROKE.actual}
              stroke="var(--background)"
              strokeWidth={2}
            />
          )}
          {!isSpark && (
            <ChartTooltip
              cursor={{ stroke: 'var(--border)' }}
              content={
                <ChartTooltipContent
                  indicator="line"
                  labelFormatter={(_, payload) => {
                    const ts = (payload?.[0]?.payload as Row | undefined)?.t;
                    return ts != null ? fmtTickDate(ts) : '';
                  }}
                  formatter={(value, name) => (
                    <div className="flex w-full items-center justify-between gap-3">
                      <span className="text-muted-foreground">{config[name as keyof typeof config]?.label ?? name}</span>
                      <span className="font-medium tabular-nums text-foreground">
                        {name === 'bodyFat' ? fmtPct(Number(value)) : `${fmtWeight(Number(value))} ${weightUnit}`}
                      </span>
                    </div>
                  )}
                />
              }
            />
          )}
        </ComposedChart>
      </ChartContainer>
    </figure>
  );

  if (isSpark) {
    return <div className={className}>{chart}</div>;
  }

  // Body fat in its own small chart on the same timeline (design review r1
  // #9): a second y-axis in % beside kg made both scales hard to read.
  const fatChart = hasFat && fatDomain && (
    <figure className="m-0 flex flex-col gap-1" data-testid="plan-bodyfat-chart">
      <figcaption className="px-2 text-sm font-medium">{t('plan.chart.legendBodyFat')}</figcaption>
      <ChartContainer config={config} initialDimension={{ width: size.width, height: 96 }} className="aspect-auto h-24 w-full">
        <ComposedChart data={fatRows} margin={margin} accessibilityLayer>
          <CartesianGrid vertical={false} stroke="var(--border)" />
          <XAxis dataKey="t" type="number" domain={tDomain} ticks={xTicks} interval={0} tick={false} tickLine={false} axisLine={{ stroke: 'var(--border)' }} height={4} />
          <YAxis
            type="number"
            domain={fatDomain}
            ticks={fatTicks}
            allowDataOverflow
            tickFormatter={fmtPct}
            tickLine={false}
            axisLine={false}
            tick={Y_TICK_STYLE}
            width={yAxisW}
          />
          <Line
            dataKey="bodyFat"
            name="bodyFat"
            type="monotone"
            stroke={STROKE.bodyFat}
            strokeWidth={1.5}
            dot={{ r: 2.5, fill: STROKE.bodyFat, stroke: 'none' }}
            activeDot={{ r: 3.5 }}
            connectNulls
            isAnimationActive={false}
          />
        </ComposedChart>
      </ChartContainer>
    </figure>
  );

  return (
    <Card className={cn('gap-3 py-4 lg:py-6', className)}>
      <CardHeader className="px-4 lg:px-6">{title}</CardHeader>
      <CardContent className="flex flex-col gap-3 px-2 lg:px-4">
        {chart}
        {fatChart}
        <ul className="flex flex-wrap items-center gap-x-4 gap-y-1 px-2 text-xs text-muted-foreground" data-testid="plan-chart-legend">
          <li className="inline-flex items-center gap-1.5"><Swatch kind="actual" />{t('plan.chart.legendActual')}</li>
          {hasPlan && <li className="inline-flex items-center gap-1.5"><Swatch kind="plan" />{t('plan.chart.legendPlan')}</li>}
          {targetWeight != null && <li className="inline-flex items-center gap-1.5"><Swatch kind="target" />{t('plan.chart.legendTarget')}</li>}
          {/* Keyed off the clipped band: when it falls entirely off-chart there
              is nothing for this swatch to point at. */}
          {band && <li className="inline-flex items-center gap-1.5"><Swatch kind="band" />{t('plan.chart.legendHealthyRange')}</li>}
        </ul>
      </CardContent>
    </Card>
  );
}
