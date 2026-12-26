import { useState } from 'react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Link } from 'react-router'
import { dateTime, date, number, time, words } from '../lib/format'
import type { Severity, TrendPoint } from '../lib/types'
import { COLOR, cx, SeverityMark } from './ui'

export const LEVELS = ['critical', 'high', 'medium', 'low'] as const
const AXIS = { tick: { fill: 'var(--muted)', fontSize: 13 }, tickLine: false, axisLine: false } as const

/** New alerts over time, stacked by severity, with a table for anyone who cannot use the picture. */
export function ThreatChart({ points, hourly }: { points: TrendPoint[]; hourly: boolean }) {
  const [table, setTable] = useState(false)
  const label = (v: string) => (hourly ? time(v) : new Date(v).toLocaleDateString(undefined, { day: 'numeric', month: 'short' }))
  return (
    <figure>
      <div className="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[14px] text-soft">
        {LEVELS.map((s) => <span key={s} className="inline-flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-sm" style={{ background: COLOR[s] }} />{words(s)}</span>)}
        <button type="button" aria-expanded={table} className="ml-auto text-muted underline-offset-2 hover:text-ink hover:underline" onClick={() => setTable(!table)}>{table ? 'Show chart' : 'Show table'}</button>
      </div>
      {table ? (
        <div className="h-60 overflow-auto" tabIndex={0} role="region" aria-label="New alerts, table"><table className="tabular w-full text-left text-[14px]"><thead><tr className="text-muted"><th className="py-1 font-medium">From</th>{LEVELS.map((s) => <th key={s} className="font-medium">{words(s)}</th>)}</tr></thead><tbody>{points.map((p) => <tr key={p.at}><td className="py-0.5">{hourly ? dateTime(p.at) : date(p.at)}</td>{LEVELS.map((s) => <td key={s}>{p[s]}</td>)}</tr>)}</tbody></table></div>
      ) : (
        <div role="img" aria-label="New alerts over time, by severity" className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={points} margin={{ top: 6, right: 0, bottom: 0, left: -18 }} barCategoryGap="22%">
              <CartesianGrid vertical={false} stroke="var(--line)" strokeOpacity={0.7} />
              <XAxis dataKey="at" tickFormatter={label} minTickGap={36} {...AXIS} /><YAxis allowDecimals={false} {...AXIS} />
              <Tooltip isAnimationActive={false} cursor={{ fill: 'var(--raised)' }} content={({ active, payload }) => {
                const p = payload?.[0]?.payload as TrendPoint | undefined
                return active && p ? <div className="rounded-control border border-line bg-panel px-3 py-2 text-[14px] shadow-lg shadow-black/30"><p className="mb-1 text-muted">{hourly ? dateTime(p.at) : date(p.at)}</p>{LEVELS.map((s) => <p key={s} className="flex items-center gap-2"><SeverityMark level={s} />{words(s)}<strong className="ml-auto pl-5">{p[s]}</strong></p>)}<p className="mt-1 border-t border-line pt-1 text-muted">{number(p.events)} events read</p></div> : null
              }} />
              {[...LEVELS].reverse().map((s, i) => <Bar key={s} dataKey={s} stackId="a" fill={COLOR[s]} isAnimationActive={false} radius={i === 3 ? [3, 3, 0, 0] : 0} />)}
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </figure>
  )
}

export function SeverityBars({ counts, to }: { counts: Record<Severity, number>; to: (s: Severity) => string }) {
  const most = Math.max(1, ...LEVELS.map((s) => counts[s]))
  return <ul className="space-y-1">{LEVELS.map((s) => <li key={s}><Link to={to(s)} className="grid grid-cols-[92px_1fr_32px] items-center gap-3 rounded-control py-2 hover:bg-raised"><span className="flex items-center gap-2"><SeverityMark level={s} />{words(s)}</span><span className="h-2.5 rounded-full bg-raised"><span className="block h-full rounded-full" style={{ width: `${(counts[s] / most) * 100}%`, minWidth: counts[s] ? 6 : 0, background: COLOR[s] }} /></span><span className="figure text-right">{counts[s]}</span></Link></li>)}</ul>
}

export const scoreColor = (v: number | null) => v === null ? 'var(--muted)' : v >= 80 ? 'var(--good)' : v >= 60 ? 'var(--accent)' : v >= 40 ? 'var(--medium)' : 'var(--critical)'
export function Meter({ value, label }: { value: number | null; label: string }) {
  return <div {...(value === null ? { role: 'img', 'aria-label': `${label}: not measured` } : { role: 'meter', 'aria-label': label, 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': value })} className="h-2 rounded-full bg-raised"><div className="h-full rounded-full" style={{ width: `${value ?? 0}%`, background: scoreColor(value) }} /></div>
}
export function ScoreRing({ value, size = 132 }: { value: number | null; size?: number }) {
  const r = 54, length = 2 * Math.PI * r * 0.75
  return (
    <svg viewBox="0 0 128 128" width={size} height={size} role="img" aria-label={value === null ? 'No score yet' : `Score ${value} of 100`} className="shrink-0">
      <g transform="rotate(135 64 64)" fill="none" strokeWidth="9" strokeLinecap="round"><circle cx="64" cy="64" r={r} stroke="var(--raised)" strokeDasharray={`${length} 999`} />{value !== null && value > 0 && <circle cx="64" cy="64" r={r} stroke={scoreColor(value)} strokeDasharray={`${(length * value) / 100} 999`} />}</g>
      <text x="64" y="74" textAnchor="middle" className="figure" fontSize="34" fill="var(--ink)">{value ?? '–'}</text>
      <text x="64" y="112" textAnchor="middle" fontSize="13" fill="var(--muted)">of 100</text>
    </svg>
  )
}

export function SplitBar({ parts }: { parts: { key: string; label: string; value: number; color: string; to: string }[] }) {
  const total = parts.reduce((t, p) => t + p.value, 0)
  return (
    <div>
      <div aria-hidden className="mb-4 flex h-3 gap-0.5 overflow-hidden rounded-full bg-raised">{parts.map((p) => p.value > 0 && <span key={p.key} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} />)}</div>
      <ul>{parts.map((p) => <li key={p.key}><Link to={p.to} className={cx('flex items-center gap-2.5 rounded-control py-1.5 hover:bg-raised')}><span aria-hidden className="size-2.5 rounded-sm" style={{ background: p.color }} />{p.label}<span className="figure ml-auto">{p.value}</span></Link></li>)}</ul>
    </div>
  )
}
