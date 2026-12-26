const clock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false })
const stamp = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false })
const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })

export const time = (v: string | number | Date) => clock.format(new Date(v))
export const dateTime = (v: string | number | Date) => stamp.format(new Date(v))
export const date = (v: string | number | Date) => day.format(new Date(v))
export const number = (v: number) => v.toLocaleString()
export const plural = (n: number, one: string, many = `${one}s`) => `${number(n)} ${n === 1 ? one : many}`
export const percent = (v: number, digits = 0) => `${(v * 100).toFixed(digits)}%`

export function ago(v: string | null | undefined, now = Date.now()): string {
  if (!v) return 'never'
  const seconds = Math.round((new Date(v).getTime() - now) / 1000)
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]] as const)
    if (Math.abs(seconds) >= size) return relative.format(Math.trunc(seconds / size), unit)
  return 'just now'
}

export function bytes(v: number): string {
  if (v < 1000) return `${v} B`
  const power = Math.min(Math.floor(Math.log10(v) / 3), 3)
  return `${(v / 1000 ** power).toFixed(1)} ${['kB', 'MB', 'GB'][power - 1]}`
}

/** "false_positive" to "False positive" */
export function words(v: string): string {
  const text = v.replace(/[_-]+/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

export const ROLE_NAMES = { OWNER: 'Organization Owner', SECURITY_ADMIN: 'Security Administrator', ANALYST: 'Security Analyst', VIEWER: 'Read-only Viewer' } as const
export const incidentRef = (n: number) => `INC-${n}`

/** A cell a spreadsheet would run as a formula is quoted, so an export cannot carry an attack. */
export function csv(head: string[], rows: (string | number | null)[][]): string {
  const cell = (v: string | number | null) => {
    let text = v === null ? '' : String(v)
    if (typeof v === 'string' && /^[=+\-@\t\r]/.test(text)) text = `'${text}`
    return /[",\n\r]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
  }
  return [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n')
}

export function save(data: Blob, filename: string) {
  const url = URL.createObjectURL(data)
  Object.assign(document.createElement('a'), { href: url, download: filename }).click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
