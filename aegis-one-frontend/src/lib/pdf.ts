import { jsPDF } from 'jspdf'
import type { ReportBody } from './types'

/** A plain, printable A4 document. */
export function pdf(r: ReportBody): Blob {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' }), left = 18, width = 174
  let y = 24
  const room = (h: number) => { if (y + h > 280) { doc.addPage(); y = 20 } }
  const write = (text: string, size: number, bold = false, grey = false) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal').setFontSize(size).setTextColor(grey ? 95 : 20)
    for (const line of doc.splitTextToSize(text, width) as string[]) { room(size * 0.5); doc.text(line, left, y); y += size * 0.48 }
  }
  write(r.title, 22, true); y += 1; write(r.subtitle, 10, false, true); y += 6
  for (const s of r.sections) {
    room(24); y += 3; write(s.heading, 14, true); y += 2
    for (const p of s.paragraphs ?? []) { write(p, 10.5); y += 2 }
    if (s.table) {
      const n = s.table.head.length, longest = s.table.head.map((h, i) => Math.min(60, Math.max(h.length, ...(s.table?.rows ?? []).map((row) => row[i]?.length ?? 0))) + 4), total = longest.reduce((a, b) => a + b, 0), cols = longest.map((l) => Math.max(20, (l / total) * width)), scale = width / cols.reduce((a, b) => a + b, 0)
      const row = (cells: string[], bold: boolean) => {
        doc.setFont('helvetica', bold ? 'bold' : 'normal').setFontSize(9).setTextColor(20)
        const lines = cells.map((c, i) => doc.splitTextToSize(c, (cols[i] ?? 20) * scale - 3) as string[]), h = Math.max(...lines.map((l) => l.length)) * 4 + 2.5
        room(h); let x = left
        for (let i = 0; i < n; i++) { doc.text(lines[i] ?? [''], x, y + 1); x += (cols[i] ?? 20) * scale }
        y += h; doc.setDrawColor(215).line(left, y - 3.2, left + width, y - 3.2)
      }
      y += 2; row(s.table.head, true); if (s.table.rows.length) s.table.rows.forEach((x) => row(x, false)); else write('Nothing to list.', 10, false, true); y += 3
    }
  }
  for (let i = 1; i <= doc.getNumberOfPages(); i++) { doc.setPage(i).setFontSize(8).setTextColor(120); doc.text(`AEGIS ONE   ${r.title}   Page ${i} of ${doc.getNumberOfPages()}`, left, 290) }
  return doc.output('blob')
}
