import { QRCodeSVG } from 'qrcode.react'
import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Button, Field, Input, Problem, Secret } from '../components/ui'
import { api, refresh } from '../lib/api'
import { save } from '../lib/format'
import { useChange, useSession } from '../lib/session'

/** Password, then the code from the app, then the recovery codes. */
export function TwoStepSetup({ onDone }: { onDone?: () => void }) {
  const { accept } = useSession(), [password, setPassword] = useState(''), [code, setCode] = useState('')
  const start = useMutation({ mutationFn: () => api.post<{ secret: string; otpauth_uri: string }>('/me/mfa/setup', { current_password: password }) })
  const enable = useMutation({ mutationFn: () => api.post<{ recovery_codes: string[] }>('/me/mfa/enable', { code }) })
  const finish = useMutation({ mutationFn: refresh, onSuccess: (s) => { onDone?.(); if (s) accept(s) } })
  if (enable.data) return <div className="space-y-4"><p>Two-step sign-in is on. Keep these recovery codes somewhere safe. Each one works once if you lose your phone.</p><ul aria-label="Recovery codes" className="grid grid-cols-2 gap-x-6 gap-y-1 rounded-control bg-raised px-4 py-3 font-mono">{enable.data.recovery_codes.map((c) => <li key={c}>{c}</li>)}</ul><div className="flex flex-wrap gap-2"><Button onClick={() => save(new Blob([enable.data.recovery_codes.join('\r\n')], { type: 'text/plain' }), 'aegis-recovery-codes.txt')}>Save as a file</Button><Button kind="primary" busy={finish.isPending} onClick={() => finish.mutate()}>I have saved them</Button></div></div>
  if (start.data) return <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); enable.mutate() }}><p>Scan this with your authenticator app.</p><div className="w-fit rounded-control bg-white p-3"><QRCodeSVG value={start.data.otpauth_uri} size={176} title="Code for your authenticator app" /></div><Secret label="Or type this key" value={start.data.secret} /><Field label="Code that the app shows"><Input autoFocus required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} /></Field><Problem error={enable.error} /><Button kind="primary" type="submit" busy={enable.isPending}>Turn on</Button></form>
  return <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); start.mutate() }}><Field label="Your password"><Input type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></Field><Problem error={start.error} /><Button kind="primary" type="submit" busy={start.isPending}>Set up two-step sign-in</Button></form>
}

export function TwoStepOff({ onDone }: { onDone: () => void }) {
  const { accept } = useSession(), [v, setV] = useState({ current_password: '', code: '' })
  const off = useChange(() => api.post('/me/mfa/disable', v), 'Two-step sign-in is off.', { onSuccess: () => { onDone(); void refresh().then((s) => s && accept(s)) } })
  return <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); off.mutate() }}><p className="text-soft">After this, your password alone opens your account.</p><Field label="Your password"><Input type="password" required autoComplete="current-password" value={v.current_password} onChange={(e) => setV({ ...v, current_password: e.target.value })} /></Field><Field label="Code from your authenticator app"><Input required autoComplete="one-time-code" maxLength={20} value={v.code} onChange={(e) => setV({ ...v, code: e.target.value })} /></Field><Problem error={off.error} /><div className="flex justify-end gap-2"><Button onClick={onDone}>Keep it on</Button><Button kind="danger" type="submit" busy={off.isPending}>Turn off</Button></div></form>
}
