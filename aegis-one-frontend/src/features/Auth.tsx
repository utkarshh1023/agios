import { useState, type FormEvent, type ReactNode } from 'react'
import { Link, Navigate, Route, Routes, useSearchParams } from 'react-router'
import { useMutation } from '@tanstack/react-query'
import { Button, Field, Input, Problem } from '../components/ui'
import { api } from '../lib/api'
import { useSession } from '../lib/session'
import type { MfaChallenge, Session } from '../lib/types'
import { TwoStepSetup } from './TwoStep'

function Frame({ title, children, foot }: { title: string; children: ReactNode; foot?: ReactNode }) {
  return <main className="grid min-h-dvh place-items-center px-4 py-10"><div className="w-full max-w-sm"><img src={`${import.meta.env.BASE_URL}icon.svg`} alt="" className="size-11" /><p className="title mt-4 text-[18px]">AEGIS ONE</p><p className="text-soft">Intelligent Security. Complete Visibility.</p><h1 className="title mt-8 mb-5 text-[24px]">{title}</h1>{children}{foot && <p className="mt-6 text-soft">{foot}</p>}</div></main>
}
const A = ({ to, children }: { to: string; children: ReactNode }) => <Link to={to} className="text-accent hover:underline">{children}</Link>
const submit = (run: () => void) => (e: FormEvent) => { e.preventDefault(); run() }

function Login() {
  const { accept } = useSession()
  const [v, setV] = useState({ email: '', password: '' }), [challenge, setChallenge] = useState<MfaChallenge | null>(null), [code, setCode] = useState('')
  const login = useMutation({ mutationFn: () => api.post<Session | MfaChallenge>('/auth/login', v), onSuccess: (r) => ('mfa_token' in r ? setChallenge(r) : accept(r)) })
  const verify = useMutation({ mutationFn: () => api.post<Session>('/auth/mfa/verify', { mfa_token: challenge?.mfa_token, code: code.trim() }), onSuccess: accept })
  if (challenge) return <Frame title="Second step" foot={<button type="button" className="text-accent hover:underline" onClick={() => setChallenge(null)}>Start again</button>}><form className="space-y-4" onSubmit={submit(() => verify.mutate())}><Field label="Code from your authenticator app" hint="Or one of your recovery codes."><Input autoFocus required autoComplete="one-time-code" maxLength={20} value={code} onChange={(e) => setCode(e.target.value)} /></Field><Problem error={verify.error} /><Button kind="primary" type="submit" className="w-full" busy={verify.isPending}>Continue</Button></form></Frame>
  return <Frame title="Sign in" foot={<>New here? <A to="/register">Create an account</A></>}><form className="space-y-4" onSubmit={submit(() => login.mutate())}><Field label="Email"><Input type="email" autoFocus required autoComplete="username" value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field><Field label="Password"><Input type="password" required autoComplete="current-password" value={v.password} onChange={(e) => setV({ ...v, password: e.target.value })} /></Field><Problem error={login.error} /><Button kind="primary" type="submit" className="w-full" busy={login.isPending}>Sign in</Button><p><A to="/forgot-password">I forgot my password</A></p></form></Frame>
}
function Register() {
  const [v, setV] = useState({ full_name: '', email: '', organization_name: '', password: '' })
  const run = useMutation({ mutationFn: () => api.post('/auth/register', v) })
  const field = (key: keyof typeof v, label: string, type: string, auto: string, hint?: string) => <Field label={label} hint={hint}><Input type={type} required autoComplete={auto} minLength={type === 'password' ? 12 : 1} value={v[key]} onChange={(e) => setV({ ...v, [key]: e.target.value })} /></Field>
  if (run.isSuccess) return <Frame title="Check your mail" foot={<A to="/login">Back to sign-in</A>}><p>We sent a link to {v.email}. Open it to confirm that the address is yours.</p></Frame>
  return <Frame title="Create an account" foot={<>Already have one? <A to="/login">Sign in</A></>}><form className="space-y-4" onSubmit={submit(() => run.mutate())}>{field('full_name', 'Your name', 'text', 'name')}{field('organization_name', 'Organization', 'text', 'organization')}{field('email', 'Work email', 'email', 'username')}{field('password', 'Password', 'password', 'new-password', 'At least 12 characters. A short sentence works well.')}<Problem error={run.error} /><Button kind="primary" type="submit" className="w-full" busy={run.isPending}>Create account</Button></form></Frame>
}
function Forgot() {
  const [email, setEmail] = useState('')
  const run = useMutation({ mutationFn: () => api.post('/auth/forgot-password', { email }) })
  return <Frame title="Reset your password" foot={<A to="/login">Back to sign-in</A>}>{run.isSuccess ? <p>If there is an account for {email}, a link is on its way.</p> : <form className="space-y-4" onSubmit={submit(() => run.mutate())}><Field label="Email"><Input type="email" autoFocus required autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} /></Field><Problem error={run.error} /><Button kind="primary" type="submit" className="w-full" busy={run.isPending}>Send the link</Button></form>}</Frame>
}
function WithToken({ title, action, done, password, name, run }: { title: string; action: string; done: string; password?: boolean; name?: boolean; run: (v: { token: string; password: string; full_name: string }) => Promise<unknown> }) {
  const [params] = useSearchParams(), token = params.get('token') ?? ''
  const [v, setV] = useState({ password: '', full_name: '' })
  const go = useMutation({ mutationFn: () => run({ token, ...v }) })
  return <Frame title={title} foot={<A to="/login">Go to sign-in</A>}>{!token ? <Problem error="This link is incomplete. Copy the whole link from the mail." /> : go.isSuccess ? <p>{done}</p> : <form className="space-y-4" onSubmit={submit(() => go.mutate())}>{name && <Field label="Your name"><Input required autoComplete="name" value={v.full_name} onChange={(e) => setV({ ...v, full_name: e.target.value })} /></Field>}{password && <Field label="New password" hint="At least 12 characters."><Input type="password" required minLength={12} autoComplete="new-password" value={v.password} onChange={(e) => setV({ ...v, password: e.target.value })} /></Field>}<Problem error={go.error} /><Button kind="primary" type="submit" className="w-full" busy={go.isPending}>{action}</Button></form>}</Frame>
}
/** Owners and administrators cannot do anything before two-step sign-in is on. */
export function SetupRequired() {
  const { signOut } = useSession()
  return <Frame title="Protect your account" foot={<button type="button" className="text-accent hover:underline" onClick={() => void signOut()}>Sign out</button>}><p className="mb-5 text-soft">Your role can change security settings, so it needs two-step sign-in. You need an authenticator app on your phone.</p><TwoStepSetup /></Frame>
}
export function NoOrganization() {
  const { session, accept, signOut } = useSession(), [name, setName] = useState('')
  const others = session?.organizations ?? []
  const open = useMutation({ mutationFn: async (id: string | null) => { const organization_id = id ?? (await api.post<{ id: string }>('/organizations', { name })).id; return api.post<Session>('/auth/switch-organization', { organization_id }) }, onSuccess: accept })
  return <Frame title="No organization" foot={<button type="button" className="text-accent hover:underline" onClick={() => void signOut()}>Sign out</button>}>{others.map((o) => <Button key={o.id} className="mb-3 w-full" onClick={() => open.mutate(o.id)}>Open {o.name}</Button>)}<p className="mb-5 text-soft">You are not a member of an organization. Ask for an invitation, or start your own.</p><form className="space-y-4" onSubmit={submit(() => open.mutate(null))}><Field label="Name of the organization"><Input required maxLength={160} value={name} onChange={(e) => setName(e.target.value)} /></Field><Problem error={open.error} /><Button kind="primary" type="submit" className="w-full" busy={open.isPending}>Start it</Button></form></Frame>
}
export default function Auth() {
  return <Routes>
    <Route path="/login" element={<Login />} /><Route path="/register" element={<Register />} /><Route path="/forgot-password" element={<Forgot />} />
    <Route path="/verify-email" element={<WithToken title="Confirm your email" action="Confirm" done="Your address is confirmed. You can sign in now." run={({ token }) => api.post('/auth/verify-email', { token })} />} />
    <Route path="/reset-password" element={<WithToken password title="Choose a new password" action="Save password" done="Your password is changed. All devices are signed out." run={({ token, password }) => api.post('/auth/reset-password', { token, password })} />} />
    <Route path="/invitation" element={<WithToken password name title="Join your team" action="Join" done="Welcome. You can sign in now." run={(v) => api.post('/auth/invitations/accept', v)} />} />
    <Route path="*" element={<Navigate to="/login" replace />} />
  </Routes>
}
