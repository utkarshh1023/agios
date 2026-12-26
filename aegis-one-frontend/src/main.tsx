import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, MemoryRouter } from 'react-router'
import App from './App'
import { ToastProvider } from './components/ui'
import { ApiError } from './lib/api'
import { SessionProvider } from './lib/session'
import './styles/index.css'

const queries = new QueryClient({ defaultOptions: { queries: { staleTime: 15_000, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status >= 400 && e.status < 500) } } })
// Inside the web preview the address bar belongs to the host page.
const Router = import.meta.env.VITE_SANDBOX === 'true' ? MemoryRouter : BrowserRouter
const root = document.getElementById('root')
if (root) createRoot(root).render(<StrictMode><QueryClientProvider client={queries}><Router><ToastProvider><SessionProvider><App /></SessionProvider></ToastProvider></Router></QueryClientProvider></StrictMode>)
