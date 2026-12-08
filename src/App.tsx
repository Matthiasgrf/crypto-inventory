import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { useAuth } from './lib/auth'
import { OrgProvider, useOrg } from './lib/org'
import { supabaseConfigured } from './lib/supabase'
import { Layout, NotFound } from './components/Layout'
import { Spinner } from './components/ui'
import { LoginPage, UpdatePasswordPage } from './pages/Login'
import { OnboardingPage } from './pages/Onboarding'
import { DashboardPage } from './pages/Dashboard'
import { InventoryPage } from './pages/Inventory'
import { CryptoAssetDetailPage } from './pages/CryptoAssetDetail'
import { AssetsPage } from './pages/Assets'
import { AssetDetailPage } from './pages/AssetDetail'
import { FindingsPage } from './pages/Findings'
import { QuantumPage } from './pages/Quantum'
import { DiscoveryPage } from './pages/Discovery'
import { PoliciesPage } from './pages/Policies'
import { AuditPage } from './pages/Audit'
import { SettingsPage } from './pages/Settings'

export function App() {
  const { session, loading, recovery } = useAuth()
  const location = useLocation()

  if (!supabaseConfigured) {
    return (
      <div className="mx-auto max-w-xl p-10 text-sm">
        <h1 className="mb-2 text-xl font-semibold">Supabase ist nicht konfiguriert</h1>
        <p>Lege eine <code>.env</code> nach Vorlage von <code>.env.example</code> an (VITE_SUPABASE_URL, VITE_SUPABASE_PUBLISHABLE_KEY) und starte den Dev-Server neu.</p>
      </div>
    )
  }
  if (loading) return <Spinner label="Sitzung wird geprüft …" />
  if (recovery) return <UpdatePasswordPage />
  if (!session) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace state={{ from: location.pathname }} />} />
      </Routes>
    )
  }
  return (
    <OrgProvider>
      <ProtectedRoutes />
    </OrgProvider>
  )
}

function ProtectedRoutes() {
  const { loading, org } = useOrg()
  if (loading) return <Spinner label="Organisation wird geladen …" />
  return (
    <Routes>
      <Route path="/login" element={<Navigate to="/" replace />} />
      <Route path="/onboarding" element={<OnboardingPage />} />
      {!org ? (
        <Route path="*" element={<Navigate to="/onboarding" replace />} />
      ) : (
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="inventory" element={<InventoryPage />} />
          <Route path="inventory/:id" element={<CryptoAssetDetailPage />} />
          <Route path="assets" element={<AssetsPage />} />
          <Route path="assets/:id" element={<AssetDetailPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="quantum" element={<QuantumPage />} />
          <Route path="discovery" element={<DiscoveryPage />} />
          <Route path="policies" element={<PoliciesPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      )}
    </Routes>
  )
}
