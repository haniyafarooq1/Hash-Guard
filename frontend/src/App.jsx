// Hash Guard interface shell: fixed 48px top bar, route table, footer.
//
// The top bar carries the wordmark, the primary navigation (monospaced
// links separated by hairlines), the unread-alert counter and the
// light/dark chassis switch. Pages render inside the bordered chassis.

import React, { useCallback, useEffect, useState } from 'react'
import { Link, NavLink, Route, Routes, useLocation } from 'react-router-dom'
import { api } from './api.js'
import { useTheme } from './theme.js'
import { pad2 } from './components/kit.jsx'

import Overview from './pages/Overview.jsx'
import Logs from './pages/Logs.jsx'
import Alerts from './pages/Alerts.jsx'
import Reports from './pages/Reports.jsx'
import ReportDetail from './pages/ReportDetail.jsx'

const NAV = [
  { to: '/', label: 'OVERVIEW', end: true },
  { to: '/logs', label: 'ACTIVITY LOG' },
  { to: '/alerts', label: 'ALERTS', badge: true },
  { to: '/reports', label: 'REPORTS' },
]

function ThemeSwitch() {
  const { theme, setTheme } = useTheme()
  return (
    <div className="themetoggle" role="group" aria-label="Colour theme">
      <button
        type="button"
        className={theme === 'light' ? 'is-on' : ''}
        aria-pressed={theme === 'light'}
        onClick={() => setTheme('light')}
      >
        LIGHT
      </button>
      <button
        type="button"
        className={theme === 'dark' ? 'is-on' : ''}
        aria-pressed={theme === 'dark'}
        onClick={() => setTheme('dark')}
      >
        DARK
      </button>
    </div>
  )
}

export default function App() {
  const [unread, setUnread] = useState(null)
  const location = useLocation()

  const refreshBadge = useCallback(() => {
    api.getAlertsSummary()
      .then((summary) => setUnread(summary.unread ?? 0))
      .catch(() => setUnread(null))
  }, [])

  useEffect(() => {
    refreshBadge()
    const interval = setInterval(refreshBadge, 60000)
    return () => clearInterval(interval)
  }, [refreshBadge, location])

  useEffect(() => {
    window.scrollTo(0, 0)
  }, [location.pathname])

  return (
    <div className="shell">
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" className="wordmark">
            <span className="marksq" aria-hidden="true" />
            HASH GUARD
          </Link>
          <span className="topbar-rule" aria-hidden="true" />
          <span className="topbar-sub tag">FILE INTEGRITY MONITOR // REV 2.0</span>
          <nav className="topnav" aria-label="Primary">
            {NAV.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) => `topnav-link${isActive ? ' is-active' : ''}`}
              >
                {item.label}
                {item.badge && unread > 0 && (
                  <span className="navcount">{pad2(unread)}</span>
                )}
              </NavLink>
            ))}
          </nav>
          <ThemeSwitch />
        </div>
      </header>

      <main className="chassis">
        <Routes>
          <Route path="/" element={<Overview onScanComplete={refreshBadge} />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="/alerts" element={<Alerts onStatusChange={refreshBadge} />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/reports/:scanId" element={<ReportDetail />} />
        </Routes>
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <span>HASH GUARD — FILE INTEGRITY MONITORING SYSTEM</span>
          <span>CS3002 // REV 2.0</span>
        </div>
      </footer>
    </div>
  )
}
