// Security alerts page: 8/4 header with the alert-count readout, a
// filter strip and the full alert register. Each alert carries its
// severity, category, status and the file it refers to, and can be
// acknowledged (mark read) or dismissed.

import React, { useCallback, useEffect, useState } from 'react'
import { api, ALERT_CATEGORIES, ALERT_STATUSES, SEVERITIES } from '../api.js'
import {
  ErrorStrip, Field, Led, Pagination, SeverityTag, StateBlock, StatusTag,
  fmtTime, pad2, pad3,
} from '../components/kit.jsx'

const EMPTY_FILTERS = {
  severity: '',
  category: '',
  status: '',
  scan_id: '',
}

export default function Alerts({ onStatusChange }) {
  const [filters, setFilters] = useState(EMPTY_FILTERS)
  const [applied, setApplied] = useState(EMPTY_FILTERS)
  const [limit, setLimit] = useState(20)
  const [offset, setOffset] = useState(0)
  const [data, setData] = useState(null)
  const [summary, setSummary] = useState(null)
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState(null)

  const load = useCallback(() => {
    Promise.all([
      api.getAlerts({ ...applied, limit, offset }),
      api.getAlertsSummary(),
    ])
      .then(([page, alertSummary]) => {
        setData(page)
        setSummary(alertSummary)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [applied, limit, offset])

  useEffect(load, [load])

  function updateFilter(key, value) {
    setFilters((current) => ({ ...current, [key]: value }))
  }

  function applyFilters(event) {
    event.preventDefault()
    setOffset(0)
    setApplied({ ...filters, scan_id: filters.scan_id || undefined })
  }

  function resetFilters() {
    setFilters(EMPTY_FILTERS)
    setApplied(EMPTY_FILTERS)
    setOffset(0)
  }

  async function changeStatus(alertId, status) {
    setBusyId(alertId)
    try {
      await api.updateAlertStatus(alertId, status)
      load()
      onStatusChange && onStatusChange()
    } catch (err) {
      setError(err.message)
    } finally {
      setBusyId(null)
    }
  }

  const bySeverity = (summary && summary.by_severity) || {}

  return (
    <section className="module module--first">
      {/* ALR.01 - header, 8/4 split */}
      <div className="pagesplit">
        <div>
          <div className="page-tag tag">ALR.01 // SECURITY ALERTS</div>
          <h1 className="h-page">SECURITY ALERTS.</h1>
          <p className="lede">
            Raised for unauthorized file modifications, suspicious activity
            and baseline verification failures. Acknowledge or dismiss each
            alert — the register keeps the full history.
          </p>
        </div>
        <div className="readout">
          <div className="readout-head">
            <span className="tag">ALERT COUNT</span>
            <span className="tag">LIVE</span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">TOTAL</span>
            <span className="readout-value">
              {summary ? pad3(summary.total) : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">UNREAD</span>
            <span className="readout-value">
              <Led tone={summary && summary.unread > 0 ? 'crit' : 'ok'} />
              {summary ? pad3(summary.unread) : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">CRITICAL</span>
            <span className="readout-value">
              <Led tone={bySeverity.critical > 0 ? 'crit' : 'off'} blink={bySeverity.critical > 0} />
              {summary ? pad3(bySeverity.critical ?? 0) : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">HIGH</span>
            <span className="readout-value">
              <Led tone={bySeverity.high > 0 ? 'warn' : 'off'} />
              {summary ? pad3(bySeverity.high ?? 0) : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">MEDIUM</span>
            <span className="readout-value">
              {summary ? pad3(bySeverity.medium ?? 0) : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">LOW / INFO</span>
            <span className="readout-value">
              {summary ? pad3((bySeverity.low ?? 0) + (bySeverity.info ?? 0)) : '—'}
            </span>
          </div>
        </div>
      </div>

      <div className="sectiongap" />

      <ErrorStrip message={error} />

      {/* ALR.02 - filter strip */}
      <form className="filterbar filterbar--4" onSubmit={applyFilters}>
        <Field id="a-severity" label="Severity">
          <select
            id="a-severity"
            className="input"
            value={filters.severity}
            onChange={(e) => updateFilter('severity', e.target.value)}
          >
            <option value="">ALL</option>
            {SEVERITIES.map((severity) => (
              <option key={severity} value={severity}>{severity}</option>
            ))}
          </select>
        </Field>
        <Field id="a-category" label="Category">
          <select
            id="a-category"
            className="input"
            value={filters.category}
            onChange={(e) => updateFilter('category', e.target.value)}
          >
            <option value="">ALL</option>
            {ALERT_CATEGORIES.map((category) => (
              <option key={category} value={category}>{category}</option>
            ))}
          </select>
        </Field>
        <Field id="a-status" label="Status">
          <select
            id="a-status"
            className="input"
            value={filters.status}
            onChange={(e) => updateFilter('status', e.target.value)}
          >
            <option value="">ALL</option>
            {ALERT_STATUSES.map((status) => (
              <option key={status} value={status}>{status}</option>
            ))}
          </select>
        </Field>
        <Field id="a-scan" label="Scan ID">
          <input
            id="a-scan"
            className="input"
            type="number"
            min="1"
            placeholder="ALL"
            value={filters.scan_id}
            onChange={(e) => updateFilter('scan_id', e.target.value)}
          />
        </Field>
        <div className="filter-actions">
          <button className="btn btn-secondary btn--sm" type="submit">APPLY</button>
          <button className="btn-mini" type="button" onClick={resetFilters}>RESET</button>
        </div>
      </form>

      {/* ALR.03 - alert register */}
      {!data ? (
        <StateBlock
          code="ACQUIRING DATA"
          text="Reading the alert register from the API."
        />
      ) : data.items.length === 0 ? (
        <StateBlock
          code="NO RECORDS"
          text="No alerts for the current filters. Clean scans raise none."
        />
      ) : (
        <div className="tablewrap">
          <table className="dt">
            <thead>
              <tr>
                <th>ALERT</th><th>SEVERITY</th>
                <th>CATEGORY</th><th>STATUS</th><th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((alert) => (
                <tr key={alert.alert_id}>
                  <td>
                    <div className="a-title">{alert.title}</div>
                    <div className="a-desc">{alert.description}</div>
                    <div className="a-meta">
                      {alert.file_path && (
                        <span className="a-path" title={alert.file_path}>
                          {alert.file_path}
                        </span>
                      )}
                      <span>{`SCAN #${pad2(alert.scan_id)}`}</span>
                      <span>{fmtTime(alert.timestamp)}</span>
                    </div>
                  </td>
                  <td><SeverityTag severity={alert.severity} /></td>
                  <td className="t-src">{alert.category}</td>
                  <td><StatusTag status={alert.status} /></td>
                  <td>
                    <div className="a-actions">
                      {alert.status === 'unread' && (
                        <button
                          type="button"
                          className="btn-mini"
                          disabled={busyId === alert.alert_id}
                          onClick={() => changeStatus(alert.alert_id, 'read')}
                        >
                          MARK READ
                        </button>
                      )}
                      {alert.status !== 'dismissed' && (
                        <button
                          type="button"
                          className="btn-mini"
                          disabled={busyId === alert.alert_id}
                          onClick={() => changeStatus(alert.alert_id, 'dismissed')}
                        >
                          DISMISS
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {data && (
        <Pagination
          total={data.total}
          limit={limit}
          offset={offset}
          onPage={setOffset}
          onPageSize={(size) => { setLimit(size); setOffset(0) }}
        />
      )}
    </section>
  )
}
