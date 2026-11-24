// Shared interface primitives (frontend/src/components/kit.jsx)
//
// Small, structural building blocks used by every page: status hardware
// (square LEDs + monospaced tags), section heads with index chips,
// telemetry cells, form fields, pagers and state blocks. Presentation
// only - all data handling stays in the pages.

import React from 'react'

/* --- formatting helpers ------------------------------------------------- */

export function fmtTime(iso) {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return String(iso)
  const p = (n) => String(n).padStart(2, '0')
  return (
    `${date.getFullYear()}-${p(date.getMonth() + 1)}-${p(date.getDate())} `
    + `${p(date.getHours())}:${p(date.getMinutes())}:${p(date.getSeconds())}`
  )
}

export const pad2 = (n) => String(n ?? 0).padStart(2, '0')
export const pad3 = (n) => String(n ?? 0).padStart(3, '0')

export function hashShort(value, keep = 12) {
  if (!value) return '—'
  const text = String(value)
  return text.length <= keep ? text : `${text.slice(0, keep)}…`
}

/* --- status hardware ---------------------------------------------------- */

export function Led({ tone = 'off', blink = false, label }) {
  return (
    <span
      className={`led led--${tone}${blink ? ' led--blink' : ''}`}
      role="img"
      aria-label={label || `${tone} indicator`}
    />
  )
}

const SEVERITY_TONE = {
  critical: 'crit',
  high: 'warn',
  medium: 'ink',
  low: 'off',
  info: 'off',
}

export function SeverityTag({ severity }) {
  const key = String(severity || 'info').toLowerCase()
  const tone = SEVERITY_TONE[key] || 'off'
  return (
    <span className={`statag statag--${tone}`}>
      <Led tone={tone} blink={tone === 'crit'} />
      {key}
    </span>
  )
}

const ASSESSMENT_TONE = {
  clean: 'ok',
  findings_detected: 'warn',
  completed_with_errors: 'warn',
  incomplete: 'crit',
  baseline_unavailable: 'crit',
  invalid_directory: 'crit',
}

export function AssessmentTag({ status }) {
  const key = String(status || 'unknown')
  const tone = ASSESSMENT_TONE[key] || 'warn'
  return (
    <span className={`statag statag--${tone}`}>
      <Led tone={tone} blink={tone === 'crit'} />
      {key.replace(/_/g, ' ')}
    </span>
  )
}

const STAGE_TONE = {
  success: 'ok',
  clean: 'ok',
  verified: 'ok',
  completed_with_errors: 'warn',
  findings_detected: 'warn',
  not_checked: 'off',
  failed: 'crit',
  incomplete: 'crit',
  baseline_unavailable: 'crit',
  invalid_directory: 'crit',
  unavailable_or_unverified: 'crit',
}

export function stageTone(status) {
  return STAGE_TONE[String(status || '')] || 'warn'
}

const STATUS_TONE = { unread: 'warn', read: 'off', dismissed: 'off' }

export function StatusTag({ status }) {
  const key = String(status || '—')
  const tone = STATUS_TONE[key] || 'off'
  return (
    <span className={`statag statag--${tone}`}>
      <Led tone={tone} />
      {key}
    </span>
  )
}

/* --- structure ----------------------------------------------------------- */

export function SectionHead({ index, code, title, side }) {
  return (
    <div className="sechead">
      <div className="sechead-index" aria-hidden="true">{index}</div>
      <div className="sechead-main">
        <div className="sechead-code tag">{code}</div>
        <h2 className="h-section">{title}</h2>
      </div>
      {side ? <div className="sechead-side">{side}</div> : null}
    </div>
  )
}

export function RegMark({ style }) {
  return (
    <span className="regmark" style={style} aria-hidden="true">+</span>
  )
}

export function Field({ id, label, children }) {
  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>{label}</label>
      {children}
    </div>
  )
}

export function Metric({ label, value, sub, tone }) {
  return (
    <div className={`telecell${tone ? ` telecell--${tone}` : ''}`}>
      <span className="tag">{label}</span>
      <span className="telecell-value">{value}</span>
      {sub ? <span className="telecell-sub">{sub}</span> : null}
    </div>
  )
}

/* --- states --------------------------------------------------------------- */

export function StateBlock({ code, text }) {
  return (
    <div className="stateblock">
      <div className="stateblock-code">{code}</div>
      <p className="stateblock-text">{text}</p>
    </div>
  )
}

export function ErrorStrip({ message }) {
  if (!message) return null
  return (
    <div className="errstrip" role="alert">
      <span className="errstrip-code">LINK ERROR</span>
      {message}
    </div>
  )
}

/* --- pager ----------------------------------------------------------------- */

export function Pagination({ total, limit, offset, onPage, onPageSize }) {
  const safeLimit = Math.max(limit, 1)
  const page = Math.floor(offset / safeLimit) + 1
  const pages = Math.max(Math.ceil(total / safeLimit), 1)
  const from = total === 0 ? 0 : offset + 1
  const to = Math.min(offset + limit, total)

  return (
    <div className="pager">
      <span>
        {`RECORDS ${pad3(from)}–${pad3(to)} / ${pad3(total)} · PAGE ${pad2(page)}/${pad2(pages)}`}
      </span>
      <span className="pager-actions">
        <button
          type="button"
          className="pager-btn"
          disabled={page <= 1}
          onClick={() => onPage((page - 2) * safeLimit)}
        >
          PREV
        </button>
        <button
          type="button"
          className="pager-btn"
          disabled={page >= pages}
          onClick={() => onPage(page * safeLimit)}
        >
          NEXT
        </button>
        <label className="pager-size">
          {'SIZE'}
          <select
            className="input input--mini"
            value={limit}
            onChange={(event) => onPageSize(Number(event.target.value))}
          >
            {[20, 50, 100].map((size) => (
              <option key={size} value={size}>{size}</option>
            ))}
          </select>
        </label>
      </span>
    </div>
  )
}
