// Overview: system readout hero, telemetry band, baseline/scan control
// and the recent scan ledger. This page is the operating surface - it
// produces the data the log, alert and report pages display.

import React, { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import {
  AssessmentTag, ErrorStrip, Field, Led, Metric, RegMark, SectionHead,
  StateBlock, fmtTime, pad2, pad3,
} from '../components/kit.jsx'

export default function Overview({ onScanComplete }) {
  const [scans, setScans] = useState(null)
  const [summary, setSummary] = useState(null)
  const [health, setHealth] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const [baselineForm, setBaselineForm] = useState({
    directory: '',
    baselineFile: 'baseline.json',
  })
  const [scanForm, setScanForm] = useState({
    directory: '',
    baselineFile: 'baseline.json',
  })
  const [overwrite, setOverwrite] = useState(false)
  const [feedback, setFeedback] = useState(null)

  const load = useCallback(() => {
    Promise.all([api.getScans({ limit: 5 }), api.getAlertsSummary()])
      .then(([page, alertSummary]) => {
        setScans(page)
        setSummary(alertSummary)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  // Backend link check for the system readout.
  useEffect(() => {
    let alive = true
    const ping = () => {
      api.getHealth()
        .then(() => { if (alive) setHealth('online') })
        .catch(() => { if (alive) setHealth('offline') })
    }
    ping()
    const timer = setInterval(ping, 30000)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [])

  async function handleCreateBaseline(event) {
    event.preventDefault()
    setBusy(true)
    setFeedback(null)
    try {
      const result = await api.createBaseline(
        baselineForm.directory, baselineForm.baselineFile, overwrite
      )
      setFeedback(result.success
        ? {
          tone: 'ok',
          code: 'OK',
          message: `BASELINE SIGNED — ${result.directory} → ${result.baseline_file}`,
        }
        : {
          tone: 'error',
          code: 'ERR',
          message: 'BASELINE NOT CREATED — check the directory path and file access.',
        })
    } catch (err) {
      setFeedback({ tone: 'error', code: 'ERR', message: err.message })
    } finally {
      setBusy(false)
    }
  }

  async function handleRunScan(event) {
    event.preventDefault()
    setBusy(true)
    setFeedback(null)
    try {
      const result = await api.runScan(scanForm.directory, scanForm.baselineFile)
      const tone = result.overall_status === 'clean' ? 'ok' : 'warn'
      setFeedback({
        tone,
        code: tone === 'ok' ? 'OK' : 'WARN',
        message: (
          `SCAN #${pad2(result.scan_id)} RECORDED — `
          + `ASSESSMENT: ${String(result.overall_status).replace(/_/g, ' ')} · `
          + `ALERTS ${pad2(result.alerts_generated)} · `
          + `REPORT #${pad2(result.report_id ?? 0)}`
        ),
      })
      load()
      onScanComplete && onScanComplete()
    } catch (err) {
      setFeedback({ tone: 'error', code: 'ERR', message: err.message })
    } finally {
      setBusy(false)
    }
  }

  const latest = scans && scans.items[0]
  const delta = latest ? (latest.integrity_summary || {}) : {}
  const deltaTotal = latest
    ? (delta.modified ?? 0) + (delta.added ?? 0) + (delta.deleted ?? 0) + (delta.renamed ?? 0)
    : null
  const critical = summary && (summary.by_severity?.critical ?? 0)

  return (
    <>
      {/* OV.01 - hero, 7/5 split */}
      <section className="module module--first module--flush">
        <div className="hero">
          <div className="hero-left">
            <div className="hero-tag tag">SYS.01 // SYSTEM OVERVIEW</div>
            <h1 className="display">FILE INTEGRITY MONITOR.</h1>
            <p className="hero-brief">
              Hash Guard fingerprints a monitored directory into a signed
              SHA-256 baseline, verifies every later state against it, and
              records each delta — modified, added, deleted, renamed — in a
              queryable audit log with alerts and per-scan reports.
            </p>
            <div className="cta-row">
              <a className="btn btn-primary" href="#operations">RUN SCAN</a>
              <Link className="btn btn-secondary" to="/reports">VIEW REPORTS</Link>
            </div>
          </div>
          <div className="hero-right">
            <div className="readout">
              <div className="readout-head">
                <span className="tag">SYSTEM READOUT</span>
                <span className="tag">REV 2.0</span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">MONITOR</span>
                <span className="readout-value">HASH GUARD · FIM</span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">BACKEND LINK</span>
                <span className="readout-value">
                  <Led
                    tone={health === 'online' ? 'ok' : health === 'offline' ? 'crit' : 'off'}
                    blink={health === 'offline'}
                  />
                  {health === 'online' ? 'ONLINE — API V1' : health === 'offline' ? 'OFFLINE' : 'CHECKING'}
                </span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">SCAN LEDGER</span>
                <span className="readout-value">
                  {scans ? `${pad3(scans.total)} RECORDED` : '—'}
                </span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">LAST SCAN</span>
                <span className="readout-value">
                  {latest
                    ? `#${pad2(latest.scan_id)} · ${fmtTime(latest.scan_time)}`
                    : 'NONE RECORDED'}
                </span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">ASSESSMENT</span>
                <span className="readout-value">
                  {latest ? <AssessmentTag status={latest.overall_status} /> : '—'}
                </span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">UNREAD ALERTS</span>
                <span className="readout-value">
                  <Led tone={summary && summary.unread > 0 ? 'crit' : 'ok'} />
                  {summary ? pad3(summary.unread) : '—'}
                </span>
              </div>
              <div className="readout-row">
                <span className="readout-label tag">STORAGE</span>
                <span className="readout-value">SQLITE · HASHGUARD.DB</span>
              </div>
            </div>
          </div>
          <RegMark style={{ left: '58.333%', top: 0 }} />
        </div>
      </section>

      {/* OV.02 - telemetry band, 4-column hairline grid */}
      <section className="module module--flush">
        <div className="bandhead">
          <span className="tag">OV.02 // TELEMETRY</span>
          <span className="tag">READOUT BAND</span>
        </div>
        <div className="telegrid">
          <Metric
            label="SCANS RECORDED"
            value={scans ? pad3(scans.total) : '—'}
          />
          <Metric
            label="UNREAD ALERTS"
            value={summary ? pad3(summary.unread) : '—'}
            tone={summary && summary.unread > 0 ? 'alert' : ''}
          />
          <Metric
            label="CRITICAL ALERTS"
            value={summary ? pad3(critical) : '—'}
            tone={critical > 0 ? 'alert' : ''}
          />
          <Metric
            label="LAST SCAN DELTA"
            value={latest ? pad3(deltaTotal) : '—'}
            sub={latest
              ? `M${pad2(delta.modified)} A${pad2(delta.added)} D${pad2(delta.deleted)} R${pad2(delta.renamed)}`
              : 'NO SCAN DATA'}
          />
        </div>
      </section>

      {/* OV.03 - operations, sticky 30/70 */}
      <section className="module module--major" id="operations">
        <div className="railsplit">
          <div className="rail">
            <SectionHead
              index="03"
              code="OV.03 // OPERATIONS"
              title="BASELINE & SCAN CONTROL"
            />
            <p className="rail-copy">
              Monitoring operates on a signed baseline. Create the baseline
              first, then run scans against it — every attempt is recorded,
              including failed ones.
            </p>
            <div className="rail-note">
              PATH SCOPE — the API accepts only directories inside its
              allow-list (HASHGUARD_ALLOWED_ROOTS). An existing baseline is
              replaced only when explicitly requested.
            </div>
            <div className="rail-note">
              SCAN PIPELINE — integrity check, suspicious detection, log,
              alerts, report. Stages are isolated: a late failure never
              destroys earlier results, and a failed stage can never
              produce a clean assessment.
            </div>
          </div>
          <div className="rail-main">
            <div className="formgrid">
              <form className="formpanel" onSubmit={handleCreateBaseline}>
                <div className="formpanel-head">
                  <span className="formpanel-id">FORM A</span>
                  <span className="tag">CREATE BASELINE</span>
                </div>
                <Field id="baseline-dir" label="Monitored directory">
                  <input
                    id="baseline-dir"
                    className="input"
                    required
                    placeholder="/path/to/monitored_directory"
                    value={baselineForm.directory}
                    onChange={(e) => setBaselineForm(
                      { ...baselineForm, directory: e.target.value }
                    )}
                  />
                </Field>
                <Field id="baseline-file" label="Baseline file (.json)">
                  <input
                    id="baseline-file"
                    className="input"
                    placeholder="baseline.json"
                    value={baselineForm.baselineFile}
                    onChange={(e) => setBaselineForm(
                      { ...baselineForm, baselineFile: e.target.value }
                    )}
                  />
                </Field>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={overwrite}
                    onChange={(e) => setOverwrite(e.target.checked)}
                  />
                  <span className="check-box" aria-hidden="true" />
                  <span>REPLACE EXISTING BASELINE</span>
                </label>
                <button className="btn btn-primary" type="submit" disabled={busy}>
                  {busy ? 'WORKING…' : 'CREATE BASELINE'}
                </button>
              </form>

              <form className="formpanel" onSubmit={handleRunScan}>
                <div className="formpanel-head">
                  <span className="formpanel-id">FORM B</span>
                  <span className="tag">RUN SCAN</span>
                </div>
                <Field id="scan-dir" label="Monitored directory">
                  <input
                    id="scan-dir"
                    className="input"
                    required
                    placeholder="/path/to/monitored_directory"
                    value={scanForm.directory}
                    onChange={(e) => setScanForm(
                      { ...scanForm, directory: e.target.value }
                    )}
                  />
                </Field>
                <Field id="scan-baseline" label="Baseline file (.json)">
                  <input
                    id="scan-baseline"
                    className="input"
                    placeholder="baseline.json"
                    value={scanForm.baselineFile}
                    onChange={(e) => setScanForm(
                      { ...scanForm, baselineFile: e.target.value }
                    )}
                  />
                </Field>
                <button className="btn btn-primary" type="submit" disabled={busy}>
                  {busy ? 'SCANNING…' : 'RUN SCAN'}
                </button>
              </form>
            </div>
            {feedback && (
              <div
                className={`feedback feedback--${feedback.tone}`}
                role="status"
              >
                <span className="feedback-code">{feedback.code}</span>
                {feedback.message}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* OV.04 - scan ledger, full-width numbered matrix */}
      <section className="module module--major">
        <SectionHead
          index="04"
          code="OV.04 // SCAN LEDGER"
          title="RECENT SCAN ATTEMPTS"
          side={(
            <Link className="t-link" to="/reports">
              FULL REGISTER <span className="row-arrow">→</span>
            </Link>
          )}
        />
        <ErrorStrip message={error} />
        {!scans ? (
          <StateBlock
            code="ACQUIRING DATA"
            text="Reading the scan ledger from the API."
          />
        ) : scans.items.length === 0 ? (
          <StateBlock
            code="NO RECORDS"
            text="No scan attempts recorded. Create a baseline and run the first scan above."
          />
        ) : (
          <div className="matrixwrap">
            <div className="matrix">
              <div className="matrix-head">
                <span>NO</span><span>SCAN</span><span>TIME</span>
                <span>DIRECTORY</span><span>DELTA M A D R</span>
                <span>ALERTS</span><span>ASSESSMENT</span><span />
              </div>
              {scans.items.map((scan, i) => {
                const d = scan.integrity_summary || {}
                return (
                  <div className="matrix-row" key={scan.scan_id}>
                    <span className="mx mx-index">{pad2(i + 1)}</span>
                    <span className="mx">
                      <Link className="mx-link" to={`/reports/${scan.scan_id}`}>
                        {`#${pad2(scan.scan_id)}`}
                      </Link>
                    </span>
                    <span className="mx mx-time">{fmtTime(scan.scan_time)}</span>
                    <span className="mx mx-dir" title={scan.directory}>
                      {scan.directory}
                    </span>
                    <span className="mx mx-delta">
                      M<b>{pad2(d.modified ?? 0)}</b>{' '}
                      A<b>{pad2(d.added ?? 0)}</b>{' '}
                      D<b>{pad2(d.deleted ?? 0)}</b>{' '}
                      R<b>{pad2(d.renamed ?? 0)}</b>
                    </span>
                    <span className="mx mx-count">{pad2(scan.alert_count ?? 0)}</span>
                    <span className="mx">
                      <AssessmentTag status={scan.overall_status} />
                    </span>
                    <span className="mx">
                      <Link
                        className="mx-link"
                        to={`/reports/${scan.scan_id}`}
                        aria-label={`Open report of scan ${scan.scan_id}`}
                      >
                        <span className="row-arrow">→</span>
                      </Link>
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </section>
    </>
  )
}
