// Report detail: command header with exports, the overall verdict,
// the status readout band, the integrity delta with full hash tables,
// the suspicious-file and alert registers, and the error table.

import React, { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api } from '../api.js'
import {
  AssessmentTag, ErrorStrip, Metric, SectionHead, SeverityTag, StateBlock,
  fmtTime, hashShort, pad2, pad3, stageTone, StatusTag,
} from '../components/kit.jsx'

function FindingTable({ headers, rows }) {
  if (!rows || rows.length === 0) {
    return <div className="split-empty">NONE REPORTED</div>
  }
  return (
    <div className="tablewrap">
      <table className="dt">
        <thead>
          <tr>{headers.map((header) => <th key={header}>{header}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index}>
              {row.map((cell, cellIndex) => <td key={cellIndex}>{cell}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default function ReportDetail() {
  const { scanId } = useParams()
  const [report, setReport] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    api.getReport(scanId)
      .then((result) => {
        setReport(result)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [scanId])

  if (error) {
    return (
      <section className="module module--cmd">
        <div className="cmdhead">
          <div>
            <Link className="backlink" to="/reports">
              <span className="row-arrow">←</span> REPORT REGISTER
            </Link>
            <h1 className="h-page">{`SCAN #${pad2(scanId)} — SECURITY REPORT.`}</h1>
          </div>
        </div>
        <div className="sectiongap" />
        <ErrorStrip message={error} />
        <StateBlock
          code="NO SNAPSHOT"
          text="This scan has no stored report snapshot."
        />
      </section>
    )
  }

  if (!report) {
    return (
      <section className="module module--cmd">
        <StateBlock
          code="ACQUIRING DATA"
          text="Reading the report snapshot from the API."
        />
      </section>
    )
  }

  const info = report.scan_info || {}
  const integrity = report.integrity_details || {}
  const integritySummary = report.integrity_summary || {}
  const suspiciousSummary = report.suspicious_summary || {}
  const assessment = report.overall_assessment || {}
  const suspicious = report.suspicious_details || []
  const alerts = report.alerts || []
  const errors = report.errors || []

  return (
    <>
      {/* RPT.02 - command header, 8/4 split with exports */}
      <section className="module module--cmd">
        <div className="cmdhead">
          <div>
            <Link className="backlink" to="/reports">
              <span className="row-arrow">←</span> REPORT REGISTER
            </Link>
            <h1 className="h-page">
              {`SCAN #${pad2(report.scan_id)} — SECURITY REPORT.`}
            </h1>
            <div className="cmdhead-meta">
              {`GENERATED ${fmtTime(report.generated_at)} · REPORT #${pad3(report.report_id)} · SNAPSHOT`}
            </div>
          </div>
          <div className="cmdhead-actions">
            <a
              className="btn btn-primary"
              href={api.reportExportUrl(report.scan_id, 'json')}
              download
            >
              EXPORT JSON
            </a>
            <a
              className="btn btn-secondary"
              href={api.reportExportUrl(report.scan_id, 'pdf')}
              download
            >
              EXPORT PDF
            </a>
          </div>
        </div>
      </section>

      {/* RPT.03 - verdict strip */}
      <section className="module module--flush">
        <div className="verdict">
          <div className="verdict-label">
            <span className="tag">RPT.03 // OVERALL ASSESSMENT</span>
          </div>
          <div className="verdict-body">
            <AssessmentTag status={assessment.status || info.overall_status} />
            <p>{assessment.summary || 'No assessment summary stored for this scan.'}</p>
          </div>
        </div>
      </section>

      {/* RPT.04 - status readout band, 4-column grid */}
      <section className="module module--flush">
        <div className="bandhead">
          <span className="tag">RPT.04 // STATUS READOUT</span>
          <span className="tag">SCAN STAGES</span>
        </div>
        <div className="telegrid">
          <Metric
            label="INTEGRITY CHECK"
            value={String(info.integrity_status || 'NOT RUN').replace(/_/g, ' ')}
            tone={stageTone(info.integrity_status)}
          />
          <Metric
            label="SUSPICIOUS DETECTION"
            value={String(info.suspicious_status || 'NOT RUN').replace(/_/g, ' ')}
            tone={stageTone(info.suspicious_status)}
          />
          <Metric
            label="BASELINE"
            value={String(info.baseline_status || 'NOT CHECKED').replace(/_/g, ' ')}
            tone={stageTone(info.baseline_status)}
          />
          <Metric
            label="ALERTS RAISED"
            value={pad3(alerts.length)}
            sub={`SUSPICIOUS FILES ${pad2(suspiciousSummary.suspicious_files ?? 0)} · ERRORS ${pad2(integritySummary.errors ?? 0)}`}
          />
        </div>
      </section>

      {/* RPT.05 - integrity delta, sticky 30/70 */}
      <section className="module module--major">
        <div className="railsplit">
          <div className="rail">
            <SectionHead
              index="05"
              code="RPT.05 // INTEGRITY DELTA"
              title="FILE DELTAS"
            />
            <p className="rail-copy">
              Every difference against the signed baseline, with the hashes
              that prove it.
            </p>
            <div className="dlist">
              <div className="dlist-head tag">DELTAS</div>
              <div className="dlist-row">
                <span className="tag">MODIFIED</span>
                <span className={`dlist-value${integritySummary.modified > 0 ? ' dlist-value--warn' : ''}`}>
                  {pad2(integritySummary.modified ?? 0)}
                </span>
              </div>
              <div className="dlist-row">
                <span className="tag">ADDED</span>
                <span className="dlist-value">
                  {pad2(integritySummary.added ?? 0)}
                </span>
              </div>
              <div className="dlist-row">
                <span className="tag">DELETED</span>
                <span className={`dlist-value${integritySummary.deleted > 0 ? ' dlist-value--crit' : ''}`}>
                  {pad2(integritySummary.deleted ?? 0)}
                </span>
              </div>
              <div className="dlist-row">
                <span className="tag">RENAMED</span>
                <span className="dlist-value">
                  {pad2(integritySummary.renamed ?? 0)}
                </span>
              </div>
              <div className="dlist-row">
                <span className="tag">ERRORS</span>
                <span className={`dlist-value${integritySummary.errors > 0 ? ' dlist-value--crit' : ''}`}>
                  {pad2(integritySummary.errors ?? 0)}
                </span>
              </div>
            </div>
          </div>
          <div className="rail-main">
            <div className="findings">
              <div className="finding">
                <div className="finding-head">
                  <span className="finding-title">MODIFIED FILES</span>
                  <span className="tag">{pad2((integrity.modified || []).length)}</span>
                </div>
                <FindingTable
                  headers={['RELATIVE PATH', 'BASELINE SHA-256', 'CURRENT SHA-256']}
                  rows={(integrity.modified || []).map((item) => [
                    <span className="t-path" title={item.path}>{item.path}</span>,
                    <span className="t-hash" title={item.baseline_hash}>{hashShort(item.baseline_hash, 16)}</span>,
                    <span className="t-hash" title={item.current_hash}>{hashShort(item.current_hash, 16)}</span>,
                  ])}
                />
              </div>
              <div className="finding">
                <div className="finding-head">
                  <span className="finding-title">ADDED FILES</span>
                  <span className="tag">{pad2((integrity.added || []).length)}</span>
                </div>
                <FindingTable
                  headers={['RELATIVE PATH', 'CURRENT SHA-256']}
                  rows={(integrity.added || []).map((item) => [
                    <span className="t-path" title={item.path}>{item.path}</span>,
                    <span className="t-hash" title={item.current_hash}>{hashShort(item.current_hash, 16)}</span>,
                  ])}
                />
              </div>
              <div className="finding">
                <div className="finding-head">
                  <span className="finding-title">DELETED FILES</span>
                  <span className="tag">{pad2((integrity.deleted || []).length)}</span>
                </div>
                <FindingTable
                  headers={['RELATIVE PATH', 'PREVIOUS SHA-256']}
                  rows={(integrity.deleted || []).map((item) => [
                    <span className="t-path" title={item.path}>{item.path}</span>,
                    <span className="t-hash" title={item.baseline_hash}>{hashShort(item.baseline_hash, 16)}</span>,
                  ])}
                />
              </div>
              <div className="finding">
                <div className="finding-head">
                  <span className="finding-title">RENAMED FILES</span>
                  <span className="tag">{pad2((integrity.renamed || []).length)}</span>
                </div>
                <FindingTable
                  headers={['PREVIOUS PATH', 'NEW PATH', 'SHA-256']}
                  rows={(integrity.renamed || []).map((item) => [
                    <span className="t-path" title={item.old_path}>{item.old_path}</span>,
                    <span className="t-path" title={item.new_path}>{item.new_path}</span>,
                    <span className="t-hash" title={item.sha256}>{hashShort(item.sha256, 16)}</span>,
                  ])}
                />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* RPT.06 + RPT.07 - two-column hairline split */}
      <section className="module module--major">
        <div className="split2">
          <div className="splitcol">
            <div className="colhead">
              <span className="tag">RPT.06 // SUSPICIOUS FILES</span>
              <span className="tag">{pad2(suspicious.length)}</span>
            </div>
            {suspicious.length === 0 ? (
              <div className="split-empty">NONE REPORTED</div>
            ) : suspicious.map((item, index) => (
              <div className="susp" key={index}>
                <div className="susp-top">
                  <span className="susp-path">{item.path}</span>
                  {item.extension && <span className="statag">{item.extension}</span>}
                  <SeverityTag severity={item.severity} />
                </div>
                <ul className="susp-reasons">
                  {(item.reasons || []).map((reason, reasonIndex) => (
                    <li key={reasonIndex}>{reason}</li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          <div className="splitcol">
            <div className="colhead">
              <span className="tag">RPT.07 // ALERT REGISTER</span>
              <span className="tag">{pad2(alerts.length)}</span>
            </div>
            {alerts.length === 0 ? (
              <div className="split-empty">NONE RAISED</div>
            ) : alerts.map((alert, index) => (
              <div className="ar-row" key={index}>
                <SeverityTag severity={alert.severity} />
                <div className="ar-main">
                  <div className="ar-title">{alert.title}</div>
                  <div className="ar-sub">
                    {`${alert.category} · ${alert.status}`}
                    {alert.file_path ? ` · ${alert.file_path}` : ''}
                  </div>
                </div>
                <StatusTag status={alert.status} />
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* RPT.08 - errors table */}
      <section className="module module--major">
        <SectionHead
          index="08"
          code="RPT.08 // ERRORS"
          title="STAGE & PATH ERRORS"
        />
        {errors.length === 0 ? (
          <StateBlock
            code="NONE REPORTED"
            text="No stage or path errors were recorded for this scan."
          />
        ) : (
          <div className="tablewrap tablewrap--solo">
            <table className="dt">
              <thead>
                <tr><th>SOURCE</th><th>AFFECTED PATH</th><th>MESSAGE</th></tr>
              </thead>
              <tbody>
                {errors.map((item, index) => (
                  <tr key={index}>
                    <td className="t-src">{item.source}</td>
                    <td><span className="t-path">{item.path || '—'}</span></td>
                    <td className="t-desc">{item.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
