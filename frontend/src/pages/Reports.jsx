// Report register: 8/4 header with the snapshot readout, then the
// full-width numbered matrix of stored report snapshots. Every scan
// attempt has a snapshot - including failed scans.

import React, { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api.js'
import {
  AssessmentTag, ErrorStrip, Pagination, StateBlock, fmtTime, pad2, pad3,
} from '../components/kit.jsx'

export default function Reports() {
  const [limit, setLimit] = useState(20)
  const [offset, setOffset] = useState(0)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api.getScans({ limit, offset })
      .then((page) => {
        setData(page)
        setError('')
      })
      .catch((err) => setError(err.message))
  }, [limit, offset])

  useEffect(load, [load])

  const newest = data && data.items[0]
  const oldest = data && data.items[data.items.length - 1]

  return (
    <section className="module module--first">
      {/* RPT.01 - header, 8/4 split */}
      <div className="pagesplit">
        <div>
          <div className="page-tag tag">RPT.01 // REPORT REGISTER</div>
          <h1 className="h-page">REPORT REGISTER.</h1>
          <p className="lede">
            One snapshot per scan attempt — including failed scans. Open a
            report for the full section breakdown, or export it as JSON or
            PDF.
          </p>
        </div>
        <div className="readout">
          <div className="readout-head">
            <span className="tag">SNAPSHOTS</span>
            <span className="tag">STORED</span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">COUNT</span>
            <span className="readout-value">
              {data ? `${pad3(data.total)} STORED` : '—'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">NEWEST</span>
            <span className="readout-value">
              {newest ? `#${pad2(newest.scan_id)} · ${fmtTime(newest.scan_time)}` : 'NONE'}
            </span>
          </div>
          <div className="readout-row">
            <span className="readout-label tag">OLDEST SHOWN</span>
            <span className="readout-value">
              {oldest ? `#${pad2(oldest.scan_id)} · ${fmtTime(oldest.scan_time)}` : 'NONE'}
            </span>
          </div>
        </div>
      </div>

      <div className="sectiongap" />

      <ErrorStrip message={error} />

      {/* RPT.02 - snapshot matrix */}
      {!data ? (
        <StateBlock
          code="ACQUIRING DATA"
          text="Reading the report register from the API."
        />
      ) : data.items.length === 0 ? (
        <StateBlock
          code="NO RECORDS"
          text="No scan attempts recorded yet. Run a scan from the overview to generate the first snapshot."
        />
      ) : (
        <div className="matrixwrap">
          <div className="matrix matrix--reports">
            <div className="matrix-head">
              <span>NO</span><span>SCAN</span><span>TIME</span>
              <span>DIRECTORY</span><span>DELTA M A D R</span>
              <span>SUSPICIOUS</span><span>ALERTS</span><span>ERRORS</span>
              <span>ASSESSMENT</span><span />
            </div>
            {data.items.map((scan, i) => {
              const d = scan.integrity_summary || {}
              const suspicious = scan.suspicious_summary?.suspicious_files ?? 0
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
                  <span className={`mx mx-count${suspicious > 0 ? ' mx-count--warn' : ''}`}>
                    {pad2(suspicious)}
                  </span>
                  <span className="mx mx-count">{pad2(scan.alert_count ?? 0)}</span>
                  <span className={`mx mx-count${scan.error_count > 0 ? ' mx-count--crit' : ''}`}>
                    {pad2(scan.error_count ?? 0)}
                  </span>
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
