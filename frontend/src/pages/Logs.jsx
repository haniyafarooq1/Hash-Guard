// Activity log page: sticky rail with the event vocabulary, a filter
// strip and the full hairline event register. Every row links to the
// report of the scan that produced it.

import React, { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, EVENT_TYPES, SEVERITIES, SOURCES } from '../api.js'
import {
  ErrorStrip, Field, Pagination, SectionHead, SeverityTag, StateBlock,
  fmtTime, pad2,
} from '../components/kit.jsx'

const EMPTY_FILTERS = {
  event_type: '',
  severity: '',
  scan_id: '',
  start_date: '',
  end_date: '',
}

export default function Logs() {
  const [filters, setFilters] = useState(EMPTY_FILTERS)
  const [applied, setApplied] = useState(EMPTY_FILTERS)
  const [limit, setLimit] = useState(20)
  const [offset, setOffset] = useState(0)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api.getActivityLogs({ ...applied, limit, offset })
      .then((page) => {
        setData(page)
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

  return (
    <section className="module module--first">
      <div className="railsplit">
        <div className="rail">
          <SectionHead
            index="01"
            code="LOG.01 // ACTIVITY LOG"
            title="EVENT REGISTER"
          />
          <p className="rail-copy">
            Timestamped record of every scan and file event — modifications,
            additions, deletions, renames, suspicious findings and stage
            failures. Each row links to the report of its scan.
          </p>
          <div className="vocab">
            <div className="vocab-head tag">EVENT VOCABULARY</div>
            {EVENT_TYPES.map((type, i) => (
              <div className="vocab-row" key={type}>
                <span className="vocab-id">{`E${pad2(i + 1)}`}</span>
                <span>{type}</span>
              </div>
            ))}
          </div>
          <div className="vocab">
            <div className="vocab-head tag">EVENT SOURCES</div>
            {SOURCES.map((source, i) => (
              <div className="vocab-row" key={source}>
                <span className="vocab-id">{`S${pad2(i + 1)}`}</span>
                <span>{source}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rail-main">
          <ErrorStrip message={error} />

          <form className="filterbar" onSubmit={applyFilters}>
            <Field id="f-type" label="Event type">
              <select
                id="f-type"
                className="input"
                value={filters.event_type}
                onChange={(e) => updateFilter('event_type', e.target.value)}
              >
                <option value="">ALL</option>
                {EVENT_TYPES.map((type) => (
                  <option key={type} value={type}>{type}</option>
                ))}
              </select>
            </Field>
            <Field id="f-severity" label="Severity">
              <select
                id="f-severity"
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
            <Field id="f-scan" label="Scan ID">
              <input
                id="f-scan"
                className="input"
                type="number"
                min="1"
                placeholder="ALL"
                value={filters.scan_id}
                onChange={(e) => updateFilter('scan_id', e.target.value)}
              />
            </Field>
            <Field id="f-start" label="From date">
              <input
                id="f-start"
                className="input"
                type="date"
                value={filters.start_date}
                onChange={(e) => updateFilter('start_date', e.target.value)}
              />
            </Field>
            <Field id="f-end" label="To date">
              <input
                id="f-end"
                className="input"
                type="date"
                value={filters.end_date}
                onChange={(e) => updateFilter('end_date', e.target.value)}
              />
            </Field>
            <div className="filter-actions">
              <button className="btn btn-secondary btn--sm" type="submit">
                APPLY
              </button>
              <button className="btn-mini" type="button" onClick={resetFilters}>
                RESET
              </button>
            </div>
          </form>

          {!data ? (
            <StateBlock
              code="ACQUIRING DATA"
              text="Reading the activity log from the API."
            />
          ) : data.items.length === 0 ? (
            <StateBlock
              code="NO RECORDS"
              text="No activity events recorded for the current filters."
            />
          ) : (
            <div className="tablewrap">
              <table className="dt">
                <thead>
                  <tr>
                    <th>TIME</th><th>SCAN</th><th>EVENT TYPE</th>
                    <th>FILE PATH</th><th>DESCRIPTION</th>
                    <th>SEVERITY</th><th>SOURCE</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((event) => (
                    <tr key={event.event_id}>
                      <td className="t-time">{fmtTime(event.timestamp)}</td>
                      <td>
                        {event.scan_id != null ? (
                          <Link className="t-link" to={`/reports/${event.scan_id}`}>
                            {`#${pad2(event.scan_id)}`}
                          </Link>
                        ) : '—'}
                      </td>
                      <td className="t-type">{event.event_type}</td>
                      <td>
                        <span className="t-dir" title={event.file_path || ''}>
                          {event.file_path || '—'}
                        </span>
                      </td>
                      <td className="t-desc">{event.description}</td>
                      <td><SeverityTag severity={event.severity} /></td>
                      <td className="t-src">{event.source}</td>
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
        </div>
      </div>
    </section>
  )
}
