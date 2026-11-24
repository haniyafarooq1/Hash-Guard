// API service (frontend/src/api.js)
//
// Single place where the frontend talks to the FastAPI backend.
// The frontend consumes the API only - it never implements any
// logging, alert or reporting logic itself (TRD sections 8 / 9).

const API_BASE = import.meta.env.VITE_API_BASE || '/api'

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!response.ok) {
    let detail = `Request failed (${response.status})`
    try {
      const body = await response.json()
      if (body && body.detail) {
        detail = typeof body.detail === 'string'
          ? body.detail
          : JSON.stringify(body.detail)
      }
    } catch {
      /* response had no JSON body */
    }
    throw new Error(detail)
  }
  return response.json()
}

function buildQuery(params = {}) {
  const search = new URLSearchParams()
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      search.append(key, value)
    }
  })
  const query = search.toString()
  return query ? `?${query}` : ''
}

export const api = {
  // Health
  getHealth: () => request('/health'),

  // Scans
  getScans: (params = {}) => request(`/scans${buildQuery(params)}`),
  getScan: (scanId) => request(`/scans/${scanId}`),

  // Activity logs
  getActivityLogs: (params = {}) => request(`/logs${buildQuery(params)}`),
  getEvent: (eventId) => request(`/logs/${eventId}`),

  // Security alerts
  getAlerts: (params = {}) => request(`/alerts${buildQuery(params)}`),
  getAlert: (alertId) => request(`/alerts/${alertId}`),
  getAlertsSummary: () => request('/alerts/summary'),
  updateAlertStatus: (alertId, status) =>
    request(`/alerts/${alertId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),

  // Reports
  listReports: (params = {}) => request(`/reports${buildQuery(params)}`),
  getReport: (scanId) => request(`/reports/${scanId}`),
  reportExportUrl: (scanId, format = 'json') =>
    `${API_BASE}/reports/${scanId}/export?format=${format}`,

  // Scan orchestration
  runScan: (directory, baselineFile = 'baseline.json') =>
    request('/scan', {
      method: 'POST',
      body: JSON.stringify({ directory, baseline_file: baselineFile }),
    }),
  createBaseline: (directory, baselineFile = 'baseline.json', overwrite = false) =>
    request('/baseline/create', {
      method: 'POST',
      body: JSON.stringify({ directory, baseline_file: baselineFile, overwrite }),
    }),
}

// Shared vocabularies (values are produced by the backend modules)
export const EVENT_TYPES = [
  'scan_recorded',
  'file_modified',
  'file_added',
  'file_deleted',
  'file_renamed',
  'suspicious_file',
  'baseline_unavailable',
  'invalid_directory',
  'scan_incomplete',
  'scan_error',
]

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

export const SOURCES = ['integrity_checker', 'suspicious_detector', 'system']

export const ALERT_CATEGORIES = ['integrity', 'suspicious_file', 'baseline', 'system']

export const ALERT_STATUSES = ['unread', 'read', 'dismissed']

export default api
