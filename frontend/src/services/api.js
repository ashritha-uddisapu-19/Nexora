
const API_BASE = 'http://127.0.0.1:5000/api';

async function request(endpoint, params = {}) {
  const url = new URL(`${API_BASE}${endpoint}`);

  const normalizedParams = { ...params };

  if (normalizedParams.per_page !== undefined) {
    normalizedParams.limit = normalizedParams.per_page;
    delete normalizedParams.per_page;
  }

  Object.entries(normalizedParams).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(key, value);
    }
  });

  const response = await fetch(url);

  if (!response.ok) {
    throw new Error(`API error: ${response.status}`);
  }

  return response.json();
}


// HEALTH
async function getHealth() {
  const result = await request('/health');

  return {
    ...result,
    message: result.status === 'healthy'
      ? 'Backend connected successfully'
      : 'Backend unavailable',
    dataset: result.dataset_path || 'Unknown',
    records_loaded: result.total_records || 0,
    synthetic: true,
    loaded_at: new Date().toISOString(),
  };
}


// OVERVIEW
async function getOverview() {
  const result = await request('/overview');

  return {
    data: {
      ...result,
      timeline: (result.event_timeline || []).map(item => ({
        time: item.time,
        events: item.count,
      })),
      source_count: (result.source_distribution || []).length,
    },
    dataset: 'Normalized telemetry dataset',
    synthetic: true,
  };
}


// ANALYTICS
async function getAnalytics() {
  const result = await request('/analytics');

  return {
    data: {
      ...result,
      timeline: (result.event_timeline || []).map(item => ({
        time: item.time,
        events: item.count,
      })),
      source_count: (result.source_distribution || []).length,
    },
  };
}


// PAGINATED RECORDS
async function getPagedRecords(endpoint, params = {}) {
  const result = await request(endpoint, params);

  // Return items and pagination at the same level.
  return {
    items: result.data || [],
    pagination: result.pagination || {
      page: 1,
      limit: 100,
      total: 0,
      pages: 0,
    },
  };
}


// INCIDENTS
async function getIncidents() {
  const result = await request('/incidents');

  const incidents = (result.incidents || []).map(item => ({
    ...item,
    risk_level:
      item.risk_score >= 90 ? 'Critical' :
      item.risk_score >= 70 ? 'High' :
      item.risk_score >= 45 ? 'Medium' :
      item.risk_score >= 20 ? 'Low' :
      'Informational',
  }));

  return {
    items: incidents,
    pagination: {
      page: 1,
      limit: incidents.length || 1,
      total: incidents.length,
      pages: incidents.length ? 1 : 0,
    },
  };
}


// ASSETS
async function getAssets() {
  const result = await request('/assets');

  const assets = (result.assets || []).map(item => ({
    ...item,
    host: item.hostname,
    highest_risk: item.risk_score,
    risk_level:
      item.risk_score >= 90 ? 'Critical' :
      item.risk_score >= 70 ? 'High' :
      item.risk_score >= 45 ? 'Medium' :
      item.risk_score >= 20 ? 'Low' :
      'Informational',
  }));

  return {
    items: assets,
    pagination: {
      page: 1,
      limit: assets.length || 1,
      total: assets.length,
      pages: assets.length ? 1 : 0,
    },
  };
}


// THREAT INTELLIGENCE
async function getThreatIntelligence() {
  const result = await request('/threat-intelligence');

  const indicators = (result.indicators || []).map(item => ({
    ...item,
    observed_alerts: item.event_count,
    source: (item.sources || []).join(', '),
  }));

  return {
    items: indicators,
    pagination: {
      page: 1,
      limit: indicators.length || 1,
      total: indicators.length,
      pages: indicators.length ? 1 : 0,
    },
  };
}


// REPORTS
async function getReports() {
  const result = await request('/reports/summary');

  return {
    summary: result.overview || {},
    dataset: result.application || 'Nexora',
    dataset_records: result.dataset_records || 0,
    synthetic: true,
    generated_at: result.generated_at,
    incidents: result.incidents || 0,
    assets: result.assets || 0,
    threat_indicators: result.threat_indicators || 0,
  };
}


// PUBLIC API
export const api = {
  health: getHealth,
  overview: getOverview,
  events: params => getPagedRecords('/events', params),
  alerts: params => getPagedRecords('/alerts', params),
  incidents: getIncidents,
  analytics: getAnalytics,
  assets: getAssets,
  threatIntelligence: getThreatIntelligence,
  reports: getReports,
};
