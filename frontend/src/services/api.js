import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 60000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('cybershield_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      const currentPath = window.location.pathname;
      if (currentPath !== '/login' && currentPath !== '/register') {
        localStorage.removeItem('cybershield_token');
      }
    }
    return Promise.reject(error);
  }
);

export const healthService = {
  check: async () => (await api.get('/api/health')).data,
};

export const authService = {
  register: async (payload) => (await api.post('/api/auth/register', payload)).data,
  login: async (payload) => (await api.post('/api/auth/login', payload)).data,
  me: async () => (await api.get('/api/auth/me')).data,
};

export const dashboardService = {
  getStats: async () => (await api.get('/api/dashboard/stats')).data,
  getActivity: async (limit = 15) =>
    (await api.get('/api/dashboard/activity', { params: { limit } })).data,
};

export const scanService = {
  scanUrl: async (url) => (await api.post('/api/scan/url', { url })).data,
  scanIp: async (ip) => (await api.post('/api/scan/ip', { ip })).data,
  scanFile: async (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return (
      await api.post('/api/scan/file', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })
    ).data;
  },
  getExplanation: async (scanId) => (await api.get(`/api/scan/${scanId}/explanation`)).data,
  getIndicators: async (scanId) => (await api.get(`/api/scan/${scanId}/indicators`)).data,
};

export const historyService = {
  list: async (params = {}) => (await api.get('/api/history', { params })).data,
  getById: async (id) => (await api.get(`/api/history/${id}`)).data,
  delete: async (id) => (await api.delete(`/api/history/${id}`)).data,
};

export const threatService = {
  list: async (params = {}) => (await api.get('/api/threats', { params })).data,
  getById: async (id) => (await api.get(`/api/threats/${id}`)).data,
  getGlobe: async (includeSimulated = true) =>
    (await api.get('/api/threats/globe', { params: { include_simulated: includeSimulated } })).data,
};

export const mitreService = {
  listTechniques: async () => (await api.get('/api/mitre/techniques')).data,
  listMappings: async (scanId) =>
    (await api.get('/api/mitre/mappings', { params: scanId ? { scan_id: scanId } : {} })).data,
};

export const investigationService = {
  list: async () => (await api.get('/api/investigations')).data,
  create: async (payload) => (await api.post('/api/investigations', payload)).data,
  getById: async (id) => (await api.get(`/api/investigations/${id}`)).data,
  attachScan: async (id, scanId) =>
    (await api.post(`/api/investigations/${id}/attach-scan`, { scan_id: scanId })).data,
  getGraph: async (id) => (await api.get(`/api/investigations/${id}/graph`)).data,
};

export const forensicsService = {
  getTimeline: async (params = {}) => (await api.get('/api/forensics/timeline', { params })).data,
  getEvent: async (id) => (await api.get(`/api/forensics/timeline/${id}`)).data,
};

export const monitoringService = {
  listEvents: async (params = {}) => (await api.get('/api/threat-events', { params })).data,
  acknowledge: async (id) => (await api.patch(`/api/threat-events/${id}/acknowledge`)).data,
  simulate: async (severity) =>
    (await api.post('/api/threat-events/simulate', severity ? { severity } : {})).data,
};

export const anomalyService = {
  analyze: async (payload = {}) => (await api.post('/api/anomaly/analyze', payload)).data,
  listResults: async () => (await api.get('/api/anomaly/results')).data,
};

export const postureService = {
  getScore: async () => (await api.get('/api/posture/score')).data,
  getHistory: async () => (await api.get('/api/posture/history')).data,
  getRecommendations: async () => (await api.get('/api/posture/recommendations')).data,
};

export const copilotService = {
  chat: async (payload) => (await api.post('/api/assistant/chat', payload)).data,
  listConversations: async () => (await api.get('/api/assistant/conversations')).data,
  getConversation: async (id) => (await api.get(`/api/assistant/conversations/${id}`)).data,
};

export const reportService = {
  list: async () => (await api.get('/api/reports')).data,
  generate: async (scanId, format = 'pdf') =>
    (await api.post('/api/reports/generate', { scan_id: scanId, format })).data,
  downloadBlob: async (reportId) =>
    (await api.get(`/api/reports/${reportId}/download`, { responseType: 'blob' })).data,
};

export default api;
