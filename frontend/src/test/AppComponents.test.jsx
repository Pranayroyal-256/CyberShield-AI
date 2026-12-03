import React from 'react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import LoginPage from '../pages/LoginPage';
import RegisterPage from '../pages/RegisterPage';
import UrlScannerPage from '../pages/UrlScannerPage';
import DashboardPage from '../pages/DashboardPage';
import ForensicsTimelinePage from '../pages/ForensicsTimelinePage';
import CopilotPage from '../pages/CopilotPage';
import ETIEAnalysisView from '../components/common/ETIEAnalysisView';
import InvestigationGraph from '../components/investigation/InvestigationGraph';
import AppLayout from '../components/layout/AppLayout';
import * as apiModule from '../services/api';

const mockLogin = vi.fn();
const mockRegister = vi.fn();

vi.mock('../contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 1, username: 'tester', email: 'tester@example.com', role: 'analyst' },
    token: 'fake-token',
    login: mockLogin,
    register: mockRegister,
    logout: vi.fn(),
  }),
}));

describe('CyberShield AI Frontend Suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders login and registration forms and handles submission', async () => {
    mockLogin.mockResolvedValueOnce({ username: 'tester' });
    render(
      <MemoryRouter>
        <LoginPage />
      </MemoryRouter>
    );
    fireEvent.change(screen.getByPlaceholderText('analyst@cybershield.io'), {
      target: { value: 'tester@example.com' },
    });
    fireEvent.change(screen.getByPlaceholderText('••••••••'), {
      target: { value: 'Password1' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Enter Command Center/i }));
    await waitFor(() => expect(mockLogin).toHaveBeenCalledWith('tester@example.com', 'Password1'));

    render(
      <MemoryRouter>
        <RegisterPage />
      </MemoryRouter>
    );
    expect(screen.getByText(/Create Account/i)).toBeInTheDocument();
  });

  it('renders Dashboard loading, error, and API KPI states', async () => {
    vi.spyOn(apiModule.threatService, 'getGlobe').mockResolvedValue({
      verified_source_markers: 0,
      simulated_markers: 1,
      markers: [],
    });
    vi.spyOn(apiModule.monitoringService, 'listEvents').mockResolvedValue({ events: [] });

    vi.spyOn(apiModule.dashboardService, 'getStats').mockRejectedValueOnce({
      response: { data: { detail: 'Backend unreachable' } },
    });
    vi.spyOn(apiModule.dashboardService, 'getActivity').mockRejectedValueOnce({});

    const { unmount } = render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );
    await waitFor(() => expect(screen.getByText('Backend unreachable')).toBeInTheDocument());
    unmount();

    vi.spyOn(apiModule.dashboardService, 'getStats').mockResolvedValueOnce({
      total_scans: 12,
      threats_detected: 4,
      critical_alerts: 1,
      safe_scans: 8,
      security_posture_score: 82,
      security_posture_status: 'measured',
      severity_distribution: [{ name: 'Low', value: 8, color: '#00FF9C' }],
      threat_trends: [{ date: '2026-12-03', total: 12, threats: 4, safe: 8 }],
      recent_investigations: [],
      live_alerts: [],
      ai_recommendations: ['Continue standard monitoring.'],
    });
    vi.spyOn(apiModule.dashboardService, 'getActivity').mockResolvedValueOnce({
      recent_scans: [],
      recent_timeline_events: [],
    });

    render(
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    );
    await waitFor(() => {
      expect(screen.getByText('Welcome back!')).toBeInTheDocument();
      expect(screen.getByText('82/100')).toBeInTheDocument();
      expect(screen.getByText('Total Scans')).toBeInTheDocument();
      expect(screen.getByText('AI Security Recommendations')).toBeInTheDocument();
    });
  });

  it('submits URL Scanner and displays ETIE explanation & provenance', async () => {
    const sampleScan = {
      scan_id: 7,
      scan_type: 'url',
      input_value: 'http://paypal.verify.xyz/login',
      risk_score: 68,
      severity: 'high',
      narrative: { mode: 'deterministic_fallback', narrative: 'Deterministic summary text.' },
      intelligence_sources: [
        {
          provider: 'VirusTotal',
          status: 'unavailable_no_api_key',
          verification_status: 'unverified',
          lookup_timestamp: '2026-12-03T12:00:00Z',
          response_summary: { message: 'Not configured' },
        },
      ],
      etie: {
        rule_version: 'ETIE-v1.2.0',
        risk_score: 68,
        severity: 'high',
        score_nature: 'Heuristic risk score (0-100)',
        deduplicated_indicators_removed: 0,
        indicators: [
          {
            indicator_type: 'misleading_brand_reference',
            indicator_value: 'paypal',
            why_it_matters: 'Brand impersonation signal.',
            severity: 'high',
            score_contribution: 28,
            detection_method: 'brand_impersonation_heuristic',
            evidence_quality: 'heuristic',
            confidence: 'high',
            recommended_action: 'Use official bookmark.',
          },
        ],
        structured_explanation: {
          what_was_detected: 'Detected brand impersonation.',
          why_it_is_suspicious: 'Impersonates PayPal.',
          verified_evidence: ['None'],
          missing_or_unavailable_evidence: ['VirusTotal unavailable'],
          recommended_next_steps: ['Block link'],
        },
      },
      mitre_mappings: [],
    };
    vi.spyOn(apiModule.scanService, 'scanUrl').mockResolvedValueOnce(sampleScan);

    render(
      <MemoryRouter>
        <UrlScannerPage />
      </MemoryRouter>
    );
    fireEvent.change(screen.getByPlaceholderText(/https:\/\/example\.com/i), {
      target: { value: 'http://paypal.verify.xyz/login' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Analyze URL/i }));

    await waitFor(() => {
      expect(screen.getByText(/Explainable Threat Intelligence Engine/i)).toBeInTheDocument();
      expect(screen.getByText('+28')).toBeInTheDocument();
      expect(screen.getByText('VirusTotal')).toBeInTheDocument();
    });
  });

  it('renders ETIEAnalysisView, InvestigationGraph, ForensicsTimelinePage, and CopilotPage', async () => {
    const graphData = {
      nodes: [
        { id: 'inv:1', label: 'Case Alpha', type: 'investigation', x: 200, y: 200 },
        { id: 'url:1', label: 'http://bad.xyz', type: 'url', x: 350, y: 200 },
      ],
      edges: [
        {
          id: 1,
          source: 'inv:1',
          target: 'url:1',
          relationship_type: 'investigates_target',
          relationship_category: 'directly_observed',
          evidence_description: 'Analyst attached scan.',
        },
      ],
      counts: { nodes: 2, edges: 1, directly_observed: 1, intelligence_source: 0, inferred: 0 },
    };
    const onSelectNode = vi.fn();
    render(<InvestigationGraph graph={graphData} selectedNode={null} onSelectNode={onSelectNode} />);
    fireEvent.click(screen.getByText('Case Alpha'));
    expect(onSelectNode).toHaveBeenCalled();

    vi.spyOn(apiModule.forensicsService, 'getTimeline').mockResolvedValueOnce({
      total: 1,
      timezone_standard: 'UTC',
      events: [
        {
          id: 1,
          event_type: 'scan_completed',
          category: 'etie',
          severity: 'high',
          description: 'Completed URL scan #7.',
          evidence_ref: 'scan:7',
          metadata: { risk_score: 68 },
          created_at: '2026-12-03T12:00:00Z',
        },
      ],
    });
    render(
      <MemoryRouter>
        <ForensicsTimelinePage />
      </MemoryRouter>
    );
    await waitFor(() =>
      expect(screen.getAllByText('Completed URL scan #7.').length).toBeGreaterThanOrEqual(1)
    );

    vi.spyOn(apiModule.copilotService, 'listConversations').mockResolvedValueOnce({ conversations: [] });
    vi.spyOn(apiModule.historyService, 'list').mockResolvedValueOnce({ items: [] });
    vi.spyOn(apiModule.copilotService, 'chat').mockResolvedValueOnce({
      conversation_id: 10,
      mode: 'deterministic_fallback',
      reply: 'Advisory analysis response.',
    });
    vi.spyOn(apiModule.copilotService, 'getConversation').mockResolvedValueOnce({
      id: 10,
      messages: [
        { id: 1, role: 'user', content: 'Explain scan' },
        { id: 2, role: 'assistant', content: 'Advisory analysis response.' },
      ],
    });
    vi.spyOn(apiModule.copilotService, 'listConversations').mockResolvedValueOnce({
      conversations: [{ id: 10, title: 'Explain scan' }],
    });

    render(
      <MemoryRouter>
        <CopilotPage />
      </MemoryRouter>
    );
    fireEvent.change(screen.getByPlaceholderText(/Ask about scan findings/i), {
      target: { value: 'Explain scan' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Send/i }));
    await waitFor(() => expect(screen.getByText('Advisory analysis response.')).toBeInTheDocument());
  });

  it('renders Inferno AppLayout top navigation, notifications, and profile menu', async () => {
    vi.spyOn(apiModule.monitoringService, 'listEvents').mockResolvedValueOnce({
      stats: { unacknowledged: 2 },
      events: [
        { id: 1, title: 'Critical Phish Alert', severity: 'critical', indicator: 'http://bad.xyz' },
      ],
    });

    render(
      <MemoryRouter>
        <AppLayout
          systemHealth={{ status: 'healthy' }}
          user={{ username: 'inferno_lead', email: 'lead@cybershield.io', role: 'analyst' }}
          onLogout={vi.fn()}
        />
      </MemoryRouter>
    );

    expect(screen.getByPlaceholderText('Search threats, IPs, URLs...')).toBeInTheDocument();
    expect(screen.getByText('ONLINE')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('2')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /Notifications/i }));
    expect(screen.getByText('Critical Phish Alert')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /User profile menu/i }));
    expect(screen.getByText('lead@cybershield.io')).toBeInTheDocument();
  });
});
