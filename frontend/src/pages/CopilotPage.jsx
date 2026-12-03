import React, { useEffect, useState } from 'react';
import { Bot, MessageSquare, Send } from 'lucide-react';
import { copilotService, historyService } from '../services/api';
import { GlassPanel } from '../components/common/GlassPanel';

const SUGGESTED_QUESTIONS = [
  'Explain the latest scan result and why its risk score was assigned.',
  'Which MITRE ATT&CK techniques are supported by evidence in my scans?',
  'Summarize my active investigations and missing evidence.',
  'Explain the latest ML anomaly detection results and model limitations.',
];

export default function CopilotPage() {
  const [conversations, setConversations] = useState([]);
  const [activeConvId, setActiveConvId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [scans, setScans] = useState([]);
  const [contextScanId, setContextScanId] = useState('');
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([copilotService.listConversations(), historyService.list({ page_size: 20 })])
      .then(async ([convRes, histRes]) => {
        const list = convRes.conversations || [];
        setConversations(list);
        setScans(histRes.items || []);
        if (list.length > 0) {
          setActiveConvId(list[0].id);
          const detail = await copilotService.getConversation(list[0].id);
          setMessages(detail.messages || []);
        }
      })
      .catch(() => {});
  }, []);

  const selectConversation = async (id) => {
    setActiveConvId(id);
    const detail = await copilotService.getConversation(id);
    setMessages(detail.messages || []);
  };

  const sendMessage = async (textToSend) => {
    const msg = (textToSend ?? input).trim();
    if (!msg) return;
    setError('');
    setSending(true);
    setInput('');
    setMessages((prev) => [...prev, { id: `tmp-${Date.now()}`, role: 'user', content: msg }]);

    try {
      const res = await copilotService.chat({
        message: msg,
        conversation_id: activeConvId || undefined,
        scan_id: contextScanId ? Number(contextScanId) : undefined,
      });
      setActiveConvId(res.conversation_id);
      const detail = await copilotService.getConversation(res.conversation_id);
      setMessages(detail.messages || []);
      const convList = await copilotService.listConversations();
      setConversations(convList.conversations || []);
    } catch (err) {
      setError(err.response?.data?.detail || 'Copilot failed to respond.');
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.22em] text-[#00F5FF]">
            Advisory Grounded Investigation Assistant
          </p>
          <h2 className="text-2xl font-display font-bold mt-1 flex items-center gap-2">
            <Bot className="w-6 h-6 text-[#00F5FF]" /> AI Security Copilot
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Advisory only — grounded in deterministic ETIE findings. Cannot modify risk scores or fabricate intelligence.
          </p>
        </div>

        <select
          value={contextScanId}
          onChange={(e) => setContextScanId(e.target.value)}
          className="w-full sm:w-auto min-h-11 bg-[#0A0B1A] border border-[#00F5FF]/30 rounded-xl px-3 py-2 text-xs font-mono outline-none max-w-xs"
        >
          <option value="">Auto-focus latest scan</option>
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              #{s.id} [{s.scan_type.toUpperCase()}] {s.input_value.slice(0, 32)}
            </option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 sm:gap-6">
        {/* Conversation History */}
        <GlassPanel className="copilot-sessions order-2 lg:order-1 space-y-2">
          <div className="flex items-center justify-between mb-2">
            <span className="font-display text-xs uppercase text-[#00F5FF]">Sessions</span>
            <button
              type="button"
              onClick={() => {
                setActiveConvId(null);
                setMessages([]);
              }}
              className="min-h-11 px-2 inline-flex items-center text-xs text-[#00F5FF] hover:underline"
            >
              + New Chat
            </button>
          </div>
          {conversations.length ? (
            conversations.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => selectConversation(c.id)}
                className={`w-full min-h-11 text-left p-2.5 rounded-xl border text-xs flex items-center gap-2 ${
                  activeConvId === c.id
                    ? 'bg-[#00F5FF]/15 border-[#00F5FF]/45 text-[#00F5FF]'
                    : 'bg-[#050510]/70 border-white/5 text-slate-300'
                }`}
              >
                <MessageSquare className="w-3.5 h-3.5 shrink-0" />
                <span className="truncate">{c.title}</span>
              </button>
            ))
          ) : (
            <p className="text-xs text-slate-400">No conversations yet.</p>
          )}
        </GlassPanel>

        {/* Chat Area */}
        <GlassPanel className="copilot-chat order-1 lg:order-2 lg:col-span-3 flex flex-col h-[min(70vh,560px)] min-h-[380px] lg:h-[560px]">
          <div className="min-h-0 flex-1 overflow-y-auto space-y-3 pr-1">
            {messages.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center p-6 space-y-4">
                <Bot className="w-10 h-10 text-[#00F5FF]" />
                <p className="text-sm text-slate-300 max-w-md">
                  Ask CyberShield Copilot to explain ETIE risk scores, indicators, MITRE ATT&amp;CK mappings, or recommended defensive actions.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 w-full max-w-xl">
                  {SUGGESTED_QUESTIONS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => sendMessage(q)}
                      className="min-h-11 text-left p-3 rounded-xl bg-[#050510]/85 border border-[#00F5FF]/20 hover:border-[#00F5FF]/60 text-xs text-slate-200 transition-colors"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  className={`p-4 rounded-2xl text-xs whitespace-pre-wrap leading-relaxed ${
                    m.role === 'user'
                      ? 'ml-auto max-w-[90%] sm:max-w-[80%] bg-[#00F5FF]/15 border border-[#00F5FF]/35 text-[#EAF6FF]'
                        : 'mr-auto max-w-[95%] sm:max-w-[90%] bg-[#050510]/85 border border-[#A855F7]/30 text-slate-200'
                  }`}
                >
                  <p className="font-mono text-[10px] uppercase mb-1 text-slate-400">{m.role}</p>
                  {m.content}
                </div>
              ))
            )}
          </div>

          {error && <p className="text-xs text-[#FF3355] mt-2">{error}</p>}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="mt-4 pt-3 border-t border-white/10 flex gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about scan findings, ETIE contributions, MITRE techniques..."
              className="min-h-11 min-w-0 flex-1 bg-[#050510]/90 border border-[#00F5FF]/25 focus:border-[#00F5FF] rounded-xl px-4 py-2.5 text-sm sm:text-xs outline-none"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="min-h-11 px-4 py-2.5 rounded-xl bg-gradient-to-r from-[#00F5FF] to-[#A855F7] text-[#050510] font-semibold text-xs flex items-center gap-1.5 disabled:opacity-40"
            >
              <Send className="w-3.5 h-3.5" /> {sending ? 'Thinking...' : 'Send'}
            </button>
          </form>
        </GlassPanel>
      </div>
    </div>
  );
}
