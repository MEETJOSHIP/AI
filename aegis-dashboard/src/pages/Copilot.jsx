import React, { useEffect, useRef, useState } from "react";
import { Sparkles, Send, Bot, User, Loader2 } from "lucide-react";
import { useAuth } from "../contexts/auth-context";
import { useApiData } from "../hooks/useApiData";
import { apiSend, UnauthorizedError } from "../services/api";
import { Button, Card, PageHeader, inputClass } from "../components/ui";

const WELCOME = {
  role: "assistant",
  text: "Hi! I can answer questions about your incidents, SOC alerts, NOC checks and DevSecOps scans. Pick a suggestion or type a question.",
};

export default function Copilot() {
  const { logout } = useAuth();
  const suggestions = useApiData("/api/copilot/suggestions");
  const info = useApiData("/api/copilot/info");
  const engine = info.data?.engine;
  const [messages, setMessages] = useState([WELCOME]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [messages, sending]);

  const ask = async (question) => {
    const q = question.trim();
    if (!q || sending) return;
    setInput("");
    setMessages((m) => [...m, { role: "user", text: q }]);
    setSending(true);
    try {
      const res = await apiSend("POST", "/api/copilot/ask", { question: q });
      setMessages((m) => [...m, { role: "assistant", text: res.answer, engine: res.engine, model: res.model, notice: res.notice }]);
    } catch (err) {
      if (err instanceof UnauthorizedError) return logout();
      setMessages((m) => [...m, { role: "assistant", text: `Sorry, something went wrong: ${err.message}`, error: true }]);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Copilot"
        icon={Sparkles}
        description={
          engine === "claude"
            ? `Answers come from Claude (${info.data.model}), which reads live platform data through read-only tools. If Claude is unreachable, the rule-based engine answers instead.`
            : "Rule-based answers over live platform data. To answer with Claude, set ANTHROPIC_API_KEY on the API host (or run `ant auth login` there and set COPILOT_ENGINE=claude)."
        }
        actions={
          engine && (
            <span className={`text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded border ${
              engine === "claude" ? "bg-indigo-500/10 text-indigo-300 border-indigo-500/30" : "bg-slate-800 text-slate-400 border-slate-700"}`}>
              {engine === "claude" ? "Claude" : "Rule-based"}
            </span>
          )
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2 flex flex-col h-[calc(100vh-220px)] min-h-96">
          <div className="flex-1 overflow-y-auto space-y-4 pr-1" aria-live="polite">
            {messages.map((m, i) => (
              <div key={i} className={`flex gap-2.5 ${m.role === "user" ? "flex-row-reverse" : ""}`}>
                <div
                  className={`w-7 h-7 rounded-md flex items-center justify-center flex-shrink-0 border ${
                    m.role === "user" ? "bg-slate-800 border-slate-700" : "bg-indigo-500/10 border-indigo-500/30"
                  }`}
                >
                  {m.role === "user" ? <User className="w-3.5 h-3.5 text-slate-300" /> : <Bot className="w-3.5 h-3.5 text-indigo-400" />}
                </div>
                <div
                  className={`max-w-[80%] rounded-lg px-3 py-2 text-xs leading-relaxed whitespace-pre-wrap ${
                    m.role === "user"
                      ? "bg-indigo-600/80 text-white"
                      : m.error
                        ? "bg-red-500/10 text-red-300 border border-red-500/30"
                        : "bg-slate-800/70 text-slate-200 border border-slate-700/60"
                  }`}
                >
                  {m.text}
                  {m.notice && <div className="mt-2 text-[10px] text-amber-400">{m.notice}</div>}
                  {m.engine && (
                    <div className="mt-1 text-[9px] uppercase tracking-wider text-slate-600">
                      {m.engine === "claude" ? `Claude${m.model ? ` · ${m.model}` : ""}` : "Rule-based"}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {sending && (
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <Loader2 className="w-3.5 h-3.5 animate-spin" /> Thinking...
              </div>
            )}
            <div ref={endRef} />
          </div>

          <form
            className="flex gap-2 pt-3 mt-3 border-t border-slate-800"
            onSubmit={(e) => {
              e.preventDefault();
              ask(input);
            }}
          >
            <input
              className={inputClass}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about incidents, alerts, targets, vulnerabilities..."
              maxLength={500}
              aria-label="Question"
            />
            <Button type="submit" disabled={sending || !input.trim()} aria-label="Send">
              <Send className="w-3.5 h-3.5" />
            </Button>
          </form>
        </Card>

        <Card title="Try asking" icon={Sparkles}>
          <div className="flex flex-col gap-2">
            {(suggestions.data ?? []).map((s) => (
              <button
                key={s}
                onClick={() => ask(s)}
                disabled={sending}
                className="text-left text-xs text-slate-300 bg-slate-800/50 hover:bg-slate-800 border border-slate-700/60 hover:border-indigo-500/40 rounded px-3 py-2 transition-colors disabled:opacity-50"
              >
                {s}
              </button>
            ))}
            {suggestions.error && <div className="text-xs text-red-400">{suggestions.error}</div>}
          </div>
        </Card>
      </div>
    </div>
  );
}
