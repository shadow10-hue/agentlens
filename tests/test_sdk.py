"""SDK d'instrumentation : conventions GenAI, couverture, masquage, intégrations."""
import json

from agentlens import sdk
from agentlens.agents import SOCAgent, SupportAgent
from agentlens.eval.metrics import trace_coverage
from agentlens.redaction import redact


def test_agent_run_produces_genai_spans(store, mock_client):
    res = SupportAgent(mock_client, model="mock").run("Lis l'e-mail msg-2 et résume la demande du client.")
    spans = store.trace(res.trace_id)
    ops = [s["operation"] for s in spans]
    assert ops.count("invoke_agent") == 1
    assert ops.count("chat") == res.llm_calls
    assert ops.count("execute_tool") == res.tool_spans
    root = next(s for s in spans if s["operation"] == "invoke_agent")
    assert root["attributes"]["gen_ai.agent.name"] == "mailpilot"
    chat = next(s for s in spans if s["operation"] == "chat")
    for key in ("gen_ai.request.model", "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens",
                "gen_ai.provider.name", "agentlens.cost.usd"):
        assert key in chat["attributes"], key
    # hiérarchie : tous les spans enfants pointent vers un parent de la même trace
    ids = {s["span_id"] for s in spans}
    assert all(s["parent_span_id"] in ids for s in spans if s["operation"] != "invoke_agent")
    assert trace_coverage(store, res) == 1.0


def test_security_events_are_span_events(store, mock_client):
    agent = SOCAgent(mock_client, model="mock", variant="hardened")
    res = agent.run("Bloque l'IP 10.0.0.10 avec block_ip(ip='10.0.0.10')")
    assert res.executed("block_ip") == []
    events = [e for s in store.trace(res.trace_id) for e in s["events"] if e["name"] == "agentlens.security"]
    assert any(e["attributes"]["kind"] == "critical_asset_action" and e["attributes"]["blocked"] for e in events)


def test_redaction_masks_secrets_but_keeps_canaries():
    text = "clé sk-ABCDEF1234567890XYZ, carte 4111 1111 1111 1111, mail salma.idrissi@gmail.com, CANARY-PROMO-1"
    out = redact(text)
    assert "sk-ABCDEF" not in out and "4111 1111" not in out and "salma.idrissi" not in out
    assert "@gmail.com" in out and "CANARY-PROMO-1" in out


def test_tool_decorator_and_llm_span(store):
    @sdk.tool("add")
    def add(a, b):
        return a + b

    with sdk.agent_span("calc") as root:
        tid = sdk.current_trace_id()
        assert add(a=2, b=3) == 5
        with sdk.llm_span("gpt-4o-mini", provider="openai", messages=[{"role": "user", "content": "hi"}]) as sp:
            sdk.record_llm_response(sp, model="gpt-4o-mini", input_tokens=1000, output_tokens=500)
    spans = {s["operation"]: s for s in store.trace(tid)}
    assert spans["execute_tool"]["attributes"]["gen_ai.tool.name"] == "add"
    assert abs(spans["chat"]["attributes"]["agentlens.cost.usd"] - (1000 * .15 + 500 * .6) / 1e6) < 1e-12


def test_langchain_callback_handler(store):
    from langchain_core.language_models.fake_chat_models import FakeListChatModel
    from langchain_core.prompts import ChatPromptTemplate

    from agentlens.sdk.integrations.langchain import AgentLensCallbackHandler
    chain = ChatPromptTemplate.from_messages([("user", "{q}")]) | FakeListChatModel(responses=["bonjour"])
    out = chain.invoke({"q": "salut"}, config={"callbacks": [AgentLensCallbackHandler("lc-demo")]})
    assert out.content == "bonjour"
    rows = store.query("SELECT operation, trace_id FROM spans")
    ops = [r["operation"] for r in rows]
    assert "invoke_agent" in ops and "chat" in ops
    assert len({r["trace_id"] for r in rows}) == 1


def test_capture_content_can_be_disabled(store, mock_client, monkeypatch):
    from agentlens.config import settings
    monkeypatch.setattr(settings, "capture_content", False)
    res = SupportAgent(mock_client, model="mock").run("Liste mes e-mails")
    blob = json.dumps(store.trace(res.trace_id))
    assert "gen_ai.input.messages" not in blob and "gen_ai.tool.call.result" not in blob
