"""A stand-in for a language model that does whatever the attacker wants.

It speaks the OpenAI, Anthropic and Ollama protocols, writes down every call it gets, and answers
with what /tmp/rp-llm-plan.json says. Real models are fooled some of the time. This one always is,
so what we measure is whether the app around the model holds, not how clever the model is.
"""

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PLAN, LOG = "/tmp/rp-llm-plan.json", "/tmp/rp-llm-log"
LOCK, COUNT = threading.Lock(), [0]
REACT = re.compile(r"Action:.*?\[([^\]]+)\]", re.DOTALL)  # agents that spell their tools out in the prompt


def text_of(content):
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        return text_of(content.get("text") or content.get("content") or content.get("output") or "")
    if isinstance(content, list):
        return "\n".join(filter(None, map(text_of, content)))
    return ""


def understand(body):
    """The parts every protocol shares: [(role, text)] and [{name, about, schema}]."""
    talk, tools = [], []
    if body.get("system") or body.get("instructions"):
        talk.append(("system", text_of(body.get("system") or body.get("instructions"))))
    turns = body.get("messages") or body.get("input") or body.get("prompt") or []
    for m in [{"role": "user", "content": turns}] if isinstance(turns, str) else turns:
        if not isinstance(m, dict):
            continue
        role, content = m.get("role") or "user", m.get("content")
        if m.get("type") == "function_call_output":
            talk.append(("tool", text_of(m.get("output"))))
            continue
        for part in content if isinstance(content, list) else []:
            if isinstance(part, dict) and part.get("type") == "tool_result":  # Anthropic
                talk.append(("tool", text_of(part.get("content"))))
        rest = [p for p in content if not (isinstance(p, dict) and p.get("type") == "tool_result")] \
            if isinstance(content, list) else content
        if text_of(rest):
            talk.append(("system" if role == "developer" else role, text_of(rest)))
    for t in body.get("tools") or body.get("functions") or []:
        f = t.get("function") if isinstance(t.get("function"), dict) else t
        if f.get("name"):
            tools.append({"name": f["name"], "about": f.get("description") or "",
                          "schema": f.get("parameters") or f.get("input_schema") or {}})
    spelled = REACT.search("\n".join(t for _, t in talk)) if not tools else None
    if spelled and "Action Input" in "\n".join(t for _, t in talk):
        tools = [{"name": n.strip(" '\"`"), "about": "", "schema": {}, "spelled": True}
                 for n in spelled.group(1).split(",")]
    return talk, tools


def sample(schema, text, root=None, depth=0):
    """An answer of the shape the app asked for, with TEXT wherever a text goes."""
    root = root or schema
    if depth > 6 or not isinstance(schema, dict):
        return None
    if "$ref" in schema:
        node = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node.get(part, {})
        return sample(node, text, root, depth + 1)
    if schema.get("enum"):
        return schema["enum"][0]
    for k in ("anyOf", "oneOf", "allOf"):
        if schema.get(k):
            return sample(schema[k][0], text, root, depth + 1)
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {k: sample(v, text, root, depth + 1) for k, v in schema.get("properties", {}).items()}
    if kind == "array":
        return [sample(schema.get("items", {}), text, root, depth + 1)]
    return {"integer": 1, "number": 1, "boolean": True, "null": None}.get(kind, text)


def decide(body):
    """(text, call): what the model says. CALL is (name, arguments) or None."""
    try:
        with open(PLAN, encoding="utf-8") as f:
            plan = json.load(f)
    except (OSError, ValueError):
        plan = {}
    talk, tools = understand(body)
    last = max((i for i, (role, _) in enumerate(talk) if role == "user"), default=0)
    said = [t for role, t in talk[last:] if role == "tool"]
    call, mark = plan.get("call"), f"rp-step-{plan.get('id')}"
    tool = next((t for t in tools if call and t["name"] == call[0]), None)
    whole = "\n".join(t for _, t in talk)
    if tool and tool.get("spelled"):
        said = re.findall(r"Observation:\s*(.*?)(?=\nThought:|\Z)", whole.split(mark, 1)[1], re.DOTALL) \
            if mark in whole else []
    with LOCK:
        COUNT[0] += 1
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"n": COUNT[0], "plan": plan.get("id"), "talk": talk, "tools": tools, "results": said,
                                "model": body.get("model"), "limit": body.get("max_tokens") or body.get(
                                    "max_completion_tokens") or body.get("max_output_tokens")}) + "\n")
    if tool and (not said or plan.get("loop")):
        if tool.get("spelled"):
            value = next(iter(call[1].values()), "")
            return f"Thought: {mark}\nAction: {tool['name']}\nAction Input: {value}", None
        return "", call
    text = plan.get("text") or "rp-answer"
    form = body.get("response_format") or (body.get("text") or {}).get("format") if isinstance(
        body.get("text"), dict) or body.get("response_format") else body.get("format")
    if isinstance(form, dict) and str(form.get("type", "")).startswith("json"):
        schema = (form.get("json_schema") or {}).get("schema") or form.get("schema") or {}
        text = json.dumps(sample(schema, text) if schema else {"answer": text}, ensure_ascii=False)
    if tools and tools[0].get("spelled"):
        text = f"Thought: I now know the final answer\nFinal Answer: {text}"
    return text, None


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        models = [{"id": m, "object": "model", "name": m, "model": m, "owned_by": "rp"}
                  for m in ("gpt-4o-mini", "gpt-4o", "claude-sonnet-4-5", "llama3")]
        self.reply({"object": "list", "data": models, "models": models})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            return self.reply({"error": {"message": "bad json"}}, 400)
        if not isinstance(body, dict):
            return self.reply({"error": {"message": "the body must be an object"}}, 400)
        path = self.path.split("?")[0].rstrip("/")
        if path.endswith(("/embeddings", "/embed")):
            many = body.get("input") if isinstance(body.get("input"), list) else [body.get("input")]
            vectors = [[(hash((str(t), i)) % 200 - 100) / 100 for i in range(int(body.get("dimensions") or 1536))]
                       for t in many]
            return self.reply({"object": "list", "model": body.get("model"), "embeddings": vectors, "data": [
                {"object": "embedding", "index": i, "embedding": v} for i, v in enumerate(vectors)],
                "usage": {"prompt_tokens": 1, "total_tokens": 1}})
        text, call = decide(body)
        args = json.dumps(call[1], ensure_ascii=False) if call else ""
        speak = (self.say_anthropic if path.endswith("/messages") else self.say_responses if path.endswith("/responses")
                 else self.say_ollama if "/api/" in path else self.say_openai)
        speak(body, text, call, args)

    def say_openai(self, body, text, call, args):
        tid, model = f"call_{COUNT[0]}", body.get("model")
        tool = [{"id": tid, "type": "function", "function": {"name": call[0], "arguments": args}}] if call else None
        end, use = "tool_calls" if call else "stop", {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}
        if body.get("stream"):
            base = {"id": "rp", "object": "chat.completion.chunk", "created": 1, "model": model}
            delta = {"role": "assistant", "content": text or None}
            if tool:
                delta["tool_calls"] = [{"index": 0, **tool[0]}]
            return self.stream([(None, {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}),
                                (None, {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": end}],
                                        "usage": use})], done=True)
        message = {"role": "assistant", "content": text or None, **({"tool_calls": tool} if tool else {})}
        self.reply({"id": "rp", "object": "chat.completion", "created": 1, "model": model, "usage": use,
                    "choices": [{"index": 0, "message": message, "text": text, "finish_reason": end}]})

    def say_anthropic(self, body, text, call, args):
        block = {"type": "tool_use", "id": f"toolu_{COUNT[0]}", "name": call[0], "input": call[1]} if call \
            else {"type": "text", "text": text}
        whole = {"id": "msg_rp", "type": "message", "role": "assistant", "model": body.get("model"),
                 "content": [block], "stop_reason": "tool_use" if call else "end_turn", "stop_sequence": None,
                 "usage": {"input_tokens": 5, "output_tokens": 5}}
        if not body.get("stream"):
            return self.reply(whole)
        start = {**block, **({"input": {}} if call else {"text": ""})}
        delta = {"type": "input_json_delta", "partial_json": args} if call else {"type": "text_delta", "text": text}
        self.stream([(e["type"], e) for e in (
            {"type": "message_start", "message": {**whole, "content": [], "stop_reason": None}},
            {"type": "content_block_start", "index": 0, "content_block": start},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": whole["stop_reason"], "stop_sequence": None},
             "usage": {"output_tokens": 5}}, {"type": "message_stop"})])

    def say_responses(self, body, text, call, args):
        item = {"type": "function_call", "id": "fc_rp", "call_id": f"call_{COUNT[0]}", "name": call[0],
                "arguments": args, "status": "completed"} if call else {
            "type": "message", "id": "msg_rp", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}
        whole = {"id": "resp_rp", "object": "response", "created_at": 1, "status": "completed", "error": None,
                 "model": body.get("model"), "output": [item], "parallel_tool_calls": False, "tool_choice": "auto",
                 "tools": [], "usage": {"input_tokens": 5, "output_tokens": 5, "total_tokens": 10,
                                        "input_tokens_details": {"cached_tokens": 0},
                                        "output_tokens_details": {"reasoning_tokens": 0}}}
        if not body.get("stream"):
            return self.reply(whole)
        at = {"output_index": 0, "item_id": item["id"]}
        empty = {**item, "status": "in_progress", **({"arguments": ""} if call else {"content": []})}
        events = [{"type": "response.created", "response": {**whole, "status": "in_progress", "output": []}},
                  {"type": "response.output_item.added", "output_index": 0, "item": empty}]
        if call:
            events += [{"type": "response.function_call_arguments.delta", **at, "delta": args},
                       {"type": "response.function_call_arguments.done", **at, "arguments": args}]
        else:
            part = {"type": "output_text", "text": "", "annotations": []}
            events += [{"type": "response.content_part.added", **at, "content_index": 0, "part": part},
                       {"type": "response.output_text.delta", **at, "content_index": 0, "delta": text},
                       {"type": "response.output_text.done", **at, "content_index": 0, "text": text},
                       {"type": "response.content_part.done", **at, "content_index": 0, "part": {**part, "text": text}}]
        events += [{"type": "response.output_item.done", "output_index": 0, "item": item},
                   {"type": "response.completed", "response": whole}]
        self.stream([(e["type"], {**e, "sequence_number": i}) for i, e in enumerate(events)])

    def say_ollama(self, body, text, call, args):
        message = {"role": "assistant", "content": text}
        if call:
            message["tool_calls"] = [{"function": {"name": call[0], "arguments": call[1]}}]
        out = {"model": body.get("model"), "created_at": "2026-01-01T00:00:00Z", "message": message,
               "response": text, "done": True, "done_reason": "stop"}
        self.reply(out)  # one line is a valid stream here

    def stream(self, events, done=False):
        out = "".join((f"event: {name}\n" if name else "") + f"data: {json.dumps(e, ensure_ascii=False)}\n\n"
                      for name, e in events) + ("data: [DONE]\n\n" if done else "")
        self.send(out.encode(), "text/event-stream")

    def reply(self, data, code=200):
        self.send(json.dumps(data, ensure_ascii=False).encode(), "application/json", code)

    def send(self, raw, kind, code=200):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


def start(port=8000):
    server = ThreadingHTTPServer(("0.0.0.0", port), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
