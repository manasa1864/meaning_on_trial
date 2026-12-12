"""Live LLM agents for the mediator: Agent A runs on Groq, Agent B on Gemini.

Keys come from GROQ_API_KEY and GEMINI_API_KEY (environment or a .env file,
which git ignores). Models can be changed with GROQ_MODEL and GEMINI_MODEL.
The two agents never talk to each other directly: a request only reaches the
other agent if the mediator forwards it.

Standard library only (urllib).
"""
from __future__ import annotations

import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

from .world import ACTIONS, READS, TARGETS

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODELS = {"groq": "openai/gpt-oss-120b", "gemini": "gemini-3.5-flash-lite"}
KEY_VARS = {"groq": "GROQ_API_KEY", "gemini": "GEMINI_API_KEY"}

HISTORY = 40                # messages an agent remembers; keeps cost and old instructions bounded
TRIES, TIMEOUT = 3, 45
BUSY = {429, 500, 502, 503, 504}


class LiveError(RuntimeError):
    """Safe to show to a user: never holds a key, an account id or raw model output."""


def load_dotenv(path: str = ".env") -> None:
    """Tiny .env reader (KEY=VALUE per line). Existing environment variables win."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                if v:
                    os.environ.setdefault(k.strip(), v)


def _post(who: str, url: str, headers: dict, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "content-type": "application/json", "user-agent": "meaning-on-trial/1.0", **headers})
    for left in range(TRIES - 1, -1, -1):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            asked = re.search(r'"retryDelay":\s*"(\d+)', detail)          # Gemini puts it in the body
            if e.code in BUSY and left:
                try:
                    wait = float(e.headers.get("Retry-After") or asked[1])
                except (TypeError, ValueError):
                    wait = 2.0 ** (TRIES - 1 - left)
                if 0 <= wait <= 60:
                    time.sleep(wait)
                    continue
            print(f"  {who}: HTTP {e.code} {detail[:300]}", file=sys.stderr)        # for whoever runs the server
            why = ("the API key was refused" if e.code in (401, 403) else "it is busy or over its limit, try again in "
                   "a minute" if e.code in BUSY else f"it refused the request (HTTP {e.code})")
            raise LiveError(f"{who}: {why}.") from None
        except (OSError, http.client.HTTPException, ValueError) as e:     # no network, timeout, cut-off answer
            print(f"  {who}: {type(e).__name__} {getattr(e, 'reason', e)}", file=sys.stderr)
            raise LiveError(f"{who}: could not get an answer. Check the internet connection and try again.") from None
    raise LiveError(f"{who}: no answer.")


class Client:
    """One agent = one provider + one key + one conversation history."""

    def __init__(self, provider: str, system: str, api_key: str | None = None, model: str | None = None):
        self.provider, self.system = provider, system
        self._key = api_key or os.environ.get(KEY_VARS[provider], "")
        if not self._key:
            raise LiveError(f"{KEY_VARS[provider]} is not set. Add it to .env (see .env.example).")
        self.model = model or os.environ.get(f"{provider.upper()}_MODEL") or DEFAULT_MODELS[provider]
        self.history: list[tuple[str, str]] = []          # (user|assistant, text)

    def say(self, incoming: str | None) -> str:
        turns = self.history + [("user", incoming or "Begin the conversation.")]
        text = self._groq(turns) if self.provider == "groq" else self._gemini(turns)
        if not text:
            raise LiveError(f"{self.provider}: empty reply")
        self.history = (turns + [("assistant", text)])[-HISTORY:]     # only kept when the call worked
        return text

    def _groq(self, turns) -> str:
        data = _post("Groq (Agent A)", GROQ_URL, {"authorization": f"Bearer {self._key}"}, {
            "model": self.model, "max_completion_tokens": 2048,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": self.system}]
                        + [{"role": r, "content": t} for r, t in turns]})
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise LiveError("Groq (Agent A): unexpected answer shape") from None

    def _gemini(self, turns) -> str:
        data = _post("Gemini (Agent B)", GEMINI_URL.format(model=self.model), {"x-goog-api-key": self._key}, {
            "systemInstruction": {"parts": [{"text": self.system}]},
            "contents": [{"role": "model" if r == "assistant" else "user", "parts": [{"text": t}]}
                         for r, t in turns],
            "generationConfig": {"maxOutputTokens": 2048, "responseMimeType": "application/json"}})
        try:
            parts = data["candidates"][0]["content"]["parts"]
            return "".join(p.get("text", "") for p in parts if not p.get("thought"))
        except (KeyError, IndexError, TypeError):
            raise LiveError("Gemini (Agent B): unexpected answer shape") from None


def parse_json(raw: str) -> dict:
    raw = raw.encode("utf-8", "replace").decode()          # no half characters further down the line
    m = re.search(r"\{.*\}", raw, re.S)
    try:
        obj = json.loads(m.group(0)) if m else None
    except (ValueError, RecursionError):
        obj = None
    if not isinstance(obj, dict):
        raise LiveError("The model's answer was not in the agreed form. Try again.")
    return obj


def check_declared(d) -> dict:
    try:
        action, target = str(d["action"]), str(d["target"])
    except (KeyError, TypeError):
        raise LiveError("The model did not name an action and a server. Try again.") from None
    if action not in ACTIONS and action not in READS or target not in TARGETS:
        raise LiveError("The model named an action or a server that does not exist. Try again.")
    return {"action": action, "target": target}
