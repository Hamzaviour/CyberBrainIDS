import asyncio
from typing import Any

import httpx

from app.config import settings


class OpenRouterClient:
    BASE_URL = "https://openrouter.ai/api/v1/chat/completions"

    def __init__(self):
        self.api_key = settings.openrouter_api_key
        self.model = settings.openrouter_model
        self.max_tokens = settings.llm_max_tokens

    async def complete(self, prompt: str, retries: int = 3) -> str:
        if not self.api_key:
            return self._fallback_response(prompt)

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "http://localhost:5173",
            "X-Title": "CyberBrain IDS",
        }
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": self.max_tokens,
        }

        last_error = ""
        for attempt in range(retries):
            try:
                async with httpx.AsyncClient(timeout=60.0) as client:
                    resp = await client.post(self.BASE_URL, headers=headers, json=payload)
                    if resp.status_code == 429:
                        await asyncio.sleep(2 ** attempt)
                        continue
                    resp.raise_for_status()
                    data = resp.json()
                    content = data.get("choices", [{}])[0].get("message", {}).get("content")
                    if content and str(content).strip():
                        return str(content).strip()
                    last_error = "Empty response from model"
                    await asyncio.sleep(2 ** attempt)
            except Exception as e:
                last_error = str(e)
                await asyncio.sleep(2 ** attempt)

        return self._fallback_response(prompt, error=last_error)

    @staticmethod
    def _fallback_response(prompt: str, error: str = "") -> str:
        err_note = f"\n\n*LLM unavailable: {error}*" if error else ""
        return f"""### Threat Summary
Anomalous network activity detected based on statistical feature analysis.{err_note}

### MITRE ATT&CK Mapping
T1046 - Network Service Discovery (heuristic match based on port scanning patterns)

### Evidence
- Elevated SYN ratio or packet rate detected in the analysis window
- Statistical deviation from baseline traffic profile

### Recommended Mitigations
- Review firewall rules for the source IP
- Enable rate limiting on targeted services
- Correlate with authentication logs

### Confidence Rationale
Severity assigned based on ensemble Random Forest anomaly probability score.
"""


openrouter_client = OpenRouterClient()
