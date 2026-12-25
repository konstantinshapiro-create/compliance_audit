import os
from typing import Any
import litellm
from pydantic import BaseModel, Field


class LLMConfig(BaseModel):
    """Provider-agnostic model configuration loaded from environment or code."""
    model: str = Field(default="ollama/llama3:latest")
    api_base: str | None = Field(default=None)
    api_key: str | None = Field(default=None)
    fallback_models: list[str] = Field(default_factory=list)
    temperature: float = Field(default=0.0)
    max_retries: int = Field(default=2)
    timeout_seconds: int = Field(default=60)

    @classmethod
    def from_env(cls) -> "LLMConfig":
        raw_fallbacks = os.getenv("LLM_FALLBACK_MODELS", "").strip()
        fallbacks = [m.strip() for m in raw_fallbacks.split(",") if m.strip()] if raw_fallbacks else []
        return cls(
            model=os.getenv("LLM_MODEL", "ollama/llama3:latest"),
            api_base=os.getenv("LLM_API_BASE") or None,
            api_key=os.getenv("LLM_API_KEY") or None,
            fallback_models=fallbacks,
            temperature=float(os.getenv("LLM_TEMPERATURE", "0.0")),
            max_retries=int(os.getenv("LLM_MAX_RETRIES", "2")),
            timeout_seconds=int(os.getenv("LLM_TIMEOUT_SECONDS", "60")),
        )


class LiteLLMClient:
    """
    Model-agnostic LLM adapter supporting Ollama, AWS Bedrock (via IAM/boto3),
    OpenAI, Azure OpenAI, Anthropic, and Gemini via LiteLLM.
    """

    def __init__(self, config: LLMConfig | None = None):
        self.config = config or LLMConfig.from_env()

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "num_retries": self.config.max_retries,
            "timeout": self.config.timeout_seconds,
        }
        if self.config.api_base:
            kwargs["api_base"] = self.config.api_base
        if self.config.api_key:
            kwargs["api_key"] = self.config.api_key
        if self.config.fallback_models:
            kwargs["fallbacks"] = self.config.fallback_models
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        response = litellm.completion(**kwargs)
        msg = response.choices[0].message

        normalized_tool_calls = None
        if getattr(msg, "tool_calls", None):
            normalized_tool_calls = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.function.name,
                        "arguments": tc.function.arguments or "{}",
                    },
                }
                for tc in msg.tool_calls
            ]

        return {
            "role": "assistant",
            "content": msg.content,
            "tool_calls": normalized_tool_calls,
        }
