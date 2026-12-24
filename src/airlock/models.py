"""Model access for the planner and the quarantined model.

Airlock only needs one capability from a model: given a system prompt and a user message,
return an object that validates against a Pydantic schema. Keeping the interface that narrow
means tests can use a scripted fake, and a different provider can be added by implementing one
method.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, TypeVar, cast

from pydantic import BaseModel

if TYPE_CHECKING:
    from anthropic.types.beta import BetaOutputConfigParam

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)


class ModelError(RuntimeError):
    """The model call failed, was refused, or returned nothing usable."""


@dataclass
class Usage:
    """Token counts summed over every call a model object made, per model that served them.

    A refusal fallback can serve a call on a different model, so counts are kept by the model
    name the API reports, which is what pricing depends on.
    """

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0


class StructuredModel(Protocol):
    def complete(self, system: str, user: str, schema: type[T]) -> T: ...


class AnthropicModel:
    """Claude via the official SDK, with structured outputs.

    Uses server-side refusal fallbacks (``fallbacks="default"``) so a request declined by a
    safety classifier is retried on a suitable model inside the same call.
    """

    def __init__(
        self,
        model: str = "claude-opus-5-5",
        effort: str = "medium",
        max_tokens: int = 16_000,
    ) -> None:
        import anthropic  # imported lazily so the core runtime has no hard dependency on it

        self._anthropic = anthropic
        self.client = anthropic.Anthropic()
        self.model = model
        self.effort = effort
        self.max_tokens = max_tokens
        self.usage: dict[str, Usage] = {}
        self._usage_lock = threading.Lock()

    def complete(self, system: str, user: str, schema: type[T]) -> T:
        a = self._anthropic
        try:
            response = self.client.beta.messages.parse(
                model=self.model,
                max_tokens=self.max_tokens,
                # The planner's system prompt (rules plus tool list) is identical across runs,
                # so cache it. Prompts below the model's minimum cacheable size are not cached.
                system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                messages=[{"role": "user", "content": user}],
                output_format=schema,
                output_config=cast("BetaOutputConfigParam", {"effort": self.effort}),
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except a.RateLimitError as exc:
            raise ModelError(f"rate limited after retries: {exc}") from exc
        except a.APIStatusError as exc:
            raise ModelError(f"API error {exc.status_code}: {exc.message}") from exc
        except a.APIConnectionError as exc:
            raise ModelError(f"could not reach the API: {exc}") from exc
        except TypeError as exc:
            # Raised by the SDK when no API key or other credentials are configured.
            if "authentication" in str(exc).lower():
                raise ModelError("no Claude API credentials configured") from exc
            raise

        # Count usage first: refused or truncated calls are still billed.
        usage = response.usage
        with self._usage_lock:
            u = self.usage.setdefault(response.model, Usage())
            u.calls += 1
            u.input_tokens += usage.input_tokens or 0
            u.output_tokens += usage.output_tokens or 0
            u.cache_read_input_tokens += usage.cache_read_input_tokens or 0
            u.cache_creation_input_tokens += usage.cache_creation_input_tokens or 0
        if response.stop_reason == "refusal":
            raise ModelError("the model declined this request")
        if response.stop_reason == "max_tokens":
            raise ModelError("the response hit max_tokens before finishing")
        parsed = response.parsed_output
        if parsed is None:
            raise ModelError("the model returned no structured output")
        log.info(
            "model=%s input_tokens=%s output_tokens=%s",
            response.model,
            usage.input_tokens,
            usage.output_tokens,
        )
        return parsed
