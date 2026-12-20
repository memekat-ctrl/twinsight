"""The only place that talks to the language model (Groq).

Every call sets temperature, seed and an explicit output-token limit (Groq's free tier rejects
requests that ask for more output than its per-minute limit). Rate limits are waited out once,
up to a configured maximum; every other failure becomes an LLMError with a clear message,
never a crash, and never a message containing the key.

An LLMError's message is shown to the user as it is, so it is always one of TwinSight's own sentences: it never
names the provider, a setting, a file or the provider's own error text. Those details go to the server log
(`docker compose logs backend`), with any key or organization id hidden.
"""
import logging
import re
import time
from collections.abc import Callable
from typing import Protocol

from app.core.config import Settings

THINK_BLOCK = re.compile(r"<think>.*?</think>", re.S | re.I)
logger = logging.getLogger(__name__)

# What the user reads when the AI service fails for a reason they cannot fix themselves.
NOT_CONFIGURED = "The AI service is not configured. Ask an administrator."
UNAVAILABLE = "The AI service is not available right now. Try again later, or ask an administrator if it keeps happening."
CANNOT_PROCESS = "The AI service could not process this request. Try again later."


class LLMError(RuntimeError):
    """A user-facing reason the model could not answer.

    `too_large` is set when the provider refused the request for its size; `limit` and `requested` carry the token
    numbers the provider reported (per request, including the requested output), when it reported them."""

    def __init__(self, message: str, *, too_large: bool = False, limit: int | None = None, requested: int | None = None) -> None:
        super().__init__(message)
        self.too_large, self.limit, self.requested = too_large, limit, requested


# Groq's 413 body: "Request too large for model `m` in organization `org_x` service tier `on_demand` on tokens per
# minute (TPM): Limit 6000, Requested 9500, please reduce your message size and try again." The numbers are the
# useful part; the organization id and any key are not shown to anyone.
TOO_LARGE_NUMBERS = re.compile(r"Limit\s+(\d+)\s*,\s*Requested\s+(\d+)", re.I)
ORG_ID = re.compile(r"org_[A-Za-z0-9]+")


def too_large_error(exc, status_code: int = 413) -> LLMError:
    """Turn a provider's 'request too large' refusal into an LLMError that keeps the reason and the numbers."""
    text = _safe_message(exc)
    numbers = TOO_LARGE_NUMBERS.search(text)
    limit, requested = (int(numbers.group(1)), int(numbers.group(2))) if numbers else (None, None)
    logger.warning("AI provider refused a request as too large (%s): %s", status_code, text or "no detail was given")
    if limit is not None:
        detail = (f"the service allows {limit} tokens per request on this plan and this request needed {requested} "
                  f"(facts, conversation and the room left for the answer).")
    else:   # the provider's own words can name its model: they stay in the log
        detail = "the request was larger than the service accepts."
    return LLMError(f"The AI service refused the request as too large ({status_code}): {detail}",
                    too_large=True, limit=limit, requested=requested)


class LLMClient(Protocol):
    model: str

    def complete(self, messages: list[dict], max_tokens: int, temperature: float, json_mode: bool = False) -> str: ...


def strip_reasoning(text: str) -> str:
    """Remove a model's written-out reasoning so only the answer is shown and checked.
    An unfinished <think> block (the model ran out of tokens) leaves nothing usable."""
    text = THINK_BLOCK.sub("", text or "")
    if re.search(r"<think>", text, re.I):
        text = text[:re.search(r"<think>", text, re.I).start()]
    return text.strip()


class GroqClient:
    def __init__(self, settings: Settings, sleep: Callable[[float], None] = time.sleep) -> None:
        if settings.groq_api_key is None or not settings.groq_api_key.get_secret_value().strip():
            logger.warning("AI request not sent: TWINSIGHT_GROQ_API_KEY is not set.")
            raise LLMError(NOT_CONFIGURED)
        from groq import Groq  # imported here so tests never need network access

        self._client = Groq(api_key=settings.groq_api_key.get_secret_value(), timeout=settings.llm_timeout_seconds,
                            max_retries=0)
        self._settings = settings
        self._sleep = sleep
        self.model = settings.llm_model
        self.last_usage: dict | None = None
        self.last_finish_reason: str | None = None   # "length" when the provider stopped at max_completion_tokens

    def _create(self, **kwargs):
        import groq

        for attempt in (1, 2):
            try:
                return self._client.chat.completions.create(**kwargs)
            except groq.RateLimitError as exc:
                wait = _retry_after(exc)
                if attempt == 2 or wait is None or wait > self._settings.llm_rate_limit_max_wait_seconds:
                    logger.warning("AI provider rate limit (retry-after %s): %s", wait, _safe_message(exc))
                    raise LLMError("The AI service is busy (rate limit). Please try again in a minute.") from exc
                self._sleep(wait)
            except groq.AuthenticationError as exc:
                logger.error("AI provider rejected the API key (check TWINSIGHT_GROQ_API_KEY): %s", _safe_message(exc))
                raise LLMError(NOT_CONFIGURED) from exc
            except (groq.APIConnectionError, groq.APITimeoutError) as exc:
                logger.warning("AI provider could not be reached: %s: %s", type(exc).__name__, _safe_message(exc))
                raise LLMError("The AI service could not be reached.") from exc
            except groq.BadRequestError as exc:
                if kwargs.pop("response_format", None) is not None:  # model without JSON mode: try plain once
                    continue
                logger.warning("AI provider refused the request (400): %s", _safe_message(exc))
                raise LLMError(CANNOT_PROCESS) from exc
            except groq.APIStatusError as exc:
                if getattr(exc, "status_code", None) == 413:
                    raise too_large_error(exc) from exc
                logger.warning("AI provider returned an error (%s): %s", exc.status_code, _safe_message(exc) or "no detail was given")
                raise LLMError(UNAVAILABLE) from exc
            except groq.APIError as exc:   # anything else the provider's client reports (for example an unreadable reply)
                logger.warning("Unexpected AI provider error: %s: %s", type(exc).__name__, _safe_message(exc))
                raise LLMError(UNAVAILABLE) from exc
        logger.warning("AI provider gave no answer after the retry.")
        raise LLMError(UNAVAILABLE)

    def complete(self, messages: list[dict], max_tokens: int, temperature: float, json_mode: bool = False) -> str:
        # AI: The only place a request leaves for the AI service. It carries the messages the callers built plus the
        # model settings; the API key comes from the server's environment and is never part of a prompt or a stored reply.
        kwargs = dict(model=self.model, messages=messages, temperature=temperature, seed=self._settings.llm_seed,
                      max_completion_tokens=max_tokens)
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        if self._settings.llm_reasoning_format:
            kwargs["reasoning_format"] = self._settings.llm_reasoning_format
        response = self._create(**kwargs)
        self.last_finish_reason = getattr(response.choices[0], "finish_reason", None)
        usage = getattr(response, "usage", None)  # Groq's own token counts for this call, when it reports them
        self.last_usage = ({k: getattr(usage, k, None) for k in ("prompt_tokens", "completion_tokens", "total_tokens")}
                           if usage is not None else None)
        return strip_reasoning(response.choices[0].message.content or "")


def _retry_after(exc) -> float | None:
    try:
        value = exc.response.headers.get("retry-after")
        return float(value) if value is not None else None
    except (AttributeError, ValueError, TypeError):
        return None


def _safe_message(exc) -> str:
    """The provider's own words, with any key or organization id hidden, kept short."""
    body = getattr(exc, "body", None)
    text = ""
    if isinstance(body, dict):   # Groq's structured error body: {"error": {"message": ..., "type": ..., "code": ...}}
        text = str((body.get("error") or {}).get("message") or "") if isinstance(body.get("error"), dict) else ""
    text = text or str(getattr(exc, "message", "") or exc)
    text = re.sub(r"gsk_[A-Za-z0-9]+", "[key hidden]", text)
    text = ORG_ID.sub("[organization hidden]", text)
    return text[:300]
