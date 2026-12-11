"""
LLM clients for DOA's LangGraph reasoning nodes and the analyst narrative.

This module builds the primary chat model from the OLLAMA_* settings, through
Ollama's API or (DOA_LLM_PROVIDER=openai) an OpenAI-compatible Chat Completions
API, and the optional fallback chat model through the same API.
"""
import os
import logging
from typing import Dict, Any, Optional
from dotenv import load_dotenv
from langchain_ollama import ChatOllama

# Load environment variables
load_dotenv()

# Configure logging
logger = logging.getLogger(__name__)

# LLM configuration
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral:latest")
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_TEMPERATURE = float(os.getenv("OLLAMA_TEMPERATURE", "0.0"))
# Timeout for individual LLM HTTP calls (seconds). Default 300s to allow
# SecLLM:latest (7.2B) adequate time for first inference (cold model load).
OLLAMA_TIMEOUT = float(os.getenv("OLLAMA_TIMEOUT", "300"))
# The primary model's API. "ollama" (the default): Ollama's /api/chat at OLLAMA_HOST.
# "openai": an OpenAI-compatible Chat Completions API (the PDM router,
# https://llm-router.example.org/v1/chat/completions) at OLLAMA_HOST, with OLLAMA_APIKEY
# as its Bearer key and OLLAMA_MODEL as the model; num_predict becomes max_tokens.
DOA_LLM_PROVIDER = os.getenv("DOA_LLM_PROVIDER", "ollama").strip().lower() or "ollama"
OLLAMA_APIKEY = os.getenv("OLLAMA_APIKEY", "").strip()

# Decode determinism. temperature=0 gives greedy decoding, which is usually but
# not contractually reproducible, and an unset num_ctx leaves the context window
# at the server's default so a longer prompt can be truncated differently from
# one run to the next. Both matter for a measurement campaign and for nothing
# else, so both are unset by default and only sent when configured — with
# neither set the request is byte-identical to the previous behaviour.
OLLAMA_SEED = os.getenv("OLLAMA_SEED", "").strip()
OLLAMA_NUM_CTX = os.getenv("OLLAMA_NUM_CTX", "").strip()


def _decode_options() -> Dict[str, Any]:
    """Optional ChatOllama kwargs that pin decoding; empty unless configured."""
    options: Dict[str, Any] = {}
    for name, raw in (("seed", OLLAMA_SEED), ("num_ctx", OLLAMA_NUM_CTX)):
        if not raw:
            continue
        try:
            options[name] = int(raw)
        except ValueError:
            logger.warning("Ignoring non-integer %s=%r", name.upper(), raw)
    return options

# Fallback LLM configuration. When the primary endpoint is slow/unreachable
# (e.g. ollama.example.org runs SecLLM on CPU), the runtime switches to this one.
OLLAMA_FALLBACK_HOST = os.getenv("OLLAMA_FALLBACK_HOST", "")
OLLAMA_FALLBACK_MODEL = os.getenv("OLLAMA_FALLBACK_MODEL", "")
OLLAMA_FALLBACK_TIMEOUT = float(os.getenv("OLLAMA_FALLBACK_TIMEOUT", str(OLLAMA_TIMEOUT)))


def _normalize_ollama_base_url(url: str) -> str:
    """Normalize known Ollama endpoint URLs to the API base URL.

    Users may provide discovery/health endpoints like `/api/tags`.
    Chat clients require the Ollama server base URL instead.
    """
    cleaned = (url or "").strip().rstrip("/")
    if cleaned.endswith("/api/tags"):
        return cleaned[: -len("/api/tags")]
    return cleaned


def _openai_base_url(url: str) -> str:
    """An OpenAI-compatible API's base URL (".../v1") from the host, the base URL
    or the full chat-completions URL."""
    cleaned = (url or "").strip().rstrip("/")
    if cleaned.endswith("/chat/completions"):
        cleaned = cleaned[: -len("/chat/completions")]
    return cleaned if cleaned.endswith("/v1") else f"{cleaned}/v1"


def _openai_chat(model: str, host: str, timeout: float, num_predict: Optional[int], label: str):
    """DOA_LLM_PROVIDER=openai: *model* through the OpenAI-compatible API at *host*,
    with OLLAMA_APIKEY as its Bearer key. *label*: primary or fallback, for the log."""
    from langchain_openai import ChatOpenAI

    seed = _decode_options().get("seed")
    base_url = _openai_base_url(host)
    llm = ChatOpenAI(
        model=model,
        base_url=base_url,
        api_key=OLLAMA_APIKEY or "not-set",
        temperature=OLLAMA_TEMPERATURE,
        timeout=timeout,
        max_retries=0,
        disable_streaming=True,
        **({"seed": seed} if seed is not None else {}),
        **({"max_tokens": num_predict} if num_predict else {}),
    )
    logger.info(
        f"Successfully initialized OpenAI-compatible {label} LLM with model: {model} (base_url={base_url}, "
        f"timeout={timeout}s, streaming=disabled" + (f", max_tokens={num_predict}" if num_predict else "")
        + ("" if OLLAMA_APIKEY else ", no OLLAMA_APIKEY set") + ")"
    )
    return llm

# Initialize the LLM
def initialize_llm(timeout: Optional[float] = None, num_predict: Optional[int] = None):
    """Initialize the primary LLM with proper error handling.

    *timeout* overrides OLLAMA_TIMEOUT for this client (the report-description
    rewrite gives up after its own, much shorter deadline). *num_predict* caps
    the tokens one reply may generate (the analyst narrative's
    DOA_LLM_NARRATIVE_NUM_PREDICT); unset, the model's own default applies."""
    if DOA_LLM_PROVIDER == "openai":
        try:
            return _openai_chat(OLLAMA_MODEL, OLLAMA_HOST, OLLAMA_TIMEOUT if timeout is None else timeout,
                                num_predict, "primary")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Failed to initialize the OpenAI-compatible LLM: {str(e)}")
            logger.warning("Falling back to basic operation without LLM")
            return None
    try:
        base_url = _normalize_ollama_base_url(OLLAMA_HOST)
        llm = ChatOllama(
            model=OLLAMA_MODEL,
            base_url=base_url,
            temperature=OLLAMA_TEMPERATURE,
            sync_client_kwargs={"timeout": OLLAMA_TIMEOUT if timeout is None else timeout},
            disable_streaming=True,
            **_decode_options(),
            **({"num_predict": num_predict} if num_predict else {}),
        )
        logger.info(
            f"Successfully initialized Ollama LLM with model: {OLLAMA_MODEL} (base_url={base_url}, "
            f"timeout={OLLAMA_TIMEOUT if timeout is None else timeout}s, streaming=disabled"
            + (f", num_predict={num_predict}" if num_predict else "") + ")"
        )
        if _decode_options():
            logger.info("Pinned decode options: %s", _decode_options())
        return llm
    except Exception as e:
        logger.warning(f"Failed to initialize Ollama LLM: {str(e)}")
        logger.warning("Falling back to basic operation without LLM")
        return None


def initialize_fallback_llm():
    """Initialize the fallback LLM (used when the primary times out / errors).

    Returns ``None`` when no fallback is configured via
    ``OLLAMA_FALLBACK_HOST`` / ``OLLAMA_FALLBACK_MODEL``. With DOA_LLM_PROVIDER=openai
    the fallback is OLLAMA_FALLBACK_MODEL through the same OpenAI-compatible API
    (OLLAMA_FALLBACK_HOST, else OLLAMA_HOST), e.g. qwen3.8-flash behind secllm:latest.
    """
    if DOA_LLM_PROVIDER == "openai":
        if not OLLAMA_FALLBACK_MODEL:
            return None
        try:
            return _openai_chat(OLLAMA_FALLBACK_MODEL, OLLAMA_FALLBACK_HOST or OLLAMA_HOST,
                                OLLAMA_FALLBACK_TIMEOUT, None, "fallback")
        except Exception as e:  # noqa: BLE001
            logger.warning("Failed to initialize the OpenAI-compatible fallback LLM: %s", e)
            return None
    if not OLLAMA_FALLBACK_HOST or not OLLAMA_FALLBACK_MODEL:
        return None
    try:
        base_url = _normalize_ollama_base_url(OLLAMA_FALLBACK_HOST)
        llm = ChatOllama(
            model=OLLAMA_FALLBACK_MODEL,
            base_url=base_url,
            temperature=OLLAMA_TEMPERATURE,
            sync_client_kwargs={"timeout": OLLAMA_FALLBACK_TIMEOUT},
            disable_streaming=True,
            **_decode_options(),
        )
        logger.info(
            "Initialized fallback Ollama LLM: model=%s base_url=%s timeout=%ss",
            OLLAMA_FALLBACK_MODEL, base_url, OLLAMA_FALLBACK_TIMEOUT,
        )
        return llm
    except Exception as e:  # noqa: BLE001
        logger.warning("Failed to initialize fallback Ollama LLM: %s", e)
        return None
