"""Interactive CLI entrypoint running NimbusOps with persistent sessions & tracing."""

from __future__ import annotations

import asyncio
import logging
import uuid

from dotenv import load_dotenv

from nimbusops.agent import build_runner
from nimbusops.config import NimbusOpsConfig
from nimbusops.observability.logging_config import configure_structured_logging, log_structured


async def run_cli_session() -> None:
    """Run an interactive terminal session backed by DatabaseSessionService."""
    load_dotenv()
    config = NimbusOpsConfig.from_env()
    logger = configure_structured_logging()
    runner = build_runner(config)

    user_id = "oncall-engineer"
    session_id = f"sess-{uuid.uuid4().hex[:8]}"
    await runner.session_service.create_session(
        app_name=config.app_name,
        user_id=user_id,
        session_id=session_id,
        state={"user_id": user_id},
    )

    log_structured(
        logger,
        logging.INFO,
        "SESSION_STARTED",
        "NimbusOps interactive CLI session ready.",
        session_id=session_id,
        fast_model=config.fast_model,
        reasoning_model=config.reasoning_model,
    )

    from google.genai import types  # pylint: disable=import-outside-toplevel

    while True:
        try:
            prompt = input("\n[NimbusOps] > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not prompt or prompt.lower() in {"exit", "quit", "/quit"}:
            break

        user_msg = types.Content(role="user", parts=[types.Part(text=prompt)])
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session_id,
            new_message=user_msg,
        ):
            if event.is_final_response() and event.content and event.content.parts:
                reply = "\n".join(p.text for p in event.content.parts if getattr(p, "text", None))
                log_structured(
                    logger,
                    logging.INFO,
                    "AGENT_RESPONSE_DELIVERED",
                    reply,
                    session_id=session_id,
                )


def main() -> None:
    """Synchronous console script wrapper."""
    asyncio.run(run_cli_session())


if __name__ == "__main__":
    main()
