import asyncio

from ai_guardrail_lite import Config, create_guardrail


async def main():
    guard = create_guardrail(Config(mode="REDACT"))
    result = await guard.check_parts(["Summarize the support request.", "Contact person@example.test"])
    assert result.allowed
    assert result.sanitized_parts[1] == "Contact [REDACTED_EMAIL]"
    print(result.sanitized_parts)


if __name__ == "__main__":
    asyncio.run(main())
