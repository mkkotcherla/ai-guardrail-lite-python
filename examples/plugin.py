import asyncio

from ai_guardrail_lite import Config, Plugin, PluginFinding, Redaction, create_guardrail


def internal_tag(context):
    tag = "INTERNAL_ONLY"
    offset = context.prompt.find(tag)
    if offset < 0:
        return ()
    return (PluginFinding("INTERNAL_TAG", redaction=Redaction(offset, offset + len(tag), "[REDACTED_TAG]")),)


async def main():
    guard = create_guardrail(Config(mode="REDACT", plugins=(Plugin("internal-tag", 10, internal_tag),)))
    result = await guard.check("Remove INTERNAL_ONLY before sending.")
    assert result.sanitized_prompt == "Remove [REDACTED_TAG] before sending."
    print(result.sanitized_prompt)


if __name__ == "__main__":
    asyncio.run(main())
