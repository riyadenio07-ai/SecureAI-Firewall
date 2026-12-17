"""Mock chatbot. A simulation so the workflow works without any external API.

It only ever receives the SANITIZED prompt. To use a real AI service later,
replace the body of get_chatbot_reply() - and keep sending only the sanitized
prompt. Never put API keys in the code; use an .env file.
"""

LABEL = "MOCK / SIMULATION - this is not a real AI response"


def get_chatbot_reply(sanitized_prompt: str, status: str) -> dict[str, str]:
    """Return a simulated chatbot reply using only the sanitized prompt."""
    text = (
        "Simulated reply. No external AI service was contacted; a real AI model would "
        "answer here. The chatbot received %d sanitized characters."
        % len(sanitized_prompt)
    )
    if status == "suspicious":
        text += " (This prompt was flagged as suspicious by the firewall.)"
    return {"label": LABEL, "text": text}
