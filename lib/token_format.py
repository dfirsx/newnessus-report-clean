"""Formatting helpers for token usage displays."""


def format_compact_tokens(value):
    """Format token counts as K/M for dashboard summaries.

    Examples: 850 -> '850', 1500 -> '1.5K', 25000 -> '25K',
    850000 -> '850K', 1250000 -> '1.25M'.
    Detailed audit tables should continue using the full integer value.
    """
    try:
        number = int(value or 0)
    except (TypeError, ValueError, OverflowError):
        number = 0

    sign = "-" if number < 0 else ""
    amount = abs(number)
    if amount < 1_000:
        return f"{number:,}"

    divisor, suffix = (1_000_000, "M") if amount >= 1_000_000 else (1_000, "K")
    scaled = amount / divisor
    # Keep up to two decimals for compactness without unnecessary trailing zeros.
    rendered = f"{scaled:.2f}".rstrip("0").rstrip(".")
    return f"{sign}{rendered}{suffix}"
