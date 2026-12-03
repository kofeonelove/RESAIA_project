"""Exact 95% Wilson score confidence intervals for binomial proportions."""
import math

Z_95 = 1.959963984540054


def wilson_ci(k, n, z=Z_95):
    """Return `(p_hat, low, high)` 95% Wilson score confidence interval.

    Returns `(None, None, None)` when `n <= 0`.
    """
    if n is None or n <= 0:
        return None, None, None
    k = float(k)
    n = float(n)
    p_hat = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p_hat + z2 / (2.0 * n)) / denom
    radicand = max(0.0, (p_hat * (1.0 - p_hat) / n) + (z2 / (4.0 * n * n)))
    half = (z / denom) * math.sqrt(radicand)
    low = max(0.0, center - half)
    high = min(1.0, center + half)
    return round(p_hat, 6), round(low, 6), round(high, 6)


def wilson_dict(k, n, z=Z_95):
    """Return structured dict `{'k': k, 'n': n, 'rate': p, 'ci95_low': lo, 'ci95_high': hi}`."""
    p_hat, lo, hi = wilson_ci(k, n, z=z)
    return {
        "k": int(k) if k is not None else 0,
        "n": int(n) if n is not None else 0,
        "rate": p_hat,
        "ci95_low": lo,
        "ci95_high": hi,
    }


def fmt_rate_ci(k, n):
    """Format `k/n` as `XX.X% [lo, hi]` for compact report tables."""
    p_hat, lo, hi = wilson_ci(k, n)
    if p_hat is None:
        return "n/a"
    return f"{100 * p_hat:.1f}% [{100 * lo:.1f}, {100 * hi:.1f}]"
