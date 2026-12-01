"""
gateway.csp
-----------
A Content-Security-Policy for a page that carries its own inline `<style>`/`<script>`.

The global policy (`gateway_csp`) has no 'unsafe-inline', so an inline block is refused by the
browser. The few pages ARC serves with one (its error pages, wschat's demo page) used to be the
reason the policy could only run in Report-Only mode. Instead each of them sends a policy of its
own, built here from the page itself: the sha256 of each inline block is listed, so exactly that
code runs and nothing else does - an injected `<script>` has a different hash and is still refused.

The gateway adds the global policy only to a response that does not already have one, so a page
that sends this loses nothing and the rest of the site keeps the strict default.
"""

from __future__ import annotations

import base64
import hashlib
import re

_STYLE_BLOCK = re.compile(r"<style\b[^>]*>(.*?)</style>", re.DOTALL | re.IGNORECASE)
# an inline script has no src attribute; a <script src=...> is covered by 'self'
_SCRIPT_BLOCK = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)


def source_hash(code: str) -> str:
    """The CSP hash source for one inline block: `'sha256-<base64 of the SHA-256 of its text>'`."""
    digest = hashlib.sha256(code.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def inline_page_csp(html: str, *, connect: str = "") -> str:
    """The policy for `html`: nothing is allowed except its own inline `<style>` and `<script>`
    blocks (by hash). `connect` is what fetch/XHR/WebSocket may reach (`connect-src`); empty means
    nothing at all."""
    styles = " ".join(source_hash(block) for block in _STYLE_BLOCK.findall(html))
    scripts = " ".join(source_hash(block) for block in _SCRIPT_BLOCK.findall(html))
    parts = ["default-src 'none'"]
    if scripts:
        parts.append(f"script-src {scripts}")
    if styles:
        parts.append(f"style-src {styles}")
    if connect:
        parts.append(f"connect-src {connect}")
    parts += ["base-uri 'none'", "form-action 'none'", "frame-ancestors 'self'"]
    return "; ".join(parts)


# an origin another plugin may ask the policy to allow: a scheme, a host and an optional port, nothing else (no
# space or semicolon that could add a directive of its own, no path, no quote)
_ORIGIN = re.compile(r"^https?://(?:\*\.)?[A-Za-z0-9.-]+(?::\d{1,5})?$")
_EXTRA_DIRECTIVES = ("img-src", "frame-src", "media-src")


def merge_sources(policy: str, extra: dict[str, list[str]]) -> str:
    """`policy` with extra origins allowed for `img-src`, `frame-src` and `media-src`. A directive the policy
    already has takes the origins after its own sources; one it lacks is created from `default-src` (which is what a
    missing directive falls back to) plus the origins, so allowing an origin never loosens anything else. Anything
    that is not a plain origin, or a directive that is not one of those three, is ignored."""
    wanted: dict[str, list[str]] = {}
    for name, origins in (extra or {}).items():
        if name in _EXTRA_DIRECTIVES:
            good = [o for o in origins if isinstance(o, str) and _ORIGIN.match(o)]
            if good:
                wanted[name] = good
    if not wanted:
        return policy
    parts = [p.strip() for p in policy.split(";") if p.strip()]
    by_name = {p.split()[0].lower(): i for i, p in enumerate(parts)}
    default_sources = parts[by_name["default-src"]].split()[1:] if "default-src" in by_name else []
    for name, origins in wanted.items():
        if name in by_name:
            current = parts[by_name[name]].split()
            parts[by_name[name]] = " ".join(current + [o for o in origins if o not in current])
        else:
            parts.append(" ".join([name, *default_sources, *origins]))
    return "; ".join(parts)
