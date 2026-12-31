"""Bounded property-list decoding for untrusted bundle metadata.

``plistlib`` already refuses XML entity expansion, but a binary plist
(``bplist00``) is decoded through an object memo table: many entries can
reference one shared array or dictionary, so a tiny file can describe a
graph whose tree expansion is exponentially larger than the input, or a
graph that references itself.  Materialising such a graph is cheap (the
memo keeps one object per table entry); walking, serialising or rendering
it as a tree is not.

``safe_plist_loads`` decodes with ``plistlib`` and then validates the
decoded graph iteratively before callers use it:

- every visit counts against ``max_nodes``, including each repeat visit
  to a shared subtree, so exponential sharing exhausts the budget while
  the traversal is still small;
- a container already on the active ancestor chain is a cycle and is
  rejected (a shared subtree reached from a sibling position is not an
  ancestor, so ordinary sharing under the node budget still parses);
- nesting deeper than ``max_depth`` is rejected, and decoder recursion
  failures on over-deep input are normalised to ``ValueError``.

The defaults are generous for real bundle metadata (``Info.plist``,
provisioning profiles, code-signature entitlements) while staying far
below any expansion that could exhaust memory downstream.
"""
from __future__ import annotations

import plistlib
from typing import Any

__all__ = ["safe_plist_loads"]

DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 20_000


def safe_plist_loads(
    blob: bytes,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
) -> Any:
    """Decode a plist and reject cyclic, over-deep or over-large graphs.

    Raises ``ValueError`` when the decoded graph contains a cycle,
    exceeds ``max_depth`` nesting levels, or would be visited more than
    ``max_nodes`` times when expanded as a tree (shared subtrees are
    counted once per occurrence).  Malformed input keeps the decoder's
    own exception (an ``Exception`` subclass callers already handle).
    """
    if max_depth < 1 or max_nodes < 1:
        raise ValueError("property list limits must be positive")
    try:
        parsed = plistlib.loads(blob)
    except RecursionError as exc:
        raise ValueError("property list nesting exceeds decoder limits") from exc
    _validate_plist_graph(parsed, max_depth=max_depth, max_nodes=max_nodes)
    return parsed


def _validate_plist_graph(value: Any, *, max_depth: int, max_nodes: int) -> None:
    """Iteratively bound-check a decoded plist graph (see module docstring)."""
    visited = 0
    active: set[int] = set()
    # Stack entries are (node, depth, is_exit): children are pushed above
    # their parent's exit marker, so ``active`` holds exactly the ancestor
    # chain of the node being entered.
    stack: list[tuple[Any, int, bool]] = [(value, 1, False)]
    while stack:
        node, depth, is_exit = stack.pop()
        if is_exit:
            active.discard(id(node))
            continue
        visited += 1
        if visited > max_nodes:
            raise ValueError("property list node limit exceeded")
        if depth > max_depth:
            raise ValueError("property list depth limit exceeded")
        if isinstance(node, dict):
            node_id = id(node)
            if node_id in active:
                raise ValueError("property list contains a cycle")
            active.add(node_id)
            stack.append((node, depth, True))
            for child in node.values():
                stack.append((child, depth + 1, False))
        elif isinstance(node, (list, tuple)):
            node_id = id(node)
            if node_id in active:
                raise ValueError("property list contains a cycle")
            active.add(node_id)
            stack.append((node, depth, True))
            for child in node:
                stack.append((child, depth + 1, False))
