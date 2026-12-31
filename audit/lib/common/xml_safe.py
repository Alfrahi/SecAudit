"""Bounded, DTD/entity-safe XML parsing helpers using the Python stdlib."""
from __future__ import annotations

import codecs
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.parsers import expat

from .paths import open_nofollow_regular

# 10 MiB ceiling accommodates Android manifests, resource XML, FlowDroid output,
# and UI hierarchy dumps without allowing unbounded memory growth.
DEFAULT_MAX_XML_BYTES = 10 * 1024 * 1024

# Matches xml.etree.ElementTree's internal namespace separator convention so
# expat outputs ``uri}local`` and Clark notation simply prepends ``{``.
_NS_SEP = "}"


def _clark_name(name: str) -> str:
    if _NS_SEP in name:
        return "{" + name
    return name


def _reject_doctype(*_args: object, **_kwargs: object) -> None:
    raise ValueError("XML DTD/DOCTYPE declarations are forbidden")


def _reject_entity(*_args: object, **_kwargs: object) -> None:
    raise ValueError("XML entity declarations are forbidden")


def _reject_external_entity(*_args: object, **_kwargs: object) -> int:
    raise ValueError("XML external entity references are forbidden")


def safe_xml_fromstring(
    data: str | bytes,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
) -> ET.Element:
    """Parse XML text or bytes while enforcing size limits and rejecting DTDs/entities.

    Uses ``xml.parsers.expat`` directly so DTD, entity, unparsed-entity, and
    external-entity handlers are guaranteed to be active on every Python 3.11+
    runtime (the C-accelerated ``ET.XMLParser`` does not expose ``.parser``).

    Raises:
        ValueError: If input exceeds ``max_bytes`` or contains DTD, entity, or
            external entity declarations/references.
        xml.etree.ElementTree.ParseError: If the XML syntax is invalid.
    """
    if isinstance(data, str):
        if len(data) > max_bytes:
            raise ValueError(
                f"XML payload exceeds maximum allowed size ({max_bytes} bytes)"
            )
        encoder = codecs.getincrementalencoder("utf-8")()
        parts: list[bytes] = []
        total = 0
        chunk_chars = 65536
        for idx in range(0, len(data), chunk_chars):
            chunk = encoder.encode(
                data[idx:idx + chunk_chars],
                final=(idx + chunk_chars >= len(data)),
            )
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"XML payload exceeds maximum allowed size ({max_bytes} bytes)"
                )
            parts.append(chunk)
        raw = b"".join(parts)
        encoding: str | None = "utf-8"
    else:
        if isinstance(data, (bytes, bytearray)) and len(data) > max_bytes:
            raise ValueError(
                f"XML payload exceeds maximum allowed size ({max_bytes} bytes)"
            )
        raw = data if isinstance(data, bytes) else bytes(data)
        encoding = None

    if len(raw) > max_bytes:
        raise ValueError(
            f"XML payload exceeds maximum allowed size ({max_bytes} bytes)"
        )

    builder = ET.TreeBuilder()
    xp = expat.ParserCreate(encoding, _NS_SEP)
    xp.buffer_text = True
    xp.StartDoctypeDeclHandler = _reject_doctype
    xp.EntityDeclHandler = _reject_entity
    xp.UnparsedEntityDeclHandler = _reject_entity
    xp.ExternalEntityRefHandler = _reject_external_entity
    if hasattr(expat, "XML_PARAM_ENTITY_PARSING_NEVER"):
        xp.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def _on_start(name: str, attrs: dict[str, str]) -> None:
        if attrs:
            norm_attrs = {_clark_name(k): v for k, v in attrs.items()}
        else:
            norm_attrs = {}
        builder.start(_clark_name(name), norm_attrs)

    def _on_end(name: str) -> None:
        builder.end(_clark_name(name))

    xp.StartElementHandler = _on_start
    xp.EndElementHandler = _on_end
    xp.CharacterDataHandler = builder.data

    try:
        xp.Parse(raw, True)
    except expat.ExpatError as exc:
        err = ET.ParseError(str(exc))
        err.code = exc.code
        err.position = (exc.lineno, exc.offset)
        raise err from exc

    return builder.close()


def safe_xml_parse(
    path: Path | str,
    *,
    max_bytes: int = DEFAULT_MAX_XML_BYTES,
) -> ET.ElementTree[ET.Element]:
    """Read and parse an XML file with bounded size, symlink/FIFO refusal, and DTD/entity rejection.

    Opens the file with ``O_NOFOLLOW`` + ``O_NONBLOCK`` (verifying ``S_ISREG``)
    and reads at most ``max_bytes + 1`` bytes directly from the open descriptor
    so symlinks, FIFOs, and oversized files cannot bypass checks or block.
    """
    p = Path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = open_nofollow_regular(p, flags)
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    with fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(
            f"XML file exceeds maximum allowed size ({max_bytes} bytes): {p.name}"
        )
    return ET.ElementTree(safe_xml_fromstring(raw, max_bytes=max_bytes))
