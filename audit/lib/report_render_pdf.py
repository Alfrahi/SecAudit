"""Opt-in PDF report export behind a detected rendering backend.

The PDF format is deliberately not a core dependency: it reuses the sanitized,
self-contained, CSP-protected HTML report (inline CSS, no external references,
print stylesheet) and hands it to whichever backend is installed:

- the optional Python ``weasyprint`` package (in-process), or
- a local Chromium/Chrome binary launched headless through
  :func:`common.exec.run` — argv list only, never a shell string.

When no backend is installed, :class:`PdfBackendUnavailable` is raised with an
actionable installation message; when a detected backend fails,
:class:`PdfRenderError` is raised naming the failure.  Neither path ever
writes a placeholder or empty ``.pdf`` file.  External resource loading is
refused in both backends: the source HTML is self-contained, WeasyPrint runs
behind a fetcher that rejects every non-``data:`` URL, and the headless
browser starts with networking and background fetches disabled, JavaScript
off, an unresolvable host-resolver rule set, and an isolated per-run
``--user-data-dir`` profile (the HTML's own
``Content-Security-Policy`` ``default-src 'none'`` is additionally enforced by
the renderer itself).

Opt-in branding passes through unchanged: the rendered HTML already carries
the organization byline and footer text, and a configured logo is embedded as
a ``data:`` URI — the one scheme both backends accept — so a branded PDF
needs no separate header/footer plumbing here and stays fully offline.
"""
from __future__ import annotations

import os
from typing import Callable
from urllib.parse import urlsplit

from . import common as C
from .report_render_common import _as_v1
from .report_render_html import render_html

#: Upper bound on one headless-browser render, so a wedged browser process
#: cannot hang the report stage.  Generous: the input is a single local file.
_CHROMIUM_TIMEOUT_SEC = 120

#: Binary names probed on PATH for a local Chromium-family renderer.
_CHROMIUM_CANDIDATES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
)

#: Headless flags for the print-to-PDF run.  The renderer sandbox is never
#: weakened (no ``--no-sandbox``); networking/background fetches are disabled
#: on top of the document's own CSP, JavaScript is off (the report HTML is
#: fully rendered markup and needs no scripting), the host resolver cannot
#: resolve any name (every lookup answers NOTFOUND, so no referenced host
#: can be reached even if a reference survived sanitisation), and page
#: chrome (headers/footers) is off because the report carries its own
#: layout and metadata.  The per-run ``--user-data-dir`` is added by the
#: caller so the browser never touches the operator's real profile.
_CHROMIUM_FLAGS = (
    "--headless",
    "--disable-gpu",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-javascript",
    "--host-resolver-rules=MAP * ~NOTFOUND",
    "--no-pdf-header-footer",
)

_PDF_MAGIC = b"%PDF"


class PdfBackendUnavailable(RuntimeError):
    """No PDF rendering backend is installed.

    Carries an actionable message naming both supported installation options;
    the report stage treats it like any other refused render — the failure is
    named on stderr, nothing is written, and the run exits non-zero.
    """


class PdfRenderError(RuntimeError):
    """An installed PDF backend failed to produce a valid PDF document."""


def _install_hint() -> str:
    """Actionable installation guidance for the no-backend failure."""
    return (
        "PDF export needs one optional rendering backend, and none is installed. "
        "Install either: (1) the Python renderer — `pip install 'secaudit[pdf]'` "
        "(installs weasyprint; requires the system Pango libraries) — or "
        "(2) a Chromium/Chrome browser on PATH "
        f"(one of: {', '.join(_CHROMIUM_CANDIDATES)}). "
        "No report file was written."
    )


def _weasyprint_available() -> bool:
    """True when the optional in-process renderer can be imported.

    A module-level function so tests (and operators diagnosing an
    environment) can probe or patch the detection independently of a render.
    Catches every import failure shape: a missing package (ImportError) and
    a package whose native Pango bindings fail to load (OSError/AttributeError).
    """
    try:
        import weasyprint  # noqa: F401
    except Exception:
        return False
    return True


def _deny_external_fetcher(url: str, *args: object, **kwargs: object):
    """WeasyPrint url_fetcher that refuses every non-``data:`` resource.

    The report HTML is self-contained (inline CSS, no external references), so
    any fetch attempt means the document grew a reference it must not have:
    refuse loudly instead of silently loading it.
    """
    scheme = urlsplit(str(url)).scheme.lower()
    if scheme != "data":
        raise ValueError(
            f"external resource blocked during PDF rendering: {C.redact(str(url))}")
    from weasyprint import default_url_fetcher  # lazy: only on the allowed path
    return default_url_fetcher(url, *args, **kwargs)


def _render_with_weasyprint(html_text: str) -> bytes:
    """Render HTML to PDF bytes with the in-process WeasyPrint engine."""
    try:
        from weasyprint import HTML
    except Exception as exc:  # ImportError, or OSError when Pango is absent
        raise PdfBackendUnavailable(_install_hint()) from exc
    try:
        return HTML(
            string=html_text,
            base_url="",  # relative references resolve to nothing, by design
            url_fetcher=_deny_external_fetcher,
        ).write_pdf()
    except PdfBackendUnavailable:
        raise
    except Exception as exc:
        raise PdfRenderError(
            f"weasyprint PDF rendering failed: {type(exc).__name__}: "
            f"{C.redact(str(exc))}") from exc


def find_chromium() -> str | None:
    """The first Chromium-family binary on PATH, or None."""
    for name in _CHROMIUM_CANDIDATES:
        path = C.which(name)
        if path:
            return path
    return None


def _render_with_chromium(html_text: str, binary: str) -> bytes:
    """Render HTML to PDF bytes with a headless Chromium/Chrome subprocess.

    The document is written to a fresh 0600 file (``O_CREAT | O_EXCL`` — a
    pre-existing path is refused, never truncated) inside a private
    ``common.temp_dir()`` directory and handed over as a ``file://`` URI;
    the browser runs with an isolated ``--user-data-dir`` profile inside
    that same directory through ``common.exec.run`` (argv list, minimal
    environment, process-group reaping on timeout) and never sees a shell.
    A non-zero exit, a timeout, or an output file without a PDF header is
    an honest failure — no partial file is ever returned.
    """
    with C.temp_dir(prefix="secaudit-pdf-") as tmp_dir:
        src = tmp_dir / "report.html"
        fd = os.open(src, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        # The open mode is masked by the process umask; pin the exact mode
        # so the document is 0600 regardless of the caller's umask.
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html_text)
        profile_dir = tmp_dir / "chromium-profile"
        profile_dir.mkdir()
        dst = tmp_dir / "report.pdf"
        cmd = [
            binary,
            *_CHROMIUM_FLAGS,
            f"--user-data-dir={profile_dir}",
            f"--print-to-pdf={dst}",
            src.resolve().as_uri(),
        ]
        proc = C.run(cmd, timeout=_CHROMIUM_TIMEOUT_SEC)
        if proc.returncode != 0:
            detail = C.redact((proc.stderr or "").strip()[-2000:])
            raise PdfRenderError(
                f"headless browser PDF rendering failed (exit {proc.returncode})"
                + (f": {detail}" if detail else ""))
        if not dst.is_file():
            raise PdfRenderError(
                "headless browser reported success but wrote no PDF output")
        data = dst.read_bytes()
        if not data.startswith(_PDF_MAGIC):
            raise PdfRenderError(
                "headless browser output is not a PDF document; refusing to "
                "write it as one")
        return data


def render_pdf(
    findings: list[dict],
    context: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    html: str | None = None,
    backends: list[Callable[[str], bytes]] | None = None,
) -> bytes:
    """Render the report as PDF bytes via the first available backend.

    ``html`` replaces the generated HTML report (the sanitized, CSP-protected
    print document) — used by callers that already hold it.  ``backends``
    overrides the backend chain in order (each callable maps HTML text to PDF
    bytes); the default chain is the in-process WeasyPrint engine followed by
    a headless Chromium/Chrome subprocess.  When nothing is installed,
    :class:`PdfBackendUnavailable` is raised; when every detected backend
    fails, :class:`PdfRenderError` is raised.  Nothing is written here —
    callers own the output path.
    """
    html_text = html if html is not None else render_html(
        [_as_v1(f) for f in findings], context=context, cfg=cfg)
    if backends is not None:
        chain: list[tuple[str, Callable[[str], bytes]]] = [
            (f"backend[{i}]", fn) for i, fn in enumerate(backends)
        ]
    else:
        chain = []
        if _weasyprint_available():
            chain.append(("weasyprint", _render_with_weasyprint))
        browser = find_chromium()
        if browser:
            # Bind the narrowed value first: a nested def's default is checked
            # outside the enclosing truthiness narrowing.
            _browser_bin: str = browser

            def _browser_backend(text: str, _bin: str = _browser_bin) -> bytes:
                return _render_with_chromium(text, _bin)

            chain.append((f"headless browser ({browser})", _browser_backend))
    if not chain:
        raise PdfBackendUnavailable(_install_hint())
    errors: list[str] = []
    for name, backend in chain:
        try:
            data = backend(html_text)
        except PdfBackendUnavailable:
            raise
        except Exception as exc:
            # One broken backend must not hide a working one further down the
            # chain; the failure is recorded and the next backend is tried.
            errors.append(f"{name}: {type(exc).__name__}: {C.redact(str(exc))[:300]}")
            C.warn(f"PDF backend '{name}' failed: {type(exc).__name__}")
            continue
        if not isinstance(data, (bytes, bytearray)) or not bytes(data).startswith(_PDF_MAGIC):
            errors.append(f"{name}: produced no PDF document")
            C.warn(f"PDF backend '{name}' produced no PDF document")
            continue
        return bytes(data)
    raise PdfRenderError(
        "all PDF rendering backends failed — " + "; ".join(errors))
