"""Image file names (shared by the engine's coverage and the hygiene pack).

Intake flags a binary whose magic bytes name an image format
(``git.image_format``, flag ``image:<format>``). Magic bytes alone do not make
a file an image to the tools that use it: a GIF header in front of a JSP page
is a polyglot, and a server runs it by its name. Both the engine (benign
coverage, SPEC 5.6) and ``hygiene/binary-file`` therefore treat a flagged
binary as an image only under one of these names. Rule packs import this
module rather than ``codeveto.engine``.
"""

from __future__ import annotations

__all__ = ["IMAGE_EXTENSIONS", "has_image_name"]

IMAGE_EXTENSIONS = frozenset(
    # Formats intake recognizes by magic bytes, plus the TIFF-based camera raw
    # formats that share TIFF's magic.
    """
    png apng jpg jpeg jpe jfif pjpeg pjp gif webp ico bmp dib tif tiff avif avifs
    heic heics heif heifs hif dng cr2 nef nrw arw srf sr2 orf pef rw2
    """.split()  # noqa: SIM905
)
"""Lower-case file extensions (without the dot) that name an image format."""


def has_image_name(path: str) -> bool:
    """Does the last component of ``path`` end in an image extension (any case)?"""
    name = path.rsplit("/", 1)[-1]
    return "." in name.lstrip(".") and name.rsplit(".", 1)[-1].lower() in IMAGE_EXTENSIONS
