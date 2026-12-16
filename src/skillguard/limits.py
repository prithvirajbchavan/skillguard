"""Safety limits for untrusted input. One place so every front end agrees."""

from __future__ import annotations

from dataclasses import dataclass


class InputRejectedError(Exception):
    """Raised when input is unsafe or unsupported. The message is user-friendly."""


@dataclass(frozen=True)
class Limits:
    max_files: int = 200
    max_file_bytes: int = 2 * 1024 * 1024
    max_total_bytes: int = 20 * 1024 * 1024
    max_upload_bytes: int = 10 * 1024 * 1024
    max_compression_ratio: int = 100
    max_path_length: int = 240


DEFAULT_LIMITS = Limits()
