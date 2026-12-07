"""FastAPI application entry point for Zayka — Bidirectional SQL Converter."""

from __future__ import annotations

import os
import sys
from pathlib import Path, PurePosixPath

import sqlglot
from fastapi import FastAPI, File, Form, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

if __package__ in (None, ""):
    # Support running `python src/main.py` or `python main.py` directly.
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src.converter import convert_sql
    from src.schemas import ConversionResponse, ConvertTextRequest, DialectName, HealthResponse
else:
    from .converter import convert_sql
    from .schemas import ConversionResponse, ConvertTextRequest, DialectName, HealthResponse

APP_VERSION = "1.0.0"
MAX_UPLOAD_BYTES = int(os.getenv("ZAYKA_MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
ALLOWED_EXTENSIONS = {".sql"}
VALID_DIALECTS: set[str] = {"postgres", "mysql", "oracle"}

_default_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]
_env_origins = os.getenv("ZAYKA_CORS_ORIGINS", "")
ALLOWED_ORIGINS = (
    [origin.strip() for origin in _env_origins.split(",") if origin.strip()]
    if _env_origins
    else _default_origins
)

app = FastAPI(
    title="Zayka API",
    description="Convert SQL between PostgreSQL, MySQL, and Oracle.",
    version=APP_VERSION,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


def _validate_extension(filename: str | None) -> None:
    """Validate uploaded file extension without trusting path components."""
    if not filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A .sql file is required.",
        )
    normalized = filename.replace("\\", "/")
    suffix = PurePosixPath(normalized).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Please upload a .sql file.",
        )


def _validate_dialects(source_dialect: str, target_dialect: str) -> tuple[DialectName, DialectName]:
    if source_dialect not in VALID_DIALECTS or target_dialect not in VALID_DIALECTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Dialects must be 'postgres', 'mysql', or 'oracle'.",
        )
    if source_dialect == target_dialect:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Source and target dialects must be different.",
        )
    return source_dialect, target_dialect  # type: ignore[return-value]


def _decode_utf8(raw_bytes: bytes) -> str:
    """Decode uploaded bytes strictly as UTF-8 (stripping optional BOM)."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be UTF-8 encoded plain text SQL.",
        ) from exc

    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    return text


def _run_conversion(
    sql_text: str,
    source_dialect: DialectName,
    target_dialect: DialectName,
) -> ConversionResponse:
    """Validate non-empty SQL and execute AST-based conversion."""
    if not sql_text or not sql_text.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SQL input cannot be empty.",
        )

    try:
        return convert_sql(
            sql_text,
            source_dialect=source_dialect,
            target_dialect=target_dialect,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@app.get("/api/health", response_model=HealthResponse, tags=["health"])
async def health_check() -> HealthResponse:
    """Return service health and engine metadata."""
    return HealthResponse(
        status="ok",
        service="Zayka",
        version=APP_VERSION,
        sqlglot_version=sqlglot.__version__,
    )


@app.post("/api/convert", response_model=ConversionResponse, tags=["convert"])
async def convert_sql_file(
    file: UploadFile = File(...),
    source_dialect: str = Form("postgres"),
    target_dialect: str = Form("mysql"),
) -> ConversionResponse:
    """Convert an uploaded .sql file between PostgreSQL and MySQL in memory."""
    src, tgt = _validate_dialects(source_dialect, target_dialect)
    _validate_extension(file.filename)

    try:
        raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    finally:
        await file.close()

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        max_mb = MAX_UPLOAD_BYTES // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Uploaded file exceeds the {max_mb} MB size limit.",
        )

    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded SQL file is empty.",
        )

    sql_text = _decode_utf8(raw_bytes)
    return _run_conversion(sql_text, src, tgt)


@app.post("/api/convert/text", response_model=ConversionResponse, tags=["convert"])
async def convert_sql_text(payload: ConvertTextRequest) -> ConversionResponse:
    """Convert pasted SQL text between PostgreSQL and MySQL."""
    src, tgt = _validate_dialects(payload.source_dialect, payload.target_dialect)
    encoded_size = len(payload.sql.encode("utf-8"))
    if encoded_size > MAX_UPLOAD_BYTES:
        max_mb = MAX_UPLOAD_BYTES // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"SQL input exceeds the {max_mb} MB size limit.",
        )

    return _run_conversion(payload.sql, src, tgt)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "src.main:app",
        host=os.getenv("ZAYKA_HOST", "127.0.0.1"),
        port=int(os.getenv("ZAYKA_PORT", "8000")),
        reload=True,
    )
