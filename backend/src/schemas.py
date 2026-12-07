"""Pydantic schemas for the Zayka multi-dialect SQL conversion API."""

from typing import Literal
from pydantic import BaseModel, Field

DialectName = Literal["postgres", "mysql", "oracle"]


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    sqlglot_version: str


class ConvertTextRequest(BaseModel):
    sql: str = Field(..., description="Source SQL content to convert.")
    source_dialect: DialectName = Field(
        default="postgres",
        description="Source SQL dialect ('postgres', 'mysql', or 'oracle').",
    )
    target_dialect: DialectName = Field(
        default="mysql",
        description="Target SQL dialect ('postgres', 'mysql', or 'oracle').",
    )


class ConversionIssue(BaseModel):
    level: Literal["warning", "error"]
    message: str
    statement_index: int | None = None
    statement_preview: str | None = None
    suggestion: str | None = None


class ConversionStats(BaseModel):
    input_statements: int
    converted_statements: int
    failed_statements: int
    warning_count: int
    error_count: int


class ConversionResponse(BaseModel):
    success: bool
    status: Literal["complete", "converted_with_warnings", "partial", "failed"]
    source_dialect: DialectName
    target_dialect: DialectName
    converted_sql: str
    warnings: list[ConversionIssue]
    errors: list[ConversionIssue]
    input_statement_count: int
    converted_statement_count: int
    failed_statement_count: int
    stats: ConversionStats
