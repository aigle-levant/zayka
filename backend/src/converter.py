"""AST-based bidirectional PostgreSQL <-> MySQL conversion engine powered by SQLGlot."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError
from sqlglot.tokens import TokenType

from .oracle_support import (
    convert_oracle_to_target,
    split_oracle_statements,
    transform_ast_for_oracle,
)
from .schemas import ConversionIssue, ConversionResponse, ConversionStats, DialectName

_DIALECT_LABELS: dict[DialectName, str] = {
    "postgres": "PostgreSQL",
    "mysql": "MySQL",
    "oracle": "Oracle",
}

# Never log user SQL contents via SQLGlot's internal logger.
logging.getLogger("sqlglot").setLevel(logging.CRITICAL)

_COPY_STDIN_HEADER_RE = re.compile(
    r"^\s*COPY\b.+\bFROM\s+stdin\s*;\s*(?:--.*)?$",
    re.IGNORECASE,
)

_MYSQL_CONDITIONAL_COMMENT_RE = re.compile(r"^/\*!\d+.*?\*/\s*;?$", re.DOTALL)
_MYSQL_DELIMITER_LINE_RE = re.compile(r"^\s*DELIMITER\s+(\S+)\s*$", re.IGNORECASE)
_MYSQL_TRIGGER_HEADER_RE = re.compile(
    r"^\s*CREATE\s+"
    r"(?:DEFINER\s*=\s*(?:\S+|'[^']*'@'[^']*'|`[^`]+`@`[^`]+`)\s+)?"
    r"TRIGGER\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?P<trigger_name>(?:`[^`]+`|\"[^\"]+\"|\w+)(?:\.(?:`[^`]+`|\"[^\"]+\"|\w+))?)\s+"
    r"(?P<timing>BEFORE|AFTER)\s+"
    r"(?P<event>INSERT|UPDATE|DELETE)\s+"
    r"ON\s+(?P<table_name>(?:`[^`]+`|\"[^\"]+\"|\w+)(?:\.(?:`[^`]+`|\"[^\"]+\"|\w+))?)\s+"
    r"FOR\s+EACH\s+ROW\s+"
    r"(?:(?P<order>FOLLOWS|PRECEDES)\s+(?:`[^`]+`|\"[^\"]+\"|\w+)\s+)?"
    r"(?P<body>.+)$",
    re.IGNORECASE | re.DOTALL,
)

_PG_TRIGGER_FN_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+"
    r"(?P<fn_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s*\(\s*\)\s+"
    r"RETURNS\s+TRIGGER\b.*?"
    r"\bAS\s+(?:(?P<tag>\$[A-Za-z0-9_]*\$)(?P<dollar_body>.*?)(?P=tag)|'(?P<sq_body>(?:''|[^'])*)')",
    re.IGNORECASE | re.DOTALL,
)

_PG_TRIGGER_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+"
    r"(?P<trigger_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s+"
    r"(?P<timing>BEFORE|AFTER|INSTEAD\s+OF)\s+"
    r"(?P<events>(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE|TRUNCATE)(?:\s+OR\s+(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE|TRUNCATE))*)\s+"
    r"ON\s+(?P<table_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s+"
    r"(?:FROM\s+\S+\s+)?"
    r"(?:NOT\s+DEFERRABLE\s+|DEFERRABLE\s+|INITIALLY\s+(?:DEFERRED|IMMEDIATE)\s+)*"
    r"(?:REFERENCING\s+.+?\s+)?"
    r"(?:FOR\s+(?:EACH\s+)?(?P<granularity>ROW|STATEMENT)\s+)?"
    r"(?:WHEN\s*\((?P<when_cond>.+?)\)\s+)?"
    r"EXECUTE\s+(?:FUNCTION|PROCEDURE)\s+"
    r"(?P<fn_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s*\(\s*\)\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)

_PG_SESSION_SETTINGS = {
    "statement_timeout",
    "lock_timeout",
    "idle_in_transaction_session_timeout",
    "transaction_timeout",
    "client_encoding",
    "standard_conforming_strings",
    "check_function_bodies",
    "xmloption",
    "client_min_messages",
    "row_security",
    "default_tablespace",
    "default_table_access_method",
    "default_with_oids",
    "search_path",
}

_MYSQL_SESSION_SETTINGS = {
    "names",
    "character_set_client",
    "character_set_results",
    "collation_connection",
    "foreign_key_checks",
    "unique_checks",
    "sql_mode",
    "time_zone",
    "autocommit",
    "sql_notes",
}

_UNSUPPORTED_INDEX_METHODS = {"gin", "gist", "spgist", "brin"}

_SERIAL_TYPE_MAP = {
    exp.DataType.Type.SMALLSERIAL: ("SMALLINT", "SMALLSERIAL"),
    exp.DataType.Type.SERIAL: ("INT", "SERIAL"),
    exp.DataType.Type.BIGSERIAL: ("BIGINT", "BIGSERIAL"),
}

_MYSQL_BLOB_TYPES = {
    exp.DataType.Type.BLOB,
    exp.DataType.Type.TINYBLOB,
    exp.DataType.Type.MEDIUMBLOB,
    exp.DataType.Type.LONGBLOB,
    exp.DataType.Type.VARBINARY,
    exp.DataType.Type.BINARY,
}

_MYSQL_INT_WIDTH_TYPES = {
    exp.DataType.Type.TINYINT,
    exp.DataType.Type.SMALLINT,
    exp.DataType.Type.MEDIUMINT,
    exp.DataType.Type.INT,
    exp.DataType.Type.BIGINT,
}

_MYSQL_UNSIGNED_MAP = {
    exp.DataType.Type.UTINYINT: ("SMALLINT", "TINYINT UNSIGNED"),
    exp.DataType.Type.USMALLINT: ("INT", "SMALLINT UNSIGNED"),
    exp.DataType.Type.UMEDIUMINT: ("INT", "MEDIUMINT UNSIGNED"),
    exp.DataType.Type.UINT: ("BIGINT", "INT UNSIGNED"),
    exp.DataType.Type.UBIGINT: ("DECIMAL(20, 0)", "BIGINT UNSIGNED"),
}

_UNSUPPORTED_PG_TYPES = {
    "TSVECTOR": "MySQL does not have a TSVECTOR type; use TEXT/VARCHAR with a FULLTEXT index.",
    "TSQUERY": "MySQL does not have a TSQUERY type; rewrite full-text queries using MATCH ... AGAINST.",
    "POINT": "PostgreSQL geometric POINT syntax differs from MySQL spatial POINT.",
    "POLYGON": "PostgreSQL geometric POLYGON syntax differs from MySQL spatial POLYGON.",
    "LINE": "MySQL does not have a native PostgreSQL LINE type.",
    "LSEG": "MySQL does not have a native PostgreSQL LSEG type.",
    "BOX": "MySQL does not have a native PostgreSQL BOX type.",
    "PATH": "MySQL does not have a native PostgreSQL PATH type.",
    "CIRCLE": "MySQL does not have a native PostgreSQL CIRCLE type.",
    "JSONPATH": "MySQL does not have a JSONPATH column type; use JSON functions such as JSON_EXTRACT.",
    "INT4RANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
    "INT8RANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
    "NUMRANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
    "TSRANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
    "TSTZRANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
    "DATERANGE": "MySQL does not support PostgreSQL range types; split into start/end columns.",
}


@dataclass
class _Segment:
    kind: str  # "sql" | "copy_stdin"
    text: str


@dataclass
class _StatementContext:
    index: int
    preview: str
    warnings: list[ConversionIssue] = field(default_factory=list)
    errors: list[ConversionIssue] = field(default_factory=list)

    def warn(self, message: str, suggestion: str | None = None) -> None:
        self.warnings.append(
            ConversionIssue(
                level="warning",
                statement_index=self.index,
                message=message,
                statement_preview=self.preview,
                suggestion=suggestion,
            )
        )

    def error(self, message: str, suggestion: str | None = None) -> None:
        self.errors.append(
            ConversionIssue(
                level="error",
                statement_index=self.index,
                message=message,
                statement_preview=self.preview,
                suggestion=suggestion,
            )
        )


def _preview(sql: str, limit: int = 120) -> str:
    compact = " ".join(sql.strip().split())
    if len(compact) <= limit:
        return compact
    return compact[: limit - 3] + "..."


def _split_copy_blocks(sql_text: str) -> list[_Segment]:
    """Separate PostgreSQL COPY ... FROM stdin data blocks from SQL statements."""
    segments: list[_Segment] = []
    sql_buffer: list[str] = []
    lines = sql_text.splitlines(keepends=True)
    i = 0

    while i < len(lines):
        line = lines[i]
        if _COPY_STDIN_HEADER_RE.match(line):
            if sql_buffer:
                joined = "".join(sql_buffer).strip()
                if joined:
                    segments.append(_Segment(kind="sql", text=joined))
                sql_buffer = []

            copy_lines = [line]
            i += 1
            while i < len(lines):
                copy_lines.append(lines[i])
                if lines[i].strip() == r"\.":
                    i += 1
                    break
                i += 1
            segments.append(_Segment(kind="copy_stdin", text="".join(copy_lines).strip()))
            continue

        sql_buffer.append(line)
        i += 1

    if sql_buffer:
        joined = "".join(sql_buffer).strip()
        if joined:
            segments.append(_Segment(kind="sql", text=joined))

    return segments


def _is_comment_or_whitespace_only(text: str, dialect_name: DialectName) -> bool:
    stripped = text.strip()
    if not stripped:
        return True
    try:
        tokens = sqlglot.Dialect.get_or_raise(dialect_name).tokenize(stripped)
        return len(tokens) == 0
    except TokenError:
        return False


def _split_by_custom_delimiter(text: str, delimiter: str) -> list[str]:
    """Split SQL text by a custom MySQL DELIMITER outside quotes and comments."""
    statements: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)
    delim_len = len(delimiter)
    in_single = False
    in_double = False
    in_backtick = False
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            buf.append(ch)
            if ch == "*" and nxt == "/":
                buf.append("/")
                i += 2
                in_block_comment = False
                continue
            i += 1
            continue

        if in_single:
            buf.append(ch)
            if ch == "\\" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == "'" and nxt == "'":
                buf.append("'")
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            buf.append(ch)
            if ch == "\\" and nxt:
                buf.append(nxt)
                i += 2
                continue
            if ch == '"' and nxt == '"':
                buf.append('"')
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if in_backtick:
            buf.append(ch)
            if ch == "`":
                in_backtick = False
            i += 1
            continue

        if (ch == "-" and nxt == "-") or ch == "#":
            in_line_comment = True
            buf.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            buf.append("/*")
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "`":
            in_backtick = True
            buf.append(ch)
            i += 1
            continue

        if text.startswith(delimiter, i):
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += delim_len
            continue

        buf.append(ch)
        i += 1

    trailing = "".join(buf).strip()
    if trailing:
        statements.append(trailing)
    return statements


def _split_semicolon_preserving_begin_end(sql_chunk: str, dialect_name: DialectName) -> list[str]:
    """Split SQL chunk on top-level semicolons while keeping BEGIN ... END trigger blocks intact."""
    try:
        dialect = sqlglot.Dialect.get_or_raise(dialect_name)
        tokens = dialect.tokenize(sql_chunk)
    except TokenError:
        return [sql_chunk.strip()] if sql_chunk.strip() else []

    if not tokens:
        return []

    statements: list[str] = []
    start_offset = 0
    begin_depth = 0
    in_trigger_def = False

    for idx, token in enumerate(tokens):
        ttype = token.token_type

        if ttype == TokenType.CREATE:
            # Look ahead briefly for compound-body DDL keywords before BEGIN
            lookahead = {t.text.upper() for t in tokens[idx : idx + 12]}
            if lookahead & {"TRIGGER", "PROCEDURE", "FUNCTION", "EVENT"}:
                in_trigger_def = True

        if in_trigger_def and ttype == TokenType.BEGIN:
            begin_depth += 1
        elif in_trigger_def and ttype == TokenType.END:
            nxt_upper = tokens[idx + 1].text.upper() if idx + 1 < len(tokens) else ""
            if nxt_upper not in ("IF", "CASE", "LOOP", "WHILE", "REPEAT"):
                begin_depth = max(0, begin_depth - 1)

        if ttype == TokenType.SEMICOLON and begin_depth == 0:
            raw_stmt = sql_chunk[start_offset : token.end + 1].strip()
            if raw_stmt and raw_stmt != ";":
                statements.append(raw_stmt)
            start_offset = token.end + 1
            in_trigger_def = False

    trailing = sql_chunk[start_offset:].strip()
    if trailing and not _is_comment_or_whitespace_only(trailing, dialect_name):
        statements.append(trailing)

    return [stmt for stmt in statements if not _is_comment_or_whitespace_only(stmt, dialect_name)]


def _split_sql_statements(sql_chunk: str, dialect_name: DialectName) -> list[str]:
    """Split a SQL chunk into individual statements using SQLGlot's dialect tokenizer."""
    if dialect_name == "oracle":
        return split_oracle_statements(
            sql_chunk,
            _split_semicolon_preserving_begin_end,
            _is_comment_or_whitespace_only,
        )
    if dialect_name != "mysql":
        return _split_semicolon_preserving_begin_end(sql_chunk, dialect_name)

    # MySQL scripts often use DELIMITER // ... END // DELIMITER ;
    statements: list[str] = []
    current_delim = ";"
    buf_lines: list[str] = []

    def _flush_buffer() -> None:
        chunk = "".join(buf_lines).strip()
        buf_lines.clear()
        if not chunk:
            return
        if current_delim == ";":
            statements.extend(_split_semicolon_preserving_begin_end(chunk, "mysql"))
        else:
            for part in _split_by_custom_delimiter(chunk, current_delim):
                if part and not _is_comment_or_whitespace_only(part, "mysql"):
                    statements.append(part)

    for line in sql_chunk.splitlines(keepends=True):
        m = _MYSQL_DELIMITER_LINE_RE.match(line)
        if m:
            _flush_buffer()
            current_delim = m.group(1)
            continue
        buf_lines.append(line)

    _flush_buffer()
    return [stmt for stmt in statements if not _is_comment_or_whitespace_only(stmt, dialect_name)]


# ---------------------------------------------------------------------------
# PostgreSQL -> MySQL helpers
# ---------------------------------------------------------------------------


def _pg_strip_public_schema(node: exp.Expression, ctx: _StatementContext) -> None:
    stripped_public = False
    other_schemas: set[str] = set()

    for table in node.find_all(exp.Table):
        db_expr = table.args.get("db")
        if db_expr is None:
            continue
        db_name = db_expr.name if isinstance(db_expr, exp.Identifier) else str(db_expr)
        if db_name.lower() == "public":
            table.set("db", None)
            stripped_public = True
        elif db_name:
            other_schemas.add(db_name)

    if stripped_public:
        ctx.warn(
            "Removed PostgreSQL 'public.' schema qualifier so objects target the active MySQL database.",
        )
    if other_schemas:
        joined = ", ".join(sorted(other_schemas))
        ctx.warn(
            f"Retained schema qualifier(s) ({joined}) as MySQL database prefix.",
            suggestion="Ensure matching MySQL databases exist or remove schema prefixes before importing.",
        )


def _is_nextval_call(expr: exp.Expression | None) -> bool:
    if expr is None:
        return False
    for func in expr.find_all(exp.Anonymous, exp.Func):
        name = func.name if hasattr(func, "name") else ""
        if isinstance(func, exp.Anonymous):
            name = func.this if isinstance(func.this, str) else str(func.this)
        if name.lower() == "nextval":
            return True
    return False


def _has_constraint_kind(col_def: exp.ColumnDef, kind_cls: type[exp.ColumnConstraintKind]) -> bool:
    return any(isinstance(c.kind, kind_cls) for c in col_def.constraints)


def _ensure_not_null_and_auto_increment(col_def: exp.ColumnDef) -> None:
    existing = list(col_def.constraints)
    other = [
        c
        for c in existing
        if not isinstance(
            c.kind,
            (
                exp.NotNullColumnConstraint,
                exp.AutoIncrementColumnConstraint,
                exp.PrimaryKeyColumnConstraint,
            ),
        )
    ]
    pk = [c for c in existing if isinstance(c.kind, exp.PrimaryKeyColumnConstraint)]
    ordered: list[exp.ColumnConstraint] = [
        exp.ColumnConstraint(kind=exp.NotNullColumnConstraint(allow_null=False)),
        exp.ColumnConstraint(kind=exp.AutoIncrementColumnConstraint()),
        *pk,
        *other,
    ]
    col_def.set("constraints", ordered)


def _pg_transform_column_def(col_def: exp.ColumnDef, ctx: _StatementContext, table_has_pk_on_col: bool) -> None:
    kind = col_def.kind
    if not isinstance(kind, exp.DataType):
        return

    col_name = col_def.name
    dtype = kind.this

    if dtype in _SERIAL_TYPE_MAP:
        mysql_int, pg_name = _SERIAL_TYPE_MAP[dtype]
        col_def.set("kind", exp.DataType.build(mysql_int))
        _ensure_not_null_and_auto_increment(col_def)
        is_pk = table_has_pk_on_col or _has_constraint_kind(col_def, exp.PrimaryKeyColumnConstraint)
        is_unique = _has_constraint_kind(col_def, exp.UniqueColumnConstraint)
        if not is_pk and not is_unique:
            ctx.warn(
                f"Column '{col_name}' converted from {pg_name} to {mysql_int} AUTO_INCREMENT, but MySQL requires AUTO_INCREMENT columns to be indexed.",
                suggestion=f"Add PRIMARY KEY or KEY (`{col_name}`) in MySQL.",
            )
        return

    if dtype == exp.DataType.Type.JSONB:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.JSON))
        ctx.warn(
            f"Column '{col_name}' converted from JSONB to MySQL JSON.",
            suggestion="Verify JSON queries or indexing; MySQL does not support PostgreSQL JSONB operators (@>, ?).",
        )
    elif dtype == exp.DataType.Type.UUID:
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.CHAR,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(36))],
            ),
        )
    elif dtype == exp.DataType.Type.VARBINARY and not kind.expressions:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.LONGBLOB))
    elif dtype == exp.DataType.Type.TIMESTAMPTZ:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.DATETIME))
        ctx.warn(
            f"Column '{col_name}' converted from TIMESTAMPTZ to DATETIME (timezone offset metadata is not stored in MySQL).",
            suggestion="Store timestamps in UTC and handle timezone conversion in the application layer.",
        )
    elif dtype == exp.DataType.Type.ARRAY:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.JSON))
        ctx.warn(
            f"Array column '{col_name}' converted to MySQL JSON because MySQL has no native ARRAY column type.",
            suggestion="Update array literals/operators (ANY, @>, []) in queries to use MySQL JSON functions.",
        )
    elif dtype == exp.DataType.Type.INET:
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.VARCHAR,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(45))],
            ),
        )
        ctx.warn(
            f"Network column '{col_name}' converted from INET to VARCHAR(45); PostgreSQL INET validation is not enforced.",
        )
    elif dtype == exp.DataType.Type.INTERVAL:
        ctx.warn(
            f"Column '{col_name}' uses INTERVAL, which is not a valid MySQL column type.",
            suggestion="Replace INTERVAL columns with BIGINT (seconds/microseconds) or VARCHAR before importing.",
        )
    elif dtype == exp.DataType.Type.USERDEFINED:
        custom_name = str(kind.args.get("kind", "")).upper()
        if custom_name in _UNSUPPORTED_PG_TYPES:
            ctx.warn(
                f"Column '{col_name}' uses PostgreSQL type '{custom_name}': {_UNSUPPORTED_PG_TYPES[custom_name]}"
            )
        elif custom_name == "CIDR":
            col_def.set(
                "kind",
                exp.DataType(
                    this=exp.DataType.Type.VARCHAR,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(45))],
                ),
            )
            ctx.warn(f"Network column '{col_name}' converted from CIDR to VARCHAR(45).")
        elif custom_name == "MACADDR":
            col_def.set(
                "kind",
                exp.DataType(
                    this=exp.DataType.Type.VARCHAR,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(17))],
                ),
            )
            ctx.warn(f"Column '{col_name}' converted from MACADDR to VARCHAR(17).")
        elif custom_name:
            ctx.warn(
                f"Column '{col_name}' uses custom/enum PostgreSQL type '{custom_name}' which may not exist in MySQL.",
                suggestion="Replace custom PostgreSQL types with inline MySQL ENUM(...) or standard types.",
            )

    new_constraints: list[exp.ColumnConstraint] = []
    removed_nextval = False
    for constraint in col_def.constraints:
        ckind = constraint.kind
        if isinstance(ckind, exp.DefaultColumnConstraint):
            default_val = ckind.this
            if _is_nextval_call(default_val):
                ctx.warn(
                    f"Removed PostgreSQL sequence default nextval(...) on column '{col_name}' and enabled AUTO_INCREMENT.",
                    suggestion="Ensure the column is an integer key; MySQL uses AUTO_INCREMENT instead of sequences.",
                )
                removed_nextval = True
                continue
            if isinstance(default_val, exp.Uuid):
                ckind.set("this", exp.Paren(this=default_val))
                ctx.warn(
                    f"Column '{col_name}' uses DEFAULT (UUID()), which requires MySQL 8.0.13+.",
                    suggestion="If targeting MySQL 5.7, generate UUIDs in the application layer or a BEFORE INSERT trigger.",
                )
        new_constraints.append(constraint)

    col_def.set("constraints", new_constraints)
    if removed_nextval:
        _ensure_not_null_and_auto_increment(col_def)


def _pg_transform_data_types_in_expressions(node: exp.Expression, ctx: _StatementContext) -> None:
    for dt in list(node.find_all(exp.DataType)):
        if isinstance(dt.parent, exp.ColumnDef):
            continue
        if dt.this == exp.DataType.Type.JSONB:
            dt.set("this", exp.DataType.Type.JSON)
        elif dt.this == exp.DataType.Type.UUID:
            dt.replace(
                exp.DataType(
                    this=exp.DataType.Type.CHAR,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(36))],
                )
            )
        elif dt.this == exp.DataType.Type.VARBINARY and not dt.expressions:
            dt.set("this", exp.DataType.Type.LONGBLOB)
        elif dt.this == exp.DataType.Type.ARRAY:
            dt.replace(exp.DataType(this=exp.DataType.Type.JSON))
            ctx.warn("PostgreSQL ARRAY cast converted to MySQL JSON.")


def _pg_transform_create_table(node: exp.Create, ctx: _StatementContext) -> None:
    schema = node.this
    if not isinstance(schema, exp.Schema):
        return

    pk_cols: set[str] = set()
    for expr in schema.expressions:
        if isinstance(expr, exp.PrimaryKey):
            for col in expr.expressions:
                pk_cols.add((col.this.name if isinstance(col, exp.Ordered) else col.name).lower())
        elif isinstance(expr, exp.Constraint):
            for pk in expr.find_all(exp.PrimaryKey):
                for col in pk.expressions:
                    pk_cols.add(col.name.lower())

    promoted_foreign_keys: list[exp.ForeignKey] = []
    for expr in schema.expressions:
        if isinstance(expr, exp.ColumnDef):
            _pg_transform_column_def(expr, ctx, expr.name.lower() in pk_cols)
            remaining_constraints: list[exp.ColumnConstraint] = []
            for constraint in expr.constraints:
                if isinstance(constraint.kind, exp.Reference):
                    promoted_foreign_keys.append(
                        exp.ForeignKey(
                            expressions=[exp.Identifier(this=expr.name, quoted=False)],
                            reference=constraint.kind,
                        )
                    )
                else:
                    remaining_constraints.append(constraint)
            if len(remaining_constraints) != len(expr.constraints):
                expr.set("constraints", remaining_constraints)

    for fk in promoted_foreign_keys:
        schema.append("expressions", fk)

    props = node.args.get("properties")
    if isinstance(props, exp.Properties):
        kept = []
        for prop in props.expressions:
            if type(prop).__name__ == "WithProperty":
                ctx.warn("Removed PostgreSQL WITH (...) storage parameters from CREATE TABLE.")
            else:
                kept.append(prop)
        props.set("expressions", kept)


def _pg_transform_create_index(node: exp.Create, ctx: _StatementContext) -> bool:
    idx = node.this
    if not isinstance(idx, exp.Index):
        return True

    if node.args.get("concurrently"):
        node.set("concurrently", False)
        ctx.warn(
            "Removed PostgreSQL CONCURRENTLY from CREATE INDEX (MySQL uses ALGORITHM=INPLACE, LOCK=NONE).",
        )

    params = idx.args.get("params")
    if isinstance(params, exp.IndexParameters):
        using = params.args.get("using")
        if using is not None:
            method = using.name.lower() if hasattr(using, "name") else str(using).lower()
            if method in _UNSUPPORTED_INDEX_METHODS:
                ctx.error(
                    f"Index method 'USING {method.upper()}' is not supported in MySQL.",
                    suggestion="Use a MySQL FULLTEXT index, spatial index, or generated column index instead.",
                )
                return False
            params.set("using", None)

        if params.args.get("where") is not None:
            ctx.error(
                "Partial indexes (CREATE INDEX ... WHERE ...) are not supported in MySQL.",
                suggestion="Remove the WHERE clause or create a generated column / application-level constraint.",
            )
            return False

        cleaned_cols: list[exp.Expression] = []
        for col_expr in params.args.get("columns") or []:
            if isinstance(col_expr, exp.Ordered):
                if col_expr.args.get("nulls_first") is not None:
                    col_expr.set("nulls_first", None)
                cleaned_cols.append(col_expr if col_expr.args.get("desc") else col_expr.this)
            else:
                cleaned_cols.append(col_expr)
        params.set("columns", cleaned_cols)

    return True


def _pg_transform_alter(node: exp.Alter, ctx: _StatementContext) -> bool:
    if node.args.get("only"):
        node.set("only", False)

    kind = str(node.args.get("kind") or "").upper()
    if kind == "SEQUENCE":
        ctx.error(
            "ALTER SEQUENCE is not supported in MySQL.",
            suggestion="Use AUTO_INCREMENT on the target table column instead.",
        )
        return False

    actions = node.args.get("actions") or []
    kept_actions: list[exp.Expression] = []
    for action in actions:
        if isinstance(action, exp.AlterColumn) and _is_nextval_call(action.args.get("default")):
            ctx.error(
                "ALTER TABLE ... SET DEFAULT nextval(...) uses PostgreSQL sequences, which are not supported in MySQL.",
                suggestion="Declare the column as INT/BIGINT NOT NULL AUTO_INCREMENT in CREATE TABLE.",
            )
            return False
        kept_actions.append(action)

    node.set("actions", kept_actions)
    return True


def _pg_transform_insert(node: exp.Insert, ctx: _StatementContext) -> bool:
    for arr in list(node.find_all(exp.Array)):
        arr.replace(exp.Anonymous(this="JSON_ARRAY", expressions=list(arr.expressions)))
        ctx.warn("Converted PostgreSQL ARRAY[...] literal in INSERT to MySQL JSON_ARRAY(...).")

    if node.args.get("returning") is not None:
        node.set("returning", None)
        ctx.warn(
            "Removed unsupported PostgreSQL RETURNING clause from INSERT statement.",
            suggestion="In MySQL, use LAST_INSERT_ID() or a follow-up SELECT query.",
        )

    conflict = node.args.get("conflict")
    if isinstance(conflict, exp.OnConflict):
        action = conflict.args.get("action")
        action_str = str(action).upper() if action is not None else ""
        if "NOTHING" in action_str:
            node.set("conflict", None)
            node.set("ignore", True)
            ctx.warn("Converted PostgreSQL ON CONFLICT DO NOTHING to MySQL INSERT IGNORE.")
        else:
            ctx.error(
                "PostgreSQL ON CONFLICT DO UPDATE syntax cannot be automatically mapped to MySQL.",
                suggestion="Rewrite using MySQL's ON DUPLICATE KEY UPDATE syntax.",
            )
            return False

    return True


def _is_pg_catalog_utility_call(node: exp.Select) -> str | None:
    if len(node.expressions) != 1 or node.args.get("from_") is not None:
        return None
    expr = node.expressions[0]
    if isinstance(expr, exp.Dot):
        left = expr.this
        right = expr.expression
        if (
            isinstance(left, exp.Identifier)
            and left.name.lower() == "pg_catalog"
            and isinstance(right, exp.Anonymous)
        ):
            fn_name = str(right.this).lower()
            if fn_name in ("setval", "set_config"):
                return fn_name
    return None


def _normalize_pg_fn_key(name: str) -> str:
    clean = _strip_mysql_identifier_quotes(name).lower()
    if clean.startswith("public."):
        clean = clean[len("public.") :]
    return clean


def _strip_public_prefix_name(name: str) -> str:
    clean = _strip_mysql_identifier_quotes(name)
    if clean.lower().startswith("public."):
        return clean[len("public.") :]
    return clean


def _pg_split_plpgsql_statements(body_sql: str) -> list[str]:
    """Split PL/pgSQL statements on ';' while keeping IF ... END IF blocks intact."""
    return _mysql_split_trigger_statements(body_sql)


def _pg_translate_plpgsql_stmt(stmt: str, ctx: _StatementContext) -> list[str] | None:
    """Translate one PL/pgSQL trigger statement into MySQL trigger body lines."""
    clean = stmt.strip().rstrip(";").strip()
    if not clean:
        return []

    # Strip PL/pgSQL RETURN NEW / RETURN OLD / RETURN NULL
    if re.match(r"^RETURN\s+(?:NEW|OLD|NULL)$", clean, re.IGNORECASE):
        return []

    # Handle IF <cond> THEN ... [ELSIF ...] [ELSE ...] END IF
    if re.match(r"^IF\s+.+?\s+THEN\s+.+\s+END\s+IF$", clean, re.IGNORECASE | re.DOTALL):
        return _pg_translate_if_block(clean, ctx)

    # Handle PL/pgSQL assignment: NEW.col := expr  or  var := expr
    assign_m = re.match(
        r"^(?P<lhs>(?:NEW|OLD)\s*\.\s*(?:\"[^\"]+\"|\w+)|[A-Za-z_]\w*)\s*:=\s*(?P<rhs>.+)$",
        clean,
        re.IGNORECASE | re.DOTALL,
    )
    if assign_m:
        lhs_raw = re.sub(r"\s*\.\s*", ".", assign_m.group("lhs")).replace('"', "")
        rhs_raw = assign_m.group("rhs").strip()
        try:
            rhs_node = sqlglot.parse_one(rhs_raw, read="postgres")
            _pg_strip_public_schema(rhs_node, ctx)
            _pg_transform_data_types_in_expressions(rhs_node, ctx)
            for col in rhs_node.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))
            rhs_mysql = rhs_node.sql(dialect="mysql")
            return [f"SET {lhs_raw} = {rhs_mysql};"]
        except Exception as exc:
            ctx.error(
                f"Could not convert PL/pgSQL assignment '{_preview(clean, 80)}': {exc}",
                suggestion="Rewrite this assignment manually in MySQL trigger syntax.",
            )
            return None

    # Standard SQL statement inside trigger body (INSERT, UPDATE, DELETE, etc.)
    try:
        parsed = sqlglot.parse(clean, read="postgres", error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        ctx.error(
            f"Could not parse trigger statement '{_preview(clean, 80)}': {exc}",
            suggestion="Migrate this trigger body manually into MySQL.",
        )
        return None

    if not parsed or parsed[0] is None:
        return []

    node = parsed[0]
    if isinstance(node, exp.Command):
        ctx.error(
            f"Unsupported PL/pgSQL statement inside trigger ({node.this or 'COMMAND'}).",
            suggestion="Rewrite this statement manually for MySQL triggers.",
        )
        return None

    if isinstance(node, exp.Insert):
        if not _pg_transform_insert(node, ctx):
            return None

    _pg_strip_public_schema(node, ctx)
    _pg_transform_data_types_in_expressions(node, ctx)
    for col in node.find_all(exp.Column):
        if col.table and col.table.upper() in ("NEW", "OLD"):
            col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))

    try:
        mysql_sql = node.sql(dialect="mysql")
    except Exception as exc:
        ctx.error(
            f"Could not convert trigger statement '{_preview(clean, 80)}': {exc}",
            suggestion="Rewrite this trigger body manually for MySQL.",
        )
        return None

    return [f"{mysql_sql.rstrip(';')};"]


def _pg_translate_if_block(block: str, ctx: _StatementContext) -> list[str] | None:
    """Translate a PL/pgSQL IF ... THEN [ELSIF ... THEN] [ELSE ...] END IF block into MySQL."""
    outer = re.match(
        r"^IF\s+(?P<cond>.+?)\s+THEN\s+(?P<body>.+)\s+END\s+IF$",
        block.strip().rstrip(";").strip(),
        re.IGNORECASE | re.DOTALL,
    )
    if not outer:
        ctx.error(
            f"Could not parse IF block in PL/pgSQL trigger: {_preview(block, 80)}",
            suggestion="Rewrite conditional logic manually in MySQL.",
        )
        return None

    def _convert_cond(cond_sql: str) -> str | None:
        try:
            expr = sqlglot.parse_one(cond_sql.strip(), read="postgres")
            _pg_transform_data_types_in_expressions(expr, ctx)
            for col in expr.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))
            return expr.sql(dialect="mysql")
        except Exception:
            return None

    branch_re = re.compile(r"\b(ELSIF\s+.+?\s+THEN|ELSE)\b", re.IGNORECASE | re.DOTALL)
    parts = branch_re.split(outer.group("body"))

    mysql_cond = _convert_cond(outer.group("cond"))
    if mysql_cond is None:
        ctx.error(f"Could not parse IF condition in trigger: {_preview(outer.group('cond'), 60)}")
        return None

    lines = [f"IF {mysql_cond} THEN"]
    for s in _pg_split_plpgsql_statements(parts[0]):
        converted = _pg_translate_plpgsql_stmt(s, ctx)
        if converted is None:
            return None
        lines.extend(f"    {line}" for line in converted)

    idx = 1
    while idx < len(parts):
        header = parts[idx].strip()
        body_part = parts[idx + 1] if idx + 1 < len(parts) else ""
        idx += 2

        elsif_m = re.match(r"^ELSIF\s+(.+?)\s+THEN$", header, re.IGNORECASE | re.DOTALL)
        if elsif_m:
            cond = _convert_cond(elsif_m.group(1))
            if cond is None:
                ctx.error(f"Could not parse ELSIF condition in trigger: {_preview(header, 60)}")
                return None
            lines.append(f"ELSEIF {cond} THEN")
        else:
            lines.append("ELSE")

        for s in _pg_split_plpgsql_statements(body_part):
            converted = _pg_translate_plpgsql_stmt(s, ctx)
            if converted is None:
                return None
            lines.extend(f"    {line}" for line in converted)

    lines.append("END IF;")
    return lines


def _pg_extract_trigger_function_body(raw_fn_stmt: str) -> tuple[str, str] | None:
    """If raw_fn_stmt is a RETURNS TRIGGER function, return (normalized_name, inner_body)."""
    m = _PG_TRIGGER_FN_RE.match(raw_fn_stmt.strip())
    if not m:
        return None
    fn_key = _normalize_pg_fn_key(m.group("fn_name"))
    body = m.group("dollar_body") if m.group("dollar_body") is not None else (m.group("sq_body") or "").replace("''", "'")
    return fn_key, body


def _pg_convert_trigger_pair(
    raw_trigger_stmt: str,
    trigger_functions: dict[str, tuple[int, str]],
    ctx: _StatementContext,
) -> tuple[list[str] | None, str | None]:
    """Convert a PostgreSQL CREATE TRIGGER paired with its RETURNS TRIGGER function into MySQL."""
    m = _PG_TRIGGER_RE.match(raw_trigger_stmt.strip())
    if not m:
        ctx.error(
            "PostgreSQL CREATE TRIGGER requires manual migration to MySQL.",
            suggestion="Ensure both the RETURNS TRIGGER function and CREATE TRIGGER statement are valid and included together.",
        )
        return None, None

    trigger_name = _strip_public_prefix_name(m.group("trigger_name"))
    timing = " ".join(m.group("timing").upper().split())
    events_raw = m.group("events")
    table_name = _strip_public_prefix_name(m.group("table_name"))
    granularity = (m.group("granularity") or "STATEMENT").upper()
    when_cond = m.group("when_cond")
    fn_key = _normalize_pg_fn_key(m.group("fn_name"))

    if timing == "INSTEAD OF":
        ctx.error(
            "PostgreSQL INSTEAD OF triggers (on views) are not supported in MySQL.",
            suggestion="MySQL triggers only support BEFORE or AFTER on base tables.",
        )
        return None, fn_key

    if granularity != "ROW":
        ctx.error(
            "PostgreSQL statement-level triggers (FOR EACH STATEMENT) are not supported in MySQL.",
            suggestion="MySQL only supports FOR EACH ROW triggers.",
        )
        return None, fn_key

    if fn_key not in trigger_functions:
        ctx.error(
            f"Referenced PostgreSQL trigger function '{fn_key}()' was not found in the provided SQL.",
            suggestion="Include the CREATE FUNCTION ... RETURNS TRIGGER definition alongside CREATE TRIGGER so Zayka can inline it for MySQL.",
        )
        return None, None

    _, fn_body = trigger_functions[fn_key]

    # Parse optional DECLARE ... BEGIN ... END;
    block_m = re.match(
        r"^\s*(?:DECLARE\s+(?P<decl>.+?)\s+)?BEGIN\s+(?P<inner>.+?)\s+END\s*;?\s*$",
        fn_body,
        re.IGNORECASE | re.DOTALL,
    )
    if not block_m:
        ctx.error(
            f"Could not extract BEGIN ... END block from trigger function '{fn_key}()'.",
            suggestion="Migrate this trigger function body manually to MySQL.",
        )
        return None, fn_key

    mysql_lines: list[str] = []
    decl_section = block_m.group("decl")
    if decl_section:
        for decl_item in _split_by_custom_delimiter(decl_section, ";"):
            decl_clean = decl_item.strip()
            if not decl_clean:
                continue
            dm = re.match(
                r"^(?P<var>[A-Za-z_]\w*)\s+(?P<dtype>[A-Za-z0-9_()\s,]+?)(?:\s*(?::=|DEFAULT)\s*(?P<default>.+))?$",
                decl_clean,
                re.IGNORECASE | re.DOTALL,
            )
            if not dm:
                ctx.error(
                    f"Unsupported PL/pgSQL DECLARE item in trigger '{fn_key}()': {_preview(decl_clean, 60)}",
                    suggestion="Rewrite local trigger variables manually in MySQL.",
                )
                return None, fn_key
            var_name = dm.group("var")
            pg_type = dm.group("dtype").strip()
            try:
                dt_node = sqlglot.parse_one(f"CAST(NULL AS {pg_type})", read="postgres").find(exp.DataType)
                if dt_node is not None:
                    tmp_col = exp.ColumnDef(this=exp.Identifier(this=var_name), kind=dt_node)
                    _pg_transform_column_def(tmp_col, ctx, False)
                    mysql_type = tmp_col.kind.sql(dialect="mysql")
                else:
                    mysql_type = pg_type
            except Exception:
                mysql_type = pg_type
            default_expr = dm.group("default")
            if default_expr:
                try:
                    def_mysql = sqlglot.parse_one(default_expr.strip(), read="postgres").sql(dialect="mysql")
                    mysql_lines.append(f"DECLARE {var_name} {mysql_type} DEFAULT {def_mysql};")
                except Exception:
                    mysql_lines.append(f"DECLARE {var_name} {mysql_type};")
            else:
                mysql_lines.append(f"DECLARE {var_name} {mysql_type};")

    inner_stmts = _pg_split_plpgsql_statements(block_m.group("inner"))
    body_lines: list[str] = []
    for stmt in inner_stmts:
        converted = _pg_translate_plpgsql_stmt(stmt, ctx)
        if converted is None:
            return None, fn_key
        body_lines.extend(converted)

    if when_cond:
        try:
            cond_expr = sqlglot.parse_one(when_cond.strip(), read="postgres")
            _pg_transform_data_types_in_expressions(cond_expr, ctx)
            for col in cond_expr.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))
            cond_mysql = cond_expr.sql(dialect="mysql")
            wrapped = [f"IF {cond_mysql} THEN", *[f"    {line}" for line in body_lines], "END IF;"]
            body_lines = wrapped
            ctx.warn("Converted PostgreSQL trigger WHEN (...) condition into an IF ... END IF block inside the MySQL trigger body.")
        except Exception as exc:
            ctx.error(
                f"Could not convert trigger WHEN ({when_cond}) condition: {exc}",
                suggestion="Rewrite the WHEN condition manually inside the MySQL trigger body.",
            )
            return None, fn_key

    all_lines = [*mysql_lines, *body_lines]
    indented_body = "\n".join(f"    {line}" for line in all_lines)

    # Parse event list (MySQL allows one event per trigger)
    event_tokens = [e.strip() for e in re.split(r"\s+OR\s+", events_raw.strip(), flags=re.IGNORECASE) if e.strip()]
    parsed_events: list[str] = []
    for ev in event_tokens:
        ev_upper = ev.upper()
        if ev_upper.startswith("UPDATE OF"):
            ctx.warn("MySQL does not support column-specific UPDATE OF ... triggers; converted to table-level UPDATE trigger.")
            parsed_events.append("UPDATE")
        elif ev_upper in ("INSERT", "UPDATE", "DELETE"):
            parsed_events.append(ev_upper)
        else:
            ctx.error(
                f"PostgreSQL trigger event '{ev_upper}' is not supported in MySQL.",
                suggestion="MySQL triggers only support INSERT, UPDATE, and DELETE.",
            )
            return None, fn_key

    if len(parsed_events) > 1:
        ctx.warn(
            f"Split multi-event PostgreSQL trigger '{trigger_name}' into {len(parsed_events)} separate MySQL triggers (MySQL allows one event per trigger).",
        )

    trigger_blocks: list[str] = []
    for ev in parsed_events:
        name_for_event = trigger_name if len(parsed_events) == 1 else f"{trigger_name}_{ev.lower()}"
        trigger_blocks.append(
            f"CREATE TRIGGER {name_for_event}\n"
            f"{timing} {ev} ON {table_name}\n"
            f"FOR EACH ROW\n"
            f"BEGIN\n"
            f"{indented_body}\n"
            f"END //"
        )

    combined = "DELIMITER //\n\n" + "\n\n".join(trigger_blocks) + "\n\nDELIMITER ;"
    ctx.warn(
        f"Inlined PostgreSQL trigger function '{fn_key}()' into MySQL CREATE TRIGGER body.",
    )
    return [combined], fn_key


def _convert_pg_to_mysql(raw_stmt: str, idx: int) -> tuple[list[str], list[ConversionIssue], list[ConversionIssue]]:
    ctx = _StatementContext(index=idx, preview=_preview(raw_stmt))

    try:
        parsed = sqlglot.parse(raw_stmt, read="postgres", error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        ctx.error(
            f"Failed to parse PostgreSQL statement: {exc}",
            suggestion="Check SQL syntax or migrate this statement manually.",
        )
        return [], ctx.warnings, ctx.errors

    if not parsed or parsed[0] is None:
        return [], ctx.warnings, ctx.errors

    node = parsed[0]

    if isinstance(node, exp.Command):
        cmd_head = str(node.this or "").upper()
        cmd_body = str(node.expression or "")
        upper_combined = f"{cmd_head} {cmd_body}".strip().upper()

        if "OWNER TO" in upper_combined:
            ctx.warn("Skipped PostgreSQL OWNER TO statement (role ownership syntax differs in MySQL).")
            return [], ctx.warnings, ctx.errors
        if cmd_head == "DO":
            ctx.error(
                "PostgreSQL DO $$ ... $$ anonymous procedural block is not supported in MySQL.",
                suggestion="Move procedural logic to a MySQL stored procedure or application script.",
            )
            return [], ctx.warnings, ctx.errors
        if "EXTENSION" in upper_combined:
            ctx.error(
                "PostgreSQL CREATE/DROP EXTENSION is not supported in MySQL.",
                suggestion="Remove extension statements and use built-in MySQL equivalents (e.g., UUID()).",
            )
            return [], ctx.warnings, ctx.errors
        if "POLICY" in upper_combined:
            ctx.error(
                "PostgreSQL Row-Level Security POLICY statements are not supported in MySQL.",
                suggestion="Enforce row-level access control using views or application-level filters.",
            )
            return [], ctx.warnings, ctx.errors

        ctx.error(
            f"Unsupported PostgreSQL statement ({cmd_head or 'COMMAND'}) requires manual migration.",
            suggestion="Review and rewrite this statement using MySQL-compatible syntax.",
        )
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Set):
        set_text = raw_stmt.lower()
        if any(setting in set_text for setting in _PG_SESSION_SETTINGS):
            ctx.warn("Skipped PostgreSQL session SET directive not applicable to MySQL.")
            return [], ctx.warnings, ctx.errors
        ctx.warn(
            "SET statement may contain PostgreSQL-specific configuration variables.",
            suggestion="Verify that the variable name is valid in MySQL.",
        )

    if isinstance(node, exp.Select):
        pg_call = _is_pg_catalog_utility_call(node)
        if pg_call == "set_config":
            ctx.warn("Skipped PostgreSQL pg_catalog.set_config(...) session call.")
            return [], ctx.warnings, ctx.errors
        if pg_call == "setval":
            ctx.error(
                "PostgreSQL pg_catalog.setval(...) sequence synchronization is not supported in MySQL.",
                suggestion="Use ALTER TABLE <table_name> AUTO_INCREMENT = <next_value>; in MySQL.",
            )
            return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Comment):
        ctx.error(
            "PostgreSQL COMMENT ON statement is not supported in MySQL.",
            suggestion="Use inline COMMENT '...' clauses on MySQL table or column definitions instead.",
        )
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "SEQUENCE":
            ctx.error(
                "CREATE SEQUENCE is not supported in MySQL.",
                suggestion="Use AUTO_INCREMENT on the primary key/integer column instead.",
            )
            return [], ctx.warnings, ctx.errors
        if create_kind == "TYPE":
            ctx.error(
                "PostgreSQL CREATE TYPE (including custom ENUM/composite types) is not supported in MySQL.",
                suggestion="Define ENUM('a', 'b') inline on the MySQL column or use a lookup table.",
            )
            return [], ctx.warnings, ctx.errors
        if create_kind in ("FUNCTION", "PROCEDURE", "TRIGGER", "DOMAIN", "MATERIALIZED VIEW", "RULE"):
            ctx.error(
                f"PostgreSQL CREATE {create_kind} requires manual migration to MySQL.",
                suggestion=f"Rewrite the {create_kind.lower()} body using MySQL syntax and delimiters.",
            )
            return [], ctx.warnings, ctx.errors
        if create_kind == "SCHEMA":
            ctx.warn("Skipped PostgreSQL CREATE SCHEMA (MySQL uses CREATE DATABASE).")
            return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Drop):
        drop_kind = str(node.args.get("kind") or "").upper()
        if drop_kind in ("SEQUENCE", "TYPE", "EXTENSION", "DOMAIN", "POLICY", "MATERIALIZED VIEW"):
            ctx.error(
                f"PostgreSQL DROP {drop_kind} is not supported in MySQL.",
                suggestion="Remove or adapt this DROP statement for MySQL.",
            )
            return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "TABLE":
            _pg_transform_create_table(node, ctx)
        elif create_kind == "INDEX":
            if not _pg_transform_create_index(node, ctx):
                return [], [], ctx.errors
    elif isinstance(node, exp.Alter):
        if not _pg_transform_alter(node, ctx):
            return [], [], ctx.errors
    elif isinstance(node, exp.Insert):
        if not _pg_transform_insert(node, ctx):
            return [], [], ctx.errors

    _pg_strip_public_schema(node, ctx)
    _pg_transform_data_types_in_expressions(node, ctx)

    if isinstance(node, (exp.Update, exp.Delete)) and node.args.get("returning") is not None:
        node.set("returning", None)
        ctx.warn("Removed unsupported PostgreSQL RETURNING clause from statement.")

    if any(isinstance(f, exp.ToChar) for f in node.find_all(exp.ToChar)):
        ctx.warn(
            "Converted PostgreSQL TO_CHAR(...) to MySQL DATE_FORMAT(...); verify format specifiers if formatting numbers.",
        )

    try:
        mysql_sql = node.sql(dialect="mysql", pretty=True)
    except Exception as exc:
        ctx.error(
            f"SQLGlot could not generate MySQL SQL for this statement: {exc}",
            suggestion="Inspect this statement and rewrite it manually for MySQL.",
        )
        return [], ctx.warnings, ctx.errors

    if not mysql_sql or not mysql_sql.strip():
        ctx.error("Conversion produced empty SQL for this statement.")
        return [], ctx.warnings, ctx.errors

    return [f"{mysql_sql.rstrip(';')};"], ctx.warnings, ctx.errors


# ---------------------------------------------------------------------------
# MySQL -> PostgreSQL helpers
# ---------------------------------------------------------------------------


def _mysql_transform_column_def(col_def: exp.ColumnDef, ctx: _StatementContext) -> None:
    kind = col_def.kind
    if not isinstance(kind, exp.DataType):
        return

    col_name = col_def.name
    dtype = kind.this
    converted_to_boolean = False

    # 1. TINYINT(1) -> BOOLEAN; larger TINYINT/SMALLINT/INT/BIGINT strip display width (M)
    if dtype == exp.DataType.Type.TINYINT:
        width_exprs = kind.expressions
        is_bool = (
            len(width_exprs) == 1
            and isinstance(width_exprs[0], exp.DataTypeParam)
            and str(width_exprs[0].this) == "1"
        )
        if is_bool:
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.BOOLEAN))
            converted_to_boolean = True
            ctx.warn(f"Column '{col_name}' converted from TINYINT(1) to PostgreSQL BOOLEAN.")
        else:
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.SMALLINT))
    elif dtype in _MYSQL_INT_WIDTH_TYPES and kind.expressions:
        # PostgreSQL rejects integer display widths like INT(11) or SMALLINT(6)
        kind.set("expressions", [])

    # 2. UNSIGNED integer types -> next larger signed type (PostgreSQL has no UNSIGNED)
    elif dtype in _MYSQL_UNSIGNED_MAP:
        pg_type, mysql_name = _MYSQL_UNSIGNED_MAP[dtype]
        col_def.set("kind", exp.DataType.build(pg_type))
        ctx.warn(
            f"Column '{col_name}' converted from {mysql_name} to {pg_type} (PostgreSQL has no UNSIGNED types).",
            suggestion=f"Add CHECK ({col_name} >= 0) if unsigned bounds must be enforced.",
        )

    # 3. BLOB / VARBINARY / BINARY -> BYTEA
    elif dtype in _MYSQL_BLOB_TYPES:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.VARBINARY))

    # 4. Inline ENUM(...) -> VARCHAR + CHECK constraint
    elif dtype == exp.DataType.Type.ENUM:
        enum_vals = list(kind.expressions)
        max_len = max((len(v.name) for v in enum_vals if isinstance(v, exp.Literal)), default=32)
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.VARCHAR,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(max(max_len, 64)))],
            ),
        )
        if enum_vals:
            in_expr = exp.In(
                this=exp.Column(this=exp.Identifier(this=col_name, quoted=False)),
                expressions=enum_vals,
            )
            col_def.append(
                "constraints",
                exp.ColumnConstraint(kind=exp.CheckColumnConstraint(this=in_expr)),
            )
        ctx.warn(
            f"Inline ENUM on column '{col_name}' converted to VARCHAR with a CHECK constraint.",
            suggestion="Alternatively define a reusable PostgreSQL CREATE TYPE ... AS ENUM.",
        )

    # 5. Strip ON UPDATE CURRENT_TIMESTAMP & normalize BOOLEAN defaults (1/0 -> TRUE/FALSE)
    kept_constraints: list[exp.ColumnConstraint] = []
    for constraint in col_def.constraints:
        ckind = constraint.kind
        if isinstance(ckind, exp.OnUpdateColumnConstraint):
            ctx.warn(
                f"Removed MySQL ON UPDATE clause on column '{col_name}' (not supported in PostgreSQL DDL).",
                suggestion="Create a PostgreSQL BEFORE UPDATE trigger to update the timestamp automatically.",
            )
            continue
        if converted_to_boolean and isinstance(ckind, exp.DefaultColumnConstraint):
            if isinstance(ckind.this, exp.Literal) and not ckind.this.is_string:
                if ckind.this.name == "1":
                    ckind.set("this", exp.Boolean(this=True))
                elif ckind.this.name == "0":
                    ckind.set("this", exp.Boolean(this=False))
        kept_constraints.append(constraint)
    col_def.set("constraints", kept_constraints)


def _mysql_transform_create_table(node: exp.Create, ctx: _StatementContext) -> list[exp.Create]:
    """Transform MySQL CREATE TABLE and extract inline KEY/INDEX definitions into CREATE INDEX."""
    schema = node.this
    if not isinstance(schema, exp.Schema):
        return []

    table_expr = schema.this
    extra_indexes: list[exp.Create] = []
    kept_expressions: list[exp.Expression] = []

    for expr in schema.expressions:
        if isinstance(expr, exp.ColumnDef):
            _mysql_transform_column_def(expr, ctx)
            kept_expressions.append(expr)
        elif isinstance(expr, exp.IndexColumnConstraint):
            idx_name = expr.this
            idx_cols = list(expr.expressions)
            if isinstance(table_expr, exp.Table):
                extra_indexes.append(
                    exp.Create(
                        this=exp.Index(
                            this=idx_name,
                            table=table_expr.copy(),
                            params=exp.IndexParameters(columns=idx_cols),
                        ),
                        kind="INDEX",
                    )
                )
        elif isinstance(expr, exp.UniqueColumnConstraint) and isinstance(expr.this, exp.Schema):
            # Convert MySQL `UNIQUE KEY uq_name (col)` -> PostgreSQL `CONSTRAINT uq_name UNIQUE (col)`
            uq_schema = expr.this
            uq_name = uq_schema.this
            if uq_name is not None:
                kept_expressions.append(
                    exp.Constraint(
                        this=uq_name,
                        expressions=[
                            exp.UniqueColumnConstraint(
                                this=exp.Schema(expressions=list(uq_schema.expressions))
                            )
                        ],
                    )
                )
            else:
                kept_expressions.append(expr)
        else:
            kept_expressions.append(expr)

    schema.set("expressions", kept_expressions)

    if extra_indexes:
        ctx.warn(
            f"Extracted {len(extra_indexes)} inline MySQL KEY/INDEX definition(s) into separate PostgreSQL CREATE INDEX statement(s).",
        )

    props = node.args.get("properties")
    if isinstance(props, exp.Properties):
        removed_opts = False
        kept_props = []
        for prop in props.expressions:
            if isinstance(
                prop,
                (
                    exp.EngineProperty,
                    exp.CharacterSetProperty,
                    exp.CollateProperty,
                    exp.AutoIncrementProperty,
                    exp.RowFormatProperty,
                ),
            ):
                removed_opts = True
            else:
                kept_props.append(prop)
        if removed_opts:
            ctx.warn("Removed MySQL table options (ENGINE, CHARSET, COLLATE, AUTO_INCREMENT) not used in PostgreSQL.")
        props.set("expressions", kept_props)

    return extra_indexes


def _mysql_transform_insert(node: exp.Insert, ctx: _StatementContext) -> bool:
    for fn in list(node.find_all(exp.Anonymous)):
        fn_name = str(fn.this).upper()
        if fn_name == "JSON_ARRAY":
            fn.set("this", "JSON_BUILD_ARRAY")

    if node.args.get("conflict") is not None:
        ctx.error(
            "MySQL ON DUPLICATE KEY UPDATE cannot be automatically mapped without knowing the conflict target column(s).",
            suggestion="Rewrite using PostgreSQL INSERT ... ON CONFLICT (<key_columns>) DO UPDATE SET ...",
        )
        return False

    if node.args.get("ignore"):
        node.set("ignore", False)
        node.set("conflict", exp.OnConflict(action=exp.Var(this="DO NOTHING")))
        ctx.warn(
            "Converted MySQL INSERT IGNORE to PostgreSQL ON CONFLICT DO NOTHING.",
            suggestion="Ensure a PRIMARY KEY or UNIQUE constraint exists for conflict detection.",
        )

    return True


def _mysql_transform_data_types_in_expressions(node: exp.Expression) -> None:
    for dt in list(node.find_all(exp.DataType)):
        if isinstance(dt.parent, exp.ColumnDef):
            continue
        if dt.this in _MYSQL_BLOB_TYPES:
            dt.replace(exp.DataType(this=exp.DataType.Type.VARBINARY))
        elif dt.this in _MYSQL_INT_WIDTH_TYPES and dt.expressions:
            dt.set("expressions", [])


def _strip_mysql_identifier_quotes(identifier: str) -> str:
    parts = [p.strip().strip("`\"") for p in identifier.split(".")]
    return ".".join(p for p in parts if p)


def _mysql_translate_trigger_body_stmt(stmt: str, ctx: _StatementContext) -> list[str] | None:
    """Translate one MySQL trigger body statement into PL/pgSQL lines."""
    clean = stmt.strip().rstrip(";").strip()
    if not clean:
        return []

    # Handle IF <cond> THEN ... [ELSEIF ...] [ELSE ...] END IF
    if_match = re.match(
        r"^IF\s+(?P<cond>.+?)\s+THEN\s+(?P<rest>.+)\s+END\s+IF$",
        clean,
        re.IGNORECASE | re.DOTALL,
    )
    if if_match:
        return _mysql_translate_if_block(clean, ctx)

    try:
        parsed = sqlglot.parse(clean, read="mysql", error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        ctx.error(
            f"Could not parse trigger statement '{_preview(clean, 80)}': {exc}",
            suggestion="Migrate this trigger body manually into a PL/pgSQL trigger function.",
        )
        return None

    if not parsed or parsed[0] is None:
        return []

    node = parsed[0]

    if isinstance(node, exp.Command):
        ctx.error(
            f"Unsupported MySQL procedural statement inside trigger ({node.this or 'COMMAND'}).",
            suggestion="Rewrite this statement manually in PL/pgSQL.",
        )
        return None

    # SET NEW.col = expr  ->  NEW.col := <postgres_expr>;
    if isinstance(node, exp.Set):
        lines: list[str] = []
        for item in node.expressions:
            if not isinstance(item, exp.SetItem):
                continue
            eq = item.this
            if not isinstance(eq, exp.EQ):
                ctx.error(
                    f"Unsupported SET assignment inside trigger: {_preview(clean, 80)}",
                    suggestion="Rewrite this assignment manually in PL/pgSQL.",
                )
                return None

            lhs_node = eq.this
            rhs_node = eq.expression
            _mysql_transform_data_types_in_expressions(rhs_node)
            for fn in list(rhs_node.find_all(exp.Anonymous)):
                if str(fn.this).upper() == "JSON_ARRAY":
                    fn.set("this", "JSON_BUILD_ARRAY")

            # Strip unnecessary quotes on NEW.col / OLD.col
            if isinstance(lhs_node, exp.Column) and lhs_node.table.upper() in ("NEW", "OLD"):
                lhs_sql = f"{lhs_node.table.upper()}.{lhs_node.name}"
            else:
                lhs_sql = lhs_node.sql(dialect="postgres")

            # Normalize NEW/OLD table identifiers on RHS too
            for col in rhs_node.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))

            rhs_sql = rhs_node.sql(dialect="postgres")
            lines.append(f"{lhs_sql} := {rhs_sql};")
        return lines

    if isinstance(node, exp.Insert):
        if not _mysql_transform_insert(node, ctx):
            return None

    _mysql_transform_data_types_in_expressions(node)
    for fn in list(node.find_all(exp.Anonymous)):
        if str(fn.this).upper() == "JSON_ARRAY":
            fn.set("this", "JSON_BUILD_ARRAY")
    for col in node.find_all(exp.Column):
        if col.table and col.table.upper() in ("NEW", "OLD"):
            col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))

    try:
        pg_sql = node.sql(dialect="postgres")
    except Exception as exc:
        ctx.error(
            f"Could not convert trigger statement '{_preview(clean, 80)}': {exc}",
            suggestion="Rewrite this trigger body manually in PL/pgSQL.",
        )
        return None

    return [f"{pg_sql.rstrip(';')};"]


def _mysql_split_trigger_statements(body_sql: str) -> list[str]:
    """Split trigger body statements on ';' while keeping IF ... END IF blocks intact."""
    raw_parts = _split_by_custom_delimiter(body_sql, ";")
    merged: list[str] = []
    if_buf: list[str] = []
    if_depth = 0

    for part in raw_parts:
        stripped = part.strip()
        if not stripped:
            continue
        upper = stripped.upper()
        # Count IF ... THEN openings and END IF closings
        opens = len(re.findall(r"\bIF\b.+?\bTHEN\b", upper, re.DOTALL))
        closes = len(re.findall(r"\bEND\s+IF\b", upper))

        if if_depth > 0 or opens > closes:
            if_buf.append(stripped + ";")
            if_depth += opens - closes
            if if_depth <= 0:
                merged.append(" ".join(if_buf))
                if_buf = []
                if_depth = 0
        else:
            merged.append(stripped)

    if if_buf:
        merged.append(" ".join(if_buf))
    return merged


def _mysql_translate_if_block(block: str, ctx: _StatementContext) -> list[str] | None:
    """Translate a MySQL IF ... THEN [ELSEIF ... THEN] [ELSE ...] END IF block into PL/pgSQL."""
    outer = re.match(
        r"^IF\s+(?P<cond>.+?)\s+THEN\s+(?P<body>.+)\s+END\s+IF$",
        block.strip().rstrip(";").strip(),
        re.IGNORECASE | re.DOTALL,
    )
    if not outer:
        ctx.error(
            f"Could not parse IF block in trigger: {_preview(block, 80)}",
            suggestion="Rewrite conditional logic manually in PL/pgSQL.",
        )
        return None

    def _convert_cond(cond_sql: str) -> str | None:
        try:
            expr = sqlglot.parse_one(cond_sql.strip(), read="mysql")
            for col in expr.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=col.table.upper(), quoted=False))
            return expr.sql(dialect="postgres")
        except Exception:
            return None

    # Split top-level ELSEIF / ELSE clauses
    branch_re = re.compile(r"\b(ELSEIF\s+.+?\s+THEN|ELSE)\b", re.IGNORECASE | re.DOTALL)
    parts = branch_re.split(outer.group("body"))

    pg_cond = _convert_cond(outer.group("cond"))
    if pg_cond is None:
        ctx.error(f"Could not parse IF condition in trigger: {_preview(outer.group('cond'), 60)}")
        return None

    lines = [f"IF {pg_cond} THEN"]
    first_stmts = _mysql_split_trigger_statements(parts[0])
    for s in first_stmts:
        converted = _mysql_translate_trigger_body_stmt(s, ctx)
        if converted is None:
            return None
        lines.extend(f"    {line}" for line in converted)

    idx = 1
    while idx < len(parts):
        header = parts[idx].strip()
        body_part = parts[idx + 1] if idx + 1 < len(parts) else ""
        idx += 2

        elseif_m = re.match(r"^ELSEIF\s+(.+?)\s+THEN$", header, re.IGNORECASE | re.DOTALL)
        if elseif_m:
            cond = _convert_cond(elseif_m.group(1))
            if cond is None:
                ctx.error(f"Could not parse ELSEIF condition in trigger: {_preview(header, 60)}")
                return None
            lines.append(f"ELSIF {cond} THEN")
        else:
            lines.append("ELSE")

        for s in _mysql_split_trigger_statements(body_part):
            converted = _mysql_translate_trigger_body_stmt(s, ctx)
            if converted is None:
                return None
            lines.extend(f"    {line}" for line in converted)

    lines.append("END IF;")
    return lines


def _mysql_convert_trigger(raw_stmt: str, ctx: _StatementContext) -> list[str] | None:
    """Convert a MySQL CREATE TRIGGER statement into a PostgreSQL trigger function + trigger."""
    cleaned = raw_stmt.strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()

    match = _MYSQL_TRIGGER_HEADER_RE.match(cleaned)
    if not match:
        ctx.error(
            "Could not parse MySQL CREATE TRIGGER syntax.",
            suggestion="Rewrite the trigger manually as a PostgreSQL PL/pgSQL function and CREATE TRIGGER.",
        )
        return None

    trigger_name = _strip_mysql_identifier_quotes(match.group("trigger_name"))
    timing = match.group("timing").upper()
    event = match.group("event").upper()
    table_name = _strip_mysql_identifier_quotes(match.group("table_name"))
    order_kw = match.group("order")
    body_raw = match.group("body").strip()

    if order_kw:
        ctx.warn(
            f"Removed MySQL trigger ordering clause ({order_kw.upper()}); PostgreSQL executes same-event triggers alphabetically by name.",
        )

    # Unwrap BEGIN ... END if present
    begin_end = re.match(r"^BEGIN\s+(?P<inner>.+)\s+END$", body_raw, re.IGNORECASE | re.DOTALL)
    if begin_end:
        inner_sql = begin_end.group("inner").strip()
        inner_stmts = _mysql_split_trigger_statements(inner_sql)
    else:
        inner_stmts = [body_raw]

    plpgsql_lines: list[str] = []
    for stmt in inner_stmts:
        converted = _mysql_translate_trigger_body_stmt(stmt, ctx)
        if converted is None:
            return None
        plpgsql_lines.extend(converted)

    return_row = "OLD" if event == "DELETE" else "NEW"
    plpgsql_lines.append(f"RETURN {return_row};")

    indented_body = "\n".join(f"    {line}" for line in plpgsql_lines)
    fn_base = trigger_name.split(".")[-1]
    fn_name = f"{fn_base}_fn"

    fn_sql = (
        f"CREATE OR REPLACE FUNCTION {fn_name}()\n"
        f"RETURNS TRIGGER AS $$\n"
        f"BEGIN\n"
        f"{indented_body}\n"
        f"END;\n"
        f"$$ LANGUAGE plpgsql;"
    )

    trg_sql = (
        f"CREATE TRIGGER {trigger_name}\n"
        f"{timing} {event} ON {table_name}\n"
        f"FOR EACH ROW\n"
        f"EXECUTE FUNCTION {fn_name}();"
    )

    ctx.warn(
        f"Generated companion PL/pgSQL trigger function '{fn_name}()' because PostgreSQL triggers must call a trigger function via EXECUTE FUNCTION.",
    )

    return [fn_sql, trg_sql]


def _convert_mysql_to_pg(raw_stmt: str, idx: int) -> tuple[list[str], list[ConversionIssue], list[ConversionIssue]]:
    ctx = _StatementContext(index=idx, preview=_preview(raw_stmt))

    if _MYSQL_CONDITIONAL_COMMENT_RE.match(raw_stmt.strip()):
        ctx.warn("Skipped MySQL conditional /*! ... */ directive.")
        return [], ctx.warnings, ctx.errors

    if _MYSQL_TRIGGER_HEADER_RE.match(raw_stmt.strip().rstrip(";")):
        trigger_outputs = _mysql_convert_trigger(raw_stmt, ctx)
        if trigger_outputs is None:
            return [], ctx.warnings, ctx.errors
        return trigger_outputs, ctx.warnings, ctx.errors

    try:
        parsed = sqlglot.parse(raw_stmt, read="mysql", error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        ctx.error(
            f"Failed to parse MySQL statement: {exc}",
            suggestion="Check SQL syntax or migrate this statement manually.",
        )
        return [], ctx.warnings, ctx.errors

    if not parsed or parsed[0] is None:
        return [], ctx.warnings, ctx.errors

    node = parsed[0]

    if isinstance(node, exp.Command):
        cmd_head = str(node.this or "").upper()
        if cmd_head in ("LOCK TABLES", "UNLOCK TABLES", "DELIMITER"):
            ctx.warn(f"Skipped MySQL dump directive ({cmd_head}) not used in PostgreSQL.")
            return [], ctx.warnings, ctx.errors
        ctx.error(
            f"Unsupported MySQL statement ({cmd_head or 'COMMAND'}) requires manual migration.",
            suggestion="Review and rewrite this statement using PostgreSQL-compatible syntax.",
        )
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Use):
        ctx.warn("Skipped MySQL USE <database> statement (PostgreSQL connects per database or uses SET search_path).")
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Show):
        ctx.error(
            "MySQL SHOW statements are not supported in PostgreSQL.",
            suggestion="Use psql meta-commands (\\dt, \\d table) or query information_schema / pg_catalog.",
        )
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Set):
        set_text = raw_stmt.lower()
        if any(setting in set_text for setting in _MYSQL_SESSION_SETTINGS):
            ctx.warn("Skipped MySQL session SET directive not applicable to PostgreSQL.")
            return [], ctx.warnings, ctx.errors
        ctx.warn(
            "SET statement may reference MySQL-specific session variables.",
            suggestion="Verify that the parameter exists in PostgreSQL.",
        )

    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "TRIGGER":
            trigger_outputs = _mysql_convert_trigger(raw_stmt, ctx)
            if trigger_outputs is None:
                return [], ctx.warnings, ctx.errors
            return trigger_outputs, ctx.warnings, ctx.errors
        if create_kind in ("FUNCTION", "PROCEDURE", "EVENT"):
            ctx.error(
                f"MySQL CREATE {create_kind} requires manual migration to PostgreSQL.",
                suggestion=f"Rewrite the {create_kind.lower()} in PL/pgSQL.",
            )
            return [], ctx.warnings, ctx.errors
        if create_kind == "DATABASE":
            ctx.warn("Review CREATE DATABASE options (encoding/collation syntax differs in PostgreSQL).")

    extra_nodes: list[exp.Create] = []
    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "TABLE":
            extra_nodes = _mysql_transform_create_table(node, ctx)
    elif isinstance(node, exp.Insert):
        if not _mysql_transform_insert(node, ctx):
            return [], [], ctx.errors

    _mysql_transform_data_types_in_expressions(node)

    # Convert JSON_ARRAY(...) in SELECT / expressions as well
    for fn in list(node.find_all(exp.Anonymous)):
        if str(fn.this).upper() == "JSON_ARRAY":
            fn.set("this", "JSON_BUILD_ARRAY")

    out_statements: list[str] = []
    for target_node in [node, *extra_nodes]:
        try:
            pg_sql = target_node.sql(dialect="postgres", pretty=True)
        except Exception as exc:
            ctx.error(
                f"SQLGlot could not generate PostgreSQL SQL for this statement: {exc}",
                suggestion="Inspect this statement and rewrite it manually for PostgreSQL.",
            )
            return [], ctx.warnings, ctx.errors

        if pg_sql and pg_sql.strip():
            out_statements.append(f"{pg_sql.rstrip(';')};")

    if not out_statements:
        ctx.error("Conversion produced empty SQL for this statement.")
        return [], ctx.warnings, ctx.errors

    return out_statements, ctx.warnings, ctx.errors


def _convert_mysql_trigger_to_oracle(raw_stmt: str, ctx: _StatementContext) -> list[str] | None:
    """Convert a MySQL CREATE TRIGGER directly into an Oracle PL/SQL trigger."""
    cleaned = raw_stmt.strip().rstrip(";").strip()
    m = _MYSQL_TRIGGER_HEADER_RE.match(cleaned)
    if not m:
        ctx.error(
            "Could not parse MySQL CREATE TRIGGER syntax for Oracle.",
            suggestion="Rewrite the trigger manually as an Oracle PL/SQL trigger.",
        )
        return None

    trigger_name = _strip_mysql_identifier_quotes(m.group("trigger_name"))
    timing = m.group("timing").upper()
    event = m.group("event").upper()
    table_name = _strip_mysql_identifier_quotes(m.group("table_name"))
    body_raw = m.group("body").strip()

    begin_end = re.match(r"^BEGIN\s+(?P<inner>.+)\s+END$", body_raw, re.IGNORECASE | re.DOTALL)
    inner_stmts = _mysql_split_trigger_statements(begin_end.group("inner").strip()) if begin_end else [body_raw]

    ora_lines: list[str] = []
    for stmt in inner_stmts:
        s = stmt.strip().rstrip(";").strip()
        if not s:
            continue
        try:
            node = sqlglot.parse_one(s, read="mysql")
        except Exception as exc:
            ctx.error(f"Could not parse trigger statement '{_preview(s, 80)}': {exc}")
            return None

        if isinstance(node, exp.Set):
            for item in node.expressions:
                if not isinstance(item, exp.SetItem) or not isinstance(item.this, exp.EQ):
                    ctx.error(f"Unsupported SET inside trigger: {_preview(s, 80)}")
                    return None
                lhs_node = item.this.this
                rhs_node = item.this.expression
                lhs_sql = (
                    f":{lhs_node.table.upper()}.{lhs_node.name}"
                    if isinstance(lhs_node, exp.Column) and lhs_node.table.upper() in ("NEW", "OLD")
                    else lhs_node.sql(dialect="oracle")
                )
                for col in rhs_node.find_all(exp.Column):
                    if col.table and col.table.upper() in ("NEW", "OLD"):
                        col.set("table", exp.Identifier(this=f":{col.table.upper()}", quoted=False))
                rhs_sql = rhs_node.sql(dialect="oracle").replace('":NEW".', ":NEW.").replace('":OLD".', ":OLD.")
                ora_lines.append(f"{lhs_sql} := {rhs_sql};")
        else:
            for col in node.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=f":{col.table.upper()}", quoted=False))
            ora_sql = node.sql(dialect="oracle").replace('":NEW".', ":NEW.").replace('":OLD".', ":OLD.")
            ora_lines.append(f"{ora_sql.rstrip(';')};")

    indented = "\n".join(f"    {line}" for line in ora_lines)
    return [
        f"CREATE OR REPLACE TRIGGER {trigger_name}\n"
        f"{timing} {event} ON {table_name}\n"
        f"FOR EACH ROW\n"
        f"BEGIN\n"
        f"{indented}\n"
        f"END;\n/"
    ]


def _convert_pg_trigger_to_oracle(
    raw_trigger_stmt: str,
    trigger_functions: dict[str, tuple[int, str]],
    ctx: _StatementContext,
) -> tuple[list[str] | None, str | None]:
    """Convert a PostgreSQL CREATE TRIGGER + RETURNS TRIGGER function into an Oracle PL/SQL trigger."""
    m = _PG_TRIGGER_RE.match(raw_trigger_stmt.strip())
    if not m:
        ctx.error("PostgreSQL CREATE TRIGGER requires manual migration to Oracle.")
        return None, None

    trigger_name = _strip_public_prefix_name(m.group("trigger_name"))
    timing = " ".join(m.group("timing").upper().split())
    events_raw = m.group("events")
    table_name = _strip_public_prefix_name(m.group("table_name"))
    granularity = (m.group("granularity") or "STATEMENT").upper()
    when_cond = m.group("when_cond")
    fn_key = _normalize_pg_fn_key(m.group("fn_name"))

    if fn_key not in trigger_functions:
        ctx.error(
            f"Referenced PostgreSQL trigger function '{fn_key}()' was not found in the input.",
            suggestion="Include CREATE FUNCTION ... RETURNS TRIGGER alongside CREATE TRIGGER.",
        )
        return None, None

    _, fn_body = trigger_functions[fn_key]
    block_m = re.match(
        r"^\s*(?:DECLARE\s+(?P<decl>.+?)\s+)?BEGIN\s+(?P<inner>.+?)\s+END\s*;?\s*$",
        fn_body,
        re.IGNORECASE | re.DOTALL,
    )
    if not block_m:
        ctx.error(f"Could not extract BEGIN ... END block from '{fn_key}()'.")
        return None, fn_key

    ora_lines: list[str] = []
    for stmt in _pg_split_plpgsql_statements(block_m.group("inner")):
        clean = stmt.strip().rstrip(";").strip()
        if not clean or re.match(r"^RETURN\s+(?:NEW|OLD|NULL)$", clean, re.IGNORECASE):
            continue
        assign_m = re.match(
            r"^(?P<lhs>(?:NEW|OLD)\s*\.\s*(?:\"[^\"]+\"|\w+))\s*:=\s*(?P<rhs>.+)$",
            clean,
            re.IGNORECASE | re.DOTALL,
        )
        if assign_m:
            lhs = ":" + re.sub(r"\s*\.\s*", ".", assign_m.group("lhs")).replace('"', "")
            lhs = re.sub(r"^:(new|old)\.", lambda m2: f":{m2.group(1).upper()}.", lhs, flags=re.IGNORECASE)
            try:
                rhs_node = sqlglot.parse_one(assign_m.group("rhs").strip(), read="postgres")
                for col in rhs_node.find_all(exp.Column):
                    if col.table and col.table.upper() in ("NEW", "OLD"):
                        col.set("table", exp.Identifier(this=f":{col.table.upper()}", quoted=False))
                rhs_ora = rhs_node.sql(dialect="oracle").replace('":NEW".', ":NEW.").replace('":OLD".', ":OLD.")
                ora_lines.append(f"{lhs} := {rhs_ora};")
            except Exception as exc:
                ctx.error(f"Could not convert trigger assignment '{clean}': {exc}")
                return None, fn_key
            continue

        try:
            node = sqlglot.parse_one(clean, read="postgres")
            for col in node.find_all(exp.Column):
                if col.table and col.table.upper() in ("NEW", "OLD"):
                    col.set("table", exp.Identifier(this=f":{col.table.upper()}", quoted=False))
            ora_sql = node.sql(dialect="oracle").replace('":NEW".', ":NEW.").replace('":OLD".', ":OLD.")
            ora_lines.append(f"{ora_sql.rstrip(';')};")
        except Exception as exc:
            ctx.error(f"Could not convert trigger statement '{_preview(clean, 80)}': {exc}")
            return None, fn_key

    events_clean = " OR ".join(
        [("UPDATE" if e.strip().upper().startswith("UPDATE OF") else e.strip().upper()) for e in re.split(r"\s+OR\s+", events_raw, flags=re.IGNORECASE) if e.strip()]
    )
    for_clause = "FOR EACH ROW\n" if granularity == "ROW" else ""
    when_clause = ""
    if when_cond:
        try:
            w_ora = sqlglot.parse_one(when_cond.strip(), read="postgres").sql(dialect="oracle")
            when_clause = f"WHEN ({w_ora})\n"
        except Exception:
            when_clause = f"WHEN ({when_cond.strip()})\n"

    indented = "\n".join(f"    {line}" for line in ora_lines)
    ctx.warn(f"Inlined PostgreSQL trigger function '{fn_key}()' into Oracle CREATE OR REPLACE TRIGGER.")
    return [
        f"CREATE OR REPLACE TRIGGER {trigger_name}\n"
        f"{timing} {events_clean} ON {table_name}\n"
        f"{for_clause}{when_clause}"
        f"BEGIN\n"
        f"{indented}\n"
        f"END;\n/"
    ], fn_key


def _convert_source_to_oracle(
    raw_stmt: str,
    source_dialect: DialectName,
    idx: int,
) -> tuple[list[str], list[ConversionIssue], list[ConversionIssue]]:
    """Convert one PostgreSQL or MySQL statement to Oracle SQL."""
    ctx = _StatementContext(index=idx, preview=_preview(raw_stmt))

    if source_dialect == "mysql":
        if _MYSQL_CONDITIONAL_COMMENT_RE.match(raw_stmt.strip()):
            ctx.warn("Skipped MySQL conditional /*! ... */ directive.")
            return [], ctx.warnings, ctx.errors
        if _MYSQL_TRIGGER_HEADER_RE.match(raw_stmt.strip().rstrip(";")):
            out = _convert_mysql_trigger_to_oracle(raw_stmt, ctx)
            return (out or []), ctx.warnings, ctx.errors

    try:
        parsed = sqlglot.parse(raw_stmt, read=source_dialect, error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        ctx.error(f"Failed to parse {source_dialect} statement: {exc}")
        return [], ctx.warnings, ctx.errors

    if not parsed or parsed[0] is None:
        return [], ctx.warnings, ctx.errors

    node = parsed[0]

    if isinstance(node, exp.Command):
        cmd_head = str(node.this or "").upper()
        upper_combined = f"{cmd_head} {node.expression or ''}".upper()
        if "OWNER TO" in upper_combined or cmd_head in ("LOCK TABLES", "UNLOCK TABLES", "DELIMITER"):
            ctx.warn(f"Skipped {source_dialect} utility directive ({cmd_head or 'COMMAND'}) not applicable to Oracle.")
            return [], ctx.warnings, ctx.errors
        ctx.error(f"Unsupported {source_dialect} statement ({cmd_head or 'COMMAND'}) requires manual migration to Oracle.")
        return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Set):
        set_lower = raw_stmt.lower()
        settings = _PG_SESSION_SETTINGS if source_dialect == "postgres" else _MYSQL_SESSION_SETTINGS
        if any(s in set_lower for s in settings):
            ctx.warn(f"Skipped {source_dialect} session SET directive not applicable to Oracle.")
            return [], ctx.warnings, ctx.errors

    if source_dialect == "mysql" and isinstance(node, exp.Use):
        ctx.warn("Skipped MySQL USE <database> statement (Oracle uses ALTER SESSION SET CURRENT_SCHEMA).")
        return [], ctx.warnings, ctx.errors

    if source_dialect == "mysql" and isinstance(node, exp.Show):
        ctx.error("MySQL SHOW statements are not supported in Oracle.", suggestion="Query USER_TABLES / ALL_TABLES instead.")
        return [], ctx.warnings, ctx.errors

    if source_dialect == "postgres" and isinstance(node, exp.Select):
        pg_call = _is_pg_catalog_utility_call(node)
        if pg_call == "set_config":
            ctx.warn("Skipped PostgreSQL pg_catalog.set_config(...) session call.")
            return [], ctx.warnings, ctx.errors
        if pg_call == "setval":
            ctx.error("PostgreSQL setval(...) is not supported in Oracle; adjust sequence or IDENTITY START WITH.")
            return [], ctx.warnings, ctx.errors

    if isinstance(node, exp.Create):
        ckind = str(node.args.get("kind") or "").upper()
        if ckind == "TRIGGER" and source_dialect == "mysql":
            out = _convert_mysql_trigger_to_oracle(raw_stmt, ctx)
            return (out or []), ctx.warnings, ctx.errors
        if ckind in ("FUNCTION", "PROCEDURE", "TYPE", "DOMAIN", "EVENT", "RULE", "SCHEMA", "MATERIALIZED VIEW"):
            ctx.error(f"CREATE {ckind} requires manual migration to Oracle.")
            return [], ctx.warnings, ctx.errors

    transformed = transform_ast_for_oracle(node, source_dialect, ctx.warn, ctx.error)
    if transformed is None:
        return [], ctx.warnings, ctx.errors

    out_stmts: list[str] = []
    for target_node in transformed:
        try:
            ora_sql = target_node.sql(dialect="oracle", pretty=True)
        except Exception as exc:
            ctx.error(f"SQLGlot could not generate Oracle SQL: {exc}")
            return [], ctx.warnings, ctx.errors
        if ora_sql and ora_sql.strip():
            out_stmts.append(f"{ora_sql.rstrip(';')};")

    if not out_stmts:
        ctx.error("Conversion produced empty SQL for this statement.")
        return [], ctx.warnings, ctx.errors

    return out_stmts, ctx.warnings, ctx.errors


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def convert_sql(
    sql_text: str,
    source_dialect: DialectName = "postgres",
    target_dialect: DialectName = "mysql",
) -> ConversionResponse:
    """Convert SQL across PostgreSQL, MySQL, and Oracle using SQLGlot AST transformations."""
    if source_dialect == target_dialect:
        raise ValueError("Source and target dialects must be different.")

    if source_dialect == "postgres":
        segments = _split_copy_blocks(sql_text)
    else:
        segments = [_Segment(kind="sql", text=sql_text)]

    statement_items: list[tuple[str, str]] = []
    for seg in segments:
        if seg.kind == "copy_stdin":
            statement_items.append(("copy_stdin", seg.text))
        else:
            for stmt in _split_sql_statements(seg.text, source_dialect):
                statement_items.append(("sql", stmt))

    if not statement_items:
        raise ValueError("No SQL statements found in the provided input.")

    converted_chunks: list[str] = []
    warnings: list[ConversionIssue] = []
    errors: list[ConversionIssue] = []
    converted_count = 0
    failed_count = 0

    # Pre-index PostgreSQL RETURNS TRIGGER functions so CREATE TRIGGER can inline them for MySQL or Oracle
    pg_trigger_functions: dict[str, tuple[int, str]] = {}
    consumed_pg_fn_indices: set[int] = set()
    pg_trigger_results: dict[int, tuple[list[str] | None, list[ConversionIssue], list[ConversionIssue]]] = {}

    if source_dialect == "postgres":
        for idx, (kind, raw_stmt) in enumerate(statement_items, start=1):
            if kind == "sql":
                extracted = _pg_extract_trigger_function_body(raw_stmt)
                if extracted is not None:
                    fn_key, fn_body = extracted
                    pg_trigger_functions[fn_key] = (idx, fn_body)

        for idx, (kind, raw_stmt) in enumerate(statement_items, start=1):
            if kind == "sql" and _PG_TRIGGER_RE.match(raw_stmt.strip()):
                t_ctx = _StatementContext(index=idx, preview=_preview(raw_stmt))
                if target_dialect == "mysql":
                    t_outputs, used_fn_key = _pg_convert_trigger_pair(raw_stmt, pg_trigger_functions, t_ctx)
                else:
                    t_outputs, used_fn_key = _convert_pg_trigger_to_oracle(raw_stmt, pg_trigger_functions, t_ctx)
                if t_outputs is not None and used_fn_key and used_fn_key in pg_trigger_functions:
                    consumed_pg_fn_indices.add(pg_trigger_functions[used_fn_key][0])
                pg_trigger_results[idx] = (t_outputs, t_ctx.warnings, t_ctx.errors)

    for idx, (kind, raw_stmt) in enumerate(statement_items, start=1):
        if kind == "copy_stdin":
            failed_count += 1
            errors.append(
                ConversionIssue(
                    level="error",
                    statement_index=idx,
                    message=f"PostgreSQL COPY ... FROM stdin data block is not supported in {_DIALECT_LABELS[target_dialect]}.",
                    statement_preview=_preview(raw_stmt),
                    suggestion="Re-export with `pg_dump --inserts` to generate INSERT statements.",
                )
            )
            continue

        if source_dialect == "postgres":
            if idx in consumed_pg_fn_indices:
                warnings.append(
                    ConversionIssue(
                        level="warning",
                        statement_index=idx,
                        message=f"Merged PostgreSQL RETURNS TRIGGER function inline into its {_DIALECT_LABELS[target_dialect]} CREATE TRIGGER statement.",
                        statement_preview=_preview(raw_stmt),
                    )
                )
                converted_count += 1
                continue
            if idx in pg_trigger_results:
                t_outputs, stmt_warnings, stmt_errors = pg_trigger_results[idx]
                stmt_outputs = t_outputs or []
            elif target_dialect == "mysql":
                stmt_outputs, stmt_warnings, stmt_errors = _convert_pg_to_mysql(raw_stmt, idx)
            else:
                stmt_outputs, stmt_warnings, stmt_errors = _convert_source_to_oracle(raw_stmt, "postgres", idx)
        elif source_dialect == "mysql":
            if target_dialect == "postgres":
                stmt_outputs, stmt_warnings, stmt_errors = _convert_mysql_to_pg(raw_stmt, idx)
            else:
                stmt_outputs, stmt_warnings, stmt_errors = _convert_source_to_oracle(raw_stmt, "mysql", idx)
        else:
            stmt_outputs, stmt_warnings, stmt_errors = convert_oracle_to_target(
                raw_stmt,
                target_dialect,
                idx,
                _preview,
                _pg_split_plpgsql_statements,
            )

        warnings.extend(stmt_warnings)
        errors.extend(stmt_errors)

        if stmt_outputs:
            converted_chunks.extend(stmt_outputs)
            converted_count += 1
        elif stmt_errors:
            failed_count += 1

    input_count = len(statement_items)
    if converted_chunks:
        src_label = _DIALECT_LABELS[source_dialect]
        tgt_label = _DIALECT_LABELS[target_dialect]
        header = f"-- Converted from {src_label} to {tgt_label} by Zayka\n\n"
        converted_sql = header + "\n\n".join(converted_chunks) + "\n"
    else:
        converted_sql = ""

    if converted_count == 0:
        status = "failed"
    elif failed_count > 0:
        status = "partial"
    elif warnings:
        status = "converted_with_warnings"
    else:
        status = "complete"

    success = converted_count > 0 and failed_count == 0

    stats = ConversionStats(
        input_statements=input_count,
        converted_statements=converted_count,
        failed_statements=failed_count,
        warning_count=len(warnings),
        error_count=len(errors),
    )

    return ConversionResponse(
        success=success,
        status=status,
        source_dialect=source_dialect,
        target_dialect=target_dialect,
        converted_sql=converted_sql,
        warnings=warnings,
        errors=errors,
        input_statement_count=input_count,
        converted_statement_count=converted_count,
        failed_statement_count=failed_count,
        stats=stats,
    )


def convert_postgres_to_mysql(sql_text: str) -> ConversionResponse:
    """Backward-compatible wrapper for PostgreSQL -> MySQL conversion."""
    return convert_sql(sql_text, source_dialect="postgres", target_dialect="mysql")
