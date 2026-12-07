"""Oracle SQL AST transformations and trigger support for Zayka."""

from __future__ import annotations

import re
from typing import Callable

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

from .schemas import ConversionIssue, DialectName

# Oracle SQL*Plus / session directives that have no equivalent in Postgres/MySQL
_ORACLE_SKIP_PREFIXES = (
    "ALTER SESSION ",
    "SET SERVEROUTPUT ",
    "SET DEFINE ",
    "SET ECHO ",
    "SET FEEDBACK ",
    "SET HEADING ",
    "SET LINESIZE ",
    "SET PAGESIZE ",
    "SET VERIFY ",
    "SET TIMING ",
    "SET SQLBLANKLINES ",
    "WHENEVER SQLERROR ",
    "WHENEVER OSERROR ",
    "PROMPT ",
    "SPOOL ",
    "EXIT",
    "QUIT",
)

# Trailing Oracle storage / constraint-state clauses inside DDL
_ORACLE_DDL_STORAGE_RE = re.compile(
    r"\s+(?:SEGMENT\s+CREATION\s+(?:IMMEDIATE|DEFERRED)|"
    r"PCTFREE\s+\d+|PCTUSED\s+\d+|INITRANS\s+\d+|MAXTRANS\s+\d+|"
    r"TABLESPACE\s+\S+|NOCOMPRESS|COMPRESS(?:\s+\S+)?|LOGGING|NOLOGGING|"
    r"STORAGE\s*\([^)]*\))\b",
    re.IGNORECASE,
)

_ORACLE_CONSTRAINT_STATE_RE = re.compile(
    r"\b(?:USING\s+INDEX(?:\s+(?:PCTFREE|INITRANS|MAXTRANS|TABLESPACE|STORAGE)\b[^,)]*)*|"
    r"ENABLE(?:\s+(?:VALIDATE|NOVALIDATE))?|DISABLE(?:\s+(?:VALIDATE|NOVALIDATE))?)\s*(?=[,);]|$)",
    re.IGNORECASE,
)

_ORACLE_TRIGGER_RE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:EDITIONABLE\s+|NONEDITIONABLE\s+)?TRIGGER\s+"
    r"(?P<trigger_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s+"
    r"(?P<timing>BEFORE|AFTER|INSTEAD\s+OF)\s+"
    r"(?P<events>(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE)(?:\s+OR\s+(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE))*)\s+"
    r"ON\s+(?P<table_name>(?:\"[^\"]+\"|\w+)(?:\.(?:\"[^\"]+\"|\w+))?)\s+"
    r"(?:REFERENCING\s+.+?\s+)?"
    r"(?:FOR\s+EACH\s+(?P<granularity>ROW)\s+)?"
    r"(?:FOLLOWS\s+\S+\s+|PRECEDES\s+\S+\s+)?"
    r"(?:ENABLE\s+|DISABLE\s+)?"
    r"(?:WHEN\s*\((?P<when_cond>.+?)\)\s+)?"
    r"(?P<body>(?:DECLARE\b.+?\bBEGIN|BEGIN)\s+.+\s+END(?:\s+\w+)?)\s*;?\s*/?\s*$",
    re.IGNORECASE | re.DOTALL,
)


def split_oracle_statements(
    sql_chunk: str,
    split_semicolon_fn: Callable[[str, DialectName], list[str]],
    is_empty_fn: Callable[[str, DialectName], bool],
) -> list[str]:
    """Split Oracle SQL scripts supporting both ';' statements and '/' PL/SQL terminators."""
    # Handle standalone `/` lines used in SQL*Plus to terminate PL/SQL blocks (triggers/functions)
    blocks: list[str] = []
    buf: list[str] = []
    for line in sql_chunk.splitlines(keepends=True):
        if line.strip() == "/":
            joined = "".join(buf).strip()
            if joined:
                blocks.append(joined)
            buf = []
        else:
            buf.append(line)
    trailing = "".join(buf).strip()
    if trailing:
        blocks.append(trailing)

    statements: list[str] = []
    for block in blocks:
        # Keep CREATE [OR REPLACE] TRIGGER ... BEGIN ... END; intact as one statement
        if _ORACLE_TRIGGER_RE.match(block):
            statements.append(block)
        else:
            for stmt in split_semicolon_fn(block, "oracle"):
                if not is_empty_fn(stmt, "oracle"):
                    statements.append(stmt)
    return statements


def _preprocess_oracle_ddl(raw_stmt: str) -> tuple[str, bool]:
    """Strip Oracle-only storage/constraint-state clauses that break SQLGlot parsing."""
    upper = raw_stmt.lstrip().upper()
    if not (upper.startswith("CREATE TABLE") or upper.startswith("ALTER TABLE")):
        return raw_stmt, False

    cleaned = _ORACLE_CONSTRAINT_STATE_RE.sub("", raw_stmt)
    cleaned = _ORACLE_DDL_STORAGE_RE.sub("", cleaned)
    changed = cleaned != raw_stmt
    return cleaned, changed


def _strip_oracle_sys_prefix(node: exp.Expression, warn_fn: Callable[[str, str | None], None]) -> None:
    stripped_sys = False
    for table in node.find_all(exp.Table):
        db_expr = table.args.get("db")
        if db_expr is None:
            continue
        db_name = db_expr.name if isinstance(db_expr, exp.Identifier) else str(db_expr)
        if db_name.upper() in ("SYS", "SYSTEM", "PUBLIC"):
            table.set("db", None)
            stripped_sys = True
    if stripped_sys:
        warn_fn("Removed Oracle schema qualifier prefix so objects target the active schema/database.", None)


def _int_type_for_precision(precision: int) -> str:
    if precision <= 4:
        return "SMALLINT"
    if precision <= 9:
        return "INT"
    return "BIGINT"


def _oracle_transform_column_def(
    col_def: exp.ColumnDef,
    target_dialect: DialectName,
    warn_fn: Callable[[str, str | None], None],
) -> None:
    kind = col_def.kind
    if not isinstance(kind, exp.DataType):
        return

    col_name = col_def.name
    dtype = kind.this
    has_identity = any(
        isinstance(c.kind, exp.GeneratedAsIdentityColumnConstraint)
        for c in col_def.constraints
    )
    converted_to_bool = False

    # 1. NUMBER / NUMBER(p) / NUMBER(p, s) (parsed as DECIMAL by SQLGlot)
    if dtype == exp.DataType.Type.DECIMAL:
        params = kind.expressions
        if not params:
            # Unparameterized Oracle NUMBER allows arbitrary decimals
            if target_dialect == "mysql":
                col_def.set(
                    "kind",
                    exp.DataType(
                        this=exp.DataType.Type.DECIMAL,
                        expressions=[
                            exp.DataTypeParam(this=exp.Literal.number(38)),
                            exp.DataTypeParam(this=exp.Literal.number(10)),
                        ],
                    ),
                )
                warn_fn(
                    f"Unparameterized Oracle NUMBER on '{col_name}' mapped to DECIMAL(38, 10) in MySQL.",
                    "Adjust precision/scale to match your expected value range.",
                )
            else:
                warn_fn(
                    f"Unparameterized Oracle NUMBER on '{col_name}' mapped to PostgreSQL DECIMAL/NUMERIC.",
                    None,
                )
        elif len(params) == 1 and isinstance(params[0], exp.DataTypeParam):
            try:
                precision = int(str(params[0].this))
            except ValueError:
                precision = 10

            if precision == 1 and not has_identity:
                col_def.set("kind", exp.DataType(this=exp.DataType.Type.BOOLEAN))
                converted_to_bool = True
                warn_fn(
                    f"Column '{col_name}' converted from Oracle NUMBER(1) to BOOLEAN.",
                    "If this stores digits 0-9 rather than a boolean flag, use SMALLINT instead.",
                )
            else:
                int_name = _int_type_for_precision(precision)
                col_def.set("kind", exp.DataType.build(int_name))

    # 2. RAW(n) -> BYTEA (postgres) / VARBINARY(n) (mysql)
    elif dtype == exp.DataType.Type.USERDEFINED and str(kind.args.get("kind", "")).upper() == "RAW":
        if target_dialect == "postgres":
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.VARBINARY))
            warn_fn(f"Column '{col_name}' converted from Oracle RAW to PostgreSQL BYTEA.", None)
        else:
            col_def.set(
                "kind",
                exp.DataType(
                    this=exp.DataType.Type.VARBINARY,
                    expressions=list(kind.expressions) or [exp.DataTypeParam(this=exp.Literal.number(255))],
                ),
            )

    # 3. NCLOB -> TEXT
    elif dtype == exp.DataType.Type.USERDEFINED and str(kind.args.get("kind", "")).upper() == "NCLOB":
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.TEXT))

    # 4. BLOB -> LONGBLOB (mysql) / BYTEA (postgres via VARBINARY)
    elif dtype in (exp.DataType.Type.BLOB, exp.DataType.Type.VARBINARY):
        if target_dialect == "mysql":
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.LONGBLOB))
        else:
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.VARBINARY))

    # 5. Oracle DATE stores date + time; map to TIMESTAMP / DATETIME
    elif dtype == exp.DataType.Type.DATE:
        if target_dialect == "mysql":
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.DATETIME))
        else:
            col_def.set("kind", exp.DataType(this=exp.DataType.Type.TIMESTAMP))
        warn_fn(
            f"Oracle DATE column '{col_name}' mapped to {'DATETIME' if target_dialect == 'mysql' else 'TIMESTAMP'} to preserve time-of-day precision.",
            None,
        )

    # 6. TIMESTAMPTZ -> DATETIME in MySQL
    elif dtype == exp.DataType.Type.TIMESTAMPTZ and target_dialect == "mysql":
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.DATETIME))
        warn_fn(
            f"Column '{col_name}' converted from TIMESTAMP WITH TIME ZONE to MySQL DATETIME (timezone offset is not stored).",
            None,
        )

    # 7. Constraints: identity -> AUTO_INCREMENT (MySQL), SYSDATE/SYSTIMESTAMP -> CURRENT_TIMESTAMP, bool defaults
    new_constraints: list[exp.ColumnConstraint] = []
    for constraint in col_def.constraints:
        ckind = constraint.kind
        if isinstance(ckind, exp.GeneratedAsIdentityColumnConstraint) and target_dialect == "mysql":
            if not any(isinstance(c.kind, exp.NotNullColumnConstraint) for c in col_def.constraints):
                new_constraints.append(
                    exp.ColumnConstraint(kind=exp.NotNullColumnConstraint(allow_null=False))
                )
            new_constraints.append(exp.ColumnConstraint(kind=exp.AutoIncrementColumnConstraint()))
            continue

        if isinstance(ckind, exp.DefaultColumnConstraint):
            dval = ckind.this
            if isinstance(dval, exp.Expression):
                for st in list(dval.find_all(exp.Systimestamp)):
                    st.replace(exp.CurrentTimestamp())
                for fn in list(dval.find_all(exp.Anonymous)):
                    if str(fn.this).upper() in ("SYSTIMESTAMP", "SYSDATE"):
                        fn.replace(exp.CurrentTimestamp())
            if isinstance(dval, exp.Systimestamp) or (
                isinstance(dval, exp.Anonymous) and str(dval.this).upper() in ("SYSTIMESTAMP", "SYSDATE")
            ):
                ckind.set("this", exp.CurrentTimestamp())
            elif isinstance(dval, exp.CurrentTimestamp) and dval.args.get("sysdate"):
                dval.set("sysdate", False)

            if converted_to_bool and isinstance(ckind.this, exp.Literal) and not ckind.this.is_string:
                if ckind.this.name == "1":
                    ckind.set("this", exp.Boolean(this=True))
                elif ckind.this.name == "0":
                    ckind.set("this", exp.Boolean(this=False))

        new_constraints.append(constraint)
    col_def.set("constraints", new_constraints)


def _oracle_fix_expressions(
    node: exp.Expression,
    target_dialect: DialectName,
    warn_fn: Callable[[str, str | None], None],
    error_fn: Callable[[str, str | None], None],
) -> bool:
    """Fix Oracle-specific expressions (SYSDATE, SYSTIMESTAMP, DUAL, ROWNUM, NEXTVAL, LISTAGG)."""
    # 1. Strip FROM DUAL on SELECT
    if isinstance(node, exp.Select):
        from_clause = node.args.get("from_")
        if isinstance(from_clause, exp.From) and isinstance(from_clause.this, exp.Table):
            if from_clause.this.name.upper() == "DUAL" and not node.args.get("joins"):
                node.set("from_", None)

        # Rewrite simple WHERE ROWNUM <= N or WHERE ROWNUM < N -> LIMIT
        where_clause = node.args.get("where")
        if isinstance(where_clause, exp.Where) and isinstance(where_clause.this, (exp.LTE, exp.LT)):
            cmp = where_clause.this
            if isinstance(cmp.this, exp.Column) and cmp.this.name.upper() == "ROWNUM" and isinstance(cmp.expression, exp.Literal):
                try:
                    n_val = int(cmp.expression.name)
                    limit_val = n_val if isinstance(cmp, exp.LTE) else max(0, n_val - 1)
                    node.set("where", None)
                    node.set("limit", exp.Limit(expression=exp.Literal.number(limit_val)))
                    warn_fn(f"Converted Oracle ROWNUM filter to LIMIT {limit_val}.", None)
                except ValueError:
                    pass

    # Check any remaining ROWNUM usage
    for col in node.find_all(exp.Column):
        if col.name.upper() == "ROWNUM" and not col.table:
            error_fn(
                "Complex Oracle ROWNUM expression is not directly supported in target SQL.",
                "Rewrite using LIMIT / OFFSET or ROW_NUMBER() OVER (...).",
            )
            return False

    # 2. seq.NEXTVAL / seq.CURRVAL
    for col in list(node.find_all(exp.Column)):
        if col.name.upper() in ("NEXTVAL", "CURRVAL") and col.table:
            seq_name = col.table
            if target_dialect == "postgres":
                pg_fn = "nextval" if col.name.upper() == "NEXTVAL" else "currval"
                col.replace(exp.Anonymous(this=pg_fn, expressions=[exp.Literal.string(seq_name)]))
            else:
                error_fn(
                    f"Oracle sequence call '{seq_name}.{col.name.upper()}' is not supported in MySQL.",
                    "Use an AUTO_INCREMENT primary key column in MySQL instead.",
                )
                return False

    # 3. SYSTIMESTAMP / SYSDATE
    for st in list(node.find_all(exp.Systimestamp)):
        st.replace(exp.CurrentTimestamp())
    for fn in list(node.find_all(exp.Anonymous)):
        if str(fn.this).upper() in ("SYSTIMESTAMP", "SYSDATE"):
            fn.replace(exp.CurrentTimestamp())
    for ct in node.find_all(exp.CurrentTimestamp):
        if ct.args.get("sysdate"):
            ct.set("sysdate", False)

    # 4. Clean up SQLGlot's LISTAGG -> GROUP_CONCAT NULLS LAST CASE WHEN artifact in MySQL
    if target_dialect == "mysql":
        for gc in node.find_all(exp.GroupConcat):
            if isinstance(gc.this, exp.Order):
                cleaned = []
                for o in gc.this.expressions:
                    if isinstance(o, exp.Ordered):
                        o.set("nulls_first", None)
                        cleaned.append(o)
                    else:
                        cleaned.append(o)
                gc.this.set("expressions", cleaned)

        if any(isinstance(f, exp.ToChar) for f in node.find_all(exp.ToChar)):
            warn_fn(
                "Oracle TO_CHAR(...) converted to CAST(... AS CHAR) in MySQL; date/number format masks are not preserved automatically.",
                "Use MySQL DATE_FORMAT(col, '%Y-%m-%d') for formatted dates.",
            )

    # 5. Non-column DataTypes (e.g. CAST)
    for dt in list(node.find_all(exp.DataType)):
        if isinstance(dt.parent, exp.ColumnDef):
            continue
        if dt.this in (exp.DataType.Type.BLOB, exp.DataType.Type.VARBINARY):
            dt.set("this", exp.DataType.Type.LONGBLOB if target_dialect == "mysql" else exp.DataType.Type.VARBINARY)
        elif dt.this == exp.DataType.Type.USERDEFINED and str(dt.args.get("kind", "")).upper() == "NCLOB":
            dt.set("this", exp.DataType.Type.TEXT)

    return True


def _convert_oracle_trigger(
    raw_stmt: str,
    target_dialect: DialectName,
    warn_fn: Callable[[str, str | None], None],
    error_fn: Callable[[str, str | None], None],
    split_stmts_fn: Callable[[str], list[str]],
) -> list[str] | None:
    """Convert an Oracle PL/SQL CREATE TRIGGER into PostgreSQL or MySQL."""
    m = _ORACLE_TRIGGER_RE.match(raw_stmt.strip())
    if not m:
        error_fn(
            "Could not parse Oracle CREATE TRIGGER syntax.",
            "Migrate this trigger manually to the target dialect.",
        )
        return None

    trigger_name = m.group("trigger_name").replace('"', "").split(".")[-1]
    timing = " ".join(m.group("timing").upper().split())
    events_raw = m.group("events")
    table_name = m.group("table_name").replace('"', "")
    if table_name.upper().startswith(("SYS.", "SYSTEM.", "PUBLIC.")):
        table_name = table_name.split(".", 1)[1]
    granularity = (m.group("granularity") or "STATEMENT").upper()
    when_cond = m.group("when_cond")
    body_raw = m.group("body").strip()

    if timing == "INSTEAD OF":
        error_fn("Oracle INSTEAD OF triggers on views are not directly portable; migrate manually.", None)
        return None
    if granularity != "ROW":
        error_fn("Oracle statement-level triggers (without FOR EACH ROW) are not supported in MySQL.", None)
        return None

    block_m = re.match(
        r"^(?:DECLARE\s+(?P<decl>.+?)\s+)?BEGIN\s+(?P<inner>.+?)\s+END(?:\s+\w+)?\s*;?$",
        body_raw,
        re.IGNORECASE | re.DOTALL,
    )
    if not block_m:
        error_fn("Could not extract BEGIN ... END block from Oracle trigger.", None)
        return None

    if block_m.group("decl"):
        error_fn(
            "Oracle trigger DECLARE variable block requires manual migration.",
            "Rewrite local PL/SQL variables in the target trigger syntax.",
        )
        return None

    # Normalize Oracle `:NEW.` / `:OLD.` bind syntax to `NEW.` / `OLD.`
    inner_normalized = re.sub(r":(NEW|OLD)\b", lambda match: match.group(1).upper(), block_m.group("inner"), flags=re.IGNORECASE)

    # Translate inner statements
    inner_stmts = split_stmts_fn(inner_normalized)
    out_lines: list[str] = []
    for stmt in inner_stmts:
        clean = stmt.strip().rstrip(";").strip()
        if not clean:
            continue
        assign_m = re.match(
            r"^(?P<lhs>(?:NEW|OLD)\s*\.\s*(?:\"[^\"]+\"|\w+))\s*:=\s*(?P<rhs>.+)$",
            clean,
            re.IGNORECASE | re.DOTALL,
        )
        if assign_m:
            lhs = re.sub(r"\s*\.\s*", ".", assign_m.group("lhs")).replace('"', "")
            rhs = assign_m.group("rhs").strip()
            try:
                rhs_node = sqlglot.parse_one(rhs, read="oracle")
                for fn in list(rhs_node.find_all(exp.Anonymous)):
                    if str(fn.this).upper() in ("SYSTIMESTAMP", "SYSDATE"):
                        fn.replace(exp.CurrentTimestamp())
                for ct in rhs_node.find_all(exp.CurrentTimestamp):
                    if ct.args.get("sysdate"):
                        ct.set("sysdate", False)
                rhs_sql = rhs_node.sql(dialect=target_dialect)
            except Exception as exc:
                error_fn(f"Could not convert trigger assignment '{clean}': {exc}", None)
                return None

            if target_dialect == "postgres":
                out_lines.append(f"{lhs} := {rhs_sql};")
            else:
                out_lines.append(f"SET {lhs} = {rhs_sql};")
            continue

        try:
            node = sqlglot.parse_one(clean, read="oracle")
            for fn in list(node.find_all(exp.Anonymous)):
                if str(fn.this).upper() in ("SYSTIMESTAMP", "SYSDATE"):
                    fn.replace(exp.CurrentTimestamp())
            out_lines.append(f"{node.sql(dialect=target_dialect).rstrip(';')};")
        except Exception as exc:
            error_fn(f"Could not convert Oracle trigger statement '{clean[:60]}': {exc}", None)
            return None

    if when_cond:
        when_norm = re.sub(r":(NEW|OLD)\b", lambda match: match.group(1).upper(), when_cond.strip(), flags=re.IGNORECASE)
        if target_dialect == "mysql":
            try:
                cond_sql = sqlglot.parse_one(when_norm, read="oracle").sql(dialect="mysql")
                out_lines = [f"IF {cond_sql} THEN", *[f"    {l}" for l in out_lines], "END IF;"]
                warn_fn("Converted Oracle trigger WHEN (...) condition into an IF ... END IF block for MySQL.", None)
            except Exception:
                error_fn(f"Could not convert Oracle trigger WHEN ({when_cond}) condition.", None)
                return None

    events = [e.strip().upper() for e in re.split(r"\s+OR\s+", events_raw.strip(), flags=re.IGNORECASE) if e.strip()]
    parsed_events = [("UPDATE" if e.startswith("UPDATE OF") else e) for e in events]

    if target_dialect == "postgres":
        ret_row = "OLD" if parsed_events == ["DELETE"] else "NEW"
        out_lines.append(f"RETURN {ret_row};")
        indented = "\n".join(f"    {l}" for l in out_lines)
        fn_name = f"{trigger_name}_fn"
        events_clause = " OR ".join(parsed_events)
        when_clause = f"WHEN ({re.sub(r':(NEW|OLD)\\b', lambda m2: m2.group(1).upper(), when_cond.strip(), flags=re.IGNORECASE)})\n" if when_cond else ""
        warn_fn(
            f"Generated companion PL/pgSQL trigger function '{fn_name}()' for Oracle trigger '{trigger_name}'.",
            None,
        )
        return [
            f"CREATE OR REPLACE FUNCTION {fn_name}()\nRETURNS TRIGGER AS $$\nBEGIN\n{indented}\nEND;\n$$ LANGUAGE plpgsql;",
            f"CREATE TRIGGER {trigger_name}\n{timing} {events_clause} ON {table_name}\nFOR EACH ROW\n{when_clause}EXECUTE FUNCTION {fn_name}();",
        ]

    # MySQL target
    if len(parsed_events) > 1:
        warn_fn(f"Split multi-event Oracle trigger '{trigger_name}' into separate MySQL triggers.", None)
    indented = "\n".join(f"    {l}" for l in out_lines)
    blocks = []
    for ev in parsed_events:
        name = trigger_name if len(parsed_events) == 1 else f"{trigger_name}_{ev.lower()}"
        blocks.append(f"CREATE TRIGGER {name}\n{timing} {ev} ON {table_name}\nFOR EACH ROW\nBEGIN\n{indented}\nEND //")
    return ["DELIMITER //\n\n" + "\n\n".join(blocks) + "\n\nDELIMITER ;"]


def convert_oracle_to_target(
    raw_stmt: str,
    target_dialect: DialectName,
    idx: int,
    preview_fn: Callable[[str], str],
    split_trigger_stmts_fn: Callable[[str], list[str]],
) -> tuple[list[str], list[ConversionIssue], list[ConversionIssue]]:
    """Convert one Oracle SQL statement to PostgreSQL or MySQL."""
    warnings: list[ConversionIssue] = []
    errors: list[ConversionIssue] = []
    preview = preview_fn(raw_stmt)

    def warn(msg: str, suggestion: str | None = None) -> None:
        warnings.append(
            ConversionIssue(
                level="warning",
                statement_index=idx,
                message=msg,
                statement_preview=preview,
                suggestion=suggestion,
            )
        )

    def error(msg: str, suggestion: str | None = None) -> None:
        errors.append(
            ConversionIssue(
                level="error",
                statement_index=idx,
                message=msg,
                statement_preview=preview,
                suggestion=suggestion,
            )
        )

    upper_head = raw_stmt.lstrip().upper()
    if any(upper_head.startswith(p) for p in _ORACLE_SKIP_PREFIXES):
        warn("Skipped Oracle SQL*Plus / session directive not applicable to target database.")
        return [], warnings, errors

    if _ORACLE_TRIGGER_RE.match(raw_stmt.strip()):
        trg = _convert_oracle_trigger(raw_stmt, target_dialect, warn, error, split_trigger_stmts_fn)
        return (trg or []), warnings, errors

    cleaned_stmt, stripped_storage = _preprocess_oracle_ddl(raw_stmt)
    if stripped_storage:
        warn("Removed Oracle storage/tablespace/constraint-state clauses (TABLESPACE, PCTFREE, ENABLE, etc.).")

    try:
        parsed = sqlglot.parse(cleaned_stmt, read="oracle", error_level=sqlglot.ErrorLevel.IGNORE)
    except (ParseError, TokenError) as exc:
        error(
            f"Failed to parse Oracle statement: {exc}",
            "Check SQL syntax or migrate this statement manually.",
        )
        return [], warnings, errors

    if not parsed or parsed[0] is None:
        return [], warnings, errors

    node = parsed[0]

    if isinstance(node, exp.Command):
        cmd_head = str(node.this or "").upper()
        error(
            f"Unsupported Oracle statement ({cmd_head or 'COMMAND'}) requires manual migration.",
            "Review and rewrite this statement for the target database.",
        )
        return [], warnings, errors

    if isinstance(node, exp.Comment) and target_dialect == "mysql":
        error(
            "Oracle COMMENT ON statement is not supported in MySQL.",
            "Use inline COMMENT '...' clauses on MySQL table or column definitions.",
        )
        return [], warnings, errors

    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "SEQUENCE" and target_dialect == "mysql":
            error(
                "Oracle CREATE SEQUENCE is not supported in MySQL.",
                "Use AUTO_INCREMENT on the target table primary key column instead.",
            )
            return [], warnings, errors
        if create_kind in ("PROCEDURE", "FUNCTION", "PACKAGE", "PACKAGE BODY", "TYPE", "MATERIALIZED VIEW"):
            error(
                f"Oracle CREATE {create_kind} requires manual migration.",
                f"Rewrite the {create_kind.lower()} in the target database dialect.",
            )
            return [], warnings, errors

    _strip_oracle_sys_prefix(node, warn)

    if isinstance(node, exp.Create) and str(node.args.get("kind") or "").upper() == "TABLE":
        schema = node.this
        if isinstance(schema, exp.Schema):
            for expr in schema.expressions:
                if isinstance(expr, exp.ColumnDef):
                    _oracle_transform_column_def(expr, target_dialect, warn)

    if not _oracle_fix_expressions(node, target_dialect, warn, error):
        return [], warnings, errors

    try:
        out_sql = node.sql(dialect=target_dialect, pretty=True)
    except Exception as exc:
        error(
            f"SQLGlot could not generate target SQL for this Oracle statement: {exc}",
            "Inspect and migrate this statement manually.",
        )
        return [], warnings, errors

    if not out_sql or not out_sql.strip():
        error("Conversion produced empty SQL for this statement.")
        return [], warnings, errors

    return [f"{out_sql.rstrip(';')};"], warnings, errors


def transform_ast_for_oracle(
    node: exp.Expression,
    source_dialect: DialectName,
    warn_fn: Callable[[str, str | None], None],
    error_fn: Callable[[str, str | None], None],
) -> list[exp.Expression] | None:
    """Transform a parsed PostgreSQL or MySQL AST into valid Oracle SQL AST node(s)."""
    # Strip public. schema prefix (Postgres) or handle MySQL table options
    for table in node.find_all(exp.Table):
        db_expr = table.args.get("db")
        if db_expr is not None:
            db_name = db_expr.name if isinstance(db_expr, exp.Identifier) else str(db_expr)
            if db_name.lower() == "public":
                table.set("db", None)
                warn_fn("Removed PostgreSQL 'public.' schema qualifier for Oracle.", None)

    if isinstance(node, exp.Alter) and node.args.get("only"):
        node.set("only", False)

    extra_nodes: list[exp.Expression] = []

    if isinstance(node, exp.Create):
        create_kind = str(node.args.get("kind") or "").upper()
        if create_kind == "TABLE" and isinstance(node.this, exp.Schema):
            schema = node.this
            table_expr = schema.this
            kept_exprs: list[exp.Expression] = []

            for expr in schema.expressions:
                if isinstance(expr, exp.ColumnDef):
                    _transform_col_to_oracle(expr, source_dialect, warn_fn)
                    kept_exprs.append(expr)
                elif isinstance(expr, exp.IndexColumnConstraint) and isinstance(table_expr, exp.Table):
                    extra_nodes.append(
                        exp.Create(
                            this=exp.Index(
                                this=expr.this,
                                table=table_expr.copy(),
                                params=exp.IndexParameters(columns=list(expr.expressions)),
                            ),
                            kind="INDEX",
                        )
                    )
                elif isinstance(expr, exp.UniqueColumnConstraint) and isinstance(expr.this, exp.Schema) and expr.this.this is not None:
                    uq_schema = expr.this
                    kept_exprs.append(
                        exp.Constraint(
                            this=uq_schema.this,
                            expressions=[
                                exp.UniqueColumnConstraint(
                                    this=exp.Schema(expressions=list(uq_schema.expressions))
                                )
                            ],
                        )
                    )
                else:
                    kept_exprs.append(expr)

            if extra_nodes:
                warn_fn(
                    f"Extracted {len(extra_nodes)} inline KEY/INDEX definition(s) into separate Oracle CREATE INDEX statement(s).",
                    None,
                )
            schema.set("expressions", kept_exprs)

            props = node.args.get("properties")
            if isinstance(props, exp.Properties):
                kept_props = [
                    p
                    for p in props.expressions
                    if not isinstance(
                        p,
                        (
                            exp.EngineProperty,
                            exp.CharacterSetProperty,
                            exp.CollateProperty,
                            exp.AutoIncrementProperty,
                            exp.RowFormatProperty,
                        ),
                    )
                ]
                if len(kept_props) < len(props.expressions):
                    warn_fn("Removed source-specific table storage options (ENGINE, CHARSET, WITH) for Oracle.", None)
                props.set("expressions", kept_props)

        elif create_kind == "INDEX" and isinstance(node.this, exp.Index):
            if node.args.get("concurrently"):
                node.set("concurrently", False)
                warn_fn("Removed PostgreSQL CONCURRENTLY from CREATE INDEX (use ONLINE in Oracle).", None)
            params = node.this.args.get("params")
            if isinstance(params, exp.IndexParameters):
                using = params.args.get("using")
                if using is not None:
                    method = using.name.lower() if hasattr(using, "name") else str(using).lower()
                    if method in ("gin", "gist", "spgist", "brin"):
                        error_fn(f"Index method 'USING {method.upper()}' is not supported in Oracle.", None)
                        return None
                    params.set("using", None)
                if params.args.get("where") is not None:
                    error_fn("Partial indexes (CREATE INDEX ... WHERE ...) are not directly supported in Oracle.", None)
                    return None
                cleaned_cols = []
                for col_expr in params.args.get("columns") or []:
                    if isinstance(col_expr, exp.Ordered):
                        col_expr.set("nulls_first", None)
                        cleaned_cols.append(col_expr if col_expr.args.get("desc") else col_expr.this)
                    else:
                        cleaned_cols.append(col_expr)
                params.set("columns", cleaned_cols)

    elif isinstance(node, exp.Insert):
        if node.args.get("conflict") is not None or node.args.get("ignore"):
            error_fn(
                "INSERT IGNORE / ON CONFLICT / ON DUPLICATE KEY UPDATE is not supported in Oracle.",
                "Use Oracle MERGE INTO ... WHEN MATCHED / WHEN NOT MATCHED instead.",
            )
            return None
        if node.args.get("returning") is not None:
            node.set("returning", None)
            warn_fn("Removed RETURNING clause (Oracle requires RETURNING ... INTO :bind_var).", None)

        # Split multi-row INSERT INTO t VALUES (...), (...) into separate INSERT statements for Oracle <23c
        # Also map Boolean literals TRUE/FALSE in VALUES to 1/0 for NUMBER(1) compatibility
        values_expr = node.args.get("expression")
        if isinstance(values_expr, exp.Values):
            for bool_lit in list(values_expr.find_all(exp.Boolean)):
                bool_lit.replace(exp.Literal.number(1 if bool_lit.this else 0))
        if isinstance(values_expr, exp.Values) and len(values_expr.expressions) > 1:
            split_inserts: list[exp.Expression] = []
            for row_tuple in values_expr.expressions:
                cloned = node.copy()
                cloned.set("expression", exp.Values(expressions=[row_tuple]))
                split_inserts.append(cloned)
            warn_fn(
                f"Split multi-row INSERT ({len(split_inserts)} rows) into separate INSERT statements for Oracle compatibility.",
                None,
            )
            return split_inserts

    elif isinstance(node, exp.Select):
        if node.args.get("from_") is None:
            node.set("from_", exp.From(this=exp.Table(this=exp.Identifier(this="DUAL", quoted=False))))

    # Fix non-column DataTypes (CAST)
    for dt in list(node.find_all(exp.DataType)):
        if isinstance(dt.parent, exp.ColumnDef):
            continue
        if dt.this in (exp.DataType.Type.JSONB, exp.DataType.Type.JSON):
            dt.replace(exp.DataType(this=exp.DataType.Type.TEXT))
        elif dt.this == exp.DataType.Type.UUID:
            dt.replace(
                exp.DataType(
                    this=exp.DataType.Type.VARCHAR,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(36))],
                )
            )

    return [node, *extra_nodes]


def _transform_col_to_oracle(
    col_def: exp.ColumnDef,
    source_dialect: DialectName,
    warn_fn: Callable[[str, str | None], None],
) -> None:
    kind = col_def.kind
    if not isinstance(kind, exp.DataType):
        return

    col_name = col_def.name
    dtype = kind.this
    converted_to_bool_num = False

    # 1. Postgres SERIAL/SMALLSERIAL/BIGSERIAL -> NUMBER + GENERATED BY DEFAULT AS IDENTITY
    if dtype in (
        exp.DataType.Type.SMALLSERIAL,
        exp.DataType.Type.SERIAL,
        exp.DataType.Type.BIGSERIAL,
    ):
        prec = 5 if dtype == exp.DataType.Type.SMALLSERIAL else (19 if dtype == exp.DataType.Type.BIGSERIAL else 10)
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.DECIMAL,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(prec))],
            ),
        )
        # In Oracle, GENERATED ... AS IDENTITY must precede PRIMARY KEY / NOT NULL
        existing = list(col_def.constraints)
        col_def.set(
            "constraints",
            [exp.ColumnConstraint(kind=exp.GeneratedAsIdentityColumnConstraint(this=False)), *existing],
        )
        return

    # 2. MySQL INT(11) / TINYINT(1) / UNSIGNED
    if dtype == exp.DataType.Type.TINYINT:
        params = kind.expressions
        is_bool = len(params) == 1 and isinstance(params[0], exp.DataTypeParam) and str(params[0].this) == "1"
        if is_bool:
            col_def.set(
                "kind",
                exp.DataType(
                    this=exp.DataType.Type.DECIMAL,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(1))],
                ),
            )
            converted_to_bool_num = True
            warn_fn(f"Column '{col_name}' converted from TINYINT(1) to Oracle NUMBER(1).", None)
        else:
            col_def.set(
                "kind",
                exp.DataType(
                    this=exp.DataType.Type.DECIMAL,
                    expressions=[exp.DataTypeParam(this=exp.Literal.number(3))],
                ),
            )
    elif dtype in (
        exp.DataType.Type.SMALLINT,
        exp.DataType.Type.MEDIUMINT,
        exp.DataType.Type.INT,
        exp.DataType.Type.BIGINT,
        exp.DataType.Type.UTINYINT,
        exp.DataType.Type.USMALLINT,
        exp.DataType.Type.UMEDIUMINT,
        exp.DataType.Type.UINT,
        exp.DataType.Type.UBIGINT,
    ):
        prec_map = {
            exp.DataType.Type.SMALLINT: 5,
            exp.DataType.Type.UTINYINT: 3,
            exp.DataType.Type.USMALLINT: 5,
            exp.DataType.Type.MEDIUMINT: 7,
            exp.DataType.Type.UMEDIUMINT: 7,
            exp.DataType.Type.INT: 10,
            exp.DataType.Type.UINT: 10,
            exp.DataType.Type.BIGINT: 19,
            exp.DataType.Type.UBIGINT: 20,
        }
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.DECIMAL,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(prec_map[dtype]))],
            ),
        )
    elif dtype == exp.DataType.Type.BOOLEAN:
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.DECIMAL,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(1))],
            ),
        )
        converted_to_bool_num = True
        col_def.append(
            "constraints",
            exp.ColumnConstraint(
                kind=exp.CheckColumnConstraint(
                    this=exp.In(
                        this=exp.Column(this=exp.Identifier(this=col_name, quoted=False)),
                        expressions=[exp.Literal.number(0), exp.Literal.number(1)],
                    )
                )
            ),
        )
        warn_fn(
            f"Column '{col_name}' converted from BOOLEAN to Oracle NUMBER(1) with CHECK (0, 1) for Oracle <=21c compatibility.",
            None,
        )
    elif dtype in (exp.DataType.Type.JSON, exp.DataType.Type.JSONB, exp.DataType.Type.ARRAY):
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.TEXT))
        warn_fn(
            f"Column '{col_name}' converted to Oracle CLOB (add `CHECK ({col_name} IS JSON)` if enforcing JSON on Oracle 12c-19c, or use JSON on 21c+).",
            None,
        )
    elif dtype == exp.DataType.Type.UUID:
        col_def.set(
            "kind",
            exp.DataType(
                this=exp.DataType.Type.VARCHAR,
                expressions=[exp.DataTypeParam(this=exp.Literal.number(36))],
            ),
        )
        warn_fn(f"Column '{col_name}' converted from UUID to Oracle VARCHAR2(36).", None)
    elif dtype == exp.DataType.Type.DATETIME:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.TIMESTAMP))
    elif dtype == exp.DataType.Type.VARBINARY and not kind.expressions:
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.BLOB))
    elif dtype in (exp.DataType.Type.TINYBLOB, exp.DataType.Type.MEDIUMBLOB, exp.DataType.Type.LONGBLOB):
        col_def.set("kind", exp.DataType(this=exp.DataType.Type.BLOB))

    # Constraints: AUTO_INCREMENT -> GENERATED BY DEFAULT AS IDENTITY, BOOLEAN defaults, strip ON UPDATE
    identity_constraints: list[exp.ColumnConstraint] = []
    other_constraints: list[exp.ColumnConstraint] = []
    for constraint in col_def.constraints:
        ckind = constraint.kind
        if isinstance(ckind, exp.AutoIncrementColumnConstraint):
            identity_constraints.append(
                exp.ColumnConstraint(kind=exp.GeneratedAsIdentityColumnConstraint(this=False))
            )
            continue
        if isinstance(ckind, exp.NotNullColumnConstraint) and any(
            isinstance(c.kind, exp.AutoIncrementColumnConstraint) for c in col_def.constraints
        ):
            # Oracle GENERATED BY DEFAULT AS IDENTITY already implies NOT NULL
            continue
        if isinstance(ckind, exp.OnUpdateColumnConstraint):
            warn_fn(
                f"Removed MySQL ON UPDATE clause on '{col_name}' (Oracle requires a BEFORE UPDATE trigger).",
                None,
            )
            continue
        if isinstance(ckind, exp.DefaultColumnConstraint):
            dval = ckind.this
            if converted_to_bool_num and isinstance(dval, exp.Boolean):
                ckind.set("this", exp.Literal.number(1 if dval.this else 0))
            elif isinstance(dval, exp.Uuid):
                ckind.set("this", exp.Anonymous(this="RAWTOHEX", expressions=[exp.Anonymous(this="SYS_GUID")]))
                warn_fn(
                    f"Converted UUID default on '{col_name}' to RAWTOHEX(SYS_GUID()) (32 hex chars).",
                    "Format with hyphens in a trigger or application if strict 36-char UUID strings are required.",
                )
        other_constraints.append(constraint)
    col_def.set("constraints", [*identity_constraints, *other_constraints])
