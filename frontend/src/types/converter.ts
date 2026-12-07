export type SqlDialect = 'postgres' | 'mysql' | 'oracle'

export type IssueLevel = 'warning' | 'error'

export interface ConversionIssue {
  level: IssueLevel
  message: string
  statement_index: number | null
  statement_preview: string | null
  suggestion: string | null
}

export interface ConversionResponse {
  success: boolean
  status: 'complete' | 'converted_with_warnings' | 'partial' | 'failed'
  source_dialect: SqlDialect
  target_dialect: SqlDialect
  converted_sql: string
  warnings: ConversionIssue[]
  errors: ConversionIssue[]
}
