import axios from 'axios'
import type { ConversionResponse, SqlDialect } from '@/types/converter'

const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || '',
  timeout: 60000,
})

export function extractApiError(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail
    if (typeof detail === 'string' && detail.trim()) {
      return detail
    }
    if (error.response?.status === 413) {
      return 'SQL input exceeds the 10 MB size limit.'
    }
    if (error.code === 'ECONNABORTED') {
      return 'Conversion request timed out.'
    }
    if (!error.response || error.response.status >= 500) {
      return 'Cannot reach the Zayka FastAPI backend on port 8000. Start it from backend/ with: .\\venv\\Scripts\\python.exe -m uvicorn src.main:app --host 127.0.0.1 --port 8000'
    }
    return error.message
  }
  if (error instanceof Error) {
    return error.message
  }
  return 'An unexpected error occurred during conversion.'
}

export async function convertSqlText(
  sql: string,
  sourceDialect: SqlDialect,
  targetDialect: SqlDialect
): Promise<ConversionResponse> {
  const { data } = await apiClient.post<ConversionResponse>('/api/convert/text', {
    sql,
    source_dialect: sourceDialect,
    target_dialect: targetDialect,
  })
  return data
}

export async function convertSqlFile(
  file: File,
  sourceDialect: SqlDialect,
  targetDialect: SqlDialect
): Promise<ConversionResponse> {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('source_dialect', sourceDialect)
  formData.append('target_dialect', targetDialect)

  const { data } = await apiClient.post<ConversionResponse>('/api/convert', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
  })
  return data
}
