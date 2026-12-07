import { ArrowUpRight } from 'lucide-react'

const GITHUB_URL =
  import.meta.env.VITE_GITHUB_URL || 'https://github.com/aigle-levant'
const LINKEDIN_URL = 'https://www.linkedin.com/in/prajanya-subramanian/'

export function Footer() {
  const year = new Date().getFullYear()

  return (
    <footer className="border-t border-black/15 bg-[#F3EFE0]">
      <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-7 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
          <span className="text-sm font-semibold tracking-tight text-black">
            Zayka
          </span>
          <span className="text-xs text-black/65">
            A simple SQL dialect converter.
          </span>
          <span className="text-xs text-black/40">&bull;</span>
          <span className="text-xs text-black/75">
            Made by <span className="font-medium text-black">Prajanya Subramanian</span>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-5 text-xs text-black/65">
          <span>&copy; {year} Zayka</span>
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-black underline decoration-black/30 underline-offset-4 transition-colors hover:bg-[#7FEFBD]/30 hover:decoration-[#7FEFBD]"
          >
            <span>GitHub</span>
            <ArrowUpRight className="h-3 w-3" />
          </a>
          <a
            href={LINKEDIN_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-black underline decoration-black/30 underline-offset-4 transition-colors hover:bg-[#7FEFBD]/30 hover:decoration-[#7FEFBD]"
          >
            <span>LinkedIn</span>
            <ArrowUpRight className="h-3 w-3" />
          </a>
        </div>
      </div>
    </footer>
  )
}
