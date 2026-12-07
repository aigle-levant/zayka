import { ArrowUpRight, Menu, Rabbit, X } from 'lucide-react'
import { useState } from 'react'
import {
  NavigationMenu,
  NavigationMenuItem,
  NavigationMenuLink,
  NavigationMenuList,
} from '@/components/ui/navigation-menu'
import { navigationMenuTriggerStyle } from '@/components/ui/navigation-menu-variants'

const GITHUB_URL =
  import.meta.env.VITE_GITHUB_URL || 'https://github.com/aigle-levant'

export function Navbar() {
  const [mobileOpen, setMobileOpen] = useState(false)

  return (
    <header className="sticky top-0 z-30 border-b border-black/15 bg-[#F3EFE0]/95 backdrop-blur-xs">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6 lg:px-8">
        {/* Brand wordmark with Lucide Rabbit icon */}
        <a
          href="#top"
          className="group flex items-center gap-2.5 text-black focus-visible:outline-none"
        >
          <span
            aria-hidden="true"
            className="flex h-8 w-8 items-center justify-center rounded-lg border border-black bg-black text-[#7FEFBD] transition-colors group-hover:bg-[#7FEFBD] group-hover:text-black"
          >
            <Rabbit className="h-4.5 w-4.5" />
          </span>
          <span className="text-base font-semibold tracking-[-0.02em] text-black">
            Zayka
          </span>
        </a>

        {/* Desktop minimal navigation */}
        <div className="hidden items-center sm:flex">
          {GITHUB_URL && (
            <NavigationMenu align="end">
              <NavigationMenuList>
                <NavigationMenuItem>
                  <NavigationMenuLink
                    href={GITHUB_URL}
                    target="_blank"
                    rel="noreferrer"
                    className={navigationMenuTriggerStyle()}
                  >
                    <span className="text-black">GitHub</span>
                    <ArrowUpRight className="h-3.5 w-3.5 text-black/60" />
                  </NavigationMenuLink>
                </NavigationMenuItem>
              </NavigationMenuList>
            </NavigationMenu>
          )}
        </div>

        {/* Mobile menu toggle */}
        {GITHUB_URL && (
          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-black/20 bg-[#FAF7EC] text-black transition-colors hover:bg-[#7FEFBD]/40 sm:hidden"
            aria-label="Toggle navigation"
            aria-expanded={mobileOpen}
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        )}
      </div>

      {/* Mobile drawer */}
      {mobileOpen && GITHUB_URL && (
        <div className="border-t border-black/15 bg-[#FAF7EC] px-4 py-3 sm:hidden">
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            onClick={() => setMobileOpen(false)}
            className="flex items-center justify-between rounded-md px-2 py-2 text-sm font-medium text-black transition-colors hover:bg-[#7FEFBD]/40"
          >
            <span>GitHub</span>
            <ArrowUpRight className="h-3.5 w-3.5 text-black/60" />
          </a>
        </div>
      )}
    </header>
  )
}
