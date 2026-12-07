import { cva } from 'class-variance-authority'

export const navigationMenuTriggerStyle = cva(
  'group/navigation-menu-trigger inline-flex h-9 w-max items-center justify-center rounded-lg bg-transparent px-3 py-1.5 text-sm font-medium text-black transition-colors outline-none hover:bg-[#7FEFBD]/40 focus:bg-[#7FEFBD]/40 focus-visible:ring-2 focus-visible:ring-[#7FEFBD] disabled:pointer-events-none disabled:opacity-50 data-open:bg-[#7FEFBD]/40 data-popup-open:bg-[#7FEFBD]/40'
)
