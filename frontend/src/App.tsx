import { Footer } from '@/components/Footer'
import { Navbar } from '@/components/Navbar'
import { SqlConverter } from '@/components/SqlConverter'

export function App() {
  return (
    <div className="flex min-h-screen flex-col bg-[#F3EFE0] text-black">
      <Navbar />
      <main className="flex-1">
        <SqlConverter />
      </main>
      <Footer />
    </div>
  )
}

export default App
