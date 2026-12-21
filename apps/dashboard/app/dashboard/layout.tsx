import { Shield, LayoutDashboard, PlayCircle, Bot, ScrollText, Settings, Bell } from 'lucide-react';
import Link from 'next/link';

const navItems = [
  { label: 'Overview', icon: LayoutDashboard, href: '/dashboard' },
  { label: 'Live Demo', icon: PlayCircle, href: '/dashboard/demo', highlight: true },
  { label: 'Agents', icon: Bot, href: '/dashboard/agents' },
  { label: 'Audit Log', icon: ScrollText, href: '/dashboard/audit' },
  { label: 'Rules', icon: Settings, href: '/dashboard/rules' },
  { label: 'Alerts', icon: Bell, href: '/dashboard/alerts' },
];

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen bg-gray-950 text-gray-100">
      <aside className="w-64 bg-gray-900/90 border-r border-gray-800 flex flex-col shrink-0">
        <div className="px-4 py-5 border-b border-gray-800 flex items-center justify-between">
          <Link href="/" className="flex items-center gap-2 font-bold text-white">
            <Shield className="h-5 w-5 text-blue-500" />
            AgentShield
          </Link>
          <span className="text-[10px] font-mono bg-blue-950 text-blue-400 border border-blue-800 px-1.5 py-0.5 rounded">
            v0.2
          </span>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
                item.highlight
                  ? 'text-blue-300 bg-blue-950/50 border border-blue-800/60 hover:bg-blue-900/50'
                  : 'text-gray-400 hover:text-white hover:bg-gray-800'
              }`}
            >
              <item.icon className="h-4 w-4" />
              {item.label}
              {item.highlight && (
                <span className="ml-auto text-[10px] font-mono uppercase bg-emerald-950 text-emerald-400 border border-emerald-800 px-1.5 py-0.5 rounded">
                  Run
                </span>
              )}
            </Link>
          ))}
        </nav>

        <div className="p-4 border-t border-gray-800 space-y-2">
          <div className="bg-blue-950/60 border border-blue-800/60 rounded-lg px-3 py-2 text-xs">
            <div className="text-blue-300 font-medium">Open-Source Firewall</div>
            <div className="text-blue-400/70 mt-0.5">Apache-2.0 · Zero-Key Demo</div>
          </div>
        </div>
      </aside>

      <main className="flex-1 overflow-auto bg-gray-950 min-h-screen">
        {children}
      </main>
    </div>
  );
}
