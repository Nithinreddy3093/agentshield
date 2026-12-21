import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'AgentShield — AI Agent Firewall',
  description: 'Real-time security monitoring for your AI agents',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="font-sans antialiased bg-gray-950 text-gray-100 min-h-screen">
        {children}
      </body>
    </html>
  );
}
