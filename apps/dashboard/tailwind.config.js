/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './app/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        // AgentShield brand colors
        shield: {
          50:  '#eff6ff',
          100: '#dbeafe',
          500: '#3b82f6',
          600: '#2563eb',
          700: '#1d4ed8',
          900: '#1e3a8a',
        },
        threat: {
          safe:       '#10b981', // green
          suspicious: '#f59e0b', // amber
          blocked:    '#ef4444', // red
        },
      },
    },
  },
  plugins: [],
};
