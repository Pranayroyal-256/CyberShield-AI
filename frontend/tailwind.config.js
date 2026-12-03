/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#050510',
          surface: '#0A0B1A',
          panel: 'rgba(10, 11, 26, 0.72)',
          cyan: '#00F5FF',
          purple: '#A855F7',
          pink: '#FF2E93',
          red: '#FF3355',
          green: '#00FF9C',
          text: '#EAF6FF',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        display: ['Orbitron', 'Rajdhani', 'Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      boxShadow: {
        'neon-cyan': '0 0 20px rgba(0, 245, 255, 0.28), inset 0 0 12px rgba(0, 245, 255, 0.08)',
        'neon-purple': '0 0 20px rgba(168, 85, 247, 0.28), inset 0 0 12px rgba(168, 85, 247, 0.08)',
        'neon-red': '0 0 20px rgba(255, 51, 85, 0.28)',
        'neon-green': '0 0 20px rgba(0, 255, 156, 0.25)',
      },
    },
  },
  plugins: [],
};
