/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        base: '#070B12',
        surface: '#0E1522',
        surface2: '#162032',
        border: '#1F2D42',
        ink: '#F1F5F9',
        muted: '#8B9BB4',
        brand: '#06B6D4',
        accent: '#8B5CF6',
        safe: '#10B981',
        warn: '#F59E0B',
        danger: '#F43F5E',
      },
      fontFamily: {
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
        sans: ['"IBM Plex Sans"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      boxShadow: {
        glow: '0 0 24px -6px rgba(6, 182, 212, 0.25)',
        dangerGlow: '0 0 24px -6px rgba(244, 63, 94, 0.25)',
      },
    },
  },
  plugins: [],
};
