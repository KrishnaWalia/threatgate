/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        base: '#030806',
        surface: '#07120D',
        surface2: '#0D1F16',
        border: '#163826',
        ink: '#E4FFF0',
        muted: '#6D9B82',
        brand: '#00FF66',
        accent: '#00E5FF',
        safe: '#00FF66',
        warn: '#FFB800',
        danger: '#FF2E54',
      },
      fontFamily: {
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
        sans: ['"IBM Plex Sans"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      boxShadow: {
        glow: '0 0 28px -6px rgba(0, 255, 102, 0.32)',
        dangerGlow: '0 0 26px -6px rgba(255, 46, 84, 0.35)',
      },
    },
  },
  plugins: [],
};
