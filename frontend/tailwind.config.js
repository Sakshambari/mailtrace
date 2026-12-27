/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        bg: {
          primary: '#0B1120',
          surface: '#131B2E',
          'surface-alt': '#1B2540',
        },
        border: {
          subtle: '#26314D',
        },
        text: {
          primary: '#E7ECF7',
          secondary: '#94A3C4',
        },
        brand: {
          primary: '#3B82F6',
          accent: '#22D3EE',
        },
        risk: {
          critical: '#F43F5E',
          high: '#FB923C',
          medium: '#FACC15',
          low: '#34D399',
        },
        status: {
          pass: '#34D399',
          fail: '#F43F5E',
          neutral: '#94A3C4',
        }
      },
      fontFamily: {
        sans: ['Inter', 'sans-serif'],
        mono: ['JetBrains Mono', 'monospace'],
      }
    },
  },
  plugins: [],
}
