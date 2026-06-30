/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        critical: '#DC3545',
        high: '#FD7E14',
        medium: '#FFC107',
        low: '#28A745',
        info: '#6C757D',
        hybrid: '#17A2B8',
      }
    }
  },
  plugins: [],
}
