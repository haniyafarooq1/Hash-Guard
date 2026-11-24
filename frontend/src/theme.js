// Colour theme control (frontend/src/theme.js)
//
// The interface ships in the light anodized chassis finish; the dark
// instrument-panel finish is a one-click switch. The choice persists in
// local storage and is applied to <html data-theme="..."> - the styles
// sheet holds both token sets.

import { useEffect, useState } from 'react'

const STORAGE_KEY = 'hashguard-theme'

export function initialTheme() {
  if (typeof document !== 'undefined' && document.documentElement.dataset.theme) {
    return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'
  }
  return 'light'
}

export function useTheme() {
  const [theme, setTheme] = useState(initialTheme)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      window.localStorage.setItem(STORAGE_KEY, theme)
    } catch (error) {
      /* storage unavailable - theme stays for this session only */
    }
  }, [theme])

  return { theme, setTheme }
}
