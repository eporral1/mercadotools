// Ensure window.fetch has both getter and setter for browser extensions and interceptors
try {
  const nativeFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;
  let activeFetch = nativeFetch;
  Object.defineProperty(window, 'fetch', {
    configurable: true,
    enumerable: true,
    get() {
      return activeFetch;
    },
    set(fn) {
      activeFetch = typeof fn === 'function' ? fn : nativeFetch;
    },
  });
} catch (_) {}

import {createRoot} from 'react-dom/client';
import App from './App.tsx';
import './index.css';

createRoot(document.getElementById('root')!).render(<App />);
