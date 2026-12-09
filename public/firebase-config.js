export const FIREBASE_CONFIG = {
  projectId: 'hisab-book-33f62',
  appId: '1:399875021213:web:a40feb77d849c8424cf774',
  storageBucket: 'hisab-book-33f62.firebasestorage.app',
  apiKey: 'AIzaSyAo1JEQ-s0fB5-OKFZc4PNY9ZHhBNtrRPM',
  authDomain: 'hisab-book-33f62.firebaseapp.com',
  messagingSenderId: '399875021213',
  measurementId: 'G-7J6CSWJ9JZ'
};

// Deployed Cloudflare Worker origin for cross-origin API calls from GitHub Pages.
export const WORKER_ORIGIN = 'https://hisabbook.hyjano040.workers.dev';

export function isLocalOrSameOriginApiHost(host = typeof location !== 'undefined' ? location.hostname : '') {
  return (
    !host ||
    host === '127.0.0.1' ||
    host === 'localhost' ||
    host.endsWith('.workers.dev') ||
    host.endsWith('.run.app')
  );
}

export function resolveApiBase() {
  const host = typeof location !== 'undefined' ? location.hostname : '';
  if (isLocalOrSameOriginApiHost(host)) {
    return '';
  }
  return WORKER_ORIGIN.replace(/\/+$/, '');
}
