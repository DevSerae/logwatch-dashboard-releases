// Page script errors since load, for Settings › Diagnostics (c_js). Imported first thing in main.tsx.
export const pageErrors: string[] = [];
addEventListener('error', (e) => { if (pageErrors.length < 20) pageErrors.push(String(e.message || e.error)); });
addEventListener('unhandledrejection', (e) => {
  if (pageErrors.length < 20 && e.reason?.status !== 401) pageErrors.push(String(e.reason?.message ?? e.reason));
});
